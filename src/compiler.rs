use std::sync::atomic::{AtomicU64, Ordering};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::ast::*;
pub use crate::bytecode::BuiltinId;
use crate::bytecode::*;
use crate::intern::{Interner, SymId};
use crate::value::{Value, INT48_MAX, INT48_MIN};

static NEXT_COMPILER_AUX_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
struct LocalVar {
    sigil: VarSigil,
    name: String,
    reg: Reg,
    depth: u32,
    is_cell: bool, // true if captured scalar wrapped in ScalarCell, or Array/Hash container
    seq: u32,
}

#[derive(Clone, Debug)]
struct ScopeState {
    depth: u32,
    has_local_mark: bool,
    has_try: bool,
    saved_pkg: SymId,
    saved_bytes: bool,
    saved_integer: bool,
    saved_bitwise: bool,
    saved_current_sub: bool,
    saved_utf8: bool,
    saved_uses_warnings: bool,
    saved_warnings_mask: u32,
    saved_strict: u8,
    saved_strict_explicit: u8,
    saved_mro_c3: bool,
}

struct LoopCtx {
    label: Option<String>,
    scope_depth: u32,
    break_jumps: Vec<usize>,
    next_jumps: Vec<usize>,
    redo_target: u32,
}

struct FuncCompiler {
    sub: CompiledSub,
    locals: Vec<LocalVar>,
    our_vars: Vec<(VarSigil, String, SymId, u32, u32)>, // (sigil, name, pkg, depth, seq)
    state_vars: Vec<(VarSigil, String, SymId, SymId, u32, u32)>, // (sigil, name, val_sym, init_sym, depth, seq)
    closure_state_vars: Vec<(VarSigil, String, String, String, u32, u32)>, // (sigil, name, val_alias, init_alias, depth, seq)
    closure_state_binds: FxHashMap<usize, (String, String)>, // decl_target_ptr -> (val_alias, init_alias)
    captured_names: FxHashSet<(VarSigil, String)>,
    block_phase_my_refs: FxHashSet<(VarSigil, String)>,
    scope_depth: u32,
    scope_stack: Vec<ScopeState>,
    decl_seq: u32,
    next_reg: Reg,
    loops: Vec<LoopCtx>,
    eval_returns: Vec<(u32, Vec<(usize, Reg)>)>,
    package: SymId,
    bytes_mode: bool,
    integer_mode: bool,
    bitwise_mode: bool,
    current_sub_mode: bool,
    utf8_mode: bool,
    uses_warnings: bool,
    warnings_mask: u32,
    strict_flags: u8,
    strict_explicit: u8,
    mro_c3: bool,
    is_lvalue: bool,
    current_line: u32,
    eval_env: Vec<(VarSigil, String)>,
    labels: rustc_hash::FxHashMap<String, u32>,
    label_depths: rustc_hash::FxHashMap<String, u32>,
    goto_patches: Vec<(String, SymId, usize, u32, u32)>,
    computed_gotos: Vec<(Reg, usize, u32)>,
}

impl FuncCompiler {
    fn new(id: u32, name: SymId, package: SymId, _file: SymId, _in_anon_or_sub: bool) -> Self {
        Self {
            sub: CompiledSub::new(id, name, package, _file),
            locals: Vec::new(),
            our_vars: Vec::new(),
            state_vars: Vec::new(),
            closure_state_vars: Vec::new(),
            closure_state_binds: FxHashMap::default(),
            captured_names: FxHashSet::default(),
            block_phase_my_refs: FxHashSet::default(),
            scope_depth: 0,
            scope_stack: Vec::new(),
            decl_seq: 1,
            next_reg: 0,
            loops: Vec::new(),
            eval_returns: Vec::new(),
            package,
            bytes_mode: false,
            integer_mode: false,
            bitwise_mode: false,
            current_sub_mode: false,
            utf8_mode: false,
            uses_warnings: false,
            warnings_mask: warn_flags::NONE,
            strict_flags: 0,
            strict_explicit: 0,
            mro_c3: false,
            is_lvalue: false,
            current_line: 0,
            eval_env: Vec::new(),
            labels: rustc_hash::FxHashMap::default(),
            label_depths: rustc_hash::FxHashMap::default(),
            goto_patches: Vec::new(),
            computed_gotos: Vec::new(),
        }
    }

    fn patch_gotos(&mut self) {
        let patches = std::mem::take(&mut self.goto_patches);
        for (label, sym, jump_idx, from_depth, goto_line) in patches {
            if let Some(&target) = self.labels.get(&label) {
                let target_depth = self.label_depths.get(&label).copied().unwrap_or(0);
                if target_depth > from_depth {
                    let stub_ip = self.sub.ops.len() as u32;
                    let r = self.alloc_reg();
                    let msg_idx = self.sub.add_const_str(
                        "Use of \"goto\" to jump into a construct is deprecated".to_owned(),
                    );
                    self.sub.emit(Op::LoadStr { dst: r, idx: msg_idx }, goto_line);
                    self.sub.emit(Op::ClearList, goto_line);
                    self.sub.emit(Op::PushList { src: r }, goto_line);
                    self.sub.emit(
                        Op::CallBuiltin {
                            dst: r,
                            id: BuiltinId::Warn as u16,
                            fh_reg: u16::MAX,
                            ctx: Context::Void,
                        },
                        goto_line,
                    );
                    self.sub.emit(Op::Jump { target }, goto_line);
                    self.free_to(r);
                    self.sub.patch_jump(jump_idx, stub_ip);
                } else {
                    self.sub.patch_jump(jump_idx, target);
                }
            } else if jump_idx < self.sub.ops.len() {
                self.sub.ops[jump_idx] = Op::LoopCtlNonLocal { kind: 3, label: sym };
            }
        }
        let cgotos = std::mem::take(&mut self.computed_gotos);
        if !cgotos.is_empty() {
            let labels: Vec<(String, u32)> = self.labels.iter().map(|(k, &v)| (k.clone(), v)).collect();
            for (lbl_r, jump_idx, goto_line) in cgotos {
                let stub_ip = self.sub.ops.len() as u32;
                self.sub.patch_jump(jump_idx, stub_ip);
                let tmp = self.alloc_reg();
                let cmp = self.alloc_reg();
                for (lname, target) in &labels {
                    let sidx = self.sub.add_const_str(lname.clone());
                    self.sub.emit(Op::LoadStr { dst: tmp, idx: sidx }, goto_line);
                    self.sub.emit(Op::StrEq { dst: cmp, a: lbl_r, b: tmp }, goto_line);
                    self.sub.emit(Op::JumpIfTrue { cond: cmp, target: *target }, goto_line);
                }
                let pfx = self.sub.add_const_str("Can't find label ".to_owned());
                self.sub.emit(Op::LoadStr { dst: tmp, idx: pfx }, goto_line);
                self.sub.emit(Op::Concat { dst: cmp, a: tmp, b: lbl_r }, goto_line);
                self.sub.emit(Op::ClearList, goto_line);
                self.sub.emit(Op::PushList { src: cmp }, goto_line);
                self.sub.emit(
                    Op::CallBuiltin {
                        dst: tmp,
                        id: BuiltinId::Die as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Void,
                    },
                    goto_line,
                );
                self.free_to(tmp);
            }
        }
    }

    fn alloc_reg(&mut self) -> Reg {
        let r = self.next_reg;
        self.next_reg += 1;
        if self.next_reg > self.sub.num_regs {
            self.sub.num_regs = self.next_reg;
        }
        r
    }

    fn free_to(&mut self, mark: Reg) {
        let min_safe = self.locals.iter().map(|l| l.reg + 1).max().unwrap_or(0);
        self.next_reg = mark.max(min_safe);
    }

    fn lookup_local(&self, sigil: VarSigil, name: &str) -> Option<&LocalVar> {
        self.locals
            .iter()
            .rev()
            .find(|l| l.sigil == sigil && l.name == name)
    }

    fn lookup_our(&self, sigil: VarSigil, name: &str) -> Option<(SymId, u32, u32)> {
        self.our_vars
            .iter()
            .rev()
            .find(|(s, n, _, _, _)| *s == sigil && n == name)
            .map(|(_, _, pkg, depth, seq)| (*pkg, *depth, *seq))
    }

    fn lookup_state(&self, sigil: VarSigil, name: &str) -> Option<(SymId, u32, u32)> {
        self.state_vars
            .iter()
            .rev()
            .find(|(s, n, _, _, _, _)| *s == sigil && n == name)
            .map(|(_, _, val_sym, _, depth, seq)| (*val_sym, *depth, *seq))
    }

    fn lookup_closure_state(&self, sigil: VarSigil, name: &str) -> Option<(&str, &str, u32, u32)> {
        self.closure_state_vars
            .iter()
            .rev()
            .find(|(s, n, _, _, _, _)| *s == sigil && n == name)
            .map(|(_, _, val_alias, init_alias, depth, seq)| (val_alias.as_str(), init_alias.as_str(), *depth, *seq))
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.decl_seq;
        self.decl_seq = self.decl_seq.saturating_add(1);
        s
    }

    fn declare_local(&mut self, sigil: VarSigil, name: &str, line: u32) -> (Reg, bool) {
        let reg = self.alloc_reg();
        let captured = self.captured_names.contains(&(sigil, name.to_owned()));
        let is_cell = matches!(sigil, VarSigil::Array | VarSigil::Hash) || captured;
        match sigil {
            VarSigil::Array => {
                self.sub.emit(Op::NewArray { dst: reg }, line);
            }
            VarSigil::Hash => {
                self.sub.emit(Op::NewHash { dst: reg }, line);
                if self.uses_warnings {
                    self.sub
                        .local_var_names
                        .get_or_insert_with(|| Box::new(Vec::new()))
                        .push((reg, name.to_owned()));
                }
            }
            VarSigil::Scalar if captured => {
                let tmp = self.alloc_reg();
                self.sub.emit(Op::LoadUndef { dst: tmp }, line);
                self.sub.emit(Op::NewCell { dst: reg, init: tmp }, line);
                self.free_to(tmp);
            }
            _ => {
                self.sub.emit(Op::LoadUndef { dst: reg }, line);
            }
        }
        let seq = self.next_seq();
        self.locals.push(LocalVar {
            sigil,
            name: name.to_owned(),
            reg,
            depth: self.scope_depth,
            is_cell,
            seq,
        });
        (reg, is_cell)
    }

    fn declare_local_scalar_uninit(&mut self, name: &str, line: u32) -> (Reg, bool) {
        let reg = self.alloc_reg();
        let captured = self.captured_names.contains(&(VarSigil::Scalar, name.to_owned()));
        let is_cell = captured;
        if captured {
            let tmp = self.alloc_reg();
            self.sub.emit(Op::LoadUndef { dst: tmp }, line);
            self.sub.emit(Op::NewCell { dst: reg, init: tmp }, line);
            self.free_to(tmp);
        }
        let seq = self.next_seq();
        self.locals.push(LocalVar {
            sigil: VarSigil::Scalar,
            name: name.to_owned(),
            reg,
            depth: self.scope_depth,
            is_cell,
            seq,
        });
        (reg, is_cell)
    }
}

enum InterpPartRef<'a> {
    Lit(String),
    Expr(&'a Expr),
    CaseMode(CaseMode),
}

fn shrink_compiled_sub(sub: &mut CompiledSub) {
    sub.const_dedup = None;
}

struct GlobalMentionInfo {
    count: u32,
    line: u32,
    file: String,
    warn_once: bool,
}

pub struct CompiledProgram {
    pub main_id: u32,
    pub subs: Vec<CompiledSub>,
    pub named_subs: Vec<(SymId, SymId, u32, usize, u32)>, // (pkg, name, func_id, begin_idx, line)
    pub begin_ids: Vec<u32>,
    pub begin_pcs: Vec<(u32, usize)>,
    pub check_ids: Vec<u32>,
    pub init_ids: Vec<u32>,
    pub end_ids: Vec<u32>,
    pub data_section: Option<String>,
    pub data_pkg: SymId,
    pub compile_warnings: Vec<String>,
    pub utf8_const_strs: Vec<(u32, u16)>,
    pub mentioned_globals: Vec<(SymId, SymId)>,
    pub typed_my_classes: Vec<(String, String, u32, usize)>,
    pub typed_field_checks: Vec<(String, String, String, u32, usize)>,
    pub hint_events: Vec<crate::bytecode::CompileHintEvent>,
    pub num_hint_slots: u32,
}

pub struct Compiler<'a> {
    interner: &'a mut Interner,
    pub subs: Vec<CompiledSub>,
    pub named_subs: Vec<(SymId, SymId, u32, usize, u32)>,
    pub begin_ids: Vec<u32>,
    pub begin_pcs: Vec<(u32, usize)>,
    pub check_ids: Vec<u32>,
    pub init_ids: Vec<u32>,
    pub end_ids: Vec<u32>,
    unitcheck_ids: Vec<u32>,
    stack: Vec<FuncCompiler>,
    file: SymId,
    current_file: String,
    state_counter: u32,
    sub_protos: FxHashMap<(SymId, SymId), String>,
    sub_decl_protos: FxHashMap<(SymId, SymId), (Option<String>, usize)>,
    scalar_const_subs: FxHashSet<(SymId, SymId)>,
    pragma_const_subs: FxHashSet<(SymId, SymId)>,
    lvalue_subs: FxHashSet<(SymId, SymId)>,
    defined_non_lvalue_subs: FxHashSet<(SymId, SymId)>,
    const_undef_subs: FxHashSet<(SymId, String)>,
    lvalue_kv_slice_subs: FxHashMap<(SymId, SymId), bool>,
    global_mentions: FxHashMap<(SymId, SymId), GlobalMentionInfo>,
    global_mention_order: Vec<(SymId, SymId)>,
    seen_mention_nodes: FxHashSet<usize>,
    phase_lexicals: FxHashMap<(VarSigil, String), (SymId, SymId)>,
    utf8_const_strs: Vec<(u32, u16)>,
    utf8_const_seen: FxHashSet<(u32, u16)>,
    known_bareword_subs: FxHashMap<SymId, FxHashSet<String>>,
    pending_closure_state_binds: Option<FxHashMap<usize, (String, String)>>,
    has_tie: bool,
    tied_scalar_vars: FxHashSet<String>,
    has_concat_overload: bool,
    initial_current_sub: bool,
    initial_bitwise: bool,
    initial_mro_c3: bool,
    initial_uses_warnings: bool,
    initial_warnings_mask: u32,
    hint_events: Vec<crate::bytecode::CompileHintEvent>,
    next_hint_slot: u32,
    active_hint_slot: u32,
    hint_scope_stack: Vec<u32>,
    next_call_is_lvalue: bool,
    allow_bareword_expr: bool,
    bareword_fh_ptrs: FxHashSet<usize>,
    vars_declared: FxHashSet<(SymId, VarSigil, String)>,
    strict_vars_errors: Vec<String>,
    pub compile_warnings: Vec<String>,
}

impl<'a> Compiler<'a> {
    #[cold]
    #[inline(never)]
    fn err_at(&self, msg: &str, line: u32) -> String {
        format!("{} at {} line {}.\n", msg, self.current_file, line)
    }

    pub fn new(interner: &'a mut Interner, file_name: &str) -> Self {
        let file = interner.intern(file_name);
        Self {
            interner,
            subs: Vec::new(),
            named_subs: Vec::new(),
            begin_ids: Vec::new(),
            begin_pcs: Vec::new(),
            check_ids: Vec::new(),
            init_ids: Vec::new(),
            end_ids: Vec::new(),
            unitcheck_ids: Vec::new(),
            stack: Vec::new(),
            file,
            current_file: file_name.to_owned(),
            state_counter: 0,
            sub_protos: FxHashMap::default(),
            sub_decl_protos: FxHashMap::default(),
            scalar_const_subs: FxHashSet::default(),
            pragma_const_subs: FxHashSet::default(),
            lvalue_subs: FxHashSet::default(),
            defined_non_lvalue_subs: FxHashSet::default(),
            const_undef_subs: FxHashSet::default(),
            lvalue_kv_slice_subs: FxHashMap::default(),
            global_mentions: FxHashMap::default(),
            global_mention_order: Vec::new(),
            seen_mention_nodes: FxHashSet::default(),
            phase_lexicals: FxHashMap::default(),
            utf8_const_strs: Vec::new(),
            utf8_const_seen: FxHashSet::default(),
            known_bareword_subs: FxHashMap::default(),
            pending_closure_state_binds: None,
            has_tie: false,
            tied_scalar_vars: FxHashSet::default(),
            has_concat_overload: false,
            initial_current_sub: false,
            initial_bitwise: false,
            initial_mro_c3: false,
            initial_uses_warnings: false,
            initial_warnings_mask: 0,
            hint_events: vec![crate::bytecode::CompileHintEvent::Snapshot(0)],
            next_hint_slot: 1,
            active_hint_slot: 0,
            hint_scope_stack: Vec::new(),
            next_call_is_lvalue: false,
            allow_bareword_expr: false,
            bareword_fh_ptrs: FxHashSet::default(),
            vars_declared: FxHashSet::default(),
            strict_vars_errors: Vec::new(),
            compile_warnings: Vec::new(),
        }
    }

    pub fn set_initial_pragmas(&mut self, current_sub: bool, bitwise: bool, mro_c3: bool) {
        self.initial_current_sub = current_sub;
        self.initial_bitwise = bitwise;
        self.initial_mro_c3 = mro_c3;
    }

    pub fn set_initial_warnings(&mut self, uses_warnings: bool, warnings_mask: u32) {
        self.initial_uses_warnings = uses_warnings;
        self.initial_warnings_mask = warnings_mask;
    }

    #[cold]
    #[inline(never)]
    pub fn set_initial_sub_protos(&mut self, protos: Vec<(SymId, SymId, String)>) {
        for (pkg, sym, proto) in protos {
            self.sub_protos.insert((pkg, sym), proto);
        }
    }

    fn add_str_const(&mut self, s: String) -> u16 {
        let is_utf8 = self.cur().utf8_mode && !self.cur().bytes_mode && !s.is_ascii();
        let sub_id = self.cur().sub.id;
        let idx = self.cur().sub.add_const_str(s);
        if is_utf8 && self.utf8_const_seen.insert((sub_id, idx)) {
            self.utf8_const_strs.push((sub_id, idx));
        }
        idx
    }

    #[cold]
    #[inline(never)]
    #[allow(dead_code)]
    fn collect_sub_protos_in_stmts(&mut self, stmts: &[Stmt], pkg: SymId) {
        let mut cur_pkg = pkg;
        for st in stmts {
            match &st.kind {
                StmtKind::Package { name, block: None, .. } => {
                    cur_pkg = self.interner.intern(name);
                }
                StmtKind::Package { name, block: Some(bs), .. } => {
                    let p = self.interner.intern(name);
                    self.collect_sub_protos_in_stmts(bs, p);
                }
                StmtKind::Block(bs) => self.collect_sub_protos_in_stmts(bs, cur_pkg),
                StmtKind::BlockContinue { body, continue_block } => {
                    self.collect_sub_protos_in_stmts(body, cur_pkg);
                    self.collect_sub_protos_in_stmts(continue_block, cur_pkg);
                }
                StmtKind::Labeled { stmt, .. } => {
                    self.collect_sub_protos_in_stmts(std::slice::from_ref(stmt.as_ref()), cur_pkg);
                }
                StmtKind::PhaseBlock { phase, body } if phase == "BEGIN" => {
                    self.collect_sub_protos_in_stmts(body, cur_pkg);
                    // Record compile-time `*Pkg::name = ...` glob overrides in BEGIN blocks
                    let mut bpkg = cur_pkg;
                    for bst in body {
                        match &bst.kind {
                            StmtKind::Package { name, block: None, .. } => {
                                bpkg = self.interner.intern(name);
                            }
                            StmtKind::Expr(Expr {
                                kind: ExprKind::Binary { op: BinOp::Assign, lhs, .. },
                                ..
                            }) => {
                                if let ExprKind::Var { sigil: VarSigil::Glob, name } = &lhs.kind {
                                    let (gpkg, gshort) = if let Some(pos) = name.rfind("::") {
                                        let p = &name[..pos];
                                        (
                                            if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                                            name[pos + 2..].to_owned(),
                                        )
                                    } else {
                                        (bpkg, name.clone())
                                    };
                                    if !gshort.is_empty() {
                                        self.known_bareword_subs.entry(gpkg).or_default().insert(gshort);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                StmtKind::SubDef { name, proto: Some(p), .. } if p != "\x01lvalue" => {
                    let clean_p = p.strip_prefix("\x01lvalue:").unwrap_or(p.as_str());
                    if !is_signature_not_proto(clean_p) {
                        let (spkg, short) = if name.contains("::") {
                            let pos = name.rfind("::").unwrap();
                            (
                                self.interner.intern(&name[..pos]),
                                self.interner.intern(&name[pos + 2..]),
                            )
                        } else {
                            (cur_pkg, self.interner.intern(name))
                        };
                        self.sub_protos.insert((spkg, short), clean_p.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn finalize_once_warnings(&mut self) {
        for &key in &self.global_mention_order {
            if let Some(info) = self.global_mentions.get(&key) {
                if info.count == 1 && info.warn_once {
                    let pkg_s = self.interner.resolve(key.0);
                    let name_s = self.interner.resolve(key.1);
                    self.compile_warnings.push(format!(
                        "Name \"{}::{}\" used only once: possible typo at {} line {}.\n",
                        pkg_s, name_s, info.file, info.line
                    ));
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn record_our_mention(&mut self, pkg: SymId, name: SymId, line: u32) {
        let key = (pkg, name);
        if let Some(info) = self.global_mentions.get_mut(&key) {
            info.count = info.count.saturating_add(1);
            info.warn_once = false;
        } else {
            self.global_mention_order.push(key);
            self.global_mentions.insert(
                key,
                GlobalMentionInfo {
                    count: 1,
                    line,
                    file: self.current_file.clone(),
                    warn_once: false,
                },
            );
        }
    }

    #[cold]
    #[inline(never)]
    fn record_sub_mention(&mut self, pkg: SymId, name: SymId, line: u32) {
        let key = (pkg, name);
        if let Some(info) = self.global_mentions.get_mut(&key) {
            info.count = info.count.saturating_add(1);
        } else {
            self.global_mention_order.push(key);
            self.global_mentions.insert(
                key,
                GlobalMentionInfo {
                    count: 1,
                    line,
                    file: self.current_file.clone(),
                    warn_once: false,
                },
            );
        }
    }

    fn record_global_mention(&mut self, node_ptr: usize, sigil: VarSigil, pkg: SymId, name: SymId, line: u32) {
        let eff_line = if line != 0 { line } else { self.cur().current_line };
        if sigil == VarSigil::Code || eff_line == 0 {
            return;
        }
        if !self.seen_mention_nodes.insert(node_ptr) {
            return;
        }
        let name_str = self.interner.resolve(name);
        if name_str.starts_with("__perlrs_") || is_always_global_var(sigil, name_str) {
            return;
        }
        if name_str.is_empty()
            || name_str.chars().all(|c| c.is_ascii_digit())
            || name_str.ends_with("::")
            || matches!(
                name_str,
                "_" | "a" | "b" | "ISA" | "EXPORT" | "EXPORT_OK" | "EXPORT_TAGS"
                    | "VERSION" | "AUTOLOAD" | "DESTROY" | "STDIN" | "STDOUT" | "STDERR"
                    | "DATA" | "ARGV" | "ARGVOUT" | "INC" | "ENV" | "SIG" | "CORE"
                    | "UNIVERSAL" | "SUPER" | "main"
            )
        {
            return;
        }
        if sigil == VarSigil::Scalar && name_str.starts_with('^') {
            return;
        }
        let warn_once = self.cur().uses_warnings && (self.cur().warnings_mask & warn_flags::ONCE) != 0;
        let key = (pkg, name);
        if let Some(info) = self.global_mentions.get_mut(&key) {
            info.count = info.count.saturating_add(1);
        } else {
            self.global_mention_order.push(key);
            self.global_mentions.insert(
                key,
                GlobalMentionInfo {
                    count: 1,
                    line: eff_line,
                    file: self.current_file.clone(),
                    warn_once,
                },
            );
        }
    }

    #[cold]
    #[inline(never)]
    fn hoist_formats_in_stmts(&mut self, stmts: &[Stmt], dst: Reg, in_nested_sub: bool) -> Result<(), String> {
        let mut enclosing_lexicals: Vec<(VarSigil, String)> = Vec::new();
        self.hoist_formats_in_stmts_rec(stmts, dst, in_nested_sub, &mut enclosing_lexicals)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn hoist_formats_in_stmts_rec(
        &mut self,
        stmts: &[Stmt],
        dst: Reg,
        in_nested_sub: bool,
        enclosing_lexicals: &mut Vec<(VarSigil, String)>,
    ) -> Result<(), String> {
        let mark = enclosing_lexicals.len();
        for st in stmts {
            match &st.kind {
                StmtKind::FormatDef { name, lines } => {
                    if !in_nested_sub {
                        self.compile_stmt(st, Context::Void, dst)?;
                    } else {
                        self.compile_hoisted_nested_format(name, lines, st.line, enclosing_lexicals, dst)?;
                    }
                }
                StmtKind::SubDef { body, .. } | StmtKind::PhaseBlock { body, .. } => {
                    self.hoist_formats_in_stmts_rec(body, dst, true, enclosing_lexicals)?;
                }
                StmtKind::Block(bs) | StmtKind::Package { block: Some(bs), .. } => {
                    self.hoist_formats_in_stmts_rec(bs, dst, in_nested_sub, enclosing_lexicals)?;
                }
                StmtKind::BlockContinue { body, continue_block } => {
                    self.hoist_formats_in_stmts_rec(body, dst, in_nested_sub, enclosing_lexicals)?;
                    self.hoist_formats_in_stmts_rec(continue_block, dst, in_nested_sub, enclosing_lexicals)?;
                }
                StmtKind::If { then_block, elsifs, else_block, .. }
                | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
                    self.hoist_formats_in_stmts_rec(then_block, dst, in_nested_sub, enclosing_lexicals)?;
                    for (_, b) in elsifs {
                        self.hoist_formats_in_stmts_rec(b, dst, in_nested_sub, enclosing_lexicals)?;
                    }
                    if let Some(b) = else_block {
                        self.hoist_formats_in_stmts_rec(b, dst, in_nested_sub, enclosing_lexicals)?;
                    }
                }
                StmtKind::While { body, continue_block, .. }
                | StmtKind::CFor { body, continue_block, .. }
                | StmtKind::Foreach { body, continue_block, .. } => {
                    self.hoist_formats_in_stmts_rec(body, dst, in_nested_sub, enclosing_lexicals)?;
                    if let Some(b) = continue_block {
                        self.hoist_formats_in_stmts_rec(b, dst, in_nested_sub, enclosing_lexicals)?;
                    }
                }
                StmtKind::Labeled { stmt: inner, .. } => {
                    self.hoist_formats_in_stmts_rec(
                        std::slice::from_ref(inner.as_ref()),
                        dst,
                        in_nested_sub,
                        enclosing_lexicals,
                    )?;
                }
                StmtKind::Expr(e) => {
                    if in_nested_sub {
                        collect_stmt_my_vars(e, enclosing_lexicals);
                    }
                    self.hoist_formats_in_expr(e, dst, enclosing_lexicals)?;
                }
                _ => {}
            }
        }
        enclosing_lexicals.truncate(mark);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn hoist_formats_in_expr(
        &mut self,
        expr: &Expr,
        dst: Reg,
        enclosing_lexicals: &mut Vec<(VarSigil, String)>,
    ) -> Result<(), String> {
        match &expr.kind {
            ExprKind::AnonSub { body, .. } => {
                self.hoist_formats_in_stmts_rec(body, dst, true, enclosing_lexicals)?;
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => {
                self.hoist_formats_in_stmts_rec(bs, dst, true, enclosing_lexicals)?;
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                self.hoist_formats_in_expr(lhs, dst, enclosing_lexicals)?;
                self.hoist_formats_in_expr(rhs, dst, enclosing_lexicals)?;
            }
            ExprKind::Unary { operand, .. } | ExprKind::Return(Some(operand)) => {
                self.hoist_formats_in_expr(operand, dst, enclosing_lexicals)?;
            }
            ExprKind::Call { callee, args, .. } => {
                self.hoist_formats_in_expr(callee, dst, enclosing_lexicals)?;
                for a in args {
                    self.hoist_formats_in_expr(a, dst, enclosing_lexicals)?;
                }
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                for x in xs {
                    self.hoist_formats_in_expr(x, dst, enclosing_lexicals)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn compile_hoisted_nested_format(
        &mut self,
        name: &str,
        lines: &[(String, Vec<Expr>)],
        line: u32,
        enclosing_lexicals: &[(VarSigil, String)],
        dst: Reg,
    ) -> Result<(), String> {
        let mut referenced: Vec<(VarSigil, String)> = Vec::new();
        for (_, exprs) in lines {
            for ex in exprs {
                for (sig, vname) in enclosing_lexicals {
                    let hit = match sig {
                        VarSigil::Scalar => expr_mentions_scalar(ex, vname),
                        VarSigil::Array => expr_mentions_array(ex, vname),
                        VarSigil::Hash => expr_mentions_hash(ex, vname),
                        _ => false,
                    };
                    if hit && !referenced.iter().any(|(s, n)| s == sig && n == vname) {
                        referenced.push((*sig, vname.clone()));
                    }
                }
            }
        }
        let mut fstmts: Vec<Stmt> = Vec::with_capacity(lines.len() + referenced.len() * 2 + 2);
        for (sig, vname) in &referenced {
            fstmts.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::My,
                        target: Box::new(Expr {
                            kind: ExprKind::Var { sigil: *sig, name: vname.clone() },
                            line,
                        }),
                    },
                    line,
                }),
                line,
            });
            let sig_ch = match sig {
                VarSigil::Scalar => "$",
                VarSigil::Array => "@",
                VarSigil::Hash => "%",
                _ => "$",
            };
            let warn_msg = format!("Variable \"{}{}\" is not available", sig_ch, vname);
            fstmts.push(Stmt {
                kind: StmtKind::If {
                    cond: Box::new(Expr {
                        kind: ExprKind::Var { sigil: VarSigil::Scalar, name: "^W".to_owned() },
                        line,
                    }),
                    then_block: vec![Stmt {
                        kind: StmtKind::Expr(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr { kind: ExprKind::Bareword("warn".to_owned()), line }),
                                filehandle: None,
                                args: vec![Expr { kind: ExprKind::Str(warn_msg), line }],
                            },
                            line,
                        }),
                        line,
                    }],
                    elsifs: Vec::new(),
                    else_block: None,
                },
                line,
            });
        }
        fstmts.push(Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Assign,
                    lhs: Box::new(Expr {
                        kind: ExprKind::Var { sigil: VarSigil::Scalar, name: "^A".to_owned() },
                        line,
                    }),
                    rhs: Box::new(Expr { kind: ExprKind::Str(String::new()), line }),
                },
                line,
            }),
            line,
        });
        for (pic, exprs) in lines {
            let mut fargs = Vec::with_capacity(1 + exprs.len());
            fargs.push(Expr { kind: ExprKind::Str(pic.clone()), line });
            fargs.extend(exprs.iter().cloned());
            fstmts.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr { kind: ExprKind::Bareword("formline".to_owned()), line }),
                        filehandle: None,
                        args: fargs,
                    },
                    line,
                }),
                line,
            });
        }
        fstmts.push(Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Return(Some(Box::new(Expr {
                    kind: ExprKind::Var { sigil: VarSigil::Scalar, name: "^A".to_owned() },
                    line,
                }))),
                line,
            }),
            line,
        });
        let pkg = self.cur().package;
        let anon_name = self.interner.intern(&format!("__FORMAT_{}", name));
        let fid = self.compile_sub_body(anon_name, pkg, &fstmts, true)?;
        let pidx = self.cur().sub.sub_protos.len() as u16;
        self.cur().sub.sub_protos.push(fid);
        let cr = self.cur().alloc_reg();
        let nr = self.cur().alloc_reg();
        let nidx = self.cur().sub.add_const_str(name.to_owned());
        self.cur().sub.emit(Op::LoadStr { dst: nr, idx: nidx }, line);
        self.cur().sub.emit(Op::MakeClosure { dst: cr, proto_idx: pidx }, line);
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: nr }, line);
        self.cur().sub.emit(Op::PushList { src: cr }, line);
        self.cur().sub.emit(
            Op::CallBuiltin {
                dst,
                id: BuiltinId::Format as u16,
                fh_reg: u16::MAX,
                ctx: Context::Void,
            },
            line,
        );
        self.cur().free_to(cr);
        Ok(())
    }

    pub fn compile_program(self, prog: &Program, initial_pkg: SymId) -> Result<CompiledProgram, String> {
        self.compile_program_with_warnings(prog, initial_pkg, false)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn compile_program_with_warnings(
        mut self,
        prog: &Program,
        initial_pkg: SymId,
        initial_warnings: bool,
    ) -> Result<CompiledProgram, String> {
        // Perl 5 applies sub prototypes strictly in declaration order (registered when
        // compiling `StmtKind::SubDef`, `use constant`, or `use subs`), never retroactively
        // to calls appearing earlier in the source (e.g. `test.pl`'s `like` -> `like_yn`).
        if prog.has_tie_or_overload {
            let (has_tie, tied_vars, has_concat_ov) = collect_tie_and_overload_in_stmts(&prog.stmts);
            self.has_tie = has_tie;
            self.tied_scalar_vars = tied_vars;
            self.has_concat_overload = has_concat_ov;
        }
        if prog.needs_phase_lexical_scan {
            let top_my = collect_top_my_decls(&prog.stmts);
            if !top_my.is_empty() {
                let phase_refs = collect_phase_refs_in_stmts(&prog.stmts);
                let unit_id = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
                for (sigil, name) in top_my {
                    if phase_refs.contains(&(sigil, name.clone())) {
                        let sym = self.interner.intern(&format!("__perlrs_plex_{}_{}", unit_id, name));
                        self.phase_lexicals.insert((sigil, name), (SymId::MAIN, sym));
                    }
                }
            }
        }
        let sub_cap = 1 + prog.stmts.iter().filter(|s| matches!(s.kind, StmtKind::SubDef { .. })).count();
        self.subs.reserve(sub_cap);
        let main_id = self.alloc_sub(SymId::MAIN, initial_pkg, false);
        self.stack[0].current_sub_mode = self.initial_current_sub;
        self.stack[0].bitwise_mode = self.initial_bitwise;
        self.stack[0].mro_c3 = self.initial_mro_c3;
        if initial_warnings {
            self.stack[0].uses_warnings = true;
            self.stack[0].warnings_mask = warn_flags::ALL;
            self.stack[0].sub.uses_warnings = true;
            self.stack[0].sub.warnings_mask = warn_flags::ALL;
            self.subs[main_id as usize].uses_warnings = true;
            self.subs[main_id as usize].warnings_mask = warn_flags::ALL;
        }
        self.stack[0].captured_names = collect_captured_in_stmts(&prog.stmts);

        let dst = self.cur().alloc_reg();
        // Hoist `format NAME =` declarations (top-level and nested inside subs/blocks)
        if prog.has_format {
            self.hoist_formats_in_stmts(&prog.stmts, dst, false)?;
        }
        self.compile_block_stmts(&prog.stmts, Context::Scalar, dst, false)?;
        let ucs: Vec<u32> = self.unitcheck_ids.drain(..).rev().collect();
        for ufid in ucs {
            self.push_begin_with_hints(ufid);
        }
        self.cur().sub.emit(Op::DrainDestroys, 0);
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: true,
                from_list: false,
            },
            0,
        );
        let mut main_fc = self.stack.pop().unwrap();
        let data_pkg = main_fc.package;
        main_fc.patch_gotos();
        shrink_compiled_sub(&mut main_fc.sub);
        self.subs[main_id as usize] = main_fc.sub;
        self.finalize_once_warnings();
        if !self.strict_vars_errors.is_empty() {
            return Err(self.strict_vars_errors.join(""));
        }

        Ok(CompiledProgram {
            main_id,
            subs: self.subs,
            named_subs: self.named_subs,
            begin_ids: self.begin_ids,
            begin_pcs: self.begin_pcs,
            check_ids: self.check_ids,
            init_ids: self.init_ids,
            end_ids: self.end_ids,
            data_section: prog.data_section.clone(),
            data_pkg,
            compile_warnings: self.compile_warnings,
            utf8_const_strs: self.utf8_const_strs,
            mentioned_globals: self.global_mention_order,
            typed_my_classes: prog.typed_my_classes.clone(),
            typed_field_checks: prog.typed_field_checks.clone(),
            hint_events: self.hint_events,
            num_hint_slots: self.next_hint_slot,
        })
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_program(
        self,
        prog: &Program,
        pkg: SymId,
    ) -> Result<CompiledProgram, String> {
        self.compile_eval_program_with_env(prog, pkg, &[])
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_program_with_env(
        self,
        prog: &Program,
        pkg: SymId,
        eval_env: &[(VarSigil, String)],
    ) -> Result<CompiledProgram, String> {
        self.compile_eval_program_with_env_ctx(prog, pkg, eval_env, Context::List)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_program_with_env_ctx(
        mut self,
        prog: &Program,
        pkg: SymId,
        eval_env: &[(VarSigil, String)],
        eval_ctx: Context,
    ) -> Result<CompiledProgram, String> {
        // Prototypes are registered in declaration order inside `StmtKind::SubDef`.
        let (has_tie, tied_vars, has_concat_ov) = collect_tie_and_overload_in_stmts(&prog.stmts);
        self.has_tie = has_tie;
        self.tied_scalar_vars = tied_vars;
        self.has_concat_overload = has_concat_ov;
        let main_id = self.alloc_sub(SymId::EMPTY, pkg, false);
        self.stack[0].current_sub_mode = self.initial_current_sub;
        self.stack[0].bitwise_mode = self.initial_bitwise;
        self.stack[0].mro_c3 = self.initial_mro_c3;
        self.stack[0].uses_warnings = self.initial_uses_warnings;
        self.stack[0].warnings_mask = self.initial_warnings_mask;
        self.stack[0].sub.warnings_mask = self.initial_warnings_mask;
        self.stack[0].sub.is_eval = true;
        self.stack[0].eval_env = eval_env.to_vec();
        self.stack[0].captured_names = collect_captured_in_stmts(&prog.stmts);
        if self.initial_uses_warnings && !prog.lex_warnings.is_empty() {
            let file = self.current_file.clone();
            for (l, msg) in &prog.lex_warnings {
                self.compile_warnings.push(format!("{msg} at {file} line {l}.\n"));
            }
        }
        let dst = self.cur().alloc_reg();
        self.compile_block_stmts(&prog.stmts, eval_ctx, dst, false)?;
        let ucs: Vec<u32> = self.unitcheck_ids.drain(..).rev().collect();
        for ufid in ucs {
            self.push_begin_with_hints(ufid);
        }
        let from_list = eval_ctx == Context::List
            && matches!(
                prog.stmts.last().map(|s| &s.kind),
                Some(StmtKind::Expr(e))
                    if matches!(
                        &e.kind,
                        ExprKind::List(_)
                            | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
                            | ExprKind::Qw(_)
                            | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Slice { .. }
                            | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Map { .. }
                            | ExprKind::Grep { .. }
                            | ExprKind::Sort { .. }
                            | ExprKind::Readline(_)
                            | ExprKind::GlobLit(_)
                            | ExprKind::Qx(_)
                    )
            );
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: true,
                from_list,
            },
            0,
        );
        let mut main_fc = self.stack.pop().unwrap();
        main_fc.patch_gotos();
        shrink_compiled_sub(&mut main_fc.sub);
        self.subs[main_id as usize] = main_fc.sub;
        self.finalize_once_warnings();
        if !self.strict_vars_errors.is_empty() {
            return Err(self.strict_vars_errors.join(""));
        }
        Ok(CompiledProgram {
            main_id,
            subs: self.subs,
            named_subs: self.named_subs,
            begin_ids: self.begin_ids,
            begin_pcs: self.begin_pcs,
            check_ids: self.check_ids,
            init_ids: self.init_ids,
            end_ids: self.end_ids,
            data_section: prog.data_section.clone(),
            data_pkg: pkg,
            compile_warnings: self.compile_warnings,
            utf8_const_strs: self.utf8_const_strs,
            mentioned_globals: self.global_mention_order,
            typed_my_classes: prog.typed_my_classes.clone(),
            typed_field_checks: prog.typed_field_checks.clone(),
            hint_events: self.hint_events,
            num_hint_slots: self.next_hint_slot,
        })
    }

    fn alloc_sub(&mut self, name: SymId, package: SymId, in_sub: bool) -> u32 {
        let id = self.subs.len() as u32;
        let mut fc = FuncCompiler::new(id, name, package, self.file, in_sub);
        fc.sub.hint_ranges.push((0, self.active_hint_slot));
        if let Some(parent) = self.stack.last() {
            fc.bytes_mode = parent.bytes_mode;
            fc.integer_mode = parent.integer_mode;
            fc.bitwise_mode = parent.bitwise_mode;
            fc.current_sub_mode = parent.current_sub_mode;
            fc.utf8_mode = parent.utf8_mode;
            fc.uses_warnings = parent.uses_warnings;
            fc.warnings_mask = parent.warnings_mask;
            fc.strict_flags = parent.strict_flags;
            fc.strict_explicit = parent.strict_explicit;
            fc.mro_c3 = parent.mro_c3;
            for (s, n, opkg, _, oseq) in &parent.our_vars {
                let shadowed_by_my = parent
                    .lookup_local(*s, n)
                    .map(|loc| loc.seq > *oseq)
                    .unwrap_or(false);
                if !shadowed_by_my {
                    fc.our_vars.push((*s, n.clone(), *opkg, 0, 0));
                }
            }
            for (s, n, vsym, isym, _, sseq) in &parent.state_vars {
                let shadowed_by_my = parent
                    .lookup_local(*s, n)
                    .map(|loc| loc.seq > *sseq)
                    .unwrap_or(false);
                if !shadowed_by_my {
                    fc.state_vars.push((*s, n.clone(), *vsym, *isym, 0, 0));
                }
            }
            fc.current_line = parent.current_line;
            fc.sub.uses_bytes = fc.bytes_mode;
            fc.sub.uses_utf8 = fc.utf8_mode;
            fc.sub.uses_warnings = fc.uses_warnings;
            fc.sub.warnings_mask = fc.warnings_mask;
        }
        self.subs.push(CompiledSub::new(id, name, package, self.file));
        self.stack.push(fc);
        id
    }

    #[inline]
    fn cur(&mut self) -> &mut FuncCompiler {
        self.stack.last_mut().unwrap()
    }

    fn resolve_var_target(&mut self, sigil: VarSigil, name: &str) -> VarResolution {
        // Explicit package-qualified variable (e.g. `Foo::x` or `::x`)
        if name.contains("::") {
            let (pkg, short) = self.split_qualified(name);
            return VarResolution::Global(pkg, short);
        }
        // Special punctuation variables are always global in `main` (except `@_`, `$1`, etc.)
        if name == "_" && sigil == VarSigil::Array {
            return VarResolution::ArgsArray;
        }
        if sigil == VarSigil::Scalar && !name.is_empty() && name.chars().all(|c| c.is_ascii_digit()) {
            let idx: u16 = name.parse().unwrap_or(0);
            if idx >= 1 {
                return VarResolution::Capture(idx);
            }
        }
        // `sort` special globals $a and $b fall back to main::a / main::b only if no lexical/state/our shadows them
        let is_sort_ab = sigil == VarSigil::Scalar && (name == "a" || name == "b");
        // Track PL_sawampersand (`$&`, `$``, `$'`, `$+`, `@-`, `@+`, `${^PREMATCH}`, `${^MATCH}`, `${^POSTMATCH}`)
        if (sigil == VarSigil::Scalar
            && matches!(name, "&" | "`" | "'" | "+" | "^PREMATCH" | "^MATCH" | "^POSTMATCH"))
            || (sigil == VarSigil::Array && matches!(name, "-" | "+"))
        {
            self.cur().sub.uses_match_vars = true;
        }
        if is_always_global_var(sigil, name) {
            let sym = self.interner.intern(name);
            return VarResolution::Global(SymId::MAIN, sym);
        }

        // Check current function locals, `our` declarations, `state` declarations, & closure `state` declarations (ordered by seq)
        let local_match = self.cur().lookup_local(sigil, name).cloned();
        let our_match = self.cur().lookup_our(sigil, name);
        let state_match = self.cur().lookup_state(sigil, name);
        let cstate_match = self
            .cur()
            .lookup_closure_state(sigil, name)
            .map(|(va, _, _, seq)| (va.to_owned(), seq));
        let best_global = match (our_match, state_match) {
            (Some((opkg, _, oseq)), Some((vsym, _, sseq))) => {
                if sseq >= oseq {
                    Some((SymId::MAIN, vsym, sseq))
                } else {
                    Some((opkg, self.interner.intern(name), oseq))
                }
            }
            (Some((opkg, _, oseq)), None) => Some((opkg, self.interner.intern(name), oseq)),
            (None, Some((vsym, _, sseq))) => Some((SymId::MAIN, vsym, sseq)),
            (None, None) => None,
        };
        let best_nonlocal_seq = best_global
            .map(|(_, _, s)| s)
            .max(cstate_match.as_ref().map(|(_, s)| *s));
        let local_seq = local_match.as_ref().map(|l| l.seq);
        if let (Some((val_alias, cseq)), None | Some(_)) = (cstate_match, best_nonlocal_seq) {
            let wins_global = best_global.map(|(_, _, gs)| gs > cseq).unwrap_or(false);
            let wins_local = local_seq.map(|ls| ls > cseq).unwrap_or(false);
            if !wins_global && !wins_local {
                if let Some(up_idx) = self.resolve_upvalue(self.stack.len() - 1, sigil, &val_alias) {
                    return VarResolution::Upvalue(up_idx);
                }
            }
        }
        match (local_match, best_global) {
            (Some(loc), Some((pkg, sym, gseq))) if gseq >= loc.seq => {
                return VarResolution::Global(pkg, sym);
            }
            (Some(loc), _) => {
                return VarResolution::Local(loc.reg, loc.is_cell);
            }
            (None, Some((pkg, sym, _))) => {
                return VarResolution::Global(pkg, sym);
            }
            (None, None) => {}
        }

        // Resolve upvalue from enclosing functions
        if let Some(up_idx) = self.resolve_upvalue(self.stack.len() - 1, sigil, name) {
            return VarResolution::Upvalue(up_idx);
        }
        // Top-level `my` shared with BEGIN/CHECK/INIT/END phase blocks
        if let Some(&(pkg, sym)) = self.phase_lexicals.get(&(sigil, name.to_owned())) {
            return VarResolution::Global(pkg, sym);
        }
        // Inside `eval STRING`: resolve captured caller lexicals directly as upvalues
        if self.stack.len() == 1 {
            if let Some(pos) = self.stack[0].eval_env.iter().position(|(s, n)| *s == sigil && n == name) {
                return VarResolution::Upvalue(pos as u16);
            }
        }
        if is_sort_ab {
            let sym = self.interner.intern(name);
            return VarResolution::Global(SymId::MAIN, sym);
        }

        // Fallback: package global (classic Perl dynamic/package variables!)
        let pkg = self.cur().package;
        if (self.cur().strict_flags & 4) != 0
            && matches!(sigil, VarSigil::Scalar | VarSigil::Array | VarSigil::Hash)
            && !is_strict_vars_exempt(sigil, name)
            && !self.vars_declared.contains(&(pkg, sigil, name.to_owned()))
        {
            let sig_ch = match sigil {
                VarSigil::Scalar => "$",
                VarSigil::Array => "@",
                VarSigil::Hash => "%",
                _ => "",
            };
            let line = self.cur().current_line.max(1);
            let file = self.current_file.clone();
            let msg = format!(
                "Global symbol \"{sig_ch}{name}\" requires explicit package name (did you forget to declare \"my {sig_ch}{name}\"?) at {file} line {line}.\n"
            );
            if !self.strict_vars_errors.contains(&msg) {
                self.strict_vars_errors.push(msg);
            }
        }
        let sym = self.interner.intern(name);
        VarResolution::Global(pkg, sym)
    }

    fn resolve_upvalue(&mut self, fn_idx: usize, sigil: VarSigil, name: &str) -> Option<u16> {
        if fn_idx == 0 {
            return None;
        }
        let parent_idx = fn_idx - 1;
        if let Some((val_alias, _, _, _)) = self.stack[parent_idx].lookup_closure_state(sigil, name) {
            let val_alias = val_alias.to_owned();
            if let Some(parent_up) = self.resolve_upvalue(parent_idx, sigil, &val_alias) {
                return Some(self.add_upvalue(fn_idx, UpvalDesc {
                    is_local: false,
                    index: parent_up,
                    is_cell: true,
                }));
            }
        }
        if let Some(loc) = self.stack[parent_idx].lookup_local(sigil, name).cloned() {
            return Some(self.add_upvalue(fn_idx, UpvalDesc {
                is_local: true,
                index: loc.reg,
                is_cell: loc.is_cell,
            }));
        }
        if parent_idx == 0 {
            if let Some(pos) = self.stack[0].eval_env.iter().position(|(s, n)| *s == sigil && n == name) {
                return Some(self.add_upvalue(fn_idx, UpvalDesc {
                    is_local: false,
                    index: pos as u16,
                    is_cell: true,
                }));
            }
        }
        if let Some(parent_up) = self.resolve_upvalue(parent_idx, sigil, name) {
            return Some(self.add_upvalue(fn_idx, UpvalDesc {
                is_local: false,
                index: parent_up,
                is_cell: true,
            }));
        }
        None
    }

    fn add_upvalue(&mut self, fn_idx: usize, desc: UpvalDesc) -> u16 {
        let upvals = &mut self.stack[fn_idx].sub.upvalues;
        for (i, existing) in upvals.iter().enumerate() {
            if *existing == desc {
                return i as u16;
            }
        }
        let idx = upvals.len() as u16;
        upvals.push(desc);
        idx
    }

    fn split_qualified(&mut self, name: &str) -> (SymId, SymId) {
        if let Some(rest) = name.strip_prefix("::") {
            let short = self.interner.intern(rest);
            return (SymId::MAIN, short);
        }
        if let Some(pos) = name.rfind("::") {
            let pkg_str = &name[..pos];
            let short_str = &name[pos + 2..];
            let pkg = self.interner.intern(pkg_str);
            let short = self.interner.intern(short_str);
            (pkg, short)
        } else {
            let pkg = self.cur().package;
            let short = self.interner.intern(name);
            (pkg, short)
        }
    }

    fn push_begin_with_hints(&mut self, fid: u32) {
        let bidx = self.begin_ids.len();
        self.begin_ids.push(fid);
        let cur_sub_id = self.cur().sub.id;
        let cur_pc = self.cur().sub.ops.len();
        self.begin_pcs.push((cur_sub_id, cur_pc));
        self.hint_events.push(crate::bytecode::CompileHintEvent::RunBegin(bidx));
        let slot = self.next_hint_slot;
        self.next_hint_slot += 1;
        self.hint_events.push(crate::bytecode::CompileHintEvent::Snapshot(slot));
        self.active_hint_slot = slot;
        let pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.hint_ranges.push((pc, slot));
    }

    fn push_scope(&mut self) {
        self.hint_events.push(crate::bytecode::CompileHintEvent::PushScope);
        self.hint_scope_stack.push(self.active_hint_slot);
        self.cur().scope_depth += 1;
        let st = ScopeState {
            depth: self.cur().scope_depth,
            has_local_mark: false,
            has_try: false,
            saved_pkg: self.cur().package,
            saved_bytes: self.cur().bytes_mode,
            saved_integer: self.cur().integer_mode,
            saved_bitwise: self.cur().bitwise_mode,
            saved_current_sub: self.cur().current_sub_mode,
            saved_utf8: self.cur().utf8_mode,
            saved_uses_warnings: self.cur().uses_warnings,
            saved_warnings_mask: self.cur().warnings_mask,
            saved_strict: self.cur().strict_flags,
            saved_strict_explicit: self.cur().strict_explicit,
            saved_mro_c3: self.cur().mro_c3,
        };
        self.cur().scope_stack.push(st);
    }

    fn pop_scope(&mut self, line: u32) {
        self.pop_scope_with_deferred(line, None);
    }

    fn pop_scope_with_deferred(&mut self, line: u32, deferred_name: Option<&str>) {
        let depth = self.cur().scope_depth;
        let mut to_clear = Vec::new();
        let mut deferred_reg: Option<Reg> = None;
        while let Some(last) = self.cur().locals.last() {
            if last.depth == depth {
                let loc = self.cur().locals.pop().unwrap();
                if deferred_reg.is_none()
                    && loc.sigil == VarSigil::Scalar
                    && deferred_name == Some(loc.name.as_str())
                {
                    deferred_reg = Some(loc.reg);
                } else {
                    to_clear.push(loc.reg);
                }
            } else {
                break;
            }
        }
        if to_clear.is_empty() {
            if let Some(dreg) = deferred_reg.take() {
                to_clear.push(dreg);
            }
        }
        while let Some(last) = self.cur().our_vars.last() {
            if last.3 == depth {
                self.cur().our_vars.pop();
            } else {
                break;
            }
        }
        while let Some(last) = self.cur().state_vars.last() {
            if last.4 == depth {
                self.cur().state_vars.pop();
            } else {
                break;
            }
        }
        while let Some(last) = self.cur().closure_state_vars.last() {
            if last.4 == depth {
                self.cur().closure_state_vars.pop();
            } else {
                break;
            }
        }
        if !to_clear.is_empty() {
            if to_clear.len() >= 2 && to_clear.windows(2).all(|w| w[0] == w[1] + 1) {
                let start = *to_clear.last().unwrap();
                self.cur().sub.emit(
                    Op::ClearRegs {
                        start,
                        count: to_clear.len() as u16,
                    },
                    line,
                );
            } else {
                for r in to_clear {
                    self.cur().sub.emit(Op::ClearReg { reg: r }, line);
                }
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
        }
        if let Some(st) = self.cur().scope_stack.pop() {
            self.hint_events.push(crate::bytecode::CompileHintEvent::PopScope);
            if let Some(prev_slot) = self.hint_scope_stack.pop() {
                self.active_hint_slot = prev_slot;
                let pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.hint_ranges.push((pc, prev_slot));
            }
            if st.has_try {
                self.cur().sub.emit(Op::PopTry, line);
            }
            if st.has_local_mark {
                self.cur().sub.emit(Op::PopLocalMark, line);
            }
            if self.cur().package != st.saved_pkg {
                self.cur().package = st.saved_pkg;
                self.cur().sub.emit(Op::SetPackage { pkg: st.saved_pkg }, line);
            }
            if self.cur().uses_warnings != st.saved_uses_warnings
                || self.cur().warnings_mask != st.saved_warnings_mask
            {
                self.cur().uses_warnings = st.saved_uses_warnings;
                self.cur().warnings_mask = st.saved_warnings_mask;
                let mask = if st.saved_uses_warnings {
                    st.saved_warnings_mask
                } else {
                    st.saved_warnings_mask & warn_flags::SPECIAL_BITS
                };
                self.cur().sub.emit(Op::SetWarnings { mask }, line);
            }
            self.cur().bytes_mode = st.saved_bytes;
            self.cur().integer_mode = st.saved_integer;
            self.cur().bitwise_mode = st.saved_bitwise;
            self.cur().current_sub_mode = st.saved_current_sub;
            self.cur().utf8_mode = st.saved_utf8;
            self.cur().strict_flags = st.saved_strict;
            self.cur().strict_explicit = st.saved_strict_explicit;
            self.cur().mro_c3 = st.saved_mro_c3;
        }
        if let Some(dreg) = deferred_reg {
            self.cur().sub.emit(Op::ClearReg { reg: dreg }, line);
            self.cur().sub.emit(Op::DrainDestroys, line);
        }
        self.cur().scope_depth -= 1;
    }

    fn emit_scope_clears_down_to(&mut self, target_depth: u32, line: u32) {
        let regs: Vec<Reg> = self
            .cur()
            .locals
            .iter()
            .rev()
            .take_while(|l| l.depth > target_depth)
            .map(|l| l.reg)
            .collect();
        if !regs.is_empty() {
            for r in regs {
                self.cur().sub.emit(Op::ClearReg { reg: r }, line);
            }
            self.cur().sub.emit(Op::DrainDestroys, line);
        }
        let scopes: Vec<ScopeState> = self
            .cur()
            .scope_stack
            .iter()
            .rev()
            .take_while(|s| s.depth > target_depth)
            .cloned()
            .collect();
        let cur_pkg = self.cur().package;
        let cur_uw = self.cur().uses_warnings;
        let cur_wm = self.cur().warnings_mask;
        for st in &scopes {
            if st.has_try {
                self.cur().sub.emit(Op::PopTry, line);
            }
            if st.has_local_mark {
                self.cur().sub.emit(Op::PopLocalMark, line);
            }
        }
        if let Some(outer) = scopes.last() {
            if cur_pkg != outer.saved_pkg {
                self.cur().sub.emit(Op::SetPackage { pkg: outer.saved_pkg }, line);
            }
            if cur_uw != outer.saved_uses_warnings || cur_wm != outer.saved_warnings_mask {
                let mask = if outer.saved_uses_warnings {
                    outer.saved_warnings_mask
                } else {
                    warn_flags::NONE
                };
                self.cur().sub.emit(Op::SetWarnings { mask }, line);
            }
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_block_stmts(
        &mut self,
        stmts: &[Stmt],
        ctx: Context,
        dst: Reg,
        new_scope: bool,
    ) -> Result<(), String> {
        self.compile_block_stmts_inner(stmts, ctx, dst, new_scope, None, new_scope)
    }

    fn compile_block_stmts_inner(
        &mut self,
        stmts: &[Stmt],
        ctx: Context,
        dst: Reg,
        new_scope: bool,
        deferred_last_my: Option<&str>,
        localize_match: bool,
    ) -> Result<(), String> {
        let saved_bytes = self.cur().bytes_mode;
        let saved_integer = self.cur().integer_mode;
        let saved_bitwise = self.cur().bitwise_mode;
        let saved_current_sub = self.cur().current_sub_mode;
        let saved_block_phase_refs = if new_scope && self.stack.len() == 1 {
            let refs = if stmts_have_phase_block(stmts) {
                collect_phase_refs_in_stmts(stmts)
            } else {
                FxHashSet::default()
            };
            Some(std::mem::replace(&mut self.cur().block_phase_my_refs, refs))
        } else {
            None
        };
        if new_scope {
            self.push_scope();
            if stmts_contain_local_in_scope(stmts)
                || (localize_match
                    && !matches!(
                        stmts,
                        [Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Return(_),
                                ..
                            }),
                            ..
                        }]
                    )
                    && stmts_contain_regex_in_scope(stmts))
            {
                let line = stmts.first().map(|s| s.line).unwrap_or(0);
                self.cur().sub.emit(Op::PushLocalMark, line);
                if let Some(top) = self.cur().scope_stack.last_mut() {
                    top.has_local_mark = true;
                }
            }
        }
        let start_ops = self.cur().sub.ops.len();
        if stmts.is_empty() {
            self.cur().sub.emit(Op::LoadUndef { dst }, 0);
        } else {
            let last_rt = stmts.iter().rposition(|s| {
                !matches!(s.kind, StmtKind::PhaseBlock { .. } | StmtKind::SubDef { .. } | StmtKind::SubDecl { .. } | StmtKind::Empty)
            });
            if last_rt.is_none() {
                self.cur().sub.emit(Op::LoadUndef { dst }, 0);
            }
            // Hoist any `format NAME =` inside this block before runtime statements once
            // its referenced lexicals are declared (Perl 5 compiles formats at compile time
            // and binds them to enclosing lexicals even if `write` precedes `format`).
            let has_inner_formats = self.stack.len() > 1
                && stmts.iter().any(|s| matches!(s.kind, StmtKind::FormatDef { .. }));
            let mut hoisted_fmt_indices: Vec<usize> = Vec::new();
            let mut compiled_fmts: Vec<bool> = if has_inner_formats {
                for (fi, st) in stmts.iter().enumerate() {
                    if matches!(st.kind, StmtKind::FormatDef { .. }) {
                        hoisted_fmt_indices.push(fi);
                    }
                }
                vec![false; stmts.len()]
            } else {
                Vec::new()
            };
            let mut skip_next = false;
            for (i, stmt) in stmts.iter().enumerate() {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if has_inner_formats {
                    if compiled_fmts[i] {
                        continue;
                    }
                    let is_decl_stmt = matches!(
                        &stmt.kind,
                        StmtKind::Expr(Expr { kind: ExprKind::Decl { .. }, .. })
                            | StmtKind::Empty
                            | StmtKind::Package { .. }
                            | StmtKind::Use { .. }
                            | StmtKind::SubDecl { .. }
                            | StmtKind::SubDef { .. }
                            | StmtKind::PhaseBlock { .. }
                            | StmtKind::FormatDef { .. }
                    ) || matches!(
                        &stmt.kind,
                        StmtKind::Expr(Expr {
                            kind: ExprKind::Binary { op: BinOp::Assign, lhs, .. },
                            ..
                        }) if matches!(lhs.kind, ExprKind::Decl { .. })
                    );
                    if !is_decl_stmt {
                        for &fi in &hoisted_fmt_indices {
                            if fi > i && !compiled_fmts[fi] {
                                // Only hoist if no later decl between i and fi introduces a lexical used by the format
                                let later_decl = stmts[i..fi].iter().any(|s| {
                                    matches!(
                                        &s.kind,
                                        StmtKind::Expr(Expr { kind: ExprKind::Decl { .. }, .. })
                                    ) || matches!(
                                        &s.kind,
                                        StmtKind::Expr(Expr {
                                            kind: ExprKind::Binary { op: BinOp::Assign, lhs, .. },
                                            ..
                                        }) if matches!(lhs.kind, ExprKind::Decl { .. })
                                    )
                                });
                                if !later_decl {
                                    self.compile_stmt(&stmts[fi], Context::Void, dst)?;
                                    compiled_fmts[fi] = true;
                                }
                            }
                        }
                    }
                }
                // Fuse `use Mod 0.9 qw(fred);` where parser split `0.9` into `Use.args` and `qw(fred)` into next stmt on same line!
                if let StmtKind::Use { negated: false, module, version: None, args: Some(ver_expr) } = &stmt.kind {
                    if !module.is_empty() && extract_use_module_version_arg(ver_expr).is_some() {
                        if let Some(next_stmt) = stmts.get(i + 1) {
                            if next_stmt.line == stmt.line {
                                if let StmtKind::Expr(import_expr) = &next_stmt.kind {
                                    if matches!(
                                        import_expr.kind,
                                        ExprKind::Qw(_)
                                            | ExprKind::List(_)
                                            | ExprKind::Str(_)
                                            | ExprKind::Binary { op: BinOp::Comma, .. }
                                    ) {
                                        self.compile_use_stmt_with_mod_ver(
                                            false,
                                            module,
                                            None,
                                            Some(ver_expr),
                                            Some(import_expr),
                                            stmt.line,
                                        )?;
                                        skip_next = true;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                let is_last = Some(i) == last_rt;
                let sctx = if is_last { ctx } else { Context::Void };
                self.compile_stmt(stmt, sctx, dst)?;
                if has_inner_formats && matches!(stmt.kind, StmtKind::FormatDef { .. }) {
                    compiled_fmts[i] = true;
                }
            }
        }
        if new_scope {
            if ctx == Context::Void && ops_may_leave_heap_in_reg(&self.cur().sub.ops[start_ops..], dst) {
                let line = stmts.last().map(|s| s.line).unwrap_or(0);
                self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
            }
            let line = stmts.last().map(|s| s.line).unwrap_or(0);
            self.pop_scope_with_deferred(line, deferred_last_my);
            if let Some(prev_refs) = saved_block_phase_refs {
                self.cur().block_phase_my_refs = prev_refs;
            }
        } else {
            self.cur().bytes_mode = saved_bytes;
            self.cur().integer_mode = saved_integer;
            self.cur().bitwise_mode = saved_bitwise;
            self.cur().current_sub_mode = saved_current_sub;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn register_use_imports(&mut self, module: &str, args: Option<&Expr>) {
        // Pragmas that do not export subroutines must not pollute `known_bareword_subs`
        // (e.g. `use warnings FATAL => io;` must treat `io` as a string, not `&main::io`).
        if matches!(
            module,
            "warnings"
                | "strict"
                | "feature"
                | "bytes"
                | "integer"
                | "utf8"
                | "locale"
                | "mro"
                | "vars"
                | "overload"
                | "parent"
                | "base"
                | "lib"
                | "re"
                | "sort"
                | "open"
                | "encoding"
                | "charnames"
                | "diagnostics"
                | "sigtrap"
                | "less"
                | "filetest"
                | "deprecate"
                | "experimental"
                | "fields"
                | "attributes"
                | "vmsish"
                | "blib"
                | "subs"
        ) {
            if module == "subs" {
                let pkg = self.cur().package;
                if let Some(arg_expr) = args {
                    let mut req = Vec::new();
                    extract_pragma_strings(arg_expr, &mut req);
                    for raw in req {
                        let short = raw.strip_prefix('&').unwrap_or(&raw);
                        if !short.is_empty() && !short.starts_with(':') {
                            self.known_bareword_subs.entry(pkg).or_default().insert(short.to_owned());
                        }
                    }
                }
            }
            return;
        }
        let pkg = self.cur().package;
        if module == "constant" {
            fn is_scalar_const_rhs(e: &Expr) -> bool {
                match &e.kind {
                    ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef => true,
                    ExprKind::Unary {
                        op: UnOp::Ref | UnOp::Neg | UnOp::Pos | UnOp::Not | UnOp::BitNot,
                        operand,
                    } => is_scalar_const_rhs(operand),
                    _ => false,
                }
            }
            if let Some(arg_expr) = args {
                match &arg_expr.kind {
                    ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
                        let single_pair = matches!(lhs.kind, ExprKind::Str(_) | ExprKind::Bareword(_));
                        let mut cur = arg_expr;
                        while let ExprKind::Binary { op: BinOp::Comma, lhs, .. } = &cur.kind {
                            cur = lhs;
                        }
                        if let ExprKind::Str(cname) | ExprKind::Bareword(cname) = &cur.kind {
                            self.known_bareword_subs.entry(pkg).or_default().insert(cname.clone());
                            let sym = self.interner.intern(cname);
                            self.sub_protos.insert((pkg, sym), String::new());
                            self.pragma_const_subs.insert((pkg, sym));
                            if single_pair && is_scalar_const_rhs(rhs) {
                                self.scalar_const_subs.insert((pkg, sym));
                            } else {
                                self.scalar_const_subs.remove(&(pkg, sym));
                            }
                        }
                    }
                    ExprKind::HashRef(items) => {
                        for pair in items.chunks(2) {
                            if let Some(Expr { kind: ExprKind::Str(cname) | ExprKind::Bareword(cname), .. }) = pair.first() {
                                self.known_bareword_subs.entry(pkg).or_default().insert(cname.clone());
                                let sym = self.interner.intern(cname);
                                self.sub_protos.insert((pkg, sym), String::new());
                                self.pragma_const_subs.insert((pkg, sym));
                                if pair.get(1).is_some_and(is_scalar_const_rhs) {
                                    self.scalar_const_subs.insert((pkg, sym));
                                } else {
                                    self.scalar_const_subs.remove(&(pkg, sym));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            return;
        }
        let default_consts: &str = match module {
            "Fcntl" => "O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND O_NONBLOCK F_DUPFD F_GETFL F_SETFL SEEK_SET SEEK_CUR SEEK_END LOCK_SH LOCK_EX LOCK_NB LOCK_UN",
            "Socket" => "AF_INET AF_UNIX PF_INET PF_UNIX SOCK_STREAM SOCK_DGRAM SOL_SOCKET SO_REUSEADDR SOMAXCONN SHUT_RD SHUT_WR SHUT_RDWR INADDR_ANY INADDR_LOOPBACK INADDR_NONE",
            "POSIX" => "WNOHANG WUNTRACED O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND O_NONBLOCK F_DUPFD F_GETFL F_SETFL SEEK_SET SEEK_CUR SEEK_END SIGINT SIGTERM SIGHUP SIGPIPE SIGALRM SIGCHLD SIGUSR1 SIGUSR2 SIGKILL ENOENT EINTR ECHILD EACCES EEXIST EINVAL EPIPE EAGAIN LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES LC_MONETARY LC_NUMERIC LC_TIME CHAR_MAX DBL_DIG DBL_MAX DBL_MIN FLT_DIG FLT_MAX FLT_MIN INT_MAX INT_MIN LONG_MAX LONG_MIN UINT_MAX ULONG_MAX EXIT_SUCCESS EXIT_FAILURE STDIN_FILENO STDOUT_FILENO STDERR_FILENO",
            _ => "",
        };
        let default_subs: &str = match module {
            "Socket" => "inet_aton inet_ntoa pack_sockaddr_in unpack_sockaddr_in sockaddr_in pack_sockaddr_un unpack_sockaddr_un sockaddr_un getprotobyname",
            "POSIX" => "floor ceil WIFEXITED WEXITSTATUS WIFSIGNALED WTERMSIG WIFSTOPPED WSTOPSIG setlocale localeconv strftime mktime strtod strtol strtoul frexp ldexp modf pow fabs fmod acos asin atan cosh sinh tanh log10 uname getcwd isatty ttyname dup dup2 lseek access tzset tzname",
            "List::Util" => "min max minstr maxstr sum sum0 first any all none uniq uniqnum shuffle reduce",
            "Scalar::Util" => "blessed reftype refaddr weaken isweak unweaken looks_like_number dualvar",
            "Time::HiRes" => "time gettimeofday tv_interval sleep usleep",
            "Symbol" => "gensym ungensym qualify qualify_to_ref",
            "JSON" | "JSON::PP" | "JSON::XS" => "encode_json decode_json",
            "threads" => "async",
            "threads::shared" => "share shared_clone is_shared cond_wait cond_timedwait cond_signal cond_broadcast lock",
            "File::Spec::Functions" => "catfile catdir curdir updir rootdir devnull splitpath catpath splitdir canonpath rel2abs abs2rel file_name_is_absolute no_upwards path",
            _ => "",
        };

        let mut req = Vec::new();
        if let Some(arg_expr) = args {
            extract_pragma_strings(arg_expr, &mut req);
        }
        let use_defaults = args.is_none() || req.iter().any(|s| s.starts_with(':'));
        if use_defaults {
            for c in default_consts.split_ascii_whitespace() {
                self.known_bareword_subs.entry(pkg).or_default().insert(c.to_owned());
                let sym = self.interner.intern(c);
                self.sub_protos.insert((pkg, sym), String::new());
            }
            if module != "Scalar::Util" && module != "List::Util" && module != "Time::HiRes" {
                for s in default_subs.split_ascii_whitespace() {
                    self.known_bareword_subs.entry(pkg).or_default().insert(s.to_owned());
                }
            }
        }
        for raw in req {
            let short = raw.strip_prefix('&').unwrap_or(&raw);
            if short.is_empty() {
                continue;
            }
            if module == "POSIX" {
                let tag_key = short.strip_prefix(':').unwrap_or(short);
                let tag_items: &str = match tag_key {
                    "sys_wait_h" => "WNOHANG WUNTRACED WIFEXITED WEXITSTATUS WIFSIGNALED WTERMSIG WIFSTOPPED WSTOPSIG",
                    "signal_h" => "SIGINT SIGTERM SIGHUP SIGPIPE SIGALRM SIGCHLD SIGUSR1 SIGUSR2 SIGKILL",
                    "errno_h" => "ENOENT EINTR ECHILD EACCES EEXIST EINVAL EPIPE EAGAIN",
                    "fcntl_h" => "O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND O_NONBLOCK F_DUPFD F_GETFL F_SETFL SEEK_SET SEEK_CUR SEEK_END",
                    "locale_h" => "LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES LC_MONETARY LC_NUMERIC LC_TIME localeconv setlocale",
                    _ => "",
                };
                if !tag_items.is_empty() {
                    for ti in tag_items.split_ascii_whitespace() {
                        self.known_bareword_subs.entry(pkg).or_default().insert(ti.to_owned());
                        if default_consts.split_ascii_whitespace().any(|c| c == ti) {
                            let sym = self.interner.intern(ti);
                            self.sub_protos.insert((pkg, sym), String::new());
                        }
                    }
                    continue;
                }
            }
            if short.starts_with(':') {
                continue;
            }
            self.known_bareword_subs.entry(pkg).or_default().insert(short.to_owned());
            if default_consts.split_ascii_whitespace().any(|c| c == short) {
                let sym = self.interner.intern(short);
                self.sub_protos.insert((pkg, sym), String::new());
            }
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_stmt(&mut self, stmt: &Stmt, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = stmt.line;
        if line != 0 {
            self.cur().current_line = line;
        }
        match &stmt.kind {
            StmtKind::Empty => Ok(()),
            StmtKind::SetFile(fname) => {
                self.current_file = fname.clone();
                let pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.file_ranges.push((pc, fname.clone()));
                Ok(())
            }
            StmtKind::Expr(e) => self.compile_expr(e, ctx, dst),
            StmtKind::Block(stmts) => {
                // In Perl 5, a bare block `{ ... }` is a single-iteration loop supporting last/next/redo.
                let depth = self.cur().scope_depth;
                let redo_target = self.cur().sub.ops.len() as u32;
                self.cur().loops.push(LoopCtx {
                    label: None,
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                let deferred_name = if ctx == Context::Void {
                    match stmts.last().map(|s| &s.kind) {
                        Some(StmtKind::Expr(Expr {
                            kind: ExprKind::Binary { op: BinOp::Assign, lhs, .. },
                            ..
                        })) => match &lhs.kind {
                            ExprKind::Decl { kind: DeclKind::My, target } => match &target.kind {
                                ExprKind::Var { sigil: VarSigil::Scalar, name } => Some(name.as_str()),
                                _ => None,
                            },
                            _ => None,
                        },
                        _ => None,
                    }
                } else {
                    None
                };
                self.compile_block_stmts_inner(stmts, ctx, dst, true, deferred_name, true)?;
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, end);
                Ok(())
            }
            StmtKind::BlockContinue { body, continue_block } => {
                let depth = self.cur().scope_depth;
                let redo_target = self.cur().sub.ops.len() as u32;
                self.cur().loops.push(LoopCtx {
                    label: None,
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                self.compile_block_stmts(body, ctx, dst, true)?;
                let cont_target = self.cur().sub.ops.len() as u32;
                let cdst = self.cur().alloc_reg();
                self.compile_block_stmts(continue_block, Context::Void, cdst, true)?;
                self.cur().free_to(cdst);
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, cont_target);
                Ok(())
            }
            StmtKind::Labeled { label, stmt: inner } => {
                if let StmtKind::BlockContinue { body, continue_block } = &inner.kind {
                    let depth = self.cur().scope_depth;
                    let redo_target = self.cur().sub.ops.len() as u32;
                    let cur_pkg = self.cur().package;
                    self.cur().labels.insert(label.clone(), redo_target);
                    self.cur().label_depths.insert(label.clone(), depth);
                    self.cur().sub.emit(Op::SetPackage { pkg: cur_pkg }, line);
                    let label_sym = self.interner.intern(label);
                    self.cur().loops.push(LoopCtx {
                        label: Some(label.clone()),
                        scope_depth: depth,
                        break_jumps: Vec::new(),
                        next_jumps: Vec::new(),
                        redo_target,
                    });
                    self.compile_block_stmts(body, ctx, dst, true)?;
                    let cont_target = self.cur().sub.ops.len() as u32;
                    let cdst = self.cur().alloc_reg();
                    self.compile_block_stmts(continue_block, Context::Void, cdst, true)?;
                    self.cur().free_to(cdst);
                    let end = self.cur().sub.ops.len() as u32;
                    let lctx = self.cur().loops.pop().unwrap();
                    self.finish_loop(lctx, end, cont_target);
                    self.cur().sub.loop_table.push(crate::bytecode::LoopEntry {
                        label: label_sym,
                        start_ip: redo_target,
                        end_ip: end,
                        break_ip: end,
                        next_ip: cont_target,
                        redo_ip: redo_target,
                    });
                    return Ok(());
                }
                // Labeled block supports both local and dynamic non-local `last/next/redo LABEL`
                let depth = self.cur().scope_depth;
                let redo_target = self.cur().sub.ops.len() as u32;
                let cur_pkg = self.cur().package;
                self.cur().labels.insert(label.clone(), redo_target);
                self.cur().label_depths.insert(label.clone(), depth);
                self.cur().sub.emit(Op::SetPackage { pkg: cur_pkg }, line);
                let label_sym = self.interner.intern(label);
                self.cur().loops.push(LoopCtx {
                    label: Some(label.clone()),
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                self.compile_stmt(inner, ctx, dst)?;
                let lctx = self.cur().loops.pop().unwrap();
                let end = self.cur().sub.ops.len() as u32;
                for j in lctx.break_jumps {
                    self.cur().sub.patch_jump(j, end);
                }
                for j in lctx.next_jumps {
                    self.cur().sub.patch_jump(j, end);
                }
                self.cur().sub.loop_table.push(crate::bytecode::LoopEntry {
                    label: label_sym,
                    start_ip: redo_target,
                    end_ip: end,
                    break_ip: end,
                    next_ip: end,
                    redo_ip: redo_target,
                });
                Ok(())
            }
            StmtKind::If {
                cond,
                then_block,
                elsifs,
                else_block,
            } => self.compile_if(cond, then_block, elsifs, else_block.as_deref(), false, ctx, dst, line),
            StmtKind::Unless {
                cond,
                then_block,
                elsifs,
                else_block,
            } => self.compile_if(cond, then_block, elsifs, else_block.as_deref(), true, ctx, dst, line),
            StmtKind::While {
                cond,
                body,
                continue_block,
                negated,
                label,
            } => {
                let wrap_match = stmts_contain_regex_in_scope(body)
                    || expr_contains_regex(cond)
                    || continue_block.as_deref().is_some_and(stmts_contain_regex_in_scope);
                if wrap_match {
                    self.cur().sub.emit(Op::PushLocalMark, line);
                }
                self.compile_while(cond, body, continue_block.as_deref(), *negated, label.clone(), ctx, dst, line)?;
                if wrap_match {
                    self.cur().sub.emit(Op::PopLocalMark, line);
                }
                Ok(())
            }
            StmtKind::CFor {
                init,
                cond,
                step,
                body,
                continue_block,
                label,
            } => {
                let wrap_match = stmts_contain_regex_in_scope(body)
                    || init.as_deref().is_some_and(expr_contains_regex)
                    || cond.as_deref().is_some_and(expr_contains_regex)
                    || step.as_deref().is_some_and(expr_contains_regex)
                    || continue_block.as_deref().is_some_and(stmts_contain_regex_in_scope);
                if wrap_match {
                    self.cur().sub.emit(Op::PushLocalMark, line);
                }
                self.compile_c_for(
                    init.as_deref(),
                    cond.as_deref(),
                    step.as_deref(),
                    body,
                    continue_block.as_deref(),
                    label.clone(),
                    ctx,
                    dst,
                    line,
                )?;
                if wrap_match {
                    self.cur().sub.emit(Op::PopLocalMark, line);
                }
                Ok(())
            }
            StmtKind::Foreach {
                var,
                decl,
                list,
                body,
                continue_block,
                label,
            } => {
                let wrap_match = stmts_contain_regex_in_scope(body)
                    || expr_contains_regex(list)
                    || continue_block.as_deref().is_some_and(stmts_contain_regex_in_scope);
                if wrap_match {
                    self.cur().sub.emit(Op::PushLocalMark, line);
                }
                self.compile_foreach(
                    var.as_deref(),
                    *decl,
                    list.as_ref(),
                    body,
                    continue_block.as_deref(),
                    label.clone(),
                    line,
                )?;
                if wrap_match {
                    self.cur().sub.emit(Op::PopLocalMark, line);
                }
                if ctx != Context::Void {
                    let eidx = self.cur().sub.add_const_str(String::new());
                    self.cur().sub.emit(Op::LoadStr { dst, idx: eidx }, line);
                }
                Ok(())
            }
            StmtKind::Modifier { stmt: inner, kind, expr } => {
                match kind {
                    ModifierKind::If => {
                        if is_const_false_cond(expr) && stmt_has_top_my_decl(inner) {
                            return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
                        }
                        let c = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, c)?;
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: c }, line);
                        }
                        let jmp = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                        let pre_locals = self.cur().locals.len();
                        self.compile_stmt(inner, ctx, dst)?;
                        if self.cur().locals.len() == pre_locals {
                            self.cur().free_to(c);
                        }
                        let end = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(jmp, end);
                    }
                    ModifierKind::Unless => {
                        if is_const_true_cond(expr) && stmt_has_top_my_decl(inner) {
                            return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
                        }
                        let c = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, c)?;
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: c }, line);
                        }
                        let jmp = self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: 0 }, line);
                        let pre_locals = self.cur().locals.len();
                        self.compile_stmt(inner, ctx, dst)?;
                        if self.cur().locals.len() == pre_locals {
                            self.cur().free_to(c);
                        }
                        let end = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(jmp, end);
                    }
                    ModifierKind::While => {
                        let is_do = matches!(
                            inner.as_ref(),
                            Stmt { kind: StmtKind::Expr(Expr { kind: ExprKind::DoBlock(_), .. }), .. }
                        );
                        if is_do {
                            let start = self.cur().sub.ops.len() as u32;
                            self.compile_stmt(inner, Context::Void, dst)?;
                            let c = self.cur().alloc_reg();
                            self.compile_while_cond(expr, c, line)?;
                            self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: start }, line);
                            self.cur().free_to(c);
                        } else {
                            let start = self.cur().sub.ops.len() as u32;
                            let c = self.cur().alloc_reg();
                            self.compile_while_cond(expr, c, line)?;
                            let jmp = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                            self.cur().free_to(c);
                            self.compile_stmt(inner, Context::Void, dst)?;
                            self.cur().sub.emit(Op::Jump { target: start }, line);
                            let end = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(jmp, end);
                        }
                    }
                    ModifierKind::Until => {
                        let is_do = matches!(
                            inner.as_ref(),
                            Stmt { kind: StmtKind::Expr(Expr { kind: ExprKind::DoBlock(_), .. }), .. }
                        );
                        if is_do {
                            // Perl 5 constant-folding probe for `do { ... } until CONST` (e.g., overloaded bool constant `[perl #72406]`)
                            let is_const_bareword = match &expr.kind {
                                ExprKind::Bareword(w) => {
                                    let pkg = self.cur().package;
                                    let sym = self.interner.intern(w);
                                    self.pragma_const_subs.contains(&(pkg, sym))
                                }
                                ExprKind::Call { callee, args, filehandle: None } if args.is_empty() => {
                                    if let ExprKind::Bareword(w) = &callee.kind {
                                        let pkg = self.cur().package;
                                        let sym = self.interner.intern(w);
                                        self.pragma_const_subs.contains(&(pkg, sym))
                                    } else {
                                        false
                                    }
                                }
                                _ => false,
                            };
                            if is_const_bareword {
                                let probe_r = self.cur().alloc_reg();
                                let try_op = self.cur().sub.emit(
                                    Op::PushTry {
                                        catch_target: 0,
                                        dst: probe_r,
                                    },
                                    line,
                                );
                                self.compile_expr(expr, Context::Scalar, probe_r)?;
                                let _j = self.cur().sub.emit(Op::JumpIfFalse { cond: probe_r, target: 0 }, line);
                                let next_pc = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(_j, next_pc);
                                self.cur().sub.emit(Op::PopTry, line);
                                let after_probe = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(try_op, after_probe);
                                self.cur().free_to(probe_r);
                            }
                            let start = self.cur().sub.ops.len() as u32;
                            self.compile_stmt(inner, Context::Void, dst)?;
                            let c = self.cur().alloc_reg();
                            self.compile_while_cond(expr, c, line)?;
                            self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: start }, line);
                            self.cur().free_to(c);
                        } else {
                            let start = self.cur().sub.ops.len() as u32;
                            let c = self.cur().alloc_reg();
                            self.compile_while_cond(expr, c, line)?;
                            let jmp = self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: 0 }, line);
                            self.cur().free_to(c);
                            self.compile_stmt(inner, Context::Void, dst)?;
                            self.cur().sub.emit(Op::Jump { target: start }, line);
                            let end = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(jmp, end);
                        }
                    }
                    ModifierKind::For => {
                        let body = vec![*inner.clone()];
                        self.compile_foreach(None, None, expr, &body, None, None, line)?;
                    }
                    ModifierKind::When => {
                        let when_stmt = Stmt {
                            kind: StmtKind::When {
                                cond: expr.clone(),
                                body: vec![*inner.clone()],
                            },
                            line,
                        };
                        self.compile_stmt_cold(&when_stmt, ctx, dst)?;
                    }
                }
                Ok(())
            }
            StmtKind::Given { .. }
            | StmtKind::TryCatch { .. }
            | StmtKind::When { .. }
            | StmtKind::Default { .. }
            | StmtKind::Break
            | StmtKind::ContinueWhen
            | StmtKind::FormatDef { .. } => self.compile_stmt_cold(stmt, ctx, dst),
            StmtKind::SubDecl { name, proto } => {
                let (pkg, short) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
                let mut recorded_proto: Option<String> = None;
                if let Some(ref p) = proto {
                    let (is_lv, clean_p_opt) = if p == "\x01lvalue" {
                        (true, None)
                    } else if let Some(rest) = p.strip_prefix("\x01lvalue:") {
                        (true, Some(rest))
                    } else {
                        (false, Some(p.as_str()))
                    };
                    if is_lv {
                        if self.defined_non_lvalue_subs.contains(&(pkg, short)) {
                            if self.cur().uses_warnings {
                                self.compile_warnings.push(self.err_at("lvalue attribute ignored after the subroutine has been defined", line));
                            }
                        } else {
                            self.lvalue_subs.insert((pkg, short));
                        }
                    }
                    if let Some(clean_p) = clean_p_opt {
                        if !is_signature_not_proto(clean_p) {
                            self.sub_protos.insert((pkg, short), clean_p.to_owned());
                            recorded_proto = Some(clean_p.to_owned());
                        }
                    }
                }
                let stub_idx = self.named_subs.len();
                self.sub_decl_protos.insert((pkg, short), (recorded_proto, stub_idx));
                self.named_subs.push((pkg, short, u32::MAX, self.begin_ids.len(), line));
                Ok(())
            }
            StmtKind::SubDef { name, proto, body } => {
                let (pkg, short) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
                if self.cur().uses_warnings {
                    self.record_sub_mention(pkg, short, line);
                }
                let (mut is_lvalue_sub, clean_proto) = match proto.as_deref() {
                    Some("\x01lvalue") => (true, None),
                    Some(p) if p.starts_with("\x01lvalue:") => {
                        let rest = &p["\x01lvalue:".len()..];
                        (true, Some(rest.to_owned()))
                    }
                    _ => (false, proto.clone()),
                };
                if self.lvalue_subs.contains(&(pkg, short)) {
                    is_lvalue_sub = true;
                } else if is_lvalue_sub {
                    self.lvalue_subs.insert((pkg, short));
                } else {
                    self.defined_non_lvalue_subs.insert((pkg, short));
                }
                let is_sig = clean_proto.as_deref().is_some_and(is_signature_not_proto);
                let prev_decl = self.sub_decl_protos.remove(&(pkg, short));
                if let Some((ref decl_proto, _)) = prev_decl {
                    let def_proto = if is_sig { None } else { clean_proto.as_ref() };
                    if decl_proto.as_ref() != def_proto
                        && (self.cur().warnings_mask & warn_flags::PROTOTYPE_OFF) == 0
                    {
                        let old_fmt = match decl_proto {
                            Some(p) => format!(" ({})", p),
                            None => ": none".to_owned(),
                        };
                        let new_fmt = match def_proto {
                            Some(p) => format!("({})", p),
                            None => "none".to_owned(),
                        };
                        self.compile_warnings.push(format!(
                            "Prototype mismatch: sub {}::{}{} vs {} at {} line {}.\n",
                            self.interner.resolve(pkg),
                            self.interner.resolve(short),
                            old_fmt,
                            new_fmt,
                            self.current_file,
                            line
                        ));
                    }
                }
                if let Some(ref p) = clean_proto {
                    if !is_sig {
                        self.sub_protos.insert((pkg, short), p.clone());
                        let full_name = format!("{}::{}", self.interner.resolve(pkg), self.interner.resolve(short));
                        self.maybe_emit_proto_warning(&full_name, p, line);
                    }
                }
                let last_kv_slice = if is_lvalue_sub {
                    body.iter()
                        .rposition(|s| {
                            !matches!(
                                s.kind,
                                StmtKind::PhaseBlock { .. }
                                    | StmtKind::SubDef { .. }
                                    | StmtKind::SubDecl { .. }
                                    | StmtKind::Empty
                            )
                        })
                        .and_then(|i| match &body[i].kind {
                            StmtKind::Expr(e) => match &e.kind {
                                ExprKind::Slice { is_kv: true, is_hash, .. } => Some(*is_hash),
                                _ => None,
                            },
                            _ => None,
                        })
                } else {
                    None
                };
                if let Some(is_h) = last_kv_slice {
                    self.lvalue_kv_slice_subs.insert((pkg, short), is_h);
                }
                let is_const = clean_proto.as_deref() == Some("")
                    && !is_lvalue_sub
                    && body.len() == 1
                    && matches!(
                        &body[0].kind,
                        StmtKind::Expr(e)
                            if matches!(e.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_))
                    );
                let cur_pkg = self.cur().package;
                let fid = self.compile_sub_body_in_pkg_lvalue(short, pkg, cur_pkg, body, false, is_lvalue_sub)?;
                self.subs[fid as usize].proto = clean_proto;
                if is_const {
                    self.subs[fid as usize].is_const_sub = true;
                }
                if !self.subs[fid as usize].upvalues.is_empty() {
                    let pidx = self.cur().sub.sub_protos.len() as u16;
                    self.cur().sub.sub_protos.push(fid);
                    let cr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::MakeClosure { dst: cr, proto_idx: pidx }, line);
                    self.cur().sub.emit(
                        Op::StoreGlobal {
                            sigil: GlobalSigil::Glob,
                            pkg,
                            name: short,
                            src: cr,
                        },
                        line,
                    );
                    self.cur().free_to(cr);
                } else if let Some((_, stub_idx)) = prev_decl {
                    if self
                        .named_subs
                        .get(stub_idx)
                        .is_some_and(|e| e.0 == pkg && e.1 == short && e.2 == u32::MAX && e.3 == self.begin_ids.len())
                    {
                        self.named_subs[stub_idx] = (pkg, short, fid, self.begin_ids.len(), line);
                    } else {
                        self.named_subs.push((pkg, short, fid, self.begin_ids.len(), line));
                    }
                } else {
                    self.named_subs.push((pkg, short, fid, self.begin_ids.len(), line));
                }
                if !name.contains("::") && self.stack.len() == 1 && self.cur().scope_depth == 0 {
                    match name.as_str() {
                        "BEGIN" => self.push_begin_with_hints(fid),
                        "UNITCHECK" => self.unitcheck_ids.push(fid),
                        "CHECK" => self.check_ids.push(fid),
                        "INIT" => self.init_ids.push(fid),
                        "END" => self.end_ids.push(fid),
                        _ => {}
                    }
                }
                Ok(())
            }
            StmtKind::PhaseBlock { phase, body } => {
                if phase == "BEGIN" {
                    self.prescan_begin_require_protos(body);
                }
                let pkg = self.cur().package;
                let sym = self.interner.intern(phase);
                let fid = self.compile_sub_body(sym, pkg, body, false)?;
                match phase.as_str() {
                    "BEGIN" => self.push_begin_with_hints(fid),
                    "UNITCHECK" => self.unitcheck_ids.push(fid),
                    "CHECK" => self.check_ids.push(fid),
                    "INIT" => self.init_ids.push(fid),
                    "END" => self.end_ids.push(fid),
                    _ => {}
                }
                Ok(())
            }
            StmtKind::Package { name, version, block } => {
                let pkg_sym = self.interner.intern(name);
                self.global_mention_order.push((pkg_sym, SymId::EMPTY));
                if let Some(ver) = version {
                    // `package Foo VER;` sets `$Foo::VERSION = VER` at BEGIN (compile) time
                    let fid = self.subs.len() as u32;
                    let begin_sym = self.interner.intern("BEGIN");
                    let ver_sym = self.interner.intern("VERSION");
                    let mut sub = CompiledSub::new(fid, begin_sym, pkg_sym, self.file);
                    let sidx = sub.const_strs.len() as u16;
                    sub.const_strs.push(ver.clone());
                    sub.emit(Op::LoadStr { dst: 0, idx: sidx }, line);
                    sub.emit(
                        Op::StoreGlobal {
                            sigil: GlobalSigil::Scalar,
                            pkg: pkg_sym,
                            name: ver_sym,
                            src: 0,
                        },
                        line,
                    );
                    sub.emit(Op::Return { src: 0, has_val: false, from_list: false }, line);
                    sub.num_regs = 1;
                    self.subs.push(sub);
                    self.push_begin_with_hints(fid);
                }
                if let Some(stmts) = block {
                    let prev_pkg = self.cur().package;
                    self.cur().package = pkg_sym;
                    self.cur().sub.emit(Op::SetPackage { pkg: pkg_sym }, line);
                    self.compile_block_stmts(stmts, ctx, dst, true)?;
                    self.cur().package = prev_pkg;
                    self.cur().sub.emit(Op::SetPackage { pkg: prev_pkg }, line);
                } else {
                    self.cur().package = pkg_sym;
                    self.cur().sub.emit(Op::SetPackage { pkg: pkg_sym }, line);
                }
                Ok(())
            }
            StmtKind::Use {
                negated,
                module,
                version,
                args,
            } => self.compile_use_stmt(*negated, module, version.as_deref(), args.as_deref(), line),
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_use_stmt(
        &mut self,
        negated: bool,
        module: &str,
        version: Option<&str>,
        args: Option<&Expr>,
        line: u32,
    ) -> Result<(), String> {
        if !negated && version.is_none() && !module.is_empty() && !is_pragma_module(module) {
            if let Some(arg_expr) = args {
                if extract_use_module_version_arg(arg_expr).is_some() {
                    return self.compile_use_stmt_with_mod_ver(
                        negated,
                        module,
                        version,
                        Some(arg_expr),
                        None,
                        line,
                    );
                }
            }
        }
        self.compile_use_stmt_with_mod_ver(negated, module, version, None, args, line)
    }

    #[cold]
    #[inline(never)]
    fn compile_use_stmt_with_mod_ver(
        &mut self,
        negated: bool,
        module: &str,
        version: Option<&str>,
        mod_ver_expr: Option<&Expr>,
        args: Option<&Expr>,
        line: u32,
    ) -> Result<(), String> {
        let negated = &negated;
        let version = version.map(|s| s.to_owned());
        let is_empty_import = matches!(
            args.map(|e| &e.kind),
            Some(ExprKind::List(items)) if items.is_empty()
        );
                if !is_empty_import {
                    match module {
                        "bytes" => {
                            self.cur().bytes_mode = !*negated;
                            if !*negated {
                                self.cur().sub.uses_bytes = true;
                            }
                        }
                        "integer" => {
                            self.cur().integer_mode = !*negated;
                        }
                        "utf8" => {
                            self.cur().utf8_mode = !*negated;
                            if !*negated {
                                self.cur().sub.uses_utf8 = true;
                            }
                        }
                        "warnings" => {
                            if let Some(arg_expr) = args {
                                let mut cats = Vec::new();
                                extract_pragma_strings(arg_expr, &mut cats);
                                let mut mask = 0u32;
                                for c in &cats {
                                    mask |= warn_flags::from_category(c);
                                }
                                if cats.is_empty() {
                                    mask = warn_flags::ALL;
                                }
                                if *negated {
                                    self.cur().warnings_mask &= !mask;
                                    if (mask & warn_flags::TAINT) != 0 {
                                        self.cur().warnings_mask |= warn_flags::TAINT_OFF;
                                    }
                                    if (mask & warn_flags::MISC) != 0 {
                                        self.cur().warnings_mask |= warn_flags::MISC_OFF;
                                    }
                                    if (mask & warn_flags::REDEFINE) != 0 {
                                        self.cur().warnings_mask |= warn_flags::REDEFINE_OFF;
                                    }
                                    if (mask & warn_flags::PROTOTYPE) != 0 {
                                        self.cur().warnings_mask |= warn_flags::PROTOTYPE_OFF;
                                    }
                                    if (mask & warn_flags::CONST_ATTR_OFF) != 0 {
                                        self.cur().warnings_mask |= warn_flags::CONST_ATTR_OFF;
                                    }
                                    if (mask & warn_flags::TRY_OFF) != 0 {
                                        self.cur().warnings_mask |= warn_flags::TRY_OFF;
                                    }
                                } else {
                                    self.cur().uses_warnings = true;
                                    self.cur().warnings_mask |= mask;
                                    if (mask & warn_flags::TAINT) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::TAINT_OFF;
                                    }
                                    if (mask & warn_flags::MISC) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::MISC_OFF;
                                    }
                                    if (mask & warn_flags::REDEFINE) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::REDEFINE_OFF;
                                    }
                                    if (mask & warn_flags::PROTOTYPE) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::PROTOTYPE_OFF;
                                    }
                                    if (mask & warn_flags::CONST_ATTR_OFF) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::CONST_ATTR_OFF;
                                    }
                                    if (mask & warn_flags::TRY_OFF) != 0 {
                                        self.cur().warnings_mask &= !warn_flags::TRY_OFF;
                                    }
                                }
                            } else if *negated {
                                self.cur().uses_warnings = false;
                                self.cur().warnings_mask = (self.cur().warnings_mask
                                    & (warn_flags::UNICODE_STRINGS
                                        | warn_flags::LOCALE
                                        | warn_flags::STRICT_REFS))
                                    | warn_flags::TAINT_OFF
                                    | warn_flags::MISC_OFF
                                    | warn_flags::REDEFINE_OFF
                                    | warn_flags::PROTOTYPE_OFF
                                    | warn_flags::CONST_ATTR_OFF
                                    | warn_flags::TRY_OFF;
                            } else {
                                self.cur().uses_warnings = true;
                                self.cur().warnings_mask = (self.cur().warnings_mask
                                    & (warn_flags::UNICODE_STRINGS
                                        | warn_flags::LOCALE
                                        | warn_flags::STRICT_REFS))
                                    | warn_flags::ALL;
                            }
                            let eff = if self.cur().uses_warnings {
                                self.cur().warnings_mask
                            } else {
                                self.cur().warnings_mask & warn_flags::SPECIAL_BITS
                            };
                            self.cur().sub.emit(Op::SetWarnings { mask: eff }, line);
                        }
                        "Config" => {
                            if !*negated {
                                let cur_pkg = self.cur().package;
                                self.vars_declared.insert((cur_pkg, VarSigil::Hash, "Config".to_owned()));
                            }
                        }
                        "Errno" => {
                            if !*negated {
                                let cur_pkg = self.cur().package;
                                self.vars_declared.insert((cur_pkg, VarSigil::Hash, "ERRNO".to_owned()));
                            }
                        }
                        "File::Find" => {
                            if !*negated {
                                let cur_pkg = self.cur().package;
                                self.vars_declared.insert((cur_pkg, VarSigil::Scalar, "name".to_owned()));
                                self.vars_declared.insert((cur_pkg, VarSigil::Scalar, "dir".to_owned()));
                            }
                        }
                        "vars" => {
                            if !*negated {
                                if let Some(arg_expr) = args {
                                    let mut vnames = Vec::new();
                                    extract_pragma_strings(arg_expr, &mut vnames);
                                    let cur_pkg = self.cur().package;
                                    for vn in vnames {
                                        if let Some(rest) = vn.strip_prefix('$') {
                                            self.vars_declared.insert((cur_pkg, VarSigil::Scalar, rest.to_owned()));
                                        } else if let Some(rest) = vn.strip_prefix('@') {
                                            self.vars_declared.insert((cur_pkg, VarSigil::Array, rest.to_owned()));
                                        } else if let Some(rest) = vn.strip_prefix('%') {
                                            self.vars_declared.insert((cur_pkg, VarSigil::Hash, rest.to_owned()));
                                        }
                                    }
                                }
                            }
                        }
                        "strict" => {
                            if let Some(arg_expr) = args {
                                let mut cats = Vec::new();
                                extract_pragma_strings(arg_expr, &mut cats);
                                let mut bits = 0u8;
                                for c in &cats {
                                    match c.as_str() {
                                        "refs" => bits |= 1,
                                        "subs" => bits |= 2,
                                        "vars" => bits |= 4,
                                        "all" => bits |= 7,
                                        _ => {}
                                    }
                                }
                                if *negated {
                                    self.cur().strict_flags &= !bits;
                                } else {
                                    self.cur().strict_flags |= bits;
                                }
                                self.cur().strict_explicit |= bits;
                            } else if *negated {
                                self.cur().strict_flags = 0;
                                self.cur().strict_explicit = 7;
                            } else {
                                self.cur().strict_flags = 7;
                                self.cur().strict_explicit = 7;
                            }
                            if (self.cur().strict_flags & 1) != 0 {
                                self.cur().warnings_mask |= warn_flags::STRICT_REFS;
                            } else {
                                self.cur().warnings_mask &= !warn_flags::STRICT_REFS;
                            }
                            let eff = if self.cur().uses_warnings {
                                self.cur().warnings_mask
                            } else {
                                self.cur().warnings_mask & warn_flags::SPECIAL_BITS
                            };
                            self.cur().sub.emit(Op::SetWarnings { mask: eff }, line);
                        }
                        "feature" => {
                            if let Some(arg_expr) = args {
                                let mut cats = Vec::new();
                                extract_pragma_strings(arg_expr, &mut cats);
                                if cats.iter().any(|c| c == "bitwise" || c == ":5.28" || c == ":5.30" || c == ":5.32" || c == ":5.34" || c == ":all") {
                                    self.cur().bitwise_mode = !*negated;
                                }
                                if cats.iter().any(|c| c == "current_sub" || c == ":5.16" || c == ":5.18" || c == ":5.20" || c == ":5.22" || c == ":5.24" || c == ":5.26" || c == ":5.28" || c == ":5.30" || c == ":5.32" || c == ":5.34" || c == ":all") {
                                    self.cur().current_sub_mode = !*negated;
                                }
                                if cats.iter().any(|c| c == "unicode_strings" || c == ":5.12" || c == ":5.14" || c == ":5.16" || c == ":5.18" || c == ":5.20" || c == ":5.22" || c == ":5.24" || c == ":5.26" || c == ":5.28" || c == ":5.30" || c == ":5.32" || c == ":5.34" || c == ":all") {
                                    if *negated {
                                        self.cur().warnings_mask &= !warn_flags::UNICODE_STRINGS;
                                    } else {
                                        self.cur().warnings_mask |= warn_flags::UNICODE_STRINGS;
                                    }
                                    let eff = if self.cur().uses_warnings {
                                        self.cur().warnings_mask
                                    } else {
                                        self.cur().warnings_mask & warn_flags::SPECIAL_BITS
                                    };
                                    self.cur().sub.emit(Op::SetWarnings { mask: eff }, line);
                                }
                            }
                        }
                        "locale" => {
                            if *negated {
                                self.cur().warnings_mask &= !warn_flags::LOCALE;
                            } else {
                                self.cur().warnings_mask |= warn_flags::LOCALE;
                            }
                            let eff = if self.cur().uses_warnings {
                                self.cur().warnings_mask
                            } else {
                                self.cur().warnings_mask & warn_flags::SPECIAL_BITS
                            };
                            self.cur().sub.emit(Op::SetWarnings { mask: eff }, line);
                        }
                        "mro" => {
                            if let Some(arg_expr) = args {
                                let mut cats = Vec::new();
                                extract_pragma_strings(arg_expr, &mut cats);
                                if cats.iter().any(|c| c == "c3") {
                                    self.cur().mro_c3 = !*negated;
                                } else if cats.iter().any(|c| c == "dfs") {
                                    self.cur().mro_c3 = false;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Version requirement like `use v5.34;` / `use 5.012;` / `no 5.000;`
                if let Some(ref ver) = version {
                    let cg_pkg = self.interner.intern("CORE::GLOBAL");
                    let has_req_override = self
                        .known_bareword_subs
                        .get(&cg_pkg)
                        .is_some_and(|s| s.contains("require"));
                    if has_req_override && !*negated {
                        let pkg = self.cur().package;
                        let begin_sym = self.interner.intern("BEGIN");
                        let fid = self.alloc_sub(begin_sym, pkg, false);
                        let vr = self.cur().alloc_reg();
                        if let Ok(fv) = ver.parse::<f64>() {
                            let idx = self.cur().sub.add_const_val(Value::from_f64(fv));
                            self.cur().sub.emit(Op::LoadConst { dst: vr, idx }, line);
                        } else {
                            let sidx = self.cur().sub.add_const_str(ver.clone());
                            self.cur().sub.emit(Op::LoadStr { dst: vr, idx: sidx }, line);
                        }
                        self.cur().sub.emit(
                            Op::RequireModule {
                                dst: vr,
                                spec_reg: vr,
                                is_bareword: 0,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::Return { src: vr, has_val: false, from_list: false }, line);
                        let mut fc = self.stack.pop().unwrap();
                        fc.patch_gotos();
                        shrink_compiled_sub(&mut fc.sub);
                        self.subs[fid as usize] = fc.sub;
                        self.push_begin_with_hints(fid);
                        return Ok(());
                    }
                    if self.compile_use_version(*negated, ver, args.is_some(), line)? {
                        return Ok(());
                    }
                }
                let skip_import = !*negated
                    && matches!(args, Some(e) if matches!(&e.kind, ExprKind::List(items) if items.is_empty()));
                let mod_sym = self.interner.intern(module);
                let pkg = self.cur().package;
                let begin_sym = self.interner.intern("BEGIN");
                let sub_len_before = self.subs.len();
                let fid = self.alloc_sub(begin_sym, pkg, false);
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let has_req_override = !*negated
                    && self
                        .known_bareword_subs
                        .get(&cg_pkg)
                        .is_some_and(|s| s.contains("require"));
                if let Some(mve) = mod_ver_expr {
                    let mr = self.cur().alloc_reg();
                    let sidx = self.cur().sub.add_const_str(module.to_owned());
                    self.cur().sub.emit(Op::LoadStr { dst: mr, idx: sidx }, line);
                    self.cur().sub.emit(
                        Op::RequireModule {
                            dst: mr,
                            spec_reg: mr,
                            is_bareword: 1,
                        },
                        line,
                    );
                    self.cur().free_to(mr);
                    self.emit_module_version_check(module, mve, line)?;
                } else if has_req_override {
                    let mr = self.cur().alloc_reg();
                    let pm_path = format!("{}.pm", module.replace("::", "/"));
                    let sidx = self.cur().sub.add_const_str(pm_path);
                    self.cur().sub.emit(Op::LoadStr { dst: mr, idx: sidx }, line);
                    self.cur().sub.emit(
                        Op::RequireModule {
                            dst: mr,
                            spec_reg: mr,
                            is_bareword: 0,
                        },
                        line,
                    );
                    self.cur().free_to(mr);
                }
                if skip_import {
                    if mod_ver_expr.is_none() && !has_req_override {
                        let mr = self.cur().alloc_reg();
                        let sidx = self.cur().sub.const_strs.len() as u16;
                        self.cur().sub.const_strs.push(module.to_owned());
                        self.cur().sub.emit(Op::LoadStr { dst: mr, idx: sidx }, line);
                        self.cur().sub.emit(
                            Op::RequireModule {
                                dst: mr,
                                spec_reg: mr,
                                is_bareword: 1,
                            },
                            line,
                        );
                    }
                } else if has_req_override {
                    // Already called CORE::GLOBAL::require above; only call import if module defines it.
                } else if let Some(arg_expr) = args {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(arg_expr)?;
                    self.cur().sub.emit(
                        Op::UseModule {
                            negated: *negated,
                            mod_sym,
                            has_args: true,
                        },
                        line,
                    );
                } else {
                    self.cur().sub.emit(
                        Op::UseModule {
                            negated: *negated,
                            mod_sym,
                            has_args: false,
                        },
                        line,
                    );
                }
                let dummy = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: dummy }, line);
                self.cur().sub.emit(
                    Op::Return {
                        src: dummy,
                        has_val: true,
                        from_list: false,
                    },
                    line,
                );
                let mut fc = self.stack.pop().unwrap();
                if fc.sub.upvalues.is_empty() {
                    fc.patch_gotos();
                    shrink_compiled_sub(&mut fc.sub);
                    self.subs[fid as usize] = fc.sub;
                    self.push_begin_with_hints(fid);
                } else {
                    // Arguments (e.g., `use overload '+' => sub { ... $FIELDS ... }`) capture outer
                    // lexicals from the enclosing pad, which do not exist until RUN time.
                    // Keep `begin_ids` count synchronized with `parser.begin_count` for `typed_my_classes` checkpoints.
                    self.subs.truncate(sub_len_before);
                    let noop_fid = self.subs.len() as u32;
                    let noop_sym = self.interner.intern("BEGIN");
                    let mut noop_sub = CompiledSub::new(noop_fid, noop_sym, self.cur().package, self.file);
                    noop_sub.emit(Op::Return { src: 0, has_val: false, from_list: false }, line);
                    noop_sub.num_regs = 1;
                    self.subs.push(noop_sub);
                    self.push_begin_with_hints(noop_fid);
                    if let Some(arg_expr) = args {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.compile_list_expr(arg_expr)?;
                        self.cur().sub.emit(
                            Op::UseModule {
                                negated: *negated,
                                mod_sym,
                                has_args: true,
                            },
                            line,
                        );
                    } else {
                        self.cur().sub.emit(
                            Op::UseModule {
                                negated: *negated,
                                mod_sym,
                                has_args: false,
                            },
                            line,
                        );
                    }
                }
                if !*negated && !skip_import {
                    self.register_use_imports(module, args);
                }
                Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_use_version(
        &mut self,
        negated: bool,
        ver: &str,
        has_args: bool,
        line: u32,
    ) -> Result<bool, String> {
        let is_vstring = ver.starts_with('v');
        let is_raw_vstring = !ver.is_empty() && !is_vstring && !ver.as_bytes()[0].is_ascii_digit();
        let vtrim = ver.trim_start_matches('v');
        let raw_parts: Vec<&str> = vtrim.split('.').collect();
        let (major, minor, patch): (u32, u32, u32) = if is_raw_vstring {
            let mut it = ver.chars().map(|c| c as u32);
            (
                it.next().unwrap_or(0),
                it.next().unwrap_or(0),
                it.next().unwrap_or(0),
            )
        } else if is_vstring || raw_parts.len() >= 3 {
            let maj = raw_parts.first().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
            let min = raw_parts.get(1).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
            let pat = raw_parts.get(2).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
            (maj, min, pat)
        } else if raw_parts.len() == 2 {
            let maj = raw_parts[0].parse::<u32>().unwrap_or(0);
            let frac = raw_parts[1];
            let mut padded = String::with_capacity(6);
            for ch in frac.chars() {
                if ch.is_ascii_digit() && padded.len() < 6 {
                    padded.push(ch);
                }
            }
            while padded.len() < 6 {
                padded.push('0');
            }
            let min = padded[0..3].parse::<u32>().unwrap_or(0);
            let pat = padded[3..6].parse::<u32>().unwrap_or(0);
            (maj, min, pat)
        } else {
            let maj = raw_parts.first().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
            (maj, 0, 0)
        };
        let cur_ver: (u32, u32, u32) = (5, 34, 1);
        let req_ver: (u32, u32, u32) = (major, minor, patch);
        let failed = if negated {
            req_ver <= cur_ver
        } else {
            req_ver > cur_ver
        };
        if failed {
            let vfmt = format!("v{}.{}.{}", major, minor, patch);
            let prefix = if negated {
                format!("Perls since {} too modern--this is ", vfmt)
            } else {
                let hint = if !is_vstring && raw_parts.len() == 2 && major == 5 && patch == 0 && minor >= 100 && minor % 10 == 0 {
                    let guessed = if minor >= 500 && minor % 100 == 0 {
                        minor / 100
                    } else if minor < 500 {
                        minor / 10
                    } else {
                        0
                    };
                    if guessed > 0 {
                        format!(" (did you mean v5.{}.0?)", guessed)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                format!("Perl {} required{}--this is only ", vfmt, hint)
            };
            let begin_sym = self.interner.intern("BEGIN");
            let pkg = self.cur().package;
            let fid = self.alloc_sub(begin_sym, pkg, false);
            let p_r = self.cur().alloc_reg();
            let v_r = self.cur().alloc_reg();
            let s_r = self.cur().alloc_reg();
            let m_r = self.cur().alloc_reg();
            let pidx = self.cur().sub.add_const_str(prefix);
            let sidx = self.cur().sub.add_const_str(", stopped".to_owned());
            let v_sym = self.interner.intern("^V");
            self.cur().sub.emit(Op::LoadStr { dst: p_r, idx: pidx }, line);
            self.cur().sub.emit(
                Op::LoadGlobal {
                    dst: v_r,
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: v_sym,
                },
                line,
            );
            self.cur().sub.emit(Op::Concat { dst: m_r, a: p_r, b: v_r }, line);
            self.cur().sub.emit(Op::LoadStr { dst: s_r, idx: sidx }, line);
            self.cur().sub.emit(Op::Concat { dst: m_r, a: m_r, b: s_r }, line);
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::PushList { src: m_r }, line);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst: m_r,
                    id: BuiltinId::Die as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Void,
                },
                line,
            );
            self.cur().sub.emit(Op::Return { src: m_r, has_val: false, from_list: false }, line);
            let mut fc = self.stack.pop().unwrap();
            fc.patch_gotos();
            shrink_compiled_sub(&mut fc.sub);
            self.subs[fid as usize] = fc.sub;
            self.push_begin_with_hints(fid);
            return Ok(!has_args);
        }
        if !negated {
            let explicit = self.cur().strict_explicit;
            let prev_refs = (self.cur().strict_flags & 1) != 0;
            if req_ver >= (5, 11, 0) {
                self.cur().strict_flags |= 7 & !explicit;
            } else {
                self.cur().strict_flags &= explicit;
            }
            let new_refs = (self.cur().strict_flags & 1) != 0;
            let mut warn_changed = false;
            if new_refs != prev_refs {
                if new_refs {
                    self.cur().warnings_mask |= warn_flags::STRICT_REFS;
                } else {
                    self.cur().warnings_mask &= !warn_flags::STRICT_REFS;
                }
                warn_changed = true;
            }
            if req_ver >= (5, 12, 0) {
                if (self.cur().warnings_mask & warn_flags::UNICODE_STRINGS) == 0 {
                    self.cur().warnings_mask |= warn_flags::UNICODE_STRINGS;
                    warn_changed = true;
                }
            }
            if warn_changed {
                let eff = if self.cur().uses_warnings {
                    self.cur().warnings_mask
                } else {
                    self.cur().warnings_mask & warn_flags::SPECIAL_BITS
                };
                self.cur().sub.emit(Op::SetWarnings { mask: eff }, line);
            }
            if req_ver >= (5, 15, 0) {
                self.cur().current_sub_mode = true;
            }
            if req_ver >= (5, 28, 0) {
                self.cur().bitwise_mode = true;
            }
        }
        Ok(!has_args)
    }

    #[cold]
    #[inline(never)]
    fn emit_list_slice_to_list(&mut self, tr: Reg, line: u32) {
        let len_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: tr }, line);
        let empty_j = self.cur().sub.emit(Op::JumpIfFalse { cond: len_r, target: 0 }, line);
        self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: false }, line);
        let done_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
        let empty_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(empty_j, empty_pc);
        self.cur().sub.emit(Op::ClearList, line);
        let done_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(done_j, done_pc);
        self.cur().free_to(len_r);
    }

    #[cold]
    #[inline(never)]
    fn compile_empty_list_assign_rhs(
        &mut self,
        rhs: &Expr,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        self.cur().sub.emit(Op::ClearList, line);
        self.compile_empty_list_rhs_expr(rhs)?;
        if ctx == Context::List {
            self.cur().sub.emit(Op::ClearList, line);
            let z = self.cur().sub.add_const_val(Value::ZERO);
            self.cur().sub.emit(Op::LoadConst { dst, idx: z }, line);
        } else {
            self.cur().sub.emit(Op::ListLen { dst }, line);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_empty_list_rhs_expr(&mut self, expr: &Expr) -> Result<(), String> {
        let line = expr.line;
        match &expr.kind {
            ExprKind::Var { sigil: VarSigil::Scalar, .. } => {
                let ur = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: ur }, line);
                self.cur().sub.emit(Op::PushList { src: ur }, line);
                self.cur().free_to(ur);
                Ok(())
            }
            ExprKind::List(items) => {
                for it in items {
                    self.compile_empty_list_rhs_expr(it)?;
                }
                Ok(())
            }
            ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
                self.compile_empty_list_rhs_expr(lhs)?;
                self.compile_empty_list_rhs_expr(rhs)
            }
            ExprKind::Binary { op: BinOp::Repeat, lhs, rhs } if is_list_repeat_lhs(lhs) => {
                let saved = if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                    None
                } else {
                    let s = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    Some(s)
                };
                self.compile_empty_list_rhs_expr(lhs)?;
                let count_r = if self.expr_may_clobber_list(rhs) {
                    let s2 = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: s2 }, line);
                    let cr = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, cr)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: s2 }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: s2 }, line);
                    cr
                } else {
                    let cr = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, cr)?;
                    cr
                };
                let dr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::RepeatList { dst: dr, count_reg: count_r, ctx: Context::List }, line);
                if let Some(s) = saved {
                    let mine = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: mine }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: mine }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: s }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: mine }, line);
                    self.cur().free_to(s);
                } else {
                    self.cur().free_to(count_r);
                }
                Ok(())
            }
            _ => self.compile_list_expr(expr),
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_lslice_sub_arg(
        &mut self,
        target: &Expr,
        indices: &Expr,
        line: u32,
    ) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let saved = if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
            None
        } else {
            let s = self.cur().alloc_reg();
            self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
            Some(s)
        };
        let raw_arr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.compile_list_expr(target)?;
        self.cur().sub.emit(Op::NewArrayFromList { dst: raw_arr }, line);

        let keys_arr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.compile_list_expr(indices)?;
        self.cur().sub.emit(Op::NewArrayFromList { dst: keys_arr }, line);

        let raw_len = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ArrayLen { dst: raw_len, arr: raw_arr }, line);
        let empty_j = self.cur().sub.emit(Op::JumpIfFalse { cond: raw_len, target: 0 }, line);

        // Wrap each element of raw_arr in a unique LvalueElem so repeated slice indices alias identically.
        self.cur().sub.emit(Op::ClearList, line);
        let i_r = self.cur().alloc_reg();
        let zidx = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: i_r, idx: zidx }, line);
        let wrap_top = self.cur().sub.ops.len() as u32;
        let cond_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumLt { dst: cond_r, a: i_r, b: raw_len }, line);
        let wrap_exit = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
        self.cur().sub.emit(
            Op::PushLvalueElem {
                target: raw_arr,
                key: i_r,
                is_hash: false,
                for_sub_call: true,
            },
            line,
        );
        self.cur().sub.emit(Op::Inc { reg: i_r }, line);
        self.cur().sub.emit(Op::Jump { target: wrap_top }, line);
        let wrap_end = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(wrap_exit, wrap_end);

        let wrapped_arr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NewArrayFromList { dst: wrapped_arr }, line);

        self.cur().sub.emit(Op::ClearList, line);
        if let Some(s) = saved {
            self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
        }
        let keys_len = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ArrayLen { dst: keys_len, arr: keys_arr }, line);
        self.cur().sub.emit(Op::LoadConst { dst: i_r, idx: zidx }, line);
        let push_top = self.cur().sub.ops.len() as u32;
        self.cur().sub.emit(Op::NumLt { dst: cond_r, a: i_r, b: keys_len }, line);
        let push_exit = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
        let kr = self.cur().alloc_reg();
        self.cur().sub.emit(
            Op::IndexGet {
                dst: kr,
                target: keys_arr,
                key: i_r,
                is_hash: false,
            },
            line,
        );
        self.cur().sub.emit(
            Op::PushLvalueElem {
                target: wrapped_arr,
                key: kr,
                is_hash: false,
                for_sub_call: true,
            },
            line,
        );
        self.cur().sub.emit(Op::Inc { reg: i_r }, line);
        self.cur().sub.emit(Op::Jump { target: push_top }, line);
        let push_end = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(push_exit, push_end);
        self.cur().sub.emit(Op::ClearReg { reg: wrapped_arr }, line);
        let done_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);

        let empty_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(empty_j, empty_pc);
        self.cur().sub.emit(Op::ClearList, line);
        if let Some(s) = saved {
            self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
        }

        let done_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(done_j, done_pc);
        self.cur().sub.emit(Op::ClearReg { reg: raw_arr }, line);
        self.cur().sub.emit(Op::ClearReg { reg: keys_arr }, line);
        if let Some(s) = saved {
            self.cur().sub.emit(Op::ClearReg { reg: s }, line);
        }
        self.cur().free_to(mark);
        Ok(())
    }

    fn compile_sub_body(
        &mut self,
        name: SymId,
        pkg: SymId,
        body: &[Stmt],
        is_anon: bool,
    ) -> Result<u32, String> {
        self.compile_sub_body_in_pkg(name, pkg, pkg, body, is_anon)
    }

    fn compile_sub_body_in_pkg(
        &mut self,
        name: SymId,
        sub_pkg: SymId,
        lex_pkg: SymId,
        body: &[Stmt],
        is_anon: bool,
    ) -> Result<u32, String> {
        self.compile_sub_body_in_pkg_lvalue(name, sub_pkg, lex_pkg, body, is_anon, false)
    }

    fn compile_sub_body_in_pkg_lvalue(
        &mut self,
        name: SymId,
        sub_pkg: SymId,
        lex_pkg: SymId,
        body: &[Stmt],
        is_anon: bool,
        is_lvalue: bool,
    ) -> Result<u32, String> {
        let fid = self.alloc_sub(name, sub_pkg, true);
        self.cur().is_lvalue = is_lvalue;
        if lex_pkg != sub_pkg {
            self.cur().package = lex_pkg;
            let l0 = body.first().map(|s| s.line).unwrap_or(0);
            self.cur().sub.emit(Op::SetPackage { pkg: lex_pkg }, l0);
        }
        self.cur().closure_state_binds = self.pending_closure_state_binds.take().unwrap_or_default();
        self.cur().captured_names = collect_captured_in_stmts(body);
        let dst = self.cur().alloc_reg();
        let last_rt_idx = body.iter().rposition(|s| {
            !matches!(s.kind, StmtKind::PhaseBlock { .. } | StmtKind::SubDef { .. } | StmtKind::SubDecl { .. } | StmtKind::Empty)
        });
        let last_is_lvalue_expr = if is_lvalue {
            last_rt_idx.and_then(|i| match &body[i].kind {
                StmtKind::Expr(e)
                    if matches!(
                        &e.kind,
                        ExprKind::Var { sigil: VarSigil::Scalar | VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Index { .. }
                            | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                            | ExprKind::Slice { is_kv: true, .. }
                    ) || is_lvalue_substr_or_vec(e)
                        || is_lvalue_pos(e)
                        || self.expr_is_callable_lvalue_lhs(e) =>
                {
                    let is_localized_global = matches!(
                        &e.kind,
                        ExprKind::Var { sigil: VarSigil::Scalar, name }
                            if stmts_localize_scalar_var(&body[..i], name)
                    );
                    Some((i, e, is_localized_global))
                }
                _ => None,
            })
        } else {
            None
        };
        if let Some((li, lv_expr, is_localized_global)) = last_is_lvalue_expr {
            if li > 0 {
                let prefix_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[..li], Context::Void, prefix_dst, false)?;
                self.cur().free_to(prefix_dst);
            }
            let eline = lv_expr.line;
            if is_localized_global {
                let lvr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadLvalueCtx { dst: lvr }, eline);
                let j_rval = self.cur().sub.emit(Op::JumpIfFalse { cond: lvr, target: 0 }, eline);
                self.cur().free_to(lvr);
                let vr = self.cur().alloc_reg();
                self.compile_expr(lv_expr, Context::Scalar, vr)?;
                self.cur().sub.emit(Op::MakeScalarRef { dst, src: vr }, eline);
                self.cur().free_to(vr);
                self.cur().sub.emit(Op::DrainDestroys, eline);
                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, eline);
                let pc_rval = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(j_rval, pc_rval);
                self.compile_expr(lv_expr, Context::Scalar, dst)?;
                self.cur().sub.emit(Op::DrainDestroys, eline);
                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, eline);
            } else {
                self.compile_lvalue_return(lv_expr, dst, eline, true)?;
            }
            if li + 1 < body.len() {
                let tail_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[li + 1..], Context::Void, tail_dst, false)?;
                self.cur().free_to(tail_dst);
            }
            let _ = is_anon;
            let mut fc = self.stack.pop().unwrap();
            fc.patch_gotos();
            shrink_compiled_sub(&mut fc.sub);
            self.subs[fid as usize] = fc.sub;
            return Ok(fid);
        }
        let last_is_container_expr = last_rt_idx.and_then(|i| match &body[i].kind {
            StmtKind::Expr(e)
                if matches!(
                    &e.kind,
                    ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                ) =>
            {
                Some((i, e))
            }
            _ => None,
        });
        if let Some((li, container_expr)) = last_is_container_expr {
            if li > 0 {
                let prefix_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[..li], Context::Void, prefix_dst, false)?;
                self.cur().free_to(prefix_dst);
            }
            let eline = container_expr.line;
            let wr = self.cur().alloc_reg();
            self.cur().sub.emit(Op::ClearList, eline);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst: wr,
                    id: BuiltinId::Wantarray as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Scalar,
                },
                eline,
            );
            let j_scalar = self.cur().sub.emit(Op::JumpIfFalse { cond: wr, target: 0 }, eline);
            self.cur().free_to(wr);
            self.compile_expr(container_expr, Context::List, dst)?;
            self.cur().sub.emit(Op::DrainDestroys, eline);
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, eline);
            let pc_scalar = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(j_scalar, pc_scalar);
            self.compile_expr(container_expr, Context::Scalar, dst)?;
            self.cur().sub.emit(Op::DrainDestroys, eline);
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, eline);
            if li + 1 < body.len() {
                let tail_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[li + 1..], Context::Void, tail_dst, false)?;
                self.cur().free_to(tail_dst);
            }
            let _ = is_anon;
            let mut fc = self.stack.pop().unwrap();
            fc.patch_gotos();
            shrink_compiled_sub(&mut fc.sub);
            self.subs[fid as usize] = fc.sub;
            return Ok(fid);
        }
        let last_is_branch_container = last_rt_idx.and_then(|i| {
            let st = &body[i];
            if matches!(st.kind, StmtKind::If { .. } | StmtKind::Unless { .. } | StmtKind::Block(_))
                && stmt_tail_has_container_expr(st)
            {
                Some((i, st))
            } else {
                None
            }
        });
        if let Some((li, branch_stmt)) = last_is_branch_container {
            if li > 0 {
                let prefix_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[..li], Context::Void, prefix_dst, false)?;
                self.cur().free_to(prefix_dst);
            }
            let eline = branch_stmt.line;
            let wr = self.cur().alloc_reg();
            self.cur().sub.emit(Op::ClearList, eline);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst: wr,
                    id: BuiltinId::Wantarray as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Scalar,
                },
                eline,
            );
            let j_scalar = self.cur().sub.emit(Op::JumpIfFalse { cond: wr, target: 0 }, eline);
            self.cur().free_to(wr);
            self.cur().sub.emit(Op::ClearList, eline);
            self.compile_stmt(branch_stmt, Context::List, dst)?;
            self.cur().sub.emit(Op::DrainDestroys, eline);
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, eline);
            let pc_scalar = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(j_scalar, pc_scalar);
            self.compile_stmt(branch_stmt, Context::Scalar, dst)?;
            self.cur().sub.emit(Op::DrainDestroys, eline);
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, eline);
            if li + 1 < body.len() {
                let tail_dst = self.cur().alloc_reg();
                self.compile_block_stmts(&body[li + 1..], Context::Void, tail_dst, false)?;
                self.cur().free_to(tail_dst);
            }
            let _ = is_anon;
            let mut fc = self.stack.pop().unwrap();
            fc.patch_gotos();
            shrink_compiled_sub(&mut fc.sub);
            self.subs[fid as usize] = fc.sub;
            return Ok(fid);
        }
        self.compile_block_stmts(body, Context::List, dst, false)?;
        // Note: if last stmt already returned, harmless extra return
        let line = body.last().map(|s| s.line).unwrap_or(0);
        let from_list = matches!(
            body.last().map(|s| &s.kind),
            Some(StmtKind::Expr(e))
                if matches!(
                    &e.kind,
                    ExprKind::List(_)
                        | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
                        | ExprKind::Qw(_)
                        | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                        | ExprKind::Slice { .. }
                        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                        | ExprKind::Map { .. }
                        | ExprKind::Grep { .. }
                        | ExprKind::Sort { .. }
                        | ExprKind::Readline(_)
                        | ExprKind::GlobLit(_)
                        | ExprKind::Qx(_)
                ) || matches!(
                    &e.kind,
                    ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs)
                ) || matches!(
                    &e.kind,
                    ExprKind::Binary { op: BinOp::Assign, lhs, .. } if is_list_like_lvalue(lhs)
                )
        );
        self.cur().sub.emit(Op::DrainDestroys, line);
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: last_rt_idx.is_some(),
                from_list,
            },
            line,
        );
        let _ = is_anon;
        let mut fc = self.stack.pop().unwrap();
        fc.patch_gotos();
        shrink_compiled_sub(&mut fc.sub);
        self.subs[fid as usize] = fc.sub;
        Ok(fid)
    }

    fn compile_if(
        &mut self,
        cond: &Expr,
        then_block: &[Stmt],
        elsifs: &[(Expr, Vec<Stmt>)],
        else_block: Option<&[Stmt]>,
        negated: bool,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let has_cond_decl = expr_has_my_decl(cond) || elsifs.iter().any(|(ec, _)| expr_has_my_decl(ec));
        if has_cond_decl {
            self.push_scope();
        }
        let mut end_jumps = Vec::new();
        let skip = if !negated && (ctx == Context::Void || else_block.is_some()) {
            self.try_emit_fused_num_branch(cond, line)?
        } else {
            None
        };
        let skip = if let Some(sj) = skip {
            sj
        } else {
            let c = self.cur().alloc_reg();
            self.compile_expr(cond, Context::Scalar, c)?;
            if elsifs.is_empty() && else_block.is_none() && ctx != Context::Void {
                self.cur().sub.emit(Op::Move { dst, src: c }, line);
            }
            let sj = if negated {
                self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: 0 }, line)
            } else {
                self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line)
            };
            self.cur().free_to(c);
            sj
        };

        self.compile_block_stmts_inner(then_block, ctx, dst, true, None, true)?;
        end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, line));

        let mut next_branch = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(skip, next_branch);

        for (ec, eb) in elsifs {
            let er = self.cur().alloc_reg();
            self.compile_expr(ec, Context::Scalar, er)?;
            let eskip = self.cur().sub.emit(Op::JumpIfFalse { cond: er, target: 0 }, ec.line);
            self.cur().free_to(er);
            self.compile_block_stmts_inner(eb, ctx, dst, true, None, true)?;
            end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, ec.line));
            next_branch = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(eskip, next_branch);
        }

        if let Some(eb) = else_block {
            self.compile_block_stmts_inner(eb, ctx, dst, true, None, true)?;
        }
        let end = self.cur().sub.ops.len() as u32;
        for j in end_jumps {
            self.cur().sub.patch_jump(j, end);
        }
        if has_cond_decl {
            self.pop_scope(line);
        }
        Ok(())
    }

    fn compile_while(
        &mut self,
        cond: &Expr,
        body: &[Stmt],
        continue_block: Option<&[Stmt]>,
        negated: bool,
        label: Option<String>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let has_cond_decl = expr_has_my_decl(cond);
        if has_cond_decl {
            self.push_scope();
        }
        let loop_start = self.cur().sub.ops.len() as u32;
        if let Some(ref lbl) = label {
            self.cur().labels.insert(lbl.clone(), loop_start);
        }
        // Special Perl idiom: `while (<FH>)`, `while (readdir D)`, `while (glob)`, `while (each %h)`
        // automatically assign to `$_` and test `defined(...)`, and `while ($x = <FH>|readdir|glob|each)`
        // automatically tests `defined(...)`!
        let c = self.cur().alloc_reg();
        let is_defins_bare = is_defins_source(cond);
        let is_defins_assign = matches!(
            &cond.kind,
            ExprKind::Binary { op: BinOp::Assign, lhs, rhs }
                if is_defins_source(rhs) && !is_list_like_lvalue(lhs)
        );
        if is_defins_bare {
            self.compile_expr(cond, Context::Scalar, c)?;
            // Assign `$_` BEFORE checking definedness so EOF leaves `$_ = undef`, matching Perl 5!
            self.cur().sub.emit(
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src: c,
                },
                line,
            );
            let tmp_def = self.cur().alloc_reg();
            self.cur().sub.emit(Op::IsDefined { dst: tmp_def, src: c }, line);
            let exit_j = if negated {
                self.cur().sub.emit(Op::JumpIfTrue { cond: tmp_def, target: 0 }, line)
            } else {
                self.cur().sub.emit(Op::JumpIfFalse { cond: tmp_def, target: 0 }, line)
            };
            self.cur().free_to(c);
            let redo_target = self.cur().sub.ops.len() as u32;
            let depth = self.cur().scope_depth;
            self.cur().loops.push(LoopCtx {
                label,
                scope_depth: depth,
                break_jumps: vec![exit_j],
                next_jumps: Vec::new(),
                redo_target,
            });
            let body_dst = self.cur().alloc_reg();
            self.compile_block_stmts_inner(body, Context::Void, body_dst, true, None, false)?;
            self.cur().free_to(body_dst);
            let cont_target = self.cur().sub.ops.len() as u32;
            if let Some(cb) = continue_block {
                let cdst = self.cur().alloc_reg();
                self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                self.cur().free_to(cdst);
            }
            self.cur().sub.emit(Op::Jump { target: loop_start }, line);
            let end = self.cur().sub.ops.len() as u32;
            let lctx = self.cur().loops.pop().unwrap();
            self.finish_loop(lctx, end, cont_target);
            if has_cond_decl {
                self.pop_scope(line);
            }
            return Ok(());
        }

        // Fast path: fused numeric compare-and-branch in `while ($a < $b)` / `for (;$i <= $n;)`
        if !negated && !is_defins_assign && ctx == Context::Void {
            if let Some(j) = self.try_emit_fused_num_branch(cond, line)? {
                let exit_j = j;
                let redo_target = self.cur().sub.ops.len() as u32;
                let depth = self.cur().scope_depth;
                self.cur().loops.push(LoopCtx {
                    label,
                    scope_depth: depth,
                    break_jumps: vec![exit_j],
                    next_jumps: Vec::new(),
                    redo_target,
                });
                let body_dst = self.cur().alloc_reg();
                self.compile_block_stmts(body, Context::Void, body_dst, true)?;
                self.cur().free_to(body_dst);
                let cont_target = self.cur().sub.ops.len() as u32;
                if let Some(cb) = continue_block {
                    let cdst = self.cur().alloc_reg();
                    self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                    self.cur().free_to(cdst);
                }
                self.cur().sub.emit(Op::Jump { target: loop_start }, line);
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, cont_target);
                self.cur().free_to(c);
                if has_cond_decl {
                    self.pop_scope(line);
                }
                return Ok(());
            }
        }
        // Also handle `while (my $line = <FH>|readdir|glob|each)` with auto `defined(...)`
        self.compile_expr(cond, Context::Scalar, c)?;
        if is_defins_assign {
            self.cur().sub.emit(Op::IsDefined { dst: c, src: c }, line);
        }
        if ctx != Context::Void {
            self.cur().sub.emit(Op::Move { dst, src: c }, line);
        }
        let exit_j = if negated {
            self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: 0 }, line)
        } else {
            self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line)
        };
        self.cur().free_to(c);

        let redo_target = self.cur().sub.ops.len() as u32;
        let depth = self.cur().scope_depth;
        self.cur().loops.push(LoopCtx {
            label,
            scope_depth: depth,
            break_jumps: vec![exit_j],
            next_jumps: Vec::new(),
            redo_target,
        });

        let body_dst = self.cur().alloc_reg();
        self.compile_block_stmts_inner(body, Context::Void, body_dst, true, None, false)?;
        self.cur().free_to(body_dst);

        let cont_target = self.cur().sub.ops.len() as u32;
        if let Some(cb) = continue_block {
            let cdst = self.cur().alloc_reg();
            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
            self.cur().free_to(cdst);
        }
        self.cur().sub.emit(Op::Jump { target: loop_start }, line);

        let end = self.cur().sub.ops.len() as u32;
        let lctx = self.cur().loops.pop().unwrap();
        self.finish_loop(lctx, end, cont_target);
        if has_cond_decl {
            self.pop_scope(line);
        }
        Ok(())
    }

    fn finish_loop(&mut self, lctx: LoopCtx, end: u32, next_ip: u32) {
        let redo_ip = lctx.redo_target;
        let label = lctx.label;
        for j in lctx.break_jumps {
            self.cur().sub.patch_jump(j, end);
        }
        for j in lctx.next_jumps {
            self.cur().sub.patch_jump(j, next_ip);
        }
        let label_sym = label
            .map(|lbl| self.interner.intern(&lbl))
            .unwrap_or(SymId::EMPTY);
        self.cur().sub.loop_table.push(crate::bytecode::LoopEntry {
            label: label_sym,
            start_ip: redo_ip,
            end_ip: end,
            break_ip: end,
            next_ip,
            redo_ip,
        });
    }

    fn compile_while_cond(&mut self, expr: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        if is_defins_source(expr) {
            let v = self.cur().alloc_reg();
            self.compile_expr(expr, Context::Scalar, v)?;
            self.cur().sub.emit(
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src: v,
                },
                line,
            );
            self.cur().sub.emit(Op::IsDefined { dst, src: v }, line);
            self.cur().free_to(v);
            return Ok(());
        }
        if matches!(
            &expr.kind,
            ExprKind::Binary { op: BinOp::Assign, lhs, rhs }
                if is_defins_source(rhs) && !is_list_like_lvalue(lhs)
        ) {
            self.compile_expr(expr, Context::Scalar, dst)?;
            self.cur().sub.emit(Op::IsDefined { dst, src: dst }, line);
            return Ok(());
        }
        self.compile_expr(expr, Context::Scalar, dst)
    }

    #[cold]
    #[inline(never)]
    fn maybe_emit_proto_warning(&mut self, sub_name: &str, proto: &str, line: u32) {
        if !(self.cur().uses_warnings && (self.cur().warnings_mask & warn_flags::ILLEGALPROTO) != 0) {
            return;
        }
        let mut msg: Option<String> = None;
        let bytes = proto.as_bytes();
        let mut i = 0usize;
        let mut saw_slurpy: Option<char> = None;
        let mut saw_underscore = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if let Some(sl) = saw_slurpy {
                msg = Some(format!(
                    "Prototype after '{}' for {} : {} at {} line {}.\n",
                    sl,
                    sub_name,
                    proto,
                    self.interner.resolve(self.file),
                    line
                ));
                break;
            }
            if saw_underscore && !matches!(b, b';' | b'@' | b'%') {
                msg = Some(format!(
                    "Illegal character after '_' in prototype for {} : {} at {} line {}.\n",
                    sub_name,
                    proto,
                    self.interner.resolve(self.file),
                    line
                ));
                break;
            }
            match b {
                b'$' | b'*' | b'&' | b';' | b'+' => {
                    saw_underscore = false;
                    i += 1;
                }
                b'_' => {
                    saw_underscore = true;
                    i += 1;
                }
                b'@' | b'%' => {
                    saw_slurpy = Some(b as char);
                    saw_underscore = false;
                    i += 1;
                }
                b'\\' => {
                    saw_underscore = false;
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                        while i < bytes.len() && bytes[i] != b']' {
                            if !matches!(bytes[i], b'$' | b'@' | b'%' | b'*' | b'&') {
                                msg = Some(format!(
                                    "Illegal character in prototype for {} : {} at {} line {}.\n",
                                    sub_name,
                                    proto,
                                    self.interner.resolve(self.file),
                                    line
                                ));
                                break;
                            }
                            i += 1;
                        }
                        if msg.is_some() {
                            break;
                        }
                        if i < bytes.len() && bytes[i] == b']' {
                            i += 1;
                        }
                    } else if i < bytes.len() && matches!(bytes[i], b'$' | b'@' | b'%' | b'*' | b'&') {
                        i += 1;
                    } else {
                        msg = Some(format!(
                            "Illegal character in prototype for {} : {} at {} line {}.\n",
                            sub_name,
                            proto,
                            self.interner.resolve(self.file),
                            line
                        ));
                        break;
                    }
                }
                _ => {
                    msg = Some(format!(
                        "Illegal character in prototype for {} : {} at {} line {}.\n",
                        sub_name,
                        proto,
                        self.interner.resolve(self.file),
                        line
                    ));
                    break;
                }
            }
        }
        let Some(warn_msg) = msg else {
            return;
        };
        let fid = self.subs.len() as u32;
        let begin_sym = self.interner.intern("BEGIN");
        let pkg = self.cur().package;
        let mut sub = CompiledSub::new(fid, begin_sym, pkg, self.file);
        sub.uses_warnings = true;
        sub.warnings_mask = self.cur().warnings_mask;
        let sidx = sub.const_strs.len() as u16;
        sub.const_strs.push(warn_msg);
        sub.emit(Op::LoadStr { dst: 0, idx: sidx }, line);
        sub.emit(Op::ClearList, line);
        sub.emit(Op::PushList { src: 0 }, line);
        sub.emit(
            Op::CallBuiltin {
                dst: 0,
                id: BuiltinId::Warn as u16,
                fh_reg: u16::MAX,
                ctx: Context::Void,
            },
            line,
        );
        sub.emit(Op::Return { src: 0, has_val: false, from_list: false }, line);
        sub.num_regs = 1;
        self.subs.push(sub);
        self.push_begin_with_hints(fid);
    }

    fn try_emit_fused_num_branch(&mut self, cond: &Expr, line: u32) -> Result<Option<usize>, String> {
        let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
            return Ok(None);
        };
        let cmp = match op {
            BinOp::NumLt => 0u8,
            BinOp::NumLe => 1,
            BinOp::NumGt => 2,
            BinOp::NumGe => 3,
            BinOp::NumEq => 4,
            BinOp::NumNe => 5,
            _ => return Ok(None),
        };
        let mark = self.cur().next_reg;
        let a = if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &lhs.kind {
            if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                lr
            } else {
                let r = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, r)?;
                r
            }
        } else {
            let r = self.cur().alloc_reg();
            self.compile_expr(lhs, Context::Scalar, r)?;
            r
        };
        let b = if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &rhs.kind {
            if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                lr
            } else {
                let r = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, r)?;
                r
            }
        } else {
            let r = self.cur().alloc_reg();
            self.compile_expr(rhs, Context::Scalar, r)?;
            r
        };
        let j = self.cur().sub.emit(
            Op::JumpUnlessNumCmp {
                cmp,
                a,
                b,
                target: 0,
            },
            line,
        );
        self.cur().free_to(mark);
        Ok(Some(j))
    }

    fn emit_hash_inc(
        &mut self,
        target: Reg,
        index: &Expr,
        delta: i8,
        dst: Reg,
        is_post: bool,
        want_val: bool,
        magic_str: bool,
        line: u32,
    ) -> Result<(), String> {
        let mark = self.cur().next_reg;
        if let Some((affix, rhs_expr, is_suffix)) = match_const_affix_concat(index) {
            let sidx = self.cur().sub.add_const_str(affix.to_owned());
            let er = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &rhs_expr.kind {
                if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                    klr
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(rhs_expr, Context::Scalar, t)?;
                    t
                }
            } else {
                let t = self.cur().alloc_reg();
                self.compile_expr(rhs_expr, Context::Scalar, t)?;
                t
            };
            self.cur().sub.emit(
                Op::HashIncConcatConst {
                    target,
                    str_idx: sidx,
                    src: er,
                    delta,
                    dst,
                    is_post,
                    want_val,
                    magic_str,
                    is_suffix,
                },
                line,
            );
            self.cur().free_to(mark);
            return Ok(());
        }
        if let Some((expr_a, sep_opt, expr_b)) = match_concat2(index) {
            let sep_idx = if let Some(sep) = sep_opt {
                self.cur().sub.add_const_str(sep.to_owned())
            } else {
                u16::MAX
            };
            let ra = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &expr_a.kind {
                if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                    klr
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(expr_a, Context::Scalar, t)?;
                    t
                }
            } else {
                let t = self.cur().alloc_reg();
                self.compile_expr(expr_a, Context::Scalar, t)?;
                t
            };
            let rb = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &expr_b.kind {
                if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                    klr
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(expr_b, Context::Scalar, t)?;
                    t
                }
            } else {
                let t = self.cur().alloc_reg();
                self.compile_expr(expr_b, Context::Scalar, t)?;
                t
            };
            self.cur().sub.emit(
                Op::HashIncConcat2 {
                    target,
                    a: ra,
                    sep_idx,
                    b: rb,
                    delta,
                    dst,
                    is_post,
                    want_val,
                    magic_str,
                },
                line,
            );
            self.cur().free_to(mark);
            return Ok(());
        }
        let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &index.kind {
            if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                klr
            } else {
                let t = self.cur().alloc_reg();
                self.compile_expr(index, Context::Scalar, t)?;
                t
            }
        } else {
            let t = self.cur().alloc_reg();
            self.compile_expr(index, Context::Scalar, t)?;
            t
        };
        self.cur().sub.emit(
            Op::HashInc {
                target,
                key: kr,
                delta,
                dst,
                is_post,
                want_val,
                magic_str,
            },
            line,
        );
        self.cur().free_to(mark);
        Ok(())
    }

    fn match_counted_for(&mut self, cond: &Expr, step: &Expr) -> Option<(String, Reg, BinOp, Expr, i8)> {
        let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
            return None;
        };
        if !matches!(op, BinOp::NumLt | BinOp::NumLe | BinOp::NumGt | BinOp::NumGe) {
            return None;
        }
        let ExprKind::Var { sigil: VarSigil::Scalar, name: cname } = &lhs.kind else {
            return None;
        };
        let VarResolution::Local(i_reg, false) = self.resolve_var_target(VarSigil::Scalar, cname) else {
            return None;
        };
        let step_dir = match &step.kind {
            ExprKind::Unary { op: sop, operand } => {
                let d = match sop {
                    UnOp::PreInc | UnOp::PostInc => 1i8,
                    UnOp::PreDec | UnOp::PostDec => -1i8,
                    _ => return None,
                };
                let ExprKind::Var { sigil: VarSigil::Scalar, name: sname } = &operand.kind else {
                    return None;
                };
                if sname != cname {
                    return None;
                }
                d
            }
            ExprKind::Binary { op: sop @ (BinOp::AddAssign | BinOp::SubAssign), lhs: slhs, rhs: srhs } => {
                let ExprKind::Var { sigil: VarSigil::Scalar, name: sname } = &slhs.kind else {
                    return None;
                };
                if sname != cname {
                    return None;
                }
                let ExprKind::Int(k) = srhs.kind else {
                    return None;
                };
                if !(1..=127).contains(&k) {
                    return None;
                }
                if *sop == BinOp::AddAssign { k as i8 } else { -(k as i8) }
            }
            _ => return None,
        };
        if step_dir > 0 && !matches!(op, BinOp::NumLt | BinOp::NumLe) {
            return None;
        }
        if step_dir < 0 && !matches!(op, BinOp::NumGt | BinOp::NumGe) {
            return None;
        }
        Some((cname.clone(), i_reg, *op, rhs.as_ref().clone(), step_dir))
    }

    fn compile_c_for(
        &mut self,
        init: Option<&Expr>,
        cond: Option<&Expr>,
        step: Option<&Expr>,
        body: &[Stmt],
        continue_block: Option<&[Stmt]>,
        label: Option<String>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let cfor_start = self.cur().sub.ops.len() as u32;
        if let Some(ref lbl) = label {
            self.cur().labels.insert(lbl.clone(), cfor_start);
        }
        self.push_scope();
        let has_local_hdr = init.map(expr_contains_local_in_scope).unwrap_or(false)
            || cond.map(expr_contains_local_in_scope).unwrap_or(false)
            || step.map(expr_contains_local_in_scope).unwrap_or(false);
        if has_local_hdr {
            self.cur().sub.emit(Op::PushLocalMark, line);
            if let Some(top) = self.cur().scope_stack.last_mut() {
                top.has_local_mark = true;
            }
        }
        if let Some(i) = init {
            let r = self.cur().alloc_reg();
            self.compile_expr(i, Context::Void, r)?;
            self.cur().free_to(r);
        }

        // Fast path: general counted integer loop (`for (...; $i <op> limit; $i++)` / `$i--`)
        // Hoists `limit` out of the loop and uses a single `ForIntStep` back-edge instruction.
        if continue_block.is_none() {
            if let (Some(c), Some(s)) = (cond, step) {
                if let Some((i_name, i_reg, cmp_op, limit_expr, step_dir)) = self.match_counted_for(c, s) {
                    let _ = i_name;
                    let limit_reg = self.cur().alloc_reg();
                    let is_local_limit = if let ExprKind::Var { sigil: VarSigil::Scalar, name: lname } = &limit_expr.kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, lname) {
                            Some(lr)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let lim_r = if let Some(lr) = is_local_limit {
                        self.cur().free_to(limit_reg);
                        lr
                    } else {
                        self.compile_expr(&limit_expr, Context::Scalar, limit_reg)?;
                        // Pin limit_reg for the duration of the loop so temporaries never clobber it
                        let d = self.cur().scope_depth;
                        let seq = self.cur().next_seq();
                        self.cur().locals.push(LocalVar {
                            sigil: VarSigil::Scalar,
                            name: "\x00loop_limit".to_owned(),
                            reg: limit_reg,
                            depth: d,
                            is_cell: false,
                            seq,
                        });
                        limit_reg
                    };

                    let (cmp_code, inclusive) = match cmp_op {
                        BinOp::NumLt => (0u8, false),
                        BinOp::NumLe => (1u8, true),
                        BinOp::NumGt => (2u8, false),
                        BinOp::NumGe => (3u8, true),
                        _ => unreachable!(),
                    };
                    let initial_guard = self.cur().sub.emit(
                        Op::JumpUnlessNumCmp {
                            cmp: cmp_code,
                            a: i_reg,
                            b: lim_r,
                            target: 0,
                        },
                        line,
                    );
                    let body_start = self.cur().sub.ops.len() as u32;
                    let depth = self.cur().scope_depth;
                    self.cur().loops.push(LoopCtx {
                        label,
                        scope_depth: depth,
                        break_jumps: vec![initial_guard],
                        next_jumps: Vec::new(),
                        redo_target: body_start,
                    });
                    let bdst = self.cur().alloc_reg();
                    let leading_my = leading_unconditional_my_scalars(body);
                    let mut keep_str_range: Option<(Reg, u16)> = None;
                    if !leading_my.is_empty()
                        && !body_has_dynamic_eval(body)
                        && !stmts_contain_local_in_scope(body)
                    {
                        self.push_scope();
                        let body_depth = self.cur().scope_depth;
                        if body.is_empty() {
                            self.cur().sub.emit(Op::LoadUndef { dst: bdst }, 0);
                        } else {
                            for stmt in body {
                                self.compile_stmt(stmt, Context::Void, bdst)?;
                            }
                        }
                        let mut body_locals = Vec::new();
                        let mut all_safe = true;
                        while let Some(last) = self.cur().locals.last() {
                            if last.depth == body_depth {
                                let loc = self.cur().locals.pop().unwrap();
                                if loc.is_cell
                                    || loc.sigil != VarSigil::Scalar
                                    || !leading_my.iter().any(|n| n == &loc.name)
                                {
                                    all_safe = false;
                                }
                                body_locals.push(loc.reg);
                            } else {
                                break;
                            }
                        }
                        while let Some(last) = self.cur().our_vars.last() {
                            if last.3 == body_depth {
                                self.cur().our_vars.pop();
                            } else {
                                break;
                            }
                        }
                        let b_line = body.last().map(|s| s.line).unwrap_or(line);
                        if !body_locals.is_empty() {
                            let contiguous = body_locals.len() >= 1
                                && body_locals.windows(2).all(|w| w[0] == w[1] + 1);
                            if all_safe && contiguous {
                                let start = *body_locals.last().unwrap();
                                let count = body_locals.len() as u16;
                                self.cur().sub.emit(Op::ClearRegsKeepStr { start, count }, b_line);
                                keep_str_range = Some((start, count));
                            } else if body_locals.len() >= 2 && contiguous {
                                let start = *body_locals.last().unwrap();
                                self.cur().sub.emit(
                                    Op::ClearRegs {
                                        start,
                                        count: body_locals.len() as u16,
                                    },
                                    b_line,
                                );
                            } else {
                                for r in body_locals {
                                    self.cur().sub.emit(Op::ClearReg { reg: r }, b_line);
                                }
                                self.cur().sub.emit(Op::DrainDestroys, b_line);
                            }
                        }
                        let _ = self.cur().scope_stack.pop();
                        self.cur().scope_depth -= 1;
                    } else {
                        self.compile_block_stmts(body, Context::Void, bdst, true)?;
                    }
                    self.cur().free_to(bdst);

                    let step_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.emit(
                        Op::ForIntStep {
                            idx: i_reg,
                            limit: lim_r,
                            step: step_dir,
                            inclusive,
                            loop_target: body_start,
                        },
                        line,
                    );
                    if let Some((start, count)) = keep_str_range {
                        self.cur().sub.emit(Op::ClearRegs { start, count }, line);
                    }
                    let end = self.cur().sub.ops.len() as u32;
                    let lctx = self.cur().loops.pop().unwrap();
                    self.finish_loop(lctx, end, step_pc);
                    self.pop_scope(line);
                    return Ok(());
                }
            }
        }

        let loop_start = self.cur().sub.ops.len() as u32;
        let mut break_jumps = Vec::new();
        if let Some(c) = cond {
            if is_defins_source(c)
                || matches!(
                    &c.kind,
                    ExprKind::Binary { op: BinOp::Assign, lhs, rhs }
                        if is_defins_source(rhs) && !is_list_like_lvalue(lhs)
                )
            {
                let j = self.compile_cfor_defins_cond(c, ctx, dst, line)?;
                break_jumps.push(j);
            } else if ctx != Context::Void {
                self.compile_expr(c, Context::Scalar, dst)?;
                break_jumps.push(self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line));
            } else if let Some(j) = self.try_emit_fused_num_branch(c, line)? {
                break_jumps.push(j);
            } else {
                let cr = self.cur().alloc_reg();
                self.compile_expr(c, Context::Scalar, cr)?;
                break_jumps.push(self.cur().sub.emit(Op::JumpIfFalse { cond: cr, target: 0 }, line));
                self.cur().free_to(cr);
            }
        }
        let redo_target = self.cur().sub.ops.len() as u32;
        let depth = self.cur().scope_depth;
        self.cur().loops.push(LoopCtx {
            label,
            scope_depth: depth,
            break_jumps,
            next_jumps: Vec::new(),
            redo_target,
        });
        let bdst = self.cur().alloc_reg();
        self.compile_block_stmts_inner(body, Context::Void, bdst, true, None, false)?;
        self.cur().free_to(bdst);

        let cont_target = self.cur().sub.ops.len() as u32;
        if let Some(cb) = continue_block {
            let cdst = self.cur().alloc_reg();
            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
            self.cur().free_to(cdst);
        }
        if let Some(s) = step {
            let sr = self.cur().alloc_reg();
            self.compile_expr(s, Context::Void, sr)?;
            self.cur().free_to(sr);
        }
        self.cur().sub.emit(Op::Jump { target: loop_start }, line);

        let end = self.cur().sub.ops.len() as u32;
        let lctx = self.cur().loops.pop().unwrap();
        self.finish_loop(lctx, end, cont_target);
        self.pop_scope(line);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_stmt_cold(&mut self, stmt: &Stmt, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = stmt.line;
        match &stmt.kind {
            StmtKind::TryCatch {
                try_body,
                catch_var,
                catch_body,
                catch_line,
            } => {
                if (self.cur().warnings_mask & warn_flags::TRY_OFF) == 0 {
                    let fname = self.interner.resolve(self.file).to_owned();
                    let w1 = format!("try/catch is experimental at {} line {}.\n", fname, line);
                    let w2 = format!("try/catch is experimental at {} line {}.\n", fname, catch_line);
                    let fid = self.subs.len() as u32;
                    let begin_sym = self.interner.intern("BEGIN");
                    let pkg = self.cur().package;
                    let mut sub = CompiledSub::new(fid, begin_sym, pkg, self.file);
                    let i1 = sub.add_const_str(w1);
                    let i2 = sub.add_const_str(w2);
                    sub.emit(Op::LoadStr { dst: 0, idx: i1 }, line);
                    sub.emit(Op::ClearList, line);
                    sub.emit(Op::PushList { src: 0 }, line);
                    sub.emit(Op::CallBuiltin { dst: 1, id: BuiltinId::Warn as u16, fh_reg: u16::MAX, ctx: Context::Void }, line);
                    sub.emit(Op::LoadStr { dst: 0, idx: i2 }, *catch_line);
                    sub.emit(Op::ClearList, *catch_line);
                    sub.emit(Op::PushList { src: 0 }, *catch_line);
                    sub.emit(Op::CallBuiltin { dst: 1, id: BuiltinId::Warn as u16, fh_reg: u16::MAX, ctx: Context::Void }, *catch_line);
                    sub.emit(Op::Return { src: 0, has_val: false, from_list: false }, *catch_line);
                    sub.num_regs = 2;
                    self.subs.push(sub);
                    self.push_begin_with_hints(fid);
                }
                // Localize `$@` across the entire `try { ... } catch ($e) { ... }` construct,
                // tracked on `scope_stack` so `last`/`next`/`redo`/`return` unwind cleanly!
                self.push_scope();
                if let Some(st) = self.cur().scope_stack.last_mut() {
                    st.has_local_mark = true;
                    st.has_try = true;
                }
                self.cur().sub.emit(Op::PushLocalMark, line);
                self.cur().sub.emit(
                    Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::EVAL_ERR,
                    },
                    line,
                );
                let catch_jmp = self.cur().sub.emit(
                    Op::PushTry { catch_target: 0, dst: Reg::MAX },
                    line,
                );
                if ctx == Context::List && !stmts_is_list_capable(try_body) {
                    self.compile_block_stmts(try_body, Context::Scalar, dst, true)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::PushList { src: dst }, line);
                } else {
                    self.compile_block_stmts(try_body, ctx, dst, true)?;
                }
                // `pop_scope` emits `Op::PopTry` then `Op::PopLocalMark`
                self.pop_scope(line);
                let end_jmp = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                let catch_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(catch_jmp, catch_pc);
                self.push_scope();
                if let Some(st) = self.cur().scope_stack.last_mut() {
                    st.has_local_mark = true;
                }
                let (ev_reg, is_cell) = self.cur().declare_local(VarSigil::Scalar, catch_var, *catch_line);
                let err_val_r = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::LoadGlobal {
                        dst: err_val_r,
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::EVAL_ERR,
                    },
                    *catch_line,
                );
                if is_cell {
                    self.cur().sub.emit(Op::NewCell { dst: ev_reg, init: err_val_r }, *catch_line);
                } else {
                    self.cur().sub.emit(Op::Move { dst: ev_reg, src: err_val_r }, *catch_line);
                }
                // Inside catch($e), `$@` is empty string ""
                let empty_idx = self.cur().sub.add_const_str(String::new());
                self.cur().sub.emit(Op::LoadStr { dst: err_val_r, idx: empty_idx }, *catch_line);
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::EVAL_ERR,
                        src: err_val_r,
                    },
                    *catch_line,
                );
                self.cur().free_to(err_val_r);
                if ctx == Context::List && !stmts_is_list_capable(catch_body) {
                    self.compile_block_stmts(catch_body, Context::Scalar, dst, false)?;
                    self.cur().sub.emit(Op::ClearList, *catch_line);
                    self.cur().sub.emit(Op::PushList { src: dst }, *catch_line);
                } else {
                    self.compile_block_stmts(catch_body, ctx, dst, false)?;
                }
                // `pop_scope` emits `Op::PopLocalMark` to restore outer `$@`
                self.pop_scope(*catch_line);

                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(end_jmp, end_pc);
                Ok(())
            }
            StmtKind::Given { topic, body } => {
                self.cur().sub.emit(Op::PushLocalMark, line);
                self.cur().sub.emit(
                    Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                    },
                    line,
                );
                let tr = self.cur().alloc_reg();
                self.compile_expr(topic, Context::Scalar, tr)?;
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                        src: tr,
                    },
                    line,
                );
                self.cur().free_to(tr);

                let scope_depth = self.cur().scope_depth;
                let redo_target = self.cur().sub.ops.len() as u32;
                self.cur().loops.push(LoopCtx {
                    label: Some("__GIVEN__".to_owned()),
                    scope_depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                self.compile_block_stmts(body, ctx, dst, true)?;
                let lctx = self.cur().loops.pop().unwrap();
                let end = self.cur().sub.ops.len() as u32;
                for j in lctx.break_jumps {
                    self.cur().sub.patch_jump(j, end);
                }
                for j in lctx.next_jumps {
                    self.cur().sub.patch_jump(j, end);
                }
                self.cur().sub.emit(Op::PopLocalMark, line);
                Ok(())
            }
            StmtKind::When { cond, body } => {
                let c = self.cur().alloc_reg();
                match &cond.kind {
                    ExprKind::Match { .. } | ExprKind::Subst { .. } => {
                        self.compile_expr(cond, Context::Scalar, c)?;
                    }
                    ExprKind::Undef => {
                        let us = self.cur().alloc_reg();
                        self.emit_load_scalar_var("_", us, line);
                        self.cur().sub.emit(Op::IsDefined { dst: c, src: us }, line);
                        self.cur().sub.emit(Op::Not { dst: c, src: c }, line);
                        self.cur().free_to(us);
                    }
                    ExprKind::Int(_) | ExprKind::Float(_) => {
                        let us = self.cur().alloc_reg();
                        let rhs = self.cur().alloc_reg();
                        self.emit_load_scalar_var("_", us, line);
                        self.compile_expr(cond, Context::Scalar, rhs)?;
                        self.cur().sub.emit(Op::NumEq { dst: c, a: us, b: rhs }, line);
                        self.cur().free_to(us);
                    }
                    ExprKind::Str(_) | ExprKind::InterpStr(_) => {
                        let us = self.cur().alloc_reg();
                        let rhs = self.cur().alloc_reg();
                        self.emit_load_scalar_var("_", us, line);
                        self.compile_expr(cond, Context::Scalar, rhs)?;
                        self.cur().sub.emit(Op::StrEq { dst: c, a: us, b: rhs }, line);
                        self.cur().free_to(us);
                    }
                    ExprKind::Binary { .. } | ExprKind::Unary { .. } | ExprKind::Call { .. } => {
                        self.compile_expr(cond, Context::Scalar, c)?;
                    }
                    _ => {
                        let us = self.cur().alloc_reg();
                        let rhs = self.cur().alloc_reg();
                        self.emit_load_scalar_var("_", us, line);
                        self.compile_expr(cond, Context::Scalar, rhs)?;
                        self.cur().sub.emit(Op::SmartMatch { dst: c, topic: us, pat: rhs }, line);
                        self.cur().free_to(us);
                    }
                }
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                let when_scope_depth = self.cur().scope_depth;
                let when_redo = self.cur().sub.ops.len() as u32;
                self.cur().loops.push(LoopCtx {
                    label: Some("__WHEN__".to_owned()),
                    scope_depth: when_scope_depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target: when_redo,
                });
                self.compile_block_stmts(body, ctx, dst, true)?;
                let wctx = self.cur().loops.pop().unwrap();
                if let Ok(target_idx) = self.find_loop(Some("__GIVEN__")) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].break_jumps.push(j);
                }
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, after);
                for j in wctx.next_jumps {
                    self.cur().sub.patch_jump(j, after);
                }
                Ok(())
            }
            StmtKind::Default { body } => {
                self.compile_block_stmts(body, ctx, dst, true)?;
                if let Ok(target_idx) = self.find_loop(Some("__GIVEN__")) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].break_jumps.push(j);
                }
                Ok(())
            }
            StmtKind::Break => {
                if let Ok(target_idx) = self.find_loop(Some("__GIVEN__")) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].break_jumps.push(j);
                } else {
                    let mr = self.cur().alloc_reg();
                    let idx = self.cur().sub.add_const_str("Can't \"break\" outside a given block\n".to_owned());
                    self.cur().sub.emit(Op::LoadStr { dst: mr, idx }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::PushList { src: mr }, line);
                    self.cur().sub.emit(Op::CallBuiltin { dst: mr, id: BuiltinId::Die as u16, fh_reg: u16::MAX, ctx: Context::Void }, line);
                    self.cur().free_to(mr);
                }
                Ok(())
            }
            StmtKind::ContinueWhen => {
                if let Ok(target_idx) = self.find_loop(Some("__WHEN__")) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].next_jumps.push(j);
                } else {
                    let mr = self.cur().alloc_reg();
                    let idx = self.cur().sub.add_const_str("Can't \"continue\" outside a when block\n".to_owned());
                    self.cur().sub.emit(Op::LoadStr { dst: mr, idx }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::PushList { src: mr }, line);
                    self.cur().sub.emit(Op::CallBuiltin { dst: mr, id: BuiltinId::Die as u16, fh_reg: u16::MAX, ctx: Context::Void }, line);
                    self.cur().free_to(mr);
                }
                Ok(())
            }
            StmtKind::FormatDef { name, lines } => {
                let mut fstmts: Vec<Stmt> = Vec::with_capacity(lines.len() + 2);
                fstmts.push(Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name: "^A".to_owned(),
                                },
                                line,
                            }),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Str(String::new()),
                                line,
                            }),
                        },
                        line,
                    }),
                    line,
                });
                for (pic, exprs) in lines {
                    let mut fargs = Vec::with_capacity(1 + exprs.len());
                    fargs.push(Expr {
                        kind: ExprKind::Str(pic.clone()),
                        line,
                    });
                    fargs.extend(exprs.iter().cloned());
                    fstmts.push(Stmt {
                        kind: StmtKind::Expr(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("formline".to_owned()),
                                    line,
                                }),
                                filehandle: None,
                                args: fargs,
                            },
                            line,
                        }),
                        line,
                    });
                }
                fstmts.push(Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Return(Some(Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: "^A".to_owned(),
                            },
                            line,
                        }))),
                        line,
                    }),
                    line,
                });
                let pkg = self.cur().package;
                let anon_name = self.interner.intern(&format!("__FORMAT_{}", name));
                let fid = self.compile_sub_body(anon_name, pkg, &fstmts, true)?;
                let pidx = self.cur().sub.sub_protos.len() as u16;
                self.cur().sub.sub_protos.push(fid);
                let cr = self.cur().alloc_reg();
                let nr = self.cur().alloc_reg();
                let nidx = self.cur().sub.add_const_str(name.clone());
                self.cur().sub.emit(Op::LoadStr { dst: nr, idx: nidx }, line);
                self.cur().sub.emit(Op::MakeClosure { dst: cr, proto_idx: pidx }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: nr }, line);
                self.cur().sub.emit(Op::PushList { src: cr }, line);
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst,
                        id: BuiltinId::Format as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Void,
                    },
                    line,
                );
                self.cur().free_to(cr);
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_foreach(
        &mut self,
        var: Option<&Expr>,
        decl: Option<DeclKind>,
        list: &Expr,
        body: &[Stmt],
        continue_block: Option<&[Stmt]>,
        label: Option<String>,
        line: u32,
    ) -> Result<(), String> {
        let fe_start = self.cur().sub.ops.len() as u32;
        if let Some(ref lbl) = label {
            self.cur().labels.insert(lbl.clone(), fe_start);
        }
        self.push_scope();
        // Fast path: `for (!expr)` aliases loop var directly to canonical read-only `sv_yes`/`sv_no` cell.
        if decl.is_none() {
            let loop_global_target = match var {
                None => Some((SymId::MAIN, SymId::UNDERSCORE)),
                Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name: lvn }, .. }) => {
                    if let VarResolution::Global(lpkg, lsym) = self.resolve_var_target(VarSigil::Scalar, lvn) {
                        Some((lpkg, lsym))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let not_inner = match &list.kind {
                ExprKind::Unary { op: UnOp::Not, operand } => Some(operand.as_ref()),
                ExprKind::List(items) if items.len() == 1 => {
                    if let ExprKind::Unary { op: UnOp::Not, operand } = &items[0].kind {
                        Some(operand.as_ref())
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let (Some((lpkg, lsym)), Some(inner)) = (loop_global_target, not_inner) {
                if let Some(top) = self.cur().scope_stack.last_mut() {
                    if !top.has_local_mark {
                        top.has_local_mark = true;
                        self.cur().sub.emit(Op::PushLocalMark, line);
                    }
                }
                self.cur().sub.emit(
                    Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                    },
                    line,
                );
                let cr = self.cur().alloc_reg();
                self.compile_expr(inner, Context::Scalar, cr)?;
                let ref_r = self.cur().alloc_reg();
                let skip_t = self.cur().sub.emit(Op::JumpIfTrue { cond: cr, target: 0 }, line);
                self.cur().sub.emit(Op::MakeConstRef { dst: ref_r, kind: 1 }, line);
                let done_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let t_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip_t, t_pc);
                self.cur().sub.emit(Op::MakeConstRef { dst: ref_r, kind: 2 }, line);
                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(done_j, end_pc);
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                        src: ref_r,
                    },
                    line,
                );
                self.cur().free_to(cr);
                let redo_target = self.cur().sub.ops.len() as u32;
                let depth = self.cur().scope_depth;
                self.cur().loops.push(LoopCtx {
                    label,
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                let bdst = self.cur().alloc_reg();
                self.compile_block_stmts(body, Context::Void, bdst, true)?;
                self.cur().free_to(bdst);
                let cont_target = self.cur().sub.ops.len() as u32;
                if let Some(cb) = continue_block {
                    let cdst = self.cur().alloc_reg();
                    self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                    self.cur().free_to(cdst);
                }
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, cont_target);
                self.pop_scope(line);
                return Ok(());
            }
        }
        // Fast path: `for my $x (my $y)` or `for my $b ($a[0])` live lexical alias!
        if decl == Some(DeclKind::My) {
            if let Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name: lvn }, .. }) = var {
                let single_item = match &list.kind {
                    ExprKind::List(items) if items.len() == 1 => &items[0],
                    _ => list,
                };
                match &single_item.kind {
                    ExprKind::Decl { kind: DeclKind::My, target }
                        if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) =>
                    {
                        let ExprKind::Var { name: yname, .. } = &target.kind else { unreachable!() };
                        let dummy = self.cur().alloc_reg();
                        self.compile_decl(DeclKind::My, target, dummy, line)?;
                        self.cur().free_to(dummy);
                        if let VarResolution::Local(yr, true) = self.resolve_var_target(VarSigil::Scalar, yname) {
                            let (lr, _) = self.cur().declare_local(VarSigil::Scalar, lvn, line);
                            self.cur().sub.emit(Op::Move { dst: lr, src: yr }, line);
                            let redo_target = self.cur().sub.ops.len() as u32;
                            let depth = self.cur().scope_depth;
                            self.cur().loops.push(LoopCtx {
                                label,
                                scope_depth: depth,
                                break_jumps: Vec::new(),
                                next_jumps: Vec::new(),
                                redo_target,
                            });
                            let bdst = self.cur().alloc_reg();
                            self.compile_block_stmts(body, Context::Void, bdst, true)?;
                            self.cur().free_to(bdst);
                            let cont_target = self.cur().sub.ops.len() as u32;
                            if let Some(cb) = continue_block {
                                let cdst = self.cur().alloc_reg();
                                self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                                self.cur().free_to(cdst);
                            }
                            let end = self.cur().sub.ops.len() as u32;
                            let lctx = self.cur().loops.pop().unwrap();
                            self.finish_loop(lctx, end, cont_target);
                            self.pop_scope(line);
                            return Ok(());
                        }
                    }
                    ExprKind::Index { .. } => {
                        if self.cur().captured_names.contains(&(VarSigil::Scalar, lvn.clone())) {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.emit_lvalue_cell_arg(single_item, line)?;
                            let (lr, _) = self.cur().declare_local(VarSigil::Scalar, lvn, line);
                            self.cur().sub.emit(Op::PopListRaw { dst: lr }, line);
                            let redo_target = self.cur().sub.ops.len() as u32;
                            let depth = self.cur().scope_depth;
                            self.cur().loops.push(LoopCtx {
                                label,
                                scope_depth: depth,
                                break_jumps: Vec::new(),
                                next_jumps: Vec::new(),
                                redo_target,
                            });
                            let bdst = self.cur().alloc_reg();
                            self.compile_block_stmts(body, Context::Void, bdst, true)?;
                            self.cur().free_to(bdst);
                            let cont_target = self.cur().sub.ops.len() as u32;
                            if let Some(cb) = continue_block {
                                let cdst = self.cur().alloc_reg();
                                self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                                self.cur().free_to(cdst);
                            }
                            let end = self.cur().sub.ops.len() as u32;
                            let lctx = self.cur().loops.pop().unwrap();
                            self.finish_loop(lctx, end, cont_target);
                            self.pop_scope(line);
                            return Ok(());
                        }
                    }
                    ExprKind::Call { callee, args: sargs, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                            && (sargs.len() == 2 || sargs.len() == 3)
                            && is_mutable_substr_target(&sargs[0]) =>
                    {
                        let lr = self.cur().alloc_reg();
                        let tr = self.cur().alloc_reg();
                        self.compile_lvalue_cell_to_reg(&sargs[0], tr, line)?;
                        let off_r = self.cur().alloc_reg();
                        self.compile_expr(&sargs[1], Context::Scalar, off_r)?;
                        let len_r = if sargs.len() == 3 {
                            let r = self.cur().alloc_reg();
                            self.compile_expr(&sargs[2], Context::Scalar, r)?;
                            r
                        } else {
                            u16::MAX
                        };
                        self.cur().sub.emit(
                            Op::MakeLvalueSubstr { dst: lr, target: tr, off: off_r, len: len_r },
                            line,
                        );
                        self.cur().free_to(tr);
                        let seq = self.cur().next_seq();
                        let depth = self.cur().scope_depth;
                        self.cur().locals.push(LocalVar {
                            sigil: VarSigil::Scalar,
                            name: lvn.clone(),
                            reg: lr,
                            depth,
                            is_cell: true,
                            seq,
                        });
                        let redo_target = self.cur().sub.ops.len() as u32;
                        self.cur().loops.push(LoopCtx {
                            label,
                            scope_depth: depth,
                            break_jumps: Vec::new(),
                            next_jumps: Vec::new(),
                            redo_target,
                        });
                        let bdst = self.cur().alloc_reg();
                        self.compile_block_stmts(body, Context::Void, bdst, true)?;
                        self.cur().free_to(bdst);
                        let cont_target = self.cur().sub.ops.len() as u32;
                        if let Some(cb) = continue_block {
                            let cdst = self.cur().alloc_reg();
                            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                            self.cur().free_to(cdst);
                        }
                        let end = self.cur().sub.ops.len() as u32;
                        let lctx = self.cur().loops.pop().unwrap();
                        self.finish_loop(lctx, end, cont_target);
                        self.pop_scope(line);
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        // Fast path: `for ($global_scalar)` or `for $g ($global_scalar)` or `for (substr(...))` aliases loop var dynamically.
        if decl.is_none() {
            let loop_global_target = match var {
                None => Some((SymId::MAIN, SymId::UNDERSCORE)),
                Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name: lvn }, .. }) => {
                    if let VarResolution::Global(lpkg, lsym) = self.resolve_var_target(VarSigil::Scalar, lvn) {
                        Some((lpkg, lsym))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            // Fast path: `for (SCALAR_CONST)` (e.g. `use constant roref => \2; for (roref) { ... }`) aliases $_ to a read-only cell
            let cur_pkg = self.cur().package;
            let extract_const_sub = |e: &Expr, interner: &mut Interner, scalar_consts: &FxHashSet<(SymId, SymId)>| -> Option<String> {
                let w = match &e.kind {
                    ExprKind::Bareword(w) => w.as_str(),
                    ExprKind::Call { callee, args, filehandle: None } if args.is_empty() => {
                        if let ExprKind::Bareword(w) = &callee.kind { w.as_str() } else { return None }
                    }
                    _ => return None,
                };
                let sym = interner.intern(w);
                if scalar_consts.contains(&(cur_pkg, sym)) {
                    Some(w.to_owned())
                } else {
                    None
                }
            };
            let single_const_sub = match &list.kind {
                ExprKind::List(items) if items.len() == 1 => {
                    extract_const_sub(&items[0], self.interner, &self.scalar_const_subs)
                }
                _ => extract_const_sub(list, self.interner, &self.scalar_const_subs),
            };
            if let (Some((lpkg, lsym)), Some(ref cname)) = (loop_global_target, single_const_sub) {
                if let Some(top) = self.cur().scope_stack.last_mut() {
                    if !top.has_local_mark {
                        top.has_local_mark = true;
                        self.cur().sub.emit(Op::PushLocalMark, line);
                    }
                }
                self.cur().sub.emit(
                    Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                    },
                    line,
                );
                let val_r = self.cur().alloc_reg();
                let sym = self.interner.intern(cname);
                let cur_pkg = self.cur().package;
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(
                    Op::CallNamed {
                        dst: val_r,
                        name: sym,
                        pkg: cur_pkg,
                        ctx: Context::Scalar,
                    },
                    line,
                );
                self.cur().sub.emit(Op::MakeConstRef { dst: val_r, kind: 3 }, line);
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                        src: val_r,
                    },
                    line,
                );
                self.cur().free_to(val_r);
                let redo_target = self.cur().sub.ops.len() as u32;
                let depth = self.cur().scope_depth;
                self.cur().loops.push(LoopCtx {
                    label,
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                let bdst = self.cur().alloc_reg();
                self.compile_block_stmts(body, Context::Void, bdst, true)?;
                self.cur().free_to(bdst);
                let cont_target = self.cur().sub.ops.len() as u32;
                if let Some(cb) = continue_block {
                    let cdst = self.cur().alloc_reg();
                    self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                    self.cur().free_to(cdst);
                }
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, cont_target);
                self.pop_scope(line);
                return Ok(());
            }
            let single_substr = match &list.kind {
                ExprKind::Call { callee, args: sargs, filehandle: None }
                    if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                        && (sargs.len() == 2 || sargs.len() == 3)
                        && is_mutable_substr_target(&sargs[0]) =>
                {
                    Some(sargs.as_slice())
                }
                ExprKind::List(items) if items.len() == 1 => match &items[0].kind {
                    ExprKind::Call { callee, args: sargs, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                            && (sargs.len() == 2 || sargs.len() == 3)
                            && is_mutable_substr_target(&sargs[0]) =>
                    {
                        Some(sargs.as_slice())
                    }
                    _ => None,
                },
                _ => None,
            };
            if let (Some((lpkg, lsym)), Some(sargs)) = (loop_global_target, single_substr) {
                if let Some(top) = self.cur().scope_stack.last_mut() {
                    if !top.has_local_mark {
                        top.has_local_mark = true;
                        self.cur().sub.emit(Op::PushLocalMark, line);
                    }
                }
                self.cur().sub.emit(
                    Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                    },
                    line,
                );
                let mark = self.cur().next_reg;
                let tr = self.cur().alloc_reg();
                self.compile_lvalue_cell_to_reg(&sargs[0], tr, line)?;
                let off_r = self.cur().alloc_reg();
                self.compile_expr(&sargs[1], Context::Scalar, off_r)?;
                let len_r = if sargs.len() == 3 {
                    let r = self.cur().alloc_reg();
                    self.compile_expr(&sargs[2], Context::Scalar, r)?;
                    r
                } else {
                    u16::MAX
                };
                let lv_r = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::MakeLvalueSubstr { dst: lv_r, target: tr, off: off_r, len: len_r },
                    line,
                );
                self.cur().sub.emit(Op::MakeRef { dst: lv_r, src: lv_r }, line);
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg: lpkg,
                        name: lsym,
                        src: lv_r,
                    },
                    line,
                );
                self.cur().free_to(mark);
                let redo_target = self.cur().sub.ops.len() as u32;
                let depth = self.cur().scope_depth;
                self.cur().loops.push(LoopCtx {
                    label,
                    scope_depth: depth,
                    break_jumps: Vec::new(),
                    next_jumps: Vec::new(),
                    redo_target,
                });
                let bdst = self.cur().alloc_reg();
                self.compile_block_stmts(body, Context::Void, bdst, true)?;
                self.cur().free_to(bdst);
                let cont_target = self.cur().sub.ops.len() as u32;
                if let Some(cb) = continue_block {
                    let cdst = self.cur().alloc_reg();
                    self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                    self.cur().free_to(cdst);
                }
                let end = self.cur().sub.ops.len() as u32;
                let lctx = self.cur().loops.pop().unwrap();
                self.finish_loop(lctx, end, cont_target);
                self.pop_scope(line);
                return Ok(());
            }
            let single_var = match &list.kind {
                ExprKind::Var { sigil: VarSigil::Scalar, name } => Some((list as *const Expr as usize, name.as_str())),
                ExprKind::List(items) if items.len() == 1 => {
                    if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &items[0].kind {
                        Some((&items[0] as *const Expr as usize, name.as_str()))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let (Some((lpkg, lsym)), Some((ptr_id, vname))) = (loop_global_target, single_var) {
                if let VarResolution::Global(gpkg, gsym) = self.resolve_var_target(VarSigil::Scalar, vname) {
                    if (lpkg, lsym) != (gpkg, gsym) {
                        let _ = self.resolve_and_record(ptr_id, VarSigil::Scalar, vname, line);
                        if let Some(top) = self.cur().scope_stack.last_mut() {
                            if !top.has_local_mark {
                                top.has_local_mark = true;
                                self.cur().sub.emit(Op::PushLocalMark, line);
                            }
                        }
                        self.cur().sub.emit(
                            Op::SaveLocalGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg: lpkg,
                                name: lsym,
                            },
                            line,
                        );
                        let cell_r = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst: cell_r,
                                sigil: GlobalSigil::Scalar,
                                pkg: gpkg,
                                name: gsym,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::MakeRef { dst: cell_r, src: cell_r }, line);
                        self.cur().sub.emit(
                            Op::StoreGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg: lpkg,
                                name: lsym,
                                src: cell_r,
                            },
                            line,
                        );
                        self.cur().free_to(cell_r);
                        let redo_target = self.cur().sub.ops.len() as u32;
                        let depth = self.cur().scope_depth;
                        self.cur().loops.push(LoopCtx {
                            label,
                            scope_depth: depth,
                            break_jumps: Vec::new(),
                            next_jumps: Vec::new(),
                            redo_target,
                        });
                        let bdst = self.cur().alloc_reg();
                        self.compile_block_stmts(body, Context::Void, bdst, true)?;
                        self.cur().free_to(bdst);
                        let cont_target = self.cur().sub.ops.len() as u32;
                        if let Some(cb) = continue_block {
                            let cdst = self.cur().alloc_reg();
                            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                            self.cur().free_to(cdst);
                        }
                        let end = self.cur().sub.ops.len() as u32;
                        let lctx = self.cur().loops.pop().unwrap();
                        self.finish_loop(lctx, end, cont_target);
                        self.pop_scope(line);
                        return Ok(());
                    }
                }
            }
        }
        // Fast path: lazy counted integer range `for my $i (A..B) { ... }` (zero range array alloc!).
        if let (
            Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, .. }),
            Some(DeclKind::My),
            ExprKind::Binary { op: BinOp::Range, lhs, rhs },
        ) = (var, decl, &list.kind)
        {
            if let ExprKind::Int(start_n) = lhs.kind {
                if (INT48_MIN..=INT48_MAX).contains(&start_n) {
                    let (lr, is_cell) = self.cur().declare_local(VarSigil::Scalar, name, line);
                    if !is_cell {
                        let start_c = self.cur().sub.add_const_val(Value::from_i48_unchecked(start_n));
                        self.cur().sub.emit(Op::LoadConst { dst: lr, idx: start_c }, line);
                        let limit_reg = self.cur().alloc_reg();
                        self.compile_expr(rhs, Context::Scalar, limit_reg)?;

                        // Initial guard: skip loop completely if start > limit
                        let skip_jmp = self.cur().sub.emit(
                            Op::JumpUnlessNumCmp {
                                cmp: 1, // <=
                                a: lr,
                                b: limit_reg,
                                target: 0,
                            },
                            line,
                        );
                        let body_start = self.cur().sub.ops.len() as u32;
                        let depth = self.cur().scope_depth;
                        self.cur().loops.push(LoopCtx {
                            label,
                            scope_depth: depth,
                            break_jumps: vec![skip_jmp],
                            next_jumps: Vec::new(),
                            redo_target: body_start,
                        });
                        let bdst = self.cur().alloc_reg();
                        self.compile_block_stmts(body, Context::Void, bdst, true)?;
                        self.cur().free_to(bdst);
                        let cont_target = self.cur().sub.ops.len() as u32;
                        if let Some(cb) = continue_block {
                            let cdst = self.cur().alloc_reg();
                            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
                            self.cur().free_to(cdst);
                        }
                        self.cur().sub.emit(
                            Op::ForIntStep {
                                idx: lr,
                                limit: limit_reg,
                                step: 1,
                                inclusive: true,
                                loop_target: body_start,
                            },
                            line,
                        );
                        let end = self.cur().sub.ops.len() as u32;
                        let lctx = self.cur().loops.pop().unwrap();
                        self.finish_loop(lctx, end, cont_target);
                        self.cur().free_to(limit_reg);
                        self.pop_scope(line);
                        return Ok(());
                    }
                }
            }
        }

        // Fast zero-copy direct foreach over `@arr` or `@$aref` when the loop is strictly read-only
        // on both the loop variable and container (no calls/refs/mutations inside body/continue).
        let direct_foreach = match (var, decl) {
            (Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name: vname }, .. }), Some(DeclKind::My)) => {
                match &list.kind {
                    ExprKind::Var { sigil: VarSigil::Array, name: aname } if aname != "_" => {
                        if stmts_safe_direct_foreach(body, continue_block, vname, VarSigil::Array, aname) {
                            Some((VarSigil::Array, aname.as_str(), list as *const Expr as usize))
                        } else {
                            None
                        }
                    }
                    ExprKind::Deref { sigil: VarSigil::Array, operand } => {
                        if let ExprKind::Var { sigil: VarSigil::Scalar, name: rname } = &operand.kind {
                            if stmts_safe_direct_foreach(body, continue_block, vname, VarSigil::Scalar, rname) {
                                Some((VarSigil::Scalar, rname.as_str(), operand.as_ref() as *const Expr as usize))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        let list_has_substr = expr_has_mutable_substr(list);
        let list_is_kv_slice = matches!(&list.kind, ExprKind::Slice { is_kv: true, .. });
        let list_is_kv_lvalue_call = self.expr_lvalue_kv_slice_sub(list).is_some()
            || matches!(&list.kind, ExprKind::List(items) if items.len() == 1 && self.expr_lvalue_kv_slice_sub(&items[0]).is_some());
        let list_is_lvalue_call = !list_is_kv_lvalue_call
            && (self.expr_is_lvalue_sub_call(list)
                || matches!(&list.kind, ExprKind::List(items) if items.len() == 1 && self.expr_is_lvalue_sub_call(&items[0])));
        let list_is_const_literal = matches!(
            &list.kind,
            ExprKind::SpecialConst(SpecialConst::Package)
                | ExprKind::Str(_)
                | ExprKind::Int(_)
                | ExprKind::Float(_)
        );
        let list_is_glob_item = match &list.kind {
            ExprKind::Var { sigil: VarSigil::Glob, .. } => true,
            ExprKind::List(items) if items.len() == 1 => {
                matches!(&items[0].kind, ExprKind::Var { sigil: VarSigil::Glob, .. })
            }
            _ => false,
        };
        let list_is_bare_args = var.is_none()
            && match &list.kind {
                ExprKind::Var { sigil: VarSigil::Array, name } => name == "_",
                ExprKind::List(items) if items.len() == 1 => {
                    matches!(&items[0].kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == "_")
                }
                _ => false,
            };
        let list_arr = self.cur().alloc_reg();
        let alias_arr_reg = if let Some((sig, cname, ptr_id)) = direct_foreach {
            if sig == VarSigil::Array {
                self.emit_load_container_at(ptr_id, VarSigil::Array, cname, list_arr, line);
            } else {
                self.emit_load_scalar_var(cname, list_arr, line);
            }
            None
        } else if list_is_bare_args {
            self.emit_load_container(VarSigil::Array, "_", list_arr, line);
            None
        } else if !list_has_substr
            && !list_is_kv_slice
            && !list_is_kv_lvalue_call
            && !list_is_lvalue_call
            && matches!(
                &list.kind,
                ExprKind::Call { callee, args, filehandle: None }
                    if matches!(&callee.kind, ExprKind::Bareword(w) if w == "split")
                        && args.len() == 2
                        && matches!(
                            &args[0].kind,
                            ExprKind::Match { target: None, regex, negated: false }
                                if regex.interp_parts.is_none()
                                    && regex.flags.is_empty()
                                    && regex.pattern.is_empty()
                        )
            )
        {
            if let ExprKind::Call { args, .. } = &list.kind {
                self.cur().sub.emit(Op::NewArray { dst: list_arr }, line);
                let sr = self.cur().alloc_reg();
                self.compile_expr(&args[1], Context::Scalar, sr)?;
                let sep_idx = self.cur().sub.add_const_str(String::new());
                self.cur().sub.emit(
                    Op::SplitLitToArray {
                        dst_arr: list_arr,
                        src_str: sr,
                        sep_idx,
                    },
                    line,
                );
                self.cur().free_to(sr);
            }
            None
        } else {
            self.cur().sub.emit(Op::ClearList, line);
            if list_has_substr {
                self.compile_foreach_substr_list(list, line)?;
            } else if list_is_kv_slice {
                if let ExprKind::Slice { target, indices, is_hash, .. } = &list.kind {
                    self.compile_kv_slice_lvalue_list(target, indices, *is_hash, line)?;
                }
            } else if list_is_kv_lvalue_call {
                let lv_expr = match &list.kind {
                    ExprKind::List(items) => &items[0],
                    _ => list,
                };
                let r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(lv_expr, Context::List, r);
                self.next_call_is_lvalue = false;
                res?;
                self.cur().free_to(r);
            } else if list_is_lvalue_call {
                let lv_expr = match &list.kind {
                    ExprKind::List(items) => &items[0],
                    _ => list,
                };
                let r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(lv_expr, Context::Scalar, r);
                self.next_call_is_lvalue = false;
                res?;
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: r }, line);
                self.cur().free_to(r);
            } else {
                self.compile_list_expr(list)?;
            }
            self.cur().sub.emit(Op::NewArrayFromList { dst: list_arr }, line);

            // If iterating a bare array variable `@ary` or `reverse @ary`, retain a handle so loop-var mutations write back.
            if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &list.kind {
                if arr_name != "_" {
                    let ar = self.cur().alloc_reg();
                    self.emit_load_container_at(list as *const Expr as usize, VarSigil::Array, arr_name, ar, line);
                    Some((ar, false))
                } else {
                    None
                }
            } else if let ExprKind::Call { callee, args, filehandle: None } = &list.kind {
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "reverse") && args.len() == 1 {
                    if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &args[0].kind {
                        if arr_name != "_" {
                            let ar = self.cur().alloc_reg();
                            self.emit_load_container_at(&args[0] as *const Expr as usize, VarSigil::Array, arr_name, ar, line);
                            Some((ar, true))
                        } else {
                            None
                        }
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

        // Detect `@a = () for (1, 2, @a)` — watch arrays flattened in a mixed list if mutated by the loop body.
        let mut watched_arrays: Vec<(Reg, Reg)> = Vec::new();
        if let ExprKind::List(items) = &list.kind {
            let mut seen = FxHashSet::default();
            for it in items {
                if let ExprKind::Var { sigil: VarSigil::Array, name: aname } = &it.kind {
                    if aname != "_" && seen.insert(aname.clone()) && body.iter().any(|s| stmt_assigns_array(s, aname)) {
                        let ar = self.cur().alloc_reg();
                        let lr = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Array, aname, ar, line);
                        self.cur().sub.emit(Op::ArrayLen { dst: lr, arr: ar }, line);
                        watched_arrays.push((ar, lr));
                    }
                }
            }
        }

        let idx_reg = self.cur().alloc_reg();
        let zero = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: idx_reg, idx: zero }, line);

        // Save/setup loop variable
        let item_reg = self.cur().alloc_reg();
        let mut saved_global_reg: Option<(VarResolution, Reg)> = None;
        let mut refalias_target: Option<(VarSigil, Option<Reg>, Option<(SymId, SymId)>)> = None;
        let target_info = match (var, decl) {
            (Some(Expr { kind: ExprKind::Unary { op: UnOp::Ref, operand }, .. }), decl_opt) => {
                if let ExprKind::Var { sigil, name } = &operand.kind {
                    if decl_opt == Some(DeclKind::My) {
                        let (lr, _) = self.cur().declare_local(*sigil, name, line);
                        refalias_target = Some((*sigil, Some(lr), None));
                    } else {
                        let res = self.resolve_and_record(
                            operand.as_ref() as *const Expr as usize,
                            *sigil,
                            name,
                            line,
                        );
                        match res {
                            VarResolution::Local(lr, _) => {
                                refalias_target = Some((*sigil, Some(lr), None));
                            }
                            VarResolution::Global(pkg, sym) => {
                                if let Some(top) = self.cur().scope_stack.last_mut() {
                                    if !top.has_local_mark {
                                        top.has_local_mark = true;
                                        self.cur().sub.emit(Op::PushLocalMark, line);
                                    }
                                }
                                let gs = match sigil {
                                    VarSigil::Scalar => GlobalSigil::Scalar,
                                    VarSigil::Array => GlobalSigil::Array,
                                    VarSigil::Hash => GlobalSigil::Hash,
                                    VarSigil::Code => GlobalSigil::Code,
                                    VarSigil::Glob => GlobalSigil::Glob,
                                };
                                self.cur().sub.emit(
                                    Op::SaveLocalGlobal {
                                        sigil: gs,
                                        pkg,
                                        name: sym,
                                    },
                                    line,
                                );
                                refalias_target = Some((*sigil, None, Some((pkg, sym))));
                            }
                            _ => {}
                        }
                    }
                }
                None
            }
            (Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, .. }), Some(DeclKind::My)) => {
                let (lr, is_cell) = self.cur().declare_local(VarSigil::Scalar, name, line);
                Some((lr, is_cell, None))
            }
            (Some(v_expr @ Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, .. }), decl_opt) => {
                if decl_opt == Some(DeclKind::Our) {
                    let cur_pkg = self.cur().package;
                    let d = self.cur().scope_depth;
                    let seq = self.cur().next_seq();
                    self.cur().our_vars.push((VarSigil::Scalar, name.clone(), cur_pkg, d, seq));
                    let sym = self.interner.intern(name);
                    self.record_our_mention(cur_pkg, sym, line);
                }
                let res = self.resolve_and_record(v_expr as *const Expr as usize, VarSigil::Scalar, name, line);
                if let VarResolution::Global(pkg, sym) = res {
                    if list_has_substr || list_is_glob_item || list_is_lvalue_call || list_is_const_literal {
                        if let Some(top) = self.cur().scope_stack.last_mut() {
                            if !top.has_local_mark {
                                top.has_local_mark = true;
                                self.cur().sub.emit(Op::PushLocalMark, line);
                            }
                        }
                        self.cur().sub.emit(
                            Op::SaveLocalGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    } else {
                        let sr = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst: sr,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        saved_global_reg = Some((res.clone(), sr));
                        self.cur().sub.emit(
                            Op::SaveLocalGlobal {
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    }
                }
                Some((0, false, Some(res)))
            }
            (None, _) => {
        let list_is_args_array = match &list.kind {
            ExprKind::Var { sigil: VarSigil::Array, name } => name == "_",
            ExprKind::List(items) if items.len() == 1 => {
                matches!(&items[0].kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == "_")
            }
            _ => false,
        };
        let alias_global_glob = list_has_substr
            || list_is_args_array
            || list_is_lvalue_call
            || list_is_kv_slice
            || list_is_kv_lvalue_call
            || list_is_glob_item
            || list_is_const_literal;
        let res = VarResolution::Global(SymId::MAIN, SymId::UNDERSCORE);
                if alias_global_glob {
                    if let Some(top) = self.cur().scope_stack.last_mut() {
                        if !top.has_local_mark {
                            top.has_local_mark = true;
                            self.cur().sub.emit(Op::PushLocalMark, line);
                        }
                    }
                    self.cur().sub.emit(
                        Op::SaveLocalGlobal {
                            sigil: GlobalSigil::Glob,
                            pkg: SymId::MAIN,
                            name: SymId::UNDERSCORE,
                        },
                        line,
                    );
                } else {
                    let sr = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::LoadGlobal {
                            dst: sr,
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: SymId::UNDERSCORE,
                        },
                        line,
                    );
                    saved_global_reg = Some((res.clone(), sr));
                    self.cur().sub.emit(
                        Op::SaveLocalGlobal {
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: SymId::UNDERSCORE,
                        },
                        line,
                    );
                }
                Some((0, false, Some(res)))
            }
            _ => None,
        };

        let iter_start = self.cur().sub.ops.len() as u32;
        for &(ar, orig_lr) in &watched_arrays {
            let cur_lr = self.cur().alloc_reg();
            let cmp_r = self.cur().alloc_reg();
            self.cur().sub.emit(Op::ArrayLen { dst: cur_lr, arr: ar }, line);
            self.cur().sub.emit(Op::NumLt { dst: cmp_r, a: cur_lr, b: orig_lr }, line);
            let ok_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
            let msg_idx = self.cur().sub.add_const_str("Use of freed value in iteration".to_owned());
            let msg_r = self.cur().alloc_reg();
            self.cur().sub.emit(Op::LoadStr { dst: msg_r, idx: msg_idx }, line);
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::PushList { src: msg_r }, line);
            self.cur().sub.emit(Op::CallBuiltin { dst: msg_r, id: BuiltinId::Die as u16, fh_reg: u16::MAX, ctx: Context::Void }, line);
            let after_die = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(ok_j, after_die);
            self.cur().free_to(cur_lr);
        }
        let iter_jmp = self.cur().sub.emit(
            Op::ForeachIter {
                idx_reg,
                list_arr,
                item_dst: item_reg,
                end_target: 0,
            },
            line,
        );

        if let Some((rsig, local_lr, global_ps)) = refalias_target {
            if let Some(lr) = local_lr {
                match rsig {
                    VarSigil::Array => {
                        self.cur().sub.emit(Op::Deref { dst: lr, src: item_reg, sigil: GlobalSigil::Array }, line);
                    }
                    VarSigil::Hash => {
                        self.cur().sub.emit(Op::Deref { dst: lr, src: item_reg, sigil: GlobalSigil::Hash }, line);
                    }
                    VarSigil::Scalar => {
                        let tmp = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::Deref { dst: tmp, src: item_reg, sigil: GlobalSigil::Scalar }, line);
                        if self.cur().locals.iter().rev().find(|l| l.reg == lr).map(|l| l.is_cell).unwrap_or(false) {
                            self.cur().sub.emit(Op::NewCell { dst: lr, init: tmp }, line);
                        } else {
                            self.cur().sub.emit(Op::Move { dst: lr, src: tmp }, line);
                        }
                        self.cur().free_to(tmp);
                    }
                    _ => {}
                }
            } else if let Some((pkg, sym)) = global_ps {
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg,
                        name: sym,
                        src: item_reg,
                    },
                    line,
                );
            }
        } else {
            match &target_info {
                Some((lr, true, None)) => {
                    if list_is_lvalue_call {
                        let tmp = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::Deref { dst: tmp, src: item_reg, sigil: GlobalSigil::Scalar }, line);
                        self.cur().sub.emit(Op::NewCell { dst: *lr, init: tmp }, line);
                        self.cur().free_to(tmp);
                    } else {
                        self.cur().sub.emit(Op::NewCell { dst: *lr, init: item_reg }, line);
                    }
                }
                Some((lr, false, None)) => {
                    if list_is_lvalue_call {
                        self.cur().sub.emit(Op::Deref { dst: *lr, src: item_reg, sigil: GlobalSigil::Scalar }, line);
                    } else {
                        self.cur().sub.emit(Op::Move { dst: *lr, src: item_reg }, line);
                    }
                }
                Some((_, _, Some(res))) => {
                    let alias_global_glob = list_has_substr
                        || list_is_lvalue_call
                        || list_is_kv_slice
                        || list_is_kv_lvalue_call
                        || list_is_glob_item
                        || list_is_const_literal
                        || match &list.kind {
                            ExprKind::Var { sigil: VarSigil::Array, name } => name == "_",
                            ExprKind::List(items) if items.len() == 1 => {
                                matches!(&items[0].kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == "_")
                            }
                            _ => false,
                        };
                    if alias_global_glob {
                        if let VarResolution::Global(pkg, sym) = res {
                            let ref_r = self.cur().alloc_reg();
                            if list_is_lvalue_call {
                                self.cur().sub.emit(Op::Move { dst: ref_r, src: item_reg }, line);
                            } else if list_is_const_literal {
                                self.cur().sub.emit(Op::Move { dst: ref_r, src: item_reg }, line);
                                self.cur().sub.emit(Op::MakeConstRef { dst: ref_r, kind: 3 }, line);
                            } else if list_has_substr || list_is_kv_slice || list_is_kv_lvalue_call || list_is_glob_item {
                                self.cur().sub.emit(Op::MakeRef { dst: ref_r, src: item_reg }, line);
                            } else {
                                self.cur().sub.emit(Op::MakeScalarRef { dst: ref_r, src: item_reg }, line);
                            }
                            self.cur().sub.emit(
                                Op::StoreGlobal {
                                    sigil: GlobalSigil::Glob,
                                    pkg: *pkg,
                                    name: *sym,
                                    src: ref_r,
                                },
                                line,
                            );
                            self.cur().free_to(ref_r);
                        } else {
                            self.emit_store_var(res.clone(), item_reg, line);
                        }
                    } else {
                        self.emit_store_var(res.clone(), item_reg, line);
                    }
                }
                None => {}
            }
        }

        let redo_target = self.cur().sub.ops.len() as u32;
        let depth = self.cur().scope_depth;
        self.cur().loops.push(LoopCtx {
            label,
            scope_depth: depth,
            break_jumps: vec![iter_jmp],
            next_jumps: Vec::new(),
            redo_target,
        });

        let bdst = self.cur().alloc_reg();
        self.compile_block_stmts_inner(body, Context::Void, bdst, true, None, false)?;
        self.cur().free_to(bdst);

        let cont_target = self.cur().sub.ops.len() as u32;
        if let Some(cb) = continue_block {
            let cdst = self.cur().alloc_reg();
            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
            self.cur().free_to(cdst);
        }
        // Write back current loop variable value into original `@ary[idx - 1]` (or `len - idx` for `reverse @ary`).
        if let Some((ar, is_rev)) = alias_arr_reg {
            let prev_idx = self.cur().alloc_reg();
            let cur_val = self.cur().alloc_reg();
            if is_rev {
                let len_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: ar }, line);
                self.cur().sub.emit(Op::Sub { dst: prev_idx, a: len_r, b: idx_reg }, line);
                self.cur().free_to(len_r);
            } else {
                self.cur().sub.emit(Op::AddImm { dst: prev_idx, src: idx_reg, imm: -1 }, line);
            }
            let loaded = match &target_info {
                Some((lr, true, None)) => {
                    self.cur().sub.emit(Op::LoadCell { dst: cur_val, cell: *lr }, line);
                    true
                }
                Some((lr, false, None)) => {
                    self.cur().sub.emit(Op::Move { dst: cur_val, src: *lr }, line);
                    true
                }
                Some((_, _, Some(res))) => match res {
                    VarResolution::Global(pkg, sym) => {
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst: cur_val,
                                sigil: GlobalSigil::Scalar,
                                pkg: *pkg,
                                name: *sym,
                            },
                            line,
                        );
                        true
                    }
                    VarResolution::Local(lr, true) => {
                        self.cur().sub.emit(Op::LoadCell { dst: cur_val, cell: *lr }, line);
                        true
                    }
                    VarResolution::Local(lr, false) => {
                        self.cur().sub.emit(Op::Move { dst: cur_val, src: *lr }, line);
                        true
                    }
                    VarResolution::Upvalue(idx) => {
                        self.cur().sub.emit(Op::LoadUpval { dst: cur_val, idx: *idx }, line);
                        true
                    }
                    VarResolution::ArgsArray | VarResolution::Capture(_) => false,
                },
                None => false,
            };
            if loaded {
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: ar,
                        key: prev_idx,
                        val: cur_val,
                        is_hash: false,
                    },
                    line,
                );
            }
            self.cur().free_to(prev_idx);
        }
        if list_is_lvalue_call {
            if let Some((lr, is_cell, None)) = &target_info {
                let cur_val = self.cur().alloc_reg();
                if *is_cell {
                    self.cur().sub.emit(Op::LoadCell { dst: cur_val, cell: *lr }, line);
                } else {
                    self.cur().sub.emit(Op::Move { dst: cur_val, src: *lr }, line);
                }
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: item_reg,
                        key: kr,
                        val: cur_val,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(cur_val);
            }
        }
        self.cur().sub.emit(Op::Jump { target: iter_start }, line);

        let end = self.cur().sub.ops.len() as u32;
        let lctx = self.cur().loops.pop().unwrap();
        self.finish_loop(lctx, end, cont_target);
        if let Some((res, sr)) = saved_global_reg {
            self.emit_store_var(res, sr, line);
            self.cur().sub.emit(Op::ClearReg { reg: sr }, line);
        }
        if let Some((ar, _)) = alias_arr_reg {
            self.cur().sub.emit(Op::ClearReg { reg: ar }, line);
        }
        self.cur().sub.emit(Op::ClearReg { reg: list_arr }, line);
        self.cur().sub.emit(Op::ClearReg { reg: item_reg }, line);
        self.cur().sub.emit(Op::DrainDestroys, line);
        self.pop_scope(line);
        Ok(())
    }

    /// Evaluate an expression and push all resulting items onto `vm.list_buf`.
    fn compile_list_expr(&mut self, expr: &Expr) -> Result<(), String> {
        let line = expr.line;
        match &expr.kind {
            ExprKind::Binary {
                op: BinOp::Comma,
                lhs,
                rhs,
            } => {
                self.compile_list_expr(lhs)?;
                self.compile_list_expr(rhs)?;
            }
            ExprKind::Unary {
                op: UnOp::Pos,
                operand,
            } => {
                self.compile_list_expr(operand)?;
            }
            ExprKind::Unary {
                op: UnOp::Ref,
                operand,
            } if matches!(operand.kind, ExprKind::Slice { is_kv: true, .. }) => {
                let saved_opt = if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                    None
                } else {
                    let s = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
                    Some(s)
                };
                self.cur().sub.emit(Op::ClearList, line);
                self.compile_list_expr(operand)?;
                let elems = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: elems }, line);
                self.cur().sub.emit(Op::ClearList, line);
                if let Some(s) = saved_opt {
                    self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
                }
                let idx_r = self.cur().alloc_reg();
                let len_r = self.cur().alloc_reg();
                let zidx = self.cur().sub.add_const_val(Value::ZERO);
                let oidx = self.cur().sub.add_const_val(Value::ONE);
                let one_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: zidx }, line);
                self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: oidx }, line);
                self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: elems }, line);
                let ltop = self.cur().sub.ops.len() as u32;
                let cond_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NumLt { dst: cond_r, a: idx_r, b: len_r }, line);
                let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
                self.cur().free_to(cond_r);
                let vr = self.cur().alloc_reg();
                let rr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::IndexGet { dst: vr, target: elems, key: idx_r, is_hash: false }, line);
                self.cur().sub.emit(Op::MakeScalarRef { dst: rr, src: vr }, line);
                self.cur().sub.emit(Op::PushList { src: rr }, line);
                self.cur().free_to(vr);
                self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                self.cur().sub.emit(Op::Jump { target: ltop }, line);
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(exit_j, after);
                self.cur().sub.emit(Op::ClearReg { reg: elems }, line);
                if let Some(s) = saved_opt {
                    self.cur().sub.emit(Op::ClearReg { reg: s }, line);
                    self.cur().free_to(s);
                } else {
                    self.cur().free_to(elems);
                }
            }
            ExprKind::Unary {
                op: UnOp::Ref,
                operand,
            } if matches!(operand.kind, ExprKind::List(_)) => {
                if let ExprKind::List(items) = &operand.kind {
                    for it in items {
                        match &it.kind {
                            ExprKind::Var { sigil: VarSigil::Array, name } => {
                                let r = self.cur().alloc_reg();
                                self.emit_load_container_at(it as *const Expr as usize, VarSigil::Array, name, r, line);
                                self.cur().sub.emit(Op::PushElemRefs { src: r, is_hash: false }, line);
                                self.cur().free_to(r);
                            }
                            ExprKind::Call { callee, args, filehandle: None }
                                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "values")
                                    && args.len() == 1
                                    && matches!(&args[0].kind, ExprKind::Var { sigil: VarSigil::Hash, .. }) =>
                            {
                                if let ExprKind::Var { name, .. } = &args[0].kind {
                                    let r = self.cur().alloc_reg();
                                    self.emit_load_container_at(&args[0] as *const Expr as usize, VarSigil::Hash, name, r, line);
                                    self.cur().sub.emit(Op::PushElemRefs { src: r, is_hash: true }, line);
                                    self.cur().free_to(r);
                                }
                            }
                            _ => {
                                if self.expr_may_clobber_list(it)
                                    && !matches!(self.cur().sub.ops.last(), Some(Op::ClearList))
                                {
                                    let saved = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                                    let r = self.cur().alloc_reg();
                                    self.compile_unary(UnOp::Ref, it, Context::Scalar, r, line)?;
                                    self.cur().sub.emit(Op::ClearList, line);
                                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                                    self.cur().sub.emit(Op::PushList { src: r }, line);
                                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                                    self.cur().free_to(saved);
                                } else {
                                    let r = self.cur().alloc_reg();
                                    self.compile_unary(UnOp::Ref, it, Context::Scalar, r, line)?;
                                    if self.expr_may_clobber_list(it) {
                                        self.cur().sub.emit(Op::ClearList, line);
                                    }
                                    self.cur().sub.emit(Op::PushList { src: r }, line);
                                    self.cur().free_to(r);
                                }
                            }
                        }
                    }
                }
            }
            ExprKind::List(items) => {
                for it in items {
                    self.compile_list_expr(it)?;
                }
            }
            ExprKind::Qw(words) => {
                for w in words {
                    let r = self.cur().alloc_reg();
                    let sidx = self.cur().sub.add_const_str(w.clone());
                    self.cur().sub.emit(Op::LoadStr { dst: r, idx: sidx }, line);
                    self.cur().sub.emit(Op::PushList { src: r }, line);
                    self.cur().free_to(r);
                }
            }
            ExprKind::Binary {
                op: BinOp::Range | BinOp::Range3,
                lhs,
                rhs,
            } => {
                let a = self.cur().alloc_reg();
                let b = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, a)?;
                self.compile_expr(rhs, Context::Scalar, b)?;
                self.cur().sub.emit(Op::BuildRangeList { lhs: a, rhs: b }, line);
                self.cur().free_to(a);
            }
            ExprKind::Var {
                sigil: VarSigil::Array,
                name,
            } => {
                let r = self.cur().alloc_reg();
                self.emit_load_container_at(expr as *const Expr as usize, VarSigil::Array, name, r, line);
                self.cur().sub.emit(Op::ArrayToList { arr: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::Var {
                sigil: VarSigil::Hash,
                name,
            } => {
                let r = self.cur().alloc_reg();
                self.emit_load_container_at(expr as *const Expr as usize, VarSigil::Hash, name, r, line);
                self.cur().sub.emit(Op::HashToList { arr_or_hash: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::Deref {
                sigil: VarSigil::Array,
                operand,
            } => {
                if self.expr_may_clobber_list(operand)
                    && !matches!(self.cur().sub.ops.last(), Some(Op::ClearList))
                {
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let r = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(
                        Op::PushListFlatten {
                            src: r,
                            sigil: GlobalSigil::Array,
                        },
                        line,
                    );
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                } else {
                    let r = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, r)?;
                    if self.expr_may_clobber_list(operand) {
                        self.cur().sub.emit(Op::ClearList, line);
                    }
                    self.cur().sub.emit(
                        Op::PushListFlatten {
                            src: r,
                            sigil: GlobalSigil::Array,
                        },
                        line,
                    );
                    self.cur().free_to(r);
                }
            }
            ExprKind::Deref {
                sigil: VarSigil::Hash,
                operand,
            } => {
                if self.expr_may_clobber_list(operand)
                    && !matches!(self.cur().sub.ops.last(), Some(Op::ClearList))
                {
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let r = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(
                        Op::PushListFlatten {
                            src: r,
                            sigil: GlobalSigil::Hash,
                        },
                        line,
                    );
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                } else {
                    let r = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, r)?;
                    if self.expr_may_clobber_list(operand) {
                        self.cur().sub.emit(Op::ClearList, line);
                    }
                    self.cur().sub.emit(
                        Op::PushListFlatten {
                            src: r,
                            sigil: GlobalSigil::Hash,
                        },
                        line,
                    );
                    self.cur().free_to(r);
                }
            }
            ExprKind::Slice {
                target,
                indices,
                is_hash,
                is_kv,
            } => {
                let is_lslice = !*is_kv && is_list_slice_target(target, *is_hash);
                if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                    let tr = self.cur().alloc_reg();
                    self.compile_slice_target(target, *is_hash, false, tr, line)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(indices)?;
                    if *is_kv {
                        self.cur().sub.emit(Op::KvSliceToList { target: tr, is_hash: *is_hash }, line);
                    } else if is_lslice {
                        self.emit_list_slice_to_list(tr, line);
                    } else {
                        self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: *is_hash }, line);
                    }
                    self.cur().free_to(tr);
                } else {
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let tr = self.cur().alloc_reg();
                    self.compile_slice_target(target, *is_hash, false, tr, line)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(indices)?;
                    if *is_kv {
                        self.cur().sub.emit(Op::KvSliceToList { target: tr, is_hash: *is_hash }, line);
                    } else if is_lslice {
                        self.emit_list_slice_to_list(tr, line);
                    } else {
                        self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: *is_hash }, line);
                    }
                    let mine = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: mine }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: mine }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: mine }, line);
                    self.cur().free_to(saved);
                }
            }
            ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs) => {
                if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                    let dst = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::List, dst)?;
                    self.cur().free_to(dst);
                } else {
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let dst = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::List, dst)?;
                    let tmp = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: tmp }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: tmp }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: tmp }, line);
                    self.cur().free_to(saved);
                }
            }
            ExprKind::Decl { kind, target } => {
                self.compile_list_decl(*kind, target, line)?;
            }
            ExprKind::Binary { op: op @ (BinOp::And | BinOp::Or | BinOp::DefOr), lhs, rhs } => {
                self.compile_list_short_circuit(*op, lhs, rhs, line)?;
            }
            ExprKind::ArrayRef(_)
            | ExprKind::HashRef(_)
            | ExprKind::Bareword(_)
            | ExprKind::Var { sigil: VarSigil::Code, .. }
            | ExprKind::Binary { op: BinOp::Assign, .. }
            | ExprKind::Ternary { .. }
            | ExprKind::Call { .. }
            | ExprKind::MethodCall { .. }
            | ExprKind::Map { .. }
            | ExprKind::Grep { .. }
            | ExprKind::Sort { .. }
            | ExprKind::Match { .. }
            | ExprKind::Subst { .. }
            | ExprKind::Translit { .. }
            | ExprKind::Readline(_)
            | ExprKind::GlobLit(_)
            | ExprKind::DoBlock(_)
            | ExprKind::EvalBlock(_)
            | ExprKind::EvalStr(_) | ExprKind::EvalBytes(_)
            | ExprKind::Qx(_) => {
                let list_known_empty = matches!(self.cur().sub.ops.last(), Some(Op::ClearList));
                let is_scalar_only = match &expr.kind {
                    ExprKind::ArrayRef(_)
                    | ExprKind::HashRef(_)
                    | ExprKind::Subst { .. }
                    | ExprKind::Translit { .. } => true,
                    ExprKind::Ternary { then_expr, else_expr, .. } => {
                        !expr_is_list_capable(then_expr) && !expr_is_list_capable(else_expr)
                    }
                    ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
                        !is_list_like_lvalue(lhs)
                    }
                    ExprKind::DoBlock(stmts) | ExprKind::EvalBlock(stmts) => {
                        !stmts_is_list_capable(stmts)
                    }
                    ExprKind::Bareword(w) => {
                        BuiltinId::from_name(w).is_none()
                            && !self.is_bareword_sub(w)
                            && !(self.cur().bytes_mode && matches!(w.as_str(), "length" | "ord" | "chr"))
                    }
                    _ => false,
                };
                if list_known_empty {
                    let dst = self.cur().alloc_reg();
                    self.compile_expr(expr, if is_scalar_only { Context::Scalar } else { Context::List }, dst)?;
                    if is_scalar_only {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                    self.cur().free_to(dst);
                } else {
                    // Save existing list_buf before compiling any expression that may touch list_buf internally.
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let dst = self.cur().alloc_reg();
                    self.compile_expr(expr, if is_scalar_only { Context::Scalar } else { Context::List }, dst)?;
                    if is_scalar_only {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                        self.cur().free_to(saved);
                    } else {
                        let tmp = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: tmp }, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: tmp }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: tmp }, line);
                        self.cur().free_to(saved);
                    }
                }
            }
            _ => {
                if self.expr_may_clobber_list(expr) {
                    if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: r }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: r }, line);
                        self.cur().free_to(r);
                    } else {
                        let saved = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                        let r = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                        self.cur().sub.emit(Op::PushList { src: r }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: r }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                        self.cur().free_to(saved);
                    }
                } else {
                    let r = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::PushList { src: r }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: r }, line);
                    self.cur().free_to(r);
                }
            }
        }
        Ok(())
    }

    fn compile_list_args(&mut self, args: &[Expr], line: u32) -> Result<(), String> {
        if let Some((first, rest)) = args.split_first() {
            let first_may_be_list = expr_is_list_capable(first)
                || matches!(
                    &first.kind,
                    ExprKind::Bareword(w)
                        if BuiltinId::from_name(w).is_some()
                            || self.is_bareword_sub(w)
                            || (self.cur().bytes_mode && matches!(w.as_str(), "length" | "ord" | "chr"))
                );
            if !first_may_be_list {
                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &first.kind {
                    if !self.has_tie || !self.tied_scalar_vars.contains(name) {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: lr }, line);
                            for a in rest {
                                self.compile_list_expr(a)?;
                            }
                            return Ok(());
                        }
                    }
                }
                let r = self.cur().alloc_reg();
                self.compile_expr(first, Context::Scalar, r)?;
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: r }, line);
                if !matches!(
                    first.kind,
                    ExprKind::Int(_)
                        | ExprKind::Float(_)
                        | ExprKind::Str(_)
                        | ExprKind::Undef
                ) {
                    self.cur().sub.emit(Op::ClearReg { reg: r }, line);
                }
                self.cur().free_to(r);
                for a in rest {
                    self.compile_list_expr(a)?;
                }
                return Ok(());
            }
        }
        self.cur().sub.emit(Op::ClearList, line);
        for a in args {
            self.compile_list_expr(a)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_foreach_substr_list(&mut self, list: &Expr, line: u32) -> Result<(), String> {
        let mut flat_list_items: Vec<&Expr> = Vec::new();
        flatten_comma_refs(list, &mut flat_list_items);
        for it in &flat_list_items {
            if let ExprKind::Call { callee, args: sargs, filehandle: None } = &it.kind {
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos")
                    && sargs.len() <= 1
                {
                    let mark = self.cur().next_reg;
                    let tr = self.cur().alloc_reg();
                    if let Some(arg0) = sargs.first() {
                        self.compile_lvalue_cell_to_reg(arg0, tr, line)?;
                    } else {
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst: tr,
                                sigil: GlobalSigil::Scalar,
                                pkg: SymId::MAIN,
                                name: SymId::UNDERSCORE,
                            },
                            line,
                        );
                    }
                    let kr = self.cur().alloc_reg();
                    let sidx = self.cur().sub.add_const_str("\x00POS".to_owned());
                    self.cur().sub.emit(Op::LoadStr { dst: kr, idx: sidx }, line);
                    self.cur().sub.emit(
                        Op::PushLvalueElem {
                            target: tr,
                            key: kr,
                            is_hash: false,
                            for_sub_call: false,
                        },
                        line,
                    );
                    self.cur().free_to(mark);
                    continue;
                }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                    && (sargs.len() == 2 || sargs.len() == 3)
                    && is_mutable_substr_target(&sargs[0])
                {
                    let mark = self.cur().next_reg;
                    let tr = self.cur().alloc_reg();
                    self.compile_lvalue_cell_to_reg(&sargs[0], tr, line)?;
                    let off_r = self.cur().alloc_reg();
                    self.compile_expr(&sargs[1], Context::Scalar, off_r)?;
                    let len_r = if sargs.len() == 3 {
                        let lr = self.cur().alloc_reg();
                        self.compile_expr(&sargs[2], Context::Scalar, lr)?;
                        lr
                    } else {
                        u16::MAX
                    };
                    let lv_r = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::MakeLvalueSubstr { dst: lv_r, target: tr, off: off_r, len: len_r },
                        line,
                    );
                    self.cur().sub.emit(Op::PushList { src: lv_r }, line);
                    self.cur().free_to(mark);
                    continue;
                }
            }
            if let ExprKind::ArrayLastIdx(name) = &it.kind {
                let mark = self.cur().next_reg;
                let tr = self.cur().alloc_reg();
                self.emit_load_container(VarSigil::Array, name, tr, line);
                let kr = self.cur().alloc_reg();
                let sidx = self.cur().sub.add_const_str("\x00#".to_owned());
                self.cur().sub.emit(Op::LoadStr { dst: kr, idx: sidx }, line);
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: tr,
                        key: kr,
                        is_hash: false,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().free_to(mark);
                continue;
            }
            if let ExprKind::Binary { op: BinOp::Or, lhs, rhs } = &it.kind {
                if expr_has_mutable_substr(lhs) || expr_has_mutable_substr(rhs) {
                    let mark = self.cur().next_reg;
                    let cr = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Scalar, cr)?;
                    let use_rhs = self.cur().sub.emit(Op::JumpIfFalse { cond: cr, target: 0 }, line);
                    self.cur().free_to(mark);
                    self.compile_foreach_substr_list(lhs, line)?;
                    let done_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    let rhs_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(use_rhs, rhs_pc);
                    self.compile_foreach_substr_list(rhs, line)?;
                    let end_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(done_j, end_pc);
                    continue;
                }
            }
            if let ExprKind::Binary { op: BinOp::Repeat, lhs, rhs } = &it.kind {
                if is_list_repeat_lhs(lhs) && expr_has_mutable_substr(lhs) {
                    let mark = self.cur().next_reg;
                    self.compile_foreach_substr_list(lhs, line)?;
                    let cr = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, cr)?;
                    let dr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::RepeatList { dst: dr, count_reg: cr, ctx: Context::List }, line);
                    self.cur().free_to(mark);
                    continue;
                }
            }
            if matches!(&it.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) {
                let mark = self.cur().next_reg;
                let tr = self.cur().alloc_reg();
                self.compile_lvalue_cell_to_reg(it, tr, line)?;
                let kr = self.cur().alloc_reg();
                let zidx = self.cur().sub.add_const_val(Value::ZERO);
                self.cur().sub.emit(Op::LoadConst { dst: kr, idx: zidx }, line);
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: tr,
                        key: kr,
                        is_hash: false,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().free_to(mark);
                continue;
            }
            if let ExprKind::Index { target, index, is_hash, is_arrow } = &it.kind {
                let mark = self.cur().next_reg;
                let tr = self.cur().alloc_reg();
                if !*is_arrow {
                    if let ExprKind::Var { name, .. } = &target.kind {
                        let s = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                        self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, name, tr, line);
                    } else {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    }
                } else {
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                }
                let kr = self.cur().alloc_reg();
                self.compile_expr(index, Context::Scalar, kr)?;
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: tr,
                        key: kr,
                        is_hash: *is_hash,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().free_to(mark);
                continue;
            }
            if let ExprKind::Var { sigil: VarSigil::Array, name } = &it.kind {
                let mark = self.cur().next_reg;
                let ar = self.cur().alloc_reg();
                self.emit_load_container_at(*it as *const Expr as usize, VarSigil::Array, name, ar, line);
                let len_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: ar }, line);
                let i_r = self.cur().alloc_reg();
                let zidx = self.cur().sub.add_const_val(Value::ZERO);
                self.cur().sub.emit(Op::LoadConst { dst: i_r, idx: zidx }, line);
                let one_r = self.cur().alloc_reg();
                let oidx = self.cur().sub.add_const_val(Value::ONE);
                self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: oidx }, line);
                let loop_top = self.cur().sub.ops.len() as u32;
                let cond_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NumLt { dst: cond_r, a: i_r, b: len_r }, line);
                let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
                self.cur().free_to(cond_r);
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: ar,
                        key: i_r,
                        is_hash: false,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().sub.emit(Op::Add { dst: i_r, a: i_r, b: one_r }, line);
                self.cur().sub.emit(Op::Jump { target: loop_top }, line);
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(exit_j, after);
                self.cur().free_to(mark);
                continue;
            }
            self.compile_list_expr(it)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_anon_sub_expr(
        &mut self,
        proto: Option<&str>,
        body: &[Stmt],
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let pkg = self.cur().package;
        let mut is_const_attr = false;
        let mut is_lvalue_sub = false;
        let clean_proto = match proto {
            Some(mut p) => {
                loop {
                    if let Some(rest) = p.strip_prefix("\x01const:") {
                        is_const_attr = true;
                        p = rest;
                    } else if p == "\x01lvalue" {
                        is_lvalue_sub = true;
                        p = "";
                        break;
                    } else if let Some(rest) = p.strip_prefix("\x01lvalue:") {
                        is_lvalue_sub = true;
                        p = rest;
                    } else {
                        break;
                    }
                }
                if p.is_empty() && (is_const_attr || is_lvalue_sub) {
                    None
                } else {
                    Some(p.to_owned())
                }
            }
            None => None,
        };
        if is_const_attr && (self.cur().warnings_mask & warn_flags::CONST_ATTR_OFF) == 0 {
            let msg = format!(
                ":const is experimental at {} line {}.\n",
                self.interner.resolve(self.file),
                line
            );
            self.compile_warnings.push(msg);
        }
        if let Some(ref p) = clean_proto {
            if !is_signature_not_proto(p) {
                let full_name = format!("{}::__ANON__", self.interner.resolve(pkg));
                self.maybe_emit_proto_warning(&full_name, p, line);
            }
        }
        let own_states = collect_own_state_decls(body);
        if own_states.is_empty() {
            let fid = self.compile_sub_body_in_pkg_lvalue(SymId::EMPTY, pkg, pkg, body, true, is_lvalue_sub)?;
            self.subs[fid as usize].proto = clean_proto;
            let pidx = self.cur().sub.sub_protos.len() as u16;
            self.cur().sub.sub_protos.push(fid);
            if is_const_attr {
                let clo_r = self.cur().alloc_reg();
                let val_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::MakeClosure { dst: clo_r, proto_idx: pidx }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::CallValue { dst: val_r, callee: clo_r, ctx: Context::Scalar }, line);
                self.cur().sub.emit(Op::MakeConstClosure { dst, val: val_r }, line);
                self.cur().free_to(clo_r);
            } else {
                self.cur().sub.emit(Op::MakeClosure { dst, proto_idx: pidx }, line);
            }
        } else {
            self.push_scope();
            let depth = self.cur().scope_depth;
            let mut binds: FxHashMap<usize, (String, String)> = FxHashMap::default();
            let mut temp_regs: Vec<Reg> = Vec::with_capacity(own_states.len() * 2);
            for (ptr, sigil, name) in own_states {
                let uid = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
                let val_alias = format!("__perlrs_cstate_v_{}_{}", uid, name);
                let init_alias = format!("__perlrs_cstate_i_{}", uid);
                let vr = self.cur().alloc_reg();
                match sigil {
                    VarSigil::Array => {
                        self.cur().sub.emit(Op::NewArray { dst: vr }, line);
                    }
                    VarSigil::Hash => {
                        self.cur().sub.emit(Op::NewHash { dst: vr }, line);
                    }
                    _ => {
                        let tmp = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::LoadUndef { dst: tmp }, line);
                        self.cur().sub.emit(Op::NewCell { dst: vr, init: tmp }, line);
                        self.cur().free_to(tmp);
                    }
                }
                let vseq = self.cur().next_seq();
                self.cur().locals.push(LocalVar {
                    sigil,
                    name: val_alias.clone(),
                    reg: vr,
                    depth,
                    is_cell: true,
                    seq: vseq,
                });
                let ir = self.cur().alloc_reg();
                let itmp = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: itmp }, line);
                self.cur().sub.emit(Op::NewCell { dst: ir, init: itmp }, line);
                self.cur().free_to(itmp);
                let iseq = self.cur().next_seq();
                self.cur().locals.push(LocalVar {
                    sigil: VarSigil::Scalar,
                    name: init_alias.clone(),
                    reg: ir,
                    depth,
                    is_cell: true,
                    seq: iseq,
                });
                temp_regs.push(vr);
                temp_regs.push(ir);
                binds.insert(ptr, (val_alias, init_alias));
            }
            self.pending_closure_state_binds = Some(binds);
            let fid = self.compile_sub_body_in_pkg_lvalue(SymId::EMPTY, pkg, pkg, body, true, is_lvalue_sub)?;
            self.subs[fid as usize].proto = clean_proto;
            let pidx = self.cur().sub.sub_protos.len() as u16;
            self.cur().sub.sub_protos.push(fid);
            if is_const_attr {
                let clo_r = self.cur().alloc_reg();
                let val_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::MakeClosure { dst: clo_r, proto_idx: pidx }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::CallValue { dst: val_r, callee: clo_r, ctx: Context::Scalar }, line);
                self.cur().sub.emit(Op::MakeConstClosure { dst, val: val_r }, line);
                self.cur().free_to(clo_r);
            } else {
                self.cur().sub.emit(Op::MakeClosure { dst, proto_idx: pidx }, line);
            }
            self.pop_scope(line);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_eval_block_expr(
        &mut self,
        stmts: &[Stmt],
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let catch_jmp = self.cur().sub.emit(Op::PushTry { catch_target: 0, dst }, line);
        let eval_depth = self.cur().scope_depth;
        self.cur().eval_returns.push((eval_depth, Vec::new()));
        if ctx == Context::Void {
            self.push_scope();
            if stmts_contain_local_in_scope(stmts) {
                let l0 = stmts.first().map(|s| s.line).unwrap_or(line);
                self.cur().sub.emit(Op::PushLocalMark, l0);
                if let Some(top) = self.cur().scope_stack.last_mut() {
                    top.has_local_mark = true;
                }
            }
            if stmts.is_empty() {
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            } else {
                for stmt in stmts {
                    self.compile_stmt(stmt, Context::Void, dst)?;
                }
                let last_line = stmts.last().map(|s| s.line).unwrap_or(line);
                self.cur().sub.emit(Op::ClearReg { reg: dst }, last_line);
            }
            let last_line = stmts.last().map(|s| s.line).unwrap_or(line);
            self.pop_scope(last_line);
        } else if ctx == Context::List && !stmts_is_list_capable(stmts) {
            self.compile_block_stmts(stmts, Context::Scalar, dst, true)?;
            let last_line = stmts.last().map(|s| s.line).unwrap_or(line);
            self.cur().sub.emit(Op::ClearList, last_line);
            self.cur().sub.emit(Op::PushList { src: dst }, last_line);
        } else {
            self.compile_block_stmts(stmts, ctx, dst, true)?;
        }
        self.cur().sub.emit(Op::PopTry, line);
        let (_, ret_jmps) = self.cur().eval_returns.pop().unwrap();
        let after = self.cur().sub.ops.len() as u32;
        for (j, r) in ret_jmps {
            let _ = r;
            self.cur().sub.patch_jump(j, after);
        }
        self.cur().sub.patch_jump(catch_jmp, after);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_undef_target(&mut self, target: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        match &target.kind {
            ExprKind::Var { sigil: VarSigil::Array, name } => {
                let ar = self.cur().alloc_reg();
                self.emit_load_container_at(target as *const Expr as usize, VarSigil::Array, name, ar, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::AssignListToArray { dst: ar }, line);
                self.cur().free_to(ar);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            }
            ExprKind::Var { sigil: VarSigil::Hash, name } => {
                let hr = self.cur().alloc_reg();
                self.emit_load_container_at(target as *const Expr as usize, VarSigil::Hash, name, hr, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::UndefHash { dst: hr }, line);
                self.cur().free_to(hr);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            }
            ExprKind::Var { sigil: VarSigil::Glob, name } => {
                let gr = self.cur().alloc_reg();
                self.emit_load_container_at(target as *const Expr as usize, VarSigil::Glob, name, gr, line);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.cur().sub.emit(Op::IndexSet { target: gr, key: dst, val: dst, is_hash: false }, line);
                self.cur().free_to(gr);
            }
            ExprKind::Deref { sigil: VarSigil::Array, operand } => {
                let ar = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, ar)?;
                self.cur().sub.emit(Op::Deref { dst: ar, src: ar, sigil: GlobalSigil::Array }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::AssignListToArray { dst: ar }, line);
                self.cur().free_to(ar);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            }
            ExprKind::Deref { sigil: VarSigil::Hash, operand } => {
                let hr = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, hr)?;
                self.cur().sub.emit(Op::Deref { dst: hr, src: hr, sigil: GlobalSigil::Hash }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::UndefHash { dst: hr }, line);
                self.cur().free_to(hr);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            }
            ExprKind::Deref { sigil: VarSigil::Glob, operand } => {
                let gr = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, gr)?;
                self.cur().sub.emit(Op::Deref { dst: gr, src: gr, sigil: GlobalSigil::Glob }, line);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.cur().sub.emit(Op::IndexSet { target: gr, key: dst, val: dst, is_hash: false }, line);
                self.cur().free_to(gr);
            }
            ExprKind::Deref { sigil: VarSigil::Code, operand } => {
                self.compile_undef_code_deref(operand, dst, line)?;
            }
            ExprKind::Bareword(_) | ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) => {
                return Err(self.err_at("Can't modify constant item in undef operator", line));
            }
            _ => {
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.compile_assign_target(target, dst, line)?;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_undef_code_deref(&mut self, operand: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let cr = self.cur().alloc_reg();
        self.compile_expr(operand, Context::Scalar, cr)?;
        let ur = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadUndef { dst: ur }, line);
        self.cur().sub.emit(
            Op::IndexSet {
                target: cr,
                key: ur,
                val: ur,
                is_hash: false,
            },
            line,
        );
        self.cur().free_to(cr);
        self.cur().sub.emit(Op::LoadUndef { dst }, line);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_ref_lock(&mut self, arg: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let inner_ref = Expr {
            kind: ExprKind::Unary {
                op: UnOp::Ref,
                operand: Box::new(arg.clone()),
            },
            line,
        };
        self.compile_expr(&inner_ref, Context::Scalar, dst)
    }

    #[cold]
    #[inline(never)]
    fn compile_ref_shift(&mut self, dst: Reg, line: u32) -> Result<(), String> {
        let z = Expr { kind: ExprKind::Int(0), line };
        let ar = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadArgsArray { dst: ar }, line);
        let len_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: ar }, line);
        let j_empty = self.cur().sub.emit(Op::JumpIfFalse { cond: len_r, target: 0 }, line);
        self.cur().free_to(len_r);
        self.compile_ref_args_elem(&z, dst, line)?;
        let tmp = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ShiftArg { dst: tmp }, line);
        self.cur().free_to(tmp);
        let j_done = self.cur().sub.emit(Op::Jump { target: 0 }, line);
        let pc_empty = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_empty, pc_empty);
        let ur = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadUndef { dst: ur }, line);
        self.cur().sub.emit(Op::MakeScalarRef { dst, src: ur }, line);
        self.cur().free_to(ur);
        let pc_done = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_done, pc_done);
        self.cur().free_to(ar);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn emit_module_version_check(&mut self, module: &str, ver_expr: &Expr, line: u32) -> Result<(), String> {
        let Some((req_num, req_disp)) = extract_use_module_version_arg(ver_expr) else {
            return Ok(());
        };
        let mod_pkg = self.interner.intern(module);
        let ver_sym = self.interner.intern("VERSION");
        let got_r = self.cur().alloc_reg();
        // If the module defines a custom `sub Module::VERSION`, invoke `Module->VERSION($req)` directly.
        let sub_r = self.cur().alloc_reg();
        self.cur().sub.emit(
            Op::LoadGlobal {
                dst: sub_r,
                sigil: GlobalSigil::Code,
                pkg: mod_pkg,
                name: ver_sym,
            },
            line,
        );
        let has_sub_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::IsDefined { dst: has_sub_r, src: sub_r }, line);
        let j_no_custom_ver = self.cur().sub.emit(Op::JumpIfFalse { cond: has_sub_r, target: 0 }, line);
        let mod_str_idx = self.cur().sub.add_const_str(module.to_owned());
        let mod_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadStr { dst: mod_r, idx: mod_str_idx }, line);
        let arg_r = self.cur().alloc_reg();
        self.compile_expr(ver_expr, Context::Scalar, arg_r)?;
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: mod_r }, line);
        self.cur().sub.emit(Op::PushList { src: arg_r }, line);
        self.cur().sub.emit(
            Op::CallValue {
                dst: has_sub_r,
                callee: sub_r,
                ctx: Context::Void,
            },
            line,
        );
        let j_custom_done = self.cur().sub.emit(Op::Jump { target: 0 }, line);
        let pc_no_custom = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_no_custom_ver, pc_no_custom);
        self.cur().free_to(sub_r);

        self.cur().sub.emit(
            Op::LoadGlobal {
                dst: got_r,
                sigil: GlobalSigil::Scalar,
                pkg: mod_pkg,
                name: ver_sym,
            },
            line,
        );
        let def_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::IsDefined { dst: def_r, src: got_r }, line);
        let j_has_ver = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
        let msg = format!(
            "{} defines neither package nor VERSION--version check failed at {} line {}.\n",
            module, self.current_file, line
        );
        let midx = self.cur().sub.add_const_str(msg);
        let mr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadStr { dst: mr, idx: midx }, line);
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: mr }, line);
        self.cur().sub.emit(
            Op::CallBuiltin {
                dst: mr,
                id: BuiltinId::Die as u16,
                fh_reg: u16::MAX,
                ctx: Context::Void,
            },
            line,
        );
        self.cur().free_to(mr);

        let pc_has_ver = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_has_ver, pc_has_ver);
        let req_r = self.cur().alloc_reg();
        let ridx = self.cur().sub.add_const_val(Value::from_f64(req_num));
        self.cur().sub.emit(Op::LoadConst { dst: req_r, idx: ridx }, line);
        let num_got = self.cur().alloc_reg();
        let zero_r = self.cur().alloc_reg();
        let zidx = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: zero_r, idx: zidx }, line);
        self.cur().sub.emit(Op::Add { dst: num_got, a: got_r, b: zero_r }, line);
        let cmp_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumGe { dst: cmp_r, a: num_got, b: req_r }, line);
        let j_ok = self.cur().sub.emit(Op::JumpIfTrue { cond: cmp_r, target: 0 }, line);

        let is_zero = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumEq { dst: is_zero, a: num_got, b: zero_r }, line);
        let j_fail_num = self.cur().sub.emit(Op::JumpIfFalse { cond: is_zero, target: 0 }, line);
        let len_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: got_r }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: len_r, id: BuiltinId::Length as u16, fh_reg: u16::MAX, ctx: Context::Scalar },
            line,
        );
        let two_r = self.cur().alloc_reg();
        let two_idx = self.cur().sub.add_const_val(Value::from_i48_unchecked(2));
        self.cur().sub.emit(Op::LoadConst { dst: two_r, idx: two_idx }, line);
        self.cur().sub.emit(Op::NumGe { dst: cmp_r, a: len_r, b: two_r }, line);
        let j_fail_len = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
        let c0 = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: got_r }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: c0, id: BuiltinId::Ord as u16, fh_reg: u16::MAX, ctx: Context::Scalar },
            line,
        );
        let r48 = self.cur().alloc_reg();
        let i48 = self.cur().sub.add_const_val(Value::from_i48_unchecked(48));
        self.cur().sub.emit(Op::LoadConst { dst: r48, idx: i48 }, line);
        let r57 = self.cur().alloc_reg();
        let i57 = self.cur().sub.add_const_val(Value::from_i48_unchecked(57));
        self.cur().sub.emit(Op::LoadConst { dst: r57, idx: i57 }, line);
        let is_ge48 = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumGe { dst: is_ge48, a: c0, b: r48 }, line);
        let j_not_dig = self.cur().sub.emit(Op::JumpIfFalse { cond: is_ge48, target: 0 }, line);
        let is_le57 = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumLe { dst: is_le57, a: c0, b: r57 }, line);
        let j_fail_dig = self.cur().sub.emit(Op::JumpIfTrue { cond: is_le57, target: 0 }, line);
        let pc_not_dig = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_not_dig, pc_not_dig);
        let one_r = self.cur().alloc_reg();
        let one_idx = self.cur().sub.add_const_val(Value::ONE);
        self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: one_idx }, line);
        let s1 = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: got_r }, line);
        self.cur().sub.emit(Op::PushList { src: one_r }, line);
        self.cur().sub.emit(Op::PushList { src: one_r }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: s1, id: BuiltinId::Substr as u16, fh_reg: u16::MAX, ctx: Context::Scalar },
            line,
        );
        let c1 = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: s1 }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: c1, id: BuiltinId::Ord as u16, fh_reg: u16::MAX, ctx: Context::Scalar },
            line,
        );
        let thou_r = self.cur().alloc_reg();
        let thou_idx = self.cur().sub.add_const_val(Value::from_f64(1000.0));
        self.cur().sub.emit(Op::LoadConst { dst: thou_r, idx: thou_idx }, line);
        let frac = self.cur().alloc_reg();
        self.cur().sub.emit(Op::Div { dst: frac, a: c1, b: thou_r }, line);
        self.cur().sub.emit(Op::Add { dst: num_got, a: c0, b: frac }, line);
        self.cur().sub.emit(Op::NumGe { dst: cmp_r, a: num_got, b: req_r }, line);
        let j_ok_vstr = self.cur().sub.emit(Op::JumpIfTrue { cond: cmp_r, target: 0 }, line);

        let pfx = format!("{} version {} required--this is only version v", module, req_disp);
        let pfx_idx = self.cur().sub.add_const_str(pfx);
        let sfx = format!(" at {} line {}.\n", self.current_file, line);
        let sfx_idx = self.cur().sub.add_const_str(sfx);
        let dot_idx = self.cur().sub.add_const_str(".".to_owned());
        let mr = self.cur().alloc_reg();
        let dr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadStr { dst: mr, idx: pfx_idx }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: c0 }, line);
        self.cur().sub.emit(Op::LoadStr { dst: dr, idx: dot_idx }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: dr }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: c1 }, line);
        self.cur().sub.emit(Op::LoadStr { dst: dr, idx: sfx_idx }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: dr }, line);
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: mr }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: mr, id: BuiltinId::Die as u16, fh_reg: u16::MAX, ctx: Context::Void },
            line,
        );

        let pc_fail = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_fail_num, pc_fail);
        self.cur().sub.patch_jump(j_fail_len, pc_fail);
        self.cur().sub.patch_jump(j_fail_dig, pc_fail);
        let pfx2 = format!("{} version {} required--this is only version ", module, req_disp);
        let pfx2_idx = self.cur().sub.add_const_str(pfx2);
        let sfx2 = format!(" at {} line {}.\n", self.current_file, line);
        let sfx2_idx = self.cur().sub.add_const_str(sfx2);
        self.cur().sub.emit(Op::LoadStr { dst: mr, idx: pfx2_idx }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: got_r }, line);
        self.cur().sub.emit(Op::LoadStr { dst: dr, idx: sfx2_idx }, line);
        self.cur().sub.emit(Op::Concat { dst: mr, a: mr, b: dr }, line);
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::PushList { src: mr }, line);
        self.cur().sub.emit(
            Op::CallBuiltin { dst: mr, id: BuiltinId::Die as u16, fh_reg: u16::MAX, ctx: Context::Void },
            line,
        );

        let pc_ok = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_custom_done, pc_ok);
        self.cur().sub.patch_jump(j_ok, pc_ok);
        self.cur().sub.patch_jump(j_ok_vstr, pc_ok);
        self.cur().free_to(got_r);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_ref_args_elem(&mut self, index: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let ar = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadArgsArray { dst: ar }, line);
        let kr = self.cur().alloc_reg();
        self.compile_expr(index, Context::Scalar, kr)?;
        self.cur().sub.emit(Op::MakeElemRef { dst, target: ar, key: kr, is_hash: false }, line);
        self.cur().free_to(mark);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_ref_index_elem(
        &mut self,
        target: &Expr,
        index: &Expr,
        is_hash: bool,
        is_arrow: bool,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let tr = self.cur().alloc_reg();
        if !is_arrow {
            if let ExprKind::Var { name, .. } = &target.kind {
                let s = if is_hash { VarSigil::Hash } else { VarSigil::Array };
                self.emit_load_container_at(target as *const Expr as usize, s, name, tr, line);
            } else {
                self.compile_lvalue_container(target, is_hash, tr, line)?;
            }
        } else {
            self.compile_lvalue_container(target, is_hash, tr, line)?;
        }
        let kr = self.cur().alloc_reg();
        self.compile_expr(index, Context::Scalar, kr)?;
        self.cur().sub.emit(Op::MakeElemRef { dst, target: tr, key: kr, is_hash }, line);
        self.cur().free_to(mark);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_cfor_defins_cond(&mut self, c: &Expr, ctx: Context, dst: Reg, line: u32) -> Result<usize, String> {
        let is_defins_bare = is_defins_source(c);
        let cr = self.cur().alloc_reg();
        self.compile_expr(c, Context::Scalar, cr)?;
        if is_defins_bare {
            self.cur().sub.emit(
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src: cr,
                },
                line,
            );
        }
        if ctx != Context::Void {
            self.cur().sub.emit(Op::Move { dst, src: cr }, line);
        }
        let def_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::IsDefined { dst: def_r, src: cr }, line);
        let j = self.cur().sub.emit(Op::JumpIfFalse { cond: def_r, target: 0 }, line);
        self.cur().free_to(cr);
        Ok(j)
    }

    #[cold]
    #[inline(never)]
    fn compile_list_decl(&mut self, kind: DeclKind, target: &Expr, line: u32) -> Result<(), String> {
        if kind == DeclKind::Local {
            if let ExprKind::Slice { is_kv: true, is_hash, .. } = &target.kind {
                let desc = if *is_hash {
                    "key/value hash slice"
                } else {
                    "index/value array slice"
                };
                return Err(format!(
                    "Can't modify {} in local at {} line {}, near \";\"\n",
                    desc,
                    self.interner.resolve(self.file),
                    line
                ));
            }
        }
        match &target.kind {
            ExprKind::Var { sigil: VarSigil::Array, .. } => {
                let r = self.cur().alloc_reg();
                self.compile_decl(kind, target, r, line)?;
                self.cur().sub.emit(Op::ArrayToList { arr: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::Var { sigil: VarSigil::Hash, .. } => {
                let r = self.cur().alloc_reg();
                self.compile_decl(kind, target, r, line)?;
                self.cur().sub.emit(Op::HashToList { arr_or_hash: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::List(items) => {
                for it in items {
                    let sub_decl = Expr {
                        kind: ExprKind::Decl {
                            kind,
                            target: Box::new(it.clone()),
                        },
                        line,
                    };
                    self.compile_list_expr(&sub_decl)?;
                }
            }
            _ => {
                let r = self.cur().alloc_reg();
                self.compile_decl(kind, target, r, line)?;
                self.cur().sub.emit(Op::PushList { src: r }, line);
                self.cur().free_to(r);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_ref_deref_container(&mut self, dsig: VarSigil, inner: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let r = self.cur().alloc_reg();
        self.compile_lvalue_container(inner, dsig == VarSigil::Hash, r, line)?;
        let dr = self.cur().alloc_reg();
        self.cur().sub.emit(
            Op::Deref {
                dst: dr,
                src: r,
                sigil: to_global_sigil(dsig),
            },
            line,
        );
        self.cur().sub.emit(Op::MakeRef { dst, src: dr }, line);
        self.cur().free_to(mark);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_list_short_circuit(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr, line: u32) -> Result<(), String> {
        if op == BinOp::And && is_const_false_cond(lhs) && expr_has_top_my_decl(rhs) {
            return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
        }
        if op == BinOp::Or && is_const_true_cond(lhs) && expr_has_top_my_decl(rhs) {
            return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
        }
        let list_known_empty = matches!(self.cur().sub.ops.last(), Some(Op::ClearList));
        let saved = if !list_known_empty && self.expr_may_clobber_list(lhs) {
            let s = self.cur().alloc_reg();
            self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
            Some(s)
        } else {
            None
        };
        let lr = self.cur().alloc_reg();
        self.compile_expr(lhs, Context::Scalar, lr)?;
        if let Some(s) = saved {
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
            self.cur().sub.emit(Op::ClearReg { reg: s }, line);
        }
        let skip = match op {
            BinOp::And => self.cur().sub.emit(Op::JumpIfFalse { cond: lr, target: 0 }, line),
            BinOp::Or => self.cur().sub.emit(Op::JumpIfTrue { cond: lr, target: 0 }, line),
            _ => self.cur().sub.emit(Op::JumpIfDefined { cond: lr, target: 0 }, line),
        };
        self.compile_list_expr(rhs)?;
        let done = self.cur().sub.emit(Op::Jump { target: 0 }, line);
        let short_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(skip, short_pc);
        self.cur().sub.emit(Op::PushList { src: lr }, line);
        let end = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(done, end);
        self.cur().sub.emit(Op::ClearReg { reg: lr }, line);
        self.cur().free_to(saved.unwrap_or(lr));
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_lock_call(&mut self, arg: &Expr, ctx: Context, dst: Reg, line: u32) -> Result<(), String> {
        match &arg.kind {
            ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash | VarSigil::Code, .. } => {
                let ref_expr = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(arg.clone()),
                    },
                    line,
                };
                self.compile_expr(&ref_expr, Context::Scalar, dst)?;
            }
            ExprKind::Deref { sigil: sig @ (VarSigil::Array | VarSigil::Hash | VarSigil::Code), operand } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                let gs = match sig {
                    VarSigil::Array => GlobalSigil::Array,
                    VarSigil::Hash => GlobalSigil::Hash,
                    _ => GlobalSigil::Code,
                };
                self.cur().sub.emit(Op::Deref { dst: r, src: r, sigil: gs }, line);
                if *sig == VarSigil::Code {
                    self.cur().sub.emit(Op::Move { dst, src: r }, line);
                } else {
                    self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                }
                self.cur().free_to(r);
            }
            _ => {
                self.compile_expr(arg, Context::Scalar, dst)?;
            }
        }
        if ctx == Context::List {
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::PushList { src: dst }, line);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_slice_target(
        &mut self,
        target: &Expr,
        is_hash: bool,
        for_lvalue: bool,
        tr: Reg,
        line: u32,
    ) -> Result<(), String> {
        match &target.kind {
            ExprKind::Var { name, .. } => {
                let s = if is_hash {
                    VarSigil::Hash
                } else {
                    VarSigil::Array
                };
                self.emit_load_container_at(target as *const Expr as usize, s, name, tr, line);
                Ok(())
            }
            ExprKind::Deref { operand, .. } => {
                if for_lvalue {
                    self.compile_lvalue_container(operand, is_hash, tr, line)
                } else {
                    self.compile_expr(operand, Context::Scalar, tr)
                }
            }
            _ if !for_lvalue && is_list_slice_target(target, is_hash) => {
                self.cur().sub.emit(Op::ClearList, line);
                self.compile_list_expr(target)?;
                self.cur().sub.emit(Op::NewArrayFromList { dst: tr }, line);
                Ok(())
            }
            _ => {
                if for_lvalue {
                    self.compile_lvalue_container(target, is_hash, tr, line)
                } else {
                    self.compile_expr(target, Context::Scalar, tr)
                }
            }
        }
    }

    fn record_bareword_glob_mention(&mut self, expr: &Expr, line: u32) {
        if let ExprKind::Bareword(w) = &expr.kind {
            self.bareword_fh_ptrs.insert(expr as *const Expr as usize);
            if BuiltinId::from_name(w).is_none() && !self.is_bareword_sub(w) {
                let (pkg, sym) = if w.contains("::") {
                    self.split_qualified(w)
                } else {
                    (self.cur().package, self.interner.intern(w))
                };
                self.record_global_mention(expr as *const Expr as usize, VarSigil::Glob, pkg, sym, line);
            }
        }
    }

    fn emit_save_local_slice(&mut self, tr: Reg, keys_arr: Reg, is_hash: bool, line: u32) {
        let len_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: keys_arr }, line);
        let i_r = self.cur().alloc_reg();
        let zero = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: i_r, idx: zero }, line);
        let loop_pc = self.cur().sub.ops.len() as u32;
        let cond_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumLt { dst: cond_r, a: i_r, b: len_r }, line);
        let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
        let kr = self.cur().alloc_reg();
        self.cur().sub.emit(
            Op::IndexGet {
                dst: kr,
                target: keys_arr,
                key: i_r,
                is_hash: false,
            },
            line,
        );
        self.cur().sub.emit(
            Op::SaveLocalElem {
                target: tr,
                key: kr,
                is_hash,
            },
            line,
        );
        self.cur().sub.emit(Op::Inc { reg: i_r }, line);
        self.cur().sub.emit(Op::Jump { target: loop_pc }, line);
        let end_pc = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(exit_j, end_pc);
        self.cur().free_to(len_r);
    }

    fn resolve_and_record(
        &mut self,
        node_ptr: usize,
        sigil: VarSigil,
        name: &str,
        line: u32,
    ) -> VarResolution {
        let res = self.resolve_var_target(sigil, name);
        if let VarResolution::Global(pkg, sym) = res {
            let is_our = self.cur().our_vars.iter().any(|(s, n, p, _, _)| *s == sigil && n == name && *p == pkg);
            if !is_our {
                self.record_global_mention(node_ptr, sigil, pkg, sym, line);
            }
        }
        res
    }

    fn emit_load_container(&mut self, sigil: VarSigil, name: &str, dst: Reg, line: u32) {
        self.emit_load_container_with(sigil, name, dst, line, None);
    }

    fn emit_load_container_at(
        &mut self,
        node_ptr: usize,
        sigil: VarSigil,
        name: &str,
        dst: Reg,
        line: u32,
    ) {
        self.emit_load_container_with(sigil, name, dst, line, Some(node_ptr));
    }

    fn emit_load_container_with(
        &mut self,
        sigil: VarSigil,
        name: &str,
        dst: Reg,
        line: u32,
        node_ptr: Option<usize>,
    ) {
        let res = if let Some(ptr) = node_ptr {
            self.resolve_and_record(ptr, sigil, name, line)
        } else {
            self.resolve_var_target(sigil, name)
        };
        match res {
            VarResolution::Local(reg, _) => {
                self.cur().sub.emit(Op::Move { dst, src: reg }, line);
            }
            VarResolution::Upvalue(idx) => {
                self.cur().sub.emit(Op::GetUpvalContainer { dst, idx }, line);
            }
            VarResolution::Global(pkg, sym) => {
                self.cur().sub.emit(
                    Op::GetGlobalContainer {
                        dst,
                        sigil: to_global_sigil(sigil),
                        pkg,
                        name: sym,
                    },
                    line,
                );
            }
            VarResolution::ArgsArray => {
                self.cur().sub.emit(Op::LoadArgsArray { dst }, line);
            }
            VarResolution::Capture(idx) => {
                self.cur().sub.emit(Op::LoadCapture { dst, idx }, line);
            }
        }
    }

    fn emit_load_scalar_var(&mut self, name: &str, dst: Reg, line: u32) {
        self.emit_load_scalar_var_with(name, dst, line, None);
    }

    fn emit_load_scalar_var_at(&mut self, node_ptr: usize, name: &str, dst: Reg, line: u32) {
        self.emit_load_scalar_var_with(name, dst, line, Some(node_ptr));
    }

    fn emit_load_scalar_var_with(
        &mut self,
        name: &str,
        dst: Reg,
        line: u32,
        node_ptr: Option<usize>,
    ) {
        let res = if let Some(ptr) = node_ptr {
            self.resolve_and_record(ptr, VarSigil::Scalar, name, line)
        } else {
            self.resolve_var_target(VarSigil::Scalar, name)
        };
        match res {
            VarResolution::Local(reg, true) => {
                self.cur().sub.emit(Op::LoadCell { dst, cell: reg }, line);
            }
            VarResolution::Local(reg, false) => {
                self.cur().sub.emit(Op::Move { dst, src: reg }, line);
            }
            VarResolution::Upvalue(idx) => {
                self.cur().sub.emit(Op::LoadUpval { dst, idx }, line);
            }
            VarResolution::Global(pkg, sym) => {
                self.cur().sub.emit(
                    Op::LoadGlobal {
                        dst,
                        sigil: GlobalSigil::Scalar,
                        pkg,
                        name: sym,
                    },
                    line,
                );
            }
            VarResolution::ArgsArray => {
                self.cur().sub.emit(Op::LoadArgsArray { dst }, line);
            }
            VarResolution::Capture(idx) => {
                self.cur().sub.emit(Op::LoadCapture { dst, idx }, line);
            }
        }
    }

    fn emit_store_var(&mut self, res: VarResolution, src: Reg, line: u32) {
        match res {
            VarResolution::Local(reg, true) => {
                self.cur().sub.emit(Op::StoreCell { cell: reg, src }, line);
            }
            VarResolution::Local(reg, false) => {
                self.cur().sub.emit(Op::Move { dst: reg, src }, line);
            }
            VarResolution::Upvalue(idx) => {
                self.cur().sub.emit(Op::StoreUpval { idx, src }, line);
            }
            VarResolution::Global(pkg, sym) => {
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg,
                        name: sym,
                        src,
                    },
                    line,
                );
            }
            VarResolution::Capture(_) => {
                let mr = self.cur().alloc_reg();
                let msg = self.err_at("Modification of a read-only value attempted", line);
                let midx = self.cur().sub.add_const_str(msg);
                self.cur().sub.emit(Op::LoadStr { dst: mr, idx: midx }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: mr }, line);
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst: mr,
                        id: BuiltinId::Die as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Void,
                    },
                    line,
                );
                self.cur().free_to(mr);
            }
            _ => {}
        }
    }

    fn is_top_phase_lexical(&self, sigil: VarSigil, name: &str) -> bool {
        self.stack.len() == 1
            && self.stack[0].scope_depth == 0
            && self.phase_lexicals.contains_key(&(sigil, name.to_owned()))
    }

    fn is_block_phase_lexical(&self, sigil: VarSigil, name: &str) -> bool {
        self.stack.len() == 1
            && self.stack[0].scope_depth > 0
            && self.stack[0].block_phase_my_refs.contains(&(sigil, name.to_owned()))
    }

    fn alloc_state_syms(&mut self, sigil: VarSigil, name: &str) -> (SymId, SymId) {
        let uid = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
        self.state_counter = self.state_counter.saturating_add(1);
        let val_sym = self.interner.intern(&format!("__perlrs_state_{}_{}", uid, name));
        let init_sym = self.interner.intern(&format!("__perlrs_state_init_{}", uid));
        let d = self.cur().scope_depth;
        let seq = self.cur().next_seq();
        self.cur()
            .state_vars
            .push((sigil, name.to_owned(), val_sym, init_sym, d, seq));
        (val_sym, init_sym)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_expr(&mut self, expr: &Expr, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = expr.line;
        if line != 0 {
            self.cur().current_line = line;
        }
        match &expr.kind {
            ExprKind::Undef => {
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
            }
            ExprKind::UndefTarget(target) => {
                self.compile_undef_target(target, dst, line)?;
            }
            ExprKind::Int(i) => {
                if (*i >= crate::value::INT48_MIN) && (*i <= crate::value::INT48_MAX) {
                    let idx = self.cur().sub.add_const_val(Value::from_i48_unchecked(*i));
                    self.cur().sub.emit(Op::LoadConst { dst, idx }, line);
                } else {
                    // Preserve exact 64-bit integer digits without lossy f64 demotion;
                    // arithmetic ops promote via Value::as_exact_i64 -> HeapObj::BigInt.
                    let idx = self.cur().sub.add_const_str(i.to_string());
                    self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
                }
            }
            ExprKind::Float(f) => {
                let idx = self.cur().sub.add_const_val(Value::from_f64(*f));
                self.cur().sub.emit(Op::LoadConst { dst, idx }, line);
            }
            ExprKind::Str(s) => {
                let idx = self.add_str_const(s.clone());
                self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
            }
            ExprKind::Bareword(w) => {
                if matches!(w.as_str(), "pack" | "unpack") {
                    return Err(format!(
                        "Not enough arguments for {} at {} line {}.\n",
                        w,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
                if w == "CORE::__SUB__" {
                    self.cur().sub.emit(Op::LoadCurrentSub { dst }, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                }
                if w == "shift" && ctx != Context::List && self.stack.len() > 1 {
                    self.cur().sub.emit(Op::ShiftArg { dst }, line);
                    return Ok(());
                }
                if w == "pos" {
                    let tr = self.cur().alloc_reg();
                    self.emit_load_scalar_var("_", tr, line);
                    self.cur().sub.emit(Op::GetPos { dst, target: tr }, line);
                    self.cur().free_to(tr);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                }
                if self.cur().bytes_mode && matches!(w.as_str(), "length" | "ord" | "chr") {
                    let bytes_pkg = self.interner.intern("bytes");
                    let sym = self.interner.intern(w);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(
                        Op::CallNamed {
                            dst,
                            name: sym,
                            pkg: bytes_pkg,
                            ctx,
                        },
                        line,
                    );
                    return Ok(());
                }
                let cur_pkg = self.cur().package;
                if self.const_undef_subs.contains(&(cur_pkg, w.clone())) {
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                }
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let bw_override_pkg = if self.known_bareword_subs.get(&cur_pkg).map_or(false, |s| s.contains(w)) {
                    Some(cur_pkg)
                } else if self.known_bareword_subs.get(&cg_pkg).map_or(false, |s| s.contains(w)) {
                    Some(cg_pkg)
                } else {
                    None
                };
                if let Some(opkg) = bw_override_pkg {
                    let lv = std::mem::take(&mut self.next_call_is_lvalue);
                    let sym = self.interner.intern(w);
                    if let Some(proto) = self.sub_protos.get(&(opkg, sym)).cloned() {
                        let fq = format!("{}::{}", self.interner.resolve(opkg), w);
                        self.compile_user_sub_args_with_proto(&[], &proto, &fq, line)?;
                    } else {
                        self.cur().sub.emit(Op::ClearList, line);
                    }
                    if lv {
                        self.cur().sub.emit(Op::SetNextCallLvalue, line);
                    }
                    self.cur().sub.emit(
                        Op::CallNamed {
                            dst,
                            name: sym,
                            pkg: opkg,
                            ctx,
                        },
                        line,
                    );
                    return Ok(());
                }
                if w.contains("::") {
                    let (qpkg_s, qshort_s) = w.rsplit_once("::").unwrap();
                    let qpkg = self.interner.intern(qpkg_s);
                    let qsym = self.interner.intern(qshort_s);
                    if self.sub_protos.contains_key(&(qpkg, qsym))
                        || self.lvalue_subs.contains(&(qpkg, qsym))
                        || matches!(
                            qpkg_s,
                            "Fcntl" | "Socket" | "POSIX" | "Symbol" | "Time::HiRes" | "Scalar::Util" | "List::Util"
                        )
                    {
                        let lv = std::mem::take(&mut self.next_call_is_lvalue);
                        self.cur().sub.emit(Op::ClearList, line);
                        if lv {
                            self.cur().sub.emit(Op::SetNextCallLvalue, line);
                        }
                        self.cur().sub.emit(
                            Op::CallNamed {
                                dst,
                                name: qsym,
                                pkg: qpkg,
                                ctx,
                            },
                            line,
                        );
                        return Ok(());
                    }
                }
                if matches!(w.as_str(), "keys" | "values" | "each") {
                    let fname = self.interner.resolve(self.file);
                    return Err(format!(
                        "Not enough arguments for {} at {} line {}, near \"{}\"\n",
                        w, fname, line, w
                    ));
                }
                // Zero-arg builtin check (e.g. `time`, `rand`, `wantarray`, `caller`, `shift`, `pop`, `eof`, `tell`)
                if matches!(
                    w.as_str(),
                    "time" | "rand" | "wantarray" | "caller" | "shift" | "pop" | "eof" | "tell"
                        | "localtime" | "gmtime" | "chomp" | "chop" | "length" | "lc" | "uc"
                        | "lcfirst" | "ucfirst" | "fc" | "ord" | "hex" | "oct" | "abs" | "int"
                        | "sqrt" | "sin" | "cos" | "exp" | "log" | "quotemeta" | "done_testing"
                        | "die" | "warn" | "exit" | "print" | "say" | "fork" | "wait" | "getppid"
                        | "ref"
                ) {
                    if let Some(bid) = BuiltinId::from_name(w) {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(
                            Op::CallBuiltin {
                                dst,
                                id: bid as u16,
                                fh_reg: u16::MAX,
                                ctx,
                            },
                            line,
                        );
                        return Ok(());
                    }
                }
                if matches!(w.as_str(), "DATA" | "STDIN" | "STDOUT" | "STDERR") {
                    if w == "DATA" {
                        self.cur().sub.emit(Op::LoadDataHandle { dst }, line);
                        return Ok(());
                    }
                }
                if (self.cur().strict_flags & 2) != 0
                    && !self.allow_bareword_expr
                    && !self.bareword_fh_ptrs.contains(&(expr as *const Expr as usize))
                    && !matches!(
                        w.as_str(),
                        "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT" | "DATA"
                    )
                    && !w.contains("::")
                    && BuiltinId::from_name(w).is_none()
                {
                    return Err(format!(
                        "Bareword \"{}\" not allowed while \"strict subs\" in use at {} line {}.\n",
                        w,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
                // Treat bareword as string constant or zero-arg sub call if needed
                let idx = self.cur().sub.add_const_str(w.clone());
                self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
            }
            ExprKind::SpecialConst(sc) => match sc {
                SpecialConst::Line => {
                    let idx = self.cur().sub.add_const_val(Value::from_i48_unchecked(line as i64));
                    self.cur().sub.emit(Op::LoadConst { dst, idx }, line);
                }
                SpecialConst::File => {
                    let fname = self.interner.resolve(self.file).to_owned();
                    let idx = self.cur().sub.add_const_str(fname);
                    self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
                }
                SpecialConst::Package | SpecialConst::Class => {
                    self.cur().sub.emit(Op::LoadPackage { dst }, line);
                }
                SpecialConst::Sub => {
                    if self.cur().current_sub_mode {
                        self.cur().sub.emit(Op::LoadCurrentSub { dst }, line);
                    } else {
                        let idx = self.cur().sub.add_const_str("__SUB__".to_owned());
                        self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
                    }
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                }
            },
            ExprKind::InterpStr(parts) => {
                self.compile_interp_str(parts, dst, line)?;
            }
            ExprKind::Qw(words) => {
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    for w in words {
                        let sidx = self.cur().sub.add_const_str(w.clone());
                        self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                } else if let Some(last) = words.last() {
                    let sidx = self.cur().sub.add_const_str(last.clone());
                    self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
                } else {
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
                }
            }
            ExprKind::Qx(cmd) => {
                let cur_pkg = self.cur().package;
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let rp_pkg = if self.known_bareword_subs.get(&cur_pkg).is_some_and(|s| s.contains("readpipe")) {
                    Some(cur_pkg)
                } else if self.known_bareword_subs.get(&cg_pkg).is_some_and(|s| s.contains("readpipe")) {
                    Some(cg_pkg)
                } else {
                    None
                };
                let cr = self.cur().alloc_reg();
                self.compile_expr(cmd, Context::Scalar, cr)?;
                if let Some(opkg) = rp_pkg {
                    let sym = self.interner.intern("readpipe");
                    if let Some(proto) = self.sub_protos.get(&(opkg, sym)).cloned() {
                        let fq = format!("{}::readpipe", self.interner.resolve(opkg));
                        self.compile_user_sub_args_with_proto(std::slice::from_ref(cmd.as_ref()), &proto, &fq, line)?;
                    } else {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: cr }, line);
                    }
                    self.cur().sub.emit(Op::CallNamed { dst, name: sym, pkg: opkg, ctx }, line);
                } else {
                    self.cur().sub.emit(Op::Qx { dst, cmd_reg: cr, ctx }, line);
                }
                self.cur().free_to(cr);
            }
            ExprKind::Var { sigil, name } => match sigil {
                VarSigil::Scalar => {
                    self.emit_load_scalar_var_at(expr as *const Expr as usize, name, dst, line);
                }
                VarSigil::Array => {
                    let r = self.cur().alloc_reg();
                    self.emit_load_container_at(expr as *const Expr as usize, VarSigil::Array, name, r, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: r }, line);
                    }
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: r }, line);
                    self.cur().free_to(r);
                }
                VarSigil::Hash => {
                    let r = self.cur().alloc_reg();
                    self.emit_load_container_at(expr as *const Expr as usize, VarSigil::Hash, name, r, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::HashToList { arr_or_hash: r }, line);
                        self.cur().sub.emit(Op::ListLen { dst }, line);
                    } else {
                        self.cur().sub.emit(Op::ArrayLen { dst, arr: r }, line);
                    }
                    self.cur().free_to(r);
                }
                VarSigil::Code => {
                    if name == "CORE::__SUB__" {
                        self.cur().sub.emit(Op::LoadCurrentSub { dst }, line);
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: dst }, line);
                        }
                        return Ok(());
                    }
                    // Bare `&foo` (not under `\` and without parens) invokes `foo` forwarding caller's `@_`.
                    let (pkg, sym) = if name.contains("::") {
                        self.split_qualified(name)
                    } else {
                        (self.cur().package, self.interner.intern(name))
                    };
                    let ar = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::LoadArgsArray { dst: ar }, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: ar }, line);
                    self.cur().free_to(ar);
                    self.cur().sub.emit(
                        Op::CallNamed {
                            dst,
                            name: sym,
                            pkg,
                            ctx,
                        },
                        line,
                    );
                }
                VarSigil::Glob => {
                    let (pkg, sym) = if name.contains("::") {
                        self.split_qualified(name)
                    } else {
                        (self.cur().package, self.interner.intern(name))
                    };
                    self.record_global_mention(expr as *const Expr as usize, VarSigil::Glob, pkg, sym, line);
                    self.cur().sub.emit(
                        Op::LoadGlobal {
                            dst,
                            sigil: GlobalSigil::Glob,
                            pkg,
                            name: sym,
                        },
                        line,
                    );
                }
            },
            ExprKind::ArrayLastIdx(name) => {
                let r = self.cur().alloc_reg();
                self.emit_load_container_at(expr as *const Expr as usize, VarSigil::Array, name, r, line);
                self.cur().sub.emit(Op::ArrayLastIdx { dst, arr: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::RefLastIdx(inner) => {
                let r = self.cur().alloc_reg();
                self.compile_expr(inner, Context::Scalar, r)?;
                let arr = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::Deref {
                        dst: arr,
                        src: r,
                        sigil: GlobalSigil::Array,
                    },
                    line,
                );
                self.cur().sub.emit(Op::ArrayLastIdx { dst, arr }, line);
                self.cur().free_to(r);
            }
            ExprKind::Decl { kind, target } => {
                self.compile_decl(*kind, target, dst, line)?;
            }
            ExprKind::List(items) => {
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    for it in items {
                        self.compile_list_expr(it)?;
                    }
                    self.cur().sub.emit(Op::ListLen { dst }, line);
                } else if items.is_empty() {
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
                } else {
                    for (i, it) in items.iter().enumerate() {
                        let ictx = if i + 1 == items.len() {
                            ctx
                        } else {
                            Context::Void
                        };
                        self.compile_expr(it, ictx, dst)?;
                    }
                }
            }
            ExprKind::ArrayRef(items) => {
                if items.len() == 1
                    && !matches!(
                        items[0].kind,
                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::List(_)
                            | ExprKind::Qw(_)
                            | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
                            | ExprKind::Call { .. }
                            | ExprKind::MethodCall { .. }
                            | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Slice { .. }
                            | ExprKind::Map { .. }
                            | ExprKind::Grep { .. }
                            | ExprKind::Sort { .. }
                            | ExprKind::Readline(_)
                            | ExprKind::GlobLit(_)
                            | ExprKind::Qx(_)
                            | ExprKind::DoBlock(_)
                            | ExprKind::EvalBlock(_)
                            | ExprKind::EvalStr(_) | ExprKind::EvalBytes(_)
                            | ExprKind::Ternary { .. }
                    )
                    && !matches!(&items[0].kind, ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs))
                {
                    if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &items[0].kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::NewArrayRef1 { dst, val: lr }, line);
                            return Ok(());
                        }
                    }
                    let vr = self.cur().alloc_reg();
                    self.compile_expr(&items[0], Context::Scalar, vr)?;
                    self.cur().sub.emit(Op::NewArrayRef1 { dst, val: vr }, line);
                    self.cur().free_to(vr);
                    return Ok(());
                }
                self.cur().sub.emit(Op::ClearList, line);
                for it in items {
                    self.compile_list_expr(it)?;
                }
                self.cur().sub.emit(Op::NewArrayRefFromList { dst }, line);
            }
            ExprKind::HashRef(items) => {
                if items.len() == 2 {
                    if let ExprKind::Str(k) = &items[0].kind {
                        if k.len() <= 6 {
                            let key_idx = self.cur().sub.add_const_str(k.clone());
                            if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &items[1].kind {
                                if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                                    self.cur().sub.emit(Op::NewHashRef1 { dst, key_idx, val: lr }, line);
                                    return Ok(());
                                }
                            }
                            let vr = self.cur().alloc_reg();
                            self.compile_expr(&items[1], Context::Scalar, vr)?;
                            self.cur().sub.emit(Op::NewHashRef1 { dst, key_idx, val: vr }, line);
                            self.cur().free_to(vr);
                            return Ok(());
                        }
                    }
                } else if items.len() == 4 {
                    if let (ExprKind::Str(k1), ExprKind::Str(k2)) = (&items[0].kind, &items[2].kind) {
                        if k1.len() <= 6 && k2.len() <= 6 {
                            let k1_idx = self.cur().sub.add_const_str(k1.clone());
                            let k2_idx = self.cur().sub.add_const_str(k2.clone());
                            let mut free_mark: Option<Reg> = None;
                            let v1 = if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &items[1].kind {
                                if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                                    lr
                                } else {
                                    let t = self.cur().alloc_reg();
                                    free_mark = Some(t);
                                    self.compile_expr(&items[1], Context::Scalar, t)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                free_mark = Some(t);
                                self.compile_expr(&items[1], Context::Scalar, t)?;
                                t
                            };
                            let v2 = if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &items[3].kind {
                                if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                                    lr
                                } else {
                                    let t = self.cur().alloc_reg();
                                    if free_mark.is_none() {
                                        free_mark = Some(t);
                                    }
                                    self.compile_expr(&items[3], Context::Scalar, t)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                if free_mark.is_none() {
                                    free_mark = Some(t);
                                }
                                self.compile_expr(&items[3], Context::Scalar, t)?;
                                t
                            };
                            self.cur().sub.emit(
                                Op::NewHashRef2 { dst, k1_idx, v1, k2_idx, v2 },
                                line,
                            );
                            if let Some(m) = free_mark {
                                self.cur().free_to(m);
                            }
                            return Ok(());
                        }
                    }
                }
                // Direct `{ k => v, ... }` construction when all keys are constant strings/barewords:
                // avoids allocating a throwaway heap `Array` whenever a value contains `[...]` or `{...}`.
                if items.len() >= 4
                    && items.len() % 2 == 0
                    && items.iter().step_by(2).all(|k| {
                        matches!(k.kind, ExprKind::Str(_) | ExprKind::Bareword(_))
                    })
                {
                    let hr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::NewHashRefFromList { dst: hr }, line);
                    let vr = self.cur().alloc_reg();
                    let mut i = 0usize;
                    while i < items.len() {
                        let key_str = match &items[i].kind {
                            ExprKind::Str(s) | ExprKind::Bareword(s) => s.clone(),
                            _ => unreachable!(),
                        };
                        let kidx = self.cur().sub.add_const_str(key_str);
                        self.compile_expr(&items[i + 1], Context::Scalar, vr)?;
                        self.cur().sub.emit(
                            Op::HashSetConst {
                                target: hr,
                                key_idx: kidx,
                                val: vr,
                            },
                            line,
                        );
                        i += 2;
                    }
                    self.cur().sub.emit(Op::Move { dst, src: hr }, line);
                    self.cur().free_to(hr);
                    return Ok(());
                }
                self.cur().sub.emit(Op::ClearList, line);
                for it in items {
                    self.compile_list_expr(it)?;
                }
                self.cur().sub.emit(Op::NewHashRefFromList { dst }, line);
            }
            ExprKind::AnonSub { proto, body } => {
                self.compile_anon_sub_expr(proto.as_deref(), body, dst, line)?;
            }
            ExprKind::Unary { op, operand } => {
                self.compile_unary(*op, operand, ctx, dst, line)?;
            }
            ExprKind::Binary { op, lhs, rhs } => {
                self.compile_binary(*op, lhs, rhs, ctx, dst, line)?;
            }
            ExprKind::TernaryChain { branches, else_expr } => {
                let mut end_jumps: Vec<usize> = Vec::with_capacity(branches.len());
                for (cond, then_expr, bline) in branches {
                    let c = self.cur().alloc_reg();
                    self.compile_expr(cond, Context::Scalar, c)?;
                    let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, *bline);
                    self.cur().free_to(c);
                    let branch_ctx = if ctx == Context::List && !expr_is_list_capable(then_expr) {
                        Context::Scalar
                    } else {
                        ctx
                    };
                    self.compile_expr(then_expr, branch_ctx, dst)?;
                    end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, *bline));
                    let next_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(skip, next_pc);
                }
                let else_ctx = if ctx == Context::List && !expr_is_list_capable(else_expr) {
                    Context::Scalar
                } else {
                    ctx
                };
                self.compile_expr(else_expr, else_ctx, dst)?;
                let end_pc = self.cur().sub.ops.len() as u32;
                for ej in end_jumps {
                    self.cur().sub.patch_jump(ej, end_pc);
                }
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let list_capable = ctx == Context::List
                    && (expr_is_list_capable(then_expr) || expr_is_list_capable(else_expr));
                let branch_ctx = if ctx == Context::List && !list_capable {
                    Context::Scalar
                } else {
                    ctx
                };
                let c = self.cur().alloc_reg();
                self.compile_expr(cond, Context::Scalar, c)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                if list_capable {
                    if matches!(then_expr.kind, ExprKind::Call { .. } | ExprKind::MethodCall { .. }) {
                        self.compile_expr(then_expr, Context::List, dst)?;
                    } else if !expr_is_list_capable(then_expr) {
                        self.compile_expr(then_expr, Context::Scalar, dst)?;
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    } else {
                        self.compile_list_args(std::slice::from_ref(then_expr.as_ref()), line)?;
                    }
                } else {
                    self.compile_expr(then_expr, branch_ctx, dst)?;
                }
                let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let else_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, else_pc);
                if list_capable {
                    if matches!(else_expr.kind, ExprKind::Call { .. } | ExprKind::MethodCall { .. }) {
                        self.compile_expr(else_expr, Context::List, dst)?;
                    } else if !expr_is_list_capable(else_expr) {
                        self.compile_expr(else_expr, Context::Scalar, dst)?;
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    } else {
                        self.compile_list_args(std::slice::from_ref(else_expr.as_ref()), line)?;
                    }
                } else {
                    self.compile_expr(else_expr, branch_ctx, dst)?;
                }
                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(end_j, end_pc);
            }
            ExprKind::Index {
                target,
                index,
                is_hash,
                is_arrow,
            } => {
                // Fast path: `$_[N]` with constant non-negative int emits `Op::LoadArgElem` (zero heap alloc!)
                if !*is_hash && !*is_arrow {
                    if let (
                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Scalar, name },
                        ExprKind::Int(i),
                    ) = (&target.kind, &index.kind)
                    {
                        if name == "_" && *i >= 0 && (*i as u64) <= u16::MAX as u64 {
                            self.cur().sub.emit(Op::LoadArgElem { dst, idx: *i as u16 }, line);
                            return Ok(());
                        }
                    }
                }
                let mark = self.cur().next_reg;
                let target_r = if *is_arrow {
                    if matches!(target.kind, ExprKind::Index { .. }) {
                        let tr = self.cur().alloc_reg();
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                        tr
                    } else if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            if lr != dst {
                                lr
                            } else {
                                let tr = self.cur().alloc_reg();
                                self.compile_expr(target, Context::Scalar, tr)?;
                                tr
                            }
                        } else {
                            let tr = self.cur().alloc_reg();
                            self.compile_lvalue_container(target, *is_hash, tr, line)?;
                            tr
                        }
                    } else {
                        let tr = self.cur().alloc_reg();
                        self.compile_expr(target, Context::Scalar, tr)?;
                        tr
                    }
                } else if let ExprKind::Var { sigil, name } = &target.kind {
                    if *sigil == VarSigil::Glob {
                        let tr = self.cur().alloc_reg();
                        self.compile_expr(target, Context::Scalar, tr)?;
                        tr
                    } else {
                        let s = if *is_hash {
                            VarSigil::Hash
                        } else {
                            VarSigil::Array
                        };
                        if let VarResolution::Local(hr, _) = self.resolve_var_target(s, name) {
                            if hr != dst {
                                hr
                            } else {
                                let tr = self.cur().alloc_reg();
                                self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, name, tr, line);
                                tr
                            }
                        } else {
                            let tr = self.cur().alloc_reg();
                            self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, name, tr, line);
                            tr
                        }
                    }
                } else if matches!(target.kind, ExprKind::Index { .. }) {
                    let tr = self.cur().alloc_reg();
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    tr
                } else if let ExprKind::Qw(words) = &target.kind {
                    let tr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ClearList, line);
                    let tmp = self.cur().alloc_reg();
                    for w in words {
                        let sidx = self.cur().sub.add_const_str(w.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: tmp, idx: sidx }, line);
                        self.cur().sub.emit(Op::PushList { src: tmp }, line);
                    }
                    self.cur().free_to(tmp);
                    self.cur().sub.emit(Op::NewArrayFromList { dst: tr }, line);
                    tr
                } else if matches!(
                    target.kind,
                    ExprKind::Map { .. }
                        | ExprKind::Grep { .. }
                        | ExprKind::Sort { .. }
                        | ExprKind::List(_)
                        | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
                        | ExprKind::Call { .. }
                        | ExprKind::MethodCall { .. }
                        | ExprKind::Slice { .. }
                ) {
                    let tr = self.cur().alloc_reg();
                    self.compile_list_args(&[target.as_ref().clone()], line)?;
                    self.cur().sub.emit(Op::NewArrayFromList { dst: tr }, line);
                    tr
                } else {
                    let tr = self.cur().alloc_reg();
                    self.compile_expr(target, Context::Scalar, tr)?;
                    tr
                };
                // Direct constant-index array element load (`$a->[idx]`, `$F[idx]`) bypassing key register load.
                if !*is_hash {
                    if let ExprKind::Int(i) = index.kind {
                        if (0..=65535).contains(&i) {
                            self.cur().sub.emit(
                                Op::ArrayGetImm {
                                    dst,
                                    target: target_r,
                                    idx: i as u16,
                                },
                                line,
                            );
                            self.cur().free_to(mark);
                            return Ok(());
                        }
                    }
                }
                // Direct constant-key hash element load (`$h{key}`, `$obj->{field}`) bypassing `LoadStr`.
                // Preserve `detect_leaf_method` patterns in small sub bodies (`$_[0]->{k}`, `$self->{k}`).
                if *is_hash && !(self.stack.len() > 1 && self.cur().sub.ops.len() < 32 && self.cur().loops.is_empty() && *is_arrow) {
                    if let ExprKind::Str(lit) = &index.kind {
                        let sidx = self.cur().sub.add_const_str(lit.clone());
                        self.cur().sub.emit(
                            Op::HashGetConst {
                                dst,
                                target: target_r,
                                key_idx: sidx,
                            },
                            line,
                        );
                        self.cur().free_to(mark);
                        return Ok(());
                    }
                }
                let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &index.kind {
                    if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                        if klr != dst {
                            klr
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_expr(index, Context::Scalar, t)?;
                            t
                        }
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(index, Context::Scalar, t)?;
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, t)?;
                    t
                };
                self.cur().sub.emit(
                    Op::IndexGet {
                        dst,
                        target: target_r,
                        key: kr,
                        is_hash: *is_hash,
                    },
                    line,
                );
                self.cur().free_to(mark);
            }
            ExprKind::Slice {
                target,
                indices,
                is_hash,
                is_kv,
            } => {
                if *is_kv && ctx == Context::Scalar && self.cur().uses_warnings {
                    let tname = match &target.kind {
                        ExprKind::Var { name, .. } => name.as_str(),
                        _ => "",
                    };
                    if !tname.is_empty() {
                        let (op_c, cl_c) = if *is_hash { ('{', '}') } else { ('[', ']') };
                        let idx_desc = match &indices.kind {
                            ExprKind::Int(i) => i.to_string(),
                            ExprKind::Str(s) => format!("\"{}\"", s),
                            ExprKind::Bareword(w) => format!("\"{}\"", w),
                            _ => "...".to_owned(),
                        };
                        self.compile_warnings.push(format!(
                            "%{tname}{op_c}{idx_desc}{cl_c} in scalar context better written as ${tname}{op_c}{idx_desc}{cl_c} at {} line {line}.\n",
                            self.current_file
                        ));
                    }
                }
                let is_lslice = !*is_kv && is_list_slice_target(target, *is_hash);
                let tr = self.cur().alloc_reg();
                self.compile_slice_target(target, *is_hash, false, tr, line)?;
                self.compile_list_args(std::slice::from_ref(indices.as_ref()), line)?;
                if *is_kv {
                    self.cur().sub.emit(Op::KvSliceToList { target: tr, is_hash: *is_hash }, line);
                } else if is_lslice {
                    self.emit_list_slice_to_list(tr, line);
                } else {
                    self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: *is_hash }, line);
                }
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ListLen { dst }, line);
                } else {
                    self.cur().sub.emit(Op::PopListTo { dst }, line);
                }
                self.cur().free_to(tr);
            }
            ExprKind::Deref { sigil, operand } => {
                if *sigil == VarSigil::Code {
                    // Bare `&$code` or `&{$expr}` forwards caller's `@_`
                    let cr = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, cr)?;
                    let ar = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::LoadArgsArray { dst: ar }, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: ar }, line);
                    self.cur().free_to(ar);
                    self.cur().sub.emit(
                        Op::CallValue {
                            dst,
                            callee: cr,
                            ctx,
                        },
                        line,
                    );
                    self.cur().free_to(cr);
                    return Ok(());
                }
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                let gsig = to_global_sigil(*sigil);
                self.cur().sub.emit(
                    Op::Deref {
                        dst,
                        src: r,
                        sigil: gsig,
                    },
                    line,
                );
                if ctx == Context::List && matches!(sigil, VarSigil::Array | VarSigil::Hash) {
                    self.cur().sub.emit(Op::ClearList, line);
                    if *sigil == VarSigil::Array {
                        self.cur().sub.emit(Op::ArrayToList { arr: dst }, line);
                    } else {
                        self.cur().sub.emit(Op::HashToList { arr_or_hash: dst }, line);
                    }
                } else if ctx != Context::List && matches!(sigil, VarSigil::Array | VarSigil::Hash) {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: dst }, line);
                }
                self.cur().free_to(r);
            }
            ExprKind::Call {
                callee,
                args,
                filehandle,
            } => {
                self.compile_call(callee, args, filehandle.as_deref(), ctx, dst, line)?;
            }
            ExprKind::MethodCall {
                invocant,
                method,
                args,
                super_call,
            } => {
                let lv_call = std::mem::take(&mut self.next_call_is_lvalue);
                let inv = self.cur().alloc_reg();
                let prev_ab = self.allow_bareword_expr;
                if matches!(invocant.kind, ExprKind::Bareword(_)) {
                    self.allow_bareword_expr = true;
                }
                let inv_res = self.compile_expr(invocant, Context::Scalar, inv);
                self.allow_bareword_expr = prev_ab;
                inv_res?;
                let has_lvalue_substr_arg = args.iter().any(|a| {
                    matches!(
                        &a.kind,
                        ExprKind::Call { callee, args: sargs, filehandle: None }
                            if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                                && (sargs.len() == 2 || sargs.len() == 3)
                                && is_mutable_substr_target(&sargs[0])
                    )
                });
                if has_lvalue_substr_arg {
                    self.compile_user_sub_args(args, line)?;
                } else {
                    self.compile_list_args(args, line)?;
                }
                match method {
                    MethodName::Static(mname) => {
                        let msym = self.interner.intern(mname);
                        if lv_call {
                            self.cur().sub.emit(Op::SetNextCallLvalue, line);
                        }
                        self.cur().sub.emit(
                            Op::CallMethod {
                                dst,
                                invocant: inv,
                                method: msym,
                                super_call: *super_call,
                                ctx,
                            },
                            line,
                        );
                    }
                    MethodName::Dynamic(mexpr) => {
                        let mr = self.cur().alloc_reg();
                        self.compile_expr(mexpr, Context::Scalar, mr)?;
                        if lv_call {
                            self.cur().sub.emit(Op::SetNextCallLvalue, line);
                        }
                        self.cur().sub.emit(
                            Op::CallMethodDyn {
                                dst,
                                invocant: inv,
                                method_reg: mr,
                                ctx,
                            },
                            line,
                        );
                    }
                }
                self.cur().free_to(inv);
            }
            ExprKind::DoBlock(stmts) => {
                let bctx = if ctx == Context::List && !stmts_is_list_capable(stmts) {
                    Context::Scalar
                } else {
                    ctx
                };
                self.compile_block_stmts(stmts, bctx, dst, true)?;
            }
            ExprKind::DoFile(path) => {
                let pr = self.cur().alloc_reg();
                self.compile_expr(path, Context::Scalar, pr)?;
                self.cur().sub.emit(Op::DoFile { dst, path_reg: pr, ctx }, line);
                self.cur().free_to(pr);
            }
            ExprKind::EvalBlock(stmts) => {
                self.compile_eval_block_expr(stmts, ctx, dst, line)?;
            }
            ExprKind::EvalStr(_)
            | ExprKind::EvalBytes(_)
            | ExprKind::Require(_)
            | ExprKind::Match { .. }
            | ExprKind::Qr(_)
            | ExprKind::Subst { .. }
            | ExprKind::Translit { .. }
            | ExprKind::Readline(_)
            | ExprKind::GlobLit(_)
            | ExprKind::Map { .. }
            | ExprKind::Grep { .. }
            | ExprKind::Sort { .. } => {
                return self.compile_expr_regex_and_list(expr, ctx, dst);
            }
            ExprKind::Return(val) => {
                if !self.cur().eval_returns.is_empty() {
                    // `return` inside `eval { ... }` exits the eval block cleanly!
                    let eval_depth = self.cur().eval_returns.last().unwrap().0;
                    if let Some(v) = val {
                        self.compile_expr(v, Context::Scalar, dst)?;
                    } else {
                        self.cur().sub.emit(Op::LoadUndef { dst }, line);
                    }
                    self.emit_scope_clears_down_to(eval_depth, line);
                    self.cur().sub.emit(Op::PopTry, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().eval_returns.last_mut().unwrap().1.push((j, dst));
                    return Ok(());
                }
                if let Some(v) = val {
                    if self.cur().is_lvalue
                        && (matches!(
                            v.kind,
                            ExprKind::Var {
                                sigil: VarSigil::Scalar | VarSigil::Array | VarSigil::Hash,
                                ..
                            } | ExprKind::Index { .. }
                                | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                        ) || is_lvalue_substr_or_vec(v)
                            || is_lvalue_pos(v)
                            || self.expr_is_callable_lvalue_lhs(v))
                    {
                        self.compile_lvalue_return(v, dst, line, false)?;
                    } else if matches!(
                        v.kind,
                        ExprKind::Binary { op: BinOp::Range | BinOp::Range3, .. }
                            | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::DoBlock(_)
                    ) || expr_has_do_block(v) {
                        let wr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(
                            Op::CallBuiltin {
                                dst: wr,
                                id: BuiltinId::Wantarray as u16,
                                fh_reg: u16::MAX,
                                ctx: Context::Scalar,
                            },
                            line,
                        );
                        let j_nonlist = self.cur().sub.emit(Op::JumpIfFalse { cond: wr, target: 0 }, line);
                        self.compile_list_args(&[v.as_ref().clone()], line)?;
                        self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
                        let pc_nonlist = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(j_nonlist, pc_nonlist);
                        let j_scalar = self.cur().sub.emit(Op::JumpIfDefined { cond: wr, target: 0 }, line);
                        self.cur().free_to(wr);
                        self.compile_expr(v, Context::Void, dst)?;
                        self.cur().sub.emit(Op::Return { src: dst, has_val: false, from_list: false }, line);
                        let pc_scalar = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(j_scalar, pc_scalar);
                        self.compile_expr(v, Context::Scalar, dst)?;
                        self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
                    } else if matches!(
                        v.kind,
                        ExprKind::List(_)
                            | ExprKind::Binary { op: BinOp::Comma, .. }
                            | ExprKind::Qw(_)
                            | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Slice { .. }
                            | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Map { .. }
                            | ExprKind::Grep { .. }
                            | ExprKind::Sort { .. }
                    ) || matches!(&v.kind, ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs))
                        || matches!(&v.kind, ExprKind::Unary { op: UnOp::Pos, operand } if matches!(operand.kind, ExprKind::List(_) | ExprKind::Binary { op: BinOp::Comma, .. }))
                    {
                        self.compile_list_args(&[v.as_ref().clone()], line)?;
                        self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
                    } else if matches!(v.kind, ExprKind::Ternary { .. }) {
                        // Compile ternary in List context so `return wantarray ? (1,2,3) : "s"`
                        // returns all list elements in list context and the scalar in scalar context.
                        let c = self.cur().alloc_reg();
                        if let ExprKind::Ternary { cond, then_expr, else_expr } = &v.kind {
                            self.compile_expr(cond, Context::Scalar, c)?;
                            let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                            self.cur().free_to(c);
                            if matches!(
                                then_expr.kind,
                                ExprKind::List(_)
                                    | ExprKind::Binary { op: BinOp::Comma, .. }
                                    | ExprKind::Qw(_)
                                    | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                    | ExprKind::Slice { .. }
                                    | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                    | ExprKind::Map { .. }
                                    | ExprKind::Grep { .. }
                                    | ExprKind::Sort { .. }
                            ) {
                                self.compile_list_args(&[then_expr.as_ref().clone()], line)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
                            } else {
                                self.compile_expr(then_expr, Context::List, dst)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
                            }
                            let else_pc = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip, else_pc);
                            if matches!(
                                else_expr.kind,
                                ExprKind::List(_)
                                    | ExprKind::Binary { op: BinOp::Comma, .. }
                                    | ExprKind::Qw(_)
                                    | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                    | ExprKind::Slice { .. }
                                    | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                    | ExprKind::Map { .. }
                                    | ExprKind::Grep { .. }
                                    | ExprKind::Sort { .. }
                            ) {
                                self.compile_list_args(&[else_expr.as_ref().clone()], line)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
                            } else {
                                self.compile_expr(else_expr, Context::List, dst)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
                            }
                        }
                    } else {
                        let is_call_like = matches!(
                            v.kind,
                            ExprKind::Map { .. } | ExprKind::Grep { .. } | ExprKind::Sort { .. }
                        );
                        self.compile_expr(v, Context::List, dst)?;
                        self.cur().sub.emit(
                            Op::Return {
                                src: dst,
                                has_val: true,
                                from_list: is_call_like,
                            },
                            line,
                        );
                    }
                } else {
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
                    self.cur().sub.emit(Op::Return { src: dst, has_val: false, from_list: false }, line);
                }
            }
            ExprKind::GotoSub(target) => {
                let tr = self.cur().alloc_reg();
                match &target.kind {
                    ExprKind::Var { sigil: VarSigil::Code, name } => {
                        let (pkg, sym) = if name.contains("::") {
                            self.split_qualified(name)
                        } else {
                            (self.cur().package, self.interner.intern(name))
                        };
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst: tr,
                                sigil: GlobalSigil::Code,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    }
                    ExprKind::Deref { sigil: VarSigil::Code, operand } => {
                        self.compile_expr(operand, Context::Scalar, tr)?;
                    }
                    _ => {
                        self.compile_expr(target, Context::Scalar, tr)?;
                    }
                }
                self.cur().sub.emit(Op::GotoSub { target_reg: tr }, line);
                self.cur().free_to(tr);
            }
            ExprKind::Last(label) => {
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                if let Ok(target_idx) = self.find_loop(label.as_deref()) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].break_jumps.push(j);
                } else {
                    let sym = label.as_deref().map(|s| self.interner.intern(s)).unwrap_or(SymId::EMPTY);
                    self.cur().sub.emit(Op::LoopCtlNonLocal { kind: 0, label: sym }, line);
                }
            }
            ExprKind::Next(label) => {
                if let Ok(target_idx) = self.find_loop(label.as_deref()) {
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().loops[target_idx].next_jumps.push(j);
                } else {
                    let sym = label.as_deref().map(|s| self.interner.intern(s)).unwrap_or(SymId::EMPTY);
                    self.cur().sub.emit(Op::LoopCtlNonLocal { kind: 1, label: sym }, line);
                }
            }
            ExprKind::Redo(label) => {
                if let Ok(target_idx) = self.find_loop(label.as_deref()) {
                    let redo = self.cur().loops[target_idx].redo_target;
                    let scope_depth = self.cur().loops[target_idx].scope_depth;
                    self.emit_scope_clears_down_to(scope_depth, line);
                    self.cur().sub.emit(Op::Jump { target: redo }, line);
                } else {
                    let sym = label.as_deref().map(|s| self.interner.intern(s)).unwrap_or(SymId::EMPTY);
                    self.cur().sub.emit(Op::LoopCtlNonLocal { kind: 2, label: sym }, line);
                }
            }
        }
        Ok(())
    }

    fn find_loop(&self, label: Option<&str>) -> Result<usize, String> {
        if self.cur_ref().loops.is_empty() {
            return Err("Can't use last/next/redo outside a loop".to_owned());
        }
        if let Some(lbl) = label {
            for (i, l) in self.cur_ref().loops.iter().enumerate().rev() {
                if l.label.as_deref() == Some(lbl) {
                    return Ok(i);
                }
            }
            Err(format!("Label not found for last/next/redo: {}", lbl))
        } else {
            for (i, l) in self.cur_ref().loops.iter().enumerate().rev() {
                if !matches!(l.label.as_deref(), Some("__GIVEN__" | "__WHEN__")) {
                    return Ok(i);
                }
            }
            Err("Can't use last/next/redo outside a loop".to_owned())
        }
    }

    fn cur_ref(&self) -> &FuncCompiler {
        self.stack.last().unwrap()
    }

    #[cold]
    #[inline(never)]
    fn compile_subst_repl(&mut self, parts: &[InterpPart], dst: Reg, line: u32) -> Result<(), String> {
        let has_capture_var = parts.iter().any(|p| match p {
            InterpPart::Expr(e) => matches!(
                &e.kind,
                ExprKind::Var { sigil: VarSigil::Scalar, name }
                    if (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())) || name == "&"
            ),
            _ => false,
        });
        if !has_capture_var {
            return self.compile_interp_str(parts, dst, line);
        }
        let rewritten: Vec<InterpPartRef<'_>> = parts
            .iter()
            .map(|p| match p {
                InterpPart::Lit(s) => InterpPartRef::Lit(s.clone()),
                InterpPart::Expr(e) => {
                    if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &e.kind {
                        if (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())) || name == "&" {
                            return InterpPartRef::Lit(format!("${}", name));
                        }
                    }
                    InterpPartRef::Expr(e)
                }
                InterpPart::CaseMode(m) => InterpPartRef::CaseMode(*m),
            })
            .collect();
        self.compile_interp_str_refs(&rewritten, dst, line)
    }

    fn compile_interp_str(&mut self, parts: &[InterpPart], dst: Reg, line: u32) -> Result<(), String> {
        let refs: Vec<InterpPartRef<'_>> = parts
            .iter()
            .map(|p| match p {
                InterpPart::Lit(s) => InterpPartRef::Lit(s.clone()),
                InterpPart::Expr(e) => InterpPartRef::Expr(e),
                InterpPart::CaseMode(m) => InterpPartRef::CaseMode(*m),
            })
            .collect();
        self.compile_interp_str_refs(&refs, dst, line)
    }

    fn compile_interp_str_refs(&mut self, parts: &[InterpPartRef<'_>], dst: Reg, line: u32) -> Result<(), String> {
        let has_case_modes = parts.iter().any(|p| matches!(p, InterpPartRef::CaseMode(_)));
        if has_case_modes {
            self.cur().sub.emit(Op::ClearCaseBuf, line);
            let mut count = 0u16;
            for p in parts {
                match p {
                    InterpPartRef::Lit(s) => {
                        let r = self.cur().alloc_reg();
                        let sidx = self.cur().sub.add_const_str(s.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: r, idx: sidx }, line);
                        self.cur().sub.emit(Op::PushCaseText { src: r }, line);
                        self.cur().free_to(r);
                        count += 1;
                    }
                    InterpPartRef::Expr(e) => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(e, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::PushCaseText { src: r }, line);
                        self.cur().free_to(r);
                        count += 1;
                    }
                    InterpPartRef::CaseMode(m) => {
                        self.cur().sub.emit(Op::PushCaseMode { mode: *m as u8 }, line);
                        count += 1;
                    }
                }
            }
            self.cur().sub.emit(Op::ApplyCaseModes { dst, count }, line);
            return Ok(());
        }

        let mut merged: Vec<InterpPartRef<'_>> = Vec::with_capacity(parts.len());
        for p in parts {
            match p {
                InterpPartRef::Lit(s) => {
                    if s.is_empty() {
                        continue;
                    }
                    if let Some(InterpPartRef::Lit(prev)) = merged.last_mut() {
                        prev.push_str(s);
                    } else {
                        merged.push(InterpPartRef::Lit(s.clone()));
                    }
                }
                InterpPartRef::Expr(e) => merged.push(InterpPartRef::Expr(e)),
                InterpPartRef::CaseMode(_) => {}
            }
        }
        if merged.is_empty() {
            let sidx = self.cur().sub.add_const_str(String::new());
            self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
            return Ok(());
        }
        if merged.len() == 1 {
            match &merged[0] {
                InterpPartRef::Lit(s) => {
                    let sidx = self.add_str_const(s.clone());
                    self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
                }
                InterpPartRef::Expr(e) => {
                    if matches!(
                        &e.kind,
                        ExprKind::Var { sigil: VarSigil::Array, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array, .. }
                            | ExprKind::Slice { .. }
                    ) {
                        let arr_r = self.cur().alloc_reg();
                        match &e.kind {
                            ExprKind::Var { name, .. } => {
                                self.emit_load_container_at(*e as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                            }
                            ExprKind::Deref { operand, .. } => {
                                self.compile_expr(operand, Context::Scalar, arr_r)?;
                            }
                            ExprKind::Slice { .. } => {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.compile_list_expr(e)?;
                                self.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
                            }
                            _ => unreachable!(),
                        }
                        self.cur().sub.emit(Op::JoinArrayWithListSep { dst, arr: arr_r }, line);
                        self.cur().free_to(arr_r);
                    } else {
                        let slot = self.cur().alloc_reg();
                        self.compile_expr(e, Context::Scalar, slot)?;
                        let is_bytes = self.cur().bytes_mode;
                        self.cur().sub.emit(
                            Op::ConcatRange {
                                dst,
                                start: slot,
                                count: 1,
                                is_bytes,
                            },
                            line,
                        );
                        self.cur().free_to(slot);
                    }
                }
                InterpPartRef::CaseMode(_) => {}
            }
            return Ok(());
        }
        if !self.cur().bytes_mode && !self.has_concat_overload {
            if let [InterpPartRef::Lit(lit), InterpPartRef::Expr(expr)] = merged.as_slice() {
                if !matches!(
                    expr.kind,
                    ExprKind::Var { sigil: VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                        | ExprKind::Slice { .. }
                ) {
                    let sidx = self.add_str_const(lit.clone());
                    if let ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    } = &expr.kind
                    {
                        if let VarResolution::Local(er, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: false }, line);
                            return Ok(());
                        }
                    }
                    let er = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::Scalar, er)?;
                    self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: false }, line);
                    self.cur().free_to(er);
                    return Ok(());
                }
            }
            if let [InterpPartRef::Expr(expr), InterpPartRef::Lit(lit)] = merged.as_slice() {
                if !matches!(
                    expr.kind,
                    ExprKind::Var { sigil: VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                        | ExprKind::Slice { .. }
                ) {
                    let sidx = self.add_str_const(lit.clone());
                    if let ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    } = &expr.kind
                    {
                        if let VarResolution::Local(er, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: true }, line);
                            return Ok(());
                        }
                    }
                    let er = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::Scalar, er)?;
                    self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: true }, line);
                    self.cur().free_to(er);
                    return Ok(());
                }
            }
        }
        self.compile_concat_range_parts(&merged, dst, line)
    }

    fn compile_concat_range_parts(&mut self, parts: &[InterpPartRef<'_>], dst: Reg, line: u32) -> Result<(), String> {
        if parts.len() >= 2 && (self.has_concat_overload || self.has_tie) {
            let tmp = self.cur().alloc_reg();
            let eval_part = |this: &mut Self, p: &InterpPartRef<'_>, target: Reg| -> Result<(), String> {
                match p {
                    InterpPartRef::Lit(s) => {
                        let sidx = this.add_str_const(s.clone());
                        this.cur().sub.emit(Op::LoadStr { dst: target, idx: sidx }, line);
                    }
                    InterpPartRef::Expr(e) => {
                        if matches!(
                            &e.kind,
                            ExprKind::Var { sigil: VarSigil::Array, .. }
                                | ExprKind::Deref { sigil: VarSigil::Array, .. }
                                | ExprKind::Slice { .. }
                        ) {
                            let arr_r = this.cur().alloc_reg();
                            match &e.kind {
                                ExprKind::Var { name, .. } => {
                                    this.emit_load_container_at(*e as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                                }
                                ExprKind::Deref { operand, .. } => {
                                    this.compile_expr(operand, Context::Scalar, arr_r)?;
                                }
                                ExprKind::Slice { .. } => {
                                    this.cur().sub.emit(Op::ClearList, line);
                                    this.compile_list_expr(e)?;
                                    this.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
                                }
                                _ => unreachable!(),
                            }
                            this.cur().sub.emit(Op::JoinArrayWithListSep { dst: target, arr: arr_r }, line);
                            this.cur().free_to(arr_r);
                        } else {
                            this.compile_expr(e, Context::Scalar, target)?;
                        }
                    }
                    InterpPartRef::CaseMode(_) => {}
                }
                Ok(())
            };
            eval_part(self, &parts[0], dst)?;
            for p in &parts[1..] {
                eval_part(self, p, tmp)?;
                let op = if self.cur().bytes_mode {
                    Op::ConcatBytes { dst, a: dst, b: tmp }
                } else {
                    Op::Concat { dst, a: dst, b: tmp }
                };
                self.cur().sub.emit(op, line);
            }
            self.cur().free_to(tmp);
            return Ok(());
        }
        if parts.len() == 2
            && parts.iter().all(|p| match p {
                InterpPartRef::Lit(_) => true,
                InterpPartRef::Expr(e) => !matches!(
                    &e.kind,
                    ExprKind::Var { sigil: VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                        | ExprKind::Slice { .. }
                ),
                InterpPartRef::CaseMode(_) => false,
            })
        {
            let a = self.cur().alloc_reg();
            let b = self.cur().alloc_reg();
            for (slot, p) in [(a, &parts[0]), (b, &parts[1])] {
                match p {
                    InterpPartRef::Lit(s) => {
                        let sidx = self.add_str_const(s.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: slot, idx: sidx }, line);
                    }
                    InterpPartRef::Expr(e) => {
                        self.compile_expr(e, Context::Scalar, slot)?;
                    }
                    InterpPartRef::CaseMode(_) => {}
                }
            }
            let op = if self.cur().bytes_mode {
                Op::ConcatBytes { dst, a, b }
            } else {
                Op::Concat { dst, a, b }
            };
            self.cur().sub.emit(op, line);
            self.cur().free_to(a);
            return Ok(());
        }
        if parts.len() <= 64 {
            let start = self.cur().next_reg;
            for _ in 0..parts.len() {
                let _ = self.cur().alloc_reg();
            }
            for (k, p) in parts.iter().enumerate() {
                let slot = start + k as u16;
                match p {
                    InterpPartRef::Lit(s) => {
                        let sidx = self.add_str_const(s.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: slot, idx: sidx }, line);
                    }
                    InterpPartRef::Expr(e) => {
                        if matches!(
                            &e.kind,
                            ExprKind::Var { sigil: VarSigil::Array, .. }
                                | ExprKind::Deref { sigil: VarSigil::Array, .. }
                                | ExprKind::Slice { .. }
                        ) {
                            let arr_r = self.cur().alloc_reg();
                            match &e.kind {
                                ExprKind::Var { name, .. } => {
                                    self.emit_load_container_at(*e as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                                }
                                ExprKind::Deref { operand, .. } => {
                                    self.compile_expr(operand, Context::Scalar, arr_r)?;
                                }
                                ExprKind::Slice { .. } => {
                                    self.cur().sub.emit(Op::ClearList, line);
                                    self.compile_list_expr(e)?;
                                    self.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
                                }
                                _ => unreachable!(),
                            }
                            self.cur().sub.emit(Op::JoinArrayWithListSep { dst: slot, arr: arr_r }, line);
                            self.cur().free_to(arr_r);
                        } else {
                            self.compile_expr(e, Context::Scalar, slot)?;
                        }
                    }
                    InterpPartRef::CaseMode(_) => {}
                }
            }
            let is_bytes = self.cur().bytes_mode;
            self.cur().sub.emit(
                Op::ConcatRange {
                    dst,
                    start,
                    count: parts.len() as u16,
                    is_bytes,
                },
                line,
            );
            self.cur().free_to(start);
            return Ok(());
        }
        let mut first = true;
        for p in parts {
            match p {
                InterpPartRef::Lit(s) if s.is_empty() && !first => continue,
                InterpPartRef::Lit(s) => {
                    let sidx = self.cur().sub.add_const_str(s.clone());
                    if first {
                        self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
                        first = false;
                    } else {
                        let r = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::LoadStr { dst: r, idx: sidx }, line);
                        self.cur().sub.emit(Op::AppendStr { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                }
                InterpPartRef::Expr(e) => {
                    if matches!(
                        &e.kind,
                        ExprKind::Var { sigil: VarSigil::Array, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array, .. }
                    ) {
                        let arr_r = self.cur().alloc_reg();
                        match &e.kind {
                            ExprKind::Var { name, .. } => {
                                self.emit_load_container_at(*e as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                            }
                            ExprKind::Deref { operand, .. } => {
                                self.compile_expr(operand, Context::Scalar, arr_r)?;
                            }
                            _ => unreachable!(),
                        }
                        let tmp = if first { dst } else { self.cur().alloc_reg() };
                        self.cur().sub.emit(
                            Op::JoinArrayWithListSep { dst: tmp, arr: arr_r },
                            line,
                        );
                        if !first {
                            self.cur().sub.emit(Op::AppendStr { dst, src: tmp }, line);
                        }
                        first = false;
                        self.cur().free_to(arr_r);
                    } else if first {
                        self.compile_expr(e, Context::Scalar, dst)?;
                        first = false;
                    } else {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(e, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::AppendStr { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                }
                InterpPartRef::CaseMode(_) => {}
            }
        }
        Ok(())
    }

    fn compile_decl(&mut self, kind: DeclKind, target: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        if kind == DeclKind::Local {
            if let ExprKind::Slice { is_kv: true, is_hash, .. } = &target.kind {
                let desc = if *is_hash {
                    "key/value hash slice"
                } else {
                    "index/value array slice"
                };
                return Err(format!(
                    "Can't modify {} in local at {} line {}, near \";\"\n",
                    desc,
                    self.interner.resolve(self.file),
                    line
                ));
            }
        }
        if kind == DeclKind::My {
            if let Some((sigil, name)) = decl_target_var(target) {
                if !(sigil == VarSigil::Scalar && name == "_")
                    && !name.starts_with('^')
                    && !self.is_top_phase_lexical(sigil, name)
                    && !self.is_block_phase_lexical(sigil, name)
                {
                    let (r, is_cell) = self.cur().declare_local(sigil, name, line);
                    if is_cell && sigil == VarSigil::Scalar {
                        self.cur().sub.emit(Op::LoadCell { dst, cell: r }, line);
                    } else {
                        self.cur().sub.emit(Op::Move { dst, src: r }, line);
                    }
                    return Ok(());
                }
            }
        }
        self.compile_decl_cold(kind, target, dst, line)
    }

    #[cold]
    #[inline(never)]
    fn compile_decl_cold(&mut self, kind: DeclKind, target: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let norm_kind = if let Some((sigil, name)) = decl_target_var(target) {
            ExprKind::Var { sigil, name: name.to_owned() }
        } else {
            target.kind.clone()
        };
        match norm_kind {
            ExprKind::Var { sigil, name } => match kind {
                DeclKind::My => {
                    if sigil == VarSigil::Scalar && name == "_" {
                        return Err(format!(
                            "Can't use global $_ in \"my\" at {} line {}.\n",
                            self.interner.resolve(self.file), line
                        ));
                    }
                    if name.starts_with('^') {
                        return Err(format!("Can't use global ${} in \"my\"\n", name));
                    }
                    if self.is_top_phase_lexical(sigil, &name) {
                        let &(pkg, sym) = self.phase_lexicals.get(&(sigil, name.clone())).unwrap();
                        if sigil == VarSigil::Scalar {
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst,
                                    sigil: GlobalSigil::Scalar,
                                    pkg,
                                    name: sym,
                                },
                                line,
                            );
                        } else {
                            self.cur().sub.emit(
                                Op::GetGlobalContainer {
                                    dst,
                                    sigil: to_global_sigil(sigil),
                                    pkg,
                                    name: sym,
                                },
                                line,
                            );
                        }
                    } else if self.is_block_phase_lexical(sigil, &name) {
                        let (val_sym, _) = self.alloc_state_syms(sigil, &name);
                        if sigil == VarSigil::Scalar {
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                },
                                line,
                            );
                        } else {
                            self.cur().sub.emit(
                                Op::GetGlobalContainer {
                                    dst,
                                    sigil: to_global_sigil(sigil),
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                },
                                line,
                            );
                        }
                    } else {
                        let (r, is_cell) = self.cur().declare_local(sigil, &name, line);
                        if is_cell && sigil == VarSigil::Scalar {
                            self.cur().sub.emit(Op::LoadCell { dst, cell: r }, line);
                        } else {
                            self.cur().sub.emit(Op::Move { dst, src: r }, line);
                        }
                    }
                }
                DeclKind::State => {
                    if name.starts_with('^') {
                        return Err(format!("Can't use global ${} in \"state\"\n", name));
                    }
                    let ptr = target as *const Expr as usize;
                    if let Some((val_alias, init_alias)) = self.cur().closure_state_binds.get(&ptr).cloned() {
                        let d = self.cur().scope_depth;
                        let seq = self.cur().next_seq();
                        self.cur().closure_state_vars.push((
                            sigil,
                            name.clone(),
                            val_alias.clone(),
                            init_alias,
                            d,
                            seq,
                        ));
                        let up_idx = self
                            .resolve_upvalue(self.stack.len() - 1, sigil, &val_alias)
                            .unwrap();
                        if sigil == VarSigil::Scalar {
                            self.cur().sub.emit(Op::LoadUpval { dst, idx: up_idx }, line);
                        } else {
                            self.cur().sub.emit(Op::GetUpvalContainer { dst, idx: up_idx }, line);
                        }
                    } else {
                        let (val_sym, _) = self.alloc_state_syms(sigil, &name);
                        if sigil == VarSigil::Scalar {
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                },
                                line,
                            );
                        } else {
                            self.cur().sub.emit(
                                Op::GetGlobalContainer {
                                    dst,
                                    sigil: to_global_sigil(sigil),
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                },
                                line,
                            );
                        }
                    }
                }
                DeclKind::Our => {
                    let d = self.cur().scope_depth;
                    let pkg = self.cur().package;
                    if self.cur().uses_warnings
                        && (self.cur().warnings_mask & warn_flags::MISC) != 0
                        && line != 0
                    {
                        let prev_our = self
                            .cur()
                            .our_vars
                            .iter()
                            .rev()
                            .find(|(s, n, opkg, _, oseq)| {
                                *s == sigil && n == &name && *opkg == pkg && *oseq > 0
                            })
                            .map(|(_, _, _, od, oseq)| (*od, *oseq));
                        if let Some((pod, pseq)) = prev_our {
                            let shadowed_by_lex = self
                                .cur()
                                .lookup_local(sigil, &name)
                                .map(|l| l.seq > pseq)
                                .unwrap_or(false)
                                || self
                                    .cur()
                                    .lookup_state(sigil, &name)
                                    .map(|(_, _, sseq)| sseq > pseq)
                                    .unwrap_or(false);
                            if !shadowed_by_lex {
                                let sig_ch = match sigil {
                                    VarSigil::Scalar => '$',
                                    VarSigil::Array => '@',
                                    VarSigil::Hash => '%',
                                    VarSigil::Glob => '*',
                                    VarSigil::Code => '&',
                                };
                                if pod < d {
                                    self.compile_warnings.push(format!(
                                        "\"our\" variable {}{} redeclared at {} line {}.\n\t(Did you mean \"local\" instead of \"our\"?)\n",
                                        sig_ch, name, self.current_file, line
                                    ));
                                } else {
                                    self.compile_warnings.push(format!(
                                        "\"our\" variable {}{} redeclared at {} line {}.\n",
                                        sig_ch, name, self.current_file, line
                                    ));
                                }
                            }
                        }
                    }
                    let seq = self.cur().next_seq();
                    self.cur().our_vars.push((sigil, name.clone(), pkg, d, seq));
                    let sym = self.interner.intern(&name);
                    self.record_our_mention(pkg, sym, line);
                    if sigil == VarSigil::Scalar {
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    } else {
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst,
                                sigil: to_global_sigil(sigil),
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    }
                }
                DeclKind::Local => {
                    if !name.contains("::") && !is_always_global_var(sigil, &name) {
                        if matches!(
                            self.resolve_var_target(sigil, &name),
                            VarResolution::Local(..) | VarResolution::Upvalue(..)
                        ) {
                            let sig_ch = match sigil {
                                VarSigil::Scalar => '$',
                                VarSigil::Array => '@',
                                VarSigil::Hash => '%',
                                VarSigil::Code => '&',
                                VarSigil::Glob => '*',
                            };
                            return Err(format!(
                                "Can't localize lexical variable {}{} at {} line {}.\n",
                                sig_ch,
                                name,
                                self.interner.resolve(self.file),
                                line
                            ));
                        }
                    }
                    let (pkg, sym) = if name.contains("::") {
                        self.split_qualified(&name)
                    } else if is_always_global_var(sigil, &name) {
                        (SymId::MAIN, self.interner.intern(&name))
                    } else {
                        (self.cur().package, self.interner.intern(&name))
                    };
                    self.record_global_mention(target as *const Expr as usize, sigil, pkg, sym, line);
                    self.cur().sub.emit(
                        Op::SaveLocalGlobal {
                            sigil: to_global_sigil(sigil),
                            pkg,
                            name: sym,
                        },
                        line,
                    );
                    if sigil == VarSigil::Scalar && !(pkg == SymId::MAIN && sym == SymId::INPUT_LINE_NO) {
                        let u = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::LoadUndef { dst: u }, line);
                        self.cur().sub.emit(
                            Op::StoreGlobal {
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                                src: u,
                            },
                            line,
                        );
                        self.cur().free_to(u);
                    }
                    if sigil == VarSigil::Scalar && pkg == SymId::MAIN && sym == SymId::INPUT_LINE_NO {
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    } else {
                        self.cur().sub.emit(Op::LoadUndef { dst }, line);
                    }
                }
            },
            ExprKind::Decl { kind: DeclKind::Our, target: inner } if kind == DeclKind::Local => {
                self.compile_decl(DeclKind::Our, &inner, dst, line)?;
                self.compile_decl(DeclKind::Local, &inner, dst, line)?;
            }
            ExprKind::Slice { is_kv: true, is_hash, .. } if kind == DeclKind::Local => {
                let desc = if is_hash {
                    "key/value hash slice"
                } else {
                    "index/value array slice"
                };
                return Err(format!(
                    "Can't modify {} in local at {} line {}, near \";\"\n",
                    desc,
                    self.interner.resolve(self.file),
                    line
                ));
            }
            _ if kind == DeclKind::Local && local_slice_parts(target).is_some() => {
                let (slice_t, indices, is_hash) = local_slice_parts(target).unwrap();
                let tr = self.cur().alloc_reg();
                self.compile_slice_target(slice_t, is_hash, true, tr, line)?;
                self.compile_list_args(std::slice::from_ref(indices), line)?;
                let keys_arr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: keys_arr }, line);
                self.emit_save_local_slice(tr, keys_arr, is_hash, line);
                self.cur().sub.emit(Op::ClearReg { reg: keys_arr }, line);
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.cur().free_to(tr);
            }
            ExprKind::Index {
                target: idx_t,
                index,
                is_hash,
                is_arrow,
            } if kind == DeclKind::Local => {
                let tr = self.cur().alloc_reg();
                if is_arrow {
                    self.compile_expr(&idx_t, Context::Scalar, tr)?;
                } else if let ExprKind::Var { name, .. } = &idx_t.kind {
                    let s = if is_hash {
                        VarSigil::Hash
                    } else {
                        VarSigil::Array
                    };
                    self.emit_load_container(s, name, tr, line);
                } else {
                    self.compile_expr(&idx_t, Context::Scalar, tr)?;
                }
                let kr = self.cur().alloc_reg();
                self.compile_expr(&index, Context::Scalar, kr)?;
                self.cur().sub.emit(
                    Op::SaveLocalElem {
                        target: tr,
                        key: kr,
                        is_hash,
                    },
                    line,
                );
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.cur().free_to(tr);
            }
            ExprKind::Deref {
                sigil: dsig @ (VarSigil::Scalar | VarSigil::Array | VarSigil::Hash),
                operand,
            } if kind == DeclKind::Local => {
                let nr = self.cur().alloc_reg();
                self.compile_expr(&operand, Context::Scalar, nr)?;
                let sentinel = match dsig {
                    VarSigil::Scalar => Reg::MAX - 1,
                    VarSigil::Array => Reg::MAX - 2,
                    VarSigil::Hash => Reg::MAX - 3,
                    _ => unreachable!(),
                };
                self.cur().sub.emit(
                    Op::SaveLocalElem {
                        target: nr,
                        key: sentinel,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
                self.cur().free_to(nr);
            }
            ExprKind::Deref { sigil: VarSigil::Glob, operand } if kind == DeclKind::Local => {
                let nr = self.cur().alloc_reg();
                self.compile_expr(&operand, Context::Scalar, nr)?;
                self.cur().sub.emit(
                    Op::Deref {
                        dst,
                        src: nr,
                        sigil: GlobalSigil::Glob,
                    },
                    line,
                );
                self.cur().sub.emit(
                    Op::SaveLocalElem {
                        target: dst,
                        key: Reg::MAX,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().sub.emit(
                    Op::Deref {
                        dst,
                        src: nr,
                        sigil: GlobalSigil::Glob,
                    },
                    line,
                );
                self.cur().free_to(nr);
            }
            ExprKind::List(items) => {
                for it in items {
                    self.compile_decl(kind, &it, dst, line)?;
                }
            }
            _ => {
                self.compile_expr(target, Context::Scalar, dst)?;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_unary(&mut self, op: UnOp, operand: &Expr, ctx: Context, dst: Reg, line: u32) -> Result<(), String> {
        match op {
            UnOp::Neg => {
                let r = self.cur().alloc_reg();
                let prev_ab = self.allow_bareword_expr;
                if matches!(operand.kind, ExprKind::Bareword(_)) {
                    self.allow_bareword_expr = true;
                }
                let res = self.compile_expr(operand, Context::Scalar, r);
                self.allow_bareword_expr = prev_ab;
                res?;
                let op = if self.cur().integer_mode {
                    Op::NegInt { dst, src: r }
                } else {
                    Op::Neg { dst, src: r }
                };
                self.cur().sub.emit(op, line);
                self.cur().free_to(r);
            }
            UnOp::Pos => {
                if ctx == Context::List
                    || matches!(
                        operand.kind,
                        ExprKind::Binary { op: BinOp::Comma, .. } | ExprKind::List(_)
                    )
                {
                    self.compile_expr(operand, ctx, dst)?;
                } else {
                    let r = self.cur().alloc_reg();
                    self.compile_expr(operand, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::Pos { dst, src: r }, line);
                    self.cur().free_to(r);
                }
            }
            UnOp::Not => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(Op::Not { dst, src: r }, line);
                self.cur().free_to(r);
            }
            UnOp::BitNot => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                let op = if self.cur().integer_mode {
                    Op::BitNotInt { dst, src: r }
                } else if self.cur().bitwise_mode {
                    Op::BitNotNum { dst, src: r }
                } else {
                    Op::BitNot { dst, src: r }
                };
                self.cur().sub.emit(op, line);
                self.cur().free_to(r);
            }
            UnOp::StrBitNot => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(Op::StrBitNot { dst, src: r }, line);
                self.cur().free_to(r);
            }
            UnOp::FileTest(flag) => {
                self.record_bareword_glob_mention(operand, line);
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(Op::FileTest { dst, flag, operand: r }, line);
                self.cur().free_to(r);
            }
            UnOp::Ref => {
                match &operand.kind {
                    ExprKind::Var {
                        sigil: VarSigil::Array,
                        name,
                    } => {
                        let r = self.cur().alloc_reg();
                        self.emit_load_container_at(operand as *const Expr as usize, VarSigil::Array, name, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name,
                    } => {
                        let r = self.cur().alloc_reg();
                        self.emit_load_container_at(operand as *const Expr as usize, VarSigil::Hash, name, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name,
                    } => {
                        let (pkg, sym) = if name.contains("::") {
                            self.split_qualified(name)
                        } else {
                            (self.cur().package, self.interner.intern(name))
                        };
                        let g = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst: g,
                                sigil: GlobalSigil::Glob,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::MakeRef { dst, src: g }, line);
                        self.cur().free_to(g);
                    }
                    ExprKind::Var {
                        sigil: VarSigil::Code,
                        name,
                    } => {
                        let (pkg, sym) = if name.contains("::") {
                            self.split_qualified(name)
                        } else {
                            (self.cur().package, self.interner.intern(name))
                        };
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst,
                                sigil: GlobalSigil::Code,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                    }
                    ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    } => {
                        match self.resolve_and_record(operand as *const Expr as usize, VarSigil::Scalar, name, line) {
                            VarResolution::Local(r, true) => {
                                self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                            }
                            VarResolution::Upvalue(idx) => {
                                let c = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::GetUpvalContainer { dst: c, idx }, line);
                                self.cur().sub.emit(Op::MakeRef { dst, src: c }, line);
                                self.cur().free_to(c);
                            }
                            VarResolution::Global(pkg, sym) => {
                                let c = self.cur().alloc_reg();
                                self.cur().sub.emit(
                                    Op::GetGlobalContainer {
                                        dst: c,
                                        sigil: GlobalSigil::Scalar,
                                        pkg,
                                        name: sym,
                                    },
                                    line,
                                );
                                self.cur().sub.emit(Op::MakeRef { dst, src: c }, line);
                                self.cur().free_to(c);
                            }
                            _ => {
                                let r = self.cur().alloc_reg();
                                self.compile_expr(operand, Context::Scalar, r)?;
                                self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                                self.cur().free_to(r);
                            }
                        }
                    }
                    ExprKind::Decl { kind, target } => {
                        if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                            self.compile_decl(*kind, target, dst, line)?;
                            match self.resolve_var_target(VarSigil::Scalar, name) {
                                VarResolution::Local(r, true) => {
                                    self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                                }
                                VarResolution::Global(pkg, short) => {
                                    let c = self.cur().alloc_reg();
                                    self.cur().sub.emit(
                                        Op::GetGlobalContainer {
                                            sigil: GlobalSigil::Scalar,
                                            pkg,
                                            name: short,
                                            dst: c,
                                        },
                                        line,
                                    );
                                    self.cur().sub.emit(Op::MakeRef { dst, src: c }, line);
                                    self.cur().free_to(c);
                                }
                                _ => {
                                    let r = self.cur().alloc_reg();
                                    self.emit_load_scalar_var(name, r, line);
                                    self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                                    self.cur().free_to(r);
                                }
                            }
                        } else if let ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name } = &target.kind {
                            let r = self.cur().alloc_reg();
                            self.compile_decl(*kind, target, r, line)?;
                            self.emit_load_container_at(target.as_ref() as *const Expr as usize, *sig, name, r, line);
                            self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                            self.cur().free_to(r);
                        } else {
                            let r = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, r)?;
                            self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                            self.cur().free_to(r);
                        }
                    }
                    ExprKind::Undef => {
                        self.cur().sub.emit(Op::MakeConstRef { dst, kind: 0 }, line);
                    }
                    ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) => {
                        self.compile_expr(operand, Context::Scalar, dst)?;
                        self.cur().sub.emit(Op::MakeConstRef { dst, kind: 3 }, line);
                    }
                    ExprKind::Unary { op: UnOp::Not, operand: inner } => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(inner, Context::Scalar, r)?;
                        let skip_true = self.cur().sub.emit(Op::JumpIfTrue { cond: r, target: 0 }, line);
                        self.cur().sub.emit(Op::MakeConstRef { dst, kind: 1 }, line);
                        let done = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                        let is_true_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(skip_true, is_true_pc);
                        self.cur().sub.emit(Op::MakeConstRef { dst, kind: 2 }, line);
                        let end_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(done, end_pc);
                        self.cur().free_to(r);
                    }
                    ExprKind::Call { callee, args, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                            && (args.len() == 2 || args.len() == 3) =>
                    {
                        let mark = self.cur().next_reg;
                        let tr = self.cur().alloc_reg();
                        if is_mutable_substr_target(&args[0]) {
                            self.compile_lvalue_cell_to_reg(&args[0], tr, line)?;
                        } else {
                            self.compile_expr(&args[0], Context::Scalar, tr)?;
                        }
                        let off_r = self.cur().alloc_reg();
                        self.compile_expr(&args[1], Context::Scalar, off_r)?;
                        let len_r = if args.len() == 3 {
                            let lr = self.cur().alloc_reg();
                            self.compile_expr(&args[2], Context::Scalar, lr)?;
                            lr
                        } else {
                            u16::MAX
                        };
                        let lv_r = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::MakeLvalueSubstr { dst: lv_r, target: tr, off: off_r, len: len_r },
                            line,
                        );
                        self.cur().sub.emit(Op::MakeRef { dst, src: lv_r }, line);
                        self.cur().free_to(mark);
                    }
                    ExprKind::Call { callee, args, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "vec")
                            && args.len() == 3 =>
                    {
                        let mark = self.cur().next_reg;
                        let tr = self.cur().alloc_reg();
                        if is_mutable_substr_target(&args[0]) {
                            self.compile_lvalue_cell_to_reg(&args[0], tr, line)?;
                        } else {
                            self.compile_expr(&args[0], Context::Scalar, tr)?;
                        }
                        let off_r = self.cur().alloc_reg();
                        self.compile_expr(&args[1], Context::Scalar, off_r)?;
                        let bits_r = self.cur().alloc_reg();
                        self.compile_expr(&args[2], Context::Scalar, bits_r)?;
                        let lv_r = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::MakeLvalueVec { dst: lv_r, target: tr, off: off_r, bits: bits_r },
                            line,
                        );
                        self.cur().sub.emit(Op::MakeRef { dst, src: lv_r }, line);
                        self.cur().free_to(mark);
                    }
                    ExprKind::Call { callee, args, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "delete")
                            && args.len() == 1
                            && matches!(&args[0].kind, ExprKind::Index { .. }) =>
                    {
                        if let ExprKind::Index { target, index, is_hash, is_arrow } = &args[0].kind {
                            let mark = self.cur().next_reg;
                            let tr = self.cur().alloc_reg();
                            if !*is_arrow {
                                if let ExprKind::Var { name, .. } = &target.kind {
                                    let s = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                                    self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, name, tr, line);
                                } else {
                                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                                }
                            } else {
                                self.compile_lvalue_container(target, *is_hash, tr, line)?;
                            }
                            let kr = self.cur().alloc_reg();
                            self.compile_expr(index, Context::Scalar, kr)?;
                            self.cur().sub.emit(Op::MakeElemRef { dst, target: tr, key: kr, is_hash: *is_hash }, line);
                            let dr = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::IndexDelete { dst: dr, target: tr, key: kr, is_hash: *is_hash }, line);
                            self.cur().free_to(mark);
                        }
                    }
                    ExprKind::Call { callee, args, filehandle: None }
                        if matches!(&callee.kind, ExprKind::Bareword(w) if w == "lock")
                            && args.len() == 1 =>
                    {
                        self.compile_ref_lock(&args[0], dst, line)?;
                    }
                    ExprKind::Deref {
                        sigil: VarSigil::Scalar,
                        operand: inner,
                    } if matches!(&inner.kind, ExprKind::Unary { op: UnOp::Ref, .. }) => {
                        if let ExprKind::Unary { op: UnOp::Ref, operand: target } = &inner.kind {
                            let ref_expr = Expr {
                                kind: ExprKind::Unary {
                                    op: UnOp::Ref,
                                    operand: target.clone(),
                                },
                                line,
                            };
                            self.compile_expr(&ref_expr, Context::Scalar, dst)?;
                        }
                    }
                    ExprKind::Unary { op: UnOp::PreInc | UnOp::PreDec, operand: inner } => {
                        let tmp = self.cur().alloc_reg();
                        self.compile_expr(operand, Context::Void, tmp)?;
                        self.cur().free_to(tmp);
                        let ref_expr = Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::Ref,
                                operand: inner.clone(),
                            },
                            line,
                        };
                        self.compile_expr(&ref_expr, Context::Scalar, dst)?;
                    }
                    ExprKind::Bareword(w) if w == "shift" && self.stack.len() > 1 => {
                        self.compile_ref_shift(dst, line)?;
                    }
                    ExprKind::Call { callee, args, filehandle: None }
                        if args.is_empty()
                            && matches!(&callee.kind, ExprKind::Bareword(w) if w == "shift")
                            && self.stack.len() > 1 =>
                    {
                        self.compile_ref_shift(dst, line)?;
                    }
                    ExprKind::Deref {
                        sigil: dsig @ (VarSigil::Hash | VarSigil::Array),
                        operand: inner,
                    } => {
                        self.compile_ref_deref_container(*dsig, inner, dst, line)?;
                    }
                    ExprKind::Deref {
                        sigil: VarSigil::Code,
                        operand: inner,
                    } => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(inner, Context::Scalar, r)?;
                        self.cur().sub.emit(
                            Op::Deref {
                                dst,
                                src: r,
                                sigil: GlobalSigil::Code,
                            },
                            line,
                        );
                        self.cur().free_to(r);
                    }
                    ExprKind::Index { target, index, is_hash: false, is_arrow: false }
                        if matches!(&target.kind, ExprKind::Var { name, .. } if name == "_") =>
                    {
                        self.compile_ref_args_elem(index, dst, line)?;
                    }
                    ExprKind::Index { target, index, is_hash, is_arrow } => {
                        self.compile_ref_index_elem(target, index, *is_hash, *is_arrow, dst, line)?;
                    }
                    ExprKind::Slice { is_kv: true, .. } if ctx == Context::List => {
                        let ref_expr = Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::Ref,
                                operand: Box::new(operand.clone()),
                            },
                            line,
                        };
                        self.cur().sub.emit(Op::ClearList, line);
                        self.compile_list_expr(&ref_expr)?;
                        self.cur().sub.emit(Op::ListLen { dst }, line);
                    }
                    _ if self.expr_is_lvalue_sub_call(operand) => {
                        self.next_call_is_lvalue = true;
                        let res = self.compile_expr(operand, Context::Scalar, dst);
                        self.next_call_is_lvalue = false;
                        res?;
                    }
                    _ => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(operand, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                }
            }
            UnOp::PreInc | UnOp::PreDec | UnOp::PostInc | UnOp::PostDec => {
                let is_inc = matches!(op, UnOp::PreInc | UnOp::PostInc);
                let is_post = matches!(op, UnOp::PostInc | UnOp::PostDec);
                let delta = if is_inc { 1 } else { -1 };
                // Fast path: single-lookup in-place hash inc (`$h{$k}++`, `$_[0]->{n}++`, `$h{"p$i"}++`)!
                // For `is_arrow` on a scalar variable, handle autovivification safely!
                if let ExprKind::Index { target, index, is_hash: true, is_arrow } = &operand.kind {
                    if *is_arrow {
                        if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                            if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                                // Pass local reg directly so outer Op::HashInc autovivifies undef -> {}!
                                self.emit_hash_inc(lr, index, delta, dst, is_post, ctx != Context::Void, is_inc, line)?;
                                return Ok(());
                            }
                            // Non-local / captured scalar `$h->{k}++`: autovivify cell first, then HashInc!
                            let tr = self.cur().alloc_reg();
                            self.compile_expr(target, Context::Scalar, tr)?;
                            let def_r = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::IsDefined { dst: def_r, src: tr }, line);
                            let skip_viv = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::NewHashRefFromList { dst: tr }, line);
                            self.compile_assign_target(target, tr, line)?;
                            let after_viv = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip_viv, after_viv);
                            self.cur().free_to(def_r);
                            self.emit_hash_inc(tr, index, delta, dst, is_post, ctx != Context::Void, is_inc, line)?;
                            self.cur().free_to(tr);
                            return Ok(());
                        }
                    }
                    let mark = self.cur().next_reg;
                    let tr = if !*is_arrow {
                        if let ExprKind::Var { name, .. } = &target.kind {
                            if let VarResolution::Local(hr, _) = self.resolve_var_target(VarSigil::Hash, name) {
                                hr
                            } else {
                                let t = self.cur().alloc_reg();
                                self.emit_load_container(VarSigil::Hash, name, t, line);
                                t
                            }
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_lvalue_container(target, true, t, line)?;
                            t
                        }
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_lvalue_container(target, true, t, line)?;
                        t
                    };
                    self.emit_hash_inc(tr, index, delta, dst, is_post, ctx != Context::Void, is_inc, line)?;
                    self.cur().free_to(mark);
                    return Ok(());
                }
                let val_r = self.cur().alloc_reg();
                // Fast path: uncaptured local scalar `$i++` / `++$i`!
                if let ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name,
                } = &operand.kind
                {
                    if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                        if is_post {
                            if ctx != Context::Void {
                                self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                                if is_inc {
                                    let def_r = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::IsDefined { dst: def_r, src: dst }, line);
                                    let j_def = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
                                    let zidx = self.cur().sub.add_const_val(Value::ZERO);
                                    self.cur().sub.emit(Op::LoadConst { dst, idx: zidx }, line);
                                    let pc_def = self.cur().sub.ops.len() as u32;
                                    self.cur().sub.patch_jump(j_def, pc_def);
                                    self.cur().free_to(def_r);
                                }
                            }
                            self.cur().sub.emit(if is_inc { Op::Inc { reg: lr } } else { Op::Dec { reg: lr } }, line);
                        } else {
                            self.cur().sub.emit(if is_inc { Op::Inc { reg: lr } } else { Op::Dec { reg: lr } }, line);
                            if ctx != Context::Void {
                                self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                            }
                        }
                        self.cur().free_to(val_r);
                        return Ok(());
                    }
                }
                if self.expr_is_callable_lvalue_lhs(operand) {
                    let lv_r = self.cur().alloc_reg();
                    self.next_call_is_lvalue = true;
                    let res = self.compile_expr(operand, Context::Scalar, lv_r);
                    self.next_call_is_lvalue = false;
                    res?;
                    self.cur().sub.emit(Op::Deref { dst: val_r, src: lv_r, sigil: GlobalSigil::Scalar }, line);
                    if is_post && ctx != Context::Void {
                        self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                        if is_inc {
                            let def_r = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::IsDefined { dst: def_r, src: dst }, line);
                            let j_def = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
                            let zidx = self.cur().sub.add_const_val(Value::ZERO);
                            self.cur().sub.emit(Op::LoadConst { dst, idx: zidx }, line);
                            let pc_def = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(j_def, pc_def);
                            self.cur().free_to(def_r);
                        }
                    }
                    self.cur().sub.emit(if is_inc { Op::Inc { reg: val_r } } else { Op::Dec { reg: val_r } }, line);
                    if !is_post && ctx != Context::Void {
                        self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                    }
                    let kr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                    self.cur().sub.emit(
                        Op::IndexSet {
                            target: lv_r,
                            key: kr,
                            val: val_r,
                            is_hash: false,
                        },
                        line,
                    );
                    self.cur().free_to(val_r);
                    return Ok(());
                }
                self.compile_expr(operand, Context::Scalar, val_r)?;
                if is_post && ctx != Context::Void {
                    self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                }
                self.cur().sub.emit(if is_inc { Op::Inc { reg: val_r } } else { Op::Dec { reg: val_r } }, line);
                if !is_post && ctx != Context::Void {
                    self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                }
                self.compile_assign_target(operand, val_r, line)?;
                self.cur().free_to(val_r);
            }
        }
        Ok(())
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_binary(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        match op {
            BinOp::Assign => return self.compile_assign(lhs, rhs, ctx, dst, line),
            BinOp::Comma => {
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(lhs)?;
                    self.compile_list_expr(rhs)?;
                    self.cur().sub.emit(Op::ListLen { dst }, line);
                } else {
                    let tmp = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Void, tmp)?;
                    self.cur().free_to(tmp);
                    self.compile_expr(rhs, ctx, dst)?;
                }
                return Ok(());
            }
            BinOp::Range | BinOp::Range3 => {
                if ctx == Context::List {
                    let a = self.cur().alloc_reg();
                    let b = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Scalar, a)?;
                    self.compile_expr(rhs, Context::Scalar, b)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::BuildRangeList { lhs: a, rhs: b }, line);
                    self.cur().sub.emit(Op::ListLen { dst }, line);
                    self.cur().free_to(a);
                } else {
                    let is_three = op == BinOp::Range3;
                    let ff_id = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
                    let ff_sym = self.interner.intern(&format!("__perlrs_ff_{}", ff_id));
                    let sr = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::LoadGlobal {
                            dst: sr,
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: ff_sym,
                        },
                        line,
                    );
                    let j_on = self.cur().sub.emit(Op::JumpIfTrue { cond: sr, target: 0 }, line);

                    // OFF state: evaluate LHS
                    let lhs_r = self.cur().alloc_reg();
                    self.compile_flip_cond(lhs, lhs_r, line)?;
                    let j_false = self.cur().sub.emit(Op::JumpIfFalse { cond: lhs_r, target: 0 }, line);
                    self.cur().free_to(lhs_r);

                    let mut j_off_end_1e0: Option<usize> = None;
                    if !is_three {
                        let rhs_r = self.cur().alloc_reg();
                        self.compile_flip_cond(rhs, rhs_r, line)?;
                        j_off_end_1e0 = Some(self.cur().sub.emit(Op::JumpIfTrue { cond: rhs_r, target: 0 }, line));
                        self.cur().free_to(rhs_r);
                    }
                    let one_idx = self.cur().sub.add_const_val(Value::ONE);
                    self.cur().sub.emit(Op::LoadConst { dst, idx: one_idx }, line);
                    self.cur().sub.emit(
                        Op::StoreGlobal {
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: ff_sym,
                            src: dst,
                        },
                        line,
                    );
                    let j_done_1 = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                    let j_done_2 = if let Some(j_1e0) = j_off_end_1e0 {
                        let pc_1e0 = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(j_1e0, pc_1e0);
                        let z = self.cur().alloc_reg();
                        let z_idx = self.cur().sub.add_const_val(Value::ZERO);
                        self.cur().sub.emit(Op::LoadConst { dst: z, idx: z_idx }, line);
                        self.cur().sub.emit(
                            Op::StoreGlobal {
                                sigil: GlobalSigil::Scalar,
                                pkg: SymId::MAIN,
                                name: ff_sym,
                                src: z,
                            },
                            line,
                        );
                        self.cur().free_to(z);
                        let s_idx = self.cur().sub.add_const_str("1E0".to_owned());
                        self.cur().sub.emit(Op::LoadStr { dst, idx: s_idx }, line);
                        Some(self.cur().sub.emit(Op::Jump { target: 0 }, line))
                    } else {
                        None
                    };

                    let pc_false = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(j_false, pc_false);
                    let empty_idx = self.cur().sub.add_const_str(String::new());
                    self.cur().sub.emit(Op::LoadStr { dst, idx: empty_idx }, line);
                    let j_done_3 = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                    // ON state: increment seq, evaluate RHS
                    let pc_on = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(j_on, pc_on);
                    self.cur().sub.emit(Op::Inc { reg: sr }, line);
                    let rhs_on = self.cur().alloc_reg();
                    self.compile_flip_cond(rhs, rhs_on, line)?;
                    let j_stay = self.cur().sub.emit(Op::JumpIfFalse { cond: rhs_on, target: 0 }, line);
                    self.cur().free_to(rhs_on);

                    let z2 = self.cur().alloc_reg();
                    let z2_idx = self.cur().sub.add_const_val(Value::ZERO);
                    self.cur().sub.emit(Op::LoadConst { dst: z2, idx: z2_idx }, line);
                    self.cur().sub.emit(
                        Op::StoreGlobal {
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: ff_sym,
                            src: z2,
                        },
                        line,
                    );
                    self.cur().free_to(z2);
                    let e0_idx = self.cur().sub.add_const_str("E0".to_owned());
                    self.cur().sub.emit(
                        Op::ConcatConst {
                            dst,
                            str_idx: e0_idx,
                            src: sr,
                            is_suffix: true,
                        },
                        line,
                    );
                    let j_done_4 = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                    let pc_stay = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(j_stay, pc_stay);
                    self.cur().sub.emit(
                        Op::StoreGlobal {
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: ff_sym,
                            src: sr,
                        },
                        line,
                    );
                    self.cur().sub.emit(Op::Move { dst, src: sr }, line);

                    let pc_done = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(j_done_1, pc_done);
                    if let Some(j2) = j_done_2 {
                        self.cur().sub.patch_jump(j2, pc_done);
                    }
                    self.cur().sub.patch_jump(j_done_3, pc_done);
                    self.cur().sub.patch_jump(j_done_4, pc_done);
                    self.cur().free_to(sr);
                }
                return Ok(());
            }
            BinOp::And => {
                if is_const_false_cond(lhs) && expr_has_top_my_decl(rhs) {
                    return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
                }
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, ctx, dst)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::Or => {
                if is_const_true_cond(lhs) && expr_has_top_my_decl(rhs) {
                    return Err(self.err_at("This use of my() in false conditional is no longer allowed", line));
                }
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfTrue { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, ctx, dst)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::DefOr => {
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfDefined { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, ctx, dst)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            // Compound assignment
            BinOp::AddAssign
            | BinOp::SubAssign
            | BinOp::MulAssign
            | BinOp::DivAssign
            | BinOp::ModAssign
            | BinOp::PowAssign
            | BinOp::ConcatAssign
            | BinOp::RepeatAssign
            | BinOp::BitAndAssign
            | BinOp::BitOrAssign
            | BinOp::BitXorAssign
            | BinOp::StrBitAndAssign
            | BinOp::StrBitOrAssign
            | BinOp::StrBitXorAssign
            | BinOp::ShlAssign
            | BinOp::ShrAssign => {
                let lhs_unwrapped = match &lhs.kind {
                    ExprKind::List(items)
                        if items.len() == 1 && matches!(items[0].kind, ExprKind::Ternary { .. }) =>
                    {
                        &items[0]
                    }
                    _ => lhs,
                };
                if let ExprKind::Ternary { cond, then_expr, else_expr } = &lhs_unwrapped.kind {
                    if op == BinOp::Assign && !is_list_like_lvalue(then_expr) && !is_list_like_lvalue(else_expr) {
                        // Evaluate RHS ONCE (crucial for stateful ops like `glob('*')`, `<FH>`, `readdir`, `each`)!
                        let rv = self.cur().alloc_reg();
                        self.compile_expr(rhs, Context::Scalar, rv)?;
                        let c = self.cur().alloc_reg();
                        self.compile_expr(cond, Context::Scalar, c)?;
                        let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                        self.cur().free_to(c);
                        self.compile_assign_target(then_expr, rv, line)?;
                        let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                        let else_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(skip, else_pc);
                        self.compile_assign_target(else_expr, rv, line)?;
                        let end_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(end_j, end_pc);
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: rv }, line);
                        }
                        self.cur().free_to(rv);
                        return Ok(());
                    }
                    let c = self.cur().alloc_reg();
                    self.compile_expr(cond, Context::Scalar, c)?;
                    let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                    self.cur().free_to(c);
                    self.compile_binary(op, then_expr, rhs, ctx, dst, line)?;
                    let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    let else_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(skip, else_pc);
                    self.compile_binary(op, else_expr, rhs, ctx, dst, line)?;
                    let end_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(end_j, end_pc);
                    return Ok(());
                }
                // Fast path: `$h{$k} += $v` (dynamic register value) via single-lookup `Op::HashAddVal`!
                if op == BinOp::AddAssign {
                    if let ExprKind::Index { target, index, is_hash: true, is_arrow } = &lhs.kind {
                        if !matches!(&rhs.kind, ExprKind::Int(i) if i8::try_from(*i).is_ok()) {
                            let mark = self.cur().next_reg;
                            let tr = if !*is_arrow {
                                if let ExprKind::Var { name, .. } = &target.kind {
                                    if let VarResolution::Local(hr, _) = self.resolve_var_target(VarSigil::Hash, name) {
                                        hr
                                    } else {
                                        let t = self.cur().alloc_reg();
                                        self.emit_load_container(VarSigil::Hash, name, t, line);
                                        t
                                    }
                                } else {
                                    let t = self.cur().alloc_reg();
                                    self.compile_lvalue_container(target, true, t, line)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_lvalue_container(target, true, t, line)?;
                                t
                            };
                            let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &index.kind {
                                if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                                    klr
                                } else {
                                    let t = self.cur().alloc_reg();
                                    self.compile_expr(index, Context::Scalar, t)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_expr(index, Context::Scalar, t)?;
                                t
                            };
                            let vr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: vname } = &rhs.kind {
                                if let VarResolution::Local(vlr, false) = self.resolve_var_target(VarSigil::Scalar, vname) {
                                    vlr
                                } else {
                                    let t = self.cur().alloc_reg();
                                    self.compile_expr(rhs, Context::Scalar, t)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_expr(rhs, Context::Scalar, t)?;
                                t
                            };
                            self.cur().sub.emit(
                                Op::HashAddVal {
                                    target: tr,
                                    key: kr,
                                    rhs: vr,
                                    dst,
                                    want_val: ctx != Context::Void,
                                },
                                line,
                            );
                            self.cur().free_to(mark);
                            return Ok(());
                        }
                    }
                }
                // Fast path: `$h{$k} += imm` / `$_[0]->{n} += imm` / `$h{"p$i"} += imm` for i8 delta!
                if matches!(op, BinOp::AddAssign | BinOp::SubAssign) {
                    if let (
                        ExprKind::Index { target, index, is_hash: true, is_arrow },
                        ExprKind::Int(i),
                    ) = (&lhs.kind, &rhs.kind)
                    {
                        let signed = if op == BinOp::AddAssign { *i } else { i.saturating_neg() };
                        if let Ok(delta) = i8::try_from(signed) {
                            if *is_arrow {
                                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                                    if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                                        self.emit_hash_inc(lr, index, delta, dst, false, ctx != Context::Void, false, line)?;
                                        return Ok(());
                                    }
                                    let tr = self.cur().alloc_reg();
                                    self.compile_expr(target, Context::Scalar, tr)?;
                                    let def_r = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::IsDefined { dst: def_r, src: tr }, line);
                                    let skip_viv = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
                                    self.cur().sub.emit(Op::ClearList, line);
                                    self.cur().sub.emit(Op::NewHashRefFromList { dst: tr }, line);
                                    self.compile_assign_target(target, tr, line)?;
                                    let after_viv = self.cur().sub.ops.len() as u32;
                                    self.cur().sub.patch_jump(skip_viv, after_viv);
                                    self.cur().free_to(def_r);
                                    self.emit_hash_inc(tr, index, delta, dst, false, ctx != Context::Void, false, line)?;
                                    self.cur().free_to(tr);
                                    return Ok(());
                                }
                            }
                            let mark = self.cur().next_reg;
                            let tr = if !*is_arrow {
                                if let ExprKind::Var { name, .. } = &target.kind {
                                    if let VarResolution::Local(hr, _) = self.resolve_var_target(VarSigil::Hash, name) {
                                        hr
                                    } else {
                                        let t = self.cur().alloc_reg();
                                        self.emit_load_container(VarSigil::Hash, name, t, line);
                                        t
                                    }
                                } else {
                                    let t = self.cur().alloc_reg();
                                    self.compile_lvalue_container(target, true, t, line)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_lvalue_container(target, true, t, line)?;
                                t
                            };
                            self.emit_hash_inc(tr, index, delta, dst, false, ctx != Context::Void, false, line)?;
                            self.cur().free_to(mark);
                            return Ok(());
                        }
                    }
                }
                // Fast path: `$sum += expr` where `$sum` is an uncaptured local scalar!
                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &lhs.kind {
                    if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                        // Fused `$out .= "...$a...$b..."` -> Op::AppendConcatRange (zero temp string,
                        // emitted strictly when RHS is a freshly built concat/interpolation expression).
                        if op == BinOp::ConcatAssign
                            && !self.cur().bytes_mode
                            && !self.has_tie
                            && !self.has_concat_overload
                        {
                            let mut parts: Vec<InterpPartRef<'_>> = Vec::new();
                            if collect_concat_parts(rhs, &mut parts) {
                                let mut merged: Vec<InterpPartRef<'_>> = Vec::with_capacity(parts.len());
                                for p in parts {
                                    match p {
                                        InterpPartRef::Lit(s) => {
                                            if s.is_empty() {
                                                continue;
                                            }
                                            if let Some(InterpPartRef::Lit(prev)) = merged.last_mut() {
                                                prev.push_str(&s);
                                            } else {
                                                merged.push(InterpPartRef::Lit(s));
                                            }
                                        }
                                        other => merged.push(other),
                                    }
                                }
                                let has_case_mode = merged.iter().any(|p| matches!(p, InterpPartRef::CaseMode(_)));
                                if !has_case_mode && merged.len() >= 2 && merged.len() <= 64 {
                                    let start = self.cur().next_reg;
                                    for _ in 0..merged.len() {
                                        let _ = self.cur().alloc_reg();
                                    }
                                    for (i, p) in merged.iter().enumerate() {
                                        let slot = start + i as u16;
                                        match p {
                                            InterpPartRef::Lit(s) => {
                                                let sidx = self.add_str_const(s.clone());
                                                self.cur().sub.emit(Op::LoadStr { dst: slot, idx: sidx }, line);
                                            }
                                            InterpPartRef::Expr(e) => {
                                                if matches!(
                                                    &e.kind,
                                                    ExprKind::Var { sigil: VarSigil::Array, .. }
                                                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                                                ) {
                                                    let arr_r = self.cur().alloc_reg();
                                                    match &e.kind {
                                                        ExprKind::Var { name: aname, .. } => {
                                                            self.emit_load_container_at(*e as *const Expr as usize, VarSigil::Array, aname, arr_r, line);
                                                        }
                                                        ExprKind::Deref { operand, .. } => {
                                                            self.compile_expr(operand, Context::Scalar, arr_r)?;
                                                        }
                                                        _ => unreachable!(),
                                                    }
                                                    self.cur().sub.emit(Op::JoinArrayWithListSep { dst: slot, arr: arr_r }, line);
                                                    self.cur().free_to(arr_r);
                                                } else {
                                                    self.compile_expr(e, Context::Scalar, slot)?;
                                                }
                                            }
                                            InterpPartRef::CaseMode(_) => {}
                                        }
                                    }
                                    self.cur().sub.emit(
                                        Op::AppendConcatRange {
                                            dst: lr,
                                            start,
                                            count: merged.len() as u16,
                                        },
                                        line,
                                    );
                                    self.cur().free_to(start);
                                    if ctx != Context::Void {
                                        self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                                    }
                                    return Ok(());
                                }
                            }
                        }
                        // Direct uncaptured local operand (no intermediate Move!)
                        // GAP-12: NEVER call free_to(b) when b is a live RHS local register!
                        let (b, b_is_temp) = if let ExprKind::Var { sigil: VarSigil::Scalar, name: rname } = &rhs.kind {
                            if let VarResolution::Local(rr, false) = self.resolve_var_target(VarSigil::Scalar, rname) {
                                (rr, false)
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_expr(rhs, Context::Scalar, t)?;
                                (t, true)
                            }
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_expr(rhs, Context::Scalar, t)?;
                            (t, true)
                        };
                        let im = self.cur().integer_mode;
                        let bm = self.cur().bitwise_mode;
                        let instr = match op {
                            BinOp::AddAssign => if im { Op::AddInt { dst: lr, a: lr, b } } else { Op::AddNoWarnLhs { dst: lr, a: lr, b } },
                            BinOp::SubAssign => if im { Op::SubInt { dst: lr, a: lr, b } } else { Op::Sub { dst: lr, a: lr, b } },
                            BinOp::MulAssign => if im { Op::MulInt { dst: lr, a: lr, b } } else { Op::Mul { dst: lr, a: lr, b } },
                            BinOp::DivAssign => if im { Op::DivInt { dst: lr, a: lr, b } } else { Op::Div { dst: lr, a: lr, b } },
                            BinOp::ModAssign => if im { Op::ModInt { dst: lr, a: lr, b } } else { Op::Mod { dst: lr, a: lr, b } },
                            BinOp::PowAssign => Op::Pow { dst: lr, a: lr, b },
                            BinOp::ConcatAssign => {
                                if self.cur().bytes_mode {
                                    Op::ConcatBytes { dst: lr, a: lr, b }
                                } else {
                                    Op::AppendStr { dst: lr, src: b }
                                }
                            }
                            BinOp::RepeatAssign => Op::Repeat { dst: lr, a: lr, b, list_ctx: false },
                            BinOp::BitAndAssign => {
                                if im {
                                    Op::BitAndInt { dst: lr, a: lr, b }
                                } else if bm {
                                    Op::BitAndNum { dst: lr, a: lr, b }
                                } else {
                                    Op::BitAnd { dst: lr, a: lr, b }
                                }
                            }
                            BinOp::BitOrAssign => {
                                if im {
                                    Op::BitOrInt { dst: lr, a: lr, b }
                                } else if bm {
                                    Op::BitOrNum { dst: lr, a: lr, b }
                                } else {
                                    Op::BitOr { dst: lr, a: lr, b }
                                }
                            }
                            BinOp::BitXorAssign => {
                                if im {
                                    Op::BitXorInt { dst: lr, a: lr, b }
                                } else if bm {
                                    Op::BitXorNum { dst: lr, a: lr, b }
                                } else {
                                    Op::BitXor { dst: lr, a: lr, b }
                                }
                            }
                            BinOp::StrBitAndAssign => Op::StrBitAnd { dst: lr, a: lr, b },
                            BinOp::StrBitOrAssign => Op::StrBitOr { dst: lr, a: lr, b },
                            BinOp::StrBitXorAssign => Op::StrBitXor { dst: lr, a: lr, b },
                            BinOp::ShlAssign => Op::Shl { dst: lr, a: lr, b },
                            BinOp::ShrAssign => Op::Shr { dst: lr, a: lr, b },
                            _ => unreachable!(),
                        };
                        self.cur().sub.emit(instr, line);
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                        }
                        if b_is_temp {
                            self.cur().free_to(b);
                        }
                        return Ok(());
                    }
                }
                let a = self.cur().alloc_reg();
                let b = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, a)?;
                self.compile_expr(rhs, Context::Scalar, b)?;
                let im = self.cur().integer_mode;
                let bm = self.cur().bitwise_mode;
                let instr = match op {
                    BinOp::AddAssign => if im { Op::AddInt { dst, a, b } } else { Op::AddNoWarnLhs { dst, a, b } },
                    BinOp::SubAssign => if im { Op::SubInt { dst, a, b } } else { Op::Sub { dst, a, b } },
                    BinOp::MulAssign => if im { Op::MulInt { dst, a, b } } else { Op::Mul { dst, a, b } },
                    BinOp::DivAssign => if im { Op::DivInt { dst, a, b } } else { Op::Div { dst, a, b } },
                    BinOp::ModAssign => if im { Op::ModInt { dst, a, b } } else { Op::Mod { dst, a, b } },
                    BinOp::PowAssign => Op::Pow { dst, a, b },
                    BinOp::ConcatAssign => {
                        if self.cur().bytes_mode {
                            Op::ConcatBytes { dst, a, b }
                        } else {
                            self.cur().sub.emit(Op::AppendStr { dst: a, src: b }, line);
                            Op::Move { dst, src: a }
                        }
                    }
                    BinOp::RepeatAssign => Op::Repeat { dst, a, b, list_ctx: false },
                    BinOp::BitAndAssign => {
                        if im {
                            Op::BitAndInt { dst, a, b }
                        } else if bm {
                            Op::BitAndNum { dst, a, b }
                        } else {
                            Op::BitAnd { dst, a, b }
                        }
                    }
                    BinOp::BitOrAssign => {
                        if im {
                            Op::BitOrInt { dst, a, b }
                        } else if bm {
                            Op::BitOrNum { dst, a, b }
                        } else {
                            Op::BitOr { dst, a, b }
                        }
                    }
                    BinOp::BitXorAssign => {
                        if im {
                            Op::BitXorInt { dst, a, b }
                        } else if bm {
                            Op::BitXorNum { dst, a, b }
                        } else {
                            Op::BitXor { dst, a, b }
                        }
                    }
                    BinOp::StrBitAndAssign => Op::StrBitAnd { dst, a, b },
                    BinOp::StrBitOrAssign => Op::StrBitOr { dst, a, b },
                    BinOp::StrBitXorAssign => Op::StrBitXor { dst, a, b },
                    BinOp::ShlAssign => Op::Shl { dst, a, b },
                    BinOp::ShrAssign => Op::Shr { dst, a, b },
                    _ => unreachable!(),
                };
                self.cur().sub.emit(instr, line);
                let mut root_lhs = lhs;
                while let ExprKind::Binary { op: inner_op, lhs: il, .. } = &root_lhs.kind {
                    if matches!(
                        inner_op,
                        BinOp::Assign
                            | BinOp::AddAssign
                            | BinOp::SubAssign
                            | BinOp::MulAssign
                            | BinOp::DivAssign
                            | BinOp::ModAssign
                            | BinOp::PowAssign
                            | BinOp::ConcatAssign
                            | BinOp::RepeatAssign
                            | BinOp::AndAssign
                            | BinOp::OrAssign
                            | BinOp::DefOrAssign
                            | BinOp::BitAndAssign
                            | BinOp::BitOrAssign
                            | BinOp::BitXorAssign
                            | BinOp::StrBitAndAssign
                            | BinOp::StrBitOrAssign
                            | BinOp::StrBitXorAssign
                            | BinOp::ShlAssign
                            | BinOp::ShrAssign
                    ) {
                        root_lhs = il;
                    } else {
                        break;
                    }
                }
                self.compile_assign_target(root_lhs, dst, line)?;
                self.cur().free_to(a);
                return Ok(());
            }
            BinOp::OrAssign => {
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfTrue { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, Context::Scalar, dst)?;
                self.compile_assign_target(lhs, dst, line)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::AndAssign => {
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, Context::Scalar, dst)?;
                self.compile_assign_target(lhs, dst, line)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::DefOrAssign => {
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfDefined { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, Context::Scalar, dst)?;
                self.compile_assign_target(lhs, dst, line)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::Match | BinOp::NotMatch => {
                // Dynamic regex match `$str =~ $pat` (compile target immediately before MatchRegexDyn for resolve_pos_key)
                let b = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, b)?;
                let a = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, a)?;
                let fidx = self.cur().sub.add_const_str(String::new());
                self.cur().sub.emit(
                    Op::MatchRegexDyn {
                        dst,
                        target: a,
                        pat_reg: b,
                        flags_str: fidx,
                        negated: op == BinOp::NotMatch,
                        ctx,
                    },
                    line,
                );
                self.cur().free_to(b);
                return Ok(());
            }
            _ => {}
        }

        // Constant-fold string repetition: `"data" x 20` or `("data") x 20` (in scalar ctx) -> single `LoadStr`!
        if op == BinOp::Repeat && !(ctx == Context::List && is_list_repeat_lhs(lhs)) {
            let lhs_str = match &lhs.kind {
                ExprKind::Str(s) => Some(s),
                ExprKind::List(items) if items.len() == 1 => match &items[0].kind {
                    ExprKind::Str(s) => Some(s),
                    _ => None,
                },
                _ => None,
            };
            if let (Some(s), ExprKind::Int(n)) = (lhs_str, &rhs.kind) {
                if *n >= 0 && s.len().saturating_mul(*n as usize) <= 4096 {
                    let folded = s.repeat(*n as usize);
                    let idx = self.cur().sub.add_const_str(folded);
                    self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
                    return Ok(());
                }
            }
        }

        // List repetition: `("x", "y") x 3`, `qw(a b) x 3`, `(@a) x 3` in List context
        if op == BinOp::Repeat && ctx == Context::List && is_list_repeat_lhs(lhs) {
            self.cur().sub.emit(Op::ClearList, line);
            self.compile_list_expr(lhs)?;
            let count_r = if self.expr_may_clobber_list(rhs) {
                let saved = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                let cr = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, cr)?;
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                cr
            } else {
                let cr = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, cr)?;
                cr
            };
            self.cur().sub.emit(Op::RepeatList { dst, count_reg: count_r, ctx }, line);
            self.cur().free_to(count_r);
            return Ok(());
        }

        // Flatten multi-part string concatenation (`a . b . c` or `"ts=$i..." . ($i % 400)`) into `ConcatRange`
        if op == BinOp::Concat && !self.has_tie && !self.has_concat_overload {
            let mut parts: Vec<InterpPartRef<'_>> = Vec::new();
            if collect_concat_parts(lhs, &mut parts) && collect_concat_parts(rhs, &mut parts) {
                let mut merged: Vec<InterpPartRef<'_>> = Vec::with_capacity(parts.len());
                for p in parts {
                    match p {
                        InterpPartRef::Lit(s) => {
                            if s.is_empty() {
                                continue;
                            }
                            if let Some(InterpPartRef::Lit(prev)) = merged.last_mut() {
                                prev.push_str(&s);
                            } else {
                                merged.push(InterpPartRef::Lit(s));
                            }
                        }
                        other => merged.push(other),
                    }
                }
                if merged.len() >= 3 && merged.len() <= 64 {
                    return self.compile_concat_range_parts(&merged, dst, line);
                }
            }
        }

        // Fast immediate concat with constant prefix or suffix of any length: `"prefix" . $x` / `$x . "suffix"`
        if op == BinOp::Concat && !self.cur().bytes_mode && !self.has_concat_overload {
            if let ExprKind::Str(lit) = &lhs.kind {
                let sidx = self.add_str_const(lit.clone());
                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &rhs.kind {
                    if let VarResolution::Local(er, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                        self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: false }, line);
                        return Ok(());
                    }
                }
                let er = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, er)?;
                self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: false }, line);
                self.cur().free_to(er);
                return Ok(());
            }
            if let ExprKind::Str(lit) = &rhs.kind {
                let sidx = self.add_str_const(lit.clone());
                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &lhs.kind {
                    if let VarResolution::Local(er, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                        self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: true }, line);
                        return Ok(());
                    }
                }
                let er = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, er)?;
                self.cur().sub.emit(Op::ConcatConst { dst, str_idx: sidx, src: er, is_suffix: true }, line);
                self.cur().free_to(er);
                return Ok(());
            }
        }

        // Fast immediate mod: `$x % 5000` (skip under `use integer` so signed i64 wrap applies)
        if op == BinOp::Mod && !self.cur().integer_mode {
            if let ExprKind::Int(i) = rhs.kind {
                if (1..=65535).contains(&i) {
                    if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &lhs.kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::ModImm { dst, src: lr, imm: i as u16 }, line);
                            return Ok(());
                        }
                    }
                    let a = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Scalar, a)?;
                    self.cur().sub.emit(Op::ModImm { dst, src: a, imm: i as u16 }, line);
                    self.cur().free_to(a);
                    return Ok(());
                }
            }
        }

        // Fast immediate add/sub: `$x + 1` or `$x - 1` (skip under `use integer` for signed i64 wrap)
        if matches!(op, BinOp::Add | BinOp::Sub) && !self.cur().integer_mode {
            if let ExprKind::Int(i) = rhs.kind {
                if let Ok(imm) = i16::try_from(if op == BinOp::Add { i } else { -i }) {
                    if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &lhs.kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, name) {
                            self.cur().sub.emit(Op::AddImm { dst, src: lr, imm }, line);
                            return Ok(());
                        }
                    }
                    let a = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Scalar, a)?;
                    self.cur().sub.emit(Op::AddImm { dst, src: a, imm }, line);
                    self.cur().free_to(a);
                    return Ok(());
                }
            }
        }

        let mark = self.cur().next_reg;
        let rhs_local_opt = match &rhs.kind {
            ExprKind::Var { sigil: VarSigil::Scalar, name }
                if !self.has_tie || !self.tied_scalar_vars.contains(name) =>
            {
                match self.resolve_var_target(VarSigil::Scalar, name) {
                    VarResolution::Local(rr, false) => Some(rr),
                    _ => None,
                }
            }
            _ => None,
        };
        let rhs_pure = rhs_local_opt.is_some()
            || matches!(
                rhs.kind,
                ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef
            );
        let lhs_local_opt = if rhs_pure {
            match &lhs.kind {
                ExprKind::Var { sigil: VarSigil::Scalar, name }
                    if !self.has_tie || !self.tied_scalar_vars.contains(name) =>
                {
                    match self.resolve_var_target(VarSigil::Scalar, name) {
                        VarResolution::Local(lr, false) => Some(lr),
                        _ => None,
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let (a, b) = if let Some(lr) = lhs_local_opt {
            let b = if let Some(rr) = rhs_local_opt {
                rr
            } else {
                let br = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, br)?;
                br
            };
            (lr, b)
        } else if let Some(rr) = rhs_local_opt {
            let ar = self.cur().alloc_reg();
            self.compile_expr(lhs, Context::Scalar, ar)?;
            (ar, rr)
        } else {
            let a = self.cur().alloc_reg();
            let b = self.cur().alloc_reg();
            if op == BinOp::Concat
                && !self.cur().bytes_mode
                && (match &lhs.kind {
                    ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                        !self.has_tie || !self.tied_scalar_vars.contains(name)
                    }
                    _ => false,
                })
                && matches!(
                    rhs.kind,
                    ExprKind::Var { .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Call { .. }
                        | ExprKind::MethodCall { .. }
                        | ExprKind::Deref { .. }
                )
            {
                self.compile_expr(rhs, Context::Scalar, b)?;
                self.compile_expr(lhs, Context::Scalar, a)?;
            } else if op == BinOp::Isa {
                self.compile_expr(lhs, Context::Scalar, a)?;
                if let ExprKind::Bareword(w) = &rhs.kind {
                    let sidx = self.cur().sub.add_const_str(w.clone());
                    self.cur().sub.emit(Op::LoadStr { dst: b, idx: sidx }, line);
                } else {
                    self.compile_expr(rhs, Context::Scalar, b)?;
                }
            } else {
                self.compile_expr(lhs, Context::Scalar, a)?;
                self.compile_expr(rhs, Context::Scalar, b)?;
            }
            (a, b)
        };
        let instr = match op {
            BinOp::Add => {
                if self.cur().integer_mode {
                    Op::AddInt { dst, a, b }
                } else {
                    Op::Add { dst, a, b }
                }
            }
            BinOp::Sub => {
                if self.cur().integer_mode {
                    Op::SubInt { dst, a, b }
                } else {
                    Op::Sub { dst, a, b }
                }
            }
            BinOp::Mul => {
                if self.cur().integer_mode {
                    Op::MulInt { dst, a, b }
                } else {
                    Op::Mul { dst, a, b }
                }
            }
            BinOp::Div => {
                if self.cur().integer_mode {
                    Op::DivInt { dst, a, b }
                } else {
                    Op::Div { dst, a, b }
                }
            }
            BinOp::Mod => {
                if self.cur().integer_mode {
                    Op::ModInt { dst, a, b }
                } else {
                    Op::Mod { dst, a, b }
                }
            }
            BinOp::Pow => Op::Pow { dst, a, b },
            BinOp::Concat => {
                if self.cur().bytes_mode {
                    Op::ConcatBytes { dst, a, b }
                } else {
                    Op::Concat { dst, a, b }
                }
            }
            BinOp::Repeat => Op::Repeat {
                dst,
                a,
                b,
                list_ctx: ctx == Context::List && matches!(lhs.kind, ExprKind::List(_)),
            },
            BinOp::NumEq => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 0 } } else { Op::NumEq { dst, a, b } },
            BinOp::NumNe => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 1 } } else { Op::NumNe { dst, a, b } },
            BinOp::NumLt => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 2 } } else { Op::NumLt { dst, a, b } },
            BinOp::NumLe => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 3 } } else { Op::NumLe { dst, a, b } },
            BinOp::NumGt => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 4 } } else { Op::NumGt { dst, a, b } },
            BinOp::NumGe => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 5 } } else { Op::NumGe { dst, a, b } },
            BinOp::NumCmp => if self.cur().integer_mode { Op::IntCmp { dst, a, b, kind: 6 } } else { Op::NumCmp { dst, a, b } },
            BinOp::StrEq => {
                if self.cur().bytes_mode {
                    Op::StrEqBytes { dst, a, b }
                } else {
                    Op::StrEq { dst, a, b }
                }
            }
            BinOp::StrNe => Op::StrNe { dst, a, b },
            BinOp::StrLt => Op::StrLt { dst, a, b },
            BinOp::StrLe => Op::StrLe { dst, a, b },
            BinOp::StrGt => Op::StrGt { dst, a, b },
            BinOp::StrGe => Op::StrGe { dst, a, b },
            BinOp::StrCmp => Op::StrCmp { dst, a, b },
            BinOp::SmartMatch => Op::SmartMatch { dst, topic: a, pat: b },
            BinOp::Isa => Op::Isa { dst, obj: a, class: b },
            BinOp::BitAnd => {
                if self.cur().integer_mode {
                    Op::BitAndInt { dst, a, b }
                } else if self.cur().bitwise_mode {
                    Op::BitAndNum { dst, a, b }
                } else {
                    Op::BitAnd { dst, a, b }
                }
            }
            BinOp::BitOr => {
                if self.cur().integer_mode {
                    Op::BitOrInt { dst, a, b }
                } else if self.cur().bitwise_mode {
                    Op::BitOrNum { dst, a, b }
                } else {
                    Op::BitOr { dst, a, b }
                }
            }
            BinOp::BitXor => {
                if self.cur().integer_mode {
                    Op::BitXorInt { dst, a, b }
                } else if self.cur().bitwise_mode {
                    Op::BitXorNum { dst, a, b }
                } else {
                    Op::BitXor { dst, a, b }
                }
            }
            BinOp::StrBitAnd => Op::StrBitAnd { dst, a, b },
            BinOp::StrBitOr => Op::StrBitOr { dst, a, b },
            BinOp::StrBitXor => Op::StrBitXor { dst, a, b },
            BinOp::Shl => Op::Shl { dst, a, b },
            BinOp::Shr => Op::Shr { dst, a, b },
            BinOp::LogXor => Op::Xor { dst, a, b },
            _ => unreachable!(),
        };
        self.cur().sub.emit(instr, line);
        self.cur().free_to(mark);
        Ok(())
    }

    fn compile_flip_cond(&mut self, expr: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        let const_num: Option<(i64, Option<&str>)> = match &expr.kind {
            ExprKind::Int(i) => Some((*i, None)),
            ExprKind::Float(f) => Some((*f as i64, None)),
            ExprKind::Str(s) => {
                let trimmed = s.trim_start();
                let parsed = trimmed
                    .parse::<f64>()
                    .ok()
                    .map(|f| (f as i64, None))
                    .unwrap_or((0, Some(s.as_str())));
                Some(parsed)
            }
            _ => None,
        };
        if let Some((n, non_num_str)) = const_num {
            let warn_uninit = self.cur().uses_warnings
                && (self.cur().warnings_mask & warn_flags::UNINITIALIZED) != 0;
            let warn_numeric = self.cur().uses_warnings
                && (self.cur().warnings_mask & warn_flags::NUMERIC) != 0;
            if let Some(bad) = non_num_str {
                if warn_numeric {
                    let wr = self.cur().alloc_reg();
                    let midx = self.cur().sub.add_const_str(format!(
                        "Argument \"{}\" isn't numeric in range (or flip)",
                        bad
                    ));
                    self.cur().sub.emit(Op::LoadStr { dst: wr, idx: midx }, line);
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::PushList { src: wr }, line);
                    self.cur().sub.emit(
                        Op::CallBuiltin {
                            dst: wr,
                            id: BuiltinId::Warn as u16,
                            fh_reg: u16::MAX,
                            ctx: Context::Void,
                        },
                        line,
                    );
                    self.cur().free_to(wr);
                }
            }
            let ln_r = self.cur().alloc_reg();
            self.cur().sub.emit(
                Op::LoadGlobal {
                    dst: ln_r,
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::INPUT_LINE_NO,
                },
                line,
            );
            if warn_uninit {
                let def_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::IsDefined { dst: def_r, src: ln_r }, line);
                let j_ok = self.cur().sub.emit(Op::JumpIfTrue { cond: def_r, target: 0 }, line);
                let midx = self.cur().sub.add_const_str(
                    "Use of uninitialized value $. in range (or flip)".to_owned(),
                );
                self.cur().sub.emit(Op::LoadStr { dst: def_r, idx: midx }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: def_r }, line);
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst: def_r,
                        id: BuiltinId::Warn as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Void,
                    },
                    line,
                );
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(j_ok, after);
                self.cur().free_to(def_r);
            }
            let val_r = self.cur().alloc_reg();
            let cidx = self.cur().sub.add_const_val(Value::from_i48_unchecked(n));
            self.cur().sub.emit(Op::LoadConst { dst: val_r, idx: cidx }, line);
            self.cur().sub.emit(Op::NumEq { dst, a: ln_r, b: val_r }, line);
            self.cur().free_to(ln_r);
            return Ok(());
        }
        self.compile_expr(expr, Context::Scalar, dst)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_assign(&mut self, lhs: &Expr, rhs: &Expr, ctx: Context, dst: Reg, line: u32) -> Result<(), String> {
        // General pure read-modify-write strength reduction:
        // `$h{$k} = ($h{$k} || 0) + imm`, `$h{$k} = ($h{$k} // 0) + imm`, `$h{$k} = $h{$k} +/- imm`
        if let ExprKind::Index { target, index, is_hash: true, is_arrow } = &lhs.kind {
            let rmw_info: Option<(&Expr, i64)> = match &rhs.kind {
                ExprKind::Binary { op: BinOp::Add, lhs: a, rhs: b } => match (&a.kind, &b.kind) {
                    (_, ExprKind::Int(i)) => Some((a, *i)),
                    (ExprKind::Int(i), _) => Some((b, *i)),
                    _ => None,
                },
                ExprKind::Binary { op: BinOp::Sub, lhs: a, rhs: b } => match &b.kind {
                    ExprKind::Int(i) => Some((a, i.saturating_neg())),
                    _ => None,
                },
                _ => None,
            };
            if let Some((base_expr, signed)) = rmw_info {
                if let Ok(delta) = i8::try_from(signed) {
                    let unwrapped = match &base_expr.kind {
                        ExprKind::Binary { op: BinOp::Or | BinOp::DefOr, lhs: inner, rhs: dflt }
                            if matches!(dflt.kind, ExprKind::Int(0)) =>
                        {
                            inner.as_ref()
                        }
                        _ => base_expr,
                    };
                    if same_pure_hash_index(lhs, unwrapped) {
                        let sigil = if *is_arrow { VarSigil::Scalar } else { VarSigil::Hash };
                        if let ExprKind::Var { name, .. } = &target.kind {
                            if let VarResolution::Local(lr, is_cell) = self.resolve_var_target(sigil, name) {
                                if !*is_arrow || !is_cell {
                                    self.emit_hash_inc(lr, index, delta, dst, false, ctx != Context::Void, false, line)?;
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        }
        if let ExprKind::Slice { is_kv: true, is_hash, .. } = &lhs.kind {
            let desc = if *is_hash {
                "key/value hash slice"
            } else {
                "index/value array slice"
            };
            return Err(format!(
                "Can't modify {} in list assignment at {} line {}, near \";\"\n",
                desc,
                self.interner.resolve(self.file),
                line
            ));
        }
        if let Some(is_hash) = self.expr_lvalue_kv_slice_sub(lhs) {
            let desc = if is_hash {
                "key/value hash slice"
            } else {
                "index/value array slice"
            };
            let kind_str = if is_hash { "scalar" } else { "list" };
            return Err(format!(
                "Can't modify {} in {} assignment at {} line {}, near \";\"\n",
                desc,
                kind_str,
                self.interner.resolve(self.file),
                line
            ));
        }
        if let ExprKind::List(items) = &lhs.kind {
            if items.len() == 1 {
                if let Some(is_hash) = self.expr_lvalue_kv_slice_sub(&items[0]) {
                    let desc = if is_hash {
                        "key/value hash slice"
                    } else {
                        "index/value array slice"
                    };
                    return Err(format!(
                        "Can't modify {} in list assignment at {} line {}, near \";\"\n",
                        desc,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
            }
        }
        if let ExprKind::Unary { op: UnOp::Pos, operand } = &lhs.kind {
            if matches!(operand.kind, ExprKind::List(_)) {
                return self.compile_assign(operand, rhs, ctx, dst, line);
            }
        }
        if let ExprKind::Call { callee, args: cargs, filehandle: None } = &lhs.kind {
            if let ExprKind::Bareword(bw) = &callee.kind {
                if bw == "goto" && cargs.len() == 1 {
                    let assign_expr = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(cargs[0].clone()),
                            rhs: Box::new(rhs.clone()),
                        },
                        line,
                    };
                    let lbl_r = self.cur().alloc_reg();
                    self.compile_expr(&assign_expr, Context::Scalar, lbl_r)?;
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().computed_gotos.push((lbl_r, j, line));
                    return Ok(());
                }
                if matches!(bw.as_str(), "chop" | "chomp") {
                    let kind = if cargs.len() > 1 { "list" } else { "scalar" };
                    return Err(format!(
                        "Can't modify {} in {} assignment at {} line {}.\n",
                        bw,
                        kind,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
            }
        }
        if let Some((nlv_pkg, nlv_sym)) = self.expr_known_non_lvalue_sub_call(lhs) {
            return Err(format!(
                "Can't modify non-lvalue subroutine call of &{}::{} in scalar assignment at {} line {}.\n",
                self.interner.resolve(nlv_pkg),
                self.interner.resolve(nlv_sym),
                self.interner.resolve(self.file),
                line
            ));
        }
        if let ExprKind::List(items) = &lhs.kind {
            if list_contains_state_decl(items) {
                return Err(self.err_at("Initialization of state variables in list currently forbidden", line));
            }
        }
        match &lhs.kind {
            // `my @a = ...;` or `my %h = ...;`
            ExprKind::Decl { kind, target } => {
                if *kind == DeclKind::State {
                    if matches!(target.kind, ExprKind::List(_)) {
                        return Err(self.err_at("Initialization of state variables in list currently forbidden", line));
                    }
                    let t_ptr = target.as_ref() as *const Expr as usize;
                    match &target.kind {
                        ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                            if name.starts_with('^') {
                                return Err(format!("Can't use global ${} in \"state\"\n", name));
                            }
                            if let Some((val_alias, init_alias)) = self.cur().closure_state_binds.get(&t_ptr).cloned() {
                                let val_up = self.resolve_upvalue(self.stack.len() - 1, VarSigil::Scalar, &val_alias).unwrap();
                                let init_up = self.resolve_upvalue(self.stack.len() - 1, VarSigil::Scalar, &init_alias).unwrap();
                                let init_r = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::LoadUpval { dst: init_r, idx: init_up }, line);
                                let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                                let one_idx = self.cur().sub.add_const_val(Value::ONE);
                                self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                                self.cur().sub.emit(Op::StoreUpval { idx: init_up, src: init_r }, line);
                                self.cur().free_to(init_r);
                                let val_r = self.cur().alloc_reg();
                                self.compile_expr(rhs, Context::Scalar, val_r)?;
                                self.cur().sub.emit(Op::StoreUpval { idx: val_up, src: val_r }, line);
                                if !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                                    self.cur().sub.emit(Op::ClearReg { reg: val_r }, line);
                                }
                                self.cur().free_to(val_r);
                                let after = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(skip_j, after);
                                let d = self.cur().scope_depth;
                                let seq = self.cur().next_seq();
                                self.cur().closure_state_vars.push((
                                    VarSigil::Scalar,
                                    name.clone(),
                                    val_alias,
                                    init_alias,
                                    d,
                                    seq,
                                ));
                                if ctx != Context::Void {
                                    self.cur().sub.emit(Op::LoadUpval { dst, idx: val_up }, line);
                                    if ctx == Context::List {
                                        self.cur().sub.emit(Op::ClearList, line);
                                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                                    }
                                }
                                return Ok(());
                            }
                            let uid = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
                            let val_sym = self.interner.intern(&format!("__perlrs_state_{}_{}", uid, name));
                            let init_sym = self.interner.intern(&format!("__perlrs_state_init_{}", uid));
                            let init_r = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst: init_r,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                },
                                line,
                            );
                            let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                            let one_idx = self.cur().sub.add_const_val(Value::ONE);
                            self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                            self.cur().sub.emit(
                                Op::StoreGlobal {
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                    src: init_r,
                                },
                                line,
                            );
                            self.cur().free_to(init_r);
                            let val_r = self.cur().alloc_reg();
                            self.compile_expr(rhs, Context::Scalar, val_r)?;
                            self.cur().sub.emit(
                                Op::StoreGlobal {
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                    src: val_r,
                                },
                                line,
                            );
                            if !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                                self.cur().sub.emit(Op::ClearReg { reg: val_r }, line);
                            }
                            self.cur().free_to(val_r);
                            let after = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip_j, after);
                            let d = self.cur().scope_depth;
                            let seq = self.cur().next_seq();
                            self.cur().state_vars.push((VarSigil::Scalar, name.clone(), val_sym, init_sym, d, seq));
                            if ctx != Context::Void {
                                self.cur().sub.emit(
                                    Op::LoadGlobal {
                                        dst,
                                        sigil: GlobalSigil::Scalar,
                                        pkg: SymId::MAIN,
                                        name: val_sym,
                                    },
                                    line,
                                );
                                if ctx == Context::List {
                                    self.cur().sub.emit(Op::ClearList, line);
                                    self.cur().sub.emit(Op::PushList { src: dst }, line);
                                }
                            }
                            return Ok(());
                        }
                        ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name } => {
                            if name.starts_with('^') {
                                return Err(format!("Can't use global ${} in \"state\"\n", name));
                            }
                            if let Some((val_alias, init_alias)) = self.cur().closure_state_binds.get(&t_ptr).cloned() {
                                let d = self.cur().scope_depth;
                                let seq = self.cur().next_seq();
                                self.cur().closure_state_vars.push((
                                    *sig,
                                    name.clone(),
                                    val_alias.clone(),
                                    init_alias.clone(),
                                    d,
                                    seq,
                                ));
                                let val_up = self.resolve_upvalue(self.stack.len() - 1, *sig, &val_alias).unwrap();
                                let init_up = self.resolve_upvalue(self.stack.len() - 1, VarSigil::Scalar, &init_alias).unwrap();
                                let init_r = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::LoadUpval { dst: init_r, idx: init_up }, line);
                                let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                                let one_idx = self.cur().sub.add_const_val(Value::ONE);
                                self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                                self.cur().sub.emit(Op::StoreUpval { idx: init_up, src: init_r }, line);
                                self.cur().free_to(init_r);
                                let cr = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::GetUpvalContainer { dst: cr, idx: val_up }, line);
                                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                                if *sig == VarSigil::Array {
                                    self.cur().sub.emit(Op::AssignListToArray { dst: cr }, line);
                                } else {
                                    self.cur().sub.emit(Op::AssignListToHash { dst: cr }, line);
                                }
                                self.cur().free_to(cr);
                                let after = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(skip_j, after);
                                if ctx != Context::Void {
                                    let cr2 = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::GetUpvalContainer { dst: cr2, idx: val_up }, line);
                                    self.cur().sub.emit(Op::ArrayLen { dst, arr: cr2 }, line);
                                    self.cur().free_to(cr2);
                                }
                                return Ok(());
                            }
                            let (val_sym, init_sym) = self.alloc_state_syms(*sig, name);
                            let init_r = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst: init_r,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                },
                                line,
                            );
                            let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                            let one_idx = self.cur().sub.add_const_val(Value::ONE);
                            self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                            self.cur().sub.emit(
                                Op::StoreGlobal {
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                    src: init_r,
                                },
                                line,
                            );
                            self.cur().free_to(init_r);
                            let cr = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::GetGlobalContainer {
                                    dst: cr,
                                    sigil: to_global_sigil(*sig),
                                    pkg: SymId::MAIN,
                                    name: val_sym,
                                },
                                line,
                            );
                            self.compile_list_args(std::slice::from_ref(rhs), line)?;
                            if *sig == VarSigil::Array {
                                self.cur().sub.emit(Op::AssignListToArray { dst: cr }, line);
                            } else {
                                self.cur().sub.emit(Op::AssignListToHash { dst: cr }, line);
                            }
                            self.cur().free_to(cr);
                            let after = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip_j, after);
                            if ctx != Context::Void {
                                let cr2 = self.cur().alloc_reg();
                                self.cur().sub.emit(
                                    Op::GetGlobalContainer {
                                        dst: cr2,
                                        sigil: to_global_sigil(*sig),
                                        pkg: SymId::MAIN,
                                        name: val_sym,
                                    },
                                    line,
                                );
                                self.cur().sub.emit(Op::ArrayLen { dst, arr: cr2 }, line);
                                self.cur().free_to(cr2);
                            }
                            return Ok(());
                        }
                        ExprKind::List(items) => {
                            for it in items {
                                self.compile_decl(DeclKind::State, it, dst, line)?;
                            }
                            let cstate_list_init = self
                                .cur()
                                .closure_state_binds
                                .get(&t_ptr)
                                .map(|(_, ia)| ia.clone());
                            if let Some(init_alias) = cstate_list_init {
                                let init_up = self.resolve_upvalue(self.stack.len() - 1, VarSigil::Scalar, &init_alias).unwrap();
                                let init_r = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::LoadUpval { dst: init_r, idx: init_up }, line);
                                let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                                let one_idx = self.cur().sub.add_const_val(Value::ONE);
                                self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                                self.cur().sub.emit(Op::StoreUpval { idx: init_up, src: init_r }, line);
                                self.cur().free_to(init_r);
                                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                                self.assign_list_targets(items, line)?;
                                let after = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(skip_j, after);
                                if ctx != Context::Void {
                                    self.cur().sub.emit(Op::ListLen { dst }, line);
                                }
                                return Ok(());
                            }
                            let uid = NEXT_COMPILER_AUX_ID.fetch_add(1, Ordering::Relaxed);
                            let init_sym = self.interner.intern(&format!("__perlrs_state_init_{}", uid));
                            let init_r = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst: init_r,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                },
                                line,
                            );
                            let skip_j = self.cur().sub.emit(Op::JumpIfTrue { cond: init_r, target: 0 }, line);
                            let one_idx = self.cur().sub.add_const_val(Value::ONE);
                            self.cur().sub.emit(Op::LoadConst { dst: init_r, idx: one_idx }, line);
                            self.cur().sub.emit(
                                Op::StoreGlobal {
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: init_sym,
                                    src: init_r,
                                },
                                line,
                            );
                            self.cur().free_to(init_r);
                            self.compile_list_args(std::slice::from_ref(rhs), line)?;
                            self.assign_list_targets(items, line)?;
                            let after = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip_j, after);
                            if ctx != Context::Void {
                                self.cur().sub.emit(Op::ListLen { dst }, line);
                            }
                            return Ok(());
                        }
                        _ => {}
                    }
                }
                if *kind == DeclKind::Local {
                    if let Some((slice_t, indices, is_hash)) = local_slice_parts(target) {
                        let tr = self.cur().alloc_reg();
                        self.compile_slice_target(slice_t, is_hash, true, tr, line)?;
                        self.compile_list_args(std::slice::from_ref(indices), line)?;
                        let keys_arr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: keys_arr }, line);
                        self.emit_save_local_slice(tr, keys_arr, is_hash, line);
                        self.compile_list_args(std::slice::from_ref(rhs), line)?;
                        self.cur().sub.emit(
                            Op::SliceAssign {
                                dst,
                                target: tr,
                                keys_arr,
                                is_hash,
                                ctx,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::ClearReg { reg: keys_arr }, line);
                        self.cur().free_to(tr);
                        return Ok(());
                    }
                }
                match &target.kind {
                    ExprKind::Var { sigil: VarSigil::Array, name } => {
                        let is_my_local = matches!(kind, DeclKind::My)
                            && !self.is_top_phase_lexical(VarSigil::Array, name)
                            && !self.is_block_phase_lexical(VarSigil::Array, name);
                        let self_shadows = is_my_local && expr_mentions_array(rhs, name);
                        if !self_shadows {
                            let (arr_r, is_temp) = if is_my_local {
                                let (lr, _) = self.cur().declare_local(VarSigil::Array, name, line);
                                (lr, false)
                            } else {
                                self.compile_decl(*kind, target, dst, line)?;
                                let r = self.cur().alloc_reg();
                                self.emit_load_container(VarSigil::Array, name, r, line);
                                (r, true)
                            };
                            if let ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } = &rhs.kind {
                                let is_map = matches!(rhs.kind, ExprKind::Map { .. });
                                let safe_direct = list.len() == 1
                                    && matches!(list[0].kind, ExprKind::Binary { op: BinOp::Range, .. })
                                    && !block_or_expr_mentions_array(block_or_expr, name);
                                if safe_direct {
                                    if !matches!(kind, DeclKind::My) {
                                        self.cur().sub.emit(Op::ClearList, line);
                                        self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                                    }
                                    self.compile_map_grep_into(is_map, block_or_expr, list, Some(arr_r), ctx, dst, line)?;
                                    if is_temp {
                                        self.cur().free_to(arr_r);
                                    }
                                    return Ok(());
                                }
                            }
                            // Fused fast path for `my @arr = split(' ', $str)` or `my @arr = split('lit'|/lit/, $str)`
                            if let ExprKind::Call { callee, args, filehandle: None } = &rhs.kind {
                                if let ExprKind::Bareword(fname) = &callee.kind {
                                    if fname == "split" && (args.len() == 1 || args.len() == 2) {
                                        if matches!(&args[0].kind, ExprKind::Str(s) if s == " ") {
                                            let sr = self.cur().alloc_reg();
                                            if args.len() == 2 {
                                                self.compile_expr(&args[1], Context::Scalar, sr)?;
                                            } else {
                                                self.emit_load_scalar_var("_", sr, line);
                                            }
                                            self.cur().sub.emit(Op::SplitSpaceToArray { dst_arr: arr_r, src_str: sr }, line);
                                            self.cur().free_to(sr);
                                            if ctx != Context::Void {
                                                self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                                            }
                                            if is_temp {
                                                self.cur().free_to(arr_r);
                                            }
                                            return Ok(());
                                        }
                                        let lit_sep: Option<&str> = match &args[0].kind {
                                            ExprKind::Str(s) if is_plain_literal_str(s) => Some(s.as_str()),
                                            ExprKind::Match { target: None, regex, negated: false }
                                                if regex.interp_parts.is_none()
                                                    && regex.flags.is_empty()
                                                    && is_plain_literal_str(&regex.pattern) =>
                                            {
                                                Some(regex.pattern.as_str())
                                            }
                                            _ => None,
                                        };
                                        if let Some(sep) = lit_sep {
                                            let sep_idx = self.cur().sub.add_const_str(sep.to_owned());
                                            let sr = self.cur().alloc_reg();
                                            if args.len() == 2 {
                                                self.compile_expr(&args[1], Context::Scalar, sr)?;
                                            } else {
                                                self.emit_load_scalar_var("_", sr, line);
                                            }
                                            self.cur().sub.emit(
                                                Op::SplitLitToArray { dst_arr: arr_r, src_str: sr, sep_idx },
                                                line,
                                            );
                                            self.cur().free_to(sr);
                                            if ctx != Context::Void {
                                                self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                                            }
                                            if is_temp {
                                                self.cur().free_to(arr_r);
                                            }
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                            self.compile_list_args(std::slice::from_ref(rhs), line)?;
                            self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::ArrayToList { arr: arr_r }, line);
                                self.cur().sub.emit(Op::ListLen { dst }, line);
                            } else if ctx != Context::Void {
                                self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                            }
                            if is_temp {
                                self.cur().free_to(arr_r);
                            }
                            return Ok(());
                        }
                        // RHS references outer `@name`: evaluate RHS BEFORE declaring inner `my @name`!
                        self.compile_list_args(std::slice::from_ref(rhs), line)?;
                        let tmp_arr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: tmp_arr }, line);
                        let (arr_r, _) = self.cur().declare_local(VarSigil::Array, name, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: tmp_arr }, line);
                        self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: arr_r }, line);
                            self.cur().sub.emit(Op::ListLen { dst }, line);
                        } else if ctx != Context::Void {
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                        }
                        self.cur().sub.emit(Op::ClearReg { reg: tmp_arr }, line);
                        self.cur().free_to(tmp_arr);
                        return Ok(());
                    }
                    ExprKind::Var { sigil: VarSigil::Hash, name } => {
                        let is_my_local = matches!(kind, DeclKind::My)
                            && !self.is_top_phase_lexical(VarSigil::Hash, name)
                            && !self.is_block_phase_lexical(VarSigil::Hash, name);
                        if is_my_local && expr_mentions_hash(rhs, name) {
                            // RHS references outer `%name`: evaluate RHS BEFORE declaring inner `my %name`!
                            self.compile_list_args(std::slice::from_ref(rhs), line)?;
                            let tmp_arr = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::NewArrayFromList { dst: tmp_arr }, line);
                            let (h_r, _) = self.cur().declare_local(VarSigil::Hash, name, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: tmp_arr }, line);
                            self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::HashToList { arr_or_hash: h_r }, line);
                                self.cur().sub.emit(Op::ListLen { dst }, line);
                            } else {
                                self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                            }
                            self.cur().sub.emit(Op::ClearReg { reg: tmp_arr }, line);
                            self.cur().free_to(tmp_arr);
                            return Ok(());
                        }
                        self.compile_decl(*kind, target, dst, line)?;
                        let h_r = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Hash, name, h_r, line);
                        self.compile_list_args(std::slice::from_ref(rhs), line)?;
                        self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::HashToList { arr_or_hash: h_r }, line);
                            self.cur().sub.emit(Op::ListLen { dst }, line);
                        } else {
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                        }
                        self.cur().free_to(h_r);
                        return Ok(());
                    }
                    ExprKind::List(items) => {
                        let has_phase_lex = matches!(kind, DeclKind::My)
                            && items.iter().any(|it| {
                                matches!(&it.kind, ExprKind::Var { sigil, name } if self.is_top_phase_lexical(*sigil, name))
                            });
                        // Zero-alloc fast path: `my ($a, $b, ...) = @_;` in Void context
                        if matches!(kind, DeclKind::My)
                            && !has_phase_lex
                            && ctx == Context::Void
                            && matches!(&rhs.kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == "_")
                            && items.iter().all(|it| matches!(it.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                        {
                            for (k, it) in items.iter().enumerate() {
                                let ExprKind::Var { name, .. } = &it.kind else { unreachable!() };
                                let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                if !is_cell {
                                    self.cur().sub.emit(Op::LoadArgElem { dst: lr, idx: k as u16 }, line);
                                } else {
                                    let tmp = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::LoadArgElem { dst: tmp, idx: k as u16 }, line);
                                    self.cur().sub.emit(Op::StoreCell { cell: lr, src: tmp }, line);
                                    self.cur().free_to(tmp);
                                }
                            }
                            return Ok(());
                        }
                        // Zero-alloc fast path: `my ($a, $b, ...) = @arr;` or `my ($a, $b, ...) = @$ref;` in Void context
                        if matches!(kind, DeclKind::My)
                            && !has_phase_lex
                            && !self.has_tie
                            && ctx == Context::Void
                            && items.iter().all(|it| matches!(it.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                        {
                            if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &rhs.kind {
                                if arr_name != "_" {
                                    let arr_r = self.cur().alloc_reg();
                                    self.emit_load_container_at(rhs as *const Expr as usize, VarSigil::Array, arr_name, arr_r, line);
                                    for (k, it) in items.iter().enumerate() {
                                        let ExprKind::Var { name, .. } = &it.kind else { unreachable!() };
                                        let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                        if !is_cell {
                                            self.cur().sub.emit(Op::ArrayGetImm { dst: lr, target: arr_r, idx: k as u16 }, line);
                                        } else {
                                            let tmp = self.cur().alloc_reg();
                                            self.cur().sub.emit(Op::ArrayGetImm { dst: tmp, target: arr_r, idx: k as u16 }, line);
                                            self.cur().sub.emit(Op::StoreCell { cell: lr, src: tmp }, line);
                                            self.cur().free_to(tmp);
                                        }
                                    }
                                    self.cur().free_to(arr_r);
                                    return Ok(());
                                }
                            } else if let ExprKind::Deref { sigil: VarSigil::Array, operand } = &rhs.kind {
                                let arr_r = self.cur().alloc_reg();
                                self.compile_expr(operand, Context::Scalar, arr_r)?;
                                for (k, it) in items.iter().enumerate() {
                                    let ExprKind::Var { name, .. } = &it.kind else { unreachable!() };
                                    let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                    if !is_cell {
                                        self.cur().sub.emit(Op::ArrayGetImm { dst: lr, target: arr_r, idx: k as u16 }, line);
                                    } else {
                                        let tmp = self.cur().alloc_reg();
                                        self.cur().sub.emit(Op::ArrayGetImm { dst: tmp, target: arr_r, idx: k as u16 }, line);
                                        self.cur().sub.emit(Op::StoreCell { cell: lr, src: tmp }, line);
                                        self.cur().free_to(tmp);
                                    }
                                }
                                self.cur().sub.emit(Op::ClearReg { reg: arr_r }, line);
                                self.cur().free_to(arr_r);
                                return Ok(());
                            }
                        }
                        // R3 fast path: scalar-list destructuring `my ($r, $s, $code, $ms) = ($1, $2, $3, $4)`
                        // without allocating a temporary `HeapObj::Array` (`NewArrayFromList`) or touching `list_buf`.
                        if matches!(kind, DeclKind::My)
                            && !has_phase_lex
                            && ctx != Context::List
                            && items.iter().all(|it| matches!(it.kind, ExprKind::Undef | ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                        {
                            if let Some(rhs_items) = as_pure_scalar_list(rhs) {
                                let rhs_len = rhs_items.len();
                                let any_shadowed = items.iter().any(|it| {
                                    if let ExprKind::Var { name, .. } = &it.kind {
                                        rhs_items.iter().any(|r| expr_mentions_scalar(r, name))
                                    } else {
                                        false
                                    }
                                });
                                if !any_shadowed {
                                    for (k, it) in items.iter().enumerate() {
                                        match &it.kind {
                                            ExprKind::Var { name, .. } => {
                                                let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                                if let Some(re) = rhs_items.get(k) {
                                                    if !is_cell {
                                                        self.compile_expr(re, Context::Scalar, lr)?;
                                                    } else {
                                                        let tmp = self.cur().alloc_reg();
                                                        self.compile_expr(re, Context::Scalar, tmp)?;
                                                        self.cur().sub.emit(Op::StoreCell { cell: lr, src: tmp }, line);
                                                        self.cur().free_to(tmp);
                                                    }
                                                } else if !is_cell {
                                                    self.cur().sub.emit(Op::LoadUndef { dst: lr }, line);
                                                }
                                            }
                                            ExprKind::Undef => {
                                                if let Some(re) = rhs_items.get(k) {
                                                    let tmp = self.cur().alloc_reg();
                                                    self.compile_expr(re, Context::Void, tmp)?;
                                                    self.cur().free_to(tmp);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    for re in rhs_items.iter().skip(items.len()) {
                                        let tmp = self.cur().alloc_reg();
                                        self.compile_expr(re, Context::Void, tmp)?;
                                        self.cur().free_to(tmp);
                                    }
                                } else {
                                    let mark = self.cur().next_reg;
                                    let mut tmp_regs = Vec::with_capacity(rhs_len);
                                    for re in &rhs_items {
                                        let tr = self.cur().alloc_reg();
                                        self.compile_expr(re, Context::Scalar, tr)?;
                                        tmp_regs.push(tr);
                                    }
                                    for (k, it) in items.iter().enumerate() {
                                        if let ExprKind::Var { name, .. } = &it.kind {
                                            let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                            if let Some(&tr) = tmp_regs.get(k) {
                                                if !is_cell {
                                                    self.cur().sub.emit(Op::Move { dst: lr, src: tr }, line);
                                                } else {
                                                    self.cur().sub.emit(Op::StoreCell { cell: lr, src: tr }, line);
                                                }
                                            } else if !is_cell {
                                                self.cur().sub.emit(Op::LoadUndef { dst: lr }, line);
                                            }
                                        }
                                    }
                                    self.cur().free_to(mark);
                                }
                                if ctx == Context::Scalar {
                                    let cidx = self.cur().sub.add_const_val(Value::from_i48_unchecked(rhs_len as i64));
                                    self.cur().sub.emit(Op::LoadConst { dst, idx: cidx }, line);
                                }
                                return Ok(());
                            }
                        }
                        // `my ($a, $b, @rest) = expr;`
                        self.compile_list_args(std::slice::from_ref(rhs), line)?;
                        let tmp_list = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: tmp_list }, line);
                        for it in items {
                            self.compile_decl(*kind, it, dst, line)?;
                        }
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: tmp_list }, line);
                        self.assign_list_targets(items, line)?;
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: tmp_list }, line);
                        }
                        self.cur().sub.emit(Op::ListLen { dst }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: tmp_list }, line);
                        self.cur().free_to(tmp_list);
                        return Ok(());
                    }
                    _ => {
                        if matches!(kind, DeclKind::My) {
                            if let Some((VarSigil::Scalar, name)) = decl_target_var(target) {
                                if !self.is_top_phase_lexical(VarSigil::Scalar, name)
                                    && !self.is_block_phase_lexical(VarSigil::Scalar, name)
                                {
                                    if expr_mentions_scalar(rhs, name) {
                                        // Evaluate RHS in the OUTER lexical scope BEFORE declaring inner `my $x`!
                                        let val_r = self.cur().alloc_reg();
                                        self.compile_expr(rhs, Context::Scalar, val_r)?;
                                        let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                        if !is_cell {
                                            self.cur().sub.emit(Op::Move { dst: lr, src: val_r }, line);
                                        } else {
                                            self.cur().sub.emit(Op::StoreCell { cell: lr, src: val_r }, line);
                                        }
                                        if ctx != Context::Void {
                                            self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                                        }
                                        self.cur().sub.emit(Op::ClearReg { reg: val_r }, line);
                                        return Ok(());
                                    }
                                    let (lr, is_cell) = self.cur().declare_local_scalar_uninit(name, line);
                                    if !is_cell {
                                        self.compile_expr(rhs, Context::Scalar, lr)?;
                                        if ctx != Context::Void {
                                            self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                                        }
                                        return Ok(());
                                    }
                                    if ctx == Context::Void {
                                        let tr = self.cur().alloc_reg();
                                        self.compile_expr(rhs, Context::Scalar, tr)?;
                                        self.cur().sub.emit(Op::StoreCell { cell: lr, src: tr }, line);
                                        if !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                                            self.cur().sub.emit(Op::ClearReg { reg: tr }, line);
                                        }
                                        self.cur().free_to(tr);
                                    } else {
                                        self.compile_expr(rhs, Context::Scalar, dst)?;
                                        self.cur().sub.emit(Op::StoreCell { cell: lr, src: dst }, line);
                                    }
                                    return Ok(());
                                }
                            }
                        }
                        if matches!(kind, DeclKind::Our | DeclKind::Local) {
                            let our_inner_opt = if *kind == DeclKind::Our {
                                Some(target.as_ref())
                            } else if let ExprKind::Decl { kind: DeclKind::Our, target: inner } = &target.kind {
                                Some(inner.as_ref())
                            } else {
                                None
                            };
                            let mut temp_declared = Vec::new();
                            if let Some(oi) = our_inner_opt {
                                if let ExprKind::Var { sigil, name } = &oi.kind {
                                    if !name.contains("::") {
                                        let key = (self.cur().package, *sigil, name.clone());
                                        if self.vars_declared.insert(key.clone()) {
                                            temp_declared.push(key);
                                        }
                                    }
                                }
                            }
                            let val_r = self.cur().alloc_reg();
                            let rhs_res = self.compile_expr(rhs, Context::Scalar, val_r);
                            for k in temp_declared {
                                self.vars_declared.remove(&k);
                            }
                            rhs_res?;
                            self.compile_decl(*kind, target, dst, line)?;
                            let assign_tgt = match (&kind, &target.kind) {
                                (DeclKind::Local, ExprKind::Decl { kind: DeclKind::Our, target: inner }) => inner.as_ref(),
                                _ => target.as_ref(),
                            };
                            self.compile_assign_target(assign_tgt, val_r, line)?;
                            if ctx != Context::Void {
                                self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                            }
                            self.cur().sub.emit(Op::ClearReg { reg: val_r }, line);
                            self.cur().free_to(val_r);
                            return Ok(());
                        }
                        self.compile_decl(*kind, target, dst, line)?;
                        self.compile_expr(rhs, Context::Scalar, dst)?;
                        self.compile_assign_target(target, dst, line)?;
                        return Ok(());
                    }
                }
            }
            ExprKind::Var { sigil: VarSigil::Array, name } => {
                let arr_r = self.cur().alloc_reg();
                self.emit_load_container_at(lhs as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                // In-place array reversal `@a = reverse @a` preserving deleted holes & tied EXISTS/DELETE
                if let ExprKind::Call { callee, args, filehandle: None } = &rhs.kind {
                    if matches!(&callee.kind, ExprKind::Bareword(w) if w == "reverse")
                        && args.len() == 1
                        && matches!(&args[0].kind, ExprKind::Var { sigil: VarSigil::Array, name: rname } if rname == name)
                    {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(
                            Op::CallBuiltin {
                                dst,
                                id: BuiltinId::Reverse as u16,
                                fh_reg: arr_r,
                                ctx,
                            },
                            line,
                        );
                        self.cur().free_to(arr_r);
                        return Ok(());
                    }
                }
                // Direct target fast path for `@arr = map/grep { ... } A..B` (zero out_arr triple-copy!)
                if let ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } = &rhs.kind {
                    let is_map = matches!(rhs.kind, ExprKind::Map { .. });
                    let safe_direct = list.len() == 1
                        && matches!(list[0].kind, ExprKind::Binary { op: BinOp::Range, .. })
                        && !block_or_expr_mentions_array(block_or_expr, name);
                    if safe_direct {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                        self.compile_map_grep_into(is_map, block_or_expr, list, Some(arr_r), ctx, dst, line)?;
                        self.cur().free_to(arr_r);
                        return Ok(());
                    }
                }
                // Fused fast path for `@arr = split(' ', $str)` or `@arr = split('lit'|/lit/, $str)` (used by `-n -a` / `-F`)!
                if let ExprKind::Call { callee, args, filehandle: None } = &rhs.kind {
                    if let ExprKind::Bareword(fname) = &callee.kind {
                        if fname == "split" && (args.len() == 1 || args.len() == 2) {
                            if matches!(&args[0].kind, ExprKind::Str(s) if s == " ") {
                                let sr = self.cur().alloc_reg();
                                if args.len() == 2 {
                                    self.compile_expr(&args[1], Context::Scalar, sr)?;
                                } else {
                                    self.emit_load_scalar_var("_", sr, line);
                                }
                                self.cur().sub.emit(Op::SplitSpaceToArray { dst_arr: arr_r, src_str: sr }, line);
                                self.cur().free_to(sr);
                                if ctx != Context::Void {
                                    self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                                }
                                self.cur().free_to(arr_r);
                                return Ok(());
                            }
                            let lit_sep: Option<&str> = match &args[0].kind {
                                ExprKind::Str(s) if is_plain_literal_str(s) => Some(s.as_str()),
                                ExprKind::Match { target: None, regex, negated: false }
                                    if regex.interp_parts.is_none()
                                        && regex.flags.is_empty()
                                        && is_plain_literal_str(&regex.pattern) =>
                                {
                                    Some(regex.pattern.as_str())
                                }
                                _ => None,
                            };
                            if let Some(sep) = lit_sep {
                                let sep_idx = self.cur().sub.add_const_str(sep.to_owned());
                                let sr = self.cur().alloc_reg();
                                if args.len() == 2 {
                                    self.compile_expr(&args[1], Context::Scalar, sr)?;
                                } else {
                                    self.emit_load_scalar_var("_", sr, line);
                                }
                                self.cur().sub.emit(
                                    Op::SplitLitToArray { dst_arr: arr_r, src_str: sr, sep_idx },
                                    line,
                                );
                                self.cur().free_to(sr);
                                if ctx != Context::Void {
                                    self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                                }
                                self.cur().free_to(arr_r);
                                return Ok(());
                            }
                        }
                    }
                }
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: arr_r }, line);
                }
                self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                self.cur().free_to(arr_r);
            }
            ExprKind::Var { sigil: VarSigil::Hash, name } => {
                let h_r = self.cur().alloc_reg();
                self.emit_load_container_at(lhs as *const Expr as usize, VarSigil::Hash, name, h_r, line);
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                self.cur().free_to(h_r);
            }
            ExprKind::Deref { sigil: VarSigil::Array, operand } => {
                let arr_r = self.cur().alloc_reg();
                self.compile_lvalue_container(operand, false, arr_r, line)?;
                self.cur().sub.emit(
                    Op::Deref {
                        dst: arr_r,
                        src: arr_r,
                        sigil: GlobalSigil::Array,
                    },
                    line,
                );
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                }
                self.cur().free_to(arr_r);
            }
            ExprKind::Deref { sigil: VarSigil::Hash, operand } => {
                let h_r = self.cur().alloc_reg();
                self.compile_lvalue_container(operand, true, h_r, line)?;
                self.cur().sub.emit(
                    Op::Deref {
                        dst: h_r,
                        src: h_r,
                        sigil: GlobalSigil::Hash,
                    },
                    line,
                );
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                }
                self.cur().free_to(h_r);
            }
            ExprKind::Slice { target, indices, is_hash, .. } => {
                let tr = self.cur().alloc_reg();
                self.compile_slice_target(target, *is_hash, true, tr, line)?;
                self.compile_list_args(std::slice::from_ref(indices.as_ref()), line)?;
                let keys_arr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: keys_arr }, line);
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.cur().sub.emit(
                    Op::SliceAssign {
                        dst,
                        target: tr,
                        keys_arr,
                        is_hash: *is_hash,
                        ctx,
                    },
                    line,
                );
                self.cur().sub.emit(Op::ClearReg { reg: keys_arr }, line);
                self.cur().free_to(tr);
            }
            ExprKind::Ternary { cond, then_expr, else_expr }
                if is_list_like_lvalue(then_expr) || is_list_like_lvalue(else_expr) =>
            {
                let c = self.cur().alloc_reg();
                self.compile_expr(cond, Context::Scalar, c)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                self.compile_assign(then_expr, rhs, ctx, dst, line)?;
                let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let else_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, else_pc);
                self.compile_assign(else_expr, rhs, ctx, dst, line)?;
                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(end_j, end_pc);
            }
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                // Scalar ternary lvalue `($cond ? $a : $b) = $rhs`: evaluate RHS ONCE!
                let rv = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, rv)?;
                let c = self.cur().alloc_reg();
                self.compile_expr(cond, Context::Scalar, c)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                self.compile_assign_target(then_expr, rv, line)?;
                let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let else_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, else_pc);
                self.compile_assign_target(else_expr, rv, line)?;
                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(end_j, end_pc);
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::Move { dst, src: rv }, line);
                }
                self.cur().free_to(rv);
            }
            ExprKind::List(items)
                if items.len() == 1 && matches!(items[0].kind, ExprKind::Ternary { .. }) =>
            {
                return self.compile_assign(&items[0], rhs, ctx, dst, line);
            }
            ExprKind::List(items)
                if items.len() == 1 && self.expr_is_callable_lvalue_lhs(&items[0]) =>
            {
                let lv_r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(&items[0], Context::Scalar, lv_r);
                self.next_call_is_lvalue = false;
                res?;
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                let rhs_arr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: rhs_arr }, line);
                // Dispatch by returned lvalue ref kind: ARRAY, HASH, or SCALAR/lvalue elem
                let ref_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::PushList { src: lv_r }, line);
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst: ref_r,
                        id: BuiltinId::Ref as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Scalar,
                    },
                    line,
                );
                let arr_s = self.cur().alloc_reg();
                let a_idx = self.cur().sub.add_const_str("ARRAY".to_owned());
                self.cur().sub.emit(Op::LoadStr { dst: arr_s, idx: a_idx }, line);
                let cmp_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::StrEq { dst: cmp_r, a: ref_r, b: arr_s }, line);
                let j_not_arr = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::ArrayToList { arr: rhs_arr }, line);
                self.cur().sub.emit(Op::Deref { dst: lv_r, src: lv_r, sigil: GlobalSigil::Array }, line);
                self.cur().sub.emit(Op::AssignListToArray { dst: lv_r }, line);
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: lv_r }, line);
                }
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: rhs_arr }, line);
                }
                let j_done_arr = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                let pc_hash = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(j_not_arr, pc_hash);
                let h_idx = self.cur().sub.add_const_str("HASH".to_owned());
                self.cur().sub.emit(Op::LoadStr { dst: arr_s, idx: h_idx }, line);
                self.cur().sub.emit(Op::StrEq { dst: cmp_r, a: ref_r, b: arr_s }, line);
                let j_not_hash = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::ArrayToList { arr: rhs_arr }, line);
                self.cur().sub.emit(Op::Deref { dst: lv_r, src: lv_r, sigil: GlobalSigil::Hash }, line);
                self.cur().sub.emit(Op::AssignListToHash { dst: lv_r }, line);
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::HashToList { arr_or_hash: lv_r }, line);
                }
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: rhs_arr }, line);
                }
                let j_done_hash = self.cur().sub.emit(Op::Jump { target: 0 }, line);

                let pc_scalar = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(j_not_hash, pc_scalar);
                let first_v = self.cur().alloc_reg();
                self.cur().sub.emit(Op::ArrayGetImm { dst: first_v, target: rhs_arr, idx: 0 }, line);
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: lv_r,
                        key: kr,
                        val: first_v,
                        is_hash: false,
                    },
                    line,
                );
                if ctx == Context::List {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::PushList { src: first_v }, line);
                }
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: rhs_arr }, line);
                }
                let pc_end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(j_done_arr, pc_end);
                self.cur().sub.patch_jump(j_done_hash, pc_end);
                self.cur().sub.emit(Op::ClearReg { reg: rhs_arr }, line);
                self.cur().free_to(lv_r);
            }
            ExprKind::List(items) if items.is_empty() => {
                self.compile_empty_list_assign_rhs(rhs, ctx, dst, line)?;
            }
            ExprKind::List(items) => {
                if ctx != Context::List
                    && items.iter().all(|it| matches!(it.kind, ExprKind::Undef | ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                {
                    if let Some(rhs_items) = as_pure_scalar_list(rhs) {
                        let rhs_len = rhs_items.len();
                        let mark = self.cur().next_reg;
                        let mut tmp_regs = Vec::with_capacity(rhs_len);
                        for re in &rhs_items {
                            let tr = self.cur().alloc_reg();
                            self.compile_expr(re, Context::Scalar, tr)?;
                            tmp_regs.push(tr);
                        }
                        for (k, it) in items.iter().enumerate() {
                            if !matches!(it.kind, ExprKind::Undef) {
                                if let Some(&tr) = tmp_regs.get(k) {
                                    self.compile_assign_target(it, tr, line)?;
                                } else {
                                    let ur = self.cur().alloc_reg();
                                    self.cur().sub.emit(Op::LoadUndef { dst: ur }, line);
                                    self.compile_assign_target(it, ur, line)?;
                                    self.cur().free_to(ur);
                                }
                            }
                        }
                        self.cur().free_to(mark);
                        if ctx == Context::Scalar {
                            let cidx = self.cur().sub.add_const_val(Value::from_i48_unchecked(rhs_len as i64));
                            self.cur().sub.emit(Op::LoadConst { dst, idx: cidx }, line);
                        }
                        return Ok(());
                    }
                }
                self.compile_list_args(std::slice::from_ref(rhs), line)?;
                self.assign_list_targets(items, line)?;
                self.cur().sub.emit(Op::ListLen { dst }, line);
            }
            ExprKind::Index {
                target: container,
                index,
                is_hash,
                is_arrow: true,
            } if matches!(&container.kind, ExprKind::Var { sigil: VarSigil::Scalar, name } if matches!(self.resolve_var_target(VarSigil::Scalar, name), VarResolution::Local(_, false))) =>
            {
                let ExprKind::Var { sigil: VarSigil::Scalar, name } = &container.kind else { unreachable!() };
                let VarResolution::Local(tr, false) = self.resolve_var_target(VarSigil::Scalar, name) else { unreachable!() };
                let mark = self.cur().next_reg;
                if !*is_hash {
                    if let ExprKind::Int(i) = index.kind {
                        if (0..=4095).contains(&i) {
                            let vr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: vname } = &rhs.kind {
                                if let VarResolution::Local(vlr, false) = self.resolve_var_target(VarSigil::Scalar, vname) {
                                    vlr
                                } else {
                                    let t = self.cur().alloc_reg();
                                    self.compile_expr(rhs, Context::Scalar, t)?;
                                    t
                                }
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_expr(rhs, Context::Scalar, t)?;
                                t
                            };
                            self.cur().sub.emit(
                                Op::ArraySetImm {
                                    target: tr,
                                    idx: i as u16,
                                    val: vr,
                                },
                                line,
                            );
                            if ctx != Context::Void {
                                self.cur().sub.emit(Op::Move { dst, src: vr }, line);
                            }
                            self.cur().free_to(mark);
                            return Ok(());
                        }
                    }
                }
                // Fast path: direct constant-key hash element store (`$h{key} = $v`, `$obj->{field} = $v`)
                if *is_hash {
                    if let ExprKind::Str(lit) = &index.kind {
                        let sidx = self.cur().sub.add_const_str(lit.clone());
                        let vr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: vname } = &rhs.kind {
                            if let VarResolution::Local(vlr, false) = self.resolve_var_target(VarSigil::Scalar, vname) {
                                vlr
                            } else {
                                let t = self.cur().alloc_reg();
                                self.compile_expr(rhs, Context::Scalar, t)?;
                                t
                            }
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_expr(rhs, Context::Scalar, t)?;
                            t
                        };
                        self.cur().sub.emit(
                            Op::HashSetConst {
                                target: tr,
                                key_idx: sidx,
                                val: vr,
                            },
                            line,
                        );
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: vr }, line);
                        } else if vr == dst && !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                            self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                        }
                        self.cur().free_to(mark);
                        return Ok(());
                    }
                }
                let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &index.kind {
                    if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                        klr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(index, Context::Scalar, t)?;
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, t)?;
                    t
                };
                let vr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: vname } = &rhs.kind {
                    if let VarResolution::Local(vlr, false) = self.resolve_var_target(VarSigil::Scalar, vname) {
                        vlr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(rhs, Context::Scalar, t)?;
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, t)?;
                    t
                };
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: tr,
                        key: kr,
                        val: vr,
                        is_hash: *is_hash,
                    },
                    line,
                );
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::Move { dst, src: vr }, line);
                } else if vr == dst && !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                    self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                }
                self.cur().free_to(mark);
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos") =>
            {
                let mark = self.cur().next_reg;
                let val_r = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, val_r)?;
                let tr = self.cur().alloc_reg();
                if let Some(a0) = args.first() {
                    self.compile_expr(a0, Context::Scalar, tr)?;
                } else {
                    self.emit_load_scalar_var("_", tr, line);
                }
                self.cur().sub.emit(Op::SetPos { dst, target: tr, pos_reg: val_r }, line);
                self.cur().free_to(mark);
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "vec") && args.len() == 3 =>
            {
                let val_r = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, val_r)?;
                self.compile_vec_assign_value(args, val_r, dst, line)?;
                self.cur().free_to(val_r);
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                    && (args.len() == 2 || args.len() == 3) =>
            {
                let val_r = self.cur().alloc_reg();
                self.compile_expr(rhs, Context::Scalar, val_r)?;
                self.cur().sub.emit(Op::ClearList, line);
                self.emit_lvalue_cell_arg(&args[0], line)?;
                self.compile_list_expr(&args[1])?;
                if args.len() == 3 {
                    self.compile_list_expr(&args[2])?;
                } else {
                    let ur = self.cur().alloc_reg();
                    let max_idx = self.cur().sub.add_const_val(Value::from_i48_unchecked((1i64 << 46) - 1));
                    self.cur().sub.emit(Op::LoadConst { dst: ur, idx: max_idx }, line);
                    self.cur().sub.emit(Op::PushList { src: ur }, line);
                    self.cur().free_to(ur);
                }
                self.cur().sub.emit(Op::PushList { src: val_r }, line);
                let tmp = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst: tmp,
                        id: BuiltinId::Substr as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Scalar,
                    },
                    line,
                );
                self.cur().free_to(tmp);
                if ctx != Context::Void {
                    self.cur().sub.emit(Op::Move { dst, src: val_r }, line);
                }
                self.cur().free_to(val_r);
            }
            ExprKind::Unary { op: UnOp::Ref, operand } => {
                // `use feature 'refaliasing'`: `\$a = \$b`, `\(my $x) = \$y`, `\(my ($a, $b)) = (\$x, \$y)`
                let is_list_ref = matches!(operand.kind, ExprKind::List(_));
                if is_list_ref {
                    if let ExprKind::List(items) = &operand.kind {
                        self.compile_list_args(std::slice::from_ref(rhs), line)?;
                        let arr_r = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
                        for (k, it) in items.iter().enumerate() {
                            let vr = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::ArrayGetImm { dst: vr, target: arr_r, idx: k as u16 }, line);
                            self.compile_refalias_target(it, vr, line)?;
                            self.cur().free_to(vr);
                        }
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: arr_r }, line);
                        }
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                        }
                        self.cur().sub.emit(Op::ClearReg { reg: arr_r }, line);
                        self.cur().free_to(arr_r);
                    }
                } else {
                    let vr = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, vr)?;
                    self.compile_refalias_target(operand, vr, line)?;
                    if ctx != Context::Void {
                        self.cur().sub.emit(Op::Move { dst, src: vr }, line);
                    }
                    self.cur().free_to(vr);
                }
            }
            _ if self.expr_is_callable_lvalue_lhs(lhs) => {
                let lv_r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(lhs, Context::Scalar, lv_r);
                self.next_call_is_lvalue = false;
                res?;
                self.compile_expr(rhs, Context::Scalar, dst)?;
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: lv_r,
                        key: kr,
                        val: dst,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(lv_r);
            }
            _ => {
                self.compile_expr(rhs, Context::Scalar, dst)?;
                self.compile_assign_target(lhs, dst, line)?;
                if ctx == Context::Void && !matches!(rhs.kind, ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::Undef) {
                    self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                }
            }
        }
        Ok(())
    }

    fn assign_list_targets(&mut self, items: &[Expr], line: u32) -> Result<(), String> {
        let has_repeat = items.iter().any(|it| matches!(it.kind, ExprKind::Binary { op: BinOp::Repeat, .. }));
        if has_repeat {
            return self.assign_list_targets_with_repeat(items, line);
        }
        let mut idx = 0u16;
        let mut tail_consumed = false;
        self.assign_list_targets_inner(items, &mut idx, &mut tail_consumed, line)
    }

    fn assign_list_targets_inner(
        &mut self,
        items: &[Expr],
        idx: &mut u16,
        tail_consumed: &mut bool,
        line: u32,
    ) -> Result<(), String> {
        for it in items {
            if let ExprKind::Decl { kind, target } = &it.kind {
                let dummy = self.cur().alloc_reg();
                self.compile_decl(*kind, target, dummy, line)?;
                self.cur().free_to(dummy);
                match &target.kind {
                    ExprKind::List(sub_items) => {
                        self.assign_list_targets_inner(sub_items, idx, tail_consumed, line)?;
                    }
                    _ => {
                        self.assign_list_targets_inner(std::slice::from_ref(target.as_ref()), idx, tail_consumed, line)?;
                    }
                }
                continue;
            }
            if let ExprKind::List(sub_items) = &it.kind {
                self.assign_list_targets_inner(sub_items, idx, tail_consumed, line)?;
                continue;
            }
            if *tail_consumed {
                match &it.kind {
                    ExprKind::Undef => {}
                    ExprKind::Var { sigil: VarSigil::Array, name } => {
                        let ar = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Array, name, ar, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::AssignListToArray { dst: ar }, line);
                        self.cur().free_to(ar);
                    }
                    ExprKind::Var { sigil: VarSigil::Hash, name } => {
                        let hr = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Hash, name, hr, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::AssignListToHash { dst: hr }, line);
                        self.cur().free_to(hr);
                    }
                    _ => {
                        let vr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::LoadUndef { dst: vr }, line);
                        self.compile_assign_target(it, vr, line)?;
                        self.cur().free_to(vr);
                    }
                }
                continue;
            }
            match &it.kind {
                ExprKind::Undef => {
                    *idx += 1;
                }
                ExprKind::Var { sigil: VarSigil::Array, name } => {
                    let ar = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Array, name, ar, line);
                    self.cur().sub.emit(Op::ListBufTailToArray { dst: ar, from: *idx }, line);
                    self.cur().free_to(ar);
                    *tail_consumed = true;
                }
                ExprKind::Var { sigil: VarSigil::Hash, name } => {
                    let hr = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Hash, name, hr, line);
                    self.cur().sub.emit(Op::ListBufTailToHash { dst: hr, from: *idx }, line);
                    self.cur().free_to(hr);
                    *tail_consumed = true;
                }
                _ => {
                    let vr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ListBufGet { dst: vr, idx: *idx }, line);
                    self.compile_assign_target(it, vr, line)?;
                    self.cur().free_to(vr);
                    *idx += 1;
                }
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn assign_list_targets_with_repeat(&mut self, items: &[Expr], line: u32) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let arr_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
        let idx_r = self.cur().alloc_reg();
        let zidx = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: zidx }, line);
        let one_r = self.cur().alloc_reg();
        let oidx = self.cur().sub.add_const_val(Value::ONE);
        self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: oidx }, line);
        for it in items {
            match &it.kind {
                ExprKind::Undef => {
                    self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                }
                ExprKind::Binary { op: BinOp::Repeat, lhs, rhs } => {
                    let rep_items: &[Expr] = match &lhs.kind {
                        ExprKind::List(xs) => xs.as_slice(),
                        _ => std::slice::from_ref(lhs.as_ref()),
                    };
                    let cnt_r = self.cur().alloc_reg();
                    self.compile_expr(rhs, Context::Scalar, cnt_r)?;
                    let c_r = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::LoadConst { dst: c_r, idx: zidx }, line);
                    let loop_top = self.cur().sub.ops.len() as u32;
                    let cond_r = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NumLt { dst: cond_r, a: c_r, b: cnt_r }, line);
                    let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
                    self.cur().free_to(cond_r);
                    for sub_it in rep_items {
                        if matches!(sub_it.kind, ExprKind::Undef) {
                            self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                        } else {
                            let vr = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::IndexGet { dst: vr, target: arr_r, key: idx_r, is_hash: false },
                                line,
                            );
                            self.compile_assign_target(sub_it, vr, line)?;
                            self.cur().free_to(vr);
                            self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                        }
                    }
                    self.cur().sub.emit(Op::Add { dst: c_r, a: c_r, b: one_r }, line);
                    self.cur().sub.emit(Op::Jump { target: loop_top }, line);
                    let after = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(exit_j, after);
                    self.cur().free_to(cnt_r);
                }
                _ => {
                    let slurpy_target = match &it.kind {
                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. } => Some((it, None)),
                        ExprKind::Decl { kind, target }
                            if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }) =>
                        {
                            Some((target.as_ref(), Some(*kind)))
                        }
                        _ => None,
                    };
                    if let Some((stgt, decl_opt)) = slurpy_target {
                        if let Some(dk) = decl_opt {
                            let dummy = self.cur().alloc_reg();
                            self.compile_decl(dk, stgt, dummy, line)?;
                            self.cur().free_to(dummy);
                        }
                        if let ExprKind::Var { sigil, name } = &stgt.kind {
                            let len_r = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: arr_r }, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            let sloop = self.cur().sub.ops.len() as u32;
                            let cond_r = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::NumLt { dst: cond_r, a: idx_r, b: len_r }, line);
                            let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
                            self.cur().free_to(cond_r);
                            let vr = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::IndexGet { dst: vr, target: arr_r, key: idx_r, is_hash: false },
                                line,
                            );
                            self.cur().sub.emit(Op::PushList { src: vr }, line);
                            self.cur().free_to(vr);
                            self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                            self.cur().sub.emit(Op::Jump { target: sloop }, line);
                            let after = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(exit_j, after);
                            self.cur().free_to(len_r);
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(stgt as *const Expr as usize, *sigil, name, cr, line);
                            if *sigil == VarSigil::Array {
                                self.cur().sub.emit(Op::ListBufTailToArray { dst: cr, from: 0 }, line);
                            } else {
                                self.cur().sub.emit(Op::ListBufTailToHash { dst: cr, from: 0 }, line);
                            }
                            self.cur().free_to(cr);
                        }
                    } else {
                        let vr = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::IndexGet { dst: vr, target: arr_r, key: idx_r, is_hash: false },
                            line,
                        );
                        self.compile_assign_target(it, vr, line)?;
                        self.cur().free_to(vr);
                        self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
                    }
                }
            }
        }
        self.cur().sub.emit(Op::ClearList, line);
        self.cur().sub.emit(Op::ArrayToList { arr: arr_r }, line);
        self.cur().sub.emit(Op::ClearReg { reg: arr_r }, line);
        self.cur().free_to(mark);
        Ok(())
    }

    fn compile_lvalue_container(
        &mut self,
        expr: &Expr,
        want_hash: bool,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(
                    Op::Deref {
                        dst,
                        src: r,
                        sigil: if want_hash { GlobalSigil::Hash } else { GlobalSigil::Array },
                    },
                    line,
                );
                self.cur().free_to(r);
                Ok(())
            }
            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                self.compile_expr(expr, Context::Scalar, dst)?;
                let skip_viv = self.cur().sub.emit(Op::JumpIfDefined { cond: dst, target: 0 }, line);
                self.cur().sub.emit(Op::ClearList, line);
                if want_hash {
                    self.cur().sub.emit(Op::NewHashRefFromList { dst }, line);
                } else {
                    self.cur().sub.emit(Op::NewArrayRefFromList { dst }, line);
                }
                let res = self.resolve_var_target(VarSigil::Scalar, name);
                self.emit_store_var(res, dst, line);
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip_viv, after);
                Ok(())
            }
            ExprKind::Index {
                target: parent,
                index: pkey,
                is_hash: p_is_hash,
                is_arrow: p_is_arrow,
            } => {
                // Keep `$_[N]` fast via LoadArgElem (preserves LeafMethod detection on `$_[0]->{k}++`).
                if !*p_is_hash && !*p_is_arrow {
                    if let ExprKind::Var { sigil: VarSigil::Array | VarSigil::Scalar, name } = &parent.kind {
                        if name == "_" {
                            return self.compile_expr(expr, Context::Scalar, dst);
                        }
                    }
                }
                let mark = self.cur().next_reg;
                let pr = if *p_is_arrow {
                    let t = self.cur().alloc_reg();
                    self.compile_lvalue_container(parent, *p_is_hash, t, line)?;
                    t
                } else if matches!(&parent.kind, ExprKind::Var { sigil: VarSigil::Glob, .. }) {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(parent, Context::Scalar, t)?;
                    t
                } else if let ExprKind::Var { name, .. } = &parent.kind {
                    let s = if *p_is_hash { VarSigil::Hash } else { VarSigil::Array };
                    if let VarResolution::Local(hr, _) = self.resolve_var_target(s, name) {
                        hr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.emit_load_container(s, name, t, line);
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_lvalue_container(parent, *p_is_hash, t, line)?;
                    t
                };
                if *p_is_hash {
                    if let ExprKind::Str(lit) = &pkey.kind {
                        let sidx = self.cur().sub.add_const_str(lit.clone());
                        self.cur().sub.emit(
                            Op::HashGetConst { dst, target: pr, key_idx: sidx },
                            line,
                        );
                        let skip_viv = self.cur().sub.emit(Op::JumpIfDefined { cond: dst, target: 0 }, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        if want_hash {
                            self.cur().sub.emit(Op::NewHashRefFromList { dst }, line);
                        } else {
                            self.cur().sub.emit(Op::NewArrayRefFromList { dst }, line);
                        }
                        self.cur().sub.emit(
                            Op::HashSetConst { target: pr, key_idx: sidx, val: dst },
                            line,
                        );
                        let after = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(skip_viv, after);
                        self.cur().free_to(mark);
                        return Ok(());
                    }
                }
                let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &pkey.kind {
                    if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                        klr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(pkey, Context::Scalar, t)?;
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(pkey, Context::Scalar, t)?;
                    t
                };
                self.cur().sub.emit(
                    Op::IndexGet { dst, target: pr, key: kr, is_hash: *p_is_hash },
                    line,
                );
                let skip_viv = self.cur().sub.emit(Op::JumpIfDefined { cond: dst, target: 0 }, line);
                self.cur().sub.emit(Op::ClearList, line);
                if want_hash {
                    self.cur().sub.emit(Op::NewHashRefFromList { dst }, line);
                } else {
                    self.cur().sub.emit(Op::NewArrayRefFromList { dst }, line);
                }
                self.cur().sub.emit(
                    Op::IndexSet { target: pr, key: kr, val: dst, is_hash: *p_is_hash },
                    line,
                );
                let after = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip_viv, after);
                self.cur().free_to(mark);
                Ok(())
            }
            _ => self.compile_expr(expr, Context::Scalar, dst),
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_lvalue_return(&mut self, v: &Expr, dst: Reg, line: u32, drain: bool) -> Result<(), String> {
        let lvr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::LoadLvalueCtx { dst: lvr }, line);
        let j_rval = self.cur().sub.emit(Op::JumpIfFalse { cond: lvr, target: 0 }, line);
        self.cur().free_to(lvr);
        // Lvalue caller: return reference to the variable/element so assignment mutates it.
        if let ExprKind::Slice { target, indices, is_hash, is_kv: true } = &v.kind {
            self.compile_kv_slice_lvalue_list(target, indices, *is_hash, line)?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
        } else if is_lvalue_pos(v) {
            let mark = self.cur().next_reg;
            let tr = self.cur().alloc_reg();
            if let ExprKind::Call { args, .. } = &v.kind {
                if let Some(arg0) = args.first() {
                    self.compile_lvalue_cell_to_reg(arg0, tr, line)?;
                } else {
                    self.cur().sub.emit(
                        Op::GetGlobalContainer {
                            dst: tr,
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: SymId::UNDERSCORE,
                        },
                        line,
                    );
                }
            } else {
                self.cur().sub.emit(
                    Op::GetGlobalContainer {
                        dst: tr,
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                    },
                    line,
                );
            }
            let kr = self.cur().alloc_reg();
            let sidx = self.cur().sub.add_const_str("\x00POS".to_owned());
            self.cur().sub.emit(Op::LoadStr { dst: kr, idx: sidx }, line);
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(
                Op::PushLvalueElem {
                    target: tr,
                    key: kr,
                    is_hash: false,
                    for_sub_call: false,
                },
                line,
            );
            let arr_r = self.cur().alloc_reg();
            self.cur().sub.emit(Op::NewArrayFromList { dst: arr_r }, line);
            self.cur().sub.emit(Op::ArrayGetImm { dst, target: arr_r, idx: 0 }, line);
            self.cur().sub.emit(Op::ClearReg { reg: arr_r }, line);
            self.cur().free_to(mark);
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
        } else if self.expr_is_callable_lvalue_lhs(v) {
            self.next_call_is_lvalue = true;
            let res = self.compile_expr(v, Context::Scalar, dst);
            self.next_call_is_lvalue = false;
            res?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
        } else {
            let ref_expr = Expr {
                kind: ExprKind::Unary {
                    op: UnOp::Ref,
                    operand: Box::new(v.clone()),
                },
                line,
            };
            self.compile_expr(&ref_expr, Context::Scalar, dst)?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
        }
        // Rvalue caller: return plain scalar/container value (never a stray SCALAR ref!).
        let pc_rval = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(j_rval, pc_rval);
        if matches!(v.kind, ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }) {
            let wr = self.cur().alloc_reg();
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst: wr,
                    id: BuiltinId::Wantarray as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Scalar,
                },
                line,
            );
            let j_scalar = self.cur().sub.emit(Op::JumpIfFalse { cond: wr, target: 0 }, line);
            self.cur().free_to(wr);
            self.compile_expr(v, Context::List, dst)?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
            let pc_scalar = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(j_scalar, pc_scalar);
            self.compile_expr(v, Context::Scalar, dst)?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
        } else {
            self.compile_expr(v, Context::Scalar, dst)?;
            if drain {
                self.cur().sub.emit(Op::DrainDestroys, line);
            }
            self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_kv_slice_lvalue_list(
        &mut self,
        target: &Expr,
        indices: &Expr,
        is_hash: bool,
        line: u32,
    ) -> Result<(), String> {
        let tr = self.cur().alloc_reg();
        self.compile_slice_target(target, is_hash, false, tr, line)?;
        self.compile_list_args(std::slice::from_ref(indices), line)?;
        let keys_arr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NewArrayFromList { dst: keys_arr }, line);
        self.cur().sub.emit(Op::ClearList, line);
        let idx_r = self.cur().alloc_reg();
        let len_r = self.cur().alloc_reg();
        let one_r = self.cur().alloc_reg();
        let zidx = self.cur().sub.add_const_val(Value::ZERO);
        let oidx = self.cur().sub.add_const_val(Value::ONE);
        self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: zidx }, line);
        self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: oidx }, line);
        self.cur().sub.emit(Op::ArrayLen { dst: len_r, arr: keys_arr }, line);
        let ltop = self.cur().sub.ops.len() as u32;
        let cond_r = self.cur().alloc_reg();
        self.cur().sub.emit(Op::NumLt { dst: cond_r, a: idx_r, b: len_r }, line);
        let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: cond_r, target: 0 }, line);
        self.cur().free_to(cond_r);
        let kr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::IndexGet { dst: kr, target: keys_arr, key: idx_r, is_hash: false }, line);
        self.cur().sub.emit(Op::PushList { src: kr }, line);
        self.cur().sub.emit(
            Op::PushLvalueElem {
                target: tr,
                key: kr,
                is_hash,
                for_sub_call: false,
            },
            line,
        );
        self.cur().free_to(kr);
        self.cur().sub.emit(Op::Add { dst: idx_r, a: idx_r, b: one_r }, line);
        self.cur().sub.emit(Op::Jump { target: ltop }, line);
        let after = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(exit_j, after);
        self.cur().sub.emit(Op::ClearReg { reg: keys_arr }, line);
        self.cur().free_to(tr);
        Ok(())
    }

    fn expr_lvalue_kv_slice_sub(&mut self, expr: &Expr) -> Option<bool> {
        if self.lvalue_kv_slice_subs.is_empty() {
            return None;
        }
        let name = match &expr.kind {
            ExprKind::Bareword(w) => w.as_str(),
            ExprKind::Call { callee, filehandle: None, .. } => match &callee.kind {
                ExprKind::Bareword(w) => w.as_str(),
                _ => return None,
            },
            _ => return None,
        };
        let (pkg, short) = if name.contains("::") {
            self.split_qualified(name)
        } else {
            (self.cur().package, self.interner.intern(name))
        };
        self.lvalue_kv_slice_subs.get(&(pkg, short)).copied()
    }

    fn expr_is_lvalue_sub_call(&mut self, expr: &Expr) -> bool {
        if self.lvalue_subs.is_empty() {
            return false;
        }
        let name_opt = match &expr.kind {
            ExprKind::Bareword(w) => Some(w.as_str()),
            ExprKind::Call { callee, filehandle: None, .. } => match &callee.kind {
                ExprKind::Bareword(w) => Some(w.as_str()),
                _ => None,
            },
            _ => None,
        };
        let Some(name) = name_opt else { return false };
        let (pkg, short) = if name.contains("::") {
            self.split_qualified(name)
        } else {
            (self.cur().package, self.interner.intern(name))
        };
        self.lvalue_subs.contains(&(pkg, short))
    }

    fn expr_is_callable_lvalue_lhs(&mut self, expr: &Expr) -> bool {
        if self.expr_is_lvalue_sub_call(expr) {
            return true;
        }
        match &expr.kind {
            ExprKind::MethodCall { .. }
            | ExprKind::Var { sigil: VarSigil::Code, .. }
            | ExprKind::Deref { sigil: VarSigil::Code, .. } => true,
            ExprKind::Call { callee, filehandle: None, .. } => match &callee.kind {
                ExprKind::Bareword(w) => {
                    if matches!(w.as_str(), "goto" | "last" | "next" | "redo" | "return" | "eval" | "do" | "require") {
                        false
                    } else {
                        BuiltinId::from_name(w).is_none() || self.is_bareword_sub(w)
                    }
                }
                _ => true,
            },
            _ => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn expr_known_non_lvalue_sub_call(&mut self, expr: &Expr) -> Option<(SymId, SymId)> {
        if self.defined_non_lvalue_subs.is_empty() {
            return None;
        }
        let name = match &expr.kind {
            ExprKind::Bareword(w) => w.as_str(),
            ExprKind::Var { sigil: VarSigil::Code, name } => name.as_str(),
            ExprKind::Call { callee, filehandle: None, .. } => match &callee.kind {
                ExprKind::Bareword(w) => w.as_str(),
                ExprKind::Var { sigil: VarSigil::Code, name } => name.as_str(),
                _ => return None,
            },
            _ => return None,
        };
        let (pkg, short) = if name.contains("::") {
            self.split_qualified(name)
        } else {
            (self.cur().package, self.interner.intern(name))
        };
        if self.defined_non_lvalue_subs.contains(&(pkg, short)) && !self.lvalue_subs.contains(&(pkg, short)) {
            Some((pkg, short))
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_refalias_target(&mut self, target: &Expr, src_ref: Reg, line: u32) -> Result<(), String> {
        match &target.kind {
            ExprKind::Decl { kind: DeclKind::Local, target: inner } => {
                if let ExprKind::Var { sigil, name } = &inner.kind {
                    if let Some(top) = self.cur().scope_stack.last_mut() {
                        if !top.has_local_mark {
                            top.has_local_mark = true;
                            self.cur().sub.emit(Op::PushLocalMark, line);
                        }
                    }
                    let res = self.resolve_and_record(inner.as_ref() as *const Expr as usize, *sigil, name, line);
                    if let VarResolution::Global(pkg, sym) = res {
                        self.cur().sub.emit(
                            Op::SaveLocalGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        self.cur().sub.emit(
                            Op::StoreGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg,
                                name: sym,
                                src: src_ref,
                            },
                            line,
                        );
                        return Ok(());
                    }
                }
                let dummy = self.cur().alloc_reg();
                self.compile_decl(DeclKind::Local, inner, dummy, line)?;
                self.cur().free_to(dummy);
                self.compile_refalias_target(inner, src_ref, line)
            }
            ExprKind::Decl { kind, target: inner } => {
                let dummy = self.cur().alloc_reg();
                self.compile_decl(*kind, inner, dummy, line)?;
                self.cur().free_to(dummy);
                self.compile_refalias_target(inner, src_ref, line)
            }
            ExprKind::Var { sigil, name } => {
                let res = self.resolve_and_record(target as *const Expr as usize, *sigil, name, line);
                match res {
                    VarResolution::Global(pkg, sym) => {
                        self.cur().sub.emit(
                            Op::StoreGlobal {
                                sigil: GlobalSigil::Glob,
                                pkg,
                                name: sym,
                                src: src_ref,
                            },
                            line,
                        );
                    }
                    VarResolution::Local(lr, is_cell) => match sigil {
                        VarSigil::Scalar => {
                            let tmp = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::Deref { dst: tmp, src: src_ref, sigil: GlobalSigil::Scalar },
                                line,
                            );
                            if is_cell {
                                self.cur().sub.emit(Op::StoreCell { cell: lr, src: tmp }, line);
                            } else {
                                self.cur().sub.emit(Op::Move { dst: lr, src: tmp }, line);
                            }
                            self.cur().free_to(tmp);
                        }
                        VarSigil::Array => {
                            self.cur().sub.emit(
                                Op::Deref { dst: lr, src: src_ref, sigil: GlobalSigil::Array },
                                line,
                            );
                        }
                        VarSigil::Hash => {
                            self.cur().sub.emit(
                                Op::Deref { dst: lr, src: src_ref, sigil: GlobalSigil::Hash },
                                line,
                            );
                        }
                        _ => {}
                    },
                    VarResolution::Upvalue(idx) => {
                        let tmp = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::Deref { dst: tmp, src: src_ref, sigil: GlobalSigil::Scalar },
                            line,
                        );
                        self.cur().sub.emit(Op::StoreUpval { idx, src: tmp }, line);
                        self.cur().free_to(tmp);
                    }
                    _ => {}
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn compile_assign_target(&mut self, target: &Expr, src: Reg, line: u32) -> Result<(), String> {
        match &target.kind {
            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                let res = self.resolve_and_record(target as *const Expr as usize, VarSigil::Scalar, name, line);
                self.emit_store_var(res, src, line);
            }
            ExprKind::Var { sigil: VarSigil::Glob, name } => {
                let (pkg, sym) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
                self.record_global_mention(target as *const Expr as usize, VarSigil::Glob, pkg, sym, line);
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Glob,
                        pkg,
                        name: sym,
                        src,
                    },
                    line,
                );
            }
            ExprKind::Var { sigil: VarSigil::Code, name } => {
                let (pkg, sym) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
                self.cur().sub.emit(
                    Op::StoreGlobal {
                        sigil: GlobalSigil::Code,
                        pkg,
                        name: sym,
                        src,
                    },
                    line,
                );
            }
            ExprKind::List(items) if !items.is_empty() => {
                self.compile_assign_target(items.last().unwrap(), src, line)?;
            }
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                let c = self.cur().alloc_reg();
                self.compile_expr(cond, Context::Scalar, c)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                self.compile_assign_target(then_expr, src, line)?;
                let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let else_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, else_pc);
                self.compile_assign_target(else_expr, src, line)?;
                let end_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(end_j, end_pc);
            }
            ExprKind::TernaryChain { branches, else_expr } => {
                let mut end_jumps = Vec::with_capacity(branches.len());
                for (cond, then_expr, bline) in branches {
                    let c = self.cur().alloc_reg();
                    self.compile_expr(cond, Context::Scalar, c)?;
                    let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, *bline);
                    self.cur().free_to(c);
                    self.compile_assign_target(then_expr, src, *bline)?;
                    end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, *bline));
                    let next_pc = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(skip, next_pc);
                }
                self.compile_assign_target(else_expr, src, line)?;
                let end_pc = self.cur().sub.ops.len() as u32;
                for ej in end_jumps {
                    self.cur().sub.patch_jump(ej, end_pc);
                }
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos") =>
            {
                let tr = self.cur().alloc_reg();
                if let Some(a0) = args.first() {
                    self.compile_expr(a0, Context::Scalar, tr)?;
                } else {
                    self.emit_load_scalar_var("_", tr, line);
                }
                let out_r = self.cur().alloc_reg();
                self.cur().sub.emit(Op::SetPos { dst: out_r, target: tr, pos_reg: src }, line);
                self.cur().free_to(tr);
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "vec") && args.len() == 3 =>
            {
                let out_r = self.cur().alloc_reg();
                self.compile_vec_assign_value(args, src, out_r, line)?;
                self.cur().free_to(out_r);
            }
            ExprKind::Call { callee, args, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                    && (args.len() == 2 || args.len() == 3) =>
            {
                self.cur().sub.emit(Op::ClearList, line);
                self.emit_lvalue_cell_arg(&args[0], line)?;
                self.compile_list_expr(&args[1])?;
                if args.len() == 3 {
                    self.compile_list_expr(&args[2])?;
                } else {
                    let ur = self.cur().alloc_reg();
                    let max_idx = self.cur().sub.add_const_val(Value::from_i48_unchecked((1i64 << 46) - 1));
                    self.cur().sub.emit(Op::LoadConst { dst: ur, idx: max_idx }, line);
                    self.cur().sub.emit(Op::PushList { src: ur }, line);
                    self.cur().free_to(ur);
                }
                self.cur().sub.emit(Op::PushList { src }, line);
                let out_r = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst: out_r,
                        id: BuiltinId::Substr as u16,
                        fh_reg: u16::MAX,
                        ctx: Context::Scalar,
                    },
                    line,
                );
                self.cur().free_to(out_r);
            }
            ExprKind::Decl { target: inner, .. } => {
                self.compile_assign_target(inner, src, line)?;
            }
            ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
                self.compile_assign_target(lhs, src, line)?;
            }
            ExprKind::Index {
                target: container,
                index,
                is_hash,
                is_arrow,
            } => {
                let mark = self.cur().next_reg;
                let tr = if *is_arrow {
                    let t = self.cur().alloc_reg();
                    self.compile_lvalue_container(container, *is_hash, t, line)?;
                    t
                } else if matches!(&container.kind, ExprKind::Var { sigil: VarSigil::Glob, .. }) {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(container, Context::Scalar, t)?;
                    t
                } else if let ExprKind::Var { name, .. } = &container.kind {
                    let s = if *is_hash {
                        VarSigil::Hash
                    } else {
                        VarSigil::Array
                    };
                    if let VarResolution::Local(hr, _) = self.resolve_var_target(s, name) {
                        hr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.emit_load_container(s, name, t, line);
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_lvalue_container(container, *is_hash, t, line)?;
                    t
                };
                if !*is_hash {
                    if let ExprKind::Int(i) = index.kind {
                        if (0..=65535).contains(&i) {
                            self.cur().sub.emit(
                                Op::ArraySetImm {
                                    target: tr,
                                    idx: i as u16,
                                    val: src,
                                },
                                line,
                            );
                            self.cur().free_to(mark);
                            return Ok(());
                        }
                    }
                }
                if *is_hash {
                    if let ExprKind::Str(lit) = &index.kind {
                        let sidx = self.cur().sub.add_const_str(lit.clone());
                        self.cur().sub.emit(
                            Op::HashSetConst {
                                target: tr,
                                key_idx: sidx,
                                val: src,
                            },
                            line,
                        );
                        self.cur().free_to(mark);
                        return Ok(());
                    }
                }
                let kr = if let ExprKind::Var { sigil: VarSigil::Scalar, name: kname } = &index.kind {
                    if let VarResolution::Local(klr, false) = self.resolve_var_target(VarSigil::Scalar, kname) {
                        klr
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(index, Context::Scalar, t)?;
                        t
                    }
                } else {
                    let t = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, t)?;
                    t
                };
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: tr,
                        key: kr,
                        val: src,
                        is_hash: *is_hash,
                    },
                    line,
                );
                self.cur().free_to(mark);
            }
            ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                // Write through reference
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: r,
                        key: kr,
                        val: src,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(r);
            }
            ExprKind::Deref { sigil: VarSigil::Glob, operand } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                let gr = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::Deref {
                        dst: gr,
                        src: r,
                        sigil: GlobalSigil::Glob,
                    },
                    line,
                );
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: gr,
                        key: kr,
                        val: src,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(r);
            }
            ExprKind::ArrayLastIdx(name) => {
                let arr_r = self.cur().alloc_reg();
                self.emit_load_container_at(target as *const Expr as usize, VarSigil::Array, name, arr_r, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: arr_r,
                        key: u16::MAX,
                        val: src,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(arr_r);
            }
            ExprKind::RefLastIdx(inner) => {
                let r = self.cur().alloc_reg();
                self.compile_expr(inner, Context::Scalar, r)?;
                let arr_r = self.cur().alloc_reg();
                self.cur().sub.emit(
                    Op::Deref {
                        dst: arr_r,
                        src: r,
                        sigil: GlobalSigil::Array,
                    },
                    line,
                );
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: arr_r,
                        key: u16::MAX,
                        val: src,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(r);
            }
            _ if self.expr_is_callable_lvalue_lhs(target) => {
                let lv_r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(target, Context::Scalar, lv_r);
                self.next_call_is_lvalue = false;
                res?;
                let kr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::LoadUndef { dst: kr }, line);
                self.cur().sub.emit(
                    Op::IndexSet {
                        target: lv_r,
                        key: kr,
                        val: src,
                        is_hash: false,
                    },
                    line,
                );
                self.cur().free_to(lv_r);
            }
            _ => {}
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_expr_regex_and_list(&mut self, expr: &Expr, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = expr.line;
        match &expr.kind {
            ExprKind::EvalStr(src_expr) | ExprKind::EvalBytes(src_expr) => {
                let is_bytes = matches!(expr.kind, ExprKind::EvalBytes(_));
                let may_use_match_vars = match &src_expr.kind {
                    ExprKind::Str(s) => {
                        const MATCH_NEEDLES: &str = "$&|$`|$'|$+|$-|@-|@+|$#-|$#+|${|*&|*`|*'|*+|*-|MATCH|English|eval|require|do ";
                        MATCH_NEEDLES.split('|').any(|p| s.contains(p))
                    }
                    _ => true,
                };
                if may_use_match_vars {
                    self.cur().sub.uses_match_vars = true;
                }
                let sr = self.cur().alloc_reg();
                self.compile_expr(src_expr, Context::Scalar, sr)?;
                let mut env_descs: Vec<EvalLocalDesc> = Vec::new();
                let mut seen: FxHashSet<(VarSigil, String)> = FxHashSet::default();
                for loc in self.cur().locals.iter().rev() {
                    if loc.name.is_empty() || loc.name == "_" {
                        continue;
                    }
                    let sig_u8 = match loc.sigil {
                        VarSigil::Scalar if loc.is_cell => 0u8,
                        VarSigil::Array => 1u8,
                        VarSigil::Hash => 2u8,
                        _ => continue,
                    };
                    if seen.insert((loc.sigil, loc.name.clone())) {
                        env_descs.push(EvalLocalDesc {
                            sigil: sig_u8,
                            name: loc.name.clone(),
                            reg_or_upval: loc.reg,
                            is_upval: false,
                            global_alias: None,
                        });
                    }
                }
                let cur_fn_idx = self.stack.len() - 1;
                if cur_fn_idx > 0 {
                    let mut outer_candidates: Vec<(VarSigil, String)> = Vec::new();
                    for p_idx in (0..cur_fn_idx).rev() {
                        for loc in self.stack[p_idx].locals.iter().rev() {
                            if loc.name.is_empty() || loc.name == "_" {
                                continue;
                            }
                            if matches!(loc.sigil, VarSigil::Array | VarSigil::Hash)
                                || (loc.sigil == VarSigil::Scalar && loc.is_cell)
                            {
                                outer_candidates.push((loc.sigil, loc.name.clone()));
                            }
                        }
                    }
                    for (sigil, name) in outer_candidates {
                        if !seen.insert((sigil, name.clone())) {
                            continue;
                        }
                        if let Some(up_idx) = self.resolve_upvalue(cur_fn_idx, sigil, &name) {
                            let sig_u8 = match sigil {
                                VarSigil::Scalar => 0u8,
                                VarSigil::Array => 1u8,
                                _ => 2u8,
                            };
                            env_descs.push(EvalLocalDesc {
                                sigil: sig_u8,
                                name,
                                reg_or_upval: up_idx,
                                is_upval: true,
                                global_alias: None,
                            });
                        }
                    }
                } else {
                    for (pos, (sigil, name)) in self.stack[0].eval_env.clone().into_iter().enumerate() {
                        if seen.insert((sigil, name.clone())) {
                            let sig_u8 = match sigil {
                                VarSigil::Scalar => 0u8,
                                VarSigil::Array => 1u8,
                                _ => 2u8,
                            };
                            env_descs.push(EvalLocalDesc {
                                sigil: sig_u8,
                                name,
                                reg_or_upval: pos as u16,
                                is_upval: true,
                                global_alias: None,
                            });
                        }
                    }
                }
                for ((sigil, name), &(gpkg, gsym)) in &self.phase_lexicals {
                    if seen.insert((*sigil, name.clone())) {
                        let sig_u8 = match sigil {
                            VarSigil::Scalar => 0u8,
                            VarSigil::Array => 1u8,
                            _ => 2u8,
                        };
                        env_descs.push(EvalLocalDesc {
                            sigil: sig_u8,
                            name: name.clone(),
                            reg_or_upval: 0,
                            is_upval: false,
                            global_alias: Some((gpkg, gsym)),
                        });
                    }
                }
                let env_idx = if env_descs.is_empty() {
                    u16::MAX
                } else {
                    let idx = self.cur().sub.eval_envs.len() as u16;
                    self.cur().sub.eval_envs.push(env_descs);
                    idx
                };
                self.cur().sub.emit(Op::EvalString { dst, src: sr, ctx, env_idx, is_bytes }, line);
                self.cur().free_to(sr);
            }
            ExprKind::Require(spec) => {
                let mut is_bareword = u8::from(matches!(spec.kind, ExprKind::Bareword(_)));
                let sr = self.cur().alloc_reg();
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let has_req_override = self
                    .known_bareword_subs
                    .get(&cg_pkg)
                    .is_some_and(|s| s.contains("require"));
                if is_bareword != 0 && has_req_override {
                    if let ExprKind::Bareword(mod_name) = &spec.kind {
                        let pm_path = format!("{}.pm", mod_name.replace("::", "/"));
                        let sidx = self.cur().sub.add_const_str(pm_path);
                        self.cur().sub.emit(Op::LoadStr { dst: sr, idx: sidx }, line);
                        is_bareword = 0;
                    }
                } else {
                    let prev_ab = self.allow_bareword_expr;
                    if is_bareword != 0 {
                        self.allow_bareword_expr = true;
                    }
                    let res = self.compile_expr(spec, Context::Scalar, sr);
                    self.allow_bareword_expr = prev_ab;
                    res?;
                }
                self.cur().sub.emit(
                    Op::RequireModule {
                        dst,
                        spec_reg: sr,
                        is_bareword,
                    },
                    line,
                );
                self.cur().free_to(sr);
            }
            ExprKind::Match {
                target,
                regex,
                negated,
            } => {
                // Compile-time literal `/(?{ ... })/` code block (never allowed in MatchRegexDyn!).
                // Strictly require `interp_parts.is_none()` and a single balanced `(?{...})` wrapper,
                // and always evaluate `target` first so side effects are preserved.
                if regex.interp_parts.is_none() {
                    if let Some(code) = crate::parser::extract_pure_code_eval(&regex.pattern) {
                        if let Some(t) = target {
                            let tr = self.cur().alloc_reg();
                            self.compile_expr(t, Context::Scalar, tr)?;
                            self.cur().free_to(tr);
                        }
                        let prog = crate::parser::Parser::parse_source(code)?;
                        let tmp = self.cur().alloc_reg();
                        self.compile_block_stmts(&prog.stmts, Context::Void, tmp, false)?;
                        self.cur().free_to(tmp);
                        if *negated {
                            let sidx = self.cur().sub.add_const_str(String::new());
                            self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
                        } else {
                            let idx = self.cur().sub.add_const_val(Value::ONE);
                            self.cur().sub.emit(Op::LoadConst { dst, idx }, line);
                        }
                        return Ok(());
                    }
                }
                let prefix_code_opt: Option<(String, &str)> =
                    if let Some((prefix, code)) = crate::parser::extract_prefix_code_eval(&regex.pattern) {
                        Some((prefix.to_owned(), code))
                    } else if regex.pattern.starts_with("(?p:") && regex.pattern.ends_with(')') {
                        let inner = &regex.pattern[4..regex.pattern.len() - 1];
                        crate::parser::extract_prefix_code_eval(inner)
                            .map(|(p, c)| (format!("(?p:{})", p), c))
                    } else {
                        None
                    };
                if let Some((pat_str, code)) = prefix_code_opt {
                    let tr = self.cur().alloc_reg();
                    if let Some(t) = target {
                        self.compile_expr(t, Context::Scalar, tr)?;
                    } else {
                        self.emit_load_scalar_var("_", tr, line);
                    }
                    if regex.flags.contains('g') && ctx == Context::List {
                        // List-context `/g` with `(?{...})`: step one match at a time, collecting captures (or `$&`) and running `code` on each match.
                        let num_caps = count_regex_capture_groups(&pat_str);
                        if num_caps == 0 {
                            self.cur().sub.uses_match_vars = true;
                        }
                        let acc = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArray { dst: acc }, line);
                        let mres = self.cur().alloc_reg();
                        let loop_pc = self.cur().sub.ops.len() as u32;
                        if let Some(parts) = &regex.interp_parts {
                            let pr = self.cur().alloc_reg();
                            self.compile_interp_str(parts, pr, line)?;
                            let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                            self.cur().sub.emit(
                                Op::MatchRegexDyn {
                                    dst: mres,
                                    target: tr,
                                    pat_reg: pr,
                                    flags_str: fidx,
                                    negated: false,
                                    ctx: Context::Scalar,
                                },
                                line,
                            );
                            self.cur().free_to(pr);
                        } else {
                            let rx_idx = self.cur().sub.add_regex_spec(pat_str, regex.flags.clone());
                            self.cur().sub.emit(
                                Op::MatchRegex {
                                    dst: mres,
                                    target: tr,
                                    rx_idx,
                                    negated: false,
                                    ctx: Context::Scalar,
                                },
                                line,
                            );
                        }
                        let done_j = self.cur().sub.emit(Op::JumpIfFalse { cond: mres, target: 0 }, line);
                        let cap_r = self.cur().alloc_reg();
                        if num_caps == 0 {
                            self.cur().sub.emit(
                                Op::LoadGlobal {
                                    dst: cap_r,
                                    sigil: GlobalSigil::Scalar,
                                    pkg: SymId::MAIN,
                                    name: SymId::AMP,
                                },
                                line,
                            );
                            self.cur().sub.emit(Op::ArrayPush { arr: acc, val: cap_r }, line);
                        } else {
                            for ci in 1..=num_caps {
                                self.cur().sub.emit(Op::LoadCapture { dst: cap_r, idx: ci as u16 }, line);
                                self.cur().sub.emit(Op::ArrayPush { arr: acc, val: cap_r }, line);
                            }
                        }
                        self.cur().free_to(cap_r);
                        let prog = crate::parser::Parser::parse_source(code)?;
                        let tmp = self.cur().alloc_reg();
                        self.compile_block_stmts(&prog.stmts, Context::Void, tmp, false)?;
                        self.cur().free_to(tmp);
                        self.cur().sub.emit(Op::Jump { target: loop_pc }, line);
                        let end_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(done_j, end_pc);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: acc }, line);
                        self.cur().sub.emit(Op::ArrayLen { dst, arr: acc }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: acc }, line);
                        if *negated {
                            self.cur().sub.emit(Op::Not { dst, src: dst }, line);
                        }
                        self.cur().free_to(tr);
                        return Ok(());
                    }
                    if let Some(parts) = &regex.interp_parts {
                        let pr = self.cur().alloc_reg();
                        self.compile_interp_str(parts, pr, line)?;
                        let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                        self.cur().sub.emit(
                            Op::MatchRegexDyn {
                                dst,
                                target: tr,
                                pat_reg: pr,
                                flags_str: fidx,
                                negated: false,
                                ctx,
                            },
                            line,
                        );
                        self.cur().free_to(pr);
                    } else {
                        let rx_idx = self.cur().sub.add_regex_spec(pat_str, regex.flags.clone());
                        self.cur().sub.emit(
                            Op::MatchRegex {
                                dst,
                                target: tr,
                                rx_idx,
                                negated: false,
                                ctx,
                            },
                            line,
                        );
                    }
                    let skip_j = self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line);
                    let saved_list = if ctx == Context::List {
                        let sr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: sr }, line);
                        Some(sr)
                    } else {
                        None
                    };
                    let prog = crate::parser::Parser::parse_source(code)?;
                    let tmp = self.cur().alloc_reg();
                    self.compile_block_stmts(&prog.stmts, Context::Void, tmp, false)?;
                    self.cur().free_to(tmp);
                    if let Some(sr) = saved_list {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: sr }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: sr }, line);
                        self.cur().free_to(sr);
                    }
                    let after = self.cur().sub.ops.len() as u32;
                    self.cur().sub.patch_jump(skip_j, after);
                    if *negated {
                        self.cur().sub.emit(Op::Not { dst, src: dst }, line);
                    }
                    self.cur().free_to(tr);
                    return Ok(());
                }
                if let Some(branches) = crate::parser::extract_alt_code_eval(&regex.pattern) {
                    // Unified alternation with trailing `(?{...})` using synthetic end-of-branch
                    // marker captures `()` + `Op::MatchAltMarker`:
                    // - Preserves full lookaround/anchor context (matches against the original target, never `$&`)
                    // - Preserves cross-branch backreferences by shifting `\k` / `\g{k}` past earlier markers
                    // - Steps `/g` one match at a time in both scalar and list contexts so every match runs its branch code!
                    let branch_caps: Vec<usize> = branches
                        .iter()
                        .map(|(p, _)| count_regex_capture_groups(p))
                        .collect();
                    let mut cum_user_end: Vec<usize> = Vec::with_capacity(branches.len());
                    let mut total_user_caps = 0usize;
                    for &c in &branch_caps {
                        total_user_caps += c;
                        cum_user_end.push(total_user_caps);
                    }
                    let total_with_markers = total_user_caps + branches.len();
                    if total_with_markers <= 64 {
                        self.cur().sub.uses_match_vars = true;
                        let mut marker_mask: u64 = 0;
                        let mut cur_cap_idx = 0usize;
                        let mut wrapped_branches: Vec<String> = Vec::with_capacity(branches.len());
                        for (bi, (bpat, _)) in branches.iter().enumerate() {
                            let shifted = shift_alt_branch_backrefs(bpat, &cum_user_end);
                            wrapped_branches.push(format!("(?:{})()", shifted));
                            let marker_cap = cur_cap_idx + branch_caps[bi];
                            marker_mask |= 1u64 << marker_cap;
                            cur_cap_idx += branch_caps[bi] + 1;
                        }
                        let combined = wrapped_branches.join("|");
                        let tr = self.cur().alloc_reg();
                        if let Some(t) = target {
                            self.compile_expr(t, Context::Scalar, tr)?;
                        } else {
                            self.emit_load_scalar_var("_", tr, line);
                        }
                        let is_global = regex.flags.contains('g');
                        if is_global && ctx == Context::List {
                            // Step `/g` one match at a time in list context, collecting user captures
                            // (or `$&` if 0 user captures) and running the winning branch code on every match!
                            let acc_r = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::NewArray { dst: acc_r }, line);
                            let m_r = self.cur().alloc_reg();
                            let br_r = self.cur().alloc_reg();
                            let loop_start = self.cur().sub.ops.len() as u32;
                            if regex.interp_parts.is_some() {
                                let raw = crate::lexer::tokenize_interp_regex(&combined);
                                let cparts = crate::parser::convert_raw_interp_regex(raw)?;
                                let pr = self.cur().alloc_reg();
                                self.compile_interp_str(&cparts, pr, line)?;
                                let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                                self.cur().sub.emit(
                                    Op::MatchRegexDyn {
                                        dst: m_r,
                                        target: tr,
                                        pat_reg: pr,
                                        flags_str: fidx,
                                        negated: false,
                                        ctx: Context::Scalar,
                                    },
                                    line,
                                );
                                self.cur().free_to(pr);
                            } else {
                                let rx_idx = self.cur().sub.add_regex_spec(combined, regex.flags.clone());
                                self.cur().sub.emit(
                                    Op::MatchRegex {
                                        dst: m_r,
                                        target: tr,
                                        rx_idx,
                                        negated: false,
                                        ctx: Context::Scalar,
                                    },
                                    line,
                                );
                            }
                            let done_loop_j = self.cur().sub.emit(Op::JumpIfFalse { cond: m_r, target: 0 }, line);
                            self.cur().sub.emit(
                                Op::MatchAltMarker { dst_branch: br_r, mask: marker_mask },
                                line,
                            );
                            if total_user_caps > 0 {
                                let cap_r = self.cur().alloc_reg();
                                for ci in 1..=total_user_caps {
                                    self.cur().sub.emit(
                                        Op::LoadCapture { dst: cap_r, idx: ci as u16 },
                                        line,
                                    );
                                    self.cur().sub.emit(
                                        Op::ArrayPush { arr: acc_r, val: cap_r },
                                        line,
                                    );
                                }
                                self.cur().free_to(cap_r);
                            } else {
                                let amp_r = self.cur().alloc_reg();
                                self.cur().sub.emit(
                                    Op::LoadGlobal {
                                        dst: amp_r,
                                        sigil: GlobalSigil::Scalar,
                                        pkg: SymId::MAIN,
                                        name: SymId::AMP,
                                    },
                                    line,
                                );
                                self.cur().sub.emit(
                                    Op::ArrayPush { arr: acc_r, val: amp_r },
                                    line,
                                );
                                self.cur().free_to(amp_r);
                            }
                            let mut end_br_jumps: Vec<usize> = Vec::new();
                            let cmp_r = self.cur().alloc_reg();
                            let idx_r = self.cur().alloc_reg();
                            for (bi, (_, bcode)) in branches.into_iter().enumerate() {
                                if let Some(ref code) = bcode {
                                    let idx_c = self.cur().sub.add_const_val(Value::from_i48_unchecked(bi as i64));
                                    self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: idx_c }, line);
                                    self.cur().sub.emit(Op::NumEq { dst: cmp_r, a: br_r, b: idx_r }, line);
                                    let skip_b = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
                                    let prog = crate::parser::Parser::parse_source(code)?;
                                    let tmp = self.cur().alloc_reg();
                                    self.compile_block_stmts(&prog.stmts, Context::Void, tmp, false)?;
                                    self.cur().free_to(tmp);
                                    end_br_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, line));
                                    let next_pc = self.cur().sub.ops.len() as u32;
                                    self.cur().sub.patch_jump(skip_b, next_pc);
                                }
                            }
                            let end_br_pc = self.cur().sub.ops.len() as u32;
                            for j in end_br_jumps {
                                self.cur().sub.patch_jump(j, end_br_pc);
                            }
                            self.cur().sub.emit(Op::Jump { target: loop_start }, line);
                            let done_loop_pc = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(done_loop_j, done_loop_pc);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: acc_r }, line);
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: acc_r }, line);
                            self.cur().sub.emit(Op::ClearReg { reg: acc_r }, line);
                            if *negated {
                                self.cur().sub.emit(Op::Not { dst, src: dst }, line);
                            }
                            self.cur().free_to(tr);
                            return Ok(());
                        }
                        if regex.interp_parts.is_some() {
                            let raw = crate::lexer::tokenize_interp_regex(&combined);
                            let cparts = crate::parser::convert_raw_interp_regex(raw)?;
                            let pr = self.cur().alloc_reg();
                            self.compile_interp_str(&cparts, pr, line)?;
                            let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                            self.cur().sub.emit(
                                Op::MatchRegexDyn {
                                    dst,
                                    target: tr,
                                    pat_reg: pr,
                                    flags_str: fidx,
                                    negated: false,
                                    ctx: Context::Scalar,
                                },
                                line,
                            );
                            self.cur().free_to(pr);
                        } else {
                            let rx_idx = self.cur().sub.add_regex_spec(combined, regex.flags.clone());
                            self.cur().sub.emit(
                                Op::MatchRegex {
                                    dst,
                                    target: tr,
                                    rx_idx,
                                    negated: false,
                                    ctx: Context::Scalar,
                                },
                                line,
                            );
                        }
                        let skip_all_j = self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line);
                        let br_r = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::MatchAltMarker { dst_branch: br_r, mask: marker_mask },
                            line,
                        );
                        let saved_list = if ctx == Context::List {
                            let sr = self.cur().alloc_reg();
                            self.cur().sub.emit(Op::NewArray { dst: sr }, line);
                            if total_user_caps > 0 {
                                let cap_r = self.cur().alloc_reg();
                                for ci in 1..=total_user_caps {
                                    self.cur().sub.emit(Op::LoadCapture { dst: cap_r, idx: ci as u16 }, line);
                                    self.cur().sub.emit(Op::ArrayPush { arr: sr, val: cap_r }, line);
                                }
                                self.cur().free_to(cap_r);
                            } else {
                                let one_r = self.cur().alloc_reg();
                                let one_c = self.cur().sub.add_const_val(Value::ONE);
                                self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: one_c }, line);
                                self.cur().sub.emit(Op::ArrayPush { arr: sr, val: one_r }, line);
                                self.cur().free_to(one_r);
                            }
                            Some(sr)
                        } else {
                            None
                        };
                        let cmp_r = self.cur().alloc_reg();
                        let idx_r = self.cur().alloc_reg();
                        let mut done_jumps: Vec<usize> = Vec::new();
                        for (bi, (_, bcode)) in branches.into_iter().enumerate() {
                            if let Some(ref code) = bcode {
                                let idx_c = self.cur().sub.add_const_val(Value::from_i48_unchecked(bi as i64));
                                self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: idx_c }, line);
                                self.cur().sub.emit(Op::NumEq { dst: cmp_r, a: br_r, b: idx_r }, line);
                                let skip_b = self.cur().sub.emit(Op::JumpIfFalse { cond: cmp_r, target: 0 }, line);
                                let prog = crate::parser::Parser::parse_source(code)?;
                                let tmp = self.cur().alloc_reg();
                                self.compile_block_stmts(&prog.stmts, Context::Void, tmp, false)?;
                                self.cur().free_to(tmp);
                                done_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, line));
                                let next_pc = self.cur().sub.ops.len() as u32;
                                self.cur().sub.patch_jump(skip_b, next_pc);
                            }
                        }
                        let done_branch_pc = self.cur().sub.ops.len() as u32;
                        for j in done_jumps {
                            self.cur().sub.patch_jump(j, done_branch_pc);
                        }
                        if let Some(sr) = saved_list {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::ArrayToList { arr: sr }, line);
                            self.cur().sub.emit(Op::ClearReg { reg: sr }, line);
                        }
                        let after_pc = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(skip_all_j, after_pc);
                        if *negated {
                            self.cur().sub.emit(Op::Not { dst, src: dst }, line);
                        }
                        self.cur().free_to(tr);
                        return Ok(());
                    }
                }
                if let Some(parts) = &regex.interp_parts {
                    let pr = self.cur().alloc_reg();
                    self.compile_interp_str(parts, pr, line)?;
                    let tr = self.cur().alloc_reg();
                    if let Some(t) = target {
                        self.compile_expr(t, Context::Scalar, tr)?;
                    } else {
                        self.emit_load_scalar_var("_", tr, line);
                    }
                    let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                    self.cur().sub.emit(
                        Op::MatchRegexDyn {
                            dst,
                            target: tr,
                            pat_reg: pr,
                            flags_str: fidx,
                            negated: *negated,
                            ctx,
                        },
                        line,
                    );
                    self.cur().free_to(pr);
                } else {
                    let ridx = self.cur().sub.add_regex_spec(regex.pattern.clone(), regex.flags.clone());
                    let direct_local = match target.as_deref().map(|e| &e.kind) {
                        Some(ExprKind::Var { sigil: VarSigil::Scalar, name })
                            if !self.has_tie || !self.tied_scalar_vars.contains(name) =>
                        {
                            match self.resolve_var_target(VarSigil::Scalar, name) {
                                VarResolution::Local(lr, false) => Some(lr),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    if let Some(lr) = direct_local {
                        self.cur().sub.emit(
                            Op::MatchRegex {
                                dst,
                                target: lr,
                                rx_idx: ridx,
                                negated: *negated,
                                ctx,
                            },
                            line,
                        );
                    } else {
                        let tr = self.cur().alloc_reg();
                        if let Some(t) = target {
                            self.compile_expr(t, Context::Scalar, tr)?;
                        } else {
                            self.emit_load_scalar_var("_", tr, line);
                        }
                        self.cur().sub.emit(
                            Op::MatchRegex {
                                dst,
                                target: tr,
                                rx_idx: ridx,
                                negated: *negated,
                                ctx,
                            },
                            line,
                        );
                        self.cur().free_to(tr);
                    }
                }
            }
            ExprKind::Qr(regex) => {
                if let Some(parts) = &regex.interp_parts {
                    let pr = self.cur().alloc_reg();
                    if parts.len() == 1 {
                        if let InterpPart::Expr(single) = &parts[0] {
                            self.compile_expr(single, Context::Scalar, pr)?;
                        } else {
                            self.compile_interp_str(parts, pr, line)?;
                        }
                    } else {
                        self.compile_interp_str(parts, pr, line)?;
                    }
                    let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                    self.cur().sub.emit(
                        Op::MakeQrDyn {
                            dst,
                            pat_reg: pr,
                            flags_str: fidx,
                        },
                        line,
                    );
                    self.cur().free_to(pr);
                } else {
                    let ridx = self.cur().sub.add_regex_spec(regex.pattern.clone(), regex.flags.clone());
                    self.cur().sub.emit(Op::MakeQr { dst, rx_idx: ridx }, line);
                }
            }
            ExprKind::Subst {
                target,
                subst,
                negated,
            } => {
                let non_destructive = subst.flags.contains('r');
                let tr = self.cur().alloc_reg();
                if let Some(t) = target {
                    self.compile_expr(t, Context::Scalar, tr)?;
                } else {
                    self.emit_load_scalar_var("_", tr, line);
                }
                let out_reg = self.cur().alloc_reg();

                let is_empty_eval = matches!(
                    subst.replace_eval.as_ref().map(|e| &e.kind),
                    Some(ExprKind::Str(s)) if s.is_empty()
                );
                let synthesized_interp_eval = if subst.replace_eval.is_none() {
                    subst.replace_interp.as_ref().and_then(|rparts| {
                        let needs_per_match_eval = rparts.iter().any(|p| match p {
                            InterpPart::Expr(e) => {
                                let is_simple_cap = matches!(
                                    &e.kind,
                                    ExprKind::Var { sigil: VarSigil::Scalar, name }
                                        if (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit())) || name == "&"
                                );
                                !is_simple_cap && expr_refs_regex_capture(e)
                            }
                            _ => false,
                        });
                        if needs_per_match_eval {
                            Some(Expr {
                                kind: ExprKind::InterpStr(rparts.clone()),
                                line,
                            })
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                let effective_eval = subst
                    .replace_eval
                    .as_ref()
                    .filter(|_| !is_empty_eval)
                    .or(synthesized_interp_eval.as_ref());
                if let Some(eval_expr) = effective_eval {
                    // Compile replacement expression as a tiny helper sub that reads $1..$N!
                    // For /ee (eval_depth >= 2), wrap the result in (eval_depth - 1) EvalStr passes.
                    let pkg = self.cur().package;
                    let mut wrapped = eval_expr.clone();
                    for _ in 1..subst.eval_depth {
                        wrapped = Expr {
                            kind: ExprKind::EvalStr(Box::new(wrapped)),
                            line,
                        };
                    }
                    let eval_stmts = vec![Stmt {
                        kind: StmtKind::Expr(wrapped),
                        line,
                    }];
                    let fid = self.compile_sub_body(SymId::EMPTY, pkg, &eval_stmts, true)?;
                    let pidx = self.cur().sub.sub_protos.len() as u16;
                    self.cur().sub.sub_protos.push(fid);
                    if let Some(pparts) = &subst.pattern_interp {
                        let pr = self.cur().alloc_reg();
                        self.compile_interp_str(pparts, pr, line)?;
                        let fidx = self.cur().sub.add_const_str(subst.flags.clone());
                        self.cur().sub.emit(
                            Op::SubstRegexDynEval {
                                dst,
                                target_out: out_reg,
                                target: tr,
                                pat_reg: pr,
                                flags_str: fidx,
                                eval_sub_idx: pidx,
                                negated: *negated,
                                non_destructive,
                            },
                            line,
                        );
                        self.cur().free_to(pr);
                    } else {
                        let ridx = self.cur().sub.add_regex_spec(subst.pattern.clone(), subst.flags.clone());
                        self.cur().sub.emit(
                            Op::SubstRegexEval {
                                dst,
                                target_out: out_reg,
                                target: tr,
                                rx_idx: ridx,
                                eval_sub_idx: pidx,
                                negated: *negated,
                                non_destructive,
                            },
                            line,
                        );
                    }
                } else {
                    let repl = self.cur().alloc_reg();
                    if let Some(rparts) = &subst.replace_interp {
                        self.compile_subst_repl(rparts, repl, line)?;
                    } else {
                        let sidx = self.cur().sub.add_const_str(subst.replace.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: repl, idx: sidx }, line);
                    }
                    if let Some(pparts) = &subst.pattern_interp {
                        let pr = self.cur().alloc_reg();
                        self.compile_interp_str(pparts, pr, line)?;
                        let fidx = self.cur().sub.add_const_str(subst.flags.clone());
                        self.cur().sub.emit(
                            Op::SubstRegexDyn {
                                dst,
                                target_out: out_reg,
                                target: tr,
                                pat_reg: pr,
                                flags_str: fidx,
                                repl_reg: repl,
                                negated: *negated,
                                non_destructive,
                            },
                            line,
                        );
                    } else {
                        let ridx = self.cur().sub.add_regex_spec(subst.pattern.clone(), subst.flags.clone());
                        self.cur().sub.emit(
                            Op::SubstRegex {
                                dst,
                                target_out: out_reg,
                                target: tr,
                                rx_idx: ridx,
                                repl_reg: repl,
                                negated: *negated,
                                non_destructive,
                            },
                            line,
                        );
                    }
                }

                if !non_destructive {
                    if let Some(t) = target {
                        self.compile_assign_target(t, out_reg, line)?;
                    } else {
                        let res = self.resolve_var_target(VarSigil::Scalar, "_");
                        self.emit_store_var(res, out_reg, line);
                    }
                }
                self.cur().free_to(tr);
            }
            ExprKind::Translit {
                target,
                translit,
                negated,
            } => {
                let non_destructive = translit.flags.contains('r');
                let tr = self.cur().alloc_reg();
                if let Some(t) = target {
                    self.compile_expr(t, Context::Scalar, tr)?;
                } else {
                    self.emit_load_scalar_var("_", tr, line);
                }
                let out_reg = self.cur().alloc_reg();
                let sidx = self.cur().sub.add_const_str(translit.search.clone());
                let ridx = self.cur().sub.add_const_str(translit.replace.clone());
                let fidx = self.cur().sub.add_const_str(translit.flags.clone());
                self.cur().sub.emit(
                    Op::Translit {
                        dst,
                        target_out: out_reg,
                        target: tr,
                        search_str: sidx,
                        replace_str: ridx,
                        flags_str: fidx,
                        negated: *negated,
                        non_destructive,
                    },
                    line,
                );
                if !non_destructive {
                    if let Some(t) = target {
                        self.compile_assign_target(t, out_reg, line)?;
                    } else {
                        let res = self.resolve_var_target(VarSigil::Scalar, "_");
                        self.emit_store_var(res, out_reg, line);
                    }
                }
                self.cur().free_to(tr);
            }
            ExprKind::Readline(fh) => {
                let cur_pkg = self.cur().package;
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let rl_pkg = if self.known_bareword_subs.get(&cur_pkg).is_some_and(|s| s.contains("readline")) {
                    Some(cur_pkg)
                } else if self.known_bareword_subs.get(&cg_pkg).is_some_and(|s| s.contains("readline")) {
                    Some(cg_pkg)
                } else {
                    None
                };
                if let Some(opkg) = rl_pkg {
                    let sym = self.interner.intern("readline");
                    if let Some(proto) = self.sub_protos.get(&(opkg, sym)).cloned() {
                        if proto.is_empty() && fh.is_some() {
                            let fq = format!("{}::readline", self.interner.resolve(opkg));
                            return Err(format!(
                                "Too many arguments for {} at {} line {}.\n",
                                fq,
                                self.interner.resolve(self.file),
                                line
                            ));
                        }
                    }
                    self.cur().sub.emit(Op::ClearList, line);
                    if let Some(fh_expr) = fh {
                        if !matches!(&fh_expr.kind, ExprKind::Str(s) if s == "\x00DOUBLE_DIAMOND") {
                            let fr = self.cur().alloc_reg();
                            if let ExprKind::Bareword(w) = &fh_expr.kind {
                                let (gpkg, gsym) = if w.contains("::") {
                                    self.split_qualified(w)
                                } else {
                                    (cur_pkg, self.interner.intern(w))
                                };
                                self.cur().sub.emit(
                                    Op::LoadGlobal { dst: fr, sigil: GlobalSigil::Glob, pkg: gpkg, name: gsym },
                                    line,
                                );
                            } else {
                                self.compile_expr(fh_expr, Context::Scalar, fr)?;
                            }
                            self.cur().sub.emit(Op::PushList { src: fr }, line);
                            self.cur().free_to(fr);
                        }
                    }
                    self.cur().sub.emit(Op::CallNamed { dst, name: sym, pkg: opkg, ctx }, line);
                } else if let Some(fh_expr) = fh {
                    if matches!(&fh_expr.kind, ExprKind::Str(s) if s == "\x00DOUBLE_DIAMOND") {
                        self.cur().sub.emit(
                            Op::Readline {
                                dst,
                                fh_reg: u16::MAX - 1,
                                ctx,
                            },
                            line,
                        );
                    } else {
                        self.record_bareword_glob_mention(fh_expr, line);
                        let fr = self.cur().alloc_reg();
                        self.compile_expr(fh_expr, Context::Scalar, fr)?;
                        self.cur().sub.emit(Op::Readline { dst, fh_reg: fr, ctx }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: fr }, line);
                        self.cur().free_to(fr);
                    }
                } else {
                    self.cur().sub.emit(
                        Op::Readline {
                            dst,
                            fh_reg: u16::MAX,
                            ctx,
                        },
                        line,
                    );
                }
            }
            ExprKind::GlobLit(pat) => {
                let pidx = self.cur().sub.add_const_str(pat.clone());
                self.cur().sub.emit(Op::Glob { dst, pat_str: pidx, ctx }, line);
            }
            ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
                let is_map = matches!(expr.kind, ExprKind::Map { .. });
                self.compile_map_grep(is_map, block_or_expr, list, ctx, dst, line)?;
            }
            ExprKind::Sort { cmp, list } => {
                self.compile_list_args(list, line)?;
                match cmp {
                    None => {
                        self.cur().sub.emit(
                            Op::SortList {
                                cmp_reg: u16::MAX,
                                dst,
                                ctx,
                            },
                            line,
                        );
                    }
                    Some(SortCmp::Block(stmts)) => {
                        let pkg = self.cur().package;
                        let sort_sym = self.interner.intern("__sort__");
                        let fid = self.compile_sub_body(sort_sym, pkg, stmts, true)?;
                        let pidx = self.cur().sub.sub_protos.len() as u16;
                        self.cur().sub.sub_protos.push(fid);
                        let cr = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::MakeClosure { dst: cr, proto_idx: pidx }, line);
                        self.cur().sub.emit(Op::SortList { cmp_reg: cr, dst, ctx }, line);
                        self.cur().free_to(cr);
                    }
                    Some(SortCmp::Name(name)) => {
                        let (pkg, sym) = if name.contains("::") {
                            self.split_qualified(name)
                        } else {
                            (self.cur().package, self.interner.intern(name))
                        };
                        let cr = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::LoadGlobal {
                                dst: cr,
                                sigil: GlobalSigil::Code,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::SortList { cmp_reg: cr, dst, ctx }, line);
                        self.cur().free_to(cr);
                    }
                    Some(SortCmp::Var(name)) => {
                        let cr = self.cur().alloc_reg();
                        self.emit_load_scalar_var(name, cr, line);
                        self.cur().sub.emit(Op::SortList { cmp_reg: cr, dst, ctx }, line);
                        self.cur().free_to(cr);
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn compile_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        filehandle: Option<&Expr>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        if filehandle.is_none() {
            if let ExprKind::Bareword(name) = &callee.kind {
                let cur_pkg = self.cur().package;
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let overridden = self.known_bareword_subs.get(&cur_pkg).is_some_and(|s| s.contains(name))
                    || self.known_bareword_subs.get(&cg_pkg).is_some_and(|s| s.contains(name));
                let fast_bid = if overridden {
                    None
                } else {
                    match name.as_str() {
                        "print" if !args.is_empty() => Some(BuiltinId::Print),
                        "say" if !args.is_empty() => Some(BuiltinId::Say),
                        "bless" if args.len() == 2 && !matches!(args[1].kind, ExprKind::Str(_)) => Some(BuiltinId::Bless),
                        _ => None,
                    }
                };
                if let Some(bid) = fast_bid {
                    self.next_call_is_lvalue = false;
                    self.compile_list_args(args, line)?;
                    self.cur().sub.emit(
                        Op::CallBuiltin {
                            dst,
                            id: bid as u16,
                            fh_reg: u16::MAX,
                            ctx,
                        },
                        line,
                    );
                    return Ok(());
                }
            }
        }
        self.compile_call_rest(callee, args, filehandle, ctx, dst, line)
    }

    #[cold]
    #[inline(never)]
    fn compile_call_rest(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        filehandle: Option<&Expr>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let lv_call = std::mem::take(&mut self.next_call_is_lvalue);
        if let ExprKind::Bareword(name) = &callee.kind {
            if name == "goto" && args.len() == 1 && filehandle.is_none() {
                if let ExprKind::Bareword(label) = &args[0].kind {
                    let from_depth = self.cur().scope_depth;
                    if let Some(&target) = self.cur().labels.get(label) {
                        let target_depth = self.cur().label_depths.get(label).copied().unwrap_or(0);
                        if target_depth > from_depth {
                            let r = self.cur().alloc_reg();
                            let msg_idx = self.cur().sub.add_const_str(
                                "Use of \"goto\" to jump into a construct is deprecated".to_owned(),
                            );
                            self.cur().sub.emit(Op::LoadStr { dst: r, idx: msg_idx }, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: r }, line);
                            self.cur().sub.emit(
                                Op::CallBuiltin {
                                    dst: r,
                                    id: BuiltinId::Warn as u16,
                                    fh_reg: u16::MAX,
                                    ctx: Context::Void,
                                },
                                line,
                            );
                            self.cur().free_to(r);
                        }
                        self.cur().sub.emit(Op::Jump { target }, line);
                    } else {
                        let lsym = self.interner.intern(label);
                        let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                        self.cur().goto_patches.push((label.clone(), lsym, j, from_depth, line));
                    }
                    return Ok(());
                } else {
                    let lbl_r = self.cur().alloc_reg();
                    self.compile_expr(&args[0], Context::Scalar, lbl_r)?;
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().computed_gotos.push((lbl_r, j, line));
                    return Ok(());
                }
            }
            // Special handling for `exists $h{k}` / `exists &sub` / `delete $h{k}` / `delete @h{...}` / `delete %h{...}`!
            if (name == "exists" || name == "delete") && args.len() == 1 {
                let mut target_arg = &args[0];
                while let ExprKind::Unary { op: UnOp::Pos, operand } = &target_arg.kind {
                    target_arg = operand;
                }
                if name == "exists" {
                    match &target_arg.kind {
                        ExprKind::Var { sigil: VarSigil::Code, name: sub_name } => {
                            let (pkg, sym) = if sub_name.contains("::") {
                                self.split_qualified(sub_name)
                            } else {
                                (self.cur().package, self.interner.intern(sub_name))
                            };
                            let sr = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::LoadGlobal { dst: sr, sigil: GlobalSigil::Code, pkg, name: sym },
                                line,
                            );
                            self.cur().sub.emit(Op::SubExists { dst, src: sr }, line);
                            self.cur().free_to(sr);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Deref { sigil: VarSigil::Code, operand } => {
                            let sr = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, sr)?;
                            self.cur().sub.emit(
                                Op::Deref { dst: sr, src: sr, sigil: GlobalSigil::Code },
                                line,
                            );
                            self.cur().sub.emit(Op::SubExists { dst, src: sr }, line);
                            self.cur().free_to(sr);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Call { callee, .. }
                            if matches!(callee.kind, ExprKind::Var { sigil: VarSigil::Code, .. } | ExprKind::Deref { sigil: VarSigil::Code, .. }) =>
                        {
                            return Err(format!(
                                "exists argument is not a subroutine name at {} line {}.\n",
                                self.interner.resolve(self.file),
                                line
                            ));
                        }
                        _ => {}
                    }
                }
                if let ExprKind::Index {
                    target,
                    index,
                    is_hash,
                    is_arrow,
                } = &target_arg.kind
                {
                    let tr = self.cur().alloc_reg();
                    if *is_arrow {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    } else if matches!(&target.kind, ExprKind::Var { sigil: VarSigil::Glob, .. }) {
                        self.compile_expr(target, Context::Scalar, tr)?;
                    } else if let ExprKind::Var { name: vn, .. } = &target.kind {
                        let s = if *is_hash {
                            VarSigil::Hash
                        } else {
                            VarSigil::Array
                        };
                        self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, vn, tr, line);
                    } else {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    }
                    let direct_kr = match &index.kind {
                        ExprKind::Var { sigil: VarSigil::Scalar, name }
                            if !self.has_tie || !self.tied_scalar_vars.contains(name) =>
                        {
                            match self.resolve_var_target(VarSigil::Scalar, name) {
                                VarResolution::Local(lr, false) => Some(lr),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    let kr = if let Some(lr) = direct_kr {
                        lr
                    } else {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(index, Context::Scalar, r)?;
                        r
                    };
                    self.cur().sub.emit(
                        if name == "exists" {
                            Op::IndexExists {
                                dst,
                                target: tr,
                                key: kr,
                                is_hash: *is_hash,
                            }
                        } else {
                            Op::IndexDelete {
                                dst,
                                target: tr,
                                key: kr,
                                is_hash: *is_hash,
                            }
                        },
                        line,
                    );
                    if ctx == Context::Void && name == "delete" {
                        self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                        self.cur().sub.emit(Op::DrainDestroys, line);
                    }
                    self.cur().free_to(tr);
                    return Ok(());
                }
                if name == "delete" {
                    if let ExprKind::Slice {
                        target,
                        indices,
                        is_hash,
                        is_kv,
                    } = &args[0].kind
                    {
                        let tr = self.cur().alloc_reg();
                        self.compile_slice_target(target, *is_hash, true, tr, line)?;
                        self.compile_list_args(std::slice::from_ref(indices.as_ref()), line)?;
                        self.cur().sub.emit(
                            Op::SliceDelete {
                                dst,
                                target: tr,
                                is_hash: *is_hash,
                                is_kv: *is_kv,
                                ctx,
                            },
                            line,
                        );
                        if ctx == Context::Void {
                            self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                            self.cur().sub.emit(Op::DrainDestroys, line);
                        }
                        self.cur().free_to(tr);
                        return Ok(());
                    }
                }
            }

            // Lexical `use bytes;` routes length/substr/index/rindex/chr/ord to `bytes::*`
            if self.cur().bytes_mode
                && filehandle.is_none()
                && matches!(
                    name.as_str(),
                    "length" | "substr" | "index" | "rindex" | "chr" | "ord"
                )
            {
                let bytes_pkg = self.interner.intern("bytes");
                let sym = self.interner.intern(name);
                self.compile_list_args(args, line)?;
                self.cur().sub.emit(
                    Op::CallNamed {
                        dst,
                        name: sym,
                        pkg: bytes_pkg,
                        ctx,
                    },
                    line,
                );
                return Ok(());
            }

            // Imported overrides for core builtins (e.g. `use Time::HiRes qw(time sleep)`)
            if filehandle.is_none()
                && matches!(name.as_str(), "time" | "sleep")
                && self.is_bareword_sub(name)
            {
                let cur_pkg = self.cur().package;
                let sym = self.interner.intern(name);
                self.compile_list_args(args, line)?;
                self.cur().sub.emit(
                    Op::CallNamed {
                        dst,
                        name: sym,
                        pkg: cur_pkg,
                        ctx,
                    },
                    line,
                );
                return Ok(());
            }

            if name == "CORE::require" && filehandle.is_none() {
                let sr = self.cur().alloc_reg();
                let is_bw = if let Some(first) = args.first() {
                    let bw = matches!(first.kind, ExprKind::Bareword(_));
                    let prev_ab = self.allow_bareword_expr;
                    if bw {
                        self.allow_bareword_expr = true;
                    }
                    let res = self.compile_expr(first, Context::Scalar, sr);
                    self.allow_bareword_expr = prev_ab;
                    res?;
                    bw
                } else {
                    self.emit_load_scalar_var("_", sr, line);
                    false
                };
                self.cur().sub.emit(
                    Op::RequireModule {
                        dst,
                        spec_reg: sr,
                        is_bareword: u8::from(is_bw) | 2,
                    },
                    line,
                );
                self.cur().free_to(sr);
                return Ok(());
            }
            if name == "CORE::__SUB__" && filehandle.is_none() {
                if args.is_empty() {
                    self.cur().sub.emit(Op::LoadCurrentSub { dst }, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                } else {
                    let cr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::LoadCurrentSub { dst: cr }, line);
                    self.compile_user_sub_args(args, line)?;
                    self.cur().sub.emit(
                        Op::CallValue {
                            dst,
                            callee: cr,
                            ctx,
                        },
                        line,
                    );
                    self.cur().free_to(cr);
                }
                return Ok(());
            }

            // Check package / CORE::GLOBAL builtin overrides before BuiltinId dispatch
            if filehandle.is_none() && !name.contains("::") {
                let cur_pkg = self.cur().package;
                let cg_pkg = self.interner.intern("CORE::GLOBAL");
                let override_pkg = if self.known_bareword_subs.get(&cur_pkg).is_some_and(|s| s.contains(name)) {
                    Some(cur_pkg)
                } else if self.known_bareword_subs.get(&cg_pkg).is_some_and(|s| s.contains(name)) {
                    Some(cg_pkg)
                } else {
                    None
                };
                if let Some(opkg) = override_pkg {
                    if BuiltinId::from_name(name).is_some() {
                        let sym = self.interner.intern(name);
                        if let Some(proto) = self.sub_protos.get(&(opkg, sym)).cloned() {
                            let fq = format!("{}::{}", self.interner.resolve(opkg), name);
                            self.compile_user_sub_args_with_proto(args, &proto, &fq, line)?;
                        } else {
                            self.compile_user_sub_args(args, line)?;
                        }
                        if lv_call {
                            self.cur().sub.emit(Op::SetNextCallLvalue, line);
                        }
                        self.cur().sub.emit(
                            Op::CallNamed {
                                dst,
                                name: sym,
                                pkg: opkg,
                                ctx,
                            },
                            line,
                        );
                        return Ok(());
                    }
                }
            }

            // Builtin dispatch
            if let Some(bid) = BuiltinId::from_name(name) {
                if bid == BuiltinId::Length && args.len() == 1 && self.cur().uses_warnings {
                    let arg_arr_name = match &args[0].kind {
                        ExprKind::Var { sigil: VarSigil::Array, name: an } => Some(an.as_str()),
                        ExprKind::Decl { target, .. } => match &target.kind {
                            ExprKind::Var { sigil: VarSigil::Array, name: an } => Some(an.as_str()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(an) = arg_arr_name {
                        let msg = format!(
                            "length() used on @{} (did you mean \"scalar(@{})\"?) at {} line {}.\n",
                            an,
                            an,
                            self.interner.resolve(self.file),
                            line
                        );
                        self.compile_warnings.push(msg);
                    }
                }
                if matches!(bid, BuiltinId::Int | BuiltinId::Abs | BuiltinId::Sqrt | BuiltinId::Sin | BuiltinId::Cos | BuiltinId::Exp | BuiltinId::Log | BuiltinId::Ord | BuiltinId::Chr | BuiltinId::Hex | BuiltinId::Oct | BuiltinId::Lc | BuiltinId::Uc | BuiltinId::Lcfirst | BuiltinId::Ucfirst | BuiltinId::Fc | BuiltinId::Length | BuiltinId::Quotemeta | BuiltinId::Ref | BuiltinId::Pos | BuiltinId::Defined)
                    && filehandle.is_none()
                    && args.len() > 1
                {
                    return Err(format!(
                        "Too many arguments for {} at {} line {}.\n",
                        name,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
                if matches!(bid, BuiltinId::Pack | BuiltinId::Unpack)
                    && filehandle.is_none()
                    && args.is_empty()
                {
                    return Err(format!(
                        "Not enough arguments for {} at {} line {}.\n",
                        name,
                        self.interner.resolve(self.file),
                        line
                    ));
                }
                // O(1) zero-alloc `shift` inside a sub (pops directly from `arg_stack`).
                if bid == BuiltinId::Shift
                    && args.is_empty()
                    && filehandle.is_none()
                    && ctx != Context::List
                    && self.stack.len() > 1
                {
                    self.cur().sub.emit(Op::ShiftArg { dst }, line);
                    return Ok(());
                }
                if bid == BuiltinId::Pos && filehandle.is_none() && args.len() <= 1 {
                    let tr = self.cur().alloc_reg();
                    if let Some(a0) = args.first() {
                        self.compile_expr(a0, Context::Scalar, tr)?;
                    } else {
                        self.emit_load_scalar_var("_", tr, line);
                    }
                    self.cur().sub.emit(Op::GetPos { dst, target: tr }, line);
                    self.cur().free_to(tr);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                }
                if bid == BuiltinId::Select && filehandle.is_none() && args.len() == 4 {
                    self.cur().sub.emit(Op::ClearList, line);
                    for a in &args[0..3] {
                        self.emit_lvalue_cell_arg(a, line)?;
                    }
                    self.compile_list_expr(&args[3])?;
                    self.cur().sub.emit(
                        Op::CallBuiltin {
                            dst,
                            id: BuiltinId::Select4 as u16,
                            fh_reg: u16::MAX,
                            ctx,
                        },
                        line,
                    );
                    return Ok(());
                }
                // Fast inline `bless $obj, "Pkg"` bypassing `CallBuiltin(Bless)` (1-arg `bless` checks freed stash in BuiltinId::Bless).
                if bid == BuiltinId::Bless
                    && filehandle.is_none()
                    && ctx != Context::List
                    && args.len() == 2
                    && matches!(args[1].kind, ExprKind::Str(ref s) if !s.is_empty())
                {
                    let pkg_sym = if args.len() == 2 {
                        let ExprKind::Str(ref lit) = args[1].kind else { unreachable!() };
                        self.interner.intern(lit)
                    } else {
                        self.cur().package
                    };
                    let mark = self.cur().next_reg;
                    let (obj_r, obj_is_temp) = if let ExprKind::Var { sigil: VarSigil::Scalar, name: oname } = &args[0].kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, oname) {
                            (lr, false)
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_expr(&args[0], Context::Scalar, t)?;
                            (t, true)
                        }
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(&args[0], Context::Scalar, t)?;
                        (t, true)
                    };
                    if !self.global_mention_order.contains(&(pkg_sym, SymId::EMPTY)) {
                        self.global_mention_order.push((pkg_sym, SymId::EMPTY));
                    }
                    self.cur().sub.emit(Op::BlessConst { dst, obj: obj_r, pkg: pkg_sym }, line);
                    if obj_is_temp && obj_r != dst {
                        self.cur().sub.emit(Op::ClearReg { reg: obj_r }, line);
                    }
                    if ctx == Context::Void {
                        self.cur().sub.emit(Op::ClearReg { reg: dst }, line);
                    }
                    self.cur().free_to(mark);
                    return Ok(());
                }
                let fh_reg = if let Some(fh) = filehandle {
                    self.record_bareword_glob_mention(fh, line);
                    let fr = self.cur().alloc_reg();
                    self.compile_expr(fh, Context::Scalar, fr)?;
                    fr
                } else {
                    u16::MAX
                };
                if matches!(
                    bid,
                    BuiltinId::Close
                        | BuiltinId::Closedir
                        | BuiltinId::Readdir
                        | BuiltinId::Rewinddir
                        | BuiltinId::Seekdir
                        | BuiltinId::Telldir
                        | BuiltinId::Write
                        | BuiltinId::Ioctl
                        | BuiltinId::Fcntl
                        | BuiltinId::Truncate
                        | BuiltinId::Getc
                        | BuiltinId::Seek
                        | BuiltinId::Tell
                        | BuiltinId::Eof
                        | BuiltinId::Binmode
                        | BuiltinId::Fileno
                        | BuiltinId::Read
                        | BuiltinId::Sysread
                        | BuiltinId::Syswrite
                        | BuiltinId::Sysseek
                        | BuiltinId::Recv
                        | BuiltinId::Send
                        | BuiltinId::Bind
                        | BuiltinId::Listen
                        | BuiltinId::Connect
                        | BuiltinId::Setsockopt
                        | BuiltinId::Getsockopt
                        | BuiltinId::Shutdown
                        | BuiltinId::Open
                        | BuiltinId::Opendir
                        | BuiltinId::Sysopen
                        | BuiltinId::Socket
                        | BuiltinId::Accept
                        | BuiltinId::Pipe
                        | BuiltinId::Socketpair
                        | BuiltinId::Select
                        | BuiltinId::Stat
                        | BuiltinId::Lstat
                        | BuiltinId::Flock
                        | BuiltinId::Getsockname
                        | BuiltinId::Getpeername
                ) {
                    if let Some(a0) = args.first() {
                        self.record_bareword_glob_mention(a0, line);
                    }
                    if matches!(bid, BuiltinId::Accept | BuiltinId::Pipe | BuiltinId::Socketpair) {
                        if let Some(a1) = args.get(1) {
                            self.record_bareword_glob_mention(a1, line);
                        }
                    }
                }
                // `lock(@arr | %hash | &sub | $scalar)` returns ref to container/code or the scalar itself
                if bid == BuiltinId::Lock && args.len() == 1 {
                    return self.compile_lock_call(&args[0], ctx, dst, line);
                }
                // Container/lvalue-first builtins must pass the raw container/cell handle
                // instead of flattening @a/%h into their elements!
                let first_is_container = matches!(
                    bid,
                    BuiltinId::Push
                        | BuiltinId::Pop
                        | BuiltinId::Shift
                        | BuiltinId::Unshift
                        | BuiltinId::Splice
                        | BuiltinId::Keys
                        | BuiltinId::Values
                        | BuiltinId::Each
                );
                let first_is_handle_cell = matches!(
                    bid,
                    BuiltinId::Open
                        | BuiltinId::Opendir
                        | BuiltinId::Sysopen
                        | BuiltinId::Socket
                        | BuiltinId::Accept
                ) || (bid == BuiltinId::Substr && args.len() >= 4);
                let first_is_tie_target = matches!(
                    bid,
                    BuiltinId::Tie | BuiltinId::Untie | BuiltinId::Tied | BuiltinId::Dbmopen | BuiltinId::Dbmclose
                );
                let first_two_cells = matches!(bid, BuiltinId::Pipe | BuiltinId::Socketpair);
                let is_scalar_op = matches!(bid, BuiltinId::Scalar);
                let is_chomp_chop = matches!(bid, BuiltinId::Chomp | BuiltinId::Chop);
                let second_is_cell = matches!(
                    bid,
                    BuiltinId::Read | BuiltinId::Sysread | BuiltinId::Recv | BuiltinId::Shmread | BuiltinId::Msgrcv
                );
                let third_is_cell = matches!(
                    bid,
                    BuiltinId::Ioctl | BuiltinId::Fcntl | BuiltinId::Shmctl | BuiltinId::Msgctl
                );
                let fourth_is_cell = matches!(bid, BuiltinId::Semctl);

                if is_scalar_op && args.len() > 1 {
                    for a in &args[..args.len() - 1] {
                        self.compile_expr(a, Context::Void, dst)?;
                    }
                    let last = &args[args.len() - 1];
                    self.compile_expr(last, Context::Scalar, dst)?;
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                }

                // Fast & exact `scalar(expr)` for single argument:
                // - `@arr` / `@$ref` -> `Op::ArrayLen` (handles inline arrays, tied `@` FETCHSIZE, and `@{} ` overloads)
                // - non-container scalar expr -> evaluate directly in `Context::Scalar`
                if is_scalar_op && args.len() == 1 {
                    let first = &args[0];
                    match &first.kind {
                        ExprKind::Var { sigil: VarSigil::Array, name } => {
                            if let VarResolution::Local(ar, _) = self.resolve_var_target(VarSigil::Array, name) {
                                self.cur().sub.emit(Op::ArrayLen { dst, arr: ar }, line);
                            } else {
                                let ar = self.cur().alloc_reg();
                                self.emit_load_container_at(first as *const Expr as usize, VarSigil::Array, name, ar, line);
                                self.cur().sub.emit(Op::ArrayLen { dst, arr: ar }, line);
                                self.cur().free_to(ar);
                            }
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Deref { sigil: VarSigil::Array, operand } => {
                            let ar = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, ar)?;
                            self.cur().sub.emit(
                                Op::Deref {
                                    dst: ar,
                                    src: ar,
                                    sigil: GlobalSigil::Array,
                                },
                                line,
                            );
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: ar }, line);
                            self.cur().free_to(ar);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Var { sigil: VarSigil::Hash, .. }
                        | ExprKind::Deref { sigil: VarSigil::Hash, .. } => {}
                        _ => {
                            self.compile_expr(first, Context::Scalar, dst)?;
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                    }
                }

                // Fast & exact `defined(expr)` for single scalar argument -> `Op::IsDefined` (no list_buf/CallBuiltin),
                // plus `defined(&Sub)` / `defined(&$ref)` checking subroutine existence without invoking the sub!
                if matches!(bid, BuiltinId::Defined) && args.len() == 1 {
                    let first = &args[0];
                    match &first.kind {
                        ExprKind::Var { sigil: VarSigil::Code, name: sub_name } => {
                            let (pkg, sym) = if sub_name.contains("::") {
                                self.split_qualified(sub_name)
                            } else {
                                (self.cur().package, self.interner.intern(sub_name))
                            };
                            let sr = self.cur().alloc_reg();
                            self.cur().sub.emit(
                                Op::LoadGlobal { dst: sr, sigil: GlobalSigil::Code, pkg, name: sym },
                                line,
                            );
                            self.cur().sub.emit(Op::IsDefined { dst, src: sr }, line);
                            self.cur().free_to(sr);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Deref { sigil: VarSigil::Code, operand } => {
                            let sr = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, sr)?;
                            self.cur().sub.emit(
                                Op::Deref { dst: sr, src: sr, sigil: GlobalSigil::Code },
                                line,
                            );
                            self.cur().sub.emit(Op::IsDefined { dst, src: sr }, line);
                            self.cur().free_to(sr);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Deref { sigil: VarSigil::Glob, operand } => {
                            let sr = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, sr)?;
                            self.cur().sub.emit(Op::IsDefinedGlob { dst, src: sr }, line);
                            self.cur().free_to(sr);
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash | VarSigil::Glob, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                        | ExprKind::Bareword(_) => {}
                        _ => {
                            let direct_sr = match &first.kind {
                                ExprKind::Var { sigil: VarSigil::Scalar, name }
                                    if !self.has_tie || !self.tied_scalar_vars.contains(name) =>
                                {
                                    match self.resolve_var_target(VarSigil::Scalar, name) {
                                        VarResolution::Local(lr, false) => Some(lr),
                                        _ => None,
                                    }
                                }
                                _ => None,
                            };
                            if let Some(lr) = direct_sr {
                                self.cur().sub.emit(Op::IsDefined { dst, src: lr }, line);
                            } else {
                                let sr = self.cur().alloc_reg();
                                self.compile_expr(first, Context::Scalar, sr)?;
                                self.cur().sub.emit(Op::IsDefined { dst, src: sr }, line);
                                self.cur().free_to(sr);
                            }
                            if ctx == Context::List {
                                self.cur().sub.emit(Op::ClearList, line);
                                self.cur().sub.emit(Op::PushList { src: dst }, line);
                            }
                            return Ok(());
                        }
                    }
                }

                if bid == BuiltinId::Push && args.len() == 2 {
                    if let ExprKind::Var { sigil: VarSigil::Array, name: vn } = &args[0].kind {
                        let single_scalar_arg = match &args[1].kind {
                            ExprKind::ArrayRef(_)
                            | ExprKind::HashRef(_)
                            | ExprKind::Int(_)
                            | ExprKind::Float(_)
                            | ExprKind::Str(_)
                            | ExprKind::InterpStr(_)
                            | ExprKind::Undef
                            | ExprKind::Var { sigil: VarSigil::Scalar, .. }
                            | ExprKind::Binary { op: BinOp::Concat, .. } => true,
                            ExprKind::Binary { op: BinOp::Or | BinOp::And | BinOp::DefOr, rhs, .. } => {
                                !expr_is_list_capable(rhs)
                            }
                            ExprKind::Decl { target, .. } => !expr_is_list_capable(target),
        ExprKind::Ternary { then_expr, else_expr, .. } => {
                                !expr_is_list_capable(then_expr) && !expr_is_list_capable(else_expr)
                            }
                            _ => false,
                        };
                        if single_scalar_arg {
                            let vr = self.cur().alloc_reg();
                            self.compile_expr(&args[1], Context::Scalar, vr)?;
                            if ctx == Context::Void {
                                if let VarResolution::Local(ar, false) =
                                    self.resolve_var_target(VarSigil::Array, vn)
                                {
                                    self.cur().sub.emit(Op::ArrayPush { arr: ar, val: vr }, line);
                                    self.cur().free_to(vr);
                                    return Ok(());
                                }
                                let cr = self.cur().alloc_reg();
                                self.emit_load_container_at(
                                    &args[0] as *const Expr as usize,
                                    VarSigil::Array,
                                    vn,
                                    cr,
                                    line,
                                );
                                self.cur().sub.emit(Op::ArrayPush { arr: cr, val: vr }, line);
                                self.cur().sub.emit(Op::ClearReg { reg: cr }, line);
                                self.cur().free_to(vr);
                                return Ok(());
                            }
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(
                                &args[0] as *const Expr as usize,
                                VarSigil::Array,
                                vn,
                                cr,
                                line,
                            );
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().sub.emit(Op::PushList { src: vr }, line);
                            self.cur().sub.emit(Op::ClearReg { reg: vr }, line);
                            self.cur().free_to(vr);
                            self.cur().sub.emit(
                                Op::CallBuiltin {
                                    dst,
                                    id: bid as u16,
                                    fh_reg: u16::MAX,
                                    ctx,
                                },
                                line,
                            );
                            return Ok(());
                        }
                    }
                }

                if args.is_empty() && matches!(bid, BuiltinId::Keys | BuiltinId::Values | BuiltinId::Each) {
                    let bname = match bid {
                        BuiltinId::Keys => "keys",
                        BuiltinId::Values => "values",
                        _ => "each",
                    };
                    let fname = self.interner.resolve(self.file);
                    return Err(format!(
                        "Not enough arguments for {} at {} line {}, near \"{}\"\n",
                        bname, fname, line, bname
                    ));
                }
                if (first_is_container || is_scalar_op) && !args.is_empty() {
                    let first = &args[0];
                    if matches!(
                        bid,
                        BuiltinId::Push
                            | BuiltinId::Pop
                            | BuiltinId::Shift
                            | BuiltinId::Unshift
                            | BuiltinId::Splice
                    ) {
                        let is_arr_target = matches!(
                            &first.kind,
                            ExprKind::Var { sigil: VarSigil::Array, .. }
                                | ExprKind::Deref { sigil: VarSigil::Array, .. }
                        ) || matches!(
                            &first.kind,
                            ExprKind::Decl { target, .. }
                                if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Array, .. })
                        );
                        if !is_arr_target {
                            let bname = match bid {
                                BuiltinId::Push => "push",
                                BuiltinId::Pop => "pop",
                                BuiltinId::Shift => "shift",
                                BuiltinId::Unshift => "unshift",
                                _ => "splice",
                            };
                            let pkg = self.cur().package;
                            let is_overridden = self
                                .known_bareword_subs
                                .get(&pkg)
                                .is_some_and(|s| s.contains(bname))
                                || self
                                    .known_bareword_subs
                                    .get(&self.interner.intern("CORE::GLOBAL"))
                                    .is_some_and(|s| s.contains(bname))
                                || self
                                    .known_bareword_subs
                                    .values()
                                    .any(|s| s.contains(bname));
                            if !is_overridden {
                                if matches!(
                                    &first.kind,
                                    ExprKind::Int(_)
                                        | ExprKind::Float(_)
                                        | ExprKind::Str(_)
                                        | ExprKind::InterpStr(_)
                                        | ExprKind::Undef
                                ) {
                                    return Err(format!(
                                        "Type of arg 1 to {} must be array (not constant item) at {} line {}.\n",
                                        bname,
                                        self.interner.resolve(self.file),
                                        line
                                    ));
                                } else if matches!(
                                    &first.kind,
                                    ExprKind::Var { sigil: VarSigil::Scalar, .. }
                                        | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                                        | ExprKind::ArrayRef(_)
                                        | ExprKind::HashRef(_)
                                        | ExprKind::Index { .. }
                                        | ExprKind::Call { .. }
                                        | ExprKind::MethodCall { .. }
                                        | ExprKind::Unary { op: UnOp::Ref, .. }
                                ) {
                                    return Err(format!(
                                        "Experimental {} on scalar is now forbidden at {} line {}.\n",
                                        bname,
                                        self.interner.resolve(self.file),
                                        line
                                    ));
                                }
                            }
                        }
                    } else if matches!(bid, BuiltinId::Keys | BuiltinId::Values | BuiltinId::Each) {
                        let is_container_target = matches!(
                            &first.kind,
                            ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Array, .. }
                                | ExprKind::Deref { sigil: VarSigil::Hash | VarSigil::Array, .. }
                        ) || matches!(
                            &first.kind,
                            ExprKind::Decl { target, .. }
                                if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Array, .. })
                        );
                        if !is_container_target {
                            let bname = match bid {
                                BuiltinId::Keys => "keys",
                                BuiltinId::Values => "values",
                                _ => "each",
                            };
                            let fname = self.interner.resolve(self.file);
                            if matches!(
                                &first.kind,
                                ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::InterpStr(_)
                            ) {
                                return Err(format!(
                                    "Type of arg 1 to {} must be hash or array (not constant item) at {} line {}, near \")\"\n",
                                    bname, fname, line
                                ));
                            } else if matches!(
                                &first.kind,
                                ExprKind::Undef
                                    | ExprKind::Var { sigil: VarSigil::Scalar, .. }
                                    | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                                    | ExprKind::Qr(_)
                                    | ExprKind::ArrayRef(_)
                                    | ExprKind::HashRef(_)
                                    | ExprKind::Index { .. }
                                    | ExprKind::Call { .. }
                                    | ExprKind::MethodCall { .. }
                                    | ExprKind::Unary { op: UnOp::Ref, .. }
                                    | ExprKind::Slice { is_kv: true, .. }
                            ) {
                                let kind_desc = match &first.kind {
                                    ExprKind::Undef => "undef operator",
                                    ExprKind::Qr(_) => "quoted regex",
                                    ExprKind::Slice { is_kv: true, is_hash: true, .. } => "key/value hash slice",
                                    ExprKind::Slice { is_kv: true, is_hash: false, .. } => "index/value array slice",
                                    _ => "scalar dereference",
                                };
                                return Err(format!(
                                    "Experimental {} on scalar is now forbidden at {} line {}.\nType of arg 1 to {} must be hash or array (not {}) at {} line {}, near \";\"\n",
                                    bname, fname, line, bname, kind_desc, fname, line
                                ));
                            }
                        }
                    }
                    match &first.kind {
                        ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name: vn } => {
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(first as *const Expr as usize, *sig, vn, cr, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        ExprKind::Deref { sigil: sig @ (VarSigil::Array | VarSigil::Hash), operand } => {
                            let cr = self.cur().alloc_reg();
                            if matches!(
                                bid,
                                BuiltinId::Push
                                    | BuiltinId::Pop
                                    | BuiltinId::Shift
                                    | BuiltinId::Unshift
                                    | BuiltinId::Splice
                            ) {
                                self.compile_lvalue_container(
                                    operand,
                                    *sig == VarSigil::Hash,
                                    cr,
                                    line,
                                )?;
                            } else {
                                self.compile_expr(operand, Context::Scalar, cr)?;
                            }
                            self.cur().sub.emit(
                                Op::Deref {
                                    dst: cr,
                                    src: cr,
                                    sigil: if *sig == VarSigil::Hash {
                                        GlobalSigil::Hash
                                    } else {
                                        GlobalSigil::Array
                                    },
                                },
                                line,
                            );
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        ExprKind::Decl { kind, target }
                            if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }) =>
                        {
                            let dummy = self.cur().alloc_reg();
                            self.compile_decl(*kind, target, dummy, line)?;
                            self.cur().free_to(dummy);
                            let ExprKind::Var { sigil, name } = &target.kind else { unreachable!() };
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(target.as_ref() as *const Expr as usize, *sigil, name, cr, line);
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        _ => {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.compile_list_expr(first)?;
                        }
                    }
                    if bid == BuiltinId::Splice {
                        for (idx, a) in args[1..].iter().enumerate() {
                            if idx < 2 {
                                let r = self.cur().alloc_reg();
                                self.compile_expr(a, Context::Scalar, r)?;
                                self.cur().sub.emit(Op::PushList { src: r }, line);
                                self.cur().free_to(r);
                            } else {
                                self.compile_list_expr(a)?;
                            }
                        }
                    } else {
                        for a in &args[1..] {
                            self.compile_list_expr(a)?;
                        }
                    }
                } else if first_two_cells && args.len() == 1 {
                    // Handle `pipe my ($r, $w)` or `pipe($r, $w)` wrapped in a single Decl/List node
                    let pair_opt: Option<(Expr, Expr)> = match &args[0].kind {
                        ExprKind::Decl { kind, target } => {
                            if let ExprKind::List(items) = &target.kind {
                                if items.len() == 2 {
                                    let a0 = Expr {
                                        kind: ExprKind::Decl { kind: *kind, target: Box::new(items[0].clone()) },
                                        line: items[0].line,
                                    };
                                    let a1 = Expr {
                                        kind: ExprKind::Decl { kind: *kind, target: Box::new(items[1].clone()) },
                                        line: items[1].line,
                                    };
                                    Some((a0, a1))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        ExprKind::List(items) if items.len() == 2 => Some((items[0].clone(), items[1].clone())),
                        _ => None,
                    };
                    if let Some((a0, a1)) = pair_opt {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.emit_lvalue_cell_arg(&a0, line)?;
                        self.emit_lvalue_cell_arg(&a1, line)?;
                    } else {
                        self.compile_list_args(args, line)?;
                    }
                } else if first_two_cells && args.len() >= 2 {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.emit_lvalue_cell_arg(&args[0], line)?;
                    self.emit_lvalue_cell_arg(&args[1], line)?;
                    for a in &args[2..] {
                        self.compile_list_expr(a)?;
                    }
                } else if bid == BuiltinId::Truncate
                    && !args.is_empty()
                    && matches!(args[0].kind, ExprKind::Bareword(_))
                {
                    let ExprKind::Bareword(ref bw) = args[0].kind else { unreachable!() };
                    let (gpkg, gsym) = if bw.contains("::") {
                        self.split_qualified(bw)
                    } else {
                        (self.cur().package, self.interner.intern(bw))
                    };
                    self.cur().sub.emit(Op::ClearList, line);
                    let gr = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::GetGlobalContainer {
                            dst: gr,
                            sigil: GlobalSigil::Glob,
                            pkg: gpkg,
                            name: gsym,
                        },
                        line,
                    );
                    self.cur().sub.emit(Op::PushList { src: gr }, line);
                    self.cur().free_to(gr);
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                } else if bid == BuiltinId::Join
                    && args.len() > 2
                    && args[1..].iter().any(|a| matches!(a.kind, ExprKind::Undef))
                {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    for a in &args[1..] {
                        if matches!(a.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) {
                            self.emit_lvalue_cell_arg(a, line)?;
                        } else {
                            self.compile_list_expr(a)?;
                        }
                    }
                } else if first_is_handle_cell && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.emit_lvalue_cell_arg(&args[0], line)?;
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                } else if first_is_tie_target && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    match &args[0].kind {
                        ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name: vn } => {
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(&args[0] as *const Expr as usize, *sig, vn, cr, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        ExprKind::Deref { sigil: sig @ (VarSigil::Array | VarSigil::Hash), operand } => {
                            let cr = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, cr)?;
                            self.cur().sub.emit(
                                Op::Deref {
                                    dst: cr,
                                    src: cr,
                                    sigil: if *sig == VarSigil::Hash {
                                        GlobalSigil::Hash
                                    } else {
                                        GlobalSigil::Array
                                    },
                                },
                                line,
                            );
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        ExprKind::Decl { kind, target }
                            if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }) =>
                        {
                            let dummy = self.cur().alloc_reg();
                            self.compile_decl(*kind, target, dummy, line)?;
                            self.cur().free_to(dummy);
                            let ExprKind::Var { sigil, name } = &target.kind else { unreachable!() };
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container_at(target.as_ref() as *const Expr as usize, *sigil, name, cr, line);
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        ExprKind::Decl { kind, target }
                            if matches!(&target.kind, ExprKind::List(items) if items.len() == 1) =>
                        {
                            let ExprKind::List(items) = &target.kind else { unreachable!() };
                            let inner = &items[0];
                            let dummy = self.cur().alloc_reg();
                            self.compile_decl(*kind, inner, dummy, line)?;
                            self.cur().free_to(dummy);
                            match &inner.kind {
                                ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name } => {
                                    let cr = self.cur().alloc_reg();
                                    self.emit_load_container_at(inner as *const Expr as usize, *sig, name, cr, line);
                                    self.cur().sub.emit(Op::PushList { src: cr }, line);
                                    self.cur().free_to(cr);
                                }
                                _ => self.emit_lvalue_cell_arg(inner, line)?,
                            }
                        }
                        _ => self.emit_lvalue_cell_arg(&args[0], line)?,
                    }
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                } else if is_chomp_chop && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    for a in args {
                        match &a.kind {
                            ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name: vn } => {
                                let cr = self.cur().alloc_reg();
                                self.emit_load_container_at(a as *const Expr as usize, *sig, vn, cr, line);
                                self.cur().sub.emit(Op::PushList { src: cr }, line);
                                self.cur().free_to(cr);
                            }
                            ExprKind::Deref { sigil: sig @ (VarSigil::Array | VarSigil::Hash), operand } => {
                                let cr = self.cur().alloc_reg();
                                self.compile_lvalue_container(operand, *sig == VarSigil::Hash, cr, line)?;
                                self.cur().sub.emit(Op::PushList { src: cr }, line);
                                self.cur().free_to(cr);
                            }
                            ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
                                let dummy = self.cur().alloc_reg();
                                self.compile_expr(a, Context::List, dummy)?;
                                self.cur().free_to(dummy);
                                let inner = match &lhs.kind {
                                    ExprKind::Decl { target, .. } => target.as_ref(),
                                    _ => lhs.as_ref(),
                                };
                                match &inner.kind {
                                    ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name: vn } => {
                                        let cr = self.cur().alloc_reg();
                                        self.emit_load_container_at(inner as *const Expr as usize, *sig, vn, cr, line);
                                        self.cur().sub.emit(Op::PushList { src: cr }, line);
                                        self.cur().free_to(cr);
                                    }
                                    _ => self.emit_lvalue_cell_arg(inner, line)?,
                                }
                            }
                            _ => self.emit_lvalue_cell_arg(a, line)?,
                        }
                    }
                } else if matches!(bid, BuiltinId::Printf | BuiltinId::Sprintf)
                    && args.len() >= 2
                    && match &args[0].kind {
                        ExprKind::Str(s) => s.contains("%n"),
                        _ => true,
                    }
                {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    for a in &args[1..] {
                        if let ExprKind::Call { callee, args: sargs, filehandle: None } = &a.kind {
                            if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                                && (sargs.len() == 2 || sargs.len() == 3)
                            {
                                let mark = self.cur().next_reg;
                                let tr = self.cur().alloc_reg();
                                self.compile_lvalue_cell_to_reg(&sargs[0], tr, line)?;
                                let off_r = self.cur().alloc_reg();
                                self.compile_expr(&sargs[1], Context::Scalar, off_r)?;
                                let len_r = if sargs.len() == 3 {
                                    let lr = self.cur().alloc_reg();
                                    self.compile_expr(&sargs[2], Context::Scalar, lr)?;
                                    lr
                                } else {
                                    u16::MAX
                                };
                                let lv_r = self.cur().alloc_reg();
                                self.cur().sub.emit(
                                    Op::MakeLvalueSubstr { dst: lv_r, target: tr, off: off_r, len: len_r },
                                    line,
                                );
                                self.cur().sub.emit(Op::PushList { src: lv_r }, line);
                                self.cur().free_to(mark);
                                continue;
                            }
                        }
                        if matches!(a.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. } | ExprKind::Index { .. })
                            && matches!(&args[0].kind, ExprKind::Str(s) if s.contains("%n"))
                        {
                            self.emit_lvalue_cell_arg(a, line)?;
                        } else {
                            self.compile_list_expr(a)?;
                        }
                    }
                } else if second_is_cell && args.len() >= 2 {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    self.emit_lvalue_cell_arg(&args[1], line)?;
                    for a in &args[2..] {
                        self.compile_list_expr(a)?;
                    }
                } else if third_is_cell && args.len() >= 3 {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    self.compile_list_expr(&args[1])?;
                    if matches!(args[2].kind, ExprKind::Int(_) | ExprKind::Float(_)) {
                        self.compile_list_expr(&args[2])?;
                    } else {
                        self.emit_lvalue_cell_arg(&args[2], line)?;
                    }
                    for a in &args[3..] {
                        self.compile_list_expr(a)?;
                    }
                } else if fourth_is_cell && args.len() >= 4 {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    self.compile_list_expr(&args[1])?;
                    self.compile_list_expr(&args[2])?;
                    if matches!(args[3].kind, ExprKind::Int(_) | ExprKind::Float(_)) {
                        self.compile_list_expr(&args[3])?;
                    } else {
                        self.emit_lvalue_cell_arg(&args[3], line)?;
                    }
                    for a in &args[4..] {
                        self.compile_list_expr(a)?;
                    }
                } else if bid == BuiltinId::Formline && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    for a in &args[1..] {
                        if matches!(
                            a.kind,
                            ExprKind::Var { sigil: VarSigil::Scalar, .. } | ExprKind::Index { .. }
                        ) {
                            self.emit_lvalue_cell_arg(a, line)?;
                        } else {
                            self.compile_list_expr(a)?;
                        }
                    }
                } else if bid == BuiltinId::Split && !args.is_empty() {
                    let mut arg_regs = Vec::with_capacity(args.len());
                    if let ExprKind::Match { target: None, regex, .. } = &args[0].kind {
                        let qr_r = self.cur().alloc_reg();
                        if let Some(parts) = &regex.interp_parts {
                            let pr = self.cur().alloc_reg();
                            self.compile_interp_str(parts, pr, line)?;
                            let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                            self.cur().sub.emit(Op::MakeQrDyn { dst: qr_r, pat_reg: pr, flags_str: fidx }, line);
                            self.cur().free_to(pr);
                        } else {
                            let ridx = self.cur().sub.add_regex_spec(regex.pattern.clone(), regex.flags.clone());
                            self.cur().sub.emit(Op::MakeQr { dst: qr_r, rx_idx: ridx }, line);
                        }
                        arg_regs.push(qr_r);
                    } else {
                        let r0 = self.cur().alloc_reg();
                        self.compile_expr(&args[0], Context::Scalar, r0)?;
                        arg_regs.push(r0);
                    }
                    for a in &args[1..] {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(a, Context::Scalar, r)?;
                        arg_regs.push(r);
                    }
                    self.cur().sub.emit(Op::ClearList, line);
                    for &r in &arg_regs {
                        self.cur().sub.emit(Op::PushList { src: r }, line);
                    }
                    if let Some(&first_r) = arg_regs.first() {
                        self.cur().free_to(first_r);
                    }
                } else {
                    self.compile_list_args(args, line)?;
                }

                self.cur().sub.emit(
                    Op::CallBuiltin {
                        dst,
                        id: bid as u16,
                        fh_reg,
                        ctx,
                    },
                    line,
                );
                if fh_reg != u16::MAX {
                    self.cur().sub.emit(Op::ClearReg { reg: fh_reg }, line);
                    self.cur().free_to(fh_reg);
                }
                return Ok(());
            }

            // Named subroutine call
            let (pkg, sym) = if name.contains("::") {
                self.split_qualified(name)
            } else {
                (self.cur().package, self.interner.intern(name))
            };
            if matches!(
                name.as_str(),
                "utf8::upgrade"
                    | "utf8::downgrade"
                    | "utf8::encode"
                    | "utf8::decode"
                    | "Encode::_utf8_on"
                    | "Encode::_utf8_off"
                    | "_utf8_on"
                    | "_utf8_off"
            ) && !args.is_empty()
            {
                self.cur().sub.emit(Op::ClearList, line);
                self.emit_lvalue_cell_arg(&args[0], line)?;
                for a in &args[1..] {
                    self.compile_list_expr(a)?;
                }
            } else if matches!(
                name.as_str(),
                "Internals::SvREADONLY" | "Internals::SvREFCNT" | "Internals::hv_clear_placeholders"
            ) && !args.is_empty()
            {
                self.cur().sub.emit(Op::ClearList, line);
                let rr = self.cur().alloc_reg();
                match &args[0].kind {
                    ExprKind::Var { sigil: VarSigil::Array, name: vname } => {
                        let r = self.cur().alloc_reg();
                        self.emit_load_container_at(&args[0] as *const Expr as usize, VarSigil::Array, vname, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst: rr, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Var { sigil: VarSigil::Hash, name: vname } => {
                        let r = self.cur().alloc_reg();
                        self.emit_load_container_at(&args[0] as *const Expr as usize, VarSigil::Hash, vname, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst: rr, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Index { target, index, is_hash, is_arrow } => {
                        self.compile_ref_index_elem(target, index, *is_hash, *is_arrow, rr, line)?;
                    }
                    ExprKind::Var { sigil: VarSigil::Scalar, .. } => {
                        let r = self.cur().alloc_reg();
                        self.compile_lvalue_cell_to_reg(&args[0], r, line)?;
                        self.cur().sub.emit(Op::MakeRef { dst: rr, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
                        self.compile_expr(operand, Context::Scalar, rr)?;
                    }
                    _ => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(&args[0], Context::Scalar, r)?;
                        self.cur().sub.emit(Op::MakeScalarRef { dst: rr, src: r }, line);
                        self.cur().free_to(r);
                    }
                }
                self.cur().sub.emit(Op::PushList { src: rr }, line);
                self.cur().free_to(rr);
                for a in &args[1..] {
                    self.compile_list_expr(a)?;
                }
            } else if matches!(
                name.as_str(),
                "weaken" | "Scalar::Util::weaken" | "unweaken" | "Scalar::Util::unweaken"
            ) && !args.is_empty()
            {
                if matches!(&args[0].kind, ExprKind::Index { target, .. } if matches!(target.kind, ExprKind::Var { .. })) {
                    self.compile_user_sub_args(args, line)?;
                } else {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.emit_lvalue_cell_arg(&args[0], line)?;
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                }
            } else if matches!(
                name.as_str(),
                "isweak"
                    | "Scalar::Util::isweak"
                    | "blessed"
                    | "Scalar::Util::blessed"
                    | "reftype"
                    | "Scalar::Util::reftype"
                    | "refaddr"
                    | "Scalar::Util::refaddr"
                    | "looks_like_number"
                    | "Scalar::Util::looks_like_number"
            ) {
                self.compile_list_args(args, line)?;
            } else if let Some(proto) = self.sub_protos.get(&(pkg, sym)).cloned() {
                let fq = format!("{}::{}", self.interner.resolve(pkg), self.interner.resolve(sym));
                self.compile_user_sub_args_with_proto(args, &proto, &fq, line)?;
            } else {
                self.compile_user_sub_args(args, line)?;
            }
            if lv_call {
                self.cur().sub.emit(Op::SetNextCallLvalue, line);
            }
            self.cur().sub.emit(
                Op::CallNamed {
                    dst,
                    name: sym,
                    pkg,
                    ctx,
                },
                line,
            );
            return Ok(());
        }

        // Direct named `&foo(@args)` call (avoid invoking bare `&foo` before CallValue!)
        if let ExprKind::Var { sigil: VarSigil::Code, name } = &callee.kind {
            if name == "CORE::__SUB__" {
                if args.is_empty() {
                    self.cur().sub.emit(Op::LoadCurrentSub { dst }, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::PushList { src: dst }, line);
                    }
                    return Ok(());
                } else {
                    let cr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::LoadCurrentSub { dst: cr }, line);
                    self.compile_user_sub_args(args, line)?;
                    if lv_call {
                        self.cur().sub.emit(Op::SetNextCallLvalue, line);
                    }
                    self.cur().sub.emit(
                        Op::CallValue {
                            dst,
                            callee: cr,
                            ctx,
                        },
                        line,
                    );
                    self.cur().free_to(cr);
                    return Ok(());
                }
            }
            let (pkg, sym) = if name.contains("::") {
                self.split_qualified(name)
            } else {
                (self.cur().package, self.interner.intern(name))
            };
            self.compile_user_sub_args(args, line)?;
            if lv_call {
                self.cur().sub.emit(Op::SetNextCallLvalue, line);
            }
            self.cur().sub.emit(
                Op::CallNamed {
                    dst,
                    name: sym,
                    pkg,
                    ctx,
                },
                line,
            );
            return Ok(());
        }

        // Direct `&$code(@args)` or `&{$expr}(@args)` call
        if let ExprKind::Deref { sigil: VarSigil::Code, operand } = &callee.kind {
            let cr = self.cur().alloc_reg();
            self.compile_expr(operand, Context::Scalar, cr)?;
            self.compile_user_sub_args(args, line)?;
            if lv_call {
                self.cur().sub.emit(Op::SetNextCallLvalue, line);
            }
            self.cur().sub.emit(
                Op::CallValue {
                    dst,
                    callee: cr,
                    ctx,
                },
                line,
            );
            self.cur().free_to(cr);
            return Ok(());
        }

        // Dynamic code reference call: `$cb->(@args)`
        let cr = self.cur().alloc_reg();
        self.compile_expr(callee, Context::Scalar, cr)?;
        self.compile_user_sub_args(args, line)?;
        if lv_call {
            self.cur().sub.emit(Op::SetNextCallLvalue, line);
        }
        self.cur().sub.emit(
            Op::CallValue {
                dst,
                callee: cr,
                ctx,
            },
            line,
        );
        self.cur().free_to(cr);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_user_sub_args_with_proto(
        &mut self,
        args: &[Expr],
        proto: &str,
        sub_name: &str,
        line: u32,
    ) -> Result<(), String> {
        let file = self.interner.resolve(self.file).to_owned();
        // Validate malformed `_` prototype placement on call (`_$` / `$__` etc.)
        {
            let mut saw_underscore = false;
            for b in proto.bytes() {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if saw_underscore && !matches!(b, b';' | b'@' | b'%') {
                    return Err(format!(
                        "Malformed prototype for {}: {} at {} line {}.\n",
                        sub_name, proto, file, line
                    ));
                }
                if b == b'_' {
                    saw_underscore = true;
                } else if matches!(b, b'$' | b'*' | b'&' | b';' | b'+') {
                    saw_underscore = false;
                }
            }
        }
        let parsed = parse_proto_slots(proto);
        // Check arity when prototype is non-empty
        let min_req = parsed.iter().filter(|s| !s.optional && !matches!(s.kind, ProtoSlot::DefaultUnderscore | ProtoSlot::List)).count();
        let has_slurpy = parsed.iter().any(|s| matches!(s.kind, ProtoSlot::List));
        if args.len() < min_req {
            return Err(format!(
                "Not enough arguments for {} at {} line {}.\n",
                sub_name, file, line
            ));
        }
        if !has_slurpy && !proto.is_empty() && args.len() > parsed.len() {
            return Err(format!(
                "Too many arguments for {} at {} line {}.\n",
                sub_name, file, line
            ));
        }
        if parsed.is_empty()
            || !parsed.iter().any(|s| matches!(s.kind, ProtoSlot::Scalar | ProtoSlot::DefaultUnderscore | ProtoSlot::Ref(_)))
        {
            for (i, entry) in parsed.iter().enumerate() {
                if matches!(entry.kind, ProtoSlot::Glob) {
                    if let Some(a) = args.get(i) {
                        self.record_bareword_glob_mention(a, line);
                    }
                }
            }
            return self.compile_user_sub_args(args, line);
        }
        self.cur().sub.emit(Op::ClearList, line);
        let mut idx = 0usize;
        for entry in &parsed {
            if idx >= args.len() {
                if matches!(entry.kind, ProtoSlot::DefaultUnderscore) && !entry.optional {
                    // Default omitted `_` argument (before `;`) to an alias of `$_` so `$_[0]` modifies `$_`!
                    let ur = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::GetGlobalContainer {
                            dst: ur,
                            sigil: GlobalSigil::Scalar,
                            pkg: SymId::MAIN,
                            name: SymId::UNDERSCORE,
                        },
                        line,
                    );
                    self.cur().sub.emit(
                        Op::PushLvalueElem {
                            target: ur,
                            key: Reg::MAX,
                            is_hash: false,
                            for_sub_call: true,
                        },
                        line,
                    );
                    self.cur().free_to(ur);
                }
                continue;
            }
            match entry.kind {
                ProtoSlot::Scalar | ProtoSlot::DefaultUnderscore => {
                    let a = &args[idx];
                    if let ExprKind::Index { target, index, is_hash, is_arrow } = &a.kind {
                        if let ExprKind::Var { sigil, name } = &target.kind {
                            if (*is_arrow && *sigil == VarSigil::Scalar)
                                || (!*is_arrow && matches!(sigil, VarSigil::Array | VarSigil::Hash))
                            {
                                let tr = self.cur().alloc_reg();
                                if *is_arrow {
                                    self.emit_load_scalar_var(name, tr, line);
                                } else {
                                    let c_sigil = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                                    self.emit_load_container(c_sigil, name, tr, line);
                                }
                                let kr = self.cur().alloc_reg();
                                self.compile_expr(index, Context::Scalar, kr)?;
                                self.cur().sub.emit(Op::PushLvalueElem { target: tr, key: kr, is_hash: *is_hash, for_sub_call: true }, line);
                                self.cur().free_to(tr);
                                idx += 1;
                                continue;
                            }
                        }
                    }
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let r = self.cur().alloc_reg();
                    self.compile_expr(a, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::PushList { src: r }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                    idx += 1;
                }
                ProtoSlot::Code | ProtoSlot::Glob => {
                    let a = &args[idx];
                    if matches!(entry.kind, ProtoSlot::Glob) {
                        self.record_bareword_glob_mention(a, line);
                    }
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let r = self.cur().alloc_reg();
                    self.compile_expr(a, Context::Scalar, r)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::PushList { src: r }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                    idx += 1;
                }
                ProtoSlot::Ref(expected_sigil) => {
                    let a = &args[idx];
                    let mut inner_a = a;
                    loop {
                        match &inner_a.kind {
                            ExprKind::Unary { op: UnOp::Pos, operand } => inner_a = operand,
                            ExprKind::List(xs) if xs.len() == 1 => inner_a = &xs[0],
                            _ => break,
                        }
                    }
                    if expected_sigil != 0 {
                        let ok = match expected_sigil {
                            b'%' => matches!(&inner_a.kind, ExprKind::Var { sigil: VarSigil::Hash, .. } | ExprKind::Deref { sigil: VarSigil::Hash, .. } | ExprKind::Decl { .. }),
                            b'@' => matches!(&inner_a.kind, ExprKind::Var { sigil: VarSigil::Array, .. } | ExprKind::Deref { sigil: VarSigil::Array, .. } | ExprKind::Decl { .. }),
                            b'$' => matches!(&inner_a.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. } | ExprKind::Deref { sigil: VarSigil::Scalar, .. } | ExprKind::Index { .. } | ExprKind::Decl { .. } | ExprKind::ArrayLastIdx(_) | ExprKind::Binary { op: BinOp::Assign, .. }),
                            b'&' => matches!(&inner_a.kind, ExprKind::Var { sigil: VarSigil::Code, .. } | ExprKind::Deref { sigil: VarSigil::Code, .. } | ExprKind::AnonSub { .. }),
                            b'*' => matches!(&inner_a.kind, ExprKind::Var { sigil: VarSigil::Glob, .. } | ExprKind::Deref { sigil: VarSigil::Glob, .. }),
                            _ => true,
                        };
                        if !ok {
                            let want = match expected_sigil {
                                b'%' => "hash",
                                b'@' => "array",
                                b'$' => "scalar",
                                b'&' => "sub",
                                b'*' => "glob",
                                _ => "reference",
                            };
                            let got_desc = match &inner_a.kind {
                                ExprKind::Slice { is_kv: true, is_hash: true, .. } => "key/value hash slice",
                                ExprKind::Slice { is_kv: true, is_hash: false, .. } => "index/value array slice",
                                _ => "constant item",
                            };
                            return Err(format!(
                                "Type of arg {} to {} must be {} (not {}) at {} line {}.\n",
                                idx + 1, sub_name, want, got_desc, file, line
                            ));
                        }
                    }
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let r = self.cur().alloc_reg();
                    self.compile_unary(UnOp::Ref, inner_a, Context::Scalar, r, line)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::PushList { src: r }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                    idx += 1;
                }
                ProtoSlot::List => {
                    break;
                }
            }
        }
        for a in &args[idx..] {
            if let ExprKind::Index { target, index, is_hash, is_arrow } = &a.kind {
                if let ExprKind::Var { name, .. } = &target.kind {
                    let tr = self.cur().alloc_reg();
                    if *is_arrow {
                        self.emit_load_scalar_var(name, tr, line);
                    } else {
                        let c_sigil = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                        self.emit_load_container(c_sigil, name, tr, line);
                    }
                    let kr = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, kr)?;
                    self.cur().sub.emit(Op::PushLvalueElem { target: tr, key: kr, is_hash: *is_hash, for_sub_call: true }, line);
                    self.cur().free_to(tr);
                    continue;
                }
            }
            self.compile_list_expr(a)?;
        }
        Ok(())
    }

    fn compile_user_sub_args(&mut self, args: &[Expr], line: u32) -> Result<(), String> {
        let has_lvalue_elem = args.iter().any(|a| match &a.kind {
            ExprKind::Index { target, .. } => matches!(target.kind, ExprKind::Var { .. }),
            ExprKind::Call { callee, args: sargs, filehandle: None }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                    && (sargs.len() == 2 || sargs.len() == 3)
                    && is_mutable_substr_target(&sargs[0]) =>
            {
                true
            }
            ExprKind::Var { sigil: VarSigil::Scalar, name } => matches!(
                self.resolve_var_target(VarSigil::Scalar, name),
                VarResolution::Global(..) | VarResolution::Upvalue(_) | VarResolution::Local(_, true)
            ),
            ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs) => true,
            ExprKind::Slice { target, is_hash: false, is_kv: false, .. }
                if is_list_slice_target(target, false) =>
            {
                true
            }
            ExprKind::Undef => true,
            _ => self.expr_is_lvalue_sub_call(a),
        });
        if !has_lvalue_elem {
            return self.compile_list_args(args, line);
        }
        self.cur().sub.emit(Op::ClearList, line);
        for a in args {
            if let ExprKind::Slice { target, indices, is_hash: false, is_kv: false } = &a.kind {
                if is_list_slice_target(target, false) {
                    self.compile_lslice_sub_arg(target, indices, line)?;
                    continue;
                }
            }
            if let ExprKind::Binary { op: BinOp::Repeat, lhs, rhs } = &a.kind {
                if is_list_repeat_lhs(lhs) {
                    if matches!(self.cur().sub.ops.last(), Some(Op::ClearList)) {
                        self.compile_list_expr(lhs)?;
                        let cr = self.cur().alloc_reg();
                        self.compile_expr(rhs, Context::Scalar, cr)?;
                        self.cur().sub.emit(Op::RepeatList { dst: Reg::MAX, count_reg: cr, ctx: Context::List }, line);
                        self.cur().free_to(cr);
                    } else {
                        let saved = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.compile_list_expr(lhs)?;
                        let cr = self.cur().alloc_reg();
                        self.compile_expr(rhs, Context::Scalar, cr)?;
                        self.cur().sub.emit(Op::RepeatList { dst: Reg::MAX, count_reg: cr, ctx: Context::List }, line);
                        let mine = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: mine }, line);
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: mine }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: mine }, line);
                        self.cur().free_to(saved);
                    }
                    continue;
                }
            }
            if let ExprKind::Call { callee, args: sargs, filehandle: None } = &a.kind {
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                    && (sargs.len() == 2 || sargs.len() == 3)
                    && is_mutable_substr_target(&sargs[0])
                {
                    let mark = self.cur().next_reg;
                    let tr = self.cur().alloc_reg();
                    self.compile_lvalue_cell_to_reg(&sargs[0], tr, line)?;
                    let off_r = self.cur().alloc_reg();
                    self.compile_expr(&sargs[1], Context::Scalar, off_r)?;
                    let len_r = if sargs.len() == 3 {
                        let lr = self.cur().alloc_reg();
                        self.compile_expr(&sargs[2], Context::Scalar, lr)?;
                        lr
                    } else {
                        u16::MAX
                    };
                    let lv_r = self.cur().alloc_reg();
                    self.cur().sub.emit(
                        Op::MakeLvalueSubstr { dst: lv_r, target: tr, off: off_r, len: len_r },
                        line,
                    );
                    self.cur().sub.emit(Op::PushList { src: lv_r }, line);
                    self.cur().free_to(mark);
                    continue;
                }
            }
            if let ExprKind::Index { target, index, is_hash, is_arrow } = &a.kind {
                if let ExprKind::Var { sigil, name } = &target.kind {
                    let tr = self.cur().alloc_reg();
                    if *is_arrow {
                        self.emit_load_scalar_var(name, tr, line);
                    } else {
                        let c_sigil = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                        let _ = sigil;
                        self.emit_load_container(c_sigil, name, tr, line);
                    }
                    let kr = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, kr)?;
                    self.cur().sub.emit(Op::PushLvalueElem { target: tr, key: kr, is_hash: *is_hash, for_sub_call: true }, line);
                    self.cur().free_to(tr);
                    continue;
                }
            }
            if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &a.kind {
                let cell_reg = match self.resolve_and_record(a as *const Expr as usize, VarSigil::Scalar, name, line) {
                    VarResolution::Local(r, true) => Some((r, false)),
                    VarResolution::Upvalue(idx) => {
                        let c = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::GetUpvalContainer { dst: c, idx }, line);
                        Some((c, true))
                    }
                    VarResolution::Global(pkg, sym) => {
                        let c = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst: c,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        Some((c, true))
                    }
                    _ => None,
                };
                if let Some((cr, allocated)) = cell_reg {
                    self.cur().sub.emit(
                        Op::PushLvalueElem {
                            target: cr,
                            key: Reg::MAX,
                            is_hash: false,
                            for_sub_call: true,
                        },
                        line,
                    );
                    if allocated {
                        self.cur().free_to(cr);
                    }
                    continue;
                }
            }
            if matches!(a.kind, ExprKind::Undef) {
                let cr = self.cur().alloc_reg();
                self.cur().sub.emit(Op::MakeConstRef { dst: cr, kind: 0 }, line);
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: cr,
                        key: Reg::MAX,
                        is_hash: false,
                        for_sub_call: true,
                    },
                    line,
                );
                self.cur().free_to(cr);
                continue;
            }
            if self.expr_is_lvalue_sub_call(a) {
                let list_empty = matches!(self.cur().sub.ops.last(), Some(Op::ClearList));
                let saved = if !list_empty {
                    let s = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
                    Some(s)
                } else {
                    None
                };
                let lv_r = self.cur().alloc_reg();
                self.next_call_is_lvalue = true;
                let res = self.compile_expr(a, Context::Scalar, lv_r);
                self.next_call_is_lvalue = false;
                res?;
                if let Some(s) = saved {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: s }, line);
                } else {
                    self.cur().sub.emit(Op::ClearList, line);
                }
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: lv_r,
                        key: Reg::MAX,
                        is_hash: false,
                        for_sub_call: true,
                    },
                    line,
                );
                self.cur().free_to(saved.unwrap_or(lv_r));
                continue;
            }
            self.compile_list_expr(a)?;
        }
        Ok(())
    }

    fn compile_vec_assign_value(
        &mut self,
        args: &[Expr],
        val_reg: Reg,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let mark = self.cur().next_reg;
        let off_r = self.cur().alloc_reg();
        self.compile_expr(&args[1], Context::Scalar, off_r)?;
        let bits_r = self.cur().alloc_reg();
        self.compile_expr(&args[2], Context::Scalar, bits_r)?;
        let is_scalar_cell_var = match &args[0].kind {
            ExprKind::Var { sigil: VarSigil::Scalar, .. } => true,
            ExprKind::Decl { target, .. } => matches!(&target.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }),
            _ => false,
        };
        if is_scalar_cell_var {
            self.cur().sub.emit(Op::ClearList, line);
            self.emit_lvalue_cell_arg(&args[0], line)?;
            self.cur().sub.emit(Op::PushList { src: off_r }, line);
            self.cur().sub.emit(Op::PushList { src: bits_r }, line);
            self.cur().sub.emit(Op::PushList { src: val_reg }, line);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst,
                    id: BuiltinId::Vec as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Scalar,
                },
                line,
            );
        } else {
            let cur_r = self.cur().alloc_reg();
            self.compile_expr(&args[0], Context::Scalar, cur_r)?;
            let cell_r = self.cur().alloc_reg();
            self.cur().sub.emit(Op::NewCell { dst: cell_r, init: cur_r }, line);
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::PushList { src: cell_r }, line);
            self.cur().sub.emit(Op::PushList { src: off_r }, line);
            self.cur().sub.emit(Op::PushList { src: bits_r }, line);
            self.cur().sub.emit(Op::PushList { src: val_reg }, line);
            self.cur().sub.emit(
                Op::CallBuiltin {
                    dst,
                    id: BuiltinId::Vec as u16,
                    fh_reg: u16::MAX,
                    ctx: Context::Scalar,
                },
                line,
            );
            self.cur().sub.emit(Op::LoadCell { dst: cur_r, cell: cell_r }, line);
            self.compile_assign_target(&args[0], cur_r, line)?;
            self.cur().sub.emit(Op::ClearReg { reg: cell_r }, line);
            self.cur().sub.emit(Op::ClearReg { reg: cur_r }, line);
        }
        self.cur().free_to(mark);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn compile_lvalue_cell_to_reg(&mut self, expr: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
                let tmp = self.cur().alloc_reg();
                self.compile_expr(expr, Context::Void, tmp)?;
                self.cur().free_to(tmp);
                let inner_lhs = match &lhs.kind {
                    ExprKind::Decl { target, .. } => target.as_ref(),
                    _ => lhs.as_ref(),
                };
                return self.compile_lvalue_cell_to_reg(inner_lhs, dst, line);
            }
            ExprKind::Decl { kind, target } => {
                let tmp = self.cur().alloc_reg();
                self.compile_decl(*kind, target, tmp, line)?;
                self.cur().free_to(tmp);
                return self.compile_lvalue_cell_to_reg(target, dst, line);
            }
            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                match self.resolve_var_target(VarSigil::Scalar, name) {
                    VarResolution::Local(r, true) => {
                        self.cur().sub.emit(Op::Move { dst, src: r }, line);
                        return Ok(());
                    }
                    VarResolution::Upvalue(idx) => {
                        self.cur().sub.emit(Op::GetUpvalContainer { dst, idx }, line);
                        return Ok(());
                    }
                    VarResolution::Global(pkg, sym) => {
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        return Ok(());
                    }
                    _ => {}
                }
            }
            ExprKind::Index { target, index, is_hash, is_arrow } => {
                let mark = self.cur().next_reg;
                let saved = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                let tr = self.cur().alloc_reg();
                if !*is_arrow {
                    if let ExprKind::Var { name, .. } = &target.kind {
                        let s = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                        self.emit_load_container_at(target.as_ref() as *const Expr as usize, s, name, tr, line);
                    } else {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    }
                } else {
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                }
                let kr = self.cur().alloc_reg();
                self.compile_expr(index, Context::Scalar, kr)?;
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: tr,
                        key: kr,
                        is_hash: *is_hash,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().sub.emit(Op::PopListRaw { dst }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                self.cur().free_to(mark);
                return Ok(());
            }
            ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
                return self.compile_expr(operand, Context::Scalar, dst);
            }
            _ => {}
        }
        self.compile_expr(expr, Context::Scalar, dst)
    }

    fn emit_lvalue_cell_arg(&mut self, expr: &Expr, line: u32) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Decl { kind, target } => {
                let dummy = self.cur().alloc_reg();
                self.compile_decl(*kind, target, dummy, line)?;
                self.cur().free_to(dummy);
                self.emit_lvalue_cell_arg(target, line)
            }
            ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
                if self.expr_may_clobber_list(expr) {
                    let saved = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                    let dummy = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::Void, dummy)?;
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                } else {
                    let dummy = self.cur().alloc_reg();
                    self.compile_expr(expr, Context::Void, dummy)?;
                    self.cur().free_to(dummy);
                }
                let inner_target = match &lhs.kind {
                    ExprKind::Decl { target, .. } => target.as_ref(),
                    _ => lhs.as_ref(),
                };
                self.emit_lvalue_cell_arg(inner_target, line)
            }
            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                match self.resolve_var_target(VarSigil::Scalar, name) {
                    VarResolution::Local(r, true) => {
                        self.cur().sub.emit(Op::PushList { src: r }, line);
                    }
                    VarResolution::Upvalue(idx) => {
                        let c = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::GetUpvalContainer { dst: c, idx }, line);
                        self.cur().sub.emit(Op::PushList { src: c }, line);
                        self.cur().free_to(c);
                    }
                    VarResolution::Global(pkg, sym) => {
                        let c = self.cur().alloc_reg();
                        self.cur().sub.emit(
                            Op::GetGlobalContainer {
                                dst: c,
                                sigil: GlobalSigil::Scalar,
                                pkg,
                                name: sym,
                            },
                            line,
                        );
                        self.cur().sub.emit(Op::PushList { src: c }, line);
                        self.cur().free_to(c);
                    }
                    _ => {
                        self.compile_list_expr(expr)?;
                    }
                }
                Ok(())
            }
            ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
                let tr = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, tr)?;
                self.cur().sub.emit(
                    Op::PushLvalueElem {
                        target: tr,
                        key: Reg::MAX,
                        is_hash: false,
                        for_sub_call: false,
                    },
                    line,
                );
                self.cur().free_to(tr);
                Ok(())
            }
            ExprKind::Index { target, index, is_hash, is_arrow } => {
                let saved = if self.expr_may_clobber_list(expr) {
                    let s = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::NewArrayFromList { dst: s }, line);
                    Some(s)
                } else {
                    None
                };
                let tr = self.cur().alloc_reg();
                if *is_arrow {
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                } else if let ExprKind::Var { sigil: _, name } = &target.kind {
                    let c_sigil = if *is_hash { VarSigil::Hash } else { VarSigil::Array };
                    self.emit_load_container_at(target.as_ref() as *const Expr as usize, c_sigil, name, tr, line);
                } else {
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
                }
                let kr = self.cur().alloc_reg();
                self.compile_expr(index, Context::Scalar, kr)?;
                if let Some(s) = saved {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: s }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: s }, line);
                }
                self.cur().sub.emit(Op::PushLvalueElem { target: tr, key: kr, is_hash: *is_hash, for_sub_call: false }, line);
                self.cur().free_to(saved.unwrap_or(tr));
                Ok(())
            }
            _ => self.compile_list_expr(expr),
        }
    }

    fn is_bareword_sub(&self, w: &str) -> bool {
        let cur_pkg = self.stack.last().map(|f| f.package).unwrap_or(SymId::MAIN);
        if self.known_bareword_subs.get(&cur_pkg).map_or(false, |s| s.contains(w)) {
            return true;
        }
        if let Some((qpkg_s, qshort_s)) = w.rsplit_once("::") {
            if let (Some(qpkg), Some(qsym)) = (self.interner.get(qpkg_s), self.interner.get(qshort_s)) {
                if self.sub_protos.contains_key(&(qpkg, qsym)) {
                    return true;
                }
            }
            if matches!(
                qpkg_s,
                "Fcntl" | "Socket" | "POSIX" | "Symbol" | "Time::HiRes" | "Scalar::Util" | "List::Util"
            ) {
                return true;
            }
        }
        false
    }

    fn expr_may_clobber_list(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Undef
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Str(_)
            | ExprKind::Qw(_)
            | ExprKind::ArrayLastIdx(_)
            | ExprKind::SpecialConst(_) => false,
            ExprKind::Var { sigil, .. } => *sigil == VarSigil::Code,
            ExprKind::Bareword(w) => {
                BuiltinId::from_name(w).is_some()
                    || self.is_bareword_sub(w)
                    || (self.stack.last().map_or(false, |f| f.bytes_mode)
                        && matches!(w.as_str(), "length" | "ord" | "chr"))
            }
            ExprKind::UndefTarget(e)
            | ExprKind::RefLastIdx(e)
            | ExprKind::Deref { operand: e, .. }
            | ExprKind::Unary { operand: e, .. }
            | ExprKind::Decl { target: e, .. } => self.expr_may_clobber_list(e),
            ExprKind::Binary { lhs, rhs, .. } => {
                self.expr_may_clobber_list(lhs) || self.expr_may_clobber_list(rhs)
            }
            ExprKind::Index { target, index, .. } => {
                matches!(target.kind, ExprKind::Index { .. })
                    || self.expr_may_clobber_list(target)
                    || self.expr_may_clobber_list(index)
            }
            ExprKind::TernaryChain { branches, else_expr } => {
                branches.iter().any(|(c, t, _)| self.expr_may_clobber_list(c) || self.expr_may_clobber_list(t))
                    || self.expr_may_clobber_list(else_expr)
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.expr_may_clobber_list(cond)
                    || self.expr_may_clobber_list(then_expr)
                    || self.expr_may_clobber_list(else_expr)
            }
            ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
                InterpPart::Expr(e) => self.expr_may_clobber_list(e),
                InterpPart::Lit(_) | InterpPart::CaseMode(_) => false,
            }),
            ExprKind::List(items) => items.iter().any(|it| self.expr_may_clobber_list(it)),
            ExprKind::HashRef(items) => {
                if items.len() == 2 {
                    if let ExprKind::Str(k) = &items[0].kind {
                        if k.len() <= 6 {
                            return self.expr_may_clobber_list(&items[1]);
                        }
                    }
                } else if items.len() == 4 {
                    if let (ExprKind::Str(k1), ExprKind::Str(k2)) = (&items[0].kind, &items[2].kind) {
                        if k1.len() <= 6 && k2.len() <= 6 {
                            return self.expr_may_clobber_list(&items[1])
                                || self.expr_may_clobber_list(&items[3]);
                        }
                    }
                }
                true
            }
            ExprKind::Call { .. }
            | ExprKind::MethodCall { .. }
            | ExprKind::ArrayRef(_)
            | ExprKind::Slice { .. }
            | ExprKind::DoBlock(_)
            | ExprKind::DoFile(_)
            | ExprKind::EvalBlock(_)
            | ExprKind::EvalStr(_) | ExprKind::EvalBytes(_)
            | ExprKind::Match { .. }
            | ExprKind::Subst { .. }
            | ExprKind::Translit { .. }
            | ExprKind::Qr(_)
            | ExprKind::Readline(_)
            | ExprKind::GlobLit(_)
            | ExprKind::Qx(_)
            | ExprKind::Map { .. }
            | ExprKind::Grep { .. }
            | ExprKind::Sort { .. }
            | ExprKind::AnonSub { .. }
            | ExprKind::Return(_)
            | ExprKind::GotoSub(_)
            | ExprKind::Last(_)
            | ExprKind::Next(_)
            | ExprKind::Redo(_)
            | ExprKind::Require(_) => true,
        }
    }

    #[cold]
    #[inline(never)]
    fn compile_map_grep(
        &mut self,
        is_map: bool,
        block_or_expr: &BlockOrExpr,
        list: &[Expr],
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        self.compile_map_grep_into(is_map, block_or_expr, list, None, ctx, dst, line)
    }

    #[cold]
    #[inline(never)]
    fn compile_map_grep_into(
        &mut self,
        is_map: bool,
        block_or_expr: &BlockOrExpr,
        list: &[Expr],
        target_arr: Option<Reg>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        let base_mark = self.cur().next_reg;
        let out_arr = if let Some(tr) = target_arr {
            tr
        } else {
            let r = self.cur().alloc_reg();
            self.cur().sub.emit(Op::NewArray { dst: r }, line);
            r
        };

        // Save $_ (pure call-free map/grep avoids SaveLocalGlobal outer bailout & LocalUndo churn!)
        let pure_no_call = block_or_expr_is_pure_no_call(block_or_expr);
        let saved_underscore_reg = if pure_no_call {
            let sr = self.cur().alloc_reg();
            self.cur().sub.emit(
                Op::LoadGlobal {
                    dst: sr,
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                },
                line,
            );
            Some(sr)
        } else {
            self.cur().sub.emit(Op::PushLocalMark, line);
            self.cur().sub.emit(
                Op::SaveLocalGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                },
                line,
            );
            None
        };

        let range_spec = if list.len() == 1 {
            if let ExprKind::Binary { op: BinOp::Range, lhs, rhs } = &list[0].kind {
                if let ExprKind::Int(start_n) = lhs.kind {
                    if (INT48_MIN..=INT48_MAX).contains(&start_n) {
                        Some((start_n, rhs.as_ref()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (src_arr_opt, idx_r, limit_r_opt, item_r, loop_start, end_j) = if let Some((start_n, rhs)) = range_spec {
            let idx_r = self.cur().alloc_reg();
            let start_c = self.cur().sub.add_const_val(Value::from_i48_unchecked(start_n));
            self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: start_c }, line);
            let limit_r = self.cur().alloc_reg();
            self.compile_expr(rhs, Context::Scalar, limit_r)?;
            let end_j = self.cur().sub.emit(
                Op::JumpUnlessNumCmp {
                    cmp: 1, // <=
                    a: idx_r,
                    b: limit_r,
                    target: 0,
                },
                line,
            );
            let loop_start = self.cur().sub.ops.len() as u32;
            (None, idx_r, Some(limit_r), idx_r, loop_start, end_j)
        } else {
            let src_arr = self.cur().alloc_reg();
            self.compile_list_args(list, line)?;
            self.cur().sub.emit(Op::NewArrayFromList { dst: src_arr }, line);
            let idx_r = self.cur().alloc_reg();
            let item_r = self.cur().alloc_reg();
            let zero = self.cur().sub.add_const_val(Value::ZERO);
            self.cur().sub.emit(Op::LoadConst { dst: idx_r, idx: zero }, line);
            let loop_start = self.cur().sub.ops.len() as u32;
            let end_j = self.cur().sub.emit(
                Op::ForeachIter {
                    idx_reg: idx_r,
                    list_arr: src_arr,
                    item_dst: item_r,
                    end_target: 0,
                },
                line,
            );
            (Some(src_arr), idx_r, None, item_r, loop_start, end_j)
        };
        self.cur().sub.emit(
            Op::StoreGlobal {
                sigil: GlobalSigil::Scalar,
                pkg: SymId::MAIN,
                name: SymId::UNDERSCORE,
                src: item_r,
            },
            line,
        );

        let alias_arr_reg = if limit_r_opt.is_none() && list.len() == 1 {
            if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &list[0].kind {
                if arr_name != "_" {
                    let ar = self.cur().alloc_reg();
                    self.emit_load_container_at(&list[0] as *const Expr as usize, VarSigil::Array, arr_name, ar, line);
                    Some(ar)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let res_r = self.cur().alloc_reg();
        if is_map {
            match block_or_expr {
                BlockOrExpr::Block(stmts) => {
                    self.compile_block_stmts(stmts, Context::List, res_r, true)?;
                }
                BlockOrExpr::Expr(e) => {
                    self.compile_expr(e, Context::List, res_r)?;
                }
            }
            // Push scalar result (or list results if expr/block produced list)
            let is_multi = match block_or_expr {
                BlockOrExpr::Expr(e) => expr_is_list_capable(e),
                BlockOrExpr::Block(stmts) => stmts_is_list_capable(stmts),
            };
            if is_multi {
                self.cur().sub.emit(Op::ArrayExtendList { arr: out_arr }, line);
            } else {
                self.cur().sub.emit(Op::ArrayPush { arr: out_arr, val: res_r }, line);
            }
        } else {
            match block_or_expr {
                BlockOrExpr::Block(stmts) => {
                    self.compile_block_stmts(stmts, Context::Scalar, res_r, true)?;
                }
                BlockOrExpr::Expr(e) => {
                    self.compile_expr(e, Context::Scalar, res_r)?;
                }
            }
            let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: res_r, target: 0 }, line);
            let cur_u = self.cur().alloc_reg();
            self.cur().sub.emit(
                Op::LoadGlobal {
                    dst: cur_u,
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                },
                line,
            );
            self.cur().sub.emit(Op::ArrayPush { arr: out_arr, val: cur_u }, line);
            self.cur().free_to(cur_u);
            let after_push = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(skip, after_push);
        }
        if let Some(ar) = alias_arr_reg {
            let prev_idx = self.cur().alloc_reg();
            let one_r = self.cur().alloc_reg();
            let cur_u = self.cur().alloc_reg();
            let one_c = self.cur().sub.add_const_val(Value::ONE);
            self.cur().sub.emit(Op::LoadConst { dst: one_r, idx: one_c }, line);
            self.cur().sub.emit(Op::Sub { dst: prev_idx, a: idx_r, b: one_r }, line);
            self.cur().sub.emit(
                Op::LoadGlobal {
                    dst: cur_u,
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                },
                line,
            );
            self.cur().sub.emit(
                Op::IndexSet {
                    target: ar,
                    key: prev_idx,
                    val: cur_u,
                    is_hash: false,
                },
                line,
            );
            self.cur().free_to(prev_idx);
        }

        if let Some(limit_r) = limit_r_opt {
            self.cur().sub.emit(
                Op::ForIntStep {
                    idx: idx_r,
                    limit: limit_r,
                    step: 1,
                    inclusive: true,
                    loop_target: loop_start,
                },
                line,
            );
        } else {
            self.cur().sub.emit(Op::Jump { target: loop_start }, line);
        }
        let end = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(end_j, end);

        if let Some(sr) = saved_underscore_reg {
            self.cur().sub.emit(
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src: sr,
                },
                line,
            );
        } else {
            self.cur().sub.emit(Op::PopLocalMark, line);
        }

        if ctx == Context::List {
            self.cur().sub.emit(Op::ClearList, line);
            self.cur().sub.emit(Op::ArrayToList { arr: out_arr }, line);
        }
        if ctx != Context::Void {
            self.cur().sub.emit(Op::ArrayLen { dst, arr: out_arr }, line);
        }
        if let Some(src_arr) = src_arr_opt {
            self.cur().sub.emit(Op::ClearReg { reg: src_arr }, line);
        }
        if target_arr.is_none() {
            self.cur().sub.emit(Op::ClearReg { reg: out_arr }, line);
        }
        self.cur().free_to(base_mark);
        Ok(())
    }
}

#[derive(Clone)]
enum VarResolution {
    Local(Reg, bool),
    Upvalue(u16),
    Global(SymId, SymId),
    ArgsArray,
    Capture(u16),
}

fn to_global_sigil(s: VarSigil) -> GlobalSigil {
    match s {
        VarSigil::Scalar => GlobalSigil::Scalar,
        VarSigil::Array => GlobalSigil::Array,
        VarSigil::Hash => GlobalSigil::Hash,
        VarSigil::Code => GlobalSigil::Code,
        VarSigil::Glob => GlobalSigil::Glob,
    }
}

fn is_signature_not_proto(p: &str) -> bool {
    let bytes = p.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' || b == b',' {
            return true;
        }
        if matches!(b, b'$' | b'@' | b'%') {
            if let Some(&nb) = bytes.get(i + 1) {
                if nb.is_ascii_alphabetic() {
                    return true;
                }
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
fn is_strict_vars_exempt(sigil: VarSigil, name: &str) -> bool {
    (sigil == VarSigil::Hash && name == "Config")
        || matches!(
            name,
            "_" | "a" | "b"
                | "AUTOLOAD"
                | "BEGIN"
                | "CHECK"
                | "INIT"
                | "UNITCHECK"
                | "END"
                | "DESTROY"
                | "ISA"
                | "EXPORT"
                | "EXPORT_OK"
                | "EXPORT_TAGS"
                | "EXPORT_FAIL"
                | "VERSION"
                | "FIELDS"
                | "OVERLOAD"
                | "INC"
                | "ENV"
                | "SIG"
                | "ARGV"
                | "ARGVOUT"
                | "STDIN"
                | "STDOUT"
                | "STDERR"
                | "DATA"
                | "F"
                | "TODO"
        )
        || name.starts_with('^')
        || name.bytes().all(|b| b.is_ascii_digit())
        || name.chars().all(|c| !c.is_alphanumeric() && c != '_')
}

fn is_always_global_var(sigil: VarSigil, name: &str) -> bool {
    if name.starts_with('^') {
        return true;
    }
    match (sigil, name) {
        (VarSigil::Scalar, "_" | "@" | "!" | "?" | "$" | "0" | "/" | "\\" | "," | "\"" | "|" | "." | "^O" | "^V" | "]" | "&" | "`" | "'" | "+" | "^X" | "^A" | "~" | "^" | "=" | "-" | "%" | "^W" | "^E" | "^H" | "^S" | "^T" | "^F" | "^I" | "^L" | "^M" | "^P" | "^R" | ":" | ";" | "<" | ">" | "(" | ")" | "[") => true,
        (VarSigil::Array, "ARGV" | "INC" | "_" | "F" | "+" | "-") => true,
        (VarSigil::Hash, "ENV" | "INC" | "SIG" | "+" | "-" | "!" | "^H") => true,
        _ => false,
    }
}

/// Pre-scan AST to find which lexical scalar variables are captured by inner `sub { ... }`.
/// Only captured variables are boxed into `ScalarCell`; all others stay in flat unboxed registers!
fn mark_scalar_cell_lvalue(expr: &Expr, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &expr.kind {
        ExprKind::Decl { target, .. } => mark_scalar_cell_lvalue(target, captured),
        ExprKind::Binary { op: BinOp::Assign, lhs, .. } => mark_scalar_cell_lvalue(lhs, captured),
        ExprKind::List(items) => {
            for it in items {
                mark_scalar_cell_lvalue(it, captured);
            }
        }
        ExprKind::Var { sigil: VarSigil::Scalar, name } => {
            captured.insert((VarSigil::Scalar, name.clone()));
        }
        ExprKind::Deref { sigil: VarSigil::Scalar, operand } => {
            if let ExprKind::Bareword(name) = &operand.kind {
                captured.insert((VarSigil::Scalar, name.clone()));
            }
        }
        ExprKind::Call { callee, args, filehandle: None }
            if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr") && !args.is_empty() =>
        {
            mark_scalar_cell_lvalue(&args[0], captured);
        }
        _ => {}
    }
}
fn collect_captured_in_stmts(stmts: &[Stmt]) -> FxHashSet<(VarSigil, String)> {
    let mut captured = FxHashSet::default();
    let mut has_eval_str = false;
    for s in stmts {
        scan_stmt_for_closures(s, &mut captured);
        if stmt_has_eval_str(s) {
            has_eval_str = true;
        }
    }
    if has_eval_str {
        for s in stmts {
            collect_scalar_decls_stmt(s, &mut captured);
        }
    }
    captured
}

fn stmt_has_eval_str(s: &Stmt) -> bool {
    match &s.kind {
        StmtKind::Expr(e) => expr_has_eval_str(e),
        StmtKind::Block(bs) | StmtKind::PhaseBlock { body: bs, .. } => bs.iter().any(stmt_has_eval_str),
        StmtKind::BlockContinue { body, continue_block } => body.iter().any(stmt_has_eval_str) || continue_block.iter().any(stmt_has_eval_str),
        StmtKind::Labeled { stmt, .. } => stmt_has_eval_str(stmt),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            expr_has_eval_str(cond)
                || then_block.iter().any(stmt_has_eval_str)
                || elsifs.iter().any(|(c, b)| expr_has_eval_str(c) || b.iter().any(stmt_has_eval_str))
                || else_block.as_ref().map(|b| b.iter().any(stmt_has_eval_str)).unwrap_or(false)
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            expr_has_eval_str(cond) || body.iter().any(stmt_has_eval_str) || continue_block.as_ref().map(|b| b.iter().any(stmt_has_eval_str)).unwrap_or(false)
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            init.as_deref().map(expr_has_eval_str).unwrap_or(false)
                || cond.as_deref().map(expr_has_eval_str).unwrap_or(false)
                || step.as_deref().map(expr_has_eval_str).unwrap_or(false)
                || body.iter().any(stmt_has_eval_str)
                || continue_block.as_ref().map(|b| b.iter().any(stmt_has_eval_str)).unwrap_or(false)
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            expr_has_eval_str(list) || body.iter().any(stmt_has_eval_str) || continue_block.as_ref().map(|b| b.iter().any(stmt_has_eval_str)).unwrap_or(false)
        }
        StmtKind::Modifier { stmt, expr, .. } => stmt_has_eval_str(stmt) || expr_has_eval_str(expr),
        StmtKind::Package { block: Some(bs), .. } => bs.iter().any(stmt_has_eval_str),
        _ => false,
    }
}

fn expr_has_eval_str(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::EvalStr(_) | ExprKind::EvalBytes(_) => true,
        ExprKind::Subst { subst, .. } if subst.eval_depth >= 2 => true,
        ExprKind::Subst { target, subst, .. } => {
            target.as_ref().map(|t| expr_has_eval_str(t)).unwrap_or(false)
                || subst.pattern_interp.as_ref().map(|ps| ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_has_eval_str(ex)))).unwrap_or(false)
                || subst.replace_interp.as_ref().map(|ps| ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_has_eval_str(ex)))).unwrap_or(false)
                || subst.replace_eval.as_ref().map(|ex| expr_has_eval_str(ex)).unwrap_or(false)
        }
        ExprKind::Match { target, regex, .. } => {
            target.as_ref().map(|t| expr_has_eval_str(t)).unwrap_or(false)
                || regex.interp_parts.as_ref().map(|ps| ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_has_eval_str(ex)))).unwrap_or(false)
        }
        ExprKind::Qr(regex) => {
            regex.interp_parts.as_ref().map(|ps| ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_has_eval_str(ex)))).unwrap_or(false)
        }
        ExprKind::Binary { lhs, rhs, .. } => expr_has_eval_str(lhs) || expr_has_eval_str(rhs),
        ExprKind::Unary { operand, .. }
        | ExprKind::Deref { operand, .. }
        | ExprKind::Decl { target: operand, .. }
        | ExprKind::GotoSub(operand)
        | ExprKind::Require(operand)
        | ExprKind::UndefTarget(operand)
        | ExprKind::RefLastIdx(operand)
        | ExprKind::Qx(operand)
        | ExprKind::DoFile(operand) => expr_has_eval_str(operand),
        ExprKind::Readline(Some(operand)) | ExprKind::Return(Some(operand)) => expr_has_eval_str(operand),
        ExprKind::Ternary { cond, then_expr, else_expr } => expr_has_eval_str(cond) || expr_has_eval_str(then_expr) || expr_has_eval_str(else_expr),
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => xs.iter().any(expr_has_eval_str),
        ExprKind::Call { callee, args, .. } => expr_has_eval_str(callee) || args.iter().any(expr_has_eval_str),
        ExprKind::MethodCall { invocant, args, .. } => expr_has_eval_str(invocant) || args.iter().any(expr_has_eval_str),
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => bs.iter().any(stmt_has_eval_str),
        ExprKind::AnonSub { body, .. } => body.iter().any(stmt_has_eval_str),
        ExprKind::Index { target, index, .. } => expr_has_eval_str(target) || expr_has_eval_str(index),
        ExprKind::Slice { target, indices, .. } => expr_has_eval_str(target) || expr_has_eval_str(indices),
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            (match block_or_expr {
                BlockOrExpr::Block(bs) => bs.iter().any(stmt_has_eval_str),
                BlockOrExpr::Expr(ex) => expr_has_eval_str(ex),
            }) || list.iter().any(expr_has_eval_str)
        }
        ExprKind::Sort { cmp, list } => {
            (match cmp {
                Some(SortCmp::Block(bs)) => bs.iter().any(stmt_has_eval_str),
                _ => false,
            }) || list.iter().any(expr_has_eval_str)
        }
        ExprKind::InterpStr(ps) => ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_has_eval_str(ex))),
        _ => false,
    }
}

fn collect_scalar_decls_stmt(s: &Stmt, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &s.kind {
        StmtKind::Expr(e) => collect_scalar_decls_expr(e, captured),
        StmtKind::Block(bs) => { for st in bs { collect_scalar_decls_stmt(st, captured); } }
        StmtKind::BlockContinue { body, continue_block } => {
            for st in body { collect_scalar_decls_stmt(st, captured); }
            for st in continue_block { collect_scalar_decls_stmt(st, captured); }
        }
        StmtKind::Labeled { stmt, .. } => collect_scalar_decls_stmt(stmt, captured),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            collect_scalar_decls_expr(cond, captured);
            for st in then_block { collect_scalar_decls_stmt(st, captured); }
            for (c, b) in elsifs { collect_scalar_decls_expr(c, captured); for st in b { collect_scalar_decls_stmt(st, captured); } }
            if let Some(b) = else_block { for st in b { collect_scalar_decls_stmt(st, captured); } }
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            collect_scalar_decls_expr(cond, captured);
            for st in body { collect_scalar_decls_stmt(st, captured); }
            if let Some(b) = continue_block { for st in b { collect_scalar_decls_stmt(st, captured); } }
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            if let Some(e) = init { collect_scalar_decls_expr(e, captured); }
            if let Some(e) = cond { collect_scalar_decls_expr(e, captured); }
            if let Some(e) = step { collect_scalar_decls_expr(e, captured); }
            for st in body { collect_scalar_decls_stmt(st, captured); }
            if let Some(b) = continue_block { for st in b { collect_scalar_decls_stmt(st, captured); } }
        }
        StmtKind::Foreach { var, list, body, continue_block, .. } => {
            if let Some(v) = var { collect_scalar_decls_expr(v, captured); }
            collect_scalar_decls_expr(list, captured);
            for st in body { collect_scalar_decls_stmt(st, captured); }
            if let Some(b) = continue_block { for st in b { collect_scalar_decls_stmt(st, captured); } }
        }
        StmtKind::Modifier { stmt, expr, .. } => { collect_scalar_decls_stmt(stmt, captured); collect_scalar_decls_expr(expr, captured); }
        StmtKind::Package { block: Some(bs), .. } => { for st in bs { collect_scalar_decls_stmt(st, captured); } }
        _ => {}
    }
}

fn collect_scalar_decls_expr(e: &Expr, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &e.kind {
        ExprKind::Decl { kind: DeclKind::My | DeclKind::State, target } => mark_scalar_cell_lvalue(target, captured),
        ExprKind::Binary { lhs, rhs, .. } => { collect_scalar_decls_expr(lhs, captured); collect_scalar_decls_expr(rhs, captured); }
        ExprKind::Unary { operand, .. }
        | ExprKind::Deref { operand, .. }
        | ExprKind::GotoSub(operand)
        | ExprKind::Require(operand)
        | ExprKind::UndefTarget(operand)
        | ExprKind::RefLastIdx(operand)
        | ExprKind::Qx(operand)
        | ExprKind::DoFile(operand) => collect_scalar_decls_expr(operand, captured),
        ExprKind::Readline(Some(operand)) | ExprKind::Return(Some(operand)) => collect_scalar_decls_expr(operand, captured),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            collect_scalar_decls_expr(cond, captured);
            collect_scalar_decls_expr(then_expr, captured);
            collect_scalar_decls_expr(else_expr, captured);
        }
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
            for x in xs { collect_scalar_decls_expr(x, captured); }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_scalar_decls_expr(callee, captured);
            for a in args { collect_scalar_decls_expr(a, captured); }
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            collect_scalar_decls_expr(invocant, captured);
            for a in args { collect_scalar_decls_expr(a, captured); }
        }
        ExprKind::Index { target, index, .. } => {
            collect_scalar_decls_expr(target, captured);
            collect_scalar_decls_expr(index, captured);
        }
        ExprKind::Slice { target, indices, .. } => {
            collect_scalar_decls_expr(target, captured);
            collect_scalar_decls_expr(indices, captured);
        }
        ExprKind::InterpStr(parts) => {
            for p in parts {
                if let InterpPart::Expr(ex) = p { collect_scalar_decls_expr(ex, captured); }
            }
        }
        ExprKind::Subst { target, subst, .. } => {
            if let Some(t) = target { collect_scalar_decls_expr(t, captured); }
            if let Some(ps) = &subst.pattern_interp {
                for p in ps {
                    if let InterpPart::Expr(ex) = p { collect_scalar_decls_expr(ex, captured); }
                }
            }
            if let Some(ps) = &subst.replace_interp {
                for p in ps {
                    if let InterpPart::Expr(ex) = p { collect_scalar_decls_expr(ex, captured); }
                }
            }
            if let Some(ex) = &subst.replace_eval {
                collect_scalar_decls_expr(ex, captured);
            }
        }
        ExprKind::Match { target, regex, .. } => {
            if let Some(t) = target { collect_scalar_decls_expr(t, captured); }
            if let Some(ps) = &regex.interp_parts {
                for p in ps {
                    if let InterpPart::Expr(ex) = p { collect_scalar_decls_expr(ex, captured); }
                }
            }
        }
        ExprKind::Qr(regex) => {
            if let Some(ps) = &regex.interp_parts {
                for p in ps {
                    if let InterpPart::Expr(ex) = p { collect_scalar_decls_expr(ex, captured); }
                }
            }
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            match block_or_expr {
                BlockOrExpr::Block(bs) => { for st in bs { collect_scalar_decls_stmt(st, captured); } }
                BlockOrExpr::Expr(ex) => collect_scalar_decls_expr(ex, captured),
            }
            for x in list { collect_scalar_decls_expr(x, captured); }
        }
        ExprKind::Sort { cmp, list } => {
            if let Some(SortCmp::Block(bs)) = cmp {
                for st in bs { collect_scalar_decls_stmt(st, captured); }
            }
            for x in list { collect_scalar_decls_expr(x, captured); }
        }
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => { for st in bs { collect_scalar_decls_stmt(st, captured); } }
        _ => {}
    }
}

#[inline(never)]
fn stmts_safe_direct_foreach(
    body: &[Stmt],
    continue_block: Option<&[Stmt]>,
    loop_var: &str,
    container_sigil: VarSigil,
    container_name: &str,
) -> bool {
    body.iter().all(|s| stmt_safe_direct_foreach(s, loop_var, container_sigil, container_name))
        && continue_block
            .map(|cb| cb.iter().all(|s| stmt_safe_direct_foreach(s, loop_var, container_sigil, container_name)))
            .unwrap_or(true)
}

fn stmt_safe_direct_foreach(s: &Stmt, lv: &str, cs: VarSigil, cn: &str) -> bool {
    match &s.kind {
        StmtKind::Empty | StmtKind::SetFile(_) => true,
        StmtKind::Expr(e) => expr_safe_direct_foreach(e, lv, cs, cn),
        StmtKind::Block(bs) => bs.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn)),
        StmtKind::BlockContinue { body, continue_block } => {
            body.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                && continue_block.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
        }
        StmtKind::Labeled { stmt, .. } => stmt_safe_direct_foreach(stmt, lv, cs, cn),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            expr_safe_direct_foreach(cond, lv, cs, cn)
                && then_block.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                && elsifs.iter().all(|(c, b)| {
                    expr_safe_direct_foreach(c, lv, cs, cn)
                        && b.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                })
                && else_block
                    .as_ref()
                    .map(|b| b.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn)))
                    .unwrap_or(true)
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            expr_safe_direct_foreach(cond, lv, cs, cn)
                && body.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                && continue_block
                    .as_ref()
                    .map(|b| b.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn)))
                    .unwrap_or(true)
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            init.as_ref().map(|e| expr_safe_direct_foreach(e, lv, cs, cn)).unwrap_or(true)
                && cond.as_ref().map(|e| expr_safe_direct_foreach(e, lv, cs, cn)).unwrap_or(true)
                && step.as_ref().map(|e| expr_safe_direct_foreach(e, lv, cs, cn)).unwrap_or(true)
                && body.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                && continue_block
                    .as_ref()
                    .map(|b| b.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn)))
                    .unwrap_or(true)
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            expr_safe_direct_foreach(list, lv, cs, cn)
                && body.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn))
                && continue_block
                    .as_ref()
                    .map(|b| b.iter().all(|st| stmt_safe_direct_foreach(st, lv, cs, cn)))
                    .unwrap_or(true)
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            stmt_safe_direct_foreach(stmt, lv, cs, cn) && expr_safe_direct_foreach(expr, lv, cs, cn)
        }
        StmtKind::SubDef { .. }
        | StmtKind::SubDecl { .. }
        | StmtKind::PhaseBlock { .. }
        | StmtKind::Package { .. }
        | StmtKind::Use { .. }
        | StmtKind::Given { .. }
        | StmtKind::TryCatch { .. }
        | StmtKind::When { .. }
        | StmtKind::Default { .. }
        | StmtKind::Break
        | StmtKind::ContinueWhen
        | StmtKind::FormatDef { .. } => {
            false
        }
    }
}

fn expr_targets_var(e: &Expr, sig: VarSigil, name: &str) -> bool {
    match &e.kind {
        ExprKind::Var { sigil, name: vn } => *sigil == sig && vn == name,
        ExprKind::Decl { target, .. } => expr_targets_var(target, sig, name),
        ExprKind::List(xs) => xs.iter().any(|x| expr_targets_var(x, sig, name)),
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            expr_targets_var(lhs, sig, name) || expr_targets_var(rhs, sig, name)
        }
        ExprKind::Index { target, .. }
        | ExprKind::Slice { target, .. }
        | ExprKind::Deref { operand: target, .. } => {
            expr_targets_var(target, sig, name)
        }
        _ => false,
    }
}

fn expr_safe_direct_foreach(e: &Expr, lv: &str, cs: VarSigil, cn: &str) -> bool {
    match &e.kind {
        ExprKind::Undef
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Qw(_)
        | ExprKind::Var { .. }
        | ExprKind::ArrayLastIdx(_)
        | ExprKind::Last(_)
        | ExprKind::Next(_)
        | ExprKind::Redo(_) => true,
        ExprKind::InterpStr(parts) => parts.iter().all(|p| match p {
            crate::ast::InterpPart::Lit(_) | crate::ast::InterpPart::CaseMode(_) => true,
            crate::ast::InterpPart::Expr(ex) => expr_safe_direct_foreach(ex, lv, cs, cn),
        }),
        ExprKind::RefLastIdx(inner) | ExprKind::Deref { operand: inner, .. } => {
            expr_safe_direct_foreach(inner, lv, cs, cn)
        }
        ExprKind::Decl { target, .. } => expr_safe_direct_foreach(target, lv, cs, cn),
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
            xs.iter().all(|x| expr_safe_direct_foreach(x, lv, cs, cn))
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let is_assign = matches!(
                op,
                BinOp::Assign
                    | BinOp::AddAssign
                    | BinOp::SubAssign
                    | BinOp::MulAssign
                    | BinOp::DivAssign
                    | BinOp::ModAssign
                    | BinOp::PowAssign
                    | BinOp::ConcatAssign
                    | BinOp::BitAndAssign
                    | BinOp::BitOrAssign
                    | BinOp::BitXorAssign
                    | BinOp::StrBitAndAssign
                    | BinOp::StrBitOrAssign
                    | BinOp::StrBitXorAssign
                    | BinOp::ShlAssign
                    | BinOp::ShrAssign
                    | BinOp::AndAssign
                    | BinOp::OrAssign
                    | BinOp::DefOrAssign
                    | BinOp::RepeatAssign
            );
            if is_assign
                && (expr_targets_var(lhs, VarSigil::Scalar, lv) || expr_targets_var(lhs, cs, cn))
            {
                return false;
            }
            expr_safe_direct_foreach(lhs, lv, cs, cn) && expr_safe_direct_foreach(rhs, lv, cs, cn)
        }
        ExprKind::Unary { op, operand } => {
            if matches!(op, UnOp::Ref | UnOp::PreInc | UnOp::PostInc | UnOp::PreDec | UnOp::PostDec) {
                if *op == UnOp::Ref
                    || expr_targets_var(operand, VarSigil::Scalar, lv)
                    || expr_targets_var(operand, cs, cn)
                {
                    return false;
                }
            }
            expr_safe_direct_foreach(operand, lv, cs, cn)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_safe_direct_foreach(cond, lv, cs, cn)
                && expr_safe_direct_foreach(then_expr, lv, cs, cn)
                && expr_safe_direct_foreach(else_expr, lv, cs, cn)
        }
        ExprKind::Index { target, index, .. } => {
            expr_safe_direct_foreach(target, lv, cs, cn) && expr_safe_direct_foreach(index, lv, cs, cn)
        }
        ExprKind::Slice { target, indices, .. } => {
            expr_safe_direct_foreach(target, lv, cs, cn) && expr_safe_direct_foreach(indices, lv, cs, cn)
        }
        _ => false,
    }
}

fn stmt_assigns_array(s: &Stmt, target: &str) -> bool {
    match &s.kind {
        StmtKind::Expr(e) => expr_assigns_array(e, target),
        StmtKind::Block(bs) => bs.iter().any(|st| stmt_assigns_array(st, target)),
        StmtKind::Modifier { stmt, .. } => stmt_assigns_array(stmt, target),
        StmtKind::If { then_block, elsifs, else_block, .. }
        | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
            then_block.iter().any(|st| stmt_assigns_array(st, target))
                || elsifs.iter().any(|(_, b)| b.iter().any(|st| stmt_assigns_array(st, target)))
                || else_block.as_ref().map(|b| b.iter().any(|st| stmt_assigns_array(st, target))).unwrap_or(false)
        }
        _ => false,
    }
}

fn expr_assigns_array(e: &Expr, target: &str) -> bool {
    match &e.kind {
        ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
            matches!(&lhs.kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == target)
        }
        ExprKind::UndefTarget(inner) => {
            matches!(&inner.kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == target)
        }
        ExprKind::Call { callee, args, .. } => {
            matches!(&callee.kind, ExprKind::Bareword(w) if matches!(w.as_str(), "pop" | "shift" | "splice" | "push" | "unshift"))
                && args.first().map(|a| matches!(&a.kind, ExprKind::Var { sigil: VarSigil::Array, name } if name == target)).unwrap_or(false)
        }
        _ => false,
    }
}

fn push_decl_target_bound(e: &Expr, bound: &mut Vec<(VarSigil, String)>) {
    match &e.kind {
        ExprKind::Var { sigil, name } => bound.push((*sigil, name.clone())),
        ExprKind::List(xs) => {
            for x in xs {
                push_decl_target_bound(x, bound);
            }
        }
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            push_decl_target_bound(lhs, bound);
            push_decl_target_bound(rhs, bound);
        }
        _ => {}
    }
}

fn scan_stmt_for_closures(s: &Stmt, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &s.kind {
        StmtKind::Empty => {}
        StmtKind::Expr(e) => {
            let mut bound = Vec::new();
            scan_expr_for_closures(e, false, false, &mut bound, captured);
        }
        StmtKind::BlockContinue { body, continue_block } => {
            for st in body { scan_stmt_for_closures(st, captured); }
            for st in continue_block { scan_stmt_for_closures(st, captured); }
        }
        StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
            if matches!(s.kind, StmtKind::SubDef { .. }) {
                let use_bound = !bs.iter().any(stmt_has_eval_str);
                let mut bound = Vec::new();
                for st in bs {
                    scan_stmt_refs(st, use_bound, &mut bound, captured);
                }
            } else {
                for st in bs {
                    scan_stmt_for_closures(st, captured);
                }
            }
        }
        StmtKind::Labeled { stmt, .. } => scan_stmt_for_closures(stmt, captured),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            let mut bound = Vec::new();
            scan_expr_for_closures(cond, false, false, &mut bound, captured);
            for st in then_block {
                scan_stmt_for_closures(st, captured);
            }
            for (ec, eb) in elsifs {
                scan_expr_for_closures(ec, false, false, &mut bound, captured);
                for st in eb {
                    scan_stmt_for_closures(st, captured);
                }
            }
            if let Some(eb) = else_block {
                for st in eb {
                    scan_stmt_for_closures(st, captured);
                }
            }
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            let mut bound = Vec::new();
            scan_expr_for_closures(cond, false, false, &mut bound, captured);
            for st in body {
                scan_stmt_for_closures(st, captured);
            }
            if let Some(cb) = continue_block {
                for st in cb {
                    scan_stmt_for_closures(st, captured);
                }
            }
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            let mut bound = Vec::new();
            if let Some(e) = init { scan_expr_for_closures(e, false, false, &mut bound, captured); }
            if let Some(e) = cond { scan_expr_for_closures(e, false, false, &mut bound, captured); }
            if let Some(e) = step { scan_expr_for_closures(e, false, false, &mut bound, captured); }
            for st in body { scan_stmt_for_closures(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_for_closures(st, captured); } }
        }
        StmtKind::Foreach { var, decl, list, body, continue_block, .. } => {
            let mut list_has_substr = false;
            let mut flat_items: Vec<&Expr> = Vec::new();
            flatten_comma_refs(list, &mut flat_items);
            for it in &flat_items {
                if let ExprKind::Call { callee, args: sargs, filehandle: None } = &it.kind {
                    if matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                        && (sargs.len() == 2 || sargs.len() == 3)
                        && is_mutable_substr_target(&sargs[0])
                    {
                        list_has_substr = true;
                        mark_scalar_cell_lvalue(&sargs[0], captured);
                    }
                }
            }
            if list_has_substr {
                for it in &flat_items {
                    if matches!(it.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) {
                        mark_scalar_cell_lvalue(it, captured);
                    }
                }
            }
            if *decl == Some(DeclKind::My) {
                if let Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name: lvn }, .. }) = var.as_deref() {
                    if list_has_substr {
                        captured.insert((VarSigil::Scalar, lvn.clone()));
                    }
                    let single_item = match &list.kind {
                        ExprKind::List(items) if items.len() == 1 => &items[0],
                        _ => list.as_ref(),
                    };
                    match &single_item.kind {
                        ExprKind::Decl { kind: DeclKind::My, target }
                            if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) =>
                        {
                            captured.insert((VarSigil::Scalar, lvn.clone()));
                            mark_scalar_cell_lvalue(target, captured);
                        }
                        ExprKind::Index { .. } => {
                            captured.insert((VarSigil::Scalar, lvn.clone()));
                        }
                        _ => {}
                    }
                }
            }
            let mut bound = Vec::new();
            scan_expr_for_closures(list, false, false, &mut bound, captured);
            for st in body { scan_stmt_for_closures(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_for_closures(st, captured); } }
        }
        StmtKind::Package { block: Some(bs), .. } => {
            for st in bs { scan_stmt_for_closures(st, captured); }
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            let mut bound = Vec::new();
            scan_stmt_for_closures(stmt, captured);
            scan_expr_for_closures(expr, false, false, &mut bound, captured);
        }
        StmtKind::FormatDef { lines, .. } => {
            let mut bound = Vec::new();
            for (_, exprs) in lines {
                for e in exprs {
                    scan_expr_for_closures(e, true, false, &mut bound, captured);
                }
            }
        }
        StmtKind::TryCatch { try_body, catch_body, .. } => {
            for st in try_body {
                scan_stmt_for_closures(st, captured);
            }
            for st in catch_body {
                scan_stmt_for_closures(st, captured);
            }
        }
        StmtKind::Given { topic, body } | StmtKind::When { cond: topic, body } => {
            let mut bound = Vec::new();
            scan_expr_for_closures(topic, false, false, &mut bound, captured);
            for st in body {
                scan_stmt_for_closures(st, captured);
            }
        }
        StmtKind::Default { body } => {
            for st in body {
                scan_stmt_for_closures(st, captured);
            }
        }
        _ => {}
    }
}
fn scan_stmt_refs(
    s: &Stmt,
    use_bound: bool,
    bound: &mut Vec<(VarSigil, String)>,
    captured: &mut FxHashSet<(VarSigil, String)>,
) {
    match &s.kind {
        StmtKind::Expr(e) => scan_expr_for_closures(e, true, use_bound, bound, captured),
        StmtKind::BlockContinue { body, continue_block } => {
            let mark = bound.len();
            for st in body { scan_stmt_refs(st, use_bound, bound, captured); }
            for st in continue_block { scan_stmt_refs(st, use_bound, bound, captured); }
            bound.truncate(mark);
        }
        StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
            let mark = bound.len();
            let sub_bound = use_bound && !(matches!(s.kind, StmtKind::SubDef { .. }) && bs.iter().any(stmt_has_eval_str));
            for st in bs { scan_stmt_refs(st, sub_bound, bound, captured); }
            bound.truncate(mark);
        }
        StmtKind::TryCatch { try_body, catch_var, catch_body, .. } => {
            let mark = bound.len();
            for st in try_body { scan_stmt_refs(st, use_bound, bound, captured); }
            bound.truncate(mark);
            if use_bound {
                bound.push((VarSigil::Scalar, catch_var.clone()));
            }
            for st in catch_body { scan_stmt_refs(st, use_bound, bound, captured); }
            bound.truncate(mark);
        }
        StmtKind::Labeled { stmt, .. } => scan_stmt_refs(stmt, use_bound, bound, captured),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            let mark = bound.len();
            scan_expr_for_closures(cond, true, use_bound, bound, captured);
            let m_then = bound.len();
            for st in then_block { scan_stmt_refs(st, use_bound, bound, captured); }
            bound.truncate(m_then);
            for (ec, eb) in elsifs {
                let m_el = bound.len();
                scan_expr_for_closures(ec, true, use_bound, bound, captured);
                for st in eb { scan_stmt_refs(st, use_bound, bound, captured); }
                bound.truncate(m_el);
            }
            if let Some(eb) = else_block {
                let m_else = bound.len();
                for st in eb { scan_stmt_refs(st, use_bound, bound, captured); }
                bound.truncate(m_else);
            }
            bound.truncate(mark);
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            let mark = bound.len();
            scan_expr_for_closures(cond, true, use_bound, bound, captured);
            for st in body { scan_stmt_refs(st, use_bound, bound, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, use_bound, bound, captured); } }
            bound.truncate(mark);
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            let mark = bound.len();
            if let Some(e) = init { scan_expr_for_closures(e, true, use_bound, bound, captured); }
            if let Some(e) = cond { scan_expr_for_closures(e, true, use_bound, bound, captured); }
            if let Some(e) = step { scan_expr_for_closures(e, true, use_bound, bound, captured); }
            for st in body { scan_stmt_refs(st, use_bound, bound, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, use_bound, bound, captured); } }
            bound.truncate(mark);
        }
        StmtKind::Foreach { var, list, body, continue_block, .. } => {
            scan_expr_for_closures(list, true, use_bound, bound, captured);
            let mark = bound.len();
            if let Some(v) = var {
                if let ExprKind::Decl { kind: DeclKind::My | DeclKind::State, target } = &v.kind {
                    if use_bound {
                        push_decl_target_bound(target, bound);
                    }
                } else {
                    scan_expr_for_closures(v, true, use_bound, bound, captured);
                }
            }
            for st in body { scan_stmt_refs(st, use_bound, bound, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, use_bound, bound, captured); } }
            bound.truncate(mark);
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            scan_expr_for_closures(expr, true, use_bound, bound, captured);
            scan_stmt_refs(stmt, use_bound, bound, captured);
        }
        StmtKind::Package { block: Some(bs), .. } => {
            let mark = bound.len();
            for st in bs { scan_stmt_refs(st, use_bound, bound, captured); }
            bound.truncate(mark);
        }
        _ => {}
    }
}
fn scan_expr_for_closures(
    e: &Expr,
    inside: bool,
    use_bound: bool,
    bound: &mut Vec<(VarSigil, String)>,
    captured: &mut FxHashSet<(VarSigil, String)>,
) {
    match &e.kind {
        ExprKind::AnonSub { body, .. } => {
            let sub_bound = if inside {
                use_bound && !body.iter().any(stmt_has_eval_str)
            } else {
                !body.iter().any(stmt_has_eval_str)
            };
            let mark = bound.len();
            for st in body {
                scan_stmt_refs(st, sub_bound, bound, captured);
            }
            bound.truncate(mark);
        }
        ExprKind::Var { sigil, name } if inside => {
            if !use_bound || !bound.iter().any(|(sg, nm)| sg == sigil && nm == name) {
                captured.insert((*sigil, name.clone()));
            }
        }
        // `\$x` or `\my $x` or `\substr($x, ...)` takes a reference to a scalar variable, so box `$x` in a cell too!
        ExprKind::Unary { op: UnOp::Ref, operand } => {
            if !inside {
                mark_scalar_cell_lvalue(operand, captured);
                if let ExprKind::Call { args: sargs, filehandle: None, .. } = &operand.kind {
                    for a in sargs {
                        mark_scalar_cell_lvalue(a, captured);
                    }
                }
            }
            scan_expr_for_closures(operand, inside, use_bound, bound, captured);
        }
        // `open my $fh, ...`, `opendir my $dh, ...`, `read $fh, my $buf, ...` mutate arg by cell!
        ExprKind::Call { callee, args, .. } => {
            if !inside {
                if let ExprKind::Bareword(bname) = &callee.kind {
                    if matches!(
                        bname.as_str(),
                        "open" | "opendir" | "tie" | "untie" | "tied" | "dbmopen" | "dbmclose" | "sysopen" | "socket" | "accept"
                    ) {
                        if let Some(a0) = args.first() {
                            mark_scalar_cell_lvalue(a0, captured);
                        }
                    } else if matches!(bname.as_str(), "pipe" | "socketpair") {
                        if let Some(a0) = args.first() {
                            mark_scalar_cell_lvalue(a0, captured);
                        }
                        if let Some(a1) = args.get(1) {
                            mark_scalar_cell_lvalue(a1, captured);
                        }
                    } else if matches!(bname.as_str(), "read" | "sysread" | "recv" | "shmread" | "msgrcv") {
                        if let Some(a1) = args.get(1) {
                            mark_scalar_cell_lvalue(a1, captured);
                        }
                    } else if matches!(bname.as_str(), "ioctl" | "fcntl" | "shmctl" | "msgctl") {
                        if let Some(a2) = args.get(2) {
                            mark_scalar_cell_lvalue(a2, captured);
                        }
                    } else if bname == "semctl" {
                        if let Some(a3) = args.get(3) {
                            mark_scalar_cell_lvalue(a3, captured);
                        }
                    } else if bname == "formline" {
                        for a in args.iter().skip(1) {
                            mark_scalar_cell_lvalue(a, captured);
                        }
                    } else if bname == "select" && args.len() == 4 {
                        for a in &args[0..3] {
                            mark_scalar_cell_lvalue(a, captured);
                        }
                    } else if (bname == "vec" && args.len() == 3) || (bname == "substr" && args.len() >= 4) {
                        if let Some(a0) = args.first() {
                            mark_scalar_cell_lvalue(a0, captured);
                        }
                    } else if matches!(bname.as_str(), "chomp" | "chop") {
                        for a in args {
                            mark_scalar_cell_lvalue(a, captured);
                        }
                    } else if matches!(
                        bname.as_str(),
                        "utf8::upgrade"
                            | "utf8::downgrade"
                            | "utf8::encode"
                            | "utf8::decode"
                            | "Encode::_utf8_on"
                            | "Encode::_utf8_off"
                            | "_utf8_on"
                            | "_utf8_off"
                            | "weaken"
                            | "Scalar::Util::weaken"
                            | "unweaken"
                            | "Scalar::Util::unweaken"
                    ) {
                        if let Some(a0) = args.first() {
                            mark_scalar_cell_lvalue(a0, captured);
                        }
                    }
                }
                let is_readonly_builtin = matches!(
                    &callee.kind,
                    ExprKind::Bareword(w)
                        if matches!(
                            w.as_str(),
                            "print" | "say" | "printf" | "sprintf" | "length" | "ord" | "chr"
                                | "index" | "rindex" | "lc" | "uc" | "lcfirst" | "ucfirst" | "fc"
                                | "hex" | "oct" | "abs" | "int" | "sqrt" | "join" | "split"
                                | "pack" | "unpack" | "quotemeta" | "substr" | "push" | "unshift"
                                | "warn" | "die" | "defined" | "ref" | "scalar" | "reverse"
                        )
                );
                if !is_readonly_builtin {
                    for a in args {
                        if let ExprKind::Call { callee: sc, args: sargs, filehandle: None } = &a.kind {
                            if matches!(&sc.kind, ExprKind::Bareword(w) if w == "substr")
                                && (sargs.len() == 2 || sargs.len() == 3)
                                && is_mutable_substr_target(&sargs[0])
                            {
                                mark_scalar_cell_lvalue(&sargs[0], captured);
                            }
                        }
                    }
                }
            }
            scan_expr_for_closures(callee, inside, use_bound, bound, captured);
            for a in args { scan_expr_for_closures(a, inside, use_bound, bound, captured); }
        }
        ExprKind::Subst { target, subst, .. } => {
            if let Some(t) = target {
                scan_expr_for_closures(t, inside, use_bound, bound, captured);
            }
            if let Some(ps) = &subst.pattern_interp {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        scan_expr_for_closures(ex, inside, use_bound, bound, captured);
                    }
                }
            }
            if let Some(ps) = &subst.replace_interp {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        scan_expr_for_closures(ex, inside, use_bound, bound, captured);
                    }
                }
            }
            if let Some(eval_expr) = &subst.replace_eval {
                // `s///e` replacement expression is compiled as a helper closure!
                scan_expr_for_closures(eval_expr, true, use_bound, bound, captured);
            }
        }
        ExprKind::Match { target, regex, .. } => {
            if let Some(t) = target {
                scan_expr_for_closures(t, inside, use_bound, bound, captured);
            }
            if let Some(ps) = &regex.interp_parts {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        scan_expr_for_closures(ex, inside, use_bound, bound, captured);
                    }
                }
            }
        }
        ExprKind::Qr(regex) => {
            if let Some(ps) = &regex.interp_parts {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        scan_expr_for_closures(ex, inside, use_bound, bound, captured);
                    }
                }
            }
        }
        ExprKind::Translit { target: Some(t), .. } => {
            scan_expr_for_closures(t, inside, use_bound, bound, captured);
        }
        ExprKind::Binary { op, lhs, rhs } if !inside && matches!(
            op,
            BinOp::Assign
                | BinOp::AddAssign
                | BinOp::SubAssign
                | BinOp::MulAssign
                | BinOp::DivAssign
                | BinOp::ModAssign
                | BinOp::PowAssign
                | BinOp::ConcatAssign
                | BinOp::RepeatAssign
                | BinOp::AndAssign
                | BinOp::OrAssign
                | BinOp::DefOrAssign
                | BinOp::BitAndAssign
                | BinOp::BitOrAssign
                | BinOp::BitXorAssign
                | BinOp::StrBitAndAssign
                | BinOp::StrBitOrAssign
                | BinOp::StrBitXorAssign
                | BinOp::ShlAssign
                | BinOp::ShrAssign
        ) => {
            if let ExprKind::Call { args, filehandle: None, .. } = &lhs.kind {
                for a in args {
                    mark_scalar_cell_lvalue(a, captured);
                }
            }
            scan_expr_for_closures(lhs, inside, use_bound, bound, captured);
            scan_expr_for_closures(rhs, inside, use_bound, bound, captured);
        }
        ExprKind::Binary { op: BinOp::Assign, lhs, rhs } if inside && use_bound => {
            if let ExprKind::Decl { kind: DeclKind::My | DeclKind::State, target } = &lhs.kind {
                // In Perl, RHS of `my $x = expr` is evaluated in the OUTER lexical scope before `$x` is visible!
                scan_expr_for_closures(rhs, inside, use_bound, bound, captured);
                push_decl_target_bound(target, bound);
            } else {
                scan_expr_for_closures(lhs, inside, use_bound, bound, captured);
                scan_expr_for_closures(rhs, inside, use_bound, bound, captured);
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            scan_expr_for_closures(lhs, inside, use_bound, bound, captured);
            scan_expr_for_closures(rhs, inside, use_bound, bound, captured);
        }
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
            scan_expr_for_closures(operand, inside, use_bound, bound, captured);
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            scan_expr_for_closures(cond, inside, use_bound, bound, captured);
            scan_expr_for_closures(then_expr, inside, use_bound, bound, captured);
            scan_expr_for_closures(else_expr, inside, use_bound, bound, captured);
        }
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
            for x in xs { scan_expr_for_closures(x, inside, use_bound, bound, captured); }
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            scan_expr_for_closures(invocant, inside, use_bound, bound, captured);
            for a in args {
                if let ExprKind::Call { callee: sc, args: sargs, filehandle: None } = &a.kind {
                    if matches!(&sc.kind, ExprKind::Bareword(w) if w == "substr")
                        && (sargs.len() == 2 || sargs.len() == 3)
                        && is_mutable_substr_target(&sargs[0])
                    {
                        mark_scalar_cell_lvalue(&sargs[0], captured);
                    }
                }
                scan_expr_for_closures(a, inside, use_bound, bound, captured);
            }
        }
        ExprKind::Index { target, index, .. } => {
            scan_expr_for_closures(target, inside, use_bound, bound, captured);
            scan_expr_for_closures(index, inside, use_bound, bound, captured);
        }
        ExprKind::Slice { target, indices, .. } => {
            scan_expr_for_closures(target, inside, use_bound, bound, captured);
            scan_expr_for_closures(indices, inside, use_bound, bound, captured);
        }
        ExprKind::InterpStr(parts) => {
            for p in parts {
                if let InterpPart::Expr(ex) = p { scan_expr_for_closures(ex, inside, use_bound, bound, captured); }
            }
        }
        ExprKind::Decl { kind, target } => {
            if inside && use_bound && matches!(kind, DeclKind::My | DeclKind::State) {
                push_decl_target_bound(target, bound);
            } else {
                scan_expr_for_closures(target, inside, use_bound, bound, captured);
            }
        }
        ExprKind::Return(Some(ex))
        | ExprKind::EvalStr(ex)
        | ExprKind::EvalBytes(ex)
        | ExprKind::Qx(ex)
        | ExprKind::DoFile(ex)
        | ExprKind::GotoSub(ex)
        | ExprKind::Require(ex)
        | ExprKind::UndefTarget(ex)
        | ExprKind::RefLastIdx(ex)
        | ExprKind::Readline(Some(ex)) => {
            scan_expr_for_closures(ex, inside, use_bound, bound, captured);
        }
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => {
            let mark = bound.len();
            for st in bs {
                if inside { scan_stmt_refs(st, use_bound, bound, captured); } else { scan_stmt_for_closures(st, captured); }
            }
            bound.truncate(mark);
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            let mark = bound.len();
            match block_or_expr {
                BlockOrExpr::Block(bs) => for st in bs {
                    if inside { scan_stmt_refs(st, use_bound, bound, captured); } else { scan_stmt_for_closures(st, captured); }
                },
                BlockOrExpr::Expr(ex) => scan_expr_for_closures(ex, inside, use_bound, bound, captured),
            }
            bound.truncate(mark);
            for x in list { scan_expr_for_closures(x, inside, use_bound, bound, captured); }
        }
        ExprKind::Sort { cmp, list } => {
            let mark = bound.len();
            if let Some(SortCmp::Block(bs)) = cmp {
                for st in bs {
                    if inside { scan_stmt_refs(st, use_bound, bound, captured); } else { scan_stmt_for_closures(st, captured); }
                }
            }
            bound.truncate(mark);
            for x in list { scan_expr_for_closures(x, inside, use_bound, bound, captured); }
        }
        _ => {}
    }
}

fn leading_unconditional_my_scalars(body: &[Stmt]) -> Vec<String> {
    let mut names = Vec::new();
    for st in body {
        let StmtKind::Expr(expr) = &st.kind else {
            break;
        };
        let ExprKind::Binary { op: BinOp::Assign, lhs, rhs } = &expr.kind else {
            break;
        };
        let ExprKind::Decl { kind: DeclKind::My, target } = &lhs.kind else {
            break;
        };
        let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind else {
            break;
        };
        if expr_mentions_scalar(rhs, name) {
            break;
        }
        names.push(name.clone());
    }
    names
}

fn expr_mentions_scalar(e: &Expr, target: &str) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Scalar, name } => name == target,
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_mentions_scalar(lhs, target) || expr_mentions_scalar(rhs, target)
        }
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
            expr_mentions_scalar(operand, target)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_mentions_scalar(cond, target)
                || expr_mentions_scalar(then_expr, target)
                || expr_mentions_scalar(else_expr, target)
        }
        ExprKind::Index { target: t, index, .. } => {
            expr_mentions_scalar(t, target) || expr_mentions_scalar(index, target)
        }
        ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
            InterpPart::Expr(ex) => expr_mentions_scalar(ex, target),
            _ => false,
        }),
        ExprKind::Call { callee, args, .. } => {
            expr_mentions_scalar(callee, target)
                || args.iter().any(|a| expr_mentions_scalar(a, target))
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_mentions_scalar(invocant, target)
                || args.iter().any(|a| expr_mentions_scalar(a, target))
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(|x| expr_mentions_scalar(x, target))
        }
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Undef
        | ExprKind::Bareword(_)
        | ExprKind::Qw(_)
        | ExprKind::Var { .. } => false,
        _ => true,
    }
}

fn body_has_dynamic_eval(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|st| match &st.kind {
        StmtKind::Expr(e) => expr_has_dynamic_eval(e),
        StmtKind::If { cond, then_block, elsifs, else_block } => {
            expr_has_dynamic_eval(cond)
                || body_has_dynamic_eval(then_block)
                || elsifs.iter().any(|(c, b)| expr_has_dynamic_eval(c) || body_has_dynamic_eval(b))
                || else_block.as_ref().map(|b| body_has_dynamic_eval(b)).unwrap_or(false)
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            expr_has_dynamic_eval(cond)
                || body_has_dynamic_eval(body)
                || continue_block.as_ref().map(|b| body_has_dynamic_eval(b)).unwrap_or(false)
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            expr_has_dynamic_eval(list)
                || body_has_dynamic_eval(body)
                || continue_block.as_ref().map(|b| body_has_dynamic_eval(b)).unwrap_or(false)
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            init.as_deref().map(expr_has_dynamic_eval).unwrap_or(false)
                || cond.as_deref().map(expr_has_dynamic_eval).unwrap_or(false)
                || step.as_deref().map(expr_has_dynamic_eval).unwrap_or(false)
                || body_has_dynamic_eval(body)
                || continue_block.as_ref().map(|b| body_has_dynamic_eval(b)).unwrap_or(false)
        }
        StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            expr_has_dynamic_eval(cond)
                || body_has_dynamic_eval(then_block)
                || elsifs.iter().any(|(c, b)| expr_has_dynamic_eval(c) || body_has_dynamic_eval(b))
                || else_block.as_ref().map(|b| body_has_dynamic_eval(b)).unwrap_or(false)
        }
        StmtKind::Labeled { stmt, .. } => body_has_dynamic_eval(&[*stmt.clone()]),
        StmtKind::Block(bs) => body_has_dynamic_eval(bs),
        StmtKind::BlockContinue { body, continue_block } => {
            body_has_dynamic_eval(body) || body_has_dynamic_eval(continue_block)
        }
        StmtKind::SubDef { .. } | StmtKind::PhaseBlock { .. } => true,
        _ => false,
    })
}

fn block_or_expr_mentions_array(boe: &BlockOrExpr, target: &str) -> bool {
    match boe {
        BlockOrExpr::Block(stmts) => stmts.iter().any(|s| stmt_mentions_array(s, target)),
        BlockOrExpr::Expr(e) => expr_mentions_array(e, target),
    }
}

fn stmt_mentions_array(st: &Stmt, target: &str) -> bool {
    match &st.kind {
        StmtKind::Expr(e) => expr_mentions_array(e, target),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            expr_mentions_array(cond, target)
                || then_block.iter().any(|s| stmt_mentions_array(s, target))
                || elsifs.iter().any(|(c, b)| expr_mentions_array(c, target) || b.iter().any(|s| stmt_mentions_array(s, target)))
                || else_block.as_ref().map(|b| b.iter().any(|s| stmt_mentions_array(s, target))).unwrap_or(false)
        }
        StmtKind::Block(bs) => bs.iter().any(|s| stmt_mentions_array(s, target)),
        StmtKind::Empty => false,
        _ => true,
    }
}

fn expr_mentions_array(e: &Expr, target: &str) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Array, name } => name == target,
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Undef
        | ExprKind::Bareword(_)
        | ExprKind::Qw(_)
        | ExprKind::Var { .. }
        | ExprKind::SpecialConst(_) => false,
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } | ExprKind::UndefTarget(operand) => expr_mentions_array(operand, target),
        ExprKind::Binary { lhs, rhs, .. } => expr_mentions_array(lhs, target) || expr_mentions_array(rhs, target),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_mentions_array(cond, target) || expr_mentions_array(then_expr, target) || expr_mentions_array(else_expr, target)
        }
        ExprKind::Index { target: t, index, is_hash: false, is_arrow: false } => {
            matches!(&t.kind, ExprKind::Var { sigil: VarSigil::Array | VarSigil::Scalar, name } if name == target)
                || expr_mentions_array(t, target)
                || expr_mentions_array(index, target)
        }
        ExprKind::Index { target: t, index, .. } => expr_mentions_array(t, target) || expr_mentions_array(index, target),
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(|x| expr_mentions_array(x, target))
        }
        ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
            InterpPart::Expr(ex) => expr_mentions_array(ex, target),
            _ => false,
        }),
        ExprKind::Match { target: t, regex, .. } => {
            t.as_deref().is_some_and(|x| expr_mentions_array(x, target))
                || regex.interp_parts.as_ref().is_some_and(|parts| {
                    parts.iter().any(|p| match p {
                        InterpPart::Expr(ex) => expr_mentions_array(ex, target),
                        _ => false,
                    })
                })
        }
        ExprKind::Call { callee, args, filehandle } => {
            expr_mentions_array(callee, target)
                || args.iter().any(|a| expr_mentions_array(a, target))
                || filehandle.as_deref().is_some_and(|f| expr_mentions_array(f, target))
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_mentions_array(invocant, target) || args.iter().any(|a| expr_mentions_array(a, target))
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            block_or_expr_mentions_array(block_or_expr, target)
                || list.iter().any(|a| expr_mentions_array(a, target))
        }
        ExprKind::DoBlock(stmts) => stmts.iter().any(|s| stmt_mentions_array(s, target)),
        _ => true,
    }
}

fn expr_mentions_hash(e: &Expr, target: &str) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Hash, name } => name == target,
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Undef
        | ExprKind::Bareword(_)
        | ExprKind::Qw(_)
        | ExprKind::Var { .. }
        | ExprKind::SpecialConst(_) => false,
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } | ExprKind::UndefTarget(operand) => {
            expr_mentions_hash(operand, target)
        }
        ExprKind::Binary { lhs, rhs, .. } => expr_mentions_hash(lhs, target) || expr_mentions_hash(rhs, target),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_mentions_hash(cond, target) || expr_mentions_hash(then_expr, target) || expr_mentions_hash(else_expr, target)
        }
        ExprKind::Index { target: t, index, is_hash: true, is_arrow: false } => {
            matches!(&t.kind, ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Scalar, name } if name == target)
                || expr_mentions_hash(t, target)
                || expr_mentions_hash(index, target)
        }
        ExprKind::Index { target: t, index, .. } => expr_mentions_hash(t, target) || expr_mentions_hash(index, target),
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(|x| expr_mentions_hash(x, target))
        }
        ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
            InterpPart::Expr(ex) => expr_mentions_hash(ex, target),
            _ => false,
        }),
        ExprKind::Match { target: t, regex, .. } => {
            t.as_deref().is_some_and(|x| expr_mentions_hash(x, target))
                || regex.interp_parts.as_ref().is_some_and(|parts| {
                    parts.iter().any(|p| match p {
                        InterpPart::Expr(ex) => expr_mentions_hash(ex, target),
                        _ => false,
                    })
                })
        }
        ExprKind::Call { callee, args, filehandle } => {
            expr_mentions_hash(callee, target)
                || args.iter().any(|a| expr_mentions_hash(a, target))
                || filehandle.as_deref().is_some_and(|f| expr_mentions_hash(f, target))
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_mentions_hash(invocant, target) || args.iter().any(|a| expr_mentions_hash(a, target))
        }
        _ => true,
    }
}

fn decl_target_var(expr: &Expr) -> Option<(VarSigil, &str)> {
    match &expr.kind {
        ExprKind::Var { sigil, name } => Some((*sigil, name.as_str())),
        ExprKind::Deref { sigil: sigil @ (VarSigil::Scalar | VarSigil::Array | VarSigil::Hash), operand } => {
            if let ExprKind::Bareword(name) = &operand.kind {
                Some((*sigil, name.as_str()))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn is_pragma_module(module: &str) -> bool {
    matches!(
        module,
        "warnings"
            | "strict"
            | "feature"
            | "bytes"
            | "integer"
            | "utf8"
            | "locale"
            | "mro"
            | "vars"
            | "overload"
            | "parent"
            | "base"
            | "lib"
            | "re"
            | "sort"
            | "open"
            | "encoding"
            | "charnames"
            | "diagnostics"
            | "sigtrap"
            | "less"
            | "filetest"
            | "deprecate"
            | "experimental"
            | "fields"
            | "attributes"
            | "vmsish"
            | "blib"
            | "subs"
            | "constant"
            | "if"
    )
}

#[cold]
#[inline(never)]
fn extract_use_module_version_arg(expr: &Expr) -> Option<(f64, String)> {
    match &expr.kind {
        ExprKind::Float(f) => Some((*f, format!("{}", f))),
        ExprKind::Int(i) => Some((*i as f64, format!("{}", i))),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn stmts_localize_scalar_var(stmts: &[Stmt], name: &str) -> bool {
    fn expr_localizes(e: &Expr, name: &str) -> bool {
        match &e.kind {
            ExprKind::Decl { kind: DeclKind::Local, target } => {
                decl_target_var(target).is_some_and(|(s, n)| s == VarSigil::Scalar && n == name)
            }
            ExprKind::Binary { lhs, rhs, .. } => expr_localizes(lhs, name) || expr_localizes(rhs, name),
            ExprKind::Unary { operand, .. } => expr_localizes(operand, name),
            ExprKind::List(xs) => xs.iter().any(|x| expr_localizes(x, name)),
            _ => false,
        }
    }
    stmts.iter().any(|st| match &st.kind {
        StmtKind::Expr(e) => expr_localizes(e, name),
        StmtKind::Modifier { stmt, .. } => stmts_localize_scalar_var(std::slice::from_ref(stmt.as_ref()), name),
        _ => false,
    })
}

fn is_lvalue_pos(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Bareword(w) => w == "pos",
        ExprKind::Call { callee, args, filehandle: None } => {
            matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos") && args.len() <= 1
        }
        _ => false,
    }
}

fn stmt_tail_has_container_expr(st: &Stmt) -> bool {
    fn block_tail_has_container(stmts: &[Stmt]) -> bool {
        let Some(last) = stmts.iter().rev().find(|s| {
            !matches!(
                s.kind,
                StmtKind::PhaseBlock { .. } | StmtKind::SubDef { .. } | StmtKind::SubDecl { .. } | StmtKind::Empty
            )
        }) else {
            return false;
        };
        stmt_tail_has_container_expr(last)
    }
    match &st.kind {
        StmtKind::Expr(e) => matches!(
            &e.kind,
            ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                | ExprKind::Slice { .. }
                | ExprKind::List(_)
                | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
        ),
        StmtKind::Block(bs) => block_tail_has_container(bs),
        StmtKind::If { then_block, elsifs, else_block, .. }
        | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
            block_tail_has_container(then_block)
                || elsifs.iter().any(|(_, b)| block_tail_has_container(b))
                || else_block.as_deref().is_some_and(block_tail_has_container)
        }
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn collect_stmt_my_vars(expr: &Expr, out: &mut Vec<(VarSigil, String)>) {
    match &expr.kind {
        ExprKind::Decl { kind: DeclKind::My | DeclKind::State, target } => {
            collect_decl_var_names(target, out);
        }
        ExprKind::Binary { op: BinOp::Assign, lhs, .. } => {
            collect_stmt_my_vars(lhs, out);
        }
        _ => {}
    }
}

fn collect_decl_var_names(target: &Expr, out: &mut Vec<(VarSigil, String)>) {
    if let Some((sig, name)) = decl_target_var(target) {
        out.push((sig, name.to_owned()));
    } else if let ExprKind::List(items) = &target.kind {
        for it in items {
            collect_decl_var_names(it, out);
        }
    }
}

fn same_pure_hash_index(a: &Expr, b: &Expr) -> bool {
    let (
        ExprKind::Index { target: ta, index: ia, is_hash: true, is_arrow: aa },
        ExprKind::Index { target: tb, index: ib, is_hash: true, is_arrow: ab },
    ) = (&a.kind, &b.kind)
    else {
        return false;
    };
    if aa != ab {
        return false;
    }
    let (
        ExprKind::Var { sigil: sa, name: na },
        ExprKind::Var { sigil: sb, name: nb },
    ) = (&ta.kind, &tb.kind)
    else {
        return false;
    };
    if *sa != *sb || na != nb {
        return false;
    }
    if *aa {
        if *sa != VarSigil::Scalar {
            return false;
        }
    } else if !matches!(*sa, VarSigil::Scalar | VarSigil::Hash) {
        return false;
    }
    match (&ia.kind, &ib.kind) {
        (ExprKind::Var { sigil: VarSigil::Scalar, name: ka }, ExprKind::Var { sigil: VarSigil::Scalar, name: kb }) => ka == kb,
        (ExprKind::Str(ka), ExprKind::Str(kb)) => ka == kb,
        _ => false,
    }
}

fn is_plain_literal_str(s: &str) -> bool {
    !s.is_empty()
        && !s.bytes().any(|b| {
            matches!(
                b,
                b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|'
            )
        })
}

fn match_const_affix_concat<'a>(expr: &'a Expr) -> Option<(&'a str, &'a Expr, bool)> {
    match &expr.kind {
        ExprKind::Binary { op: BinOp::Concat, lhs, rhs } => {
            if let ExprKind::Str(lit) = &lhs.kind {
                Some((lit.as_str(), rhs, false))
            } else if let ExprKind::Str(lit) = &rhs.kind {
                Some((lit.as_str(), lhs, true))
            } else {
                None
            }
        }
        ExprKind::InterpStr(parts) => match parts.as_slice() {
            [InterpPart::Lit(lit), InterpPart::Expr(rhs)]
                if !matches!(
                    rhs.kind,
                    ExprKind::Var { sigil: VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                ) =>
            {
                Some((lit.as_str(), rhs, false))
            }
            [InterpPart::Expr(lhs), InterpPart::Lit(lit)]
                if !matches!(
                    lhs.kind,
                    ExprKind::Var { sigil: VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array, .. }
                ) =>
            {
                Some((lit.as_str(), lhs, true))
            }
            _ => None,
        },
        _ => None,
    }
}

fn match_concat2<'a>(expr: &'a Expr) -> Option<(&'a Expr, Option<&'a str>, &'a Expr)> {
    match &expr.kind {
        ExprKind::Binary { op: BinOp::Concat, lhs, rhs } => {
            if let ExprKind::Binary { op: BinOp::Concat, lhs: ll, rhs: lr } = &lhs.kind {
                if let ExprKind::Str(sep) = &lr.kind {
                    return Some((ll.as_ref(), Some(sep.as_str()), rhs.as_ref()));
                }
            }
            if let ExprKind::Binary { op: BinOp::Concat, lhs: rl, rhs: rr } = &rhs.kind {
                if let ExprKind::Str(sep) = &rl.kind {
                    return Some((lhs.as_ref(), Some(sep.as_str()), rr.as_ref()));
                }
            }
            Some((lhs.as_ref(), None, rhs.as_ref()))
        }
        ExprKind::InterpStr(parts) => match parts.as_slice() {
            [InterpPart::Expr(a), InterpPart::Expr(b)]
                if !matches!(a.kind, ExprKind::Var { sigil: VarSigil::Array, .. } | ExprKind::Deref { sigil: VarSigil::Array, .. })
                    && !matches!(b.kind, ExprKind::Var { sigil: VarSigil::Array, .. } | ExprKind::Deref { sigil: VarSigil::Array, .. }) =>
            {
                Some((a, None, b))
            }
            [InterpPart::Expr(a), InterpPart::Lit(sep), InterpPart::Expr(b)]
                if !matches!(a.kind, ExprKind::Var { sigil: VarSigil::Array, .. } | ExprKind::Deref { sigil: VarSigil::Array, .. })
                    && !matches!(b.kind, ExprKind::Var { sigil: VarSigil::Array, .. } | ExprKind::Deref { sigil: VarSigil::Array, .. }) =>
            {
                Some((a, Some(sep.as_str()), b))
            }
            _ => None,
        },
        _ => None,
    }
}

fn block_or_expr_is_pure_no_call(boe: &BlockOrExpr) -> bool {
    match boe {
        BlockOrExpr::Block(stmts) => stmts.iter().all(stmt_is_pure_no_call),
        BlockOrExpr::Expr(e) => expr_is_pure_no_call(e),
    }
}

fn stmt_is_pure_no_call(st: &Stmt) -> bool {
    match &st.kind {
        StmtKind::Expr(e) => expr_is_pure_no_call(e),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            expr_is_pure_no_call(cond)
                && then_block.iter().all(stmt_is_pure_no_call)
                && elsifs.iter().all(|(c, b)| expr_is_pure_no_call(c) && b.iter().all(stmt_is_pure_no_call))
                && else_block.as_ref().map(|b| b.iter().all(stmt_is_pure_no_call)).unwrap_or(true)
        }
        StmtKind::Block(bs) => bs.iter().all(stmt_is_pure_no_call),
        StmtKind::Empty => true,
        _ => false,
    }
}

fn expr_is_pure_no_call(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::Undef
        | ExprKind::Bareword(_)
        | ExprKind::Qw(_)
        | ExprKind::Var { .. }
        | ExprKind::SpecialConst(_) => true,
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => expr_is_pure_no_call(operand),
        ExprKind::Binary { lhs, rhs, .. } => expr_is_pure_no_call(lhs) && expr_is_pure_no_call(rhs),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_is_pure_no_call(cond) && expr_is_pure_no_call(then_expr) && expr_is_pure_no_call(else_expr)
        }
        ExprKind::Index { target, index, .. } => expr_is_pure_no_call(target) && expr_is_pure_no_call(index),
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().all(expr_is_pure_no_call)
        }
        ExprKind::InterpStr(parts) => parts.iter().all(|p| match p {
            InterpPart::Expr(ex) => expr_is_pure_no_call(ex),
            _ => true,
        }),
        _ => false,
    }
}

fn expr_has_dynamic_eval(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::EvalStr(_) | ExprKind::EvalBytes(_) | ExprKind::EvalBlock(_) | ExprKind::AnonSub { .. } => true,
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_has_dynamic_eval(lhs) || expr_has_dynamic_eval(rhs)
        }
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
            expr_has_dynamic_eval(operand)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_has_dynamic_eval(cond)
                || expr_has_dynamic_eval(then_expr)
                || expr_has_dynamic_eval(else_expr)
        }
        ExprKind::Index { target, index, .. } => {
            expr_has_dynamic_eval(target) || expr_has_dynamic_eval(index)
        }
        ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
            InterpPart::Expr(ex) => expr_has_dynamic_eval(ex),
            _ => false,
        }),
        ExprKind::Call { callee, args, .. } => {
            expr_has_dynamic_eval(callee) || args.iter().any(expr_has_dynamic_eval)
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_has_dynamic_eval(invocant) || args.iter().any(expr_has_dynamic_eval)
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(expr_has_dynamic_eval)
        }
        ExprKind::DoBlock(bs) => body_has_dynamic_eval(bs),
        ExprKind::Decl { target, .. } => expr_has_dynamic_eval(target),
        _ => false,
    }
}

#[derive(Copy, Clone)]
enum ProtoSlot {
    Scalar,
    DefaultUnderscore,
    List,
    Code,
    Glob,
    Ref(u8),
}

#[derive(Copy, Clone)]
struct ProtoEntry {
    kind: ProtoSlot,
    optional: bool,
}

#[cold]
#[inline(never)]
fn parse_proto_slots(proto: &str) -> Vec<ProtoEntry> {
    let mut out = Vec::new();
    let bytes = proto.as_bytes();
    let mut i = 0;
    let mut optional = false;
    while i < bytes.len() {
        match bytes[i] {
            b';' => optional = true,
            b'+' => out.push(ProtoEntry { kind: ProtoSlot::Scalar, optional }),
            b'$' => out.push(ProtoEntry { kind: ProtoSlot::Scalar, optional }),
            b'_' => out.push(ProtoEntry { kind: ProtoSlot::DefaultUnderscore, optional }),
            b'@' | b'%' => {
                out.push(ProtoEntry { kind: ProtoSlot::List, optional });
                break;
            }
            b'&' => out.push(ProtoEntry { kind: ProtoSlot::Code, optional }),
            b'*' => out.push(ProtoEntry { kind: ProtoSlot::Glob, optional }),
            b'\\' => {
                if i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b'[' {
                        if let Some(end) = proto[i + 2..].find(']') {
                            out.push(ProtoEntry { kind: ProtoSlot::Ref(0), optional });
                            i += 2 + end;
                        }
                    } else {
                        out.push(ProtoEntry { kind: ProtoSlot::Ref(next), optional });
                        i += 1;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn extract_pragma_strings(expr: &Expr, out: &mut Vec<String>) {
    match &expr.kind {
        ExprKind::Str(s) | ExprKind::Bareword(s) => out.push(s.clone()),
        ExprKind::Qw(ws) => out.extend(ws.iter().cloned()),
        ExprKind::List(items) => {
            for it in items {
                extract_pragma_strings(it, out);
            }
        }
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            extract_pragma_strings(lhs, out);
            extract_pragma_strings(rhs, out);
        }
        _ => {}
    }
}

fn expr_is_list_capable(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::List(_)
        | ExprKind::Binary { op: BinOp::Comma | BinOp::Range | BinOp::Range3, .. }
        | ExprKind::Qw(_)
        | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash | VarSigil::Code, .. }
        | ExprKind::Slice { .. }
        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash | VarSigil::Code, .. }
        | ExprKind::Map { .. }
        | ExprKind::Grep { .. }
        | ExprKind::Sort { .. }
        | ExprKind::Match { .. }
        | ExprKind::Readline(_)
        | ExprKind::GlobLit(_)
        | ExprKind::Qx(_)
        | ExprKind::Call { .. }
        | ExprKind::MethodCall { .. }
        | ExprKind::DoBlock(_)
        | ExprKind::EvalBlock(_)
        | ExprKind::EvalStr(_) | ExprKind::EvalBytes(_) => true,
        ExprKind::Binary { op: BinOp::Repeat, lhs, .. } => is_list_repeat_lhs(lhs),
        ExprKind::Binary { op: BinOp::Assign, lhs, .. } => matches!(
            &lhs.kind,
            ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                | ExprKind::Slice { .. }
                | ExprKind::List(_)
                | ExprKind::Decl { .. }
        ),
        ExprKind::Binary { op: BinOp::Or | BinOp::And | BinOp::DefOr, rhs, .. } => {
            expr_is_list_capable(rhs)
        }
        ExprKind::Unary { op: UnOp::Pos, operand } => expr_is_list_capable(operand),
        ExprKind::Unary { op: UnOp::Ref, operand } => {
            matches!(operand.kind, ExprKind::List(_) | ExprKind::Slice { .. })
        }
        ExprKind::Decl { target, .. } => expr_is_list_capable(target),
        ExprKind::Ternary { then_expr, else_expr, .. } => {
            expr_is_list_capable(then_expr) || expr_is_list_capable(else_expr)
        }
        _ => false,
    }
}

fn stmt_is_list_capable(s: &Stmt) -> bool {
    match &s.kind {
        StmtKind::Expr(e) => expr_is_list_capable(e),
        StmtKind::TryCatch { try_body, catch_body, .. } => {
            stmts_is_list_capable(try_body) || stmts_is_list_capable(catch_body)
        }
        StmtKind::Block(bs) | StmtKind::Package { block: Some(bs), .. } => stmts_is_list_capable(bs),
        StmtKind::Labeled { stmt, .. } => stmt_is_list_capable(stmt),
        StmtKind::If { then_block, elsifs, else_block, .. }
        | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
            stmts_is_list_capable(then_block)
                || elsifs.iter().any(|(_, b)| stmts_is_list_capable(b))
                || else_block.as_ref().is_some_and(|b| stmts_is_list_capable(b))
        }
        _ => false,
    }
}

fn stmts_is_list_capable(stmts: &[Stmt]) -> bool {
    stmts.last().map(stmt_is_list_capable).unwrap_or(false)
}

#[cold]
#[inline(never)]
fn expr_has_my_decl(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Decl { kind: DeclKind::My | DeclKind::State, .. } => true,
        ExprKind::Binary { lhs, rhs, .. } => expr_has_my_decl(lhs) || expr_has_my_decl(rhs),
        ExprKind::Unary { operand, .. } => expr_has_my_decl(operand),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_has_my_decl(cond) || expr_has_my_decl(then_expr) || expr_has_my_decl(else_expr)
        }
        ExprKind::List(xs) => xs.iter().any(expr_has_my_decl),
        ExprKind::Call { args, .. } | ExprKind::MethodCall { args, .. } => args.iter().any(expr_has_my_decl),
        _ => false,
    }
}

fn expr_has_mutable_substr(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Binary { op: BinOp::Comma | BinOp::Or, lhs, rhs } => {
            expr_has_mutable_substr(lhs) || expr_has_mutable_substr(rhs)
        }
        ExprKind::Binary { op: BinOp::Repeat, lhs, .. } if is_list_repeat_lhs(lhs) => {
            expr_has_mutable_substr(lhs)
        }
        ExprKind::List(items) => items.iter().any(expr_has_mutable_substr),
        ExprKind::ArrayLastIdx(_) => true,
        ExprKind::Call { callee, args, filehandle: None } => {
            (matches!(&callee.kind, ExprKind::Bareword(w) if w == "substr")
                && (args.len() == 2 || args.len() == 3)
                && is_mutable_substr_target(&args[0]))
                || (matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos") && args.len() <= 1)
        }
        _ => false,
    }
}

fn flatten_comma_refs<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    match &e.kind {
        ExprKind::List(items) => {
            for it in items {
                flatten_comma_refs(it, out);
            }
        }
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            flatten_comma_refs(lhs, out);
            flatten_comma_refs(rhs, out);
        }
        _ => out.push(e),
    }
}

#[cold]
#[inline(never)]
fn is_lvalue_substr_or_vec(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Call { callee, args, filehandle: None } => match &callee.kind {
            ExprKind::Bareword(w) if w == "substr" => args.len() == 2 || args.len() == 3,
            ExprKind::Bareword(w) if w == "vec" => args.len() == 3,
            _ => false,
        },
        _ => false,
    }
}

fn is_mutable_substr_target(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Scalar, .. }
        | ExprKind::Index { .. }
        | ExprKind::Deref { sigil: VarSigil::Scalar, .. } => true,
        ExprKind::Decl { target, .. } => is_mutable_substr_target(target),
        ExprKind::Binary { op: BinOp::Assign, lhs, .. } => is_mutable_substr_target(lhs),
        _ => false,
    }
}

fn list_contains_state_decl(items: &[Expr]) -> bool {
    items.iter().any(|it| match &it.kind {
        ExprKind::Decl { kind: DeclKind::State, .. } => true,
        ExprKind::List(sub) => list_contains_state_decl(sub),
        _ => false,
    })
}

#[cold]
#[inline(never)]
fn expr_has_do_block(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::DoBlock(_) => true,
        ExprKind::List(items) => items.iter().any(expr_has_do_block),
        ExprKind::Binary { op: BinOp::Comma | BinOp::Repeat | BinOp::Or | BinOp::And | BinOp::DefOr, lhs, rhs } => {
            expr_has_do_block(lhs) || expr_has_do_block(rhs)
        }
        ExprKind::Ternary { then_expr, else_expr, .. } => {
            expr_has_do_block(then_expr) || expr_has_do_block(else_expr)
        }
        ExprKind::TernaryChain { branches, else_expr } => {
            branches.iter().any(|(_, t, _)| expr_has_do_block(t)) || expr_has_do_block(else_expr)
        }
        ExprKind::Unary { op: UnOp::Pos, operand } => expr_has_do_block(operand),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn is_list_slice_target(target: &Expr, is_hash: bool) -> bool {
    !is_hash && !matches!(target.kind, ExprKind::Var { .. } | ExprKind::Deref { .. })
}

fn is_list_repeat_lhs(lhs: &Expr) -> bool {
    matches!(lhs.kind, ExprKind::List(_) | ExprKind::Qw(_))
}

fn is_list_like_lvalue(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
        | ExprKind::Slice { .. } => true,
        ExprKind::List(items) => !(items.len() == 1 && matches!(items[0].kind, ExprKind::Ternary { .. })),
        ExprKind::Decl { target, .. } => is_list_like_lvalue(target),
        _ => false,
    }
}

fn is_pure_scalar_expr(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Undef
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::InterpStr(_)
        | ExprKind::Qx(_)
        | ExprKind::ArrayLastIdx(_)
        | ExprKind::RefLastIdx(_)
        | ExprKind::ArrayRef(_)
        | ExprKind::HashRef(_)
        | ExprKind::AnonSub { .. }
        | ExprKind::Index { .. }
        | ExprKind::SpecialConst(_) => true,
        ExprKind::Bareword(w) => BuiltinId::from_name(w).is_none(),
        ExprKind::Var { sigil: VarSigil::Scalar, .. } => true,
        ExprKind::Deref { sigil: VarSigil::Scalar, .. } => true,
        ExprKind::Call { callee, filehandle: None, .. } => {
            matches!(
                &callee.kind,
                ExprKind::Bareword(w)
                    if matches!(
                        w.as_str(),
                        "scalar"
                            | "length"
                            | "int"
                            | "sqrt"
                            | "abs"
                            | "cos"
                            | "sin"
                            | "exp"
                            | "log"
                            | "atan2"
                            | "ord"
                            | "chr"
                            | "substr"
                            | "index"
                            | "rindex"
                            | "defined"
                            | "ref"
                            | "exists"
                            | "join"
                            | "uc"
                            | "lc"
                            | "ucfirst"
                            | "lcfirst"
                            | "pack"
                            | "sprintf"
                            | "hex"
                            | "oct"
                            | "pop"
                            | "shift"
                            | "vec"
                            | "rand"
                    )
            )
        }
        ExprKind::Unary { operand, .. } => is_pure_scalar_expr(operand),
        ExprKind::Binary { op, lhs, rhs } => {
            !matches!(op, BinOp::Comma | BinOp::Range | BinOp::Range3)
                && is_pure_scalar_expr(lhs)
                && is_pure_scalar_expr(rhs)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            is_pure_scalar_expr(cond) && is_pure_scalar_expr(then_expr) && is_pure_scalar_expr(else_expr)
        }
        _ => false,
    }
}

fn collect_pure_scalar_list<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) -> bool {
    match &e.kind {
        ExprKind::List(items) => {
            for it in items {
                if !collect_pure_scalar_list(it, out) {
                    return false;
                }
            }
            true
        }
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            collect_pure_scalar_list(lhs, out) && collect_pure_scalar_list(rhs, out)
        }
        _ if is_pure_scalar_expr(e) => {
            out.push(e);
            true
        }
        _ => false,
    }
}

fn as_pure_scalar_list(e: &Expr) -> Option<Vec<&Expr>> {
    if !matches!(
        e.kind,
        ExprKind::List(_) | ExprKind::Binary { op: BinOp::Comma, .. }
    ) {
        return None;
    }
    let mut out = Vec::new();
    if collect_pure_scalar_list(e, &mut out) {
        Some(out)
    } else {
        None
    }
}

fn collect_concat_parts<'a>(e: &'a Expr, out: &mut Vec<InterpPartRef<'a>>) -> bool {
    match &e.kind {
        ExprKind::Str(s) => {
            out.push(InterpPartRef::Lit(s.clone()));
            true
        }
        ExprKind::InterpStr(parts) => {
            if parts.iter().any(|p| matches!(p, InterpPart::CaseMode(_))) {
                return false;
            }
            out.extend(parts.iter().map(|p| match p {
                InterpPart::Lit(s) => InterpPartRef::Lit(s.clone()),
                InterpPart::Expr(ex) => InterpPartRef::Expr(ex),
                InterpPart::CaseMode(m) => InterpPartRef::CaseMode(*m),
            }));
            true
        }
        ExprKind::Binary { op: BinOp::Concat, lhs, rhs } => {
            collect_concat_parts(lhs, out) && collect_concat_parts(rhs, out)
        }
        _ => {
            out.push(InterpPartRef::Expr(e));
            true
        }
    }
}

fn stmts_contain_local_in_scope(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_contains_local_in_scope)
}

fn stmt_contains_local_in_scope(st: &Stmt) -> bool {
    match &st.kind {
        StmtKind::Expr(e) => expr_contains_local_in_scope(e),
        StmtKind::Modifier { stmt, expr, .. } => {
            stmt_contains_local_in_scope(stmt) || expr_contains_local_in_scope(expr)
        }
        StmtKind::Labeled { stmt, .. } => stmt_contains_local_in_scope(stmt),
        StmtKind::If { cond, .. }
        | StmtKind::Unless { cond, .. }
        | StmtKind::While { cond, .. } => expr_contains_local_in_scope(cond),
        StmtKind::Foreach { list, .. } => expr_contains_local_in_scope(list),
        StmtKind::CFor { .. } => false,
        _ => false,
    }
}

fn expr_contains_local_in_scope(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Decl { kind: DeclKind::Local, .. } => true,
        ExprKind::Decl { target, .. }
        | ExprKind::Unary { operand: target, .. }
        | ExprKind::Deref { operand: target, .. }
        | ExprKind::UndefTarget(target)
        | ExprKind::RefLastIdx(target)
        | ExprKind::GotoSub(target)
        | ExprKind::Require(target)
        | ExprKind::Qx(target)
        | ExprKind::DoFile(target) => expr_contains_local_in_scope(target),
        ExprKind::Readline(Some(t)) | ExprKind::Return(Some(t)) => expr_contains_local_in_scope(t),
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_contains_local_in_scope(lhs) || expr_contains_local_in_scope(rhs)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_contains_local_in_scope(cond)
                || expr_contains_local_in_scope(then_expr)
                || expr_contains_local_in_scope(else_expr)
        }
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
            xs.iter().any(expr_contains_local_in_scope)
        }
        ExprKind::Index { target, index, .. } => {
            expr_contains_local_in_scope(target) || expr_contains_local_in_scope(index)
        }
        ExprKind::Slice { target, indices, .. } => {
            expr_contains_local_in_scope(target) || expr_contains_local_in_scope(indices)
        }
        ExprKind::Call { callee, args, filehandle } => {
            expr_contains_local_in_scope(callee)
                || args.iter().any(expr_contains_local_in_scope)
                || filehandle.as_ref().map(|f| expr_contains_local_in_scope(f)).unwrap_or(false)
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_contains_local_in_scope(invocant) || args.iter().any(expr_contains_local_in_scope)
        }
        ExprKind::InterpStr(ps) => {
            ps.iter().any(|p| matches!(p, InterpPart::Expr(ex) if expr_contains_local_in_scope(ex)))
        }
        _ => false,
    }
}

fn collect_top_my_decls(stmts: &[Stmt]) -> Vec<(VarSigil, String)> {
    let mut out = Vec::new();
    let mut seen = FxHashSet::default();
    fn add_target(e: &Expr, out: &mut Vec<(VarSigil, String)>, seen: &mut FxHashSet<(VarSigil, String)>) {
        match &e.kind {
            ExprKind::Var { sigil, name } if matches!(sigil, VarSigil::Scalar | VarSigil::Array | VarSigil::Hash) => {
                if seen.insert((*sigil, name.clone())) {
                    out.push((*sigil, name.clone()));
                }
            }
            ExprKind::List(items) => {
                for it in items {
                    add_target(it, out, seen);
                }
            }
            _ => {}
        }
    }
    fn scan_expr_my(e: &Expr, out: &mut Vec<(VarSigil, String)>, seen: &mut FxHashSet<(VarSigil, String)>) {
        match &e.kind {
            ExprKind::Decl { kind: DeclKind::My, target } => add_target(target, out, seen),
            ExprKind::Binary { op: BinOp::Assign, lhs, rhs } => {
                scan_expr_my(lhs, out, seen);
                scan_expr_my(rhs, out, seen);
            }
            _ => {}
        }
    }
    for st in stmts {
        match &st.kind {
            StmtKind::Expr(e) => scan_expr_my(e, &mut out, &mut seen),
            StmtKind::Modifier { stmt, .. } => {
                if let StmtKind::Expr(e) = &stmt.kind {
                    scan_expr_my(e, &mut out, &mut seen);
                }
            }
            _ => {}
        }
    }
    out
}

#[cold]
#[inline(never)]
fn stmts_have_phase_block(stmts: &[Stmt]) -> bool {
    for st in stmts {
        match &st.kind {
            StmtKind::PhaseBlock { .. } => return true,
            StmtKind::Block(bs) | StmtKind::Package { block: Some(bs), .. } => {
                if stmts_have_phase_block(bs) {
                    return true;
                }
            }
            StmtKind::BlockContinue { body, continue_block } => {
                if stmts_have_phase_block(body) || stmts_have_phase_block(continue_block) {
                    return true;
                }
            }
            StmtKind::Labeled { stmt, .. } => {
                if stmts_have_phase_block(std::slice::from_ref(stmt.as_ref())) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn collect_phase_refs_in_stmts(stmts: &[Stmt]) -> FxHashSet<(VarSigil, String)> {
    let mut out = FxHashSet::default();
    fn scan_e(e: &Expr, shadowed: &mut FxHashSet<(VarSigil, String)>, out: &mut FxHashSet<(VarSigil, String)>) {
        match &e.kind {
            ExprKind::Decl { kind: DeclKind::My | DeclKind::State, target } => {
                fn mark_shadow(t: &Expr, shadowed: &mut FxHashSet<(VarSigil, String)>) {
                    match &t.kind {
                        ExprKind::Var { sigil, name } => { shadowed.insert((*sigil, name.clone())); }
                        ExprKind::List(xs) => { for x in xs { mark_shadow(x, shadowed); } }
                        _ => {}
                    }
                }
                mark_shadow(target, shadowed);
            }
            ExprKind::Var { sigil, name } if matches!(sigil, VarSigil::Scalar | VarSigil::Array | VarSigil::Hash) => {
                if !shadowed.contains(&(*sigil, name.clone())) {
                    out.insert((*sigil, name.clone()));
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                scan_e(rhs, shadowed, out);
                scan_e(lhs, shadowed, out);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::Decl { target: operand, .. }
            | ExprKind::GotoSub(operand)
            | ExprKind::Require(operand)
            | ExprKind::UndefTarget(operand)
            | ExprKind::RefLastIdx(operand)
            | ExprKind::Qx(operand)
            | ExprKind::DoFile(operand) => scan_e(operand, shadowed, out),
            ExprKind::EvalStr(operand) | ExprKind::EvalBytes(operand)
            | ExprKind::Readline(Some(operand))
            | ExprKind::Return(Some(operand)) => scan_e(operand, shadowed, out),
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                scan_e(cond, shadowed, out);
                scan_e(then_expr, shadowed, out);
                scan_e(else_expr, shadowed, out);
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                for x in xs { scan_e(x, shadowed, out); }
            }
            ExprKind::Call { callee, args, filehandle } => {
                scan_e(callee, shadowed, out);
                for a in args { scan_e(a, shadowed, out); }
                if let Some(f) = filehandle { scan_e(f, shadowed, out); }
            }
            ExprKind::MethodCall { invocant, args, .. } => {
                scan_e(invocant, shadowed, out);
                for a in args { scan_e(a, shadowed, out); }
            }
            ExprKind::Index { target, index, .. } => {
                scan_e(target, shadowed, out);
                scan_e(index, shadowed, out);
            }
            ExprKind::Slice { target, indices, .. } => {
                scan_e(target, shadowed, out);
                scan_e(indices, shadowed, out);
            }
            ExprKind::InterpStr(ps) => {
                for p in ps {
                    if let InterpPart::Expr(ex) = p { scan_e(ex, shadowed, out); }
                }
            }
            ExprKind::Subst { target, subst, .. } => {
                if let Some(t) = target { scan_e(t, shadowed, out); }
                if let Some(ps) = &subst.pattern_interp {
                    for p in ps { if let InterpPart::Expr(ex) = p { scan_e(ex, shadowed, out); } }
                }
                if let Some(ps) = &subst.replace_interp {
                    for p in ps { if let InterpPart::Expr(ex) = p { scan_e(ex, shadowed, out); } }
                }
                if let Some(ex) = &subst.replace_eval { scan_e(ex, shadowed, out); }
            }
            ExprKind::Match { target, regex, .. } => {
                if let Some(t) = target { scan_e(t, shadowed, out); }
                if let Some(ps) = &regex.interp_parts {
                    for p in ps { if let InterpPart::Expr(ex) = p { scan_e(ex, shadowed, out); } }
                }
            }
            ExprKind::Qr(regex) => {
                if let Some(ps) = &regex.interp_parts {
                    for p in ps { if let InterpPart::Expr(ex) = p { scan_e(ex, shadowed, out); } }
                }
            }
            ExprKind::Translit { target: Some(t), .. } => scan_e(t, shadowed, out),
            ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
                for x in list { scan_e(x, shadowed, out); }
                match block_or_expr {
                    BlockOrExpr::Block(bs) => {
                        let mut sh = shadowed.clone();
                        scan_bs(bs, &mut sh, out);
                    }
                    BlockOrExpr::Expr(ex) => scan_e(ex, shadowed, out),
                }
            }
            ExprKind::Sort { cmp, list } => {
                for x in list { scan_e(x, shadowed, out); }
                if let Some(SortCmp::Block(bs)) = cmp {
                    let mut sh = shadowed.clone();
                    scan_bs(bs, &mut sh, out);
                }
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => {
                let mut sh = shadowed.clone();
                scan_bs(bs, &mut sh, out);
            }
            ExprKind::AnonSub { body, .. } => {
                let mut sh = shadowed.clone();
                scan_bs(body, &mut sh, out);
            }
            _ => {}
        }
    }
    fn scan_s(s: &Stmt, shadowed: &mut FxHashSet<(VarSigil, String)>, out: &mut FxHashSet<(VarSigil, String)>) {
        match &s.kind {
            StmtKind::Expr(e) => scan_e(e, shadowed, out),
            StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
                let mut sh = shadowed.clone();
                scan_bs(bs, &mut sh, out);
            }
            StmtKind::BlockContinue { body, continue_block } => {
                let mut sh = shadowed.clone();
                scan_bs(body, &mut sh, out);
                scan_bs(continue_block, &mut sh, out);
            }
            StmtKind::Labeled { stmt, .. } => scan_s(stmt, shadowed, out),
            StmtKind::If { cond, then_block, elsifs, else_block }
            | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                scan_e(cond, shadowed, out);
                let mut sh = shadowed.clone();
                scan_bs(then_block, &mut sh, out);
                for (c, b) in elsifs {
                    scan_e(c, shadowed, out);
                    let mut sh2 = shadowed.clone();
                    scan_bs(b, &mut sh2, out);
                }
                if let Some(b) = else_block {
                    let mut sh2 = shadowed.clone();
                    scan_bs(b, &mut sh2, out);
                }
            }
            StmtKind::While { cond, body, continue_block, .. } => {
                scan_e(cond, shadowed, out);
                let mut sh = shadowed.clone();
                scan_bs(body, &mut sh, out);
                if let Some(b) = continue_block { scan_bs(b, &mut sh, out); }
            }
            StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
                let mut sh = shadowed.clone();
                if let Some(e) = init { scan_e(e, &mut sh, out); }
                if let Some(e) = cond { scan_e(e, &mut sh, out); }
                if let Some(e) = step { scan_e(e, &mut sh, out); }
                scan_bs(body, &mut sh, out);
                if let Some(b) = continue_block { scan_bs(b, &mut sh, out); }
            }
            StmtKind::Foreach { var, decl, list, body, continue_block, .. } => {
                scan_e(list, shadowed, out);
                let mut sh = shadowed.clone();
                if matches!(decl, Some(DeclKind::My | DeclKind::State)) {
                    if let Some(Expr { kind: ExprKind::Var { sigil, name }, .. }) = var.as_deref() {
                        sh.insert((*sigil, name.clone()));
                    }
                } else if let Some(v) = var {
                    scan_e(v, &mut sh, out);
                }
                scan_bs(body, &mut sh, out);
                if let Some(b) = continue_block { scan_bs(b, &mut sh, out); }
            }
            StmtKind::Package { block: Some(bs), .. } => {
                let mut sh = shadowed.clone();
                scan_bs(bs, &mut sh, out);
            }
            StmtKind::Modifier { stmt, expr, .. } => {
                scan_s(stmt, shadowed, out);
                scan_e(expr, shadowed, out);
            }
            _ => {}
        }
    }
    fn scan_bs(bs: &[Stmt], shadowed: &mut FxHashSet<(VarSigil, String)>, out: &mut FxHashSet<(VarSigil, String)>) {
        for st in bs {
            scan_s(st, shadowed, out);
        }
    }
    fn walk_for_phase(stmts: &[Stmt], out: &mut FxHashSet<(VarSigil, String)>) {
        for st in stmts {
            match &st.kind {
                StmtKind::PhaseBlock { body, .. } | StmtKind::SubDef { body, .. } => {
                    let mut sh = FxHashSet::default();
                    scan_bs(body, &mut sh, out);
                }
                StmtKind::Block(bs)
                | StmtKind::Package { block: Some(bs), .. } => walk_for_phase(bs, out),
                StmtKind::BlockContinue { body, continue_block } => {
                    walk_for_phase(body, out);
                    walk_for_phase(continue_block, out);
                }
                StmtKind::Labeled { stmt, .. } => walk_for_phase(std::slice::from_ref(stmt.as_ref()), out),
                _ => {}
            }
        }
    }
    walk_for_phase(stmts, &mut out);
    out
}

fn local_slice_parts(e: &Expr) -> Option<(&Expr, &Expr, bool)> {
    match &e.kind {
        ExprKind::Slice { target, indices, is_hash, .. } => {
            Some((target.as_ref(), indices.as_ref(), *is_hash))
        }
        ExprKind::Index { target, index, is_hash, is_arrow: false }
            if matches!(
                target.kind,
                ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                    | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
            ) =>
        {
            Some((target.as_ref(), index.as_ref(), *is_hash))
        }
        _ => None,
    }
}

fn collect_own_state_decls(stmts: &[Stmt]) -> Vec<(usize, VarSigil, String)> {
    fn walk_expr(e: &Expr, out: &mut Vec<(usize, VarSigil, String)>) {
        match &e.kind {
            ExprKind::Decl { kind: DeclKind::State, target } => match &target.kind {
                ExprKind::Var { sigil, name } => {
                    out.push((target.as_ref() as *const Expr as usize, *sigil, name.clone()));
                }
                ExprKind::List(items) => {
                    out.push((target.as_ref() as *const Expr as usize, VarSigil::Scalar, "__list".to_owned()));
                    for it in items {
                        if let ExprKind::Var { sigil, name } = &it.kind {
                            out.push((it as *const Expr as usize, *sigil, name.clone()));
                        }
                    }
                }
                _ => {}
            },
            ExprKind::Decl { target, .. } => walk_expr(target, out),
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, out);
                walk_expr(rhs, out);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::UndefTarget(operand)
            | ExprKind::RefLastIdx(operand)
            | ExprKind::EvalStr(operand)
            | ExprKind::EvalBytes(operand)
            | ExprKind::Qx(operand)
            | ExprKind::DoFile(operand)
            | ExprKind::GotoSub(operand)
            | ExprKind::Require(operand)
            | ExprKind::Readline(Some(operand))
            | ExprKind::Return(Some(operand)) => walk_expr(operand, out),
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                walk_expr(cond, out);
                walk_expr(then_expr, out);
                walk_expr(else_expr, out);
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                for x in xs {
                    walk_expr(x, out);
                }
            }
            ExprKind::Call { callee, args, filehandle } => {
                walk_expr(callee, out);
                for a in args {
                    walk_expr(a, out);
                }
                if let Some(fh) = filehandle {
                    walk_expr(fh, out);
                }
            }
            ExprKind::MethodCall { invocant, args, .. } => {
                walk_expr(invocant, out);
                for a in args {
                    walk_expr(a, out);
                }
            }
            ExprKind::Index { target, index, .. } => {
                walk_expr(target, out);
                walk_expr(index, out);
            }
            ExprKind::Slice { target, indices, .. } => {
                walk_expr(target, out);
                walk_expr(indices, out);
            }
            ExprKind::InterpStr(ps) => {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        walk_expr(ex, out);
                    }
                }
            }
            ExprKind::Subst { target, subst, .. } => {
                if let Some(t) = target {
                    walk_expr(t, out);
                }
                if let Some(ps) = &subst.pattern_interp {
                    for p in ps {
                        if let InterpPart::Expr(ex) = p {
                            walk_expr(ex, out);
                        }
                    }
                }
                if let Some(ps) = &subst.replace_interp {
                    for p in ps {
                        if let InterpPart::Expr(ex) = p {
                            walk_expr(ex, out);
                        }
                    }
                }
            }
            ExprKind::Match { target, regex, .. } => {
                if let Some(t) = target {
                    walk_expr(t, out);
                }
                if let Some(ps) = &regex.interp_parts {
                    for p in ps {
                        if let InterpPart::Expr(ex) = p {
                            walk_expr(ex, out);
                        }
                    }
                }
            }
            ExprKind::Qr(regex) => {
                if let Some(ps) = &regex.interp_parts {
                    for p in ps {
                        if let InterpPart::Expr(ex) = p {
                            walk_expr(ex, out);
                        }
                    }
                }
            }
            ExprKind::Translit { target: Some(t), .. } => walk_expr(t, out),
            ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
                for x in list {
                    walk_expr(x, out);
                }
                match block_or_expr {
                    BlockOrExpr::Block(bs) => walk_stmts(bs, out),
                    BlockOrExpr::Expr(ex) => walk_expr(ex, out),
                }
            }
            ExprKind::Sort { cmp, list } => {
                for x in list {
                    walk_expr(x, out);
                }
                if let Some(SortCmp::Block(bs)) = cmp {
                    walk_stmts(bs, out);
                }
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => walk_stmts(bs, out),
            ExprKind::AnonSub { .. } => {}
            _ => {}
        }
    }
    fn walk_stmt(s: &Stmt, out: &mut Vec<(usize, VarSigil, String)>) {
        match &s.kind {
            StmtKind::Expr(e) => walk_expr(e, out),
            StmtKind::Block(bs) | StmtKind::Package { block: Some(bs), .. } => walk_stmts(bs, out),
            StmtKind::BlockContinue { body, continue_block } => {
                walk_stmts(body, out);
                walk_stmts(continue_block, out);
            }
            StmtKind::Labeled { stmt, .. } => walk_stmt(stmt, out),
            StmtKind::If { cond, then_block, elsifs, else_block }
            | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                walk_expr(cond, out);
                walk_stmts(then_block, out);
                for (c, b) in elsifs {
                    walk_expr(c, out);
                    walk_stmts(b, out);
                }
                if let Some(b) = else_block {
                    walk_stmts(b, out);
                }
            }
            StmtKind::While { cond, body, continue_block, .. } => {
                walk_expr(cond, out);
                walk_stmts(body, out);
                if let Some(b) = continue_block {
                    walk_stmts(b, out);
                }
            }
            StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
                if let Some(e) = init { walk_expr(e, out); }
                if let Some(e) = cond { walk_expr(e, out); }
                if let Some(e) = step { walk_expr(e, out); }
                walk_stmts(body, out);
                if let Some(b) = continue_block {
                    walk_stmts(b, out);
                }
            }
            StmtKind::Foreach { var, list, body, continue_block, .. } => {
                if let Some(v) = var { walk_expr(v, out); }
                walk_expr(list, out);
                walk_stmts(body, out);
                if let Some(b) = continue_block {
                    walk_stmts(b, out);
                }
            }
            StmtKind::Modifier { stmt, expr, .. } => {
                walk_stmt(stmt, out);
                walk_expr(expr, out);
            }
            StmtKind::SubDef { .. } | StmtKind::PhaseBlock { .. } => {}
            _ => {}
        }
    }
    fn walk_stmts(stmts: &[Stmt], out: &mut Vec<(usize, VarSigil, String)>) {
        for s in stmts {
            walk_stmt(s, out);
        }
    }
    let mut out = Vec::new();
    walk_stmts(stmts, &mut out);
    out
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn collect_tie_and_overload_in_stmts(stmts: &[Stmt]) -> (bool, FxHashSet<String>, bool) {
    fn walk_expr(e: &Expr, has_tie: &mut bool, tied_vars: &mut FxHashSet<String>) {
        match &e.kind {
            ExprKind::Call { callee, args, filehandle } => {
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "tie" || w == "dbmopen") {
                    *has_tie = true;
                    if let Some(a0) = args.first() {
                        match &a0.kind {
                            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                                tied_vars.insert(name.clone());
                            }
                            ExprKind::Decl { target, .. } => {
                                if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                                    tied_vars.insert(name.clone());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                walk_expr(callee, has_tie, tied_vars);
                for a in args {
                    walk_expr(a, has_tie, tied_vars);
                }
                if let Some(fh) = filehandle {
                    walk_expr(fh, has_tie, tied_vars);
                }
            }
            ExprKind::Decl { target, .. } => walk_expr(target, has_tie, tied_vars),
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, has_tie, tied_vars);
                walk_expr(rhs, has_tie, tied_vars);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::UndefTarget(operand)
            | ExprKind::RefLastIdx(operand)
            | ExprKind::EvalStr(operand)
            | ExprKind::EvalBytes(operand)
            | ExprKind::Qx(operand)
            | ExprKind::DoFile(operand)
            | ExprKind::GotoSub(operand)
            | ExprKind::Require(operand)
            | ExprKind::Readline(Some(operand))
            | ExprKind::Return(Some(operand)) => walk_expr(operand, has_tie, tied_vars),
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                walk_expr(cond, has_tie, tied_vars);
                walk_expr(then_expr, has_tie, tied_vars);
                walk_expr(else_expr, has_tie, tied_vars);
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                for x in xs {
                    walk_expr(x, has_tie, tied_vars);
                }
            }
            ExprKind::MethodCall { invocant, args, .. } => {
                walk_expr(invocant, has_tie, tied_vars);
                for a in args {
                    walk_expr(a, has_tie, tied_vars);
                }
            }
            ExprKind::Index { target, index, .. } => {
                walk_expr(target, has_tie, tied_vars);
                walk_expr(index, has_tie, tied_vars);
            }
            ExprKind::Slice { target, indices, .. } => {
                walk_expr(target, has_tie, tied_vars);
                walk_expr(indices, has_tie, tied_vars);
            }
            ExprKind::InterpStr(ps) => {
                for p in ps {
                    if let InterpPart::Expr(ex) = p {
                        walk_expr(ex, has_tie, tied_vars);
                    }
                }
            }
            ExprKind::Subst { target, subst, .. } => {
                if let Some(t) = target {
                    walk_expr(t, has_tie, tied_vars);
                }
                if let Some(ex) = &subst.replace_eval {
                    walk_expr(ex, has_tie, tied_vars);
                }
            }
            ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
                for x in list {
                    walk_expr(x, has_tie, tied_vars);
                }
                match block_or_expr {
                    BlockOrExpr::Block(bs) => walk_stmts(bs, has_tie, tied_vars, &mut false),
                    BlockOrExpr::Expr(ex) => walk_expr(ex, has_tie, tied_vars),
                }
            }
            ExprKind::Sort { cmp, list } => {
                for x in list {
                    walk_expr(x, has_tie, tied_vars);
                }
                if let Some(SortCmp::Block(bs)) = cmp {
                    walk_stmts(bs, has_tie, tied_vars, &mut false);
                }
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) | ExprKind::AnonSub { body: bs, .. } => {
                walk_stmts(bs, has_tie, tied_vars, &mut false);
            }
            _ => {}
        }
    }
    fn walk_stmts(
        stmts: &[Stmt],
        has_tie: &mut bool,
        tied_vars: &mut FxHashSet<String>,
        has_concat_ov: &mut bool,
    ) {
        for s in stmts {
            match &s.kind {
                StmtKind::Expr(e) => walk_expr(e, has_tie, tied_vars),
                StmtKind::Use { module, args: Some(arg_expr), negated: false, .. } if module == "overload" => {
                    let mut items = Vec::new();
                    extract_pragma_strings(arg_expr, &mut items);
                    if items.iter().any(|it| it == "." || it == ".=") {
                        *has_concat_ov = true;
                    }
                    walk_expr(arg_expr, has_tie, tied_vars);
                }
                StmtKind::Block(bs)
                | StmtKind::SubDef { body: bs, .. }
                | StmtKind::PhaseBlock { body: bs, .. }
                | StmtKind::Package { block: Some(bs), .. } => {
                    walk_stmts(bs, has_tie, tied_vars, has_concat_ov);
                }
                StmtKind::BlockContinue { body, continue_block } => {
                    walk_stmts(body, has_tie, tied_vars, has_concat_ov);
                    walk_stmts(continue_block, has_tie, tied_vars, has_concat_ov);
                }
                StmtKind::Labeled { stmt, .. } => {
                    walk_stmts(std::slice::from_ref(stmt.as_ref()), has_tie, tied_vars, has_concat_ov);
                }
                StmtKind::If { cond, then_block, elsifs, else_block }
                | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                    walk_expr(cond, has_tie, tied_vars);
                    walk_stmts(then_block, has_tie, tied_vars, has_concat_ov);
                    for (c, b) in elsifs {
                        walk_expr(c, has_tie, tied_vars);
                        walk_stmts(b, has_tie, tied_vars, has_concat_ov);
                    }
                    if let Some(b) = else_block {
                        walk_stmts(b, has_tie, tied_vars, has_concat_ov);
                    }
                }
                StmtKind::While { cond, body, continue_block, .. } => {
                    walk_expr(cond, has_tie, tied_vars);
                    walk_stmts(body, has_tie, tied_vars, has_concat_ov);
                    if let Some(b) = continue_block {
                        walk_stmts(b, has_tie, tied_vars, has_concat_ov);
                    }
                }
                StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
                    if let Some(e) = init { walk_expr(e, has_tie, tied_vars); }
                    if let Some(e) = cond { walk_expr(e, has_tie, tied_vars); }
                    if let Some(e) = step { walk_expr(e, has_tie, tied_vars); }
                    walk_stmts(body, has_tie, tied_vars, has_concat_ov);
                    if let Some(b) = continue_block {
                        walk_stmts(b, has_tie, tied_vars, has_concat_ov);
                    }
                }
                StmtKind::Foreach { var, list, body, continue_block, .. } => {
                    if let Some(v) = var { walk_expr(v, has_tie, tied_vars); }
                    walk_expr(list, has_tie, tied_vars);
                    walk_stmts(body, has_tie, tied_vars, has_concat_ov);
                    if let Some(b) = continue_block {
                        walk_stmts(b, has_tie, tied_vars, has_concat_ov);
                    }
                }
                StmtKind::Modifier { stmt, expr, .. } => {
                    walk_stmts(std::slice::from_ref(stmt.as_ref()), has_tie, tied_vars, has_concat_ov);
                    walk_expr(expr, has_tie, tied_vars);
                }
                _ => {}
            }
        }
    }
    let mut has_tie = false;
    let mut tied_vars = FxHashSet::default();
    let mut has_concat_ov = false;
    walk_stmts(stmts, &mut has_tie, &mut tied_vars, &mut has_concat_ov);
    (has_tie, tied_vars, has_concat_ov)
}

fn ops_may_leave_heap_in_reg(ops: &[Op], reg: Reg) -> bool {
    let mut dirty = false;
    for op in ops {
        match *op {
            Op::ClearReg { reg: r } if r == reg => dirty = false,
            Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count }
                if reg >= start && reg < start.saturating_add(count) =>
            {
                dirty = false;
            }
            Op::LoadConst { dst, .. }
            | Op::LoadUndef { dst }
            | Op::ArrayLen { dst, .. }
            | Op::ArrayLastIdx { dst, .. }
            | Op::ListLen { dst }
            | Op::IsDefined { dst, .. }
            | Op::SubExists { dst, .. }
            | Op::IndexExists { dst, .. }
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
            | Op::Add { dst, .. }
            | Op::AddNoWarnLhs { dst, .. }
            | Op::Sub { dst, .. }
            | Op::Mul { dst, .. }
            | Op::Div { dst, .. }
            | Op::Mod { dst, .. }
            | Op::Pow { dst, .. }
            | Op::AddImm { dst, .. }
            | Op::ModImm { dst, .. }
            | Op::Not { dst, .. }
            | Op::Xor { dst, .. } if dst == reg => {
                dirty = false;
            }
            Op::Move { dst, .. }
            | Op::LoadStr { dst, .. }
            | Op::NewCell { dst, .. }
            | Op::LoadCell { dst, .. }
            | Op::LoadUpval { dst, .. }
            | Op::GetUpvalContainer { dst, .. }
            | Op::LoadGlobal { dst, .. }
            | Op::GetGlobalContainer { dst, .. }
            | Op::LoadArgsArray { dst }
            | Op::LoadArgElem { dst, .. }
            | Op::ShiftArg { dst }
            | Op::LoadPackage { dst }
            | Op::LoadCurrentSub { dst }
            | Op::LoadDataHandle { dst }
            | Op::NewArray { dst }
            | Op::NewHash { dst }
            | Op::NewArrayFromList { dst }
            | Op::NewArrayRefFromList { dst }
            | Op::NewArrayRef1 { dst, .. }
            | Op::NewHashRefFromList { dst }
            | Op::NewHashRef1 { dst, .. }
            | Op::NewHashRef2 { dst, .. }
            | Op::MakeRef { dst, .. }
            | Op::MakeElemRef { dst, .. }
            | Op::MakeLvalueSubstr { dst, .. }
            | Op::MakeLvalueVec { dst, .. }
            | Op::AddInt { dst, .. }
            | Op::SubInt { dst, .. }
            | Op::MulInt { dst, .. }
            | Op::DivInt { dst, .. }
            | Op::ModInt { dst, .. }
            | Op::NegInt { dst, .. }
            | Op::IntCmp { dst, .. }
            | Op::BitAndInt { dst, .. }
            | Op::BitOrInt { dst, .. }
            | Op::BitXorInt { dst, .. }
            | Op::BitNotInt { dst, .. }
            | Op::MakeConstRef { dst, .. }
            | Op::MakeScalarRef { dst, .. }
            | Op::Deref { dst, .. }
            | Op::ListBufGet { dst, .. }
            | Op::PopListTo { dst }
            | Op::PopListRaw { dst }
            | Op::IndexGet { dst, .. }
            | Op::ArrayGetImm { dst, .. }
            | Op::IndexDelete { dst, .. }
            | Op::HashGetConst { dst, .. }
            | Op::Neg { dst, .. }
            | Op::Pos { dst, .. }
            | Op::Concat { dst, .. }
            | Op::ConcatBytes { dst, .. }
            | Op::ConcatConst { dst, .. }
            | Op::ConcatRange { dst, .. }
            | Op::AppendConcatRange { dst, .. }
            | Op::Repeat { dst, .. }
            | Op::RepeatList { dst, .. }
            | Op::SliceAssign { dst, .. }
            | Op::SliceDelete { dst, .. }
            | Op::CallBuiltin { dst, .. }
            | Op::CallNamed { dst, .. }
            | Op::CallValue { dst, .. }
            | Op::CallMethod { dst, .. }
            | Op::CallMethodDyn { dst, .. }
            | Op::BlessConst { dst, .. }
            | Op::MakeClosure { dst, .. }
            | Op::MakeQr { dst, .. }
            | Op::MakeQrDyn { dst, .. }
            | Op::MatchRegex { dst, .. }
            | Op::MatchRegexDyn { dst, .. }
            | Op::SubstRegex { dst, .. }
            | Op::SubstRegexDyn { dst, .. }
            | Op::SubstRegexEval { dst, .. }
            | Op::SubstRegexDynEval { dst, .. }
            | Op::Translit { dst, .. }
            | Op::LoadCapture { dst, .. }
            | Op::EvalString { dst, .. }
            | Op::SmartMatch { dst, .. }
            | Op::Isa { dst, .. }
            | Op::BitAndNum { dst, .. }
            | Op::BitOrNum { dst, .. }
            | Op::BitXorNum { dst, .. }
            | Op::BitNotNum { dst, .. }
            | Op::StrBitAnd { dst, .. }
            | Op::StrBitOr { dst, .. }
            | Op::StrBitXor { dst, .. }
            | Op::StrBitNot { dst, .. }
            | Op::RequireModule { dst, .. }
            | Op::DoFile { dst, .. }
            | Op::Readline { dst, .. }
            | Op::Glob { dst, .. }
            | Op::Qx { dst, .. }
            | Op::FileTest { dst, .. }
            | Op::SortList { dst, .. }
            | Op::GetPos { dst, .. }
            | Op::SetPos { dst, .. }
            | Op::ApplyCaseModes { dst, .. }
            | Op::JoinArrayWithListSep { dst, .. } if dst == reg => {
                dirty = true;
            }
            Op::HashInc { dst, want_val, .. }
            | Op::HashAddVal { dst, want_val, .. }
            | Op::HashIncConcatConst { dst, want_val, .. }
            | Op::HashIncConcat2 { dst, want_val, .. } if want_val && dst == reg => {
                dirty = true;
            }
            Op::SubstRegex { target_out, .. }
            | Op::SubstRegexDyn { target_out, .. }
            | Op::SubstRegexEval { target_out, .. }
            | Op::SubstRegexDynEval { target_out, .. }
            | Op::Translit { target_out, .. } if target_out == reg => {
                dirty = true;
            }
            _ => {}
        }
    }
    dirty
}

fn expr_refs_regex_capture(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Var { sigil: VarSigil::Scalar, name } => {
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_digit()))
                || matches!(name.as_str(), "&" | "`" | "'" | "+" | "-")
        }
        ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Array, name } => {
            matches!(name.as_str(), "+" | "-" | "^CAPTURE")
        }
        ExprKind::InterpStr(parts) => parts.iter().any(|p| match p {
            InterpPart::Expr(sub) => expr_refs_regex_capture(sub),
            _ => false,
        }),
        ExprKind::Unary { operand, .. }
        | ExprKind::Deref { operand, .. }
        | ExprKind::EvalStr(operand)
        | ExprKind::DoFile(operand) => expr_refs_regex_capture(operand),
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_refs_regex_capture(lhs) || expr_refs_regex_capture(rhs)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_refs_regex_capture(cond)
                || expr_refs_regex_capture(then_expr)
                || expr_refs_regex_capture(else_expr)
        }
        ExprKind::Index { target, index, .. } => {
            expr_refs_regex_capture(target) || expr_refs_regex_capture(index)
        }
        ExprKind::Slice { target, indices, .. } => {
            expr_refs_regex_capture(target) || expr_refs_regex_capture(indices)
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(expr_refs_regex_capture)
        }
        ExprKind::Call { args, .. } => args.iter().any(expr_refs_regex_capture),
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_refs_regex_capture(invocant) || args.iter().any(expr_refs_regex_capture)
        }
        ExprKind::DoBlock(stmts) | ExprKind::EvalBlock(stmts) => !stmts.is_empty(),
        _ => false,
    }
}

impl Compiler<'_> {
    #[cold]
    #[inline(never)]
    fn prescan_begin_require_protos(&mut self, stmts: &[Stmt]) {
        let mut paths = Vec::new();
        collect_require_str_paths(stmts, &mut paths);
        let pkg = self.cur().package;
        // Also record compile-time `*Pkg::name = ...` glob overrides in BEGIN blocks
        let mut bpkg = pkg;
        for bst in stmts {
            match &bst.kind {
                StmtKind::Package { name, block: None, .. } => {
                    bpkg = self.interner.intern(name);
                }
                StmtKind::Expr(Expr {
                    kind: ExprKind::Binary { op: BinOp::Assign, lhs, rhs },
                    ..
                }) => {
                    let glob_target_name = match &lhs.kind {
                        ExprKind::Var { sigil: VarSigil::Glob, name } => Some(name.as_str()),
                        ExprKind::Deref { sigil: VarSigil::Glob, operand } => match &operand.kind {
                            ExprKind::Str(s) => Some(s.as_str()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(name) = glob_target_name {
                        let (gpkg, gshort) = if let Some(pos) = name.rfind("::") {
                            let p = &name[..pos];
                            (
                                if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                                name[pos + 2..].to_owned(),
                            )
                        } else {
                            (bpkg, name.to_owned())
                        };
                        if !gshort.is_empty() {
                            self.known_bareword_subs.entry(gpkg).or_default().insert(gshort.clone());
                            // Propagate prototype if aliasing to a known prototyped sub (e.g. `*{q|CORE::GLOBAL::readpipe|} = \&{q|foo|}`)
                            let rhs_sub_name = match &rhs.kind {
                                ExprKind::Unary { op: UnOp::Ref, operand } => match &operand.kind {
                                    ExprKind::Var { sigil: VarSigil::Code, name } => Some(name.as_str()),
                                    ExprKind::Deref { sigil: VarSigil::Code, operand: inner } => match &inner.kind {
                                        ExprKind::Str(s) => Some(s.as_str()),
                                        _ => None,
                                    },
                                    _ => None,
                                },
                                _ => None,
                            };
                            if let Some(rname) = rhs_sub_name {
                                let (rpkg, rsym) = if let Some(pos) = rname.rfind("::") {
                                    let p = &rname[..pos];
                                    (
                                        if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                                        self.interner.intern(&rname[pos + 2..]),
                                    )
                                } else {
                                    (bpkg, self.interner.intern(rname))
                                };
                                if let Some(rp) = self.sub_protos.get(&(rpkg, rsym)).cloned() {
                                    let gsym = self.interner.intern(&gshort);
                                    self.sub_protos.insert((gpkg, gsym), rp);
                                }
                            }
                        }
                    } else if let ExprKind::Index { target, index, is_hash: true, .. } = &lhs.kind {
                        if let ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Scalar, name: hname } = &target.kind {
                            if hname == "::" || hname.ends_with("::") {
                                if let ExprKind::Str(gshort) | ExprKind::Bareword(gshort) = &index.kind {
                                    let p = hname.trim_end_matches("::");
                                    let gpkg = if p.is_empty() {
                                        SymId::MAIN
                                    } else {
                                        self.interner.intern(p)
                                    };
                                    if !gshort.is_empty() && !gshort.ends_with("::") {
                                        self.known_bareword_subs
                                            .entry(gpkg)
                                            .or_default()
                                            .insert(gshort.clone());
                                        let sym = self.interner.intern(gshort);
                                        self.sub_protos.entry((gpkg, sym)).or_insert_with(String::new);
                                        if matches!(
                                            &rhs.kind,
                                            ExprKind::Unary { op: UnOp::Ref, operand }
                                                if matches!(operand.kind, ExprKind::Undef)
                                        ) {
                                            self.const_undef_subs.insert((gpkg, gshort.clone()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut imports: Vec<(String, Option<Expr>)> = Vec::new();
        collect_begin_import_calls(stmts, &mut imports);
        for (mod_name, args_opt) in &imports {
            self.register_use_imports(mod_name, args_opt.as_ref());
        }
        for path in paths {
            let content = std::fs::read_to_string(&path)
                .or_else(|_| std::fs::read_to_string(format!("t/{}", path.trim_start_matches("./"))));
            if let Ok(src) = content {
                for (name, proto_opt) in extract_file_sub_protos(&src) {
                    if let Some(proto) = proto_opt {
                        let sym = self.interner.intern(&name);
                        self.sub_protos.entry((pkg, sym)).or_insert_with(|| proto.clone());
                        self.sub_protos.entry((SymId::MAIN, sym)).or_insert(proto);
                    }
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn collect_begin_import_calls(stmts: &[Stmt], out: &mut Vec<(String, Option<Expr>)>) {
    fn walk_e(e: &Expr, out: &mut Vec<(String, Option<Expr>)>) {
        match &e.kind {
            ExprKind::MethodCall { invocant, method: MethodName::Static(m), args, .. } if m == "import" => {
                if let ExprKind::Bareword(mod_name) | ExprKind::Str(mod_name) = &invocant.kind {
                    let arg_expr = if args.is_empty() {
                        None
                    } else if args.len() == 1 {
                        Some(args[0].clone())
                    } else {
                        Some(Expr { kind: ExprKind::List(args.clone()), line: e.line })
                    };
                    out.push((mod_name.clone(), arg_expr));
                }
            }
            ExprKind::EvalBlock(bs) | ExprKind::DoBlock(bs) => collect_begin_import_calls(bs, out),
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_e(lhs, out);
                walk_e(rhs, out);
            }
            ExprKind::Unary { operand, .. } => walk_e(operand, out),
            ExprKind::List(xs) => {
                for x in xs {
                    walk_e(x, out);
                }
            }
            _ => {}
        }
    }
    for s in stmts {
        match &s.kind {
            StmtKind::Expr(e) => walk_e(e, out),
            StmtKind::Block(bs) => collect_begin_import_calls(bs, out),
            StmtKind::Modifier { stmt, .. } => collect_begin_import_calls(std::slice::from_ref(stmt.as_ref()), out),
            StmtKind::If { then_block, elsifs, else_block, .. }
            | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
                collect_begin_import_calls(then_block, out);
                for (_, b) in elsifs {
                    collect_begin_import_calls(b, out);
                }
                if let Some(b) = else_block {
                    collect_begin_import_calls(b, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_require_str_paths(stmts: &[Stmt], out: &mut Vec<String>) {
    for s in stmts {
        match &s.kind {
            StmtKind::Expr(e) => collect_require_str_expr(e, out),
            StmtKind::Block(bs) => collect_require_str_paths(bs, out),
            StmtKind::Modifier { stmt, .. } => collect_require_str_paths(&[*stmt.clone()], out),
            StmtKind::If { then_block, elsifs, else_block, .. }
            | StmtKind::Unless { then_block, elsifs, else_block, .. } => {
                collect_require_str_paths(then_block, out);
                for (_, b) in elsifs {
                    collect_require_str_paths(b, out);
                }
                if let Some(b) = else_block {
                    collect_require_str_paths(b, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_require_str_expr(e: &Expr, out: &mut Vec<String>) {
    match &e.kind {
        ExprKind::Require(inner) => {
            if let ExprKind::Str(p) = &inner.kind {
                if p.ends_with(".pl") || p.ends_with(".pm") {
                    out.push(p.clone());
                }
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_require_str_expr(lhs, out);
            collect_require_str_expr(rhs, out);
        }
        _ => {}
    }
}

pub(crate) use crate::parser::extract_file_sub_protos;

fn is_defins_source(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Readline(_) | ExprKind::GlobLit(_) => true,
        ExprKind::Call { callee, .. } => matches!(
            &callee.kind,
            ExprKind::Bareword(w) if matches!(w.as_str(), "glob" | "readdir" | "each" | "readline")
        ),
        _ => false,
    }
}

#[inline]
fn is_const_false_cond(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Int(0) | ExprKind::Undef => true,
        ExprKind::Float(f) => *f == 0.0,
        ExprKind::Str(s) => s.is_empty() || s == "0",
        ExprKind::Unary { op: UnOp::Not, operand } => is_const_true_cond(operand),
        _ => false,
    }
}

#[inline]
fn is_const_true_cond(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Int(n) => *n != 0,
        ExprKind::Float(f) => *f != 0.0 && !f.is_nan(),
        ExprKind::Str(s) => !s.is_empty() && s != "0",
        ExprKind::Unary { op: UnOp::Not, operand } => is_const_false_cond(operand),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn expr_has_top_my_decl(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Decl { kind: DeclKind::My, .. } => true,
        ExprKind::List(items) => items.iter().any(expr_has_top_my_decl),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn stmt_has_top_my_decl(stmt: &Stmt) -> bool {
    match &stmt.kind {
        StmtKind::Expr(e) => expr_has_top_my_decl(e),
        _ => false,
    }
}

fn expr_contains_regex(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Match { .. } | ExprKind::Subst { .. } => true,
        ExprKind::Binary { lhs, rhs, .. } => expr_contains_regex(lhs) || expr_contains_regex(rhs),
        ExprKind::Unary { operand, .. } => expr_contains_regex(operand),
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_contains_regex(cond) || expr_contains_regex(then_expr) || expr_contains_regex(else_expr)
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(expr_contains_regex)
        }
        ExprKind::Call { callee, args, .. } => {
            expr_contains_regex(callee) || args.iter().any(expr_contains_regex)
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_contains_regex(invocant) || args.iter().any(expr_contains_regex)
        }
        ExprKind::Decl { target, .. } => expr_contains_regex(target),
        ExprKind::TernaryChain { branches, else_expr } => {
            branches.iter().any(|(c, t, _)| expr_contains_regex(c) || expr_contains_regex(t))
                || expr_contains_regex(else_expr)
        }
        ExprKind::Index { target, index, .. } => expr_contains_regex(target) || expr_contains_regex(index),
        ExprKind::Slice { target, indices, .. } => expr_contains_regex(target) || expr_contains_regex(indices),
        ExprKind::Deref { operand, .. } => expr_contains_regex(operand),
        ExprKind::Return(Some(e)) => expr_contains_regex(e),
        _ => false,
    }
}

fn stmts_contain_regex_in_scope(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| match &s.kind {
        StmtKind::Expr(e) => expr_contains_regex(e),
        StmtKind::Modifier { stmt, expr, .. } => {
            expr_contains_regex(expr) || stmts_contain_regex_in_scope(std::slice::from_ref(stmt))
        }
        StmtKind::Labeled { stmt, .. } => stmts_contain_regex_in_scope(std::slice::from_ref(stmt)),
        StmtKind::If { cond, .. } | StmtKind::Unless { cond, .. } => expr_contains_regex(cond),
        StmtKind::While { cond, .. } => expr_contains_regex(cond),
        StmtKind::CFor { init, cond, step, .. } => {
            init.as_deref().is_some_and(expr_contains_regex)
                || cond.as_deref().is_some_and(expr_contains_regex)
                || step.as_deref().is_some_and(expr_contains_regex)
        }
        StmtKind::Foreach { list, .. } => expr_contains_regex(list),
        _ => false,
    })
}

fn shift_alt_branch_backrefs(pat: &str, cum_user_end: &[usize]) -> String {
    let bytes = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b']' {
                in_class = false;
            }
            let ch = pat[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if (b'1'..=b'9').contains(&next) {
                let mut j = i + 1;
                let mut num: usize = 0;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    num = num * 10 + (bytes[j] - b'0') as usize;
                    j += 1;
                }
                let shift = cum_user_end.iter().filter(|&&e| e < num).count();
                let new_num = num + shift;
                out.push('\\');
                out.push_str(&new_num.to_string());
                i = j;
                continue;
            }
            if next == b'g' && i + 2 < bytes.len() {
                if bytes[i + 2] == b'{' {
                    let mut j = i + 3;
                    if j < bytes.len() && bytes[j].is_ascii_digit() {
                        let mut num: usize = 0;
                        while j < bytes.len() && bytes[j].is_ascii_digit() {
                            num = num * 10 + (bytes[j] - b'0') as usize;
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b'}' && num >= 1 {
                            let shift = cum_user_end.iter().filter(|&&e| e < num).count();
                            let new_num = num + shift;
                            out.push_str(&format!("\\g{{{}}}", new_num));
                            i = j + 1;
                            continue;
                        }
                    }
                } else if (b'1'..=b'9').contains(&bytes[i + 2]) {
                    let mut j = i + 2;
                    let mut num: usize = 0;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        num = num * 10 + (bytes[j] - b'0') as usize;
                        j += 1;
                    }
                    let shift = cum_user_end.iter().filter(|&&e| e < num).count();
                    let new_num = num + shift;
                    out.push_str(&format!("\\g{{{}}}", new_num));
                    i = j;
                    continue;
                }
            }
            let ch = pat[i + 1..].chars().next().unwrap();
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        let ch = pat[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_regex_capture_groups(pat: &str) -> usize {
    let bytes = pat.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    let mut count = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            i += 1;
            if i < bytes.len() && bytes[i] == b'^' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b']' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                if i + 2 < bytes.len()
                    && ((bytes[i + 2] == b'<'
                        && !(i + 3 < bytes.len() && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!')))
                        || bytes[i + 2] == b'\''
                        || (bytes[i + 2] == b'P' && i + 3 < bytes.len() && bytes[i + 3] == b'<'))
                {
                    count += 1;
                }
            } else {
                count += 1;
            }
        }
        i += 1;
    }
    count
}
