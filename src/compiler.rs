use rustc_hash::FxHashSet;

use crate::ast::*;
use crate::bytecode::*;
use crate::intern::{Interner, SymId};
use crate::value::{Value, INT48_MAX, INT48_MIN};

/// Stable IDs for core Perl builtins dispatched via `Op::CallBuiltin`.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuiltinId {
    Print = 0,
    Say,
    Printf,
    Sprintf,
    Open,
    Close,
    Read,
    Seek,
    Tell,
    Eof,
    Binmode,
    Select,
    Getc,
    Chomp,
    Chop,
    Length,
    Substr,
    Index,
    Rindex,
    Lc,
    Uc,
    Lcfirst,
    Ucfirst,
    Fc,
    Chr,
    Ord,
    Hex,
    Oct,
    Reverse,
    Join,
    Split,
    Quotemeta,
    Pack,
    Unpack,
    Push,
    Pop,
    Shift,
    Unshift,
    Splice,
    Scalar,
    Keys,
    Values,
    Each,
    Exists,
    Delete,
    Abs,
    Int,
    Sqrt,
    Sin,
    Cos,
    Atan2,
    Exp,
    Log,
    Rand,
    Srand,
    Defined,
    Ref,
    Bless,
    Wantarray,
    Caller,
    Die,
    Warn,
    Exit,
    Sleep,
    Time,
    Localtime,
    Gmtime,
    System,
    Exec,
    Stat,
    Lstat,
    Unlink,
    Rename,
    Mkdir,
    Rmdir,
    Chdir,
    Chmod,
    Opendir,
    Readdir,
    Closedir,
    Glob,
    Pos,
    Vec,
}

impl BuiltinId {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "print" => Self::Print,
            "say" => Self::Say,
            "printf" => Self::Printf,
            "sprintf" => Self::Sprintf,
            "open" => Self::Open,
            "close" => Self::Close,
            "read" => Self::Read,
            "seek" => Self::Seek,
            "tell" => Self::Tell,
            "eof" => Self::Eof,
            "binmode" => Self::Binmode,
            "select" => Self::Select,
            "getc" => Self::Getc,
            "chomp" => Self::Chomp,
            "chop" => Self::Chop,
            "length" => Self::Length,
            "substr" => Self::Substr,
            "index" => Self::Index,
            "rindex" => Self::Rindex,
            "lc" => Self::Lc,
            "uc" => Self::Uc,
            "lcfirst" => Self::Lcfirst,
            "ucfirst" => Self::Ucfirst,
            "fc" => Self::Fc,
            "chr" => Self::Chr,
            "ord" => Self::Ord,
            "hex" => Self::Hex,
            "oct" => Self::Oct,
            "reverse" => Self::Reverse,
            "join" => Self::Join,
            "split" => Self::Split,
            "quotemeta" => Self::Quotemeta,
            "pack" => Self::Pack,
            "unpack" => Self::Unpack,
            "push" => Self::Push,
            "pop" => Self::Pop,
            "shift" => Self::Shift,
            "unshift" => Self::Unshift,
            "splice" => Self::Splice,
            "scalar" => Self::Scalar,
            "keys" => Self::Keys,
            "values" => Self::Values,
            "each" => Self::Each,
            "exists" => Self::Exists,
            "delete" => Self::Delete,
            "abs" => Self::Abs,
            "int" => Self::Int,
            "sqrt" => Self::Sqrt,
            "sin" => Self::Sin,
            "cos" => Self::Cos,
            "atan2" => Self::Atan2,
            "exp" => Self::Exp,
            "log" => Self::Log,
            "rand" => Self::Rand,
            "srand" => Self::Srand,
            "defined" => Self::Defined,
            "ref" => Self::Ref,
            "bless" => Self::Bless,
            "wantarray" => Self::Wantarray,
            "caller" => Self::Caller,
            "die" => Self::Die,
            "warn" => Self::Warn,
            "exit" => Self::Exit,
            "sleep" => Self::Sleep,
            "time" => Self::Time,
            "localtime" => Self::Localtime,
            "gmtime" => Self::Gmtime,
            "system" => Self::System,
            "exec" => Self::Exec,
            "stat" => Self::Stat,
            "lstat" => Self::Lstat,
            "unlink" => Self::Unlink,
            "rename" => Self::Rename,
            "mkdir" => Self::Mkdir,
            "rmdir" => Self::Rmdir,
            "chdir" => Self::Chdir,
            "chmod" => Self::Chmod,
            "opendir" => Self::Opendir,
            "readdir" => Self::Readdir,
            "closedir" => Self::Closedir,
            "glob" => Self::Glob,
            "pos" => Self::Pos,
            "vec" => Self::Vec,
            _ => return None,
        })
    }

    pub fn from_u16(v: u16) -> Option<Self> {
        if v <= Self::Vec as u16 {
            Some(unsafe { std::mem::transmute(v) })
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
struct LocalVar {
    sigil: VarSigil,
    name: String,
    reg: Reg,
    depth: u32,
    is_cell: bool, // true if captured scalar wrapped in ScalarCell, or Array/Hash container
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
    our_vars: Vec<(VarSigil, String, u32)>,
    captured_names: FxHashSet<(VarSigil, String)>,
    scope_depth: u32,
    next_reg: Reg,
    loops: Vec<LoopCtx>,
    eval_returns: Vec<Vec<(usize, Reg)>>,
    package: SymId,
}

impl FuncCompiler {
    fn new(id: u32, name: SymId, package: SymId, _file: SymId, _in_anon_or_sub: bool) -> Self {
        Self {
            sub: CompiledSub::new(id, name, package, _file),
            locals: Vec::new(),
            our_vars: Vec::new(),
            captured_names: FxHashSet::default(),
            scope_depth: 0,
            next_reg: 0,
            loops: Vec::new(),
            eval_returns: Vec::new(),
            package,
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

    fn lookup_our(&self, sigil: VarSigil, name: &str) -> bool {
        self.our_vars.iter().rev().any(|(s, n, _)| *s == sigil && n == name)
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
        self.locals.push(LocalVar {
            sigil,
            name: name.to_owned(),
            reg,
            depth: self.scope_depth,
            is_cell,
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
        self.locals.push(LocalVar {
            sigil: VarSigil::Scalar,
            name: name.to_owned(),
            reg,
            depth: self.scope_depth,
            is_cell,
        });
        (reg, is_cell)
    }
}

pub struct CompiledProgram {
    pub main_id: u32,
    pub subs: Vec<CompiledSub>,
    pub named_subs: Vec<(SymId, SymId, u32)>, // (pkg, name, func_id)
    pub begin_ids: Vec<u32>,
    pub end_ids: Vec<u32>,
    pub data_section: Option<String>,
}

pub struct Compiler<'a> {
    interner: &'a mut Interner,
    pub subs: Vec<CompiledSub>,
    pub named_subs: Vec<(SymId, SymId, u32)>,
    pub begin_ids: Vec<u32>,
    pub end_ids: Vec<u32>,
    stack: Vec<FuncCompiler>,
    file: SymId,
    state_counter: u32,
}

impl<'a> Compiler<'a> {
    pub fn new(interner: &'a mut Interner, file_name: &str) -> Self {
        let file = interner.intern(file_name);
        Self {
            interner,
            subs: Vec::new(),
            named_subs: Vec::new(),
            begin_ids: Vec::new(),
            end_ids: Vec::new(),
            stack: Vec::new(),
            file,
            state_counter: 0,
        }
    }

    pub fn compile_program(mut self, prog: &Program, initial_pkg: SymId) -> Result<CompiledProgram, String> {
        let main_id = self.alloc_sub(SymId::MAIN, initial_pkg, false);
        self.stack[0].captured_names = collect_captured_in_stmts(&prog.stmts);

        let dst = self.cur().alloc_reg();
        self.compile_block_stmts(&prog.stmts, Context::Scalar, dst, false)?;
        self.cur().sub.emit(Op::DrainDestroys, 0);
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: true,
                from_list: false,
            },
            0,
        );
        let main_fc = self.stack.pop().unwrap();
        self.subs[main_id as usize] = main_fc.sub;

        Ok(CompiledProgram {
            main_id,
            subs: self.subs,
            named_subs: self.named_subs,
            begin_ids: self.begin_ids,
            end_ids: self.end_ids,
            data_section: prog.data_section.clone(),
        })
    }

    pub fn compile_eval_program(
        mut self,
        prog: &Program,
        pkg: SymId,
    ) -> Result<CompiledProgram, String> {
        let main_id = self.alloc_sub(SymId::EMPTY, pkg, false);
        self.stack[0].sub.is_eval = true;
        self.stack[0].captured_names = collect_captured_in_stmts(&prog.stmts);
        let dst = self.cur().alloc_reg();
        self.compile_block_stmts(&prog.stmts, Context::List, dst, false)?;
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: true,
                from_list: false,
            },
            0,
        );
        let main_fc = self.stack.pop().unwrap();
        self.subs[main_id as usize] = main_fc.sub;
        Ok(CompiledProgram {
            main_id,
            subs: self.subs,
            named_subs: self.named_subs,
            begin_ids: self.begin_ids,
            end_ids: self.end_ids,
            data_section: prog.data_section.clone(),
        })
    }

    fn alloc_sub(&mut self, name: SymId, package: SymId, in_sub: bool) -> u32 {
        let id = self.subs.len() as u32;
        let sub = CompiledSub::new(id, name, package, self.file);
        self.subs.push(sub);
        self.stack.push(FuncCompiler::new(id, name, package, self.file, in_sub));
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
        // `sort` special globals $a and $b fall back to main::a / main::b if no local shadows them
        if sigil == VarSigil::Scalar && (name == "a" || name == "b") {
            if let Some(loc) = self.cur().lookup_local(sigil, name) {
                return VarResolution::Local(loc.reg, loc.is_cell);
            }
            if let Some(up_idx) = self.resolve_upvalue(self.stack.len() - 1, sigil, name) {
                return VarResolution::Upvalue(up_idx);
            }
            let sym = self.interner.intern(name);
            return VarResolution::Global(SymId::MAIN, sym);
        }
        // Track PL_sawampersand (`$&`, `$``, `$'`, `$+`) so `s///g` and captures skip unnecessary copies!
        if sigil == VarSigil::Scalar && matches!(name, "&" | "`" | "'" | "+") {
            self.cur().sub.uses_match_vars = true;
        }
        if is_always_global_var(sigil, name) {
            let sym = self.interner.intern(name);
            return VarResolution::Global(SymId::MAIN, sym);
        }

        // Check current function locals
        if let Some(loc) = self.cur().lookup_local(sigil, name) {
            return VarResolution::Local(loc.reg, loc.is_cell);
        }
        if self.cur().lookup_our(sigil, name) {
            let pkg = self.cur().package;
            let sym = self.interner.intern(name);
            return VarResolution::Global(pkg, sym);
        }

        // Resolve upvalue from enclosing functions
        if let Some(up_idx) = self.resolve_upvalue(self.stack.len() - 1, sigil, name) {
            return VarResolution::Upvalue(up_idx);
        }

        // Fallback: package global (classic Perl dynamic/package variables!)
        let pkg = self.cur().package;
        let sym = self.interner.intern(name);
        VarResolution::Global(pkg, sym)
    }

    fn resolve_upvalue(&mut self, fn_idx: usize, sigil: VarSigil, name: &str) -> Option<u16> {
        if fn_idx == 0 {
            return None;
        }
        let parent_idx = fn_idx - 1;
        if let Some(loc) = self.stack[parent_idx].lookup_local(sigil, name).cloned() {
            return Some(self.add_upvalue(fn_idx, UpvalDesc {
                is_local: true,
                index: loc.reg,
                is_cell: loc.is_cell,
            }));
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

    fn push_scope(&mut self) {
        self.cur().scope_depth += 1;
    }

    fn pop_scope(&mut self, line: u32) {
        let depth = self.cur().scope_depth;
        let mut to_clear = Vec::new();
        while let Some(last) = self.cur().locals.last() {
            if last.depth == depth {
                let loc = self.cur().locals.pop().unwrap();
                to_clear.push(loc.reg);
            } else {
                break;
            }
        }
        while let Some(last) = self.cur().our_vars.last() {
            if last.2 == depth {
                self.cur().our_vars.pop();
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
    }

    fn compile_block_stmts(
        &mut self,
        stmts: &[Stmt],
        ctx: Context,
        dst: Reg,
        new_scope: bool,
    ) -> Result<(), String> {
        if new_scope {
            self.push_scope();
        }
        if stmts.is_empty() {
            self.cur().sub.emit(Op::LoadUndef { dst }, 0);
        } else {
            for (i, stmt) in stmts.iter().enumerate() {
                let is_last = i + 1 == stmts.len();
                let sctx = if is_last { ctx } else { Context::Void };
                self.compile_stmt(stmt, sctx, dst)?;
            }
        }
        if new_scope {
            let line = stmts.last().map(|s| s.line).unwrap_or(0);
            self.pop_scope(line);
        }
        Ok(())
    }

    fn compile_stmt(&mut self, stmt: &Stmt, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = stmt.line;
        match &stmt.kind {
            StmtKind::Empty => Ok(()),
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
                self.compile_block_stmts(stmts, ctx, dst, true)?;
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
                // Labeled block supports both local and dynamic non-local `last/next/redo LABEL`
                let depth = self.cur().scope_depth;
                let redo_target = self.cur().sub.ops.len() as u32;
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
            } => self.compile_while(cond, body, continue_block.as_deref(), *negated, label.clone(), line),
            StmtKind::CFor {
                init,
                cond,
                step,
                body,
                continue_block,
                label,
            } => self.compile_c_for(
                init.as_ref(),
                cond.as_ref(),
                step.as_ref(),
                body,
                continue_block.as_deref(),
                label.clone(),
                line,
            ),
            StmtKind::Foreach {
                var,
                decl,
                list,
                body,
                continue_block,
                label,
            } => self.compile_foreach(
                var.as_ref(),
                *decl,
                list,
                body,
                continue_block.as_deref(),
                label.clone(),
                line,
            ),
            StmtKind::Modifier { stmt: inner, kind, expr } => {
                match kind {
                    ModifierKind::If => {
                        let c = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, c)?;
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: c }, line);
                        }
                        let jmp = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                        self.cur().free_to(c);
                        self.compile_stmt(inner, ctx, dst)?;
                        let end = self.cur().sub.ops.len() as u32;
                        self.cur().sub.patch_jump(jmp, end);
                    }
                    ModifierKind::Unless => {
                        let c = self.cur().alloc_reg();
                        self.compile_expr(expr, Context::Scalar, c)?;
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::Move { dst, src: c }, line);
                        }
                        let jmp = self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: 0 }, line);
                        self.cur().free_to(c);
                        self.compile_stmt(inner, ctx, dst)?;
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
                            self.compile_expr(expr, Context::Scalar, c)?;
                            self.cur().sub.emit(Op::JumpIfTrue { cond: c, target: start }, line);
                            self.cur().free_to(c);
                        } else {
                            let start = self.cur().sub.ops.len() as u32;
                            let c = self.cur().alloc_reg();
                            self.compile_expr(expr, Context::Scalar, c)?;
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
                            let start = self.cur().sub.ops.len() as u32;
                            self.compile_stmt(inner, Context::Void, dst)?;
                            let c = self.cur().alloc_reg();
                            self.compile_expr(expr, Context::Scalar, c)?;
                            self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: start }, line);
                            self.cur().free_to(c);
                        } else {
                            let start = self.cur().sub.ops.len() as u32;
                            let c = self.cur().alloc_reg();
                            self.compile_expr(expr, Context::Scalar, c)?;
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
                }
                Ok(())
            }
            StmtKind::SubDef { name, body, .. } => {
                let (pkg, short) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
                let fid = self.compile_sub_body(short, pkg, body, false)?;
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
                } else {
                    self.named_subs.push((pkg, short, fid));
                }
                Ok(())
            }
            StmtKind::PhaseBlock { phase, body } => {
                let pkg = self.cur().package;
                let sym = self.interner.intern(phase);
                let fid = self.compile_sub_body(sym, pkg, body, false)?;
                match phase.as_str() {
                    "BEGIN" => self.begin_ids.push(fid),
                    "END" => self.end_ids.push(fid),
                    "INIT" | "CHECK" => {
                        // Execute early at start of script
                        self.begin_ids.push(fid);
                    }
                    _ => {}
                }
                Ok(())
            }
            StmtKind::Package { name, block, .. } => {
                let pkg_sym = self.interner.intern(name);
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
            } => {
                // Version requirement like `use v5.34;` or `use 5.010;` is accepted cleanly
                if version.is_some() && args.is_none() {
                    return Ok(());
                }
                let mod_sym = self.interner.intern(module);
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
                Ok(())
            }
        }
    }

    fn compile_sub_body(
        &mut self,
        name: SymId,
        pkg: SymId,
        body: &[Stmt],
        is_anon: bool,
    ) -> Result<u32, String> {
        let fid = self.alloc_sub(name, pkg, true);
        self.cur().captured_names = collect_captured_in_stmts(body);
        let dst = self.cur().alloc_reg();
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
                )
        );
        self.cur().sub.emit(Op::DrainDestroys, line);
        self.cur().sub.emit(
            Op::Return {
                src: dst,
                has_val: true,
                from_list,
            },
            line,
        );
        let _ = is_anon;
        let fc = self.stack.pop().unwrap();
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

        self.compile_block_stmts(then_block, ctx, dst, true)?;
        end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, line));

        let mut next_branch = self.cur().sub.ops.len() as u32;
        self.cur().sub.patch_jump(skip, next_branch);

        for (ec, eb) in elsifs {
            let er = self.cur().alloc_reg();
            self.compile_expr(ec, Context::Scalar, er)?;
            let eskip = self.cur().sub.emit(Op::JumpIfFalse { cond: er, target: 0 }, ec.line);
            self.cur().free_to(er);
            self.compile_block_stmts(eb, ctx, dst, true)?;
            end_jumps.push(self.cur().sub.emit(Op::Jump { target: 0 }, ec.line));
            next_branch = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(eskip, next_branch);
        }

        if let Some(eb) = else_block {
            self.compile_block_stmts(eb, ctx, dst, true)?;
        }
        let end = self.cur().sub.ops.len() as u32;
        for j in end_jumps {
            self.cur().sub.patch_jump(j, end);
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
        line: u32,
    ) -> Result<(), String> {
        let loop_start = self.cur().sub.ops.len() as u32;
        // Special Perl idiom: `while (<FH>)` / `while (<>)` assigns to `$_` automatically!
        let c = self.cur().alloc_reg();
        let is_bare_readline = matches!(cond.kind, ExprKind::Readline(_));
        if is_bare_readline {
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
            let exit_j = self.cur().sub.emit(Op::JumpIfFalse { cond: tmp_def, target: 0 }, line);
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
            return Ok(());
        }

        // Fast path: fused numeric compare-and-branch in `while ($a < $b)` / `for (;$i <= $n;)`
        if !negated {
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
                return Ok(());
            }
        }
        // Also handle `while (my $line = <FH>)`
        self.compile_expr(cond, Context::Scalar, c)?;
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
        line: u32,
    ) -> Result<(), String> {
        self.push_scope();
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
                        self.cur().locals.push(LocalVar {
                            sigil: VarSigil::Scalar,
                            name: "\x00loop_limit".to_owned(),
                            reg: limit_reg,
                            depth: d,
                            is_cell: false,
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
                    if !leading_my.is_empty() && !body_has_dynamic_eval(body) {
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
                            if last.2 == body_depth {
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
            if let Some(j) = self.try_emit_fused_num_branch(c, line)? {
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
        self.compile_block_stmts(body, Context::Void, bdst, true)?;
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
        self.push_scope();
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

        let list_arr = self.cur().alloc_reg();
        self.cur().sub.emit(Op::ClearList, line);
        self.compile_list_expr(list)?;
        self.cur().sub.emit(Op::NewArrayFromList { dst: list_arr }, line);

        // If iterating a bare array variable `@ary`, retain a handle so loop-var mutations write back (foreach aliasing).
        let alias_arr_reg = if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &list.kind {
            if arr_name != "_" {
                let ar = self.cur().alloc_reg();
                self.emit_load_container(VarSigil::Array, arr_name, ar, line);
                Some(ar)
            } else {
                None
            }
        } else {
            None
        };

        let idx_reg = self.cur().alloc_reg();
        let zero = self.cur().sub.add_const_val(Value::ZERO);
        self.cur().sub.emit(Op::LoadConst { dst: idx_reg, idx: zero }, line);

        // Save/setup loop variable
        let item_reg = self.cur().alloc_reg();
        let mut saved_global_reg: Option<(VarResolution, Reg)> = None;
        let target_info = match (var, decl) {
            (Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, .. }), Some(DeclKind::My)) => {
                let (lr, is_cell) = self.cur().declare_local(VarSigil::Scalar, name, line);
                Some((lr, is_cell, None))
            }
            (Some(Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, .. }), _) => {
                let res = self.resolve_var_target(VarSigil::Scalar, name);
                if let VarResolution::Global(pkg, sym) = res {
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
                Some((0, false, Some(res)))
            }
            (None, _) => {
                let res = VarResolution::Global(SymId::MAIN, SymId::UNDERSCORE);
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
                Some((0, false, Some(res)))
            }
            _ => None,
        };

        let iter_start = self.cur().sub.ops.len() as u32;
        let iter_jmp = self.cur().sub.emit(
            Op::ForeachIter {
                idx_reg,
                list_arr,
                item_dst: item_reg,
                end_target: 0,
            },
            line,
        );

        match &target_info {
            Some((lr, true, None)) => {
                self.cur().sub.emit(Op::StoreCell { cell: *lr, src: item_reg }, line);
            }
            Some((lr, false, None)) => {
                self.cur().sub.emit(Op::Move { dst: *lr, src: item_reg }, line);
            }
            Some((_, _, Some(res))) => {
                self.emit_store_var(res.clone(), item_reg, line);
            }
            None => {}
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
        self.compile_block_stmts(body, Context::Void, bdst, true)?;
        self.cur().free_to(bdst);

        let cont_target = self.cur().sub.ops.len() as u32;
        if let Some(cb) = continue_block {
            let cdst = self.cur().alloc_reg();
            self.compile_block_stmts(cb, Context::Void, cdst, true)?;
            self.cur().free_to(cdst);
        }
        // Write back current loop variable value into original `@ary[idx - 1]` (basic foreach aliasing).
        if let Some(ar) = alias_arr_reg {
            let prev_idx = self.cur().alloc_reg();
            let cur_val = self.cur().alloc_reg();
            self.cur().sub.emit(Op::AddImm { dst: prev_idx, src: idx_reg, imm: -1 }, line);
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
        self.cur().sub.emit(Op::Jump { target: iter_start }, line);

        let end = self.cur().sub.ops.len() as u32;
        let lctx = self.cur().loops.pop().unwrap();
        self.finish_loop(lctx, end, cont_target);
        if let Some((res, sr)) = saved_global_reg {
            self.emit_store_var(res, sr, line);
            self.cur().sub.emit(Op::ClearReg { reg: sr }, line);
        }
        if let Some(ar) = alias_arr_reg {
            self.cur().sub.emit(Op::ClearReg { reg: ar }, line);
        }
        self.cur().sub.emit(Op::ClearReg { reg: list_arr }, line);
        self.cur().sub.emit(Op::ClearReg { reg: item_reg }, line);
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
                self.emit_load_container(VarSigil::Array, name, r, line);
                self.cur().sub.emit(Op::ArrayToList { arr: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::Var {
                sigil: VarSigil::Hash,
                name,
            } => {
                let r = self.cur().alloc_reg();
                self.emit_load_container(VarSigil::Hash, name, r, line);
                self.cur().sub.emit(Op::HashToList { arr_or_hash: r }, line);
                self.cur().free_to(r);
            }
            ExprKind::Deref {
                sigil: VarSigil::Array,
                operand,
            } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(
                    Op::PushListFlatten {
                        src: r,
                        sigil: GlobalSigil::Array,
                    },
                    line,
                );
                self.cur().free_to(r);
            }
            ExprKind::Deref {
                sigil: VarSigil::Hash,
                operand,
            } => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(
                    Op::PushListFlatten {
                        src: r,
                        sigil: GlobalSigil::Hash,
                    },
                    line,
                );
                self.cur().free_to(r);
            }
            ExprKind::Slice {
                target,
                indices,
                is_hash,
            } => {
                let saved = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                let tr = self.cur().alloc_reg();
                if let ExprKind::Var { name, .. } = &target.kind {
                    let s = if *is_hash {
                        VarSigil::Hash
                    } else {
                        VarSigil::Array
                    };
                    self.emit_load_container(s, name, tr, line);
                } else {
                    self.compile_expr(target, Context::Scalar, tr)?;
                }
                self.cur().sub.emit(Op::ClearList, line);
                self.compile_list_expr(indices)?;
                self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: *is_hash }, line);
                let mine = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: mine }, line);
                self.cur().sub.emit(Op::ClearList, line);
                self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                self.cur().sub.emit(Op::ArrayToList { arr: mine }, line);
                self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                self.cur().sub.emit(Op::ClearReg { reg: mine }, line);
                self.cur().free_to(saved);
            }
            ExprKind::ArrayRef(_)
            | ExprKind::HashRef(_)
            | ExprKind::Bareword(_)
            | ExprKind::Var { sigil: VarSigil::Code, .. }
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
            | ExprKind::EvalBlock(_)
            | ExprKind::EvalStr(_)
            | ExprKind::Qx(_) => {
                // Save existing list_buf before compiling any expression that may touch list_buf internally.
                let saved = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: saved }, line);
                let dst = self.cur().alloc_reg();
                let is_scalar_only = match &expr.kind {
                    ExprKind::ArrayRef(_)
                    | ExprKind::HashRef(_)
                    | ExprKind::Ternary { .. }
                    | ExprKind::Subst { .. }
                    | ExprKind::Translit { .. } => true,
                    ExprKind::Bareword(w) => BuiltinId::from_name(w).is_none(),
                    _ => false,
                };
                self.compile_expr(expr, if is_scalar_only { Context::Scalar } else { Context::List }, dst)?;
                if is_scalar_only {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.cur().sub.emit(Op::ArrayToList { arr: saved }, line);
                    self.cur().sub.emit(Op::PushList { src: dst }, line);
                    self.cur().sub.emit(Op::ClearReg { reg: saved }, line);
                    self.cur().free_to(saved);
                } else {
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
            _ => {
                let r = self.cur().alloc_reg();
                self.compile_expr(expr, Context::Scalar, r)?;
                self.cur().sub.emit(Op::PushList { src: r }, line);
                self.cur().free_to(r);
            }
        }
        Ok(())
    }

    fn compile_list_args(&mut self, args: &[Expr], line: u32) -> Result<(), String> {
        let _ = line;
        self.cur().sub.emit(Op::ClearList, line);
        for a in args {
            self.compile_list_expr(a)?;
        }
        Ok(())
    }

    fn emit_load_container(&mut self, sigil: VarSigil, name: &str, dst: Reg, line: u32) {
        match self.resolve_var_target(sigil, name) {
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
        match self.resolve_var_target(VarSigil::Scalar, name) {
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
            _ => {}
        }
    }

    fn compile_expr(&mut self, expr: &Expr, ctx: Context, dst: Reg) -> Result<(), String> {
        let line = expr.line;
        match &expr.kind {
            ExprKind::Undef => {
                self.cur().sub.emit(Op::LoadUndef { dst }, line);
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
                let idx = self.cur().sub.add_const_str(s.clone());
                self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
            }
            ExprKind::Bareword(w) => {
                if w == "shift" && ctx != Context::List && self.stack.len() > 1 {
                    self.cur().sub.emit(Op::ShiftArg { dst }, line);
                    return Ok(());
                }
                // Zero-arg builtin check (e.g. `time`, `rand`, `wantarray`, `caller`, `shift`, `pop`, `eof`, `tell`)
                if matches!(
                    w.as_str(),
                    "time" | "rand" | "wantarray" | "caller" | "shift" | "pop" | "eof" | "tell"
                        | "localtime" | "gmtime" | "chomp" | "chop" | "length" | "lc" | "uc"
                        | "lcfirst" | "ucfirst" | "fc" | "ord" | "hex" | "oct" | "abs" | "int"
                        | "sqrt" | "sin" | "cos" | "exp" | "log" | "quotemeta" | "done_testing"
                        | "die" | "warn" | "exit" | "print" | "say"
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
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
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
                let cr = self.cur().alloc_reg();
                self.compile_expr(cmd, Context::Scalar, cr)?;
                self.cur().sub.emit(Op::Qx { dst, cmd_reg: cr, ctx }, line);
                self.cur().free_to(cr);
            }
            ExprKind::Var { sigil, name } => match sigil {
                VarSigil::Scalar => {
                    self.emit_load_scalar_var(name, dst, line);
                }
                VarSigil::Array => {
                    let r = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Array, name, r, line);
                    if ctx == Context::List {
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: r }, line);
                    }
                    self.cur().sub.emit(Op::ArrayLen { dst, arr: r }, line);
                    self.cur().free_to(r);
                }
                VarSigil::Hash => {
                    let r = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Hash, name, r, line);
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
                self.emit_load_container(VarSigil::Array, name, r, line);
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
                    )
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
            ExprKind::AnonSub { body, .. } => {
                let pkg = self.cur().package;
                let fid = self.compile_sub_body(SymId::EMPTY, pkg, body, true)?;
                let pidx = self.cur().sub.sub_protos.len() as u16;
                self.cur().sub.sub_protos.push(fid);
                self.cur().sub.emit(Op::MakeClosure { dst, proto_idx: pidx }, line);
            }
            ExprKind::Unary { op, operand } => {
                self.compile_unary(*op, operand, ctx, dst, line)?;
            }
            ExprKind::Binary { op, lhs, rhs } => {
                self.compile_binary(*op, lhs, rhs, ctx, dst, line)?;
            }
            ExprKind::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.cur().alloc_reg();
                self.compile_expr(cond, Context::Scalar, c)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: c, target: 0 }, line);
                self.cur().free_to(c);
                self.compile_expr(then_expr, ctx, dst)?;
                let end_j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                let else_pc = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, else_pc);
                self.compile_expr(else_expr, ctx, dst)?;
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
                } else if let ExprKind::Var { name, .. } = &target.kind {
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
                            self.emit_load_container(s, name, tr, line);
                            tr
                        }
                    } else {
                        let tr = self.cur().alloc_reg();
                        self.emit_load_container(s, name, tr, line);
                        tr
                    }
                } else if matches!(target.kind, ExprKind::Index { .. }) {
                    let tr = self.cur().alloc_reg();
                    self.compile_lvalue_container(target, *is_hash, tr, line)?;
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
            } => {
                let tr = self.cur().alloc_reg();
                if let ExprKind::Var { name, .. } = &target.kind {
                    let s = if *is_hash {
                        VarSigil::Hash
                    } else {
                        VarSigil::Array
                    };
                    self.emit_load_container(s, name, tr, line);
                } else {
                    self.compile_expr(target, Context::Scalar, tr)?;
                }
                self.compile_list_args(&[indices.as_ref().clone()], line)?;
                self.cur().sub.emit(Op::SliceToList { target: tr, is_hash: *is_hash }, line);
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
                let inv = self.cur().alloc_reg();
                self.compile_expr(invocant, Context::Scalar, inv)?;
                self.compile_list_args(args, line)?;
                match method {
                    MethodName::Static(mname) => {
                        let msym = self.interner.intern(mname);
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
                self.compile_block_stmts(stmts, ctx, dst, true)?;
            }
            ExprKind::DoFile(path) => {
                let pr = self.cur().alloc_reg();
                self.compile_expr(path, Context::Scalar, pr)?;
                self.cur().sub.emit(Op::DoFile { dst, path_reg: pr, ctx }, line);
                self.cur().free_to(pr);
            }
            ExprKind::EvalBlock(stmts) => {
                let catch_jmp = self.cur().sub.emit(Op::PushTry { catch_target: 0, dst }, line);
                self.cur().eval_returns.push(Vec::new());
                self.compile_block_stmts(stmts, ctx, dst, true)?;
                self.cur().sub.emit(Op::PopTry, line);
                let ret_jmps = self.cur().eval_returns.pop().unwrap();
                let after = self.cur().sub.ops.len() as u32;
                for (j, r) in ret_jmps {
                    let _ = r;
                    self.cur().sub.patch_jump(j, after);
                }
                self.cur().sub.patch_jump(catch_jmp, after);
            }
            ExprKind::EvalStr(src_expr) => {
                self.cur().sub.uses_match_vars = true;
                let sr = self.cur().alloc_reg();
                self.compile_expr(src_expr, Context::Scalar, sr)?;
                self.cur().sub.emit(Op::EvalString { dst, src: sr, ctx }, line);
                self.cur().free_to(sr);
            }
            ExprKind::Require(spec) => {
                let is_bareword = matches!(spec.kind, ExprKind::Bareword(_));
                let sr = self.cur().alloc_reg();
                self.compile_expr(spec, Context::Scalar, sr)?;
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
                let tr = self.cur().alloc_reg();
                if let Some(t) = target {
                    self.compile_expr(t, Context::Scalar, tr)?;
                } else {
                    self.emit_load_scalar_var("_", tr, line);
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
                            negated: *negated,
                            ctx,
                        },
                        line,
                    );
                } else {
                    let ridx = self.cur().sub.add_regex_spec(regex.pattern.clone(), regex.flags.clone());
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
                }
                self.cur().free_to(tr);
            }
            ExprKind::Qr(regex) => {
                if let Some(parts) = &regex.interp_parts {
                    let pr = self.cur().alloc_reg();
                    self.compile_interp_str(parts, pr, line)?;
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

                if let Some(eval_expr) = &subst.replace_eval {
                    // Compile replacement expression as a tiny helper sub that reads $1..$N!
                    let pkg = self.cur().package;
                    let eval_stmts = vec![Stmt {
                        kind: StmtKind::Expr(eval_expr.clone()),
                        line,
                    }];
                    let fid = self.compile_sub_body(SymId::EMPTY, pkg, &eval_stmts, true)?;
                    let pidx = self.cur().sub.sub_protos.len() as u16;
                    self.cur().sub.sub_protos.push(fid);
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
                } else {
                    let repl = self.cur().alloc_reg();
                    if let Some(rparts) = &subst.replace_interp {
                        self.compile_interp_str(rparts, repl, line)?;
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
                if let Some(fh_expr) = fh {
                    let fr = self.cur().alloc_reg();
                    self.compile_expr(fh_expr, Context::Scalar, fr)?;
                    self.cur().sub.emit(Op::Readline { dst, fh_reg: fr, ctx }, line);
                    self.cur().free_to(fr);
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
                        let fid = self.compile_sub_body(SymId::EMPTY, pkg, stmts, true)?;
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
            ExprKind::Return(val) => {
                if !self.cur().eval_returns.is_empty() {
                    // `return` inside `eval { ... }` exits the eval block cleanly!
                    if let Some(v) = val {
                        self.compile_expr(v, Context::Scalar, dst)?;
                    } else {
                        self.cur().sub.emit(Op::LoadUndef { dst }, line);
                    }
                    self.cur().sub.emit(Op::PopTry, line);
                    let j = self.cur().sub.emit(Op::Jump { target: 0 }, line);
                    self.cur().eval_returns.last_mut().unwrap().push((j, dst));
                    return Ok(());
                }
                if let Some(v) = val {
                    if matches!(
                        v.kind,
                        ExprKind::List(_)
                            | ExprKind::Binary { op: BinOp::Comma, .. }
                            | ExprKind::Qw(_)
                    ) {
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
                            if matches!(then_expr.kind, ExprKind::List(_) | ExprKind::Binary { op: BinOp::Comma, .. } | ExprKind::Qw(_)) {
                                self.compile_list_args(&[then_expr.as_ref().clone()], line)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: true }, line);
                            } else {
                                self.compile_expr(then_expr, Context::List, dst)?;
                                self.cur().sub.emit(Op::Return { src: dst, has_val: true, from_list: false }, line);
                            }
                            let else_pc = self.cur().sub.ops.len() as u32;
                            self.cur().sub.patch_jump(skip, else_pc);
                            if matches!(else_expr.kind, ExprKind::List(_) | ExprKind::Binary { op: BinOp::Comma, .. } | ExprKind::Qw(_)) {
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
                            ExprKind::Call { .. }
                                | ExprKind::MethodCall { .. }
                                | ExprKind::Deref { sigil: VarSigil::Code, .. }
                                | ExprKind::Var { sigil: VarSigil::Code, .. }
                                | ExprKind::Map { .. }
                                | ExprKind::Grep { .. }
                                | ExprKind::Sort { .. }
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
            ExprKind::Last(label) => {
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
            Ok(self.cur_ref().loops.len() - 1)
        }
    }

    fn cur_ref(&self) -> &FuncCompiler {
        self.stack.last().unwrap()
    }

    fn compile_interp_str(&mut self, parts: &[InterpPart], dst: Reg, line: u32) -> Result<(), String> {
        let has_case_modes = parts.iter().any(|p| matches!(p, InterpPart::CaseMode(_)));
        if has_case_modes {
            self.cur().sub.emit(Op::ClearCaseBuf, line);
            let mut count = 0u16;
            for p in parts {
                match p {
                    InterpPart::Lit(s) => {
                        let r = self.cur().alloc_reg();
                        let sidx = self.cur().sub.add_const_str(s.clone());
                        self.cur().sub.emit(Op::LoadStr { dst: r, idx: sidx }, line);
                        self.cur().sub.emit(Op::PushCaseText { src: r }, line);
                        self.cur().free_to(r);
                        count += 1;
                    }
                    InterpPart::Expr(e) => {
                        let r = self.cur().alloc_reg();
                        self.compile_expr(e, Context::Scalar, r)?;
                        self.cur().sub.emit(Op::PushCaseText { src: r }, line);
                        self.cur().free_to(r);
                        count += 1;
                    }
                    InterpPart::CaseMode(m) => {
                        self.cur().sub.emit(Op::PushCaseMode { mode: *m as u8 }, line);
                        count += 1;
                    }
                }
            }
            self.cur().sub.emit(Op::ApplyCaseModes { dst, count }, line);
            return Ok(());
        }

        if parts.is_empty() {
            let sidx = self.cur().sub.add_const_str(String::new());
            self.cur().sub.emit(Op::LoadStr { dst, idx: sidx }, line);
            return Ok(());
        }
        if let [InterpPart::Lit(lit), InterpPart::Expr(expr)] = parts {
            if !matches!(
                expr.kind,
                ExprKind::Var { sigil: VarSigil::Array, .. }
                    | ExprKind::Deref { sigil: VarSigil::Array, .. }
            ) {
                let sidx = self.cur().sub.add_const_str(lit.clone());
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
        if let [InterpPart::Expr(expr), InterpPart::Lit(lit)] = parts {
            if !matches!(
                expr.kind,
                ExprKind::Var { sigil: VarSigil::Array, .. }
                    | ExprKind::Deref { sigil: VarSigil::Array, .. }
            ) {
                let sidx = self.cur().sub.add_const_str(lit.clone());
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
        let mut first = true;
        for p in parts {
            match p {
                InterpPart::Lit(s) if s.is_empty() && !first => continue,
                InterpPart::Lit(s) => {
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
                InterpPart::Expr(e) => {
                    // Interpolated array `@arr` or `@{expr}` joins with `$"`, default space!
                    if matches!(
                        &e.kind,
                        ExprKind::Var { sigil: VarSigil::Array, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array, .. }
                    ) {
                        let arr_r = self.cur().alloc_reg();
                        match &e.kind {
                            ExprKind::Var { name, .. } => {
                                self.emit_load_container(VarSigil::Array, name, arr_r, line);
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
                InterpPart::CaseMode(_) => {}
            }
        }
        Ok(())
    }

    fn compile_decl(&mut self, kind: DeclKind, target: &Expr, dst: Reg, line: u32) -> Result<(), String> {
        match target.kind.clone() {
            ExprKind::Var { sigil, name } => match kind {
                DeclKind::My | DeclKind::State => {
                    let _ = self.state_counter;
                    let (r, is_cell) = self.cur().declare_local(sigil, &name, line);
                    if is_cell && sigil == VarSigil::Scalar {
                        self.cur().sub.emit(Op::LoadCell { dst, cell: r }, line);
                    } else {
                        self.cur().sub.emit(Op::Move { dst, src: r }, line);
                    }
                }
                DeclKind::Our => {
                    let d = self.cur().scope_depth;
                    self.cur().our_vars.push((sigil, name.clone(), d));
                    let pkg = self.cur().package;
                    let sym = self.interner.intern(&name);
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
                    let (pkg, sym) = if name.contains("::") {
                        self.split_qualified(&name)
                    } else if is_always_global_var(sigil, &name) {
                        (SymId::MAIN, self.interner.intern(&name))
                    } else {
                        (self.cur().package, self.interner.intern(&name))
                    };
                    self.cur().sub.emit(
                        Op::SaveLocalGlobal {
                            sigil: to_global_sigil(sigil),
                            pkg,
                            name: sym,
                        },
                        line,
                    );
                    if sigil == VarSigil::Scalar {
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
                    self.cur().sub.emit(Op::LoadUndef { dst }, line);
                }
            },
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

    fn compile_unary(&mut self, op: UnOp, operand: &Expr, ctx: Context, dst: Reg, line: u32) -> Result<(), String> {
        match op {
            UnOp::Neg => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(Op::Neg { dst, src: r }, line);
                self.cur().free_to(r);
            }
            UnOp::Pos => {
                let r = self.cur().alloc_reg();
                self.compile_expr(operand, Context::Scalar, r)?;
                self.cur().sub.emit(Op::Pos { dst, src: r }, line);
                self.cur().free_to(r);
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
                self.cur().sub.emit(Op::BitNot { dst, src: r }, line);
                self.cur().free_to(r);
            }
            UnOp::FileTest(flag) => {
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
                        self.emit_load_container(VarSigil::Array, name, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                        self.cur().free_to(r);
                    }
                    ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name,
                    } => {
                        let r = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Hash, name, r, line);
                        self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                        self.cur().free_to(r);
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
                            Op::LoadGlobal {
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
                        match self.resolve_var_target(VarSigil::Scalar, name) {
                            VarResolution::Local(r, true) => {
                                self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                            }
                            VarResolution::Upvalue(idx) => {
                                let c = self.cur().alloc_reg();
                                self.cur().sub.emit(Op::GetUpvalContainer { dst: c, idx }, line);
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
                            if let VarResolution::Local(r, true) = self.resolve_var_target(VarSigil::Scalar, name) {
                                self.cur().sub.emit(Op::MakeRef { dst, src: r }, line);
                            } else {
                                let r = self.cur().alloc_reg();
                                self.emit_load_scalar_var(name, r, line);
                                self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                                self.cur().free_to(r);
                            }
                        } else {
                            let r = self.cur().alloc_reg();
                            self.compile_expr(operand, Context::Scalar, r)?;
                            self.cur().sub.emit(Op::MakeScalarRef { dst, src: r }, line);
                            self.cur().free_to(r);
                        }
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
                    self.compile_expr(lhs, Context::Void, dst)?;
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
                    let a = self.cur().alloc_reg();
                    let b = self.cur().alloc_reg();
                    self.compile_expr(lhs, Context::Scalar, a)?;
                    self.compile_expr(rhs, Context::Scalar, b)?;
                    self.cur().sub.emit(Op::NumLe { dst, a, b }, line);
                    self.cur().free_to(a);
                }
                return Ok(());
            }
            BinOp::And => {
                self.compile_expr(lhs, Context::Scalar, dst)?;
                let skip = self.cur().sub.emit(Op::JumpIfFalse { cond: dst, target: 0 }, line);
                self.compile_expr(rhs, ctx, dst)?;
                let end = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(skip, end);
                return Ok(());
            }
            BinOp::Or => {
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
            | BinOp::ShlAssign
            | BinOp::ShrAssign => {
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
                        let instr = match op {
                            BinOp::AddAssign => Op::Add { dst: lr, a: lr, b },
                            BinOp::SubAssign => Op::Sub { dst: lr, a: lr, b },
                            BinOp::MulAssign => Op::Mul { dst: lr, a: lr, b },
                            BinOp::DivAssign => Op::Div { dst: lr, a: lr, b },
                            BinOp::ModAssign => Op::Mod { dst: lr, a: lr, b },
                            BinOp::PowAssign => Op::Pow { dst: lr, a: lr, b },
                            BinOp::ConcatAssign => Op::AppendStr { dst: lr, src: b },
                            BinOp::RepeatAssign => Op::Repeat { dst: lr, a: lr, b, list_ctx: false },
                            BinOp::BitAndAssign => Op::BitAnd { dst: lr, a: lr, b },
                            BinOp::BitOrAssign => Op::BitOr { dst: lr, a: lr, b },
                            BinOp::BitXorAssign => Op::BitXor { dst: lr, a: lr, b },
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
                let instr = match op {
                    BinOp::AddAssign => Op::Add { dst, a, b },
                    BinOp::SubAssign => Op::Sub { dst, a, b },
                    BinOp::MulAssign => Op::Mul { dst, a, b },
                    BinOp::DivAssign => Op::Div { dst, a, b },
                    BinOp::ModAssign => Op::Mod { dst, a, b },
                    BinOp::PowAssign => Op::Pow { dst, a, b },
                    BinOp::ConcatAssign => Op::Concat { dst, a, b },
                    BinOp::RepeatAssign => Op::Repeat { dst, a, b, list_ctx: false },
                    BinOp::BitAndAssign => Op::BitAnd { dst, a, b },
                    BinOp::BitOrAssign => Op::BitOr { dst, a, b },
                    BinOp::BitXorAssign => Op::BitXor { dst, a, b },
                    BinOp::ShlAssign => Op::Shl { dst, a, b },
                    BinOp::ShrAssign => Op::Shr { dst, a, b },
                    _ => unreachable!(),
                };
                self.cur().sub.emit(instr, line);
                self.compile_assign_target(lhs, dst, line)?;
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
                // Dynamic regex match `$str =~ $pat`
                let a = self.cur().alloc_reg();
                let b = self.cur().alloc_reg();
                self.compile_expr(lhs, Context::Scalar, a)?;
                self.compile_expr(rhs, Context::Scalar, b)?;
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
                self.cur().free_to(a);
                return Ok(());
            }
            _ => {}
        }

        // Constant-fold string repetition: `"data" x 20` -> single `LoadStr`!
        if op == BinOp::Repeat && !(ctx == Context::List && matches!(lhs.kind, ExprKind::List(_))) {
            if let (ExprKind::Str(s), ExprKind::Int(n)) = (&lhs.kind, &rhs.kind) {
                if *n >= 0 && s.len().saturating_mul(*n as usize) <= 4096 {
                    let folded = s.repeat(*n as usize);
                    let idx = self.cur().sub.add_const_str(folded);
                    self.cur().sub.emit(Op::LoadStr { dst, idx }, line);
                    return Ok(());
                }
            }
        }

        // Fast immediate concat with constant prefix or suffix of any length: `"prefix" . $x` / `$x . "suffix"`
        if op == BinOp::Concat {
            if let ExprKind::Str(lit) = &lhs.kind {
                let sidx = self.cur().sub.add_const_str(lit.clone());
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
                let sidx = self.cur().sub.add_const_str(lit.clone());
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

        // Fast immediate mod: `$x % 5000`
        if op == BinOp::Mod {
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

        // Fast immediate add/sub: `$x + 1` or `$x - 1`
        if matches!(op, BinOp::Add | BinOp::Sub) {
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

        let a = self.cur().alloc_reg();
        let b = self.cur().alloc_reg();
        self.compile_expr(lhs, Context::Scalar, a)?;
        self.compile_expr(rhs, Context::Scalar, b)?;
        let instr = match op {
            BinOp::Add => Op::Add { dst, a, b },
            BinOp::Sub => Op::Sub { dst, a, b },
            BinOp::Mul => Op::Mul { dst, a, b },
            BinOp::Div => Op::Div { dst, a, b },
            BinOp::Mod => Op::Mod { dst, a, b },
            BinOp::Pow => Op::Pow { dst, a, b },
            BinOp::Concat => Op::Concat { dst, a, b },
            BinOp::Repeat => Op::Repeat {
                dst,
                a,
                b,
                list_ctx: ctx == Context::List && matches!(lhs.kind, ExprKind::List(_)),
            },
            BinOp::NumEq => Op::NumEq { dst, a, b },
            BinOp::NumNe => Op::NumNe { dst, a, b },
            BinOp::NumLt => Op::NumLt { dst, a, b },
            BinOp::NumLe => Op::NumLe { dst, a, b },
            BinOp::NumGt => Op::NumGt { dst, a, b },
            BinOp::NumGe => Op::NumGe { dst, a, b },
            BinOp::NumCmp => Op::NumCmp { dst, a, b },
            BinOp::StrEq => Op::StrEq { dst, a, b },
            BinOp::StrNe => Op::StrNe { dst, a, b },
            BinOp::StrLt => Op::StrLt { dst, a, b },
            BinOp::StrLe => Op::StrLe { dst, a, b },
            BinOp::StrGt => Op::StrGt { dst, a, b },
            BinOp::StrGe => Op::StrGe { dst, a, b },
            BinOp::StrCmp => Op::StrCmp { dst, a, b },
            BinOp::BitAnd => Op::BitAnd { dst, a, b },
            BinOp::BitOr => Op::BitOr { dst, a, b },
            BinOp::BitXor => Op::BitXor { dst, a, b },
            BinOp::Shl => Op::Shl { dst, a, b },
            BinOp::Shr => Op::Shr { dst, a, b },
            BinOp::LogXor => Op::Xor { dst, a, b },
            _ => unreachable!(),
        };
        self.cur().sub.emit(instr, line);
        self.cur().free_to(a);
        Ok(())
    }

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
        match &lhs.kind {
            // `my @a = ...;` or `my %h = ...;`
            ExprKind::Decl { kind, target } => {
                match &target.kind {
                    ExprKind::Var { sigil: VarSigil::Array, name } => {
                        self.compile_decl(*kind, target, dst, line)?;
                        let (arr_r, is_temp) = if matches!(kind, DeclKind::My) {
                            if let VarResolution::Local(lr, _) = self.resolve_var_target(VarSigil::Array, name) {
                                (lr, false)
                            } else {
                                let r = self.cur().alloc_reg();
                                self.emit_load_container(VarSigil::Array, name, r, line);
                                (r, true)
                            }
                        } else {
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
                        self.compile_list_args(&[rhs.clone()], line)?;
                        self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                        if ctx != Context::Void {
                            self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                        }
                        if is_temp {
                            self.cur().free_to(arr_r);
                        }
                        return Ok(());
                    }
                    ExprKind::Var { sigil: VarSigil::Hash, name } => {
                        self.compile_decl(*kind, target, dst, line)?;
                        let h_r = self.cur().alloc_reg();
                        self.emit_load_container(VarSigil::Hash, name, h_r, line);
                        self.compile_list_args(&[rhs.clone()], line)?;
                        self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                        self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                        self.cur().free_to(h_r);
                        return Ok(());
                    }
                    ExprKind::List(items) => {
                        // Zero-alloc fast path: `my ($a, $b, ...) = @_;` in Void context
                        if matches!(kind, DeclKind::My)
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
                        // Zero-alloc fast path: `my ($a, $b, ...) = @arr;` in Void context (any array `@F`, `@arr`, etc.)
                        if matches!(kind, DeclKind::My)
                            && ctx == Context::Void
                            && items.iter().all(|it| matches!(it.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                        {
                            if let ExprKind::Var { sigil: VarSigil::Array, name: arr_name } = &rhs.kind {
                                if arr_name != "_" {
                                    let arr_r = self.cur().alloc_reg();
                                    self.emit_load_container(VarSigil::Array, arr_name, arr_r, line);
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
                            }
                        }
                        // `my ($a, $b, @rest) = expr;`
                        self.compile_list_args(&[rhs.clone()], line)?;
                        let tmp_list = self.cur().alloc_reg();
                        self.cur().sub.emit(Op::NewArrayFromList { dst: tmp_list }, line);
                        for it in items {
                            self.compile_decl(*kind, it, dst, line)?;
                        }
                        self.cur().sub.emit(Op::ClearList, line);
                        self.cur().sub.emit(Op::ArrayToList { arr: tmp_list }, line);
                        self.assign_list_targets(items, line)?;
                        self.cur().sub.emit(Op::ListLen { dst }, line);
                        self.cur().sub.emit(Op::ClearReg { reg: tmp_list }, line);
                        self.cur().free_to(tmp_list);
                        return Ok(());
                    }
                    _ => {
                        if matches!(kind, DeclKind::My | DeclKind::State) {
                            if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &target.kind {
                                let (lr, is_cell) = if matches!(kind, DeclKind::My)
                                    && !expr_mentions_scalar(rhs, name)
                                {
                                    self.cur().declare_local_scalar_uninit(name, line)
                                } else {
                                    self.cur().declare_local(VarSigil::Scalar, name, line)
                                };
                                if !is_cell {
                                    self.compile_expr(rhs, Context::Scalar, lr)?;
                                    if ctx != Context::Void {
                                        self.cur().sub.emit(Op::Move { dst, src: lr }, line);
                                    }
                                    return Ok(());
                                }
                                self.compile_expr(rhs, Context::Scalar, dst)?;
                                self.cur().sub.emit(Op::StoreCell { cell: lr, src: dst }, line);
                                return Ok(());
                            }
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
                self.emit_load_container(VarSigil::Array, name, arr_r, line);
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
                self.compile_list_args(&[rhs.clone()], line)?;
                self.cur().sub.emit(Op::AssignListToArray { dst: arr_r }, line);
                self.cur().sub.emit(Op::ArrayLen { dst, arr: arr_r }, line);
                self.cur().free_to(arr_r);
            }
            ExprKind::Var { sigil: VarSigil::Hash, name } => {
                let h_r = self.cur().alloc_reg();
                self.emit_load_container(VarSigil::Hash, name, h_r, line);
                self.compile_list_args(&[rhs.clone()], line)?;
                self.cur().sub.emit(Op::AssignListToHash { dst: h_r }, line);
                self.cur().sub.emit(Op::ArrayLen { dst, arr: h_r }, line);
                self.cur().free_to(h_r);
            }
            ExprKind::List(items) => {
                self.compile_list_args(&[rhs.clone()], line)?;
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
                }
                self.cur().free_to(mark);
            }
            _ => {
                self.compile_expr(rhs, Context::Scalar, dst)?;
                self.compile_assign_target(lhs, dst, line)?;
            }
        }
        Ok(())
    }

    fn assign_list_targets(&mut self, items: &[Expr], line: u32) -> Result<(), String> {
        let mut idx = 0u16;
        for it in items {
            match &it.kind {
                ExprKind::Undef => {
                    idx += 1;
                }
                ExprKind::Var { sigil: VarSigil::Array, name } => {
                    let ar = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Array, name, ar, line);
                    self.cur().sub.emit(Op::ListBufTailToArray { dst: ar, from: idx }, line);
                    self.cur().free_to(ar);
                    break;
                }
                ExprKind::Var { sigil: VarSigil::Hash, name } => {
                    let hr = self.cur().alloc_reg();
                    self.emit_load_container(VarSigil::Hash, name, hr, line);
                    self.cur().sub.emit(Op::ListBufTailToHash { dst: hr, from: idx }, line);
                    self.cur().free_to(hr);
                    break;
                }
                _ => {
                    let vr = self.cur().alloc_reg();
                    self.cur().sub.emit(Op::ListBufGet { dst: vr, idx }, line);
                    self.compile_assign_target(it, vr, line)?;
                    self.cur().free_to(vr);
                    idx += 1;
                }
            }
        }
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

    fn compile_assign_target(&mut self, target: &Expr, src: Reg, line: u32) -> Result<(), String> {
        match &target.kind {
            ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                let res = self.resolve_var_target(VarSigil::Scalar, name);
                self.emit_store_var(res, src, line);
            }
            ExprKind::Var { sigil: VarSigil::Glob, name } => {
                let (pkg, sym) = if name.contains("::") {
                    self.split_qualified(name)
                } else {
                    (self.cur().package, self.interner.intern(name))
                };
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
            ExprKind::Decl { target: inner, .. } => {
                self.compile_assign_target(inner, src, line)?;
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
            _ => {}
        }
        Ok(())
    }

    fn compile_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        filehandle: Option<&Expr>,
        ctx: Context,
        dst: Reg,
        line: u32,
    ) -> Result<(), String> {
        if let ExprKind::Bareword(name) = &callee.kind {
            // Special handling for `exists $h{k}` / `delete $h{k}`!
            if (name == "exists" || name == "delete") && args.len() == 1 {
                if let ExprKind::Index {
                    target,
                    index,
                    is_hash,
                    is_arrow,
                } = &args[0].kind
                {
                    let tr = self.cur().alloc_reg();
                    if *is_arrow {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    } else if let ExprKind::Var { name: vn, .. } = &target.kind {
                        let s = if *is_hash {
                            VarSigil::Hash
                        } else {
                            VarSigil::Array
                        };
                        self.emit_load_container(s, vn, tr, line);
                    } else {
                        self.compile_lvalue_container(target, *is_hash, tr, line)?;
                    }
                    let kr = self.cur().alloc_reg();
                    self.compile_expr(index, Context::Scalar, kr)?;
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
                    self.cur().free_to(tr);
                    return Ok(());
                }
            }

            // Builtin dispatch
            if let Some(bid) = BuiltinId::from_name(name) {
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
                // Fast inline `bless $obj, "Pkg"` / `bless $obj` bypassing `CallBuiltin(Bless)`.
                if bid == BuiltinId::Bless
                    && filehandle.is_none()
                    && ctx != Context::List
                    && (args.len() == 1 || (args.len() == 2 && matches!(args[1].kind, ExprKind::Str(_))))
                {
                    let pkg_sym = if args.len() == 2 {
                        let ExprKind::Str(ref lit) = args[1].kind else { unreachable!() };
                        self.interner.intern(lit)
                    } else {
                        self.cur().package
                    };
                    let mark = self.cur().next_reg;
                    let obj_r = if let ExprKind::Var { sigil: VarSigil::Scalar, name: oname } = &args[0].kind {
                        if let VarResolution::Local(lr, false) = self.resolve_var_target(VarSigil::Scalar, oname) {
                            lr
                        } else {
                            let t = self.cur().alloc_reg();
                            self.compile_expr(&args[0], Context::Scalar, t)?;
                            t
                        }
                    } else {
                        let t = self.cur().alloc_reg();
                        self.compile_expr(&args[0], Context::Scalar, t)?;
                        t
                    };
                    self.cur().sub.emit(Op::BlessConst { dst, obj: obj_r, pkg: pkg_sym }, line);
                    self.cur().free_to(mark);
                    return Ok(());
                }
                let fh_reg = if let Some(fh) = filehandle {
                    let fr = self.cur().alloc_reg();
                    self.compile_expr(fh, Context::Scalar, fr)?;
                    fr
                } else {
                    u16::MAX
                };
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
                    BuiltinId::Open | BuiltinId::Opendir
                );
                let is_scalar_op = matches!(bid, BuiltinId::Scalar);
                let is_chomp_chop = matches!(bid, BuiltinId::Chomp | BuiltinId::Chop);
                let is_read = matches!(bid, BuiltinId::Read);

                // Fast & exact `scalar(expr)` for non-container single argument: compile directly in Scalar context!
                if is_scalar_op && args.len() == 1 {
                    let first = &args[0];
                    if !matches!(
                        &first.kind,
                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                    ) {
                        self.compile_expr(first, Context::Scalar, dst)?;
                        if ctx == Context::List {
                            self.cur().sub.emit(Op::ClearList, line);
                            self.cur().sub.emit(Op::PushList { src: dst }, line);
                        }
                        return Ok(());
                    }
                }

                if (first_is_container || is_scalar_op) && !args.is_empty() {
                    let first = &args[0];
                    self.cur().sub.emit(Op::ClearList, line);
                    match &first.kind {
                        ExprKind::Var { sigil: sig @ (VarSigil::Array | VarSigil::Hash), name: vn } => {
                            let cr = self.cur().alloc_reg();
                            self.emit_load_container(*sig, vn, cr, line);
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
                            self.cur().sub.emit(Op::PushList { src: cr }, line);
                            self.cur().free_to(cr);
                        }
                        _ => {
                            self.compile_list_expr(first)?;
                        }
                    }
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                } else if first_is_handle_cell && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.emit_lvalue_cell_arg(&args[0], line)?;
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
                    }
                } else if is_chomp_chop && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    for a in args {
                        self.emit_lvalue_cell_arg(a, line)?;
                    }
                } else if is_read && args.len() >= 2 {
                    self.cur().sub.emit(Op::ClearList, line);
                    self.compile_list_expr(&args[0])?;
                    self.emit_lvalue_cell_arg(&args[1], line)?;
                    for a in &args[2..] {
                        self.compile_list_expr(a)?;
                    }
                } else if bid == BuiltinId::Split && !args.is_empty() {
                    self.cur().sub.emit(Op::ClearList, line);
                    if let ExprKind::Match { target: None, regex, .. } = &args[0].kind {
                        let qr_r = self.cur().alloc_reg();
                        if let Some(parts) = &regex.interp_parts {
                            let pr = self.cur().alloc_reg();
                            self.compile_interp_str(parts, pr, line)?;
                            let fidx = self.cur().sub.add_const_str(regex.flags.clone());
                            self.cur().sub.emit(Op::MakeQrDyn { dst: qr_r, pat_reg: pr, flags_str: fidx }, line);
                        } else {
                            let ridx = self.cur().sub.add_regex_spec(regex.pattern.clone(), regex.flags.clone());
                            self.cur().sub.emit(Op::MakeQr { dst: qr_r, rx_idx: ridx }, line);
                        }
                        self.cur().sub.emit(Op::PushList { src: qr_r }, line);
                        self.cur().free_to(qr_r);
                    } else {
                        self.compile_list_expr(&args[0])?;
                    }
                    for a in &args[1..] {
                        self.compile_list_expr(a)?;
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
            self.compile_list_args(args, line)?;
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
            let (pkg, sym) = if name.contains("::") {
                self.split_qualified(name)
            } else {
                (self.cur().package, self.interner.intern(name))
            };
            self.compile_list_args(args, line)?;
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
            self.compile_list_args(args, line)?;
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
        self.compile_list_args(args, line)?;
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

    fn emit_lvalue_cell_arg(&mut self, expr: &Expr, line: u32) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Decl { kind, target } => {
                let dummy = self.cur().alloc_reg();
                self.compile_decl(*kind, target, dummy, line)?;
                self.cur().free_to(dummy);
                self.emit_lvalue_cell_arg(target, line)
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
            _ => self.compile_list_expr(expr),
        }
    }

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
            // Push scalar result (or list results if expr produced list)
            let is_multi = matches!(
                block_or_expr,
                BlockOrExpr::Expr(e)
                    if matches!(e.kind, ExprKind::List(_) | ExprKind::Binary { op: BinOp::Comma, .. })
            );
            if is_multi {
                let tmp_a = self.cur().alloc_reg();
                self.cur().sub.emit(Op::NewArrayFromList { dst: tmp_a }, line);
                let ti = self.cur().alloc_reg();
                let tv = self.cur().alloc_reg();
                let z = self.cur().sub.add_const_val(Value::ZERO);
                self.cur().sub.emit(Op::LoadConst { dst: ti, idx: z }, line);
                let ls = self.cur().sub.ops.len() as u32;
                let ej = self.cur().sub.emit(Op::ForeachIter { idx_reg: ti, list_arr: tmp_a, item_dst: tv, end_target: 0 }, line);
                self.cur().sub.emit(Op::ArrayPush { arr: out_arr, val: tv }, line);
                self.cur().sub.emit(Op::Jump { target: ls }, line);
                let le = self.cur().sub.ops.len() as u32;
                self.cur().sub.patch_jump(ej, le);
                self.cur().free_to(tmp_a);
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
            self.cur().sub.emit(Op::ArrayPush { arr: out_arr, val: item_r }, line);
            let after_push = self.cur().sub.ops.len() as u32;
            self.cur().sub.patch_jump(skip, after_push);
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

fn is_always_global_var(sigil: VarSigil, name: &str) -> bool {
    match (sigil, name) {
        (VarSigil::Scalar, "_" | "@" | "!" | "?" | "$" | "0" | "/" | "\\" | "," | "\"" | "|" | "." | "^O" | "^V" | "]" | "&" | "`" | "'" | "+" | "^X") => true,
        (VarSigil::Array, "ARGV" | "INC" | "_" | "F") => true,
        (VarSigil::Hash, "ENV" | "INC" | "SIG" | "+" | "-") => true,
        _ => false,
    }
}

/// Pre-scan AST to find which lexical scalar variables are captured by inner `sub { ... }`.
/// Only captured variables are boxed into `ScalarCell`; all others stay in flat unboxed registers!
fn mark_scalar_cell_lvalue(expr: &Expr, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &expr.kind {
        ExprKind::Decl { target, .. } => mark_scalar_cell_lvalue(target, captured),
        ExprKind::Var { sigil: VarSigil::Scalar, name } => {
            captured.insert((VarSigil::Scalar, name.clone()));
        }
        _ => {}
    }
}
fn collect_captured_in_stmts(stmts: &[Stmt]) -> FxHashSet<(VarSigil, String)> {
    let mut captured = FxHashSet::default();
    for s in stmts {
        scan_stmt_for_closures(s, &mut captured);
    }
    captured
}

fn scan_stmt_for_closures(s: &Stmt, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &s.kind {
        StmtKind::Empty => {}
        StmtKind::Expr(e) => scan_expr_for_closures(e, false, captured),
        StmtKind::BlockContinue { body, continue_block } => {
            for st in body { scan_stmt_for_closures(st, captured); }
            for st in continue_block { scan_stmt_for_closures(st, captured); }
        }
        StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
            let in_sub = matches!(s.kind, StmtKind::SubDef { .. });
            for st in bs {
                if in_sub {
                    scan_stmt_refs(st, captured);
                } else {
                    scan_stmt_for_closures(st, captured);
                }
            }
        }
        StmtKind::Labeled { stmt, .. } => scan_stmt_for_closures(stmt, captured),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            scan_expr_for_closures(cond, false, captured);
            for st in then_block {
                scan_stmt_for_closures(st, captured);
            }
            for (ec, eb) in elsifs {
                scan_expr_for_closures(ec, false, captured);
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
            scan_expr_for_closures(cond, false, captured);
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
            if let Some(e) = init { scan_expr_for_closures(e, false, captured); }
            if let Some(e) = cond { scan_expr_for_closures(e, false, captured); }
            if let Some(e) = step { scan_expr_for_closures(e, false, captured); }
            for st in body { scan_stmt_for_closures(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_for_closures(st, captured); } }
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            scan_expr_for_closures(list, false, captured);
            for st in body { scan_stmt_for_closures(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_for_closures(st, captured); } }
        }
        StmtKind::Package { block: Some(bs), .. } => {
            for st in bs { scan_stmt_for_closures(st, captured); }
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            scan_stmt_for_closures(stmt, captured);
            scan_expr_for_closures(expr, false, captured);
        }
        _ => {}
    }
}
fn scan_stmt_refs(s: &Stmt, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &s.kind {
        StmtKind::Expr(e) => scan_expr_for_closures(e, true, captured),
        StmtKind::BlockContinue { body, continue_block } => {
            for st in body { scan_stmt_refs(st, captured); }
            for st in continue_block { scan_stmt_refs(st, captured); }
        }
        StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
            for st in bs { scan_stmt_refs(st, captured); }
        }
        StmtKind::Labeled { stmt, .. } => scan_stmt_refs(stmt, captured),
        StmtKind::If { cond, then_block, elsifs, else_block }
        | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
            scan_expr_for_closures(cond, true, captured);
            for st in then_block { scan_stmt_refs(st, captured); }
            for (ec, eb) in elsifs {
                scan_expr_for_closures(ec, true, captured);
                for st in eb { scan_stmt_refs(st, captured); }
            }
            if let Some(eb) = else_block { for st in eb { scan_stmt_refs(st, captured); } }
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            scan_expr_for_closures(cond, true, captured);
            for st in body { scan_stmt_refs(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, captured); } }
        }
        StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
            if let Some(e) = init { scan_expr_for_closures(e, true, captured); }
            if let Some(e) = cond { scan_expr_for_closures(e, true, captured); }
            if let Some(e) = step { scan_expr_for_closures(e, true, captured); }
            for st in body { scan_stmt_refs(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, captured); } }
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            scan_expr_for_closures(list, true, captured);
            for st in body { scan_stmt_refs(st, captured); }
            if let Some(cb) = continue_block { for st in cb { scan_stmt_refs(st, captured); } }
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            scan_stmt_refs(stmt, captured);
            scan_expr_for_closures(expr, true, captured);
        }
        _ => {}
    }
}
fn scan_expr_for_closures(e: &Expr, inside: bool, captured: &mut FxHashSet<(VarSigil, String)>) {
    match &e.kind {
        ExprKind::AnonSub { body, .. } => {
            for st in body {
                scan_stmt_refs(st, captured);
            }
        }
        ExprKind::Var { sigil, name } if inside => {
            captured.insert((*sigil, name.clone()));
        }
        // `\$x` or `\my $x` takes a reference to a scalar variable, so box `$x` in a cell too!
        ExprKind::Unary { op: UnOp::Ref, operand } => {
            mark_scalar_cell_lvalue(operand, captured);
            scan_expr_for_closures(operand, inside, captured);
        }
        // `open my $fh, ...`, `opendir my $dh, ...`, `read $fh, my $buf, ...` mutate arg by cell!
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Bareword(bname) = &callee.kind {
                if matches!(bname.as_str(), "open" | "opendir") {
                    if let Some(a0) = args.first() {
                        mark_scalar_cell_lvalue(a0, captured);
                    }
                } else if bname == "read" {
                    if let Some(a1) = args.get(1) {
                        mark_scalar_cell_lvalue(a1, captured);
                    }
                } else if matches!(bname.as_str(), "chomp" | "chop") {
                    for a in args {
                        mark_scalar_cell_lvalue(a, captured);
                    }
                }
            }
            scan_expr_for_closures(callee, inside, captured);
            for a in args { scan_expr_for_closures(a, inside, captured); }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            scan_expr_for_closures(lhs, inside, captured);
            scan_expr_for_closures(rhs, inside, captured);
        }
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
            scan_expr_for_closures(operand, inside, captured);
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            scan_expr_for_closures(cond, inside, captured);
            scan_expr_for_closures(then_expr, inside, captured);
            scan_expr_for_closures(else_expr, inside, captured);
        }
        ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
            for x in xs { scan_expr_for_closures(x, inside, captured); }
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            scan_expr_for_closures(invocant, inside, captured);
            for a in args { scan_expr_for_closures(a, inside, captured); }
        }
        ExprKind::Index { target, index, .. } => {
            scan_expr_for_closures(target, inside, captured);
            scan_expr_for_closures(index, inside, captured);
        }
        ExprKind::Slice { target, indices, .. } => {
            scan_expr_for_closures(target, inside, captured);
            scan_expr_for_closures(indices, inside, captured);
        }
        ExprKind::InterpStr(parts) => {
            for p in parts {
                if let InterpPart::Expr(ex) = p { scan_expr_for_closures(ex, inside, captured); }
            }
        }
        ExprKind::Decl { target, .. } => {
            scan_expr_for_closures(target, inside, captured);
        }
        ExprKind::Return(Some(ex)) | ExprKind::EvalStr(ex) | ExprKind::Qx(ex) | ExprKind::DoFile(ex) => {
            scan_expr_for_closures(ex, inside, captured);
        }
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => {
            for st in bs {
                if inside { scan_stmt_refs(st, captured); } else { scan_stmt_for_closures(st, captured); }
            }
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            match block_or_expr {
                BlockOrExpr::Block(bs) => for st in bs {
                    if inside { scan_stmt_refs(st, captured); } else { scan_stmt_for_closures(st, captured); }
                },
                BlockOrExpr::Expr(ex) => scan_expr_for_closures(ex, inside, captured),
            }
            for x in list { scan_expr_for_closures(x, inside, captured); }
        }
        ExprKind::Sort { cmp, list } => {
            if let Some(SortCmp::Block(bs)) = cmp {
                for st in bs {
                    if inside { scan_stmt_refs(st, captured); } else { scan_stmt_for_closures(st, captured); }
                }
            }
            for x in list { scan_expr_for_closures(x, inside, captured); }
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
            init.as_ref().map(expr_has_dynamic_eval).unwrap_or(false)
                || cond.as_ref().map(expr_has_dynamic_eval).unwrap_or(false)
                || step.as_ref().map(expr_has_dynamic_eval).unwrap_or(false)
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
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => expr_mentions_array(operand, target),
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
        _ => true,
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
        ExprKind::EvalStr(_) | ExprKind::EvalBlock(_) | ExprKind::AnonSub { .. } => true,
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
