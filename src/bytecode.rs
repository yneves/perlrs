use std::rc::Rc;

use crate::intern::{Interner, SymId};
use crate::regex_engine::CompiledRegex;
use crate::value::Value;

pub type Reg = u16;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Context {
    Void,
    Scalar,
    List,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UpvalDesc {
    /// True if captured from immediately enclosing frame's register; false if from its upvalue array.
    pub is_local: bool,
    pub index: u16,
    /// True if the register already holds a container/cell GcId (Array/Hash/ScalarCell).
    pub is_cell: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlobalSigil {
    Scalar,
    Array,
    Hash,
    Code,
    Glob,
}

/// Compact register-based bytecode instruction.
#[derive(Copy, Clone, Debug)]
pub enum Op {
    Nop,
    // Constants & moves
    LoadConst { dst: Reg, idx: u16 },
    LoadStr { dst: Reg, idx: u16 },
    LoadUndef { dst: Reg },
    Move { dst: Reg, src: Reg },
    /// Release heap value in `reg` and reset to `undef` (scope exit / pad clearing).
    ClearReg { reg: Reg },
    /// Drain pending deterministic `DESTROY` calls.
    DrainDestroys,

    // Cell / Upvalue ops (for captured lexicals & `\$x`)
    NewCell { dst: Reg, init: Reg },
    LoadCell { dst: Reg, cell: Reg },
    StoreCell { cell: Reg, src: Reg },
    LoadUpval { dst: Reg, idx: u16 },
    StoreUpval { idx: u16, src: Reg },
    /// Return raw `GcId` of an upvalue container (array/hash/cell) into `dst` (as `Value::from_heap`).
    GetUpvalContainer { dst: Reg, idx: u16 },

    // Global / stash ops
    LoadGlobal { dst: Reg, sigil: GlobalSigil, pkg: SymId, name: SymId },
    StoreGlobal { sigil: GlobalSigil, pkg: SymId, name: SymId, src: Reg },
    GetGlobalContainer { dst: Reg, sigil: GlobalSigil, pkg: SymId, name: SymId },
    LoadGlobalByName { dst: Reg, sigil: GlobalSigil, name_reg: Reg },
    SaveLocalGlobal { sigil: GlobalSigil, pkg: SymId, name: SymId },
    SaveLocalElem { target: Reg, key: Reg, is_hash: bool },
    /// Store current `$_` or `$_[idx]` / `@_`
    LoadArgsArray { dst: Reg },
    LoadArgElem { dst: Reg, idx: u16 },
    LoadPackage { dst: Reg },
    LoadDataHandle { dst: Reg },

    // Container creation
    NewArray { dst: Reg },
    NewHash { dst: Reg },
    NewArrayFromList { dst: Reg },
    NewHashFromList { dst: Reg },
    /// Wrap container/scalar `src` into a `HeapObj::Ref` stored in `dst`.
    MakeRef { dst: Reg, src: Reg },
    /// Make a ref to a scalar register (boxes into cell if needed).
    MakeScalarRef { dst: Reg, src: Reg },
    /// Dereference `src` as scalar/array/hash into `dst`.
    Deref { dst: Reg, src: Reg, sigil: GlobalSigil },
    ArrayLen { dst: Reg, arr: Reg },
    ArrayLastIdx { dst: Reg, arr: Reg },
    HashToList { arr_or_hash: Reg },
    ArrayToList { arr: Reg },
    /// Assign `vm.list_buf` contents into array/hash container `dst`.
    AssignListToArray { dst: Reg },
    AssignListToHash { dst: Reg },
    /// Read item `idx` from `vm.list_buf` (or `undef` if out of bounds).
    ListBufGet { dst: Reg, idx: u16 },
    /// Read slice `vm.list_buf[from..]` into array container `dst`.
    ListBufTailToArray { dst: Reg, from: u16 },
    ListBufTailToHash { dst: Reg, from: u16 },
    ClearList,
    PushList { src: Reg },
    /// Push scalar or flattened container `src` onto `vm.list_buf`.
    PushListFlatten { src: Reg, sigil: GlobalSigil },
    PopListTo { dst: Reg },
    ListLen { dst: Reg },
    /// Build integer or string range `a..b` into `vm.list_buf`.
    BuildRangeList { lhs: Reg, rhs: Reg },

    // Indexing (reads & writes; autovivifies on write!)
    IndexGet { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    IndexSet { target: Reg, key: Reg, val: Reg, is_hash: bool },
    IndexExists { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    IndexDelete { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    /// Slice `@a[...]` or `@h{...}` pushing values to `vm.list_buf`.
    SliceToList { target: Reg, is_hash: bool },

    // Arithmetic (fast unboxed 48-bit int path + float fallback)
    Add { dst: Reg, a: Reg, b: Reg },
    Sub { dst: Reg, a: Reg, b: Reg },
    Mul { dst: Reg, a: Reg, b: Reg },
    Div { dst: Reg, a: Reg, b: Reg },
    Mod { dst: Reg, a: Reg, b: Reg },
    Pow { dst: Reg, a: Reg, b: Reg },
    Neg { dst: Reg, src: Reg },
    Pos { dst: Reg, src: Reg },
    /// Fast in-place increment (handles Perl magical string `'a'++ -> 'b'`).
    Inc { reg: Reg },
    Dec { reg: Reg },
    /// Add constant integer directly to register (hot loop fast path!).
    AddImm { dst: Reg, src: Reg, imm: i16 },

    // Strings
    Concat { dst: Reg, a: Reg, b: Reg },
    Repeat { dst: Reg, a: Reg, b: Reg, list_ctx: bool },
    AppendStr { dst: Reg, src: Reg },

    // Comparisons
    NumEq { dst: Reg, a: Reg, b: Reg },
    NumNe { dst: Reg, a: Reg, b: Reg },
    NumLt { dst: Reg, a: Reg, b: Reg },
    NumLe { dst: Reg, a: Reg, b: Reg },
    NumGt { dst: Reg, a: Reg, b: Reg },
    NumGe { dst: Reg, a: Reg, b: Reg },
    NumCmp { dst: Reg, a: Reg, b: Reg },
    StrEq { dst: Reg, a: Reg, b: Reg },
    StrNe { dst: Reg, a: Reg, b: Reg },
    StrLt { dst: Reg, a: Reg, b: Reg },
    StrLe { dst: Reg, a: Reg, b: Reg },
    StrGt { dst: Reg, a: Reg, b: Reg },
    StrGe { dst: Reg, a: Reg, b: Reg },
    StrCmp { dst: Reg, a: Reg, b: Reg },

    // Bitwise & Logical
    BitAnd { dst: Reg, a: Reg, b: Reg },
    BitOr { dst: Reg, a: Reg, b: Reg },
    BitXor { dst: Reg, a: Reg, b: Reg },
    BitNot { dst: Reg, src: Reg },
    Shl { dst: Reg, a: Reg, b: Reg },
    Shr { dst: Reg, a: Reg, b: Reg },
    Not { dst: Reg, src: Reg },
    IsDefined { dst: Reg, src: Reg },
    Xor { dst: Reg, a: Reg, b: Reg },

    // Control flow
    Jump { target: u32 },
    JumpIfTrue { cond: Reg, target: u32 },
    JumpIfFalse { cond: Reg, target: u32 },
    JumpIfDefined { cond: Reg, target: u32 },
    /// General fused numeric compare-and-branch: jumps to `target` if `!(a <cmp> b)`.
    /// cmp: 0 = `<`, 1 = `<=`, 2 = `>`, 3 = `>=`, 4 = `==`, 5 = `!=`.
    JumpUnlessNumCmp { cmp: u8, a: Reg, b: Reg, target: u32 },
    /// General integer counted-loop back-edge (Lua-style `FORLOOP`):
    /// increments `regs[idx]` by `step`; jumps back to `loop_target` if still within `limit`.
    ForIntStep { idx: Reg, limit: Reg, step: i8, inclusive: bool, loop_target: u32 },
    /// Hot loop helper: `if reg < limit { reg += 1; jump back }` or similar
    ForeachIter {
        idx_reg: Reg,
        list_arr: Reg,
        item_dst: Reg,
        end_target: u32,
    },

    // Closures & Calls
    MakeClosure { dst: Reg, proto_idx: u16 },
    /// Call named sub or builtin in current package using `vm.list_buf` as args.
    CallNamed { dst: Reg, name: SymId, pkg: SymId, ctx: Context },
    /// Call code value in `callee` using `vm.list_buf` as args.
    CallValue { dst: Reg, callee: Reg, ctx: Context },
    /// Call method `method_name` on `invocant` using `vm.list_buf` as args.
    CallMethod {
        dst: Reg,
        invocant: Reg,
        method: SymId,
        super_call: bool,
        ctx: Context,
    },
    /// Call dynamic method name stored in `method_reg`.
    CallMethodDyn {
        dst: Reg,
        invocant: Reg,
        method_reg: Reg,
        ctx: Context,
    },
    /// Call builtin directly by `BuiltinId`.
    CallBuiltin {
        dst: Reg,
        id: u16,
        fh_reg: u16, // u16::MAX means none
        ctx: Context,
    },
    /// Sort `vm.list_buf` optionally using closure in `cmp_reg` (u16::MAX = default cmp).
    SortList { cmp_reg: u16, dst: Reg, ctx: Context },
    Return { src: Reg, has_val: bool, from_list: bool },

    // Regex & transliteration
    MatchRegex {
        dst: Reg,
        target: Reg,
        rx_idx: u16,
        negated: bool,
        ctx: Context,
    },
    MatchRegexDyn {
        dst: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        negated: bool,
        ctx: Context,
    },
    MakeQr { dst: Reg, rx_idx: u16 },
    MakeQrDyn { dst: Reg, pat_reg: Reg, flags_str: u16 },
    SubstRegex {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    },
    SubstRegexDyn {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    },
    SubstRegexEval {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        eval_sub_idx: u16,
        negated: bool,
        non_destructive: bool,
    },
    Translit {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        search_str: u16,
        replace_str: u16,
        flags_str: u16,
        negated: bool,
        non_destructive: bool,
    },
    LoadCapture { dst: Reg, idx: u16 },

    // File I/O, shell, eval, modules
    Readline { dst: Reg, fh_reg: u16, ctx: Context }, // u16::MAX => ARGV/<>
    Glob { dst: Reg, pat_str: u16, ctx: Context },
    Qx { dst: Reg, cmd_reg: Reg, ctx: Context },
    FileTest { dst: Reg, flag: char, operand: Reg },
    PushTry { catch_target: u32, dst: Reg },
    PopTry,
    EvalString { dst: Reg, src: Reg, ctx: Context },
    DoFile { dst: Reg, path_reg: Reg, ctx: Context },
    RequireModule { dst: Reg, spec_reg: Reg, is_bareword: bool },
    UseModule {
        negated: bool,
        mod_sym: SymId,
        has_args: bool,
    },
    ApplyCaseModes { dst: Reg, count: u16 },
    PushCaseMode { mode: u8 },
    PushCaseText { src: Reg },
    ClearCaseBuf,
    SetPackage { pkg: SymId },
}

#[derive(Clone)]
pub struct CompiledSub {
    pub id: u32,
    pub name: SymId,
    pub package: SymId,
    pub ops: Vec<Op>,
    pub lines: Vec<u32>,
    pub const_vals: Vec<Value>,
    pub const_strs: Vec<String>,
    pub regex_specs: Vec<(String, String)>,
    pub regexes: Vec<Option<Rc<CompiledRegex>>>,
    pub sub_protos: Vec<u32>,
    pub upvalues: Vec<UpvalDesc>,
    pub num_regs: u16,
    pub is_eval: bool,
    pub file: SymId,
}

impl CompiledSub {
    pub fn new(id: u32, name: SymId, package: SymId, file: SymId) -> Self {
        Self {
            id,
            name,
            package,
            ops: Vec::new(),
            lines: Vec::new(),
            const_vals: Vec::new(),
            const_strs: Vec::new(),
            regex_specs: Vec::new(),
            regexes: Vec::new(),
            sub_protos: Vec::new(),
            upvalues: Vec::new(),
            num_regs: 1,
            is_eval: false,
            file,
        }
    }

    pub fn add_const_val(&mut self, v: Value) -> u16 {
        debug_assert!(!v.is_heap(), "const_vals must only hold unboxed values");
        for (i, &existing) in self.const_vals.iter().enumerate() {
            if existing == v {
                return i as u16;
            }
        }
        let idx = self.const_vals.len() as u16;
        self.const_vals.push(v);
        idx
    }

    pub fn add_const_str(&mut self, s: String) -> u16 {
        for (i, existing) in self.const_strs.iter().enumerate() {
            if existing == &s {
                return i as u16;
            }
        }
        let idx = self.const_strs.len() as u16;
        self.const_strs.push(s);
        idx
    }

    pub fn add_regex_spec(&mut self, pattern: String, flags: String) -> u16 {
        let idx = self.regex_specs.len() as u16;
        self.regex_specs.push((pattern, flags));
        self.regexes.push(None);
        idx
    }

    pub fn emit(&mut self, op: Op, line: u32) -> usize {
        if let Op::Move { dst, src } = op {
            if dst == src {
                return self.ops.len();
            }
        }
        let idx = self.ops.len();
        self.ops.push(op);
        self.lines.push(line);
        idx
    }

    pub fn patch_jump(&mut self, idx: usize, target: u32) {
        match &mut self.ops[idx] {
            Op::Jump { target: t }
            | Op::JumpIfTrue { target: t, .. }
            | Op::JumpIfFalse { target: t, .. }
            | Op::JumpIfDefined { target: t, .. }
            | Op::JumpUnlessNumCmp { target: t, .. }
            | Op::ForIntStep { loop_target: t, .. }
            | Op::ForeachIter { end_target: t, .. }
            | Op::PushTry { catch_target: t, .. } => *t = target,
            _ => panic!("patch_jump on non-jump op at {}", idx),
        }
    }
}

pub fn disassemble(sub: &CompiledSub, interner: &Interner) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== sub {}::{} (id={}, regs={}, upvals={}) ===\n",
        interner.resolve(sub.package),
        interner.resolve(sub.name),
        sub.id,
        sub.num_regs,
        sub.upvalues.len()
    ));
    for (i, op) in sub.ops.iter().enumerate() {
        let line = sub.lines.get(i).copied().unwrap_or(0);
        out.push_str(&format!("{:04}  L{:<4}  {:?}\n", i, line, op));
    }
    out
}
