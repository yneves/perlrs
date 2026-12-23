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
    /// LIFO clear of contiguous local registers `[start..start+count)` + conditional `DrainDestroys`.
    ClearRegs { start: Reg, count: u16 },
    /// Loop-iteration clear retaining unblessed uniquely-owned `Str` buffers (`cap <= 256`) for reuse.
    ClearRegsKeepStr { start: Reg, count: u16 },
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
    /// O(1) zero-alloc `shift` from current frame's `@_` (`arg_stack`).
    ShiftArg { dst: Reg },
    LoadPackage { dst: Reg },
    LoadDataHandle { dst: Reg },

    // Container creation
    NewArray { dst: Reg },
    NewHash { dst: Reg },
    NewArrayFromList { dst: Reg },
    /// Fused `[ e1, e2, ... ]` allocating Array with rc=1 directly owned by Ref (zero purple root bounce!).
    NewArrayRefFromList { dst: Reg },
    /// Direct 1-element `[ val ]` arrayref bypassing `vm.list_buf` completely.
    NewArrayRef1 { dst: Reg, val: Reg },
    NewHashFromList { dst: Reg },
    /// Fused `{ k => v, ... }` allocating Hash with rc=1 directly owned by Ref (zero purple root bounce!).
    NewHashRefFromList { dst: Reg },
    /// Direct 1-entry `{ small_const_key => val }` bypassing `vm.list_buf` completely.
    NewHashRef1 { dst: Reg, key_idx: u16, val: Reg },
    /// Direct 2-entry `{ k1 => v1, k2 => v2 }` bypassing `vm.list_buf` completely.
    NewHashRef2 { dst: Reg, k1_idx: u16, v1: Reg, k2_idx: u16, v2: Reg },
    /// Dynamic non-local `last`/`next`/`redo` unwinding across subroutine call frames.
    /// kind: 0 = last, 1 = next, 2 = redo.
    LoopCtlNonLocal { kind: u8, label: SymId },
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
    /// Direct constant-index array element load (`$a->[idx]`, `$F[idx]`) bypassing key register load.
    ArrayGetImm { dst: Reg, target: Reg, idx: u16 },
    IndexSet { target: Reg, key: Reg, val: Reg, is_hash: bool },
    /// Direct constant-index array element store (`$a->[idx] = $val`) bypassing key register load.
    ArraySetImm { target: Reg, idx: u16, val: Reg },
    /// Direct constant-key hash element store (`$h{key} = $val`, `$obj->{field} = $val`) bypassing `LoadStr`.
    HashSetConst { target: Reg, key_idx: u16, val: Reg },
    /// Single-lookup in-place hash increment/decrement (`$h{$k}++`, `$_[0]->{n}++`, `$h{$k} += k`).
    HashInc { target: Reg, key: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool },
    /// Single-lookup in-place hash add of a dynamic register value (`$h{$k} += $v`).
    HashAddVal { target: Reg, key: Reg, rhs: Reg, dst: Reg, want_val: bool },
    /// Fused constant-affix concatenation + in-place hash increment/decrement (`$h{"p$i"}++`, `$h{$i . "_k"}++`).
    HashIncConcatConst { target: Reg, str_idx: u16, src: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool, is_suffix: bool },
    /// Fused 2/3-part concat (`a . b` or `a . sep . b`) + in-place hash increment/decrement.
    HashIncConcat2 { target: Reg, a: Reg, sep_idx: u16, b: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool },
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
    /// Modulo by positive constant `1..=65535` (hot hash-key loop fast path!).
    ModImm { dst: Reg, src: Reg, imm: u16 },
    /// Fused `@arr = split(' ', $src_str)` with ASCII whitespace scan and Vec reuse.
    SplitSpaceToArray { dst_arr: Reg, src_str: Reg },
    /// Fused `@arr = split('lit', $src_str)` with memchr/memmem scan and Vec reuse.
    SplitLitToArray { dst_arr: Reg, src_str: Reg, sep_idx: u16 },

    // Strings
    Concat { dst: Reg, a: Reg, b: Reg },
    /// Constant prefix/suffix string concat (`"prefix" . $x` / `$x . "suffix"`) without `LoadStr` rc traffic.
    ConcatConst { dst: Reg, str_idx: u16, src: Reg, is_suffix: bool },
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
    JoinArrayWithListSep { dst: Reg, arr: Reg },
    ArrayPush { arr: Reg, val: Reg },
    SetPackage { pkg: SymId },
    /// Fast inline `bless $obj, "Pkg"` bypassing `CallBuiltin(Bless)` and stash interning.
    BlessConst { dst: Reg, obj: Reg, pkg: SymId },
}

#[derive(Copy, Clone, Debug)]
pub enum LeafOp {
    HashInc { key: Value, delta: i16, is_post: bool },
    HashAddArg { key: Value },
    HashGet { key: Value },
    ArrayInc { idx: u16, delta: i16, is_post: bool },
    ArrayAddArg { idx: u16 },
    ArrayGet { idx: u16 },
}

#[derive(Copy, Clone, Debug)]
pub struct LeafMethod {
    pub ops: [LeafOp; 4],
    pub len: u8,
}

#[derive(Copy, Clone, Debug)]
pub struct LoopEntry {
    pub label: SymId,
    pub start_ip: u32,
    pub end_ip: u32,
    pub break_ip: u32,
    pub next_ip: u32,
    pub redo_ip: u32,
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
    pub const_str_vals: Vec<Value>,
    pub regex_specs: Vec<(String, String)>,
    pub regexes: Vec<Option<Rc<CompiledRegex>>>,
    pub sub_protos: Vec<u32>,
    pub upvalues: Vec<UpvalDesc>,
    pub loop_table: Vec<LoopEntry>,
    pub num_regs: u16,
    pub is_eval: bool,
    pub uses_match_vars: bool,
    pub leaf_method: Option<LeafMethod>,
    pub forward_method: Option<(SymId, bool)>,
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
            const_str_vals: Vec::new(),
            regex_specs: Vec::new(),
            regexes: Vec::new(),
            sub_protos: Vec::new(),
            upvalues: Vec::new(),
            loop_table: Vec::new(),
            num_regs: 1,
            is_eval: false,
            uses_match_vars: false,
            leaf_method: None,
            forward_method: None,
            file,
        }
    }

    /// Detect 1..=4 straight-line leaf hash/array operations on `$_[0]` (or `my $self = $_[0]` / `my $self = shift`)
    /// (`HashInc`, `HashAddArg`, `HashGet`, `ArrayInc`, `ArrayGet`) for zero-frame inline dispatch.
    pub fn detect_leaf_method(&mut self) {
        let mut active: Vec<Op> = Vec::with_capacity(24);
        for &op in &self.ops {
            if matches!(op, Op::Nop | Op::DrainDestroys | Op::ClearReg { .. } | Op::ClearRegs { .. }) {
                continue;
            }
            active.push(op);
            if active.len() > 24 {
                return;
            }
        }
        if active.is_empty() {
            return;
        }
        // Detect pure 0-arg or 1-arg forwarding method:
        //   `sub inc { $_[0]->_bump() }`
        //   `sub add { $_[0]->_add($_[1]) }` / `my ($s,$x)=@_; $s->_add($x)` / `my $s=shift; my $x=shift; $s->_add($x)`
        // Note: `compile_sub_body` compiles the tail expression in `Context::List`, so accept any `ctx` and `from_list`;
        // the VM only takes the `forward_method` shortcut when the *outer* caller has `ctx != Context::List` and matching arg count.
        {
            let mut fpos = 0usize;
            let r0_opt = match active[fpos] {
                Op::LoadArgElem { dst: r0, idx: 0 } | Op::ShiftArg { dst: r0 } => {
                    fpos += 1;
                    Some(r0)
                }
                _ => None,
            };
            if let Some(r0) = r0_opt {
                let mut f_arg1: Option<Reg> = None;
                if fpos < active.len() {
                    match active[fpos] {
                        Op::LoadArgElem { dst: r1, idx: 1 } | Op::ShiftArg { dst: r1 } if r1 != r0 => {
                            f_arg1 = Some(r1);
                            fpos += 1;
                        }
                        _ => {}
                    }
                }
                if fpos < active.len() && matches!(active[fpos], Op::ClearList) {
                    fpos += 1;
                }
                let mut pass_arg1 = false;
                if fpos < active.len() {
                    if let Op::PushList { src } = active[fpos] {
                        if let Some(a1) = f_arg1 {
                            if src == a1 {
                                pass_arg1 = true;
                                fpos += 1;
                            }
                        }
                    } else if let Op::LoadArgElem { dst: tmp, idx: 1 } = active[fpos] {
                        if f_arg1.is_none() && fpos + 1 < active.len() {
                            if let Op::PushList { src } = active[fpos + 1] {
                                if src == tmp {
                                    pass_arg1 = true;
                                    fpos += 2;
                                }
                            }
                        }
                    }
                }
                if fpos < active.len() {
                    if let Op::CallMethod { dst: r1, invocant, method, super_call: false, .. } = active[fpos] {
                        if invocant == r0 && (f_arg1.is_none() || pass_arg1) {
                            fpos += 1;
                            let mut ret_reg = r1;
                            if fpos + 1 < active.len() {
                                if let Op::Move { dst: mr, src: ms } = active[fpos] {
                                    if ms == r1 {
                                        ret_reg = mr;
                                        fpos += 1;
                                    }
                                }
                            }
                            if fpos + 1 == active.len() {
                                if let Op::Return { src, has_val, from_list } = active[fpos] {
                                    if !has_val || src == ret_reg || from_list {
                                        self.forward_method = Some((method, pass_arg1));
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut self_reg: Option<Reg> = None;
        let mut arg1_reg: Option<Reg> = None;
        let mut arg_shift: u16 = 0;
        let mut pos = 0usize;
        // Optional leading `my $self = $_[0];` or `my ($self, $x) = @_;` or `my $self = shift; [my $x = shift;]`
        match active[0] {
            Op::LoadArgElem { dst: sr, idx: 0 } if active.len() >= 2 => {
                if let Op::LoadArgElem { dst: ar, idx: 1 } = active[1] {
                    if active.len() >= 3 && ar != sr {
                        self_reg = Some(sr);
                        arg1_reg = Some(ar);
                        pos = 2;
                    }
                } else {
                    let next_consumes_directly = matches!(
                        active[1],
                        Op::LoadStr { .. } | Op::LoadConst { .. } | Op::IndexGet { .. } | Op::ArrayGetImm { .. } | Op::HashInc { .. }
                    );
                    if !next_consumes_directly || active.len() >= 3 && matches!(active[2], Op::HashInc { target, .. } if target != sr) {
                        self_reg = Some(sr);
                        pos = 1;
                    } else {
                        let is_self_alias = matches!(active[1], Op::LoadStr { .. })
                            && active.len() >= 4
                            && matches!(active[2], Op::HashInc { target, .. } | Op::IndexGet { target, .. } if target == sr)
                            && active[3..].iter().any(|op| match *op {
                                Op::HashInc { target, .. }
                                | Op::IndexGet { target, .. }
                                | Op::ArrayGetImm { target, .. }
                                | Op::IndexSet { target, .. }
                                | Op::HashSetConst { target, .. }
                                | Op::ArraySetImm { target, .. } => target == sr,
                                _ => false,
                            });
                        if is_self_alias {
                            self_reg = Some(sr);
                            pos = 1;
                        }
                    }
                }
            }
            Op::ShiftArg { dst: sr } if active.len() >= 2 => {
                self_reg = Some(sr);
                arg_shift = 1;
                pos = 1;
                if let Op::ShiftArg { dst: ar } = active[1] {
                    if active.len() >= 3 && ar != sr {
                        arg1_reg = Some(ar);
                        arg_shift = 2;
                        pos = 2;
                    }
                }
            }
            _ => {}
        }
        // Skip optional `$self` autoviv guard:
        //   `Move(tmp, sr), JumpIfDefined(tmp, _), ClearList, NewHashRefFromList|NewArrayRefFromList(tmp), Move(sr, tmp)`
        // Sound because `LeafMethod` only runs when `$self` is already a defined blessed `Ref`.
        let mut self_alias_reg: Option<Reg> = None;
        if let Some(sr) = self_reg {
            if pos + 5 <= active.len() {
                if let (
                    Op::Move { dst: t1, src: s1 },
                    Op::JumpIfDefined { cond: c1, .. },
                    Op::ClearList,
                    Op::NewHashRefFromList { dst: t2 } | Op::NewArrayRefFromList { dst: t2 },
                    Op::Move { dst: s2, src: t3 },
                ) = (active[pos], active[pos + 1], active[pos + 2], active[pos + 3], active[pos + 4])
                {
                    if s1 == sr && c1 == t1 && t2 == t1 && t3 == t1 && s2 == sr {
                        self_alias_reg = Some(t1);
                        pos += 5;
                    }
                }
            }
        }

        let is_self_op = |op: Op, t: Reg| -> bool {
            self_reg == Some(t) || matches!(op, Op::LoadArgElem { dst, idx: 0 } if dst == t)
        };
        let _ = is_self_op;

        let mut leaf_ops = [LeafOp::HashGet { key: Value::UNDEF }; 4];
        let mut leaf_len = 0usize;
        let mut last_ret_reg: Option<Reg> = None;
        let want_arg1_idx = 1u16.saturating_sub(arg_shift);

        while pos < active.len() {
            let rem = &active[pos..];
            // Check trailing Return / Move+Return once at least one LeafOp was matched.
            if leaf_len > 0 {
                if rem.len() == 1 {
                    let ok = match rem[0] {
                        Op::Return { has_val: false, from_list: false, .. } => true,
                        Op::Return { src, has_val: true, from_list: false } => {
                            last_ret_reg == Some(src)
                        }
                        _ => false,
                    };
                    if ok {
                        self.leaf_method = Some(LeafMethod {
                            ops: leaf_ops,
                            len: leaf_len as u8,
                        });
                    }
                    return;
                }
                if rem.len() == 2 {
                    if let (
                        Op::Move { dst: mr, src: ms },
                        Op::Return { src: rs, has_val: true, from_list: false },
                    ) = (rem[0], rem[1])
                    {
                        if last_ret_reg == Some(ms) && rs == mr {
                            self.leaf_method = Some(LeafMethod {
                                ops: leaf_ops,
                                len: leaf_len as u8,
                            });
                            return;
                        }
                    }
                }
            }
            if leaf_len >= 4 {
                return;
            }

            // Form A-self: LoadStr(r1, kidx), HashInc(self_reg, r1, delta, r2, is_post, _)
            if self_reg.is_some() && rem.len() >= 2 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashInc { target, key, delta, dst: r2, is_post, .. },
                ) = (rem[0], rem[1])
                {
                    if Some(target) == self_reg && key == r1 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashInc { key: kv, delta: delta as i16, is_post };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 2;
                            continue;
                        }
                    }
                }
                // Form B-self: LoadStr(r1, kidx), IndexGet(r2, self_reg, r1, is_hash: true)
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::IndexGet { dst: r2, target, key, is_hash: true },
                ) = (rem[0], rem[1])
                {
                    if Some(target) == self_reg && key == r1 {
                        let is_standalone_get = rem.len() <= 4
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                        if is_standalone_get {
                            if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                                leaf_ops[leaf_len] = LeafOp::HashGet { key: kv };
                                leaf_len += 1;
                                last_ret_reg = Some(r2);
                                pos += 2;
                                continue;
                            }
                        }
                    }
                }
            }

            // Form Array-self / Array-arg0: `$self->[idx]++` / `$_[0]->[idx]++` / `+= imm` / read
            if let Some(sr) = self_reg {
                if rem.len() >= 4 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::AddImm { dst: rnew, src: asrc, imm },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && st == sr && gk == rk && asrc == rval && sv == rnew {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rnew);
                                    pos += 4;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if rem.len() >= 2 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    ) = (rem[0], rem[1])
                    {
                        let is_standalone_get = rem.len() <= 4
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                        if is_standalone_get && gt == sr && gk == rk {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if (0..=65535).contains(&iv) {
                                    leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: iv as u16 };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rval);
                                    pos += 2;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            if rem.len() >= 5 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::AddImm { dst: rnew, src: asrc, imm },
                    Op::ArraySetImm { target: st, idx: si, val: sv },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                {
                    if gt == r0 && st == r0 && gk == rk && asrc == rval && sv == rnew {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if iv == si as i64 {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                leaf_len += 1;
                                last_ret_reg = Some(rnew);
                                pos += 5;
                                continue;
                            }
                        }
                    }
                }
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::AddImm { dst: rnew, src: asrc, imm },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                {
                    if rem.len() >= 6 {
                        if let Op::ArraySetImm { target: st, idx: si, val: sv } = rem[5] {
                            if gt == r0 && st == r0b && gk == rk && asrc == rval && sv == rnew {
                                if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                    if iv == si as i64 {
                                        leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                        leaf_len += 1;
                                        last_ret_reg = Some(rnew);
                                        pos += 6;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if rem.len() >= 3 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                ) = (rem[0], rem[1], rem[2])
                {
                    let is_standalone_get = rem.len() <= 5
                        && matches!(rem.last(), Some(Op::Return { .. }))
                        && (rem.len() == 4 || matches!(rem[3], Op::Move { .. }));
                    if is_standalone_get && gt == r0 && gk == rk {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if (0..=65535).contains(&iv) {
                                leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: iv as u16 };
                                leaf_len += 1;
                                last_ret_reg = Some(rval);
                                pos += 3;
                                continue;
                            }
                        }
                    }
                }
            }
            // Handle `$_[0]->[idx]++` via ArrayGetImm (6-op PostInc) and standalone read (2-op)
            if rem.len() >= 6 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                    Op::ArraySetImm { target: st, idx: si, val: sv },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                {
                    if gt == r0 && ms == rval && ireg == rval && st == r0b && sv == rval && gi == si {
                        leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                        leaf_len += 1;
                        last_ret_reg = Some(rsaved);
                        pos += 6;
                        continue;
                    }
                }
            }
            if rem.len() >= 2 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                ) = (rem[0], rem[1])
                {
                    let is_standalone_get = rem.len() <= 4
                        && matches!(rem.last(), Some(Op::Return { .. }))
                        && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                    if is_standalone_get && gt == r0 {
                        leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: gi };
                        leaf_len += 1;
                        last_ret_reg = Some(rval);
                        pos += 2;
                        continue;
                    }
                }
            }
            if let Some(sr) = self_reg {
                if rem.len() >= 4 {
                    if let (
                        Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                        Op::Move { dst: rsaved, src: ms },
                        Op::Inc { reg: ireg },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && ms == rval && ireg == rval && st == sr && sv == rval && gi == si {
                            leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                            leaf_len += 1;
                            last_ret_reg = Some(rsaved);
                            pos += 4;
                            continue;
                        }
                    }
                }
                if !rem.is_empty() {
                    if let Op::ArrayGetImm { dst: rval, target: gt, idx: gi } = rem[0] {
                        let is_standalone_get = rem.len() <= 3
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 2 || matches!(rem[1], Op::Move { .. }));
                        if is_standalone_get && gt == sr {
                            leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: gi };
                            leaf_len += 1;
                            last_ret_reg = Some(rval);
                            pos += 1;
                            continue;
                        }
                    }
                }
            }
            // Handle `$_[0]->[idx]++` (PostInc: `LoadArgElem, LoadConst, IndexGet, Move(saved, rval), Inc(rval), LoadArgElem, ArraySetImm/IndexSet`)
            if rem.len() >= 7 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                {
                    if gt == r0 && gk == rk && ms == rval && ireg == rval {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            let matched_set = match rem[6] {
                                Op::ArraySetImm { target: st, idx: si, val: sv } => {
                                    st == r0b && sv == rval && iv == si as i64
                                }
                                _ => false,
                            };
                            if matched_set {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: iv as u16, delta: 1, is_post: true };
                                leaf_len += 1;
                                last_ret_reg = Some(rsaved);
                                pos += 7;
                                continue;
                            }
                        }
                    }
                }
            }
            if rem.len() >= 8 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                    Op::LoadConst { dst: rk2, idx: ki2 },
                    Op::IndexSet { target: st, key: sk, val: sv, is_hash: false },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7])
                {
                    if gt == r0 && gk == rk && ms == rval && ireg == rval && st == r0b && sk == rk2 && sv == rval && ki == ki2 {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if (0..=65535).contains(&iv) {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: iv as u16, delta: 1, is_post: true };
                                leaf_len += 1;
                                last_ret_reg = Some(rsaved);
                                pos += 8;
                                continue;
                            }
                        }
                    }
                }
            }
            if let Some(sr) = self_reg {
                if rem.len() >= 5 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::Move { dst: rsaved, src: ms },
                        Op::Inc { reg: ireg },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                    {
                        if gt == sr && gk == rk && ms == rval && ireg == rval && st == sr && sv == rval {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rsaved);
                                    pos += 5;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // Form A-add-self-reg: LoadStr(r1, kidx), HashAddVal(self_reg|self_alias_reg, r1, arg1_reg, r2, _)
            if self_reg.is_some() && arg1_reg.is_some() && rem.len() >= 2 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1])
                {
                    if (Some(target) == self_reg || Some(target) == self_alias_reg) && key == r1 && Some(rhs) == arg1_reg {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 2;
                            continue;
                        }
                    }
                }
            }
            // Form Array-add-self-reg: ArrayGetImm(rval, sr, gi), [Move(ra, a1),] Add(rnew, rval, ra), [5-op autoviv guard,] ArraySetImm(sr|t1, gi, rnew)
            if let (Some(sr), Some(a1)) = (self_reg, arg1_reg) {
                if rem.len() >= 3 {
                    if let Op::ArrayGetImm { dst: rval, target: gt, idx: gi } = rem[0] {
                        if gt == sr {
                            let (ra, mut next_p) = match rem[1] {
                                Op::Move { dst: mr, src: ms } if ms == a1 => (mr, 2usize),
                                _ => (a1, 1usize),
                            };
                            if next_p < rem.len() {
                                if let Op::Add { dst: rnew, a: aa, b: ab } = rem[next_p] {
                                    if (aa == rval && ab == ra) || (aa == ra && ab == rval) {
                                        next_p += 1;
                                        let mut set_alias: Option<Reg> = None;
                                        if next_p + 5 < rem.len() {
                                            if let (
                                                Op::Move { dst: t1, src: s1 },
                                                Op::JumpIfDefined { cond: c1, .. },
                                                Op::ClearList,
                                                Op::NewArrayRefFromList { dst: t2 },
                                                Op::Move { dst: s2, src: t3 },
                                            ) = (rem[next_p], rem[next_p + 1], rem[next_p + 2], rem[next_p + 3], rem[next_p + 4])
                                            {
                                                if s1 == sr && c1 == t1 && t2 == t1 && t3 == t1 && s2 == sr {
                                                    set_alias = Some(t1);
                                                    next_p += 5;
                                                }
                                            }
                                        }
                                        if next_p < rem.len() {
                                            if let Op::ArraySetImm { target: st, idx: si, val: sv } = rem[next_p] {
                                                if (st == sr || Some(st) == set_alias) && si == gi && sv == rnew {
                                                    leaf_ops[leaf_len] = LeafOp::ArrayAddArg { idx: si };
                                                    leaf_len += 1;
                                                    last_ret_reg = Some(rnew);
                                                    pos += next_p + 1;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if rem.len() >= 4 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::Add { dst: rnew, a: aa, b: ab },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && st == sr && gk == rk && aa == rval && ab == a1 && sv == rnew {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayAddArg { idx: si };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rnew);
                                    pos += 4;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            // Form A-add-self: LoadStr(r1, kidx), LoadArgElem(r3, want_arg1_idx), HashAddVal(self_reg, r1, r3, r2, _)
            if self_reg.is_some() && rem.len() >= 3 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::LoadArgElem { dst: r3, idx: aidx },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1], rem[2])
                {
                    if Some(target) == self_reg && key == r1 && rhs == r3 && aidx == want_arg1_idx {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 3;
                            continue;
                        }
                    }
                }
            }

            // Form A-add: LoadArgElem(r0, 0), LoadStr(r1, kidx), LoadArgElem(r3, 1), HashAddVal(r0, r1, r3, r2, _)
            if rem.len() >= 4 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::LoadArgElem { dst: r3, idx: 1 },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1], rem[2], rem[3])
                {
                    if target == r0 && key == r1 && rhs == r3 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 4;
                            continue;
                        }
                    }
                }
            }

            // Form A: LoadArgElem(r0, 0), LoadStr(r1, kidx), HashInc(r0, r1, delta, r2, is_post, _)
            if rem.len() >= 3 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashInc { target, key, delta, dst: r2, is_post, .. },
                ) = (rem[0], rem[1], rem[2])
                {
                    if target == r0 && key == r1 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashInc { key: kv, delta: delta as i16, is_post };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 3;
                            continue;
                        }
                    }
                }
                // Form B: LoadArgElem(r0, 0), LoadStr(r1, kidx), IndexGet(r2, r0, r1, is_hash: true)
                // Only accept as standalone HashGet if NOT immediately followed by Add/AddImm/LoadConst/LoadArgElem(..1)..IndexSet.
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::IndexGet { dst: r2, target, key, is_hash: true },
                ) = (rem[0], rem[1], rem[2])
                {
                    if target == r0 && key == r1 {
                        let is_standalone_get = rem.len() <= 5
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 4
                                || matches!(rem[3], Op::Move { .. }));
                        if is_standalone_get {
                            if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                                leaf_ops[leaf_len] = LeafOp::HashGet { key: kv };
                                leaf_len += 1;
                                last_ret_reg = Some(r2);
                                pos += 3;
                                continue;
                            }
                        }
                    }
                }
            }

            // Form C: `$_[0]->{k} += IMM` / `-= IMM` / `+= $_[1]` ending at the next `IndexSet` or `HashSetConst`.
            if let Some(set_rel) = rem.iter().position(|op| matches!(op, Op::IndexSet { is_hash: true, .. } | Op::HashSetConst { .. })) {
                if set_rel >= 2 {
                    let (st, sk, sk_const, sv) = match rem[set_rel] {
                        Op::IndexSet { target: st, key: sk, val: sv, is_hash: true } => (st, Some(sk), None, sv),
                        Op::HashSetConst { target: st, key_idx, val: sv } => (st, None, Some(key_idx), sv),
                        _ => return,
                    };
                    let head = &rem[..set_rel];
                    let match_get = |ops: &[Op], asrc: Reg| -> Option<(Value, bool)> {
                        if let Some(sk_reg) = sk {
                            find_arg0_hash_get(ops, &self.const_strs, st, sk_reg, asrc)
                        } else if let Some(kidx) = sk_const {
                            find_arg0_hash_get_const_key(ops, &self.const_strs, st, kidx, asrc)
                        } else {
                            None
                        }
                    };
                    let matched = if let Some(Op::AddImm { dst: ad, src: asrc, imm }) = head.last().copied() {
                        if ad == sv {
                            match_get(&head[..head.len() - 1], asrc)
                                .map(|(kv, _)| LeafOp::HashInc { key: kv, delta: imm, is_post: false })
                        } else {
                            None
                        }
                    } else if head.len() >= 3 {
                        if let Some(Op::Add { dst: ad, a: aa, b: ab }) = head.last().copied() {
                            if ad == sv {
                                match head[head.len() - 2] {
                                    Op::LoadConst { dst: cd, idx: cidx } if cd == ab => {
                                        self.const_vals
                                            .get(cidx as usize)
                                            .and_then(|v| v.as_inline_int())
                                            .and_then(|iv| i16::try_from(iv).ok())
                                            .and_then(|d16| {
                                                match_get(&head[..head.len() - 2], aa)
                                                    .map(|(kv, _)| LeafOp::HashInc { key: kv, delta: d16, is_post: false })
                                            })
                                    }
                                    Op::LoadArgElem { dst: argd, idx } if argd == ab && idx == want_arg1_idx => {
                                        match_get(&head[..head.len() - 2], aa)
                                            .map(|(kv, _)| LeafOp::HashAddArg { key: kv })
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else if set_rel == 6 && sk_const.is_some() {
                            if let (
                                Op::LoadArgElem { dst: r0, idx: 0 },
                                Op::LoadStr { dst: r1, idx: k1 },
                                Op::IndexGet { dst: a, target: gt, key: gk, is_hash: true },
                                Op::LoadArgElem { dst: b, idx: 1 },
                                Op::Add { dst: res, a: aa, b: ab },
                                Op::LoadArgElem { dst: r2, idx: 0 },
                            ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                            {
                                let k2 = sk_const.unwrap();
                                if gt == r0 && gk == r1 && aa == a && ab == b && st == r2 && sv == res {
                                    match (self.const_strs.get(k1 as usize), self.const_strs.get(k2 as usize)) {
                                        (Some(s1), Some(s2)) if s1 == s2 => {
                                            Value::from_small_str(s1).map(|kv| LeafOp::HashAddArg { key: kv })
                                        }
                                        _ => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else if set_rel == 7 && sk.is_some() {
                            if let (
                                Op::LoadArgElem { dst: r0, idx: 0 },
                                Op::LoadStr { dst: r1, idx: k1 },
                                Op::IndexGet { dst: a, target: gt, key: gk, is_hash: true },
                                Op::LoadArgElem { dst: b, idx: 1 },
                                Op::Add { dst: res, a: aa, b: ab },
                                Op::LoadArgElem { dst: r2, idx: 0 },
                                Op::LoadStr { dst: r3, idx: k2 },
                            ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6])
                            {
                                let sk_reg = sk.unwrap();
                                if gt == r0 && gk == r1 && aa == a && ab == b && st == r2 && sk_reg == r3 && sv == res {
                                    match (self.const_strs.get(k1 as usize), self.const_strs.get(k2 as usize)) {
                                        (Some(s1), Some(s2)) if s1 == s2 => {
                                            Value::from_small_str(s1).map(|kv| LeafOp::HashAddArg { key: kv })
                                        }
                                        _ => None,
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
                    } else {
                        None
                    };
                    if let Some(lop) = matched {
                        leaf_ops[leaf_len] = lop;
                        leaf_len += 1;
                        last_ret_reg = Some(sv);
                        pos += set_rel + 1;
                        continue;
                    }
                }
            }
            return;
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

/// Helper for `detect_leaf_method`: check if `ops` computes `dst_val = $_[0]->{small_const_key}`
/// matching the same target/key registers used by `IndexSet`.
fn find_arg0_hash_get_const_key(
    ops: &[Op],
    const_strs: &[String],
    st_target: Reg,
    sk_key_idx: u16,
    val_reg: Reg,
) -> Option<(Value, bool)> {
    let sk_str = const_strs.get(sk_key_idx as usize)?.as_str();
    let (get_idx, get_op) = ops.iter().enumerate().rev().find(|(_, op)| {
        matches!(op, Op::IndexGet { dst, is_hash: true, .. } if *dst == val_reg)
    })?;
    let Op::IndexGet { target: gt, key: gk, .. } = *get_op else { return None; };
    let mut ok_arg0_get = false;
    let mut ok_arg0_set = st_target == gt;
    let mut ok_key_get = false;
    for &op in &ops[..get_idx] {
        match op {
            Op::LoadArgElem { dst, idx: 0 } if dst == gt => ok_arg0_get = true,
            Op::LoadArgElem { dst, idx: 0 } if dst == st_target => ok_arg0_set = true,
            Op::LoadStr { dst, idx } if dst == gk => {
                ok_key_get = const_strs.get(idx as usize).map(|s| s.as_str()) == Some(sk_str);
            }
            _ => {}
        }
    }
    for &op in &ops[get_idx + 1..] {
        if let Op::LoadArgElem { dst, idx: 0 } = op {
            if dst == st_target {
                ok_arg0_set = true;
            }
        }
    }
    if ok_arg0_get && ok_arg0_set && ok_key_get {
        Value::from_small_str(sk_str).map(|kv| (kv, true))
    } else {
        None
    }
}

fn find_arg0_hash_get(
    ops: &[Op],
    const_strs: &[String],
    st_target: Reg,
    sk_key: Reg,
    val_reg: Reg,
) -> Option<(Value, bool)> {
    // Expect pattern ending with IndexGet(val_reg, r0, r_k, is_hash: true)
    // preceded by LoadArgElem(r0, 0) + LoadStr(r_k, kidx) (possibly twice: once for IndexGet, once for IndexSet).
    let (get_idx, get_op) = ops.iter().enumerate().rev().find(|(_, op)| {
        matches!(op, Op::IndexGet { dst, is_hash: true, .. } if *dst == val_reg)
    })?;
    let Op::IndexGet { target: gt, key: gk, .. } = *get_op else { return None; };
    let mut k_str: Option<&str> = None;
    let mut ok_arg0_get = false;
    let mut ok_arg0_set = st_target == gt;
    let mut ok_key_set = sk_key == gk;
    for &op in &ops[..get_idx] {
        match op {
            Op::LoadArgElem { dst, idx: 0 } if dst == gt => ok_arg0_get = true,
            Op::LoadArgElem { dst, idx: 0 } if dst == st_target => ok_arg0_set = true,
            Op::LoadStr { dst, idx } if dst == gk => {
                if let Some(s) = const_strs.get(idx as usize) {
                    k_str = Some(s.as_str());
                }
            }
            Op::LoadStr { dst, idx } if dst == sk_key => {
                if let Some(s) = const_strs.get(idx as usize) {
                    if k_str.is_none() || k_str == Some(s.as_str()) {
                        k_str = Some(s.as_str());
                        ok_key_set = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !(ok_arg0_get && ok_arg0_set && ok_key_set) {
        return None;
    }
    let kv = Value::from_small_str(k_str?)?;
    Some((kv, true))
}
