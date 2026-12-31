#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub line: u32,
}

impl Span {
    pub const fn new(line: u32) -> Self {
        Self { line }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum VarSigil {
    Scalar, // $
    Array,  // @
    Hash,   // %
    Code,   // &
    Glob,   // *
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeclKind {
    My,
    Our,
    State,
    Local,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinOp {
    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    // String
    Concat,
    Repeat,
    // Numeric comparisons
    NumEq,
    NumNe,
    NumLt,
    NumLe,
    NumGt,
    NumGe,
    NumCmp, // <=>
    // String comparisons
    StrEq,
    StrNe,
    StrLt,
    StrLe,
    StrGt,
    StrGe,
    StrCmp, // cmp
    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    StrBitAnd,
    StrBitOr,
    StrBitXor,
    Shl,
    Shr,
    // Logical
    And,    // &&
    Or,     // ||
    DefOr,  // //
    LowAnd, // and
    LowOr,  // or
    LogXor, // xor
    // Regex match binding & smartmatch
    Match,      // =~
    NotMatch,   // !~
    SmartMatch, // ~~
    Isa,        // isa
    // Range
    Range,    // ..
    Range3,   // ...
    // Assignment
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    PowAssign,
    ConcatAssign,
    RepeatAssign,
    AndAssign,
    OrAssign,
    DefOrAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    StrBitAndAssign,
    StrBitOrAssign,
    StrBitXorAssign,
    ShlAssign,
    ShrAssign,
    // Comma
    Comma,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Pos,
    Not,    // ! / not
    BitNot,    // ~
    StrBitNot, // ~.
    PreInc,
    PreDec,
    PostInc,
    PostDec,
    Ref,      // \
    FileTest(char),
}

#[derive(Clone, Debug)]
pub enum InterpPart {
    Lit(String),
    Expr(Expr),
    CaseMode(CaseMode),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CaseMode {
    UpperNext, // \u
    LowerNext, // \l
    UpperAll,  // \U
    LowerAll,  // \L
    QuoteMeta, // \Q
    End,       // \E
}

#[derive(Clone, Debug)]
pub struct ReCodeBlock {
    pub stmts: Vec<Stmt>,
    pub is_postponed: bool,
    pub is_cond: bool,
    pub line: u32,
    pub raw_code: String,
    pub from_literal: bool,
}

#[derive(Clone, Debug)]
pub struct RegexLit {
    pub pattern: String,
    pub interp_parts: Option<Vec<InterpPart>>,
    pub flags: String,
    pub code_blocks: Vec<ReCodeBlock>,
}

#[derive(Clone, Debug)]
pub struct SubstLit {
    pub pattern: String,
    pub pattern_interp: Option<Vec<InterpPart>>,
    pub replace: String,
    pub replace_interp: Option<Vec<InterpPart>>,
    pub replace_eval: Option<Expr>, // for /e
    pub eval_depth: u8,             // 0 = none, 1 = /e, 2 = /ee, etc.
    pub flags: String,
    pub code_blocks: Vec<ReCodeBlock>,
}

#[derive(Clone, Debug)]
pub struct TranslitLit {
    pub search: String,
    pub replace: String,
    pub flags: String,
}

#[derive(Clone, Debug)]
pub struct Program {
    pub stmts: Vec<Stmt>,
    pub data_section: Option<String>,
    pub typed_my_classes: Vec<(String, String, u32, usize)>,
    pub typed_field_checks: Vec<(String, String, String, u32, usize)>,
    pub lex_warnings: Vec<(u32, String)>,
    pub has_format: bool,
    pub has_tie_or_overload: bool,
    pub needs_phase_lexical_scan: bool,
    pub pre_snapshotted_hints: bool,
    pub exited_in_begin: bool,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    pub kind: StmtKind,
    pub line: u32,
}

#[derive(Clone, Debug)]
pub enum StmtKind {
    Empty,
    CompiledHintSync(Box<CompiledHintState>),
    SetFile(String),
    Expr(Expr),
    Block(Vec<Stmt>),
    BlockContinue {
        body: Vec<Stmt>,
        continue_block: Vec<Stmt>,
    },
    Labeled {
        label: String,
        stmt: Box<Stmt>,
    },
    If {
        cond: Box<Expr>,
        then_block: Vec<Stmt>,
        elsifs: Vec<(Expr, Vec<Stmt>)>,
        else_block: Option<Vec<Stmt>>,
    },
    Unless {
        cond: Box<Expr>,
        then_block: Vec<Stmt>,
        elsifs: Vec<(Expr, Vec<Stmt>)>,
        else_block: Option<Vec<Stmt>>,
    },
    While {
        cond: Box<Expr>,
        body: Vec<Stmt>,
        continue_block: Option<Vec<Stmt>>,
        negated: bool, // until
        label: Option<String>,
    },
    CFor {
        init: Option<Box<Expr>>,
        cond: Option<Box<Expr>>,
        step: Option<Box<Expr>>,
        body: Vec<Stmt>,
        continue_block: Option<Vec<Stmt>>,
        label: Option<String>,
    },
    Foreach {
        var: Option<Box<Expr>>, // None => $_
        decl: Option<DeclKind>,
        list: Box<Expr>,
        body: Vec<Stmt>,
        continue_block: Option<Vec<Stmt>>,
        label: Option<String>,
    },
    SubDef {
        name: String,
        proto: Option<String>,
        body: Vec<Stmt>,
    },
    SubDecl {
        name: String,
        proto: Option<String>,
    },
    PhaseBlock {
        phase: String, // BEGIN, END, INIT, CHECK
        body: Vec<Stmt>,
    },
    Package {
        name: String,
        version: Option<String>,
        block: Option<Vec<Stmt>>,
    },
    Use {
        negated: bool, // no vs use
        module: String,
        version: Option<String>,
        args: Option<Box<Expr>>,
    },
    /// Statement modifier: `stmt if cond`, `stmt while cond`, `stmt for @list`, etc.
    Modifier {
        stmt: Box<Stmt>,
        kind: ModifierKind,
        expr: Box<Expr>,
    },
    /// `given (EXPR) { ... }` (localizes `$_` and allows `when`/`default`/`break`)
    Given {
        topic: Box<Expr>,
        body: Vec<Stmt>,
    },
    TryCatch {
        try_body: Vec<Stmt>,
        catch_var: String,
        catch_body: Vec<Stmt>,
        catch_line: u32,
    },
    /// `when (EXPR) { ... }` (smartmatches `$_` against `cond`, executes `body`, then breaks enclosing `given`)
    When {
        cond: Box<Expr>,
        body: Vec<Stmt>,
    },
    /// `default { ... }` (executes `body` and breaks enclosing `given`)
    Default {
        body: Vec<Stmt>,
    },
    /// `break;` (exits enclosing `given`)
    Break,
    /// `continue;` (inside `when`, falls through to the next `when`/`default` in `given`)
    ContinueWhen,
    /// `format [NAME] = \n ... \n .`
    FormatDef {
        name: String,
        /// Sequence of `(picture_line, expr_list)` pairs parsed from the format body.
        lines: Vec<(String, Vec<Expr>)>,
        /// Per-VM monotonic compile-time format declaration sequence (`0` if unassigned).
        decl_id: u64,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModifierKind {
    If,
    Unless,
    While,
    Until,
    For,
    When,
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub kind: ExprKind,
    pub line: u32,
}

#[derive(Clone, Debug)]
pub enum ExprKind {
    Undef,
    UndefTarget(Box<Expr>),
    Int(i64),
    Float(f64),
    Str(String),
    VStr(String),
    InterpStr(Vec<InterpPart>),
    Qw(Vec<String>),
    Qx(Box<Expr>), // backticks / qx//
    Var {
        sigil: VarSigil,
        name: String,
    },
    ArrayLastIdx(String), // $#arr
    RefLastIdx(Box<Expr>), // $#$ref
    Bareword(String),
    Decl {
        kind: DeclKind,
        target: Box<Expr>,
        /// Declared package name for typed `state Obj $var/@var/%var/(...)` (None for untyped/non-state).
        typed_pkg: Option<Box<str>>,
    },
    List(Vec<Expr>),
    ArrayRef(Vec<Expr>),
    HashRef(Vec<Expr>),
    AnonSub {
        proto: Option<String>,
        body: Vec<Stmt>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unary {
        op: UnOp,
        operand: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    TernaryChain {
        branches: Vec<(Expr, Expr, u32)>,
        else_expr: Box<Expr>,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
        is_hash: bool,
        is_arrow: bool,
    },
    Slice {
        target: Box<Expr>,
        indices: Box<Expr>,
        is_hash: bool,
        is_kv: bool,
    },
    Deref {
        sigil: VarSigil,
        operand: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        filehandle: Option<Box<Expr>>, // for `print $fh @args` / `say $fh @args`
    },
    MethodCall {
        invocant: Box<Expr>,
        method: MethodName,
        args: Vec<Expr>,
        super_call: bool,
    },
    DoBlock(Vec<Stmt>),
    DoFile(Box<Expr>),
    EvalBlock(Vec<Stmt>),
    EvalStr(Box<Expr>),
    EvalBytes(Box<Expr>),
    Match {
        target: Option<Box<Expr>>, // None => $_
        regex: Box<RegexLit>,
        negated: bool,
    },
    Subst {
        target: Option<Box<Expr>>,
        subst: Box<SubstLit>,
        negated: bool,
    },
    Translit {
        target: Option<Box<Expr>>,
        translit: Box<TranslitLit>,
        negated: bool,
    },
    Qr(Box<RegexLit>),
    Readline(Option<Box<Expr>>), // <>, <FH>, <$fh>
    GlobLit(String),             // <*.pl>
    Map {
        block_or_expr: BlockOrExpr,
        list: Vec<Expr>,
    },
    Grep {
        block_or_expr: BlockOrExpr,
        list: Vec<Expr>,
    },
    Sort {
        cmp: Option<SortCmp>,
        list: Vec<Expr>,
    },
    Return(Option<Box<Expr>>),
    GotoSub(Box<Expr>), // goto &sub / goto &$ref / goto &{expr}
    Last(Option<String>),
    Next(Option<String>),
    Redo(Option<String>),
    SpecialConst(SpecialConst),
    /// Standalone regex bound or default bare match `m//`
    Require(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum MethodName {
    Static(String),
    Dynamic(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum BlockOrExpr {
    Block(Vec<Stmt>),
    Expr(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum SortCmp {
    Block(Vec<Stmt>),
    Name(String),
    Var(String),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpecialConst {
    Line,
    File,
    Package,
    Sub,
    Class,
}

/// Exact live compile-time lexical pragma/hint state captured by `CompileTimeHost`
/// immediately after evaluating a `BEGIN`, `use`, `no`, or lexical scope transition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledHintState {
    pub hints_present: bool,
    pub hint_slot: u32,
    pub hint_bits: i64,
    pub warnings_mask: u32,
    pub uses_warnings: bool,
    pub deprecated_warn_off: bool,
    pub smartmatch_warn_off: bool,
    pub no_warn_declared_refs: bool,
    pub no_warn_refaliasing: bool,
    pub no_warn_illegalproto: bool,
    pub strict_flags: u8,
    pub strict_ever_enabled: u8,
    pub strict_explicit: u8,
    pub bytes_mode: bool,
    pub integer_mode: bool,
    pub utf8_mode: bool,
    pub utf8_from_hint_h: bool,
    pub re_eval_mode: bool,
    pub mro_c3: bool,
    pub feature_fc: bool,
    pub fc_overridden: bool,
    pub overridden_builtins: Vec<String>,
    pub feature_say: bool,
    pub feature_state: bool,
    pub feature_bitwise: bool,
    pub feature_unicode_strings: bool,
    pub feature_current_sub: bool,
    pub feature_evalbytes: bool,
    pub feature_try: bool,
    pub feature_signatures: bool,
    pub feature_declared_refs: bool,
    pub feature_refaliasing: bool,
    pub feature_postderef_qq: bool,
    pub added_sub_protos: Vec<(String, Option<String>)>,
    pub cleared_sub_protos: Vec<String>,
    pub removed_sub_protos: Vec<String>,
    pub added_imported_subs: Vec<String>,
    pub removed_imported_subs: Vec<String>,
    pub scoped_phase_lexicals: Vec<(VarSigil, String, String, u32, bool)>,
    pub preinstalled_end_ids: Vec<u32>,
    pub preinstalled_unitcheck_ids: Vec<u32>,
    pub preinstalled_check_ids: Vec<u32>,
    pub preinstalled_init_ids: Vec<u32>,
    pub from_my_lexsub: bool,
}

/// Post-evaluation snapshot returned by `CompileTimeHost` to `Parser` at statement
/// and block boundaries (`PT-01`, `SE-01`, `SE-03`).
#[derive(Clone, Debug, Default)]
pub struct CompileTimeSnapshot {
    pub state: CompiledHintState,
    /// Subs currently defined/imported in the active package (and qualified names):
    /// `(name, prototype, is_const_sub)`.
    pub added_subs: Vec<(String, Option<String>, bool)>,
    /// Subs removed/undefined from the active package since the prior snapshot.
    pub removed_subs: Vec<String>,
    /// True when any lexer-affecting flag or sub/constant prototype changed,
    /// requiring statement-boundary suffix splice-relexing.
    pub lexer_state_changed: bool,
    /// Replacement remaining source produced by `Filter::Util::Call`, if any.
    pub filtered_tail: Option<String>,
    /// True when a `BEGIN` block called `exit` and compilation must stop cleanly.
    pub exited: bool,
}

/// Safe callback boundary allowing `perlrs-frontend` (`#![forbid(unsafe_code)]`)
/// to execute `BEGIN`/`use`/`no` interleaved against the live `Vm` in `perlrs-vm`
/// without inverting the crate DAG (`SE-01`, `SE-03`).
pub trait CompileTimeHost {
    fn initial_snapshot(&mut self, current_pkg: &str) -> CompileTimeSnapshot;
    fn on_scope_push(&mut self);
    fn on_scope_pop(&mut self, current_pkg: &str) -> Result<CompileTimeSnapshot, String>;
    fn take_scope_phase_lexicals(&mut self, scope_id: u32) -> Vec<(VarSigil, String, String, u32, bool)>;
    fn on_package_change(
        &mut self,
        new_pkg: &str,
        version: Option<&str>,
    ) -> CompileTimeSnapshot;
    fn on_set_file(&mut self, file: &str);
    fn on_top_my_decls(&mut self, decls: &[(VarSigil, String)]);
    fn on_our_decls(&mut self, pkg: &str, decls: &[(u32, VarSigil, String)]);
    fn on_typed_my(&mut self, cls: &str, line: u32) -> Result<(), String>;
    fn on_sub_decl(
        &mut self,
        pkg: &str,
        name: &str,
        proto: Option<&str>,
        line: u32,
    ) -> Result<(), String>;
    fn on_sub_def(
        &mut self,
        pkg: &str,
        stmt: &Stmt,
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
    ) -> Result<Option<CompiledHintState>, String>;
    fn on_format_def(
        &mut self,
        _pkg: &str,
        _stmt: &Stmt,
        _in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
    ) -> Result<u64, String> {
        Ok(0)
    }
    fn on_end_block(
        &mut self,
        pkg: &str,
        body: &[Stmt],
        line: u32,
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
    ) -> Result<Option<CompiledHintState>, String>;
    fn resolve_const_sub_alias(&mut self, pkg: &str, name: &str) -> Option<String>;
    fn check_strict_stmts(
        &mut self,
        pkg: &str,
        stmts: &[Stmt],
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
    );
    fn check_strict_slice(
        &mut self,
        pkg: &str,
        stmts: &[Stmt],
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
    );
    fn on_begin_block(
        &mut self,
        pkg: &str,
        body: &[Stmt],
        line: u32,
        preceding_stmts: &[Stmt],
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
        remaining_source: &str,
    ) -> Result<CompileTimeSnapshot, String>;
    #[allow(clippy::too_many_arguments)]
    fn on_use_stmt(
        &mut self,
        pkg: &str,
        negated: bool,
        module: &str,
        version: Option<&str>,
        args: Option<&Expr>,
        line: u32,
        preceding_stmts: &[Stmt],
        in_scope_lexicals: &[(u32, u32, u32, VarSigil, String)],
        remaining_source: &str,
    ) -> Result<CompileTimeSnapshot, String>;
}
