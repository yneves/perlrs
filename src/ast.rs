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
    pub typed_state_pkgs: Vec<(u32, String, String)>,
    pub lex_warnings: Vec<(u32, String)>,
    pub has_format: bool,
    pub has_tie_or_overload: bool,
    pub needs_phase_lexical_scan: bool,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    pub kind: StmtKind,
    pub line: u32,
}

#[derive(Clone, Debug)]
pub enum StmtKind {
    Empty,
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

/// Stable key identifying the target of a declared-package typed `state Obj $var/@var/%var/(...)`.
pub fn typed_state_decl_key(target: &Expr) -> Option<String> {
    fn var_sigil_ch(s: VarSigil) -> char {
        match s {
            VarSigil::Scalar => '$',
            VarSigil::Array => '@',
            VarSigil::Hash => '%',
            VarSigil::Code => '&',
            VarSigil::Glob => '*',
        }
    }
    match &target.kind {
        ExprKind::Var { sigil, name } => Some(format!("{}{}", var_sigil_ch(*sigil), name)),
        ExprKind::List(items) => {
            let mut out = String::from("(");
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match &it.kind {
                    ExprKind::Var { sigil, name } => {
                        out.push(var_sigil_ch(*sigil));
                        out.push_str(name);
                    }
                    ExprKind::Undef => out.push_str("undef"),
                    _ => return None,
                }
            }
            out.push(')');
            Some(out)
        }
        _ => None,
    }
}
