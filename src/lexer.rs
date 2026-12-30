use crate::ast::CaseMode;

#[derive(Clone, Debug, PartialEq)]
pub struct RegexTok {
    pub pattern: String,
    pub interpolate: bool,
    pub flags: String,
    pub display_pattern: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SubstTok {
    pub pattern: String,
    pub pattern_interp: bool,
    pub replace: String,
    pub replace_interp: bool,
    pub flags: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TranslitTok {
    pub search: String,
    pub replace: String,
    pub flags: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    // Literals
    Int(i64),
    Float(f64),
    Str(String),
    VStr(String),
    InterpStr(Vec<RawInterpPart>),
    Qw(Vec<String>),
    Qx(Vec<RawInterpPart>),
    Regex(Box<RegexTok>),
    Qr(Box<RegexTok>),
    Subst(Box<SubstTok>),
    Translit(Box<TranslitTok>),
    Diamond(String), // "" for <>, "FH", "$fh", or glob pattern

    // Identifiers & Variables
    Ident(String),
    PackageVersion(String),
    VarScalar(String),
    VarArray(String),
    VarHash(String),
    VarCode(String),
    VarGlob(String),
    ArrayLastIdx(String), // $#arr
    FileTest(char),

    // Punctuation & Delimiters
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Semi,
    Comma,
    FatArrow, // =>
    Arrow,    // ->
    Colon,
    DoubleColon,
    Question,
    Dot,
    DotDot,
    DotDotDot,
    Backslash,
    Dollar,
    At,
    Percent,
    Amp,
    Star,

    // Operators
    Plus,
    Minus,
    Slash,
    PlusPlus,
    MinusMinus,
    StarStar,
    Tilde,
    TildeDot, // ~.
    Bang,
    Eq,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    Spaceship, // <=>
    MatchOp,    // =~
    NotMatch,   // !~
    SmartMatch, // ~~
    AndAnd,
    OrOr,
    SlashSlash, // //
    Shl,
    Shr,
    BitOr,
    BitXor,
    AmpDot,    // &.
    BitOrDot,  // |.
    BitXorDot, // ^.
    // Compound assign
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    StarStarEq,
    DotEq,
    XEq,
    AndAndEq,
    OrOrEq,
    SlashSlashEq,
    AmpEq,
    BitOrEq,
    BitXorEq,
    AmpDotEq,    // &.=
    BitOrDotEq,  // |.=
    BitXorDotEq, // ^.=
    ShlEq,
    ShrEq,

    LineFile(String),
    FormatDecl(Box<(String, String)>),
    ColonEq,
    LexError(String),
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RawInterpPart {
    Lit(String),
    VarScalar(String),
    VarArray(String),
    ExprCode(String), // e.g. `$a[0]`, `$h{k}`, `$r->[0]`
    CaseMode(CaseMode),
    CustomCharName(String), // \N{name} not in built-in Unicode table; resolve via $^H{charnames}
    Utf8Mark,               // string contained a \N{...} escape and carries the UTF-8 flag
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub line: u32,
}

struct PendingHeredoc {
    delimiter: String,
    interpolate: bool,
    indented: bool, // <<~
    is_qx: bool,    // <<`CMD`
    placeholder_idx: usize,
    start_line: u32,
}

pub struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: u32,
    pub expect_term: bool,
    pub data_section: Option<String>,
    pending_heredocs: Vec<PendingHeredoc>,
    collected_heredocs: Vec<TokenKind>,
    collected_heredoc_raw: Vec<(String, bool, u32)>,
    rx_heredoc_displays: Vec<(usize, String)>,
    next_heredoc_id: usize,
    tokens: Vec<Token>,
    /// Tracks whether the previous token was a word that accepts a bare quote/etc.
    prev_word: Option<String>,
    prev_was_indirect_var: bool,
    brace_is_stmt: Vec<bool>,
    lex_sub_scopes: Vec<Vec<String>>,
    declared_v_subs: Vec<String>,
    paren_is_cond: Vec<bool>,
    last_rparen_was_cond: bool,
    pending_line_file: Option<String>,
    pending_semi: bool,
    pending_tokens: Vec<Token>,
    utf8_mode: bool,
    utf8_from_hint_h: bool,
    begin_brace_start: Option<(usize, usize)>,
    begin_hex_overflow_line: Option<u32>,
    begin_charnames: BeginCharnamesState,
    begin_overload_const: Option<(OverloadConstKind, bool)>,
    last_multiline_str: Option<(char, u32, u32, String)>,
    const_subs: Vec<String>,
    in_use_constant_hash: usize,
    use_constant_hash_expect_key: bool,
    use_constant_hash_inner_depth: usize,
    declared_subs_lex: Vec<String>,
    declared_packages_lex: Vec<String>,
    current_package: String,
    pending_pkg_prev: Option<String>,
    pkg_scope_stack: Vec<String>,
    saw_feature_fc: bool,
    feature_say: bool,
    feature_state: bool,
    force_active_fc_mode: bool,
    feature_fc_scope_stack: Vec<bool>,
    in_use_feature: bool,
    in_no_feature: bool,
    no_feature_had_arg: bool,
    track_spans: bool,
    cur_tok_start: usize,
    token_spans: Vec<(usize, usize)>,
    exact_feature_mode: bool,
    char_offset: usize,
    skip_heredoc_ranges: Vec<(usize, usize)>,
    collected_heredoc_ranges: Vec<(usize, usize)>,
    pending_bareword_diags: Vec<String>,
    in_attr_list: bool,
    expect_attr_param_body: bool,
    signatures_mode: bool,
    proto_paren_depth: usize,
    pub warnings: Vec<(u32, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BeginCharnamesState {
    Default,
    Blocked,
    BlockedStr(String),
    BlockedNonCodeRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverloadConstKind {
    Integer,
    Float,
    Binary,
    Q,
    Qr,
}

impl Lexer {
    pub fn new(source: &str) -> Self {
        Self::new_with_utf8(source, false)
    }

    pub fn new_with_utf8(source: &str, utf8_mode: bool) -> Self {
        let mut s = source;
        // Strip UTF-8 BOM if present
        if let Some(stripped) = s.strip_prefix('\u{feff}') {
            s = stripped;
        }
        Self {
            chars: s.chars().collect(),
            pos: 0,
            line: 1,
            expect_term: true,
            data_section: None,
            pending_heredocs: Vec::new(),
            collected_heredocs: Vec::new(),
            collected_heredoc_raw: Vec::new(),
            rx_heredoc_displays: Vec::new(),
            next_heredoc_id: 0,
            tokens: Vec::new(),
            prev_word: None,
            prev_was_indirect_var: false,
            brace_is_stmt: Vec::new(),
            lex_sub_scopes: vec![Vec::new()],
            declared_v_subs: Vec::new(),
            paren_is_cond: Vec::new(),
            last_rparen_was_cond: false,
            pending_line_file: None,
            pending_semi: false,
            pending_tokens: Vec::new(),
            utf8_mode,
            utf8_from_hint_h: false,
            begin_brace_start: None,
            begin_hex_overflow_line: None,
            begin_charnames: BeginCharnamesState::Default,
            begin_overload_const: None,
            last_multiline_str: None,
            const_subs: Vec::new(),
            in_use_constant_hash: 0,
            use_constant_hash_expect_key: true,
            use_constant_hash_inner_depth: 0,
            declared_subs_lex: Vec::new(),
            declared_packages_lex: Vec::new(),
            current_package: "main".to_owned(),
            pending_pkg_prev: None,
            pkg_scope_stack: Vec::new(),
            saw_feature_fc: false,
            feature_say: false,
            feature_state: false,
            force_active_fc_mode: false,
            feature_fc_scope_stack: Vec::new(),
            in_use_feature: false,
            in_no_feature: false,
            no_feature_had_arg: false,
            track_spans: false,
            cur_tok_start: 0,
            token_spans: Vec::new(),
            exact_feature_mode: false,
            char_offset: 0,
            skip_heredoc_ranges: Vec::new(),
            collected_heredoc_ranges: Vec::new(),
            pending_bareword_diags: Vec::new(),
            in_attr_list: false,
            expect_attr_param_body: false,
            signatures_mode: false,
            proto_paren_depth: 0,
            warnings: Vec::new(),
        }
    }

    #[inline]
    fn is_ident_start(&self, c: char) -> bool {
        c.is_ascii_alphabetic()
            || c == '_'
            || (!c.is_ascii() && (self.utf8_mode || (c as u32) > 0xFF) && is_unicode_xid_start(c))
    }

    #[inline]
    fn is_ident_cont(&self, c: char) -> bool {
        c.is_ascii_alphanumeric()
            || c == '_'
            || (!c.is_ascii() && (self.utf8_mode || (c as u32) > 0xFF) && is_unicode_xid_cont(c))
    }

    #[inline]
    fn prev_allows_unexpect_sigil(&self, had_ws: bool, was_indirect_var: bool) -> bool {
        had_ws
            && (was_indirect_var
                || matches!(
                    self.tokens.last().map(|t| &t.kind),
                    Some(TokenKind::Ident(w))
                        if !matches!(
                            w.as_str(),
                            "time"
                                | "wantarray"
                                | "fork"
                                | "wait"
                                | "getppid"
                                | "times"
                                | "__LINE__"
                                | "__FILE__"
                                | "__PACKAGE__"
                        ) && (!self.exact_feature_mode
                            || (self.declared_subs_lex.iter().any(|s| s == w)
                                && !self.const_subs.iter().any(|s| s == w))
                            || (self.tokens.len() >= 2
                                && !self.const_subs.iter().any(|s| s == w)
                                && matches!(
                                    &self.tokens[self.tokens.len() - 2].kind,
                                    TokenKind::Ident(p)
                                        if matches!(
                                            p.as_str(),
                                            "print" | "printf" | "CORE::say" | "exec" | "system"
                                        ) || (p == "say" && self.feature_say)
                                )))
                ))
    }

    #[cold]
    #[inline(never)]
    fn skip_nul_before_ident(&mut self) {
        if self.peek() == Some('\0')
            && self
                .peek_at(1)
                .is_some_and(|c| self.is_ident_start(c) || c == ':')
        {
            self.bump();
        }
    }

    #[inline]
    fn is_lex_sub(&self, w: &str) -> bool {
        self.lex_sub_scopes
            .iter()
            .any(|scope| scope.iter().any(|n| n == w))
    }

    pub fn enable_spans(&mut self) {
        self.track_spans = true;
    }

    pub fn set_saw_feature_fc(&mut self, v: bool) {
        self.saw_feature_fc = v;
    }

    pub fn set_force_active_fc_mode(&mut self, v: bool) {
        self.force_active_fc_mode = v;
    }

    pub fn is_valid_x_repeat_suffix(rest: &str) -> bool {
        Self::is_valid_x_repeat_suffix_with_chars(rest, &[])
    }

    fn is_valid_x_repeat_suffix_with_chars(rest: &str, after_chars: &[char]) -> bool {
        let bytes = rest.as_bytes();
        if bytes.is_empty() || !bytes[0].is_ascii_digit() {
            return false;
        }
        let check_exp = |tail: &str, allow_leading_underscore: bool| -> bool {
            let tb = tail.as_bytes();
            if tb.is_empty() {
                if !matches!(after_chars.first(), Some('+' | '-')) {
                    return false;
                }
                let mut k = 1usize;
                if allow_leading_underscore {
                    while after_chars.get(k) == Some(&'_') {
                        k += 1;
                    }
                }
                return after_chars.get(k).is_some_and(|c| c.is_ascii_digit());
            }
            if !allow_leading_underscore && tb[0] == b'_' {
                return false;
            }
            let mut i = 0usize;
            let mut has_exp = false;
            while i < tb.len() && (tb[i].is_ascii_digit() || tb[i] == b'_') {
                if tb[i].is_ascii_digit() {
                    has_exp = true;
                }
                i += 1;
            }
            if !has_exp {
                return false;
            }
            if i == tb.len() {
                return true;
            }
            if tb[i] == b'x' {
                return Self::is_valid_x_repeat_suffix_with_chars(&tail[i + 1..], after_chars);
            }
            false
        };
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            let hb = hex.as_bytes();
            let mut i = 0usize;
            let mut has_digit = false;
            while i < hb.len() && (hb[i].is_ascii_hexdigit() || hb[i] == b'_') {
                if hb[i].is_ascii_hexdigit() {
                    has_digit = true;
                }
                i += 1;
            }
            if !has_digit {
                return false;
            }
            if i == hb.len() {
                return true;
            }
            if hb[i] == b'x' {
                return Self::is_valid_x_repeat_suffix_with_chars(&hex[i + 1..], after_chars);
            }
            return matches!(hb[i], b'p' | b'P') && check_exp(&hex[i + 1..], false);
        }
        if let Some(bin) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
            let bb = bin.as_bytes();
            let mut i = 0usize;
            let mut has_digit = false;
            while i < bb.len() && (bb[i] == b'0' || bb[i] == b'1' || bb[i] == b'_') {
                if bb[i] == b'0' || bb[i] == b'1' {
                    has_digit = true;
                }
                i += 1;
            }
            if !has_digit {
                return false;
            }
            if i == bb.len() {
                return true;
            }
            if bb[i] == b'x' {
                return Self::is_valid_x_repeat_suffix_with_chars(&bin[i + 1..], after_chars);
            }
            return matches!(bb[i], b'p' | b'P') && check_exp(&bin[i + 1..], false);
        }
        if let Some(oct) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
            let ob = oct.as_bytes();
            let mut i = 0usize;
            let mut has_digit = false;
            while i < ob.len() && ((b'0'..=b'7').contains(&ob[i]) || ob[i] == b'_') {
                if (b'0'..=b'7').contains(&ob[i]) {
                    has_digit = true;
                }
                i += 1;
            }
            if !has_digit {
                return false;
            }
            if i == ob.len() {
                return true;
            }
            if ob[i] == b'x' {
                return Self::is_valid_x_repeat_suffix_with_chars(&oct[i + 1..], after_chars);
            }
            return false;
        }
        if bytes[0] == b'0'
            && bytes.len() >= 2
            && (bytes[1].is_ascii_digit() || bytes[1] == b'_')
        {
            let mut i = 1usize;
            while i < bytes.len() && ((b'0'..=b'7').contains(&bytes[i]) || bytes[i] == b'_') {
                i += 1;
            }
            if i == bytes.len() {
                return true;
            }
            if bytes[i] == b'x' {
                return Self::is_valid_x_repeat_suffix_with_chars(&rest[i + 1..], after_chars);
            }
            return false;
        }
        let mut i = 0usize;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
        if i == bytes.len() {
            return true;
        }
        if bytes[i] == b'x' {
            return Self::is_valid_x_repeat_suffix_with_chars(&rest[i + 1..], after_chars);
        }
        matches!(bytes[i], b'e' | b'E') && check_exp(&rest[i + 1..], true)
    }

    pub fn seed_known_subs(
        &mut self,
        declared: &std::collections::HashSet<String>,
        protos: &std::collections::HashMap<String, String>,
        current_pkg: &str,
    ) {
        self.current_package = current_pkg.to_owned();
        for sub in declared {
            let short = if let Some(s) = sub.strip_prefix("main::") {
                if current_pkg == "main" {
                    s
                } else {
                    sub.as_str()
                }
            } else if current_pkg != "main" {
                let prefix = format!("{}::", current_pkg);
                sub.strip_prefix(&prefix).unwrap_or(sub.as_str())
            } else {
                sub.as_str()
            };
            if !self.declared_subs_lex.iter().any(|s| s == short) {
                self.declared_subs_lex.push(short.to_owned());
            }
            if protos.get(sub).map(String::as_str) == Some("")
                && !self.const_subs.iter().any(|s| s == short)
            {
                self.const_subs.push(short.to_owned());
            }
        }
    }

    pub fn set_const_subs(
        &mut self,
        consts: &std::collections::HashSet<String>,
        current_pkg: &str,
    ) {
        for sub in consts {
            let short = if let Some(s) = sub.strip_prefix("main::") {
                if current_pkg == "main" {
                    s
                } else {
                    sub.as_str()
                }
            } else if current_pkg != "main" {
                let prefix = format!("{}::", current_pkg);
                sub.strip_prefix(&prefix).unwrap_or(sub.as_str())
            } else {
                sub.as_str()
            };
            if !self.const_subs.iter().any(|s| s == short) {
                self.const_subs.push(short.to_owned());
            }
            if !self.declared_subs_lex.iter().any(|s| s == short) {
                self.declared_subs_lex.push(short.to_owned());
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn tokenize_suffix_with_state(
        suffix_src: &str,
        char_offset: usize,
        start_line: u32,
        utf8_mode: bool,
        utf8_from_hint_h: bool,
        feature_fc: bool,
        feature_say: bool,
        feature_state: bool,
        signatures_mode: bool,
        current_pkg: &str,
        declared: &std::collections::HashSet<String>,
        protos: &std::collections::HashMap<String, String>,
        consts: &std::collections::HashSet<String>,
        declared_packages: &std::collections::HashSet<String>,
        next_heredoc_id: usize,
        skip_heredoc_ranges: &[(usize, usize)],
        expect_term: bool,
    ) -> Result<
        (
            Vec<Token>,
            Option<String>,
            Vec<(u32, String)>,
            Vec<(usize, usize)>,
            Vec<(usize, usize)>,
            usize,
        ),
        String,
    > {
        let mut lex = Self::new_with_utf8(suffix_src, utf8_mode);
        lex.exact_feature_mode = true;
        lex.utf8_from_hint_h = utf8_from_hint_h;
        lex.saw_feature_fc = feature_fc;
        lex.feature_say = feature_say;
        lex.feature_state = feature_state;
        lex.force_active_fc_mode = feature_fc;
        lex.signatures_mode = signatures_mode;
        lex.line = start_line;
        lex.char_offset = char_offset;
        lex.expect_term = expect_term;
        lex.track_spans = true;
        lex.next_heredoc_id = next_heredoc_id;
        lex.declared_packages_lex = declared_packages.iter().cloned().collect();
        lex.skip_heredoc_ranges = skip_heredoc_ranges
            .iter()
            .copied()
            .filter(|&(_, he)| he > char_offset)
            .collect();
        lex.seed_known_subs(declared, protos, current_pkg);
        lex.set_const_subs(consts, current_pkg);
        lex.tokenize_all_with_warnings_spans_and_heredocs()
    }

    pub fn tokenize_all(self) -> Result<(Vec<Token>, Option<String>), String> {
        let (toks, data, _) = self.tokenize_all_with_warnings()?;
        Ok((toks, data))
    }

    pub fn tokenize_all_with_warnings(
        self,
    ) -> Result<(Vec<Token>, Option<String>, Vec<(u32, String)>), String> {
        let (toks, data, warnings, _) = self.tokenize_all_with_warnings_and_spans()?;
        Ok((toks, data, warnings))
    }

    pub fn tokenize_all_with_warnings_and_spans(
        self,
    ) -> Result<(Vec<Token>, Option<String>, Vec<(u32, String)>, Vec<(usize, usize)>), String> {
        let (toks, data, warnings, spans, _, _) =
            self.tokenize_all_with_warnings_spans_and_heredocs()?;
        Ok((toks, data, warnings, spans))
    }

    #[allow(clippy::type_complexity)]
    pub fn tokenize_all_with_warnings_spans_and_heredocs(
        mut self,
    ) -> Result<
        (
            Vec<Token>,
            Option<String>,
            Vec<(u32, String)>,
            Vec<(usize, usize)>,
            Vec<(usize, usize)>,
            usize,
        ),
        String,
    > {
        loop {
            let tok = match self.next_token() {
                Ok(t) => t,
                Err(e) if self.exact_feature_mode && !self.tokens.is_empty() => {
                    let err_line = self.line;
                    if self.track_spans {
                        self.token_spans.push((
                            self.cur_tok_start + self.char_offset,
                            self.pos + self.char_offset,
                        ));
                    }
                    self.tokens.push(Token {
                        kind: TokenKind::LexError(e),
                        line: err_line,
                    });
                    if self.track_spans {
                        self.token_spans.push((
                            self.pos + self.char_offset,
                            self.pos + self.char_offset,
                        ));
                    }
                    self.tokens.push(Token {
                        kind: TokenKind::Eof,
                        line: err_line,
                    });
                    break;
                }
                Err(e) => return Err(e),
            };
            if self.track_spans {
                self.token_spans.push((
                    self.cur_tok_start + self.char_offset,
                    self.pos + self.char_offset,
                ));
            }
            let is_eof = tok.kind == TokenKind::Eof;
            if is_eof && !self.pending_heredocs.is_empty() {
                self.collect_heredocs()?;
            }
            {
                let n = self.tokens.len();
                match &tok.kind {
                    TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace => {
                        if !self.exact_feature_mode {
                            if self.in_no_feature && !self.no_feature_had_arg {
                                self.saw_feature_fc = false;
                            }
                            self.in_use_feature = false;
                            self.in_no_feature = false;
                            self.no_feature_had_arg = false;
                        }
                        if tok.kind == TokenKind::LBrace {
                            if !self.exact_feature_mode {
                                self.feature_fc_scope_stack.push(self.saw_feature_fc);
                            }
                            let saved_pkg = self
                                .pending_pkg_prev
                                .take()
                                .unwrap_or_else(|| self.current_package.clone());
                            self.pkg_scope_stack.push(saved_pkg);
                        } else if tok.kind == TokenKind::RBrace {
                            self.pending_pkg_prev = None;
                            if !self.exact_feature_mode {
                                if let Some(prev) = self.feature_fc_scope_stack.pop() {
                                    self.saw_feature_fc = prev;
                                }
                            }
                            if let Some(prev_pkg) = self.pkg_scope_stack.pop() {
                                self.current_package = prev_pkg;
                            }
                        } else {
                            self.pending_pkg_prev = None;
                        }
                    }
                    _ => {}
                }
                if n >= 1
                    && matches!(&self.tokens[n - 1].kind, TokenKind::Ident(w) if w == "package")
                    && (n == 1
                        || matches!(
                            self.tokens[n - 2].kind,
                            TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace
                        ))
                {
                    if let TokenKind::Ident(pkg_name) = &tok.kind {
                        self.pending_pkg_prev = Some(self.current_package.clone());
                        self.current_package = pkg_name.clone();
                    }
                }
                if !self.exact_feature_mode {
                    let enables_fc_name = |name: &str| -> bool {
                    matches!(
                        name,
                        "fc" | ":all"
                            | ":5.16"
                            | ":5.18"
                            | ":5.20"
                            | ":5.22"
                            | ":5.24"
                            | ":5.26"
                            | ":5.28"
                            | ":5.30"
                            | ":5.32"
                            | ":5.34"
                            | ":5.36"
                            | ":5.38"
                            | ":5.40"
                    )
                };
                if self.in_use_feature {
                    match &tok.kind {
                        TokenKind::Str(s) | TokenKind::Ident(s) if enables_fc_name(s) => {
                            self.saw_feature_fc = true;
                        }
                        TokenKind::Qw(words) if words.iter().any(|w| enables_fc_name(w)) => {
                            self.saw_feature_fc = true;
                        }
                        _ => {}
                    }
                } else if self.in_no_feature {
                    match &tok.kind {
                        TokenKind::Str(s) | TokenKind::Ident(s) => {
                            self.no_feature_had_arg = true;
                            if enables_fc_name(s) {
                                self.saw_feature_fc = false;
                            }
                        }
                        TokenKind::Qw(words) => {
                            self.no_feature_had_arg = true;
                            if words.iter().any(|w| enables_fc_name(w)) {
                                self.saw_feature_fc = false;
                            }
                        }
                        _ => {}
                    }
                }
                fn extract_const_key(kind: &TokenKind) -> Option<&str> {
                    match kind {
                        TokenKind::Ident(s) | TokenKind::Str(s) => Some(s.as_str()),
                        TokenKind::InterpStr(parts) if parts.len() == 1 => match &parts[0] {
                            RawInterpPart::Lit(s) => Some(s.as_str()),
                            _ => None,
                        },
                        _ => None,
                    }
                }
                if self.in_use_constant_hash > 0 {
                    match &tok.kind {
                        TokenKind::LBrace => {
                            self.in_use_constant_hash += 1;
                        }
                        TokenKind::RBrace => {
                            self.in_use_constant_hash -= 1;
                            if self.in_use_constant_hash == 0 {
                                self.use_constant_hash_expect_key = true;
                                self.use_constant_hash_inner_depth = 0;
                            }
                        }
                        TokenKind::LParen | TokenKind::LBracket
                            if self.in_use_constant_hash == 1 =>
                        {
                            self.use_constant_hash_inner_depth += 1;
                        }
                        TokenKind::RParen | TokenKind::RBracket
                            if self.in_use_constant_hash == 1
                                && self.use_constant_hash_inner_depth > 0 =>
                        {
                            self.use_constant_hash_inner_depth -= 1;
                        }
                        TokenKind::Qw(ref words)
                            if self.in_use_constant_hash == 1
                                && self.use_constant_hash_inner_depth == 0 =>
                        {
                            for w in words {
                                if self.use_constant_hash_expect_key
                                    && !self.const_subs.iter().any(|s| s == w)
                                {
                                    self.const_subs.push(w.clone());
                                }
                                self.use_constant_hash_expect_key =
                                    !self.use_constant_hash_expect_key;
                            }
                        }
                        TokenKind::FatArrow | TokenKind::Comma
                            if self.in_use_constant_hash == 1
                                && self.use_constant_hash_inner_depth == 0 =>
                        {
                            if self.use_constant_hash_expect_key {
                                if n >= 1 {
                                    if let Some(cname) = extract_const_key(&self.tokens[n - 1].kind)
                                    {
                                        if !self.const_subs.iter().any(|s| s == cname) {
                                            self.const_subs.push(cname.to_owned());
                                        }
                                    }
                                }
                                self.use_constant_hash_expect_key = false;
                            } else {
                                self.use_constant_hash_expect_key = true;
                            }
                        }
                        _ => {}
                    }
                } else {
                    let is_use_version_tok = |k: &TokenKind| -> bool {
                        matches!(k, TokenKind::Float(_) | TokenKind::Int(_) | TokenKind::VStr(_))
                            || matches!(
                                k,
                                TokenKind::Ident(w)
                                    if w.starts_with('v')
                                        && w.len() >= 2
                                        && w.as_bytes()[1].is_ascii_digit()
                            )
                    };
                    // Match `use constant [ver] [(] [+] ({...} | cname)`.
                    let mut cidx = n;
                    let mut saw_plus = false;
                    let mut saw_lparen = false;
                    if cidx >= 1 && matches!(self.tokens[cidx - 1].kind, TokenKind::Plus) {
                        saw_plus = true;
                        cidx -= 1;
                    }
                    if cidx >= 1 && matches!(self.tokens[cidx - 1].kind, TokenKind::LParen) {
                        saw_lparen = true;
                        cidx -= 1;
                    }
                    if cidx >= 1 && matches!(self.tokens[cidx - 1].kind, TokenKind::Plus) {
                        saw_plus = true;
                        cidx -= 1;
                    }
                    if cidx >= 3
                        && is_use_version_tok(&self.tokens[cidx - 1].kind)
                        && matches!(&self.tokens[cidx - 2].kind, TokenKind::Ident(w) if w == "constant")
                        && matches!(&self.tokens[cidx - 3].kind, TokenKind::Ident(w) if w == "use")
                    {
                        cidx -= 1;
                    }
                    if cidx >= 2
                        && matches!(&self.tokens[cidx - 1].kind, TokenKind::Ident(w) if w == "constant")
                        && matches!(&self.tokens[cidx - 2].kind, TokenKind::Ident(w) if w == "use")
                    {
                        if matches!(tok.kind, TokenKind::LBrace) {
                            self.in_use_constant_hash = 1;
                            self.use_constant_hash_expect_key = true;
                            self.use_constant_hash_inner_depth = 0;
                        } else if let TokenKind::Qw(ref words) = tok.kind {
                            if let Some(cname) = words.first() {
                                if !self.const_subs.iter().any(|s| s == cname) {
                                    self.const_subs.push(cname.clone());
                                }
                            }
                        } else if !saw_plus {
                            if !saw_lparen || !is_use_version_tok(&tok.kind) {
                                if let Some(cname) = extract_const_key(&tok.kind) {
                                    if !is_use_version_tok(&tok.kind)
                                        && !self.const_subs.iter().any(|s| s == cname)
                                    {
                                        self.const_subs.push(cname.to_owned());
                                    }
                                }
                            }
                        }
                    }
                }
                if n >= 1
                    && matches!(&self.tokens[n - 1].kind, TokenKind::Ident(w) if w == "use")
                {
                    match &tok.kind {
                        TokenKind::Ident(w)
                            if matches!(w.as_str(), "feature" | "experimental") =>
                        {
                            self.in_use_feature = true;
                            self.in_no_feature = false;
                        }
                        TokenKind::Ident(w)
                            if w.starts_with('v')
                                && w[1..].parse::<u32>().is_ok_and(|maj| maj > 5) =>
                        {
                            self.saw_feature_fc = true;
                        }
                        TokenKind::Float(f) if *f >= 5.016 => {
                            self.saw_feature_fc = true;
                        }
                        TokenKind::Float(f) if *f >= 5.0 && *f < 5.016 => {
                            self.saw_feature_fc = false;
                        }
                        TokenKind::VStr(vs) => {
                            let mut it = vs.chars();
                            let maj = it.next().map(|c| c as u32).unwrap_or(0);
                            let min = it.next().map(|c| c as u32).unwrap_or(0);
                            if maj > 5 || (maj == 5 && min >= 16) {
                                self.saw_feature_fc = true;
                            } else if maj == 5 && min < 16 {
                                self.saw_feature_fc = false;
                            }
                        }
                        _ => {}
                    }
                } else if n >= 1
                    && matches!(&self.tokens[n - 1].kind, TokenKind::Ident(w) if w == "no")
                {
                    if matches!(
                        &tok.kind,
                        TokenKind::Ident(w) if matches!(w.as_str(), "feature" | "experimental")
                    ) {
                        self.in_no_feature = true;
                        self.no_feature_had_arg = false;
                        self.in_use_feature = false;
                    }
                } else if n >= 3
                    && matches!(&self.tokens[n - 3].kind, TokenKind::Ident(w) if w == "use")
                    && matches!(&self.tokens[n - 2].kind, TokenKind::Ident(w) if w == "v5")
                    && matches!(self.tokens[n - 1].kind, TokenKind::Dot)
                {
                    match &tok.kind {
                        TokenKind::Int(m) => self.saw_feature_fc = *m >= 16,
                        TokenKind::Float(f) => self.saw_feature_fc = *f >= 16.0,
                        _ => {}
                    }
                }
                }
            }
            self.tokens.push(tok);
            if is_eof {
                break;
            }
        }
        if !self.pending_bareword_diags.is_empty() {
            return Err(format!(
                "{}\nExecution of - aborted due to compilation errors.",
                self.pending_bareword_diags.join("\n")
            ));
        }
        // Patch heredoc placeholders back into tokens (including s///e replacements and InterpStr)
        if !self.collected_heredocs.is_empty() {
            self.patch_collected_heredocs_cold();
        }
        Ok((
            self.tokens,
            self.data_section,
            self.warnings,
            self.token_spans,
            self.collected_heredoc_ranges,
            self.next_heredoc_id,
        ))
    }

    #[cold]
    #[inline(never)]
    fn patch_collected_heredocs_cold(&mut self) {
        let raw_hd = &self.collected_heredoc_raw;
        let patch_str_placeholders = |s: &mut String, outer_line: u32, in_regex_pat: bool| {
            if !s.contains("\x00HEREDOC:") {
                return;
            }
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(p) = rest.find("\x00HEREDOC:") {
                out.push_str(&rest[..p]);
                let after = &rest[p + 9..];
                let dlen = after.bytes().take_while(|b| b.is_ascii_digit()).count();
                if dlen > 0 {
                    if let Ok(idx) = after[..dlen].parse::<usize>() {
                        if let Some((body, interp, body_line)) = raw_hd.get(idx) {
                            let inside_dq = {
                                let scan = if in_regex_pat {
                                    let last_code = out
                                        .rfind("(??{")
                                        .map(|k| k + 4)
                                        .into_iter()
                                        .chain(out.rfind("(?{").map(|k| k + 3))
                                        .max();
                                    match last_code {
                                        Some(start) => &out[start..],
                                        None => "",
                                    }
                                } else {
                                    out.as_str()
                                };
                                let mut q_open = false;
                                let mut esc = false;
                                for c in scan.chars() {
                                    if esc {
                                        esc = false;
                                        continue;
                                    }
                                    if c == '\\' {
                                        esc = true;
                                    } else if c == '"' {
                                        q_open = !q_open;
                                    }
                                }
                                q_open
                            };
                            if inside_dq {
                                out.push_str("qq{");
                                for ch in body.chars() {
                                    match ch {
                                        '\\' => out.push_str("\\\\"),
                                        '{' => out.push_str("\\{"),
                                        '}' => out.push_str("\\}"),
                                        '"' => out.push_str("\\x22"),
                                        '$' if !*interp => out.push_str("\\$"),
                                        '@' if !*interp => out.push_str("\\@"),
                                        _ => out.push(ch),
                                    }
                                }
                                out.push('}');
                            } else {
                                let lit = escape_perl_heredoc_lit(body, *interp);
                                if *interp && (body.contains("${") || body.contains("@{")) {
                                    let rel_line = body_line
                                        .saturating_sub(outer_line)
                                        .saturating_add(1);
                                    out.push_str(&format!("(\n#line {}\n{})", rel_line, lit));
                                } else {
                                    out.push_str(&lit);
                                }
                            }
                            rest = &after[dlen..];
                            continue;
                        }
                    }
                }
                out.push_str("\x00HEREDOC:");
                rest = after;
            }
            out.push_str(rest);
            *s = out;
        };
        for tok in &mut self.tokens {
            let tok_line = tok.line;
            match &mut tok.kind {
                TokenKind::Str(ref s) => {
                    if let Some(rest) = s.strip_prefix("\x00HEREDOC:") {
                        if let Ok(idx) = rest.parse::<usize>() {
                            if let Some(hd) = self.collected_heredocs.get(idx) {
                                tok.kind = hd.clone();
                                if matches!(tok.kind, TokenKind::InterpStr(_) | TokenKind::Qx(_)) {
                                    if let Some(&(_, _, body_line)) = raw_hd.get(idx) {
                                        tok.line = body_line;
                                    }
                                }
                            }
                        }
                    }
                }
                TokenKind::Regex(rx) => {
                    patch_str_placeholders(&mut rx.pattern, tok_line, true);
                }
                TokenKind::Qr(rx) => {
                    if rx.pattern.contains("\x00HEREDOC:") && !self.rx_heredoc_displays.is_empty() {
                        rx.display_pattern = Some(replace_heredoc_displays_cold(
                            &rx.pattern,
                            &self.rx_heredoc_displays,
                        ));
                    }
                    patch_str_placeholders(&mut rx.pattern, tok_line, true);
                }
                TokenKind::Subst(st) => {
                    patch_str_placeholders(&mut st.pattern, tok_line, true);
                    patch_str_placeholders(&mut st.replace, 1, false);
                }
                TokenKind::InterpStr(parts) | TokenKind::Qx(parts) => {
                    for p in parts.iter_mut() {
                        match p {
                            RawInterpPart::Lit(s) | RawInterpPart::ExprCode(s) => {
                                patch_str_placeholders(s, tok_line, false);
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    #[inline]
    fn bump(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            // Skip whitespace
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    self.bump();
                    // Collect any pending heredocs right after newline
                    if !self.pending_heredocs.is_empty() {
                        self.collect_heredocs()?;
                    }
                    // Skip heredoc bodies already consumed before a splice-relex boundary
                    if !self.skip_heredoc_ranges.is_empty() {
                        while let Some(&(_, he)) = self.skip_heredoc_ranges.iter().find(|&&(hs, he)| {
                            let abs = self.pos + self.char_offset;
                            abs >= hs && abs < he
                        }) {
                            while self.pos + self.char_offset < he {
                                if self.bump().is_none() {
                                    break;
                                }
                            }
                        }
                    }
                    // Skip POD directives at column 0
                    if self.peek() == Some('=') {
                        self.skip_pod_if_at_bol();
                    }
                } else if ch.is_ascii_whitespace() {
                    self.bump();
                } else if ch == '\0'
                    && !matches!(
                        self.tokens.last().map(|t| &t.kind),
                        Some(
                            TokenKind::Dollar
                                | TokenKind::At
                                | TokenKind::Percent
                                | TokenKind::Amp
                                | TokenKind::Star
                        )
                    )
                {
                    self.bump();
                } else {
                    break;
                }
            }
            // Check POD at start of file or beginning of line
            if self.peek() == Some('=')
                && (self.pos == 0 || self.chars.get(self.pos - 1) == Some(&'\n'))
            {
                if self.skip_pod_if_at_bol() {
                    continue;
                }
            }
            // Skip `#` comment to end of line (and handle `# line N "file"` directives at BOL)
            if self.peek() == Some('#') {
                let at_bol = self.pos == 0 || self.chars.get(self.pos - 1) == Some(&'\n');
                let mut comment = String::new();
                while let Some(ch) = self.peek() {
                    if ch == '\n' {
                        break;
                    }
                    comment.push(ch);
                    self.bump();
                }
                if at_bol && comment.contains("line") {
                    if let Some((new_line, opt_file)) = parse_line_directive(&comment) {
                        self.line = new_line.saturating_sub(1);
                        if let Some(f) = opt_file {
                            self.pending_line_file = Some(f);
                        }
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn skip_pod_if_at_bol(&mut self) -> bool {
        if self.peek() == Some('=') {
            if let Some(next) = self.peek_at(1) {
                if next.is_ascii_alphabetic() {
                    // Check if at beginning of line
                    let at_bol = self.pos == 0 || self.chars.get(self.pos - 1) == Some(&'\n');
                    if at_bol {
                        while let Some(ch) = self.peek() {
                            if ch == '='
                                && (self.pos == 0
                                    || self.chars.get(self.pos - 1) == Some(&'\n'))
                            {
                                let word = self.peek_word_from(self.pos + 1);
                                if word == "cut" {
                                    while let Some(c) = self.bump() {
                                        if c == '\n' {
                                            break;
                                        }
                                    }
                                    break;
                                }
                            }
                            self.bump();
                        }
                        return true;
                    }
                }
            }
        }
        false
    }

    fn peek_word_from(&self, start: usize) -> String {
        let mut s = String::new();
        let mut i = start;
        while let Some(&ch) = self.chars.get(i) {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                s.push(ch);
                i += 1;
            } else {
                break;
            }
        }
        s
    }

    #[inline(never)]
    fn collect_heredocs(&mut self) -> Result<(), String> {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
            let hd_range_start = self.pos + self.char_offset;
            let body_start_line = self.line;
            let mut body = String::new();
            let mut delim_indent = String::new();
            let mut found_delim = false;
            let mut interp_code_depth: usize = 0;
            loop {
                if self.pos >= self.chars.len() {
                    break;
                }
                let line_start = self.pos;
                let mut line_str = String::new();
                while let Some(ch) = self.bump() {
                    line_str.push(ch);
                    if ch == '\n' {
                        break;
                    }
                }
                if line_str.ends_with("\r\n") {
                    line_str.pop();
                    line_str.pop();
                    line_str.push('\n');
                }
                let trimmed = line_str.trim_end_matches(&['\r', '\n'][..]);
                if hd.indented {
                    if let Some(ws) = trimmed.strip_suffix(&hd.delimiter) {
                        if ws.bytes().all(|b| b == b' ' || b == b'\t') {
                            delim_indent = ws.to_owned();
                            found_delim = true;
                            break;
                        }
                    }
                } else if trimmed == hd.delimiter {
                    found_delim = true;
                    break;
                }
                if line_start == self.pos {
                    break;
                }
                if hd.interpolate {
                    if interp_code_depth > 0 {
                        if let Some((new_line, opt_file)) = parse_line_directive(trimmed) {
                            self.line = new_line;
                            if let Some(f) = opt_file {
                                self.pending_line_file = Some(f);
                            }
                        }
                    }
                    let mut prev_c = '\0';
                    let mut esc = false;
                    for c in trimmed.chars() {
                        if esc {
                            esc = false;
                            prev_c = '\0';
                            continue;
                        }
                        if c == '\\' {
                            esc = true;
                            prev_c = '\0';
                            continue;
                        }
                        if c == '{' && (interp_code_depth > 0 || prev_c == '$' || prev_c == '@') {
                            interp_code_depth += 1;
                        } else if c == '}' && interp_code_depth > 0 {
                            interp_code_depth -= 1;
                        }
                        prev_c = c;
                    }
                }
                // Handle single-line nested `@{[ <<E2 ]}` inside interpolating heredoc bodies
                if hd.interpolate && line_str.contains("@{[") && line_str.contains("<<") {
                    let resolved = self.resolve_inline_heredoc_in_line(&line_str);
                    body.push_str(&resolved);
                } else {
                    body.push_str(&line_str);
                }
            }
            let hd_range_end = self.pos + self.char_offset;
            if hd_range_end > hd_range_start {
                self.collected_heredoc_ranges.push((hd_range_start, hd_range_end));
            }
            if !found_delim {
                // Blank-line terminator (`<<""` / `<<''`) accepts EOF immediately following a newline
                if !hd.indented && hd.delimiter.is_empty() && body.ends_with('\n') {
                    found_delim = true;
                } else {
                    return Err(format!(
                        "Can't find string terminator \"{}\" anywhere before EOF at - line {}.\n",
                        hd.delimiter, hd.start_line
                    ));
                }
            }
            if hd.indented && found_delim && !delim_indent.is_empty() {
                let mut stripped = String::with_capacity(body.len());
                let mut line_idx = 0usize;
                for l in body.split_inclusive('\n') {
                    line_idx += 1;
                    let no_eol = l.trim_end_matches(&['\r', '\n'][..]);
                    if no_eol.is_empty() {
                        stripped.push_str(l);
                    } else if let Some(rest) = l.strip_prefix(&delim_indent) {
                        stripped.push_str(rest);
                    } else {
                        return Err(format!(
                            "Indentation on line {} of here-doc doesn't match delimiter at - line {}.\n",
                            line_idx, hd.start_line
                        ));
                    }
                }
                body = stripped;
            }
            if hd.placeholder_idx == usize::MAX {
                continue;
            }
            if hd.interpolate && has_final_unescaped_dollar(&body) {
                return Err(format!(
                    "Final $ should be \\$ or $name at - line {}.\n",
                    hd.start_line
                ));
            }
            let tok_kind = if hd.is_qx {
                let parts = tokenize_interp_str(&body);
                TokenKind::Qx(parts)
            } else if hd.interpolate {
                let parts = tokenize_interp_str(&body);
                TokenKind::InterpStr(parts)
            } else {
                TokenKind::Str(body.clone())
            };
            while self.collected_heredocs.len() <= hd.placeholder_idx {
                self.collected_heredocs.push(TokenKind::Str(String::new()));
                self.collected_heredoc_raw.push((String::new(), false, 1));
            }
            self.set_collected_heredoc(
                hd.placeholder_idx,
                tok_kind,
                body,
                hd.interpolate,
                body_start_line,
            );
        }
        Ok(())
    }

    #[inline(never)]
    fn set_collected_heredoc(
        &mut self,
        idx: usize,
        tok_kind: TokenKind,
        body: String,
        interp: bool,
        body_start_line: u32,
    ) {
        self.collected_heredocs[idx] = tok_kind;
        self.collected_heredoc_raw[idx] = (body, interp, body_start_line);
    }

    #[cold]
    #[inline(never)]
    fn resolve_inline_heredoc_in_line(&mut self, line_str: &str) -> String {
        let Some(at_pos) = line_str.find("@{[") else {
            return line_str.to_owned();
        };
        let Some(lt_rel) = line_str[at_pos + 3..].find("<<") else {
            return line_str.to_owned();
        };
        let lt_pos = at_pos + 3 + lt_rel;
        let after = &line_str[lt_pos + 2..];
        let trimmed = after.trim_start_matches(|c| c == ' ' || c == '\t');
        let ws_skip = after.len() - trimmed.len();
        let (interp, delim, delim_consumed) = if let Some(rest) = trimmed.strip_prefix('\\') {
            let d: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            (false, d.clone(), 1 + d.len())
        } else if let Some(rest) = trimmed.strip_prefix('\'') {
            let d: String = rest.chars().take_while(|&c| c != '\'').collect();
            (false, d.clone(), 1 + d.len() + usize::from(rest.len() > d.len()))
        } else if let Some(rest) = trimmed.strip_prefix('"') {
            let d: String = rest.chars().take_while(|&c| c != '"').collect();
            (true, d.clone(), 1 + d.len() + usize::from(rest.len() > d.len()))
        } else {
            let d: String = trimmed.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            (true, d.clone(), d.len())
        };
        if delim.is_empty() {
            return line_str.to_owned();
        }
        let mut inner = String::new();
        loop {
            if self.pos >= self.chars.len() {
                break;
            }
            let ls = self.pos;
            let mut l = String::new();
            while let Some(ch) = self.bump() {
                l.push(ch);
                if ch == '\n' {
                    break;
                }
            }
            if l.trim_end_matches(&['\r', '\n'][..]) == delim || ls == self.pos {
                break;
            }
            inner.push_str(&l);
        }
        let end_pos = lt_pos + 2 + ws_skip + delim_consumed;
        let mut out = String::with_capacity(line_str.len() + inner.len());
        out.push_str(&line_str[..lt_pos]);
        out.push_str(&escape_perl_heredoc_lit(&inner, interp));
        out.push_str(&line_str[end_pos..]);
        out
    }

    #[cold]
    #[inline(never)]
    fn extract_heredocs_from_subst_eval(&mut self, replace: &str) -> String {
        let chars: Vec<char> = replace.chars().collect();
        let mut out = String::with_capacity(replace.len());
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] == '<'
                && chars.get(i + 1) == Some(&'<')
                && (i == 0 || !chars[i - 1].is_ascii_alphanumeric())
            {
                let mut j = i + 2;
                let mut indented = false;
                if chars.get(j) == Some(&'~') {
                    indented = true;
                    j += 1;
                }
                while matches!(chars.get(j), Some(' ' | '\t')) {
                    j += 1;
                }
                let (interpolate, q) = match chars.get(j).copied() {
                    Some('\\') => {
                        j += 1;
                        (false, None)
                    }
                    Some('\'') => {
                        j += 1;
                        (false, Some('\''))
                    }
                    Some('"') => {
                        j += 1;
                        (true, Some('"'))
                    }
                    _ => (true, None),
                };
                let d_start = j;
                let delim_ok = if let Some(qc) = q {
                    while let Some(&c) = chars.get(j) {
                        if c == '\\' && j + 1 < chars.len() {
                            j += 2;
                            continue;
                        }
                        if c == qc || c == '\n' {
                            break;
                        }
                        j += 1;
                    }
                    chars.get(j) == Some(&qc)
                } else {
                    while let Some(&c) = chars.get(j) {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    j > d_start
                };
                if delim_ok {
                    let delimiter: String = chars[d_start..j].iter().collect();
                    let placeholder_idx = self.next_heredoc_id;
                    self.next_heredoc_id += 1;
                    self.pending_heredocs.push(PendingHeredoc {
                        delimiter,
                        interpolate,
                        indented,
                        is_qx: q == Some('`'),
                        placeholder_idx,
                        start_line: self.line,
                    });
                    out.push_str(&format!("\x00HEREDOC:{}", placeholder_idx));
                    i = j + usize::from(q.is_some());
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        out
    }

    pub fn next_token(&mut self) -> Result<Token, String> {
        if let Some(tok) = self.pending_tokens.pop() {
            return Ok(tok);
        }
        if self.pending_semi {
            self.pending_semi = false;
            self.expect_term = true;
            self.prev_word = None;
            return Ok(Token {
                kind: TokenKind::Semi,
                line: self.line,
            });
        }
        if self.expect_attr_param_body {
            return Ok(self.lex_attr_param_body_cold());
        }
        let pos_before_ws = self.pos;
        self.skip_ws_and_comments()?;
        self.cur_tok_start = self.pos;
        let had_ws = self.pos > pos_before_ws;
        let was_indirect_var = self.prev_was_indirect_var;
        self.prev_was_indirect_var = false;
        let line = self.line;
        if let Some(fname) = self.pending_line_file.take() {
            self.cur_tok_start = pos_before_ws;
            return Ok(Token {
                kind: TokenKind::LineFile(fname),
                line,
            });
        }
        // Raw version token immediately after `package NAME` (e.g. `package Foo 1.23;`, `package Baz v1.2.3{}`)
        if self.tokens.len() >= 2
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::Ident(_))
            && matches!(&self.tokens[self.tokens.len() - 2].kind, TokenKind::Ident(w) if w == "package")
            && self.peek().is_some_and(|c| {
                !matches!(c, ';' | '{' | '}' | ')' | ',' | '#')
                    && !(c == '=' && self.peek_at(1) == Some('>'))
            })
        {
            if let Some(tok) = self.try_lex_package_version() {
                return Ok(tok);
            }
        }
        let Some(ch) = self.peek() else {
            let eof_line = if line > 1 && self.chars.last() == Some(&'\n') {
                line - 1
            } else {
                line
            };
            return Ok(Token {
                kind: TokenKind::Eof,
                line: eof_line,
            });
        };
        // Perl 5 treats literal ^D (\x04) and ^Z (\x1A) outside strings/delimiters as logical EOF.
        if matches!(ch, '\x04' | '\x1a') {
            self.pos = self.chars.len();
            self.expect_term = false;
            return Ok(Token {
                kind: TokenKind::Eof,
                line,
            });
        }

        let expect = self.expect_term;
        if self.tokens.len() >= 2
            && !ch.is_ascii_alphanumeric()
            && ch != '_'
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::LBrace)
            && matches!(
                self.tokens[self.tokens.len() - 2].kind,
                TokenKind::Dollar | TokenKind::At | TokenKind::Percent
            )
        {
            if let Some(punct_ident) = self.try_lex_braced_punct_var(ch) {
                return Ok(Token {
                    kind: punct_ident,
                    line,
                });
            }
        }
        let kind = match ch {
            '(' => {
                self.bump();
                if self.in_attr_list {
                    let is_attr_param = !had_ws
                        && matches!(
                            self.tokens.last().map(|t| &t.kind),
                            Some(TokenKind::Ident(w))
                                if !matches!(
                                    w.as_str(),
                                    "method" | "lvalue" | "const" | "locked" | "shared" | "unique"
                                )
                        );
                    if is_attr_param {
                        self.expect_attr_param_body = true;
                    } else {
                        self.in_attr_list = false;
                    }
                }
                let is_cond = matches!(
                    self.prev_word.as_deref(),
                    Some("if" | "elsif" | "unless" | "while" | "until" | "for" | "foreach")
                );
                self.paren_is_cond.push(is_cond);
                if self.proto_paren_depth > 0 {
                    self.proto_paren_depth += 1;
                } else if !self.signatures_mode
                    && self
                        .tokens
                        .iter()
                        .rev()
                        .take(3)
                        .any(|t| matches!(&t.kind, TokenKind::Ident(w) if w == "sub"))
                    && self.starts_sub_proto_cold()
                {
                    self.proto_paren_depth = 1;
                }
                self.last_rparen_was_cond = false;
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LParen
            }
            ')' => {
                self.bump();
                let len = self.tokens.len();
                if len >= 3
                    && matches!(self.tokens[len - 1].kind, TokenKind::LParen)
                    && matches!(&self.tokens[len - 3].kind, TokenKind::Ident(k) if k == "sub")
                {
                    if let TokenKind::Ident(ref sub_name) = self.tokens[len - 2].kind {
                        if !self.const_subs.iter().any(|s| s == sub_name) {
                            self.const_subs.push(sub_name.clone());
                        }
                    }
                } else if len >= 4
                    && matches!(self.tokens[len - 1].kind, TokenKind::LParen)
                    && matches!(&self.tokens[len - 2].kind, TokenKind::Ident(k) if k == "sub")
                    && matches!(self.tokens[len - 3].kind, TokenKind::Eq)
                {
                    let glob_name: Option<&str> = match &self.tokens[len - 4].kind {
                        TokenKind::VarGlob(g) => Some(g.as_str()),
                        TokenKind::Ident(g)
                            if len >= 5 && matches!(self.tokens[len - 5].kind, TokenKind::Star) =>
                        {
                            Some(g.as_str())
                        }
                        TokenKind::RBrace
                            if len >= 7
                                && matches!(self.tokens[len - 6].kind, TokenKind::LBrace)
                                && matches!(self.tokens[len - 7].kind, TokenKind::Star) =>
                        {
                            match &self.tokens[len - 5].kind {
                                TokenKind::Ident(g) | TokenKind::Str(g) => Some(g.as_str()),
                                TokenKind::InterpStr(parts) if parts.len() == 1 => match &parts[0] {
                                    RawInterpPart::Lit(g) => Some(g.as_str()),
                                    _ => None,
                                },
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    if let Some(raw_g) = glob_name {
                        let pkg_prefix = format!("{}::", self.current_package);
                        let short = raw_g
                            .strip_prefix("main::")
                            .or_else(|| raw_g.strip_prefix("::"))
                            .or_else(|| raw_g.strip_prefix(pkg_prefix.as_str()))
                            .unwrap_or(raw_g);
                        if !self.const_subs.iter().any(|s| s == short) {
                            self.const_subs.push(short.to_owned());
                        }
                    }
                }
                self.last_rparen_was_cond = self.paren_is_cond.pop().unwrap_or(false);
                if self.proto_paren_depth > 0 {
                    self.proto_paren_depth -= 1;
                }
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::RParen
            }
            '[' => {
                self.bump();
                self.last_rparen_was_cond = false;
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LBracket
            }
            ']' => {
                self.bump();
                self.last_rparen_was_cond = false;
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::RBracket
            }
            '{' => {
                self.bump();
                let last_kind = self.tokens.last().map(|t| &t.kind);
                let is_label_colon = matches!(last_kind, Some(TokenKind::Colon))
                    && self.tokens.len() >= 2
                    && matches!(self.tokens[self.tokens.len() - 2].kind, TokenKind::Ident(_))
                    && (self.tokens.len() == 2
                        || matches!(
                            self.tokens[self.tokens.len() - 3].kind,
                            TokenKind::Semi
                                | TokenKind::LBrace
                                | TokenKind::RBrace
                                | TokenKind::Colon
                                | TokenKind::LineFile(_)
                        ));
                let prev_tok_is_expr = matches!(
                    last_kind,
                    Some(
                        TokenKind::Dollar
                            | TokenKind::At
                            | TokenKind::Percent
                            | TokenKind::Amp
                            | TokenKind::Star
                            | TokenKind::Arrow
                            | TokenKind::Eq
                            | TokenKind::LParen
                            | TokenKind::LBracket
                            | TokenKind::Comma
                            | TokenKind::FatArrow
                            | TokenKind::Question
                            | TokenKind::VarScalar(_)
                            | TokenKind::VarArray(_)
                            | TokenKind::VarHash(_)
                            | TokenKind::VarGlob(_)
                            | TokenKind::ArrayLastIdx(_)
                            | TokenKind::RBracket
                    )
                ) || (matches!(last_kind, Some(TokenKind::Colon)) && !is_label_colon)
                    || (!expect && matches!(last_kind, Some(TokenKind::RBrace)));
                let prev_word_is_expr = matches!(
                    self.prev_word.as_deref(),
                    Some(
                        "eval"
                            | "do"
                            | "return"
                            | "die"
                            | "warn"
                            | "bless"
                            | "push"
                            | "unshift"
                            | "system"
                            | "exec"
                    )
                );
                let is_stmt = self.last_rparen_was_cond || (!prev_tok_is_expr && !prev_word_is_expr);
                if matches!(
                    self.tokens.last().map(|t| &t.kind),
                    Some(
                        TokenKind::Dollar
                            | TokenKind::At
                            | TokenKind::Percent
                            | TokenKind::Amp
                            | TokenKind::Star
                    )
                ) && self.starts_with_block_label()
                {
                    self.pending_semi = true;
                }
                if self.prev_word.as_deref() == Some("BEGIN") && self.begin_brace_start.is_none() {
                    self.begin_brace_start = Some((self.brace_is_stmt.len(), self.tokens.len()));
                }
                self.brace_is_stmt.push(is_stmt);
                self.lex_sub_scopes.push(Vec::new());
                self.last_rparen_was_cond = false;
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LBrace
            }
            '}' => {
                self.bump();
                let is_stmt = self.brace_is_stmt.pop().unwrap_or(false);
                if let Some((depth, start_tok)) = self.begin_brace_start {
                    if self.brace_is_stmt.len() == depth {
                        self.begin_brace_start = None;
                        self.inspect_begin_block_cold(start_tok);
                    }
                }
                if self.lex_sub_scopes.len() > 1 {
                    self.lex_sub_scopes.pop();
                }
                self.last_rparen_was_cond = false;
                self.expect_term = is_stmt;
                self.prev_word = None;
                TokenKind::RBrace
            }
            ';' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::Semi
            }
            ',' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::Comma
            }
            '?' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::Question
            }
            ':' => {
                let after_require = self.prev_word.as_deref() == Some("require");
                self.bump();
                self.prev_word = None;
                if self.peek() == Some(':') {
                    self.bump();
                    if after_require && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                        return Err(self.err_require_double_colon_cold(line));
                    }
                    self.expect_term = true;
                    TokenKind::DoubleColon
                } else if self.peek() == Some('=')
                    && !matches!(self.peek_at(1), Some('>' | '='))
                {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::ColonEq
                } else {
                    if expect
                        && matches!(
                            self.tokens.last().map(|t| &t.kind),
                            None | Some(TokenKind::Semi | TokenKind::LBrace | TokenKind::LineFile(_))
                        )
                        && self.brace_is_stmt.last().copied().unwrap_or(true)
                    {
                        self.expect_term = true;
                        return self.next_token();
                    }
                    let maybe_attr_colon = self.in_attr_list
                        || match self.tokens.last().map(|t| &t.kind) {
                            Some(TokenKind::RParen) => true,
                            Some(TokenKind::Ident(w)) if w == "sub" => true,
                            Some(TokenKind::Ident(_)) => self
                                .tokens
                                .len()
                                .checked_sub(2)
                                .is_some_and(|i| matches!(&self.tokens[i].kind, TokenKind::Ident(w) if w == "sub")),
                            Some(
                                TokenKind::VarScalar(_)
                                | TokenKind::VarArray(_)
                                | TokenKind::VarHash(_),
                            ) => {
                                let n = self.tokens.len();
                                (n >= 2
                                    && matches!(&self.tokens[n - 2].kind, TokenKind::Ident(w) if matches!(w.as_str(), "my" | "our" | "state")))
                                    || (n >= 3
                                        && matches!(&self.tokens[n - 3].kind, TokenKind::Ident(w) if matches!(w.as_str(), "my" | "our" | "state")))
                            }
                            _ => false,
                        };
                    if maybe_attr_colon && self.is_attr_list_colon_cold() {
                        self.in_attr_list = true;
                    }
                    self.expect_term = true;
                    TokenKind::Colon
                }
            }
            '\\' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::Backslash
            }
            '~' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                let after_empty_braces = self.tokens.len() >= 2
                    && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::RBrace)
                    && matches!(self.tokens[self.tokens.len() - 2].kind, TokenKind::LBrace);
                if (!expect || after_empty_braces) && self.peek() == Some('~') {
                    self.bump();
                    TokenKind::SmartMatch
                } else if self.peek() == Some('.') {
                    self.bump();
                    TokenKind::TildeDot
                } else {
                    TokenKind::Tilde
                }
            }
            '.' => {
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('.') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('.') {
                        self.bump();
                        TokenKind::DotDotDot
                    } else {
                        TokenKind::DotDot
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::DotEq
                } else if expect && self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    // Float starting with `.`, e.g. `.5`
                    self.pos -= 1;
                    self.expect_term = false;
                    self.lex_number(expect)?
                } else {
                    self.expect_term = true;
                    TokenKind::Dot
                }
            }
            '+' => {
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('+') {
                    self.bump();
                    self.expect_term = false;
                    TokenKind::PlusPlus
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::PlusEq
                } else {
                    self.expect_term = true;
                    TokenKind::Plus
                }
            }
            '-' => {
                // Check file test operator like `-e`, `-f`, `-d`, `-r`, `-w`, `-x`, `-s`, `-z`, `-l`, `-M`, `-A`, `-C`
                if expect && self.peek_at(1).is_some_and(|c| c.is_ascii_alphabetic()) {
                    if let Some(ft) = self.try_lex_filetest_cold() {
                        return Ok(Token { kind: ft, line });
                    }
                }
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('-') {
                    self.bump();
                    self.expect_term = false;
                    TokenKind::MinusMinus
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::MinusEq
                } else if self.peek() == Some('>') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::Arrow
                } else {
                    self.expect_term = true;
                    TokenKind::Minus
                }
            }
            '*' => {
                if !expect
                    && !self.prev_allows_unexpect_sigil(had_ws, was_indirect_var)
                    && self.peek_at(1) != Some('*')
                {
                    self.bump();
                    self.prev_word = None;
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::StarEq
                    } else {
                        TokenKind::Star
                    }
                } else {
                    self.lex_star_cold(expect, had_ws, was_indirect_var)?
                }
            }
            '/' => {
                let indirect_regex = !expect
                    && was_indirect_var
                    && had_ws
                    && self
                        .peek_at(1)
                        .is_some_and(|c| !c.is_ascii_whitespace() && c != '/' && c != '=');
                let fc_amp_ident_slashslash = self.saw_feature_fc
                    && !self.force_active_fc_mode
                    && self.const_subs.iter().any(|s| s == "fc")
                    && self.peek_at(1) == Some('/')
                    && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Ident(_)))
                    && matches!(
                        self.tokens
                            .get(self.tokens.len().saturating_sub(2))
                            .map(|t| &t.kind),
                        Some(TokenKind::Amp)
                    );
                if (indirect_regex
                    || (expect
                        && !(self.peek_at(1) == Some('/')
                            && matches!(self.prev_word.as_deref(), Some("shift") | Some("pop") | Some("undef")))))
                    && !fc_amp_ident_slashslash
                {
                    // Bare regex literal `/pattern/flags`
                    let saved_pos = self.pos;
                    let saved_line = self.line;
                    match self.read_regex_literal() {
                        Ok((pattern, flags)) => {
                            self.expect_term = false;
                            self.prev_word = None;
                            TokenKind::Regex(Box::new(RegexTok {
                                pattern,
                                interpolate: true,
                                flags,
                                display_pattern: None,
                            }))
                        }
                        Err(_)
                            if self.saw_feature_fc
                                && !self.force_active_fc_mode
                                && self.const_subs.iter().any(|s| s == "fc")
                                && (matches!(
                                    self.tokens.last().map(|t| &t.kind),
                                    Some(TokenKind::Slash | TokenKind::SlashSlash)
                                ) || (matches!(
                                    self.tokens.last().map(|t| &t.kind),
                                    Some(TokenKind::Ident(_))
                                ) && matches!(
                                    self.tokens
                                        .get(self.tokens.len().saturating_sub(2))
                                        .map(|t| &t.kind),
                                    Some(TokenKind::Slash | TokenKind::Amp)
                                ))) =>
                        {
                            self.pos = saved_pos;
                            self.line = saved_line;
                            self.bump();
                            self.prev_word = None;
                            self.expect_term = true;
                            TokenKind::Slash
                        }
                        Err(_)
                            if !self.force_active_fc_mode
                                && matches!(
                                    self.tokens.last().map(|t| &t.kind),
                                    Some(TokenKind::Ident(w))
                                        if (w == "fc" && !self.saw_feature_fc)
                                            || (matches!(w.as_str(), "fc" | "say" | "state")
                                                && self.tokens.iter().rev().take(64).any(|t| {
                                                    matches!(&t.kind, TokenKind::Ident(k) if k == "constant")
                                                }))
                                ) =>
                        {
                            self.pos = saved_pos;
                            self.line = saved_line;
                            self.bump();
                            self.prev_word = None;
                            self.expect_term = true;
                            TokenKind::Slash
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    self.bump();
                    self.prev_word = None;
                    if self.peek() == Some('/') {
                        self.bump();
                        self.expect_term = true;
                        if self.peek() == Some('=') {
                            self.bump();
                            TokenKind::SlashSlashEq
                        } else if self.saw_feature_fc
                            && self.const_subs.iter().any(|s| s == "fc")
                            && matches!(
                                self.tokens.last().map(|t| &t.kind),
                                Some(TokenKind::Ident(w)) if w == "fc"
                            )
                            && self.peek().is_some_and(|c| {
                                matches!(
                                    c,
                                    'm' | 's'
                                        | 'i'
                                        | 'x'
                                        | 'p'
                                        | 'o'
                                        | 'd'
                                        | 'u'
                                        | 'a'
                                        | 'l'
                                        | 'n'
                                        | 'g'
                                        | 'c'
                                )
                            })
                        {
                            let saved = self.pos;
                            let mut fl = String::new();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    fl.push(c);
                                    self.bump();
                                } else {
                                    break;
                                }
                            }
                            let all_flags = !fl.is_empty()
                                && fl.chars().all(|c| {
                                    matches!(
                                        c,
                                        'm' | 's'
                                            | 'i'
                                            | 'x'
                                            | 'p'
                                            | 'o'
                                            | 'd'
                                            | 'u'
                                            | 'a'
                                            | 'l'
                                            | 'n'
                                            | 'g'
                                            | 'c'
                                    )
                                });
                            if all_flags
                                && self.peek() != Some('(')
                                && !(self.peek() == Some('=') && self.peek_at(1) == Some('>'))
                            {
                                // When `//flags` names a declared non-const sub (e.g. `sub i`)
                                // and a `/pat/` with a closing `/` on the same line immediately
                                // follows, lex `/pat/` losslessly as `TokenKind::Regex`; the parser
                                // still recovers active-mode division (`fc //i /a/ 2`) from the
                                // raw source span.
                                let sub_takes_regex = self.declared_subs_lex.iter().any(|s| s == &fl)
                                    && !self.const_subs.iter().any(|s| s == &fl)
                                    && {
                                        let mut j = self.pos;
                                        while j < self.chars.len()
                                            && matches!(self.chars[j], ' ' | '\t')
                                        {
                                            j += 1;
                                        }
                                        if self.chars.get(j) == Some(&'/')
                                            && self.chars.get(j + 1) != Some(&'/')
                                        {
                                            let mut k = j + 1;
                                            let mut in_cls = false;
                                            let mut found = false;
                                            let mut seen_semi = false;
                                            let mut seen_semi_before_nl = false;
                                            while k < self.chars.len() {
                                                let ch = self.chars[k];
                                                if ch == '\\' {
                                                    k += 2;
                                                    continue;
                                                }
                                                if ch == '[' && !in_cls {
                                                    in_cls = true;
                                                } else if ch == ']' && in_cls {
                                                    in_cls = false;
                                                } else if ch == ';' && !in_cls {
                                                    seen_semi = true;
                                                } else if matches!(ch, '\n' | '\r') && !in_cls {
                                                    if seen_semi {
                                                        seen_semi_before_nl = true;
                                                    }
                                                } else if ch == '/' && !in_cls {
                                                    if seen_semi_before_nl {
                                                        let mut t = k + 1;
                                                        while t < self.chars.len()
                                                            && matches!(
                                                                self.chars[t],
                                                                'm' | 's' | 'i' | 'x' | 'p'
                                                                    | 'o' | 'd' | 'u' | 'a'
                                                                    | 'l' | 'n' | 'g' | 'c'
                                                            )
                                                        {
                                                            t += 1;
                                                        }
                                                        while t < self.chars.len()
                                                            && matches!(self.chars[t], ' ' | '\t')
                                                        {
                                                            t += 1;
                                                        }
                                                        if t >= self.chars.len()
                                                            || matches!(
                                                                self.chars[t],
                                                                '\n' | '\r' | ';' | ',' | ')'
                                                                    | ']' | '}' | '#' | '+'
                                                                    | '-' | '*' | '/' | '%'
                                                                    | '^' | '&' | '|' | '?'
                                                                    | ':' | '=' | '<' | '>'
                                                                    | '.' | '!'
                                                            )
                                                        {
                                                            found = true;
                                                        }
                                                    } else {
                                                        found = true;
                                                    }
                                                    break;
                                                }
                                                k += 1;
                                            }
                                            found
                                        } else {
                                            false
                                        }
                                    };
                                self.expect_term = sub_takes_regex;
                                TokenKind::Regex(Box::new(RegexTok {
                                    pattern: String::new(),
                                    interpolate: true,
                                    flags: fl,
                                    display_pattern: Some("\x00slashslash_flags".to_owned()),
                                }))
                            } else {
                                self.pos = saved;
                                TokenKind::SlashSlash
                            }
                        } else {
                            TokenKind::SlashSlash
                        }
                    } else if self.peek() == Some('=') {
                        self.bump();
                        self.expect_term = true;
                        TokenKind::SlashEq
                    } else {
                        self.expect_term = true;
                        TokenKind::Slash
                    }
                }
            }
            '%' => {
                let after_arrow =
                    matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
                let allow_unexpect_hash =
                    !expect && self.prev_allows_unexpect_sigil(had_ws, was_indirect_var);
                self.bump();
                self.prev_word = None;
                if (expect || allow_unexpect_hash) && self.peek() == Some('\0') {
                    self.skip_nul_before_ident();
                }
                if self.peek() == Some('=') {
                    self.bump();
                    if expect && !after_arrow && self.exact_feature_mode {
                        self.expect_term = false;
                        TokenKind::VarHash("=".to_owned())
                    } else {
                        self.expect_term = true;
                        TokenKind::PercentEq
                    }
                } else if self.peek() == Some('{')
                    || self.peek() == Some('$')
                    || self.peek_after_ws_at(0) == Some('{')
                    || (expect
                        && !after_arrow
                        && self.exact_feature_mode
                        && matches!(self.peek(), Some(' ' | '\t'))
                        && self.peek_after_ws_at(0) == Some('$'))
                    || (after_arrow && matches!(self.peek(), Some('[' | '*')))
                {
                    self.expect_term = true;
                    TokenKind::Percent
                } else if expect
                    && !after_arrow
                    && matches!(self.peek(), Some(' ' | '\t'))
                    && (self.peek_after_ws_at(0) == Some('%')
                        || (self.exact_feature_mode
                            && self
                                .peek_after_ws_at(0)
                                .is_some_and(|c| c.is_ascii_digit() || self.is_ident_start(c))))
                {
                    while matches!(self.peek(), Some(' ' | '\t')) {
                        self.bump();
                    }
                    if self.peek() == Some('%') {
                        self.bump(); // second '%'
                        self.expect_term = false;
                        TokenKind::VarHash("%".to_owned())
                    } else if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        let mut digits = String::new();
                        while let Some(d) = self.peek() {
                            if d.is_ascii_digit() {
                                digits.push(d);
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        if digits.len() > 1 && digits.starts_with('0') {
                            return Err(format!(
                                "Numeric variables with more than one digit may not start with '0' at - line {}.\n",
                                self.line
                            ));
                        }
                        self.expect_term = false;
                        TokenKind::VarHash(digits)
                    } else {
                        let name = self.read_var_name('%');
                        self.expect_term = false;
                        TokenKind::VarHash(name)
                    }
                } else if (expect
                    && self
                        .peek()
                        .map(|c| {
                            self.is_ident_start(c)
                                || matches!(
                                    c,
                                    '!' | '+' | '-' | ':' | '^' | ';' | '_' | '?' | '@' | '"'
                                        | '/' | '\\' | ',' | '.' | '|' | '&' | '`' | '\'' | '<'
                                        | '>' | '~' | '[' | ']' | '}' | '#' | '%'
                                )
                        })
                        .unwrap_or(false))
                    || (allow_unexpect_hash
                        && self.peek().is_some_and(|c| {
                            self.is_ident_start(c)
                                || (c == ':' && self.peek_at(1) == Some(':'))
                                || (c == '^'
                                    && self
                                        .peek_at(1)
                                        .is_some_and(|nc| nc.is_ascii_alphabetic() || nc == '{'))
                        }))
                {
                    let name = self.read_var_name('%');
                    self.expect_term = false;
                    TokenKind::VarHash(name)
                } else {
                    if self.chars[self.pos..].iter().all(|c| c.is_ascii_whitespace()) {
                        return Err(format!("syntax error at - line {}, at EOF", line));
                    }
                    self.expect_term = true;
                    TokenKind::Percent
                }
            }
            '$' => {
                let prev_indirect_ok = self.prev_word.as_deref().is_some_and(|w| {
                    matches!(w, "print" | "say" | "printf" | "sort" | "exec" | "system")
                        || !matches!(
                            w,
                            "if" | "unless" | "elsif" | "else" | "while" | "until" | "for" | "foreach"
                                | "return" | "my" | "our" | "local" | "state" | "and" | "or" | "xor"
                                | "not" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "isa"
                                | "use" | "no" | "package" | "sub" | "do" | "eval" | "given" | "when"
                                | "defined" | "undef" | "ref" | "scalar" | "length" | "exists" | "delete"
                                | "shift" | "pop" | "push" | "unshift" | "keys" | "values" | "each"
                                | "int" | "abs" | "chr" | "ord" | "hex" | "oct" | "lc" | "uc" | "fc"
                        )
                });
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('\0') {
                    self.skip_nul_before_ident();
                }
                if self.peek() == Some('#') {
                    if let Some(tok) = self.lex_dollar_hash_cold(line)? {
                        return Ok(tok);
                    }
                }
                if self.peek() == Some('{')
                    || self.peek() == Some('$')
                    || self.peek_after_ws_at(0) == Some('{')
                {
                    // Check `$$` (PID) vs `$$ref` (deref)
                    if self.peek() == Some('$') {
                        let after = self.peek_at(1);
                        if after == Some('@') && self.paren_is_cond.is_empty() {
                            return Err(format!(
                                "syntax error at - line {}, near \"$$@\"",
                                line
                            ));
                        }
                        let is_deref = matches!(after, Some(c) if self.is_ident_start(c) || c.is_ascii_digit() || c == '{' || c == '$');
                        if is_deref {
                            self.expect_term = true;
                            TokenKind::Dollar
                        } else {
                            self.bump();
                            self.expect_term = false;
                            TokenKind::VarScalar("$".to_owned())
                        }
                    } else {
                        self.check_unclosed_or_invalid_dollar_brace(line, expect)?;
                        self.expect_term = true;
                        TokenKind::Dollar
                    }
                } else {
                    let name = self.read_var_name('$');
                    if name.is_empty() {
                        self.check_bare_dollar_syntax_err(line)?;
                        self.expect_term = true;
                        TokenKind::Dollar
                    } else {
                        if self.proto_paren_depth > 0 {
                            if name == ")" {
                                self.proto_paren_depth -= 1;
                            } else if name == "(" {
                                self.proto_paren_depth += 1;
                            }
                        } else if name == "*"
                            && !matches!(
                                self.tokens.last().map(|t| &t.kind),
                                Some(TokenKind::Arrow)
                            )
                            && !matches!(self.peek_after_ws_at(0), Some('[' | '{'))
                        {
                            return Err(format!(
                                "$* is no longer supported as of Perl 5.30 at - line {}.",
                                line
                            ));
                        }
                        if name.len() > 1
                            && name.starts_with('0')
                            && name.bytes().all(|b| b.is_ascii_digit())
                        {
                            return Err(format!(
                                "Numeric variables with more than one digit may not start with '0' at - line {}.\n",
                                line
                            ));
                        }
                        self.expect_term = false;
                        self.prev_was_indirect_var = prev_indirect_ok;
                        TokenKind::VarScalar(name)
                    }
                }
            }
            '@' => {
                let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('\0') {
                    self.skip_nul_before_ident();
                }
                if self.peek() == Some('{')
                    || self.peek() == Some('$')
                    || self.peek_after_ws_at(0) == Some('{')
                    || (after_arrow && matches!(self.peek(), Some('[' | '*')))
                {
                    self.expect_term = true;
                    TokenKind::At
                } else {
                    let name = self.read_var_name('@');
                    if name.is_empty() {
                        self.expect_term = true;
                        TokenKind::At
                    } else {
                        self.expect_term = false;
                        TokenKind::VarArray(name)
                    }
                }
            }
            '&' => {
                let allow_unexpect_code =
                    !expect && self.prev_allows_unexpect_sigil(had_ws, was_indirect_var);
                self.bump();
                self.prev_word = None;
                if (expect || allow_unexpect_code) && self.peek() == Some('\0') {
                    self.skip_nul_before_ident();
                }
                if self.peek() == Some('&') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::AndAndEq
                    } else {
                        TokenKind::AndAnd
                    }
                } else if self.peek() == Some('.') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::AmpDotEq
                    } else {
                        TokenKind::AmpDot
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    if expect && self.exact_feature_mode {
                        self.expect_term = false;
                        TokenKind::VarCode("=".to_owned())
                    } else {
                        self.expect_term = true;
                        TokenKind::AmpEq
                    }
                } else if (expect
                    && self
                        .peek()
                        .map(|c| self.is_ident_start(c) || c == ':')
                        .unwrap_or(false))
                    || (allow_unexpect_code
                        && self.peek().is_some_and(|c| {
                            self.is_ident_start(c) || (c == ':' && self.peek_at(1) == Some(':'))
                        }))
                {
                    let name = self.read_qualified_ident();
                    self.expect_term = false;
                    TokenKind::VarCode(name)
                } else if expect && self.exact_feature_mode && {
                    let mut k = 0usize;
                    while matches!(self.peek_at(k), Some(' ' | '\t')) {
                        k += 1;
                    }
                    self.peek_at(k).is_some_and(|c| c.is_ascii_digit())
                } {
                    while matches!(self.peek(), Some(' ' | '\t')) {
                        self.bump();
                    }
                    let mut digits = String::new();
                    while let Some(c) = self.peek() {
                        if c.is_ascii_digit() {
                            digits.push(c);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect_term = false;
                    TokenKind::VarCode(digits)
                } else {
                    self.expect_term = true;
                    TokenKind::Amp
                }
            }
            '|' => {
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('|') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::OrOrEq
                    } else {
                        TokenKind::OrOr
                    }
                } else if self.peek() == Some('.') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::BitOrDotEq
                    } else {
                        TokenKind::BitOrDot
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::BitOrEq
                } else {
                    self.expect_term = true;
                    TokenKind::BitOr
                }
            }
            '^' => {
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('.') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::BitXorDotEq
                    } else {
                        TokenKind::BitXorDot
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::BitXorEq
                } else {
                    self.expect_term = true;
                    TokenKind::BitXor
                }
            }
            '=' => {
                self.bump();
                self.prev_word = None;
                self.expect_term = true;
                if self.peek() == Some('=') {
                    self.bump();
                    TokenKind::EqEq
                } else if self.peek() == Some('>') {
                    self.bump();
                    TokenKind::FatArrow
                } else if self.peek() == Some('~') {
                    self.bump();
                    TokenKind::MatchOp
                } else {
                    TokenKind::Eq
                }
            }
            '!' => {
                self.bump();
                self.prev_word = None;
                self.expect_term = true;
                if self.peek() == Some('=') {
                    self.bump();
                    TokenKind::BangEq
                } else if self.peek() == Some('~') {
                    self.bump();
                    TokenKind::NotMatch
                } else {
                    TokenKind::Bang
                }
            }
            '<' => {
                if self.peek_at(1) == Some('<') {
                    if let Some(tok) = self.try_lex_double_lt_heredoc_cold(expect, was_indirect_var, line)? {
                        return Ok(tok);
                    }
                    self.bump();
                    self.bump();
                    self.prev_word = None;
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        if expect && self.exact_feature_mode {
                            return Err(format!("syntax error at - line {}, near \"<<=\"\n", line));
                        }
                        TokenKind::ShlEq
                    } else {
                        TokenKind::Shl
                    }
                } else if expect
                    && self.looks_like_diamond()
                    && !(self.saw_feature_fc
                        && !self.force_active_fc_mode
                        && self.const_subs.iter().any(|s| s == "fc")
                        && self.peek_at(1) == Some('=')
                        && self.peek_at(2) == Some('>')
                        && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Ident(_)))
                        && matches!(
                            self.tokens
                                .get(self.tokens.len().saturating_sub(2))
                                .map(|t| &t.kind),
                            Some(TokenKind::Amp | TokenKind::Slash)
                        ))
                {
                    if self.prev_word.as_deref() == Some("require") {
                        return Err(format!(
                            "<> at require-statement should be quotes at - line {}.",
                            line
                        ));
                    }
                    let inner = self.read_diamond()?;
                    self.expect_term = false;
                    self.prev_word = None;
                    TokenKind::Diamond(inner)
                } else if expect && self.exact_feature_mode {
                    return Err(format!("Unterminated <> operator at - line {}.\n", line));
                } else {
                    self.bump();
                    self.prev_word = None;
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        if self.peek() == Some('>') {
                            self.bump();
                            TokenKind::Spaceship
                        } else {
                            TokenKind::Le
                        }
                    } else {
                        TokenKind::Lt
                    }
                }
            }
            '>' => {
                self.bump();
                self.prev_word = None;
                self.expect_term = true;
                if self.peek() == Some('>') {
                    self.bump();
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::ShrEq
                    } else {
                        TokenKind::Shr
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    TokenKind::Ge
                } else {
                    TokenKind::Gt
                }
            }
            '\'' => {
                if self.prev_word.as_deref() == Some("sub")
                    && self.peek_at(1).is_some_and(|c| self.is_ident_start(c))
                {
                    self.bump();
                    let name = self.read_qualified_ident();
                    let full = if name.contains("::") {
                        name
                    } else {
                        format!("main::{}", name)
                    };
                    self.expect_term = false;
                    self.prev_word = Some(full.clone());
                    TokenKind::Ident(full)
                } else {
                    let s_start = self.line;
                    let s = self.read_single_quoted()?;
                    if self.line > s_start {
                        self.record_multiline_str_cold('\'', s_start, &s);
                    }
                    if matches!(self.begin_overload_const, Some((OverloadConstKind::Q, _))) {
                        self.record_overload_const_err_cold("q", &format!("near \"'{}'\"", s), s_start);
                    }
                    if s == "signatures" {
                        self.maybe_update_signatures_mode();
                    }
                    self.expect_term = false;
                    self.prev_word = None;
                    TokenKind::Str(s)
                }
            }
            '"' => {
                let s_start = self.line;
                let raw = self.read_delimited_raw('"', '"', true)?;
                if self.line > s_start {
                    self.record_multiline_str_cold('"', s_start, &raw);
                }
                if raw == "signatures" {
                    self.maybe_update_signatures_mode();
                }
                self.expect_term = false;
                self.prev_word = None;
                if raw.contains('$') || raw.contains('@') || raw.contains('\\') {
                    if self.begin_charnames != BeginCharnamesState::Default {
                        self.check_blocked_charnames_in_str_cold(&raw, line)?;
                    }
                    if matches!(self.begin_overload_const, Some((OverloadConstKind::Q, _))) {
                        self.record_overload_const_err_cold("qq", "within string", s_start);
                    }
                    check_interp_str_syntax(&raw, line, self.utf8_mode, false)?;
                    let mut parts = tokenize_interp_str(&raw);
                    if parts.iter().any(|p| matches!(p, RawInterpPart::ExprCode(c) if c.contains("<<"))) {
                        self.extract_heredocs_in_interp_parts(&mut parts);
                    }
                    if parts.len() == 1 {
                        if let RawInterpPart::Lit(ref s) = parts[0] {
                            return Ok(Token {
                                kind: TokenKind::Str(s.clone()),
                                line,
                            });
                        }
                    }
                    TokenKind::InterpStr(parts)
                } else {
                    if matches!(self.begin_overload_const, Some((OverloadConstKind::Q, _))) {
                        self.record_overload_const_err_cold("q", &format!("near \"\"{}\"\"", raw), s_start);
                    }
                    TokenKind::Str(raw)
                }
            }
            '`' => self.lex_backtick_qx()?,
            '0'..='9' => {
                let num = self.lex_number(expect)?;
                self.expect_term = false;
                self.prev_word = None;
                num
            }
            c if self.utf8_from_hint_h
                && (0x80..=0xFF).contains(&(c as u32))
                && !self.is_valid_raw_utf8_at_cold(self.pos) =>
            {
                return Err(self.format_malformed_utf8_err(c as u8, line));
            }
            c if self.is_ident_start(c) => {
                let tok = self.lex_word_or_quotelike(expect)?;
                tok
            }
            other => return self.lex_unrecognized_char(other, line),
        };

        if self.in_attr_list {
            match &kind {
                TokenKind::Colon | TokenKind::LParen | TokenKind::RParen => {}
                TokenKind::Ident(w)
                    if !matches!(
                        w.as_str(),
                        "if" | "unless"
                            | "while"
                            | "until"
                            | "for"
                            | "foreach"
                            | "and"
                            | "or"
                            | "xor"
                    ) => {}
                _ => {
                    self.in_attr_list = false;
                }
            }
        }

        Ok(Token { kind, line })
    }

    #[cold]
    #[inline(never)]
    fn err_require_double_colon_cold(&mut self, line: u32) -> String {
        let name = self.read_qualified_ident();
        format!(
            "Bareword in require must not start with a double-colon: ::{} at - line {}.",
            name, line
        )
    }

    #[inline(never)]
    fn try_lex_double_lt_heredoc_cold(
        &mut self,
        expect: bool,
        was_indirect_var: bool,
        line: u32,
    ) -> Result<Option<Token>, String> {
        if expect
            && self.peek_at(2) == Some('>')
            && self.peek_at(3) == Some('>')
        {
            self.bump();
            self.bump();
            self.bump();
            self.bump();
            self.prev_word = None;
            self.expect_term = false;
            return Ok(Some(Token {
                kind: TokenKind::Diamond("\x00DOUBLE_DIAMOND".to_owned()),
                line,
            }));
        }
        if expect {
            if matches!(self.peek_at(2), Some(';' | '\n' | '\r') | None) {
                return Err(format!(
                    "Use of bare << to mean <<\"\" is forbidden at - line {}.",
                    line
                ));
            }
            if self.exact_feature_mode && matches!(self.peek_at(2), Some(' ' | '\t')) {
                let mut k = 2usize;
                while matches!(self.peek_at(k), Some(' ' | '\t')) {
                    k += 1;
                }
                if !matches!(self.peek_at(k), Some('\'' | '"' | '`' | '\\')) {
                    return Err(format!(
                        "Use of bare << to mean <<\"\" is forbidden at - line {}.",
                        line
                    ));
                }
            }
            if self.peek_at(2) == Some('~') {
                let mut k = 3usize;
                while matches!(self.peek_at(k), Some(' ' | '\t')) {
                    k += 1;
                }
                if matches!(self.peek_at(k), Some(';' | '\n' | '\r') | None) {
                    return Err(format!(
                        "Use of bare << to mean <<\"\" is forbidden at - line {}.",
                        line
                    ));
                }
            }
        }
        let last_kind = self.tokens.last().map(|t| &t.kind);
        let allow_unexpect_heredoc = !expect
            && ((matches!(last_kind, Some(TokenKind::Ident(_) | TokenKind::VarScalar(_)))
                && self.looks_like_quoted_alpha_heredoc())
                || ((matches!(last_kind, Some(TokenKind::Ident(_) | TokenKind::RBrace))
                    || (matches!(last_kind, Some(TokenKind::VarScalar(_)))
                        && was_indirect_var))
                    && self.looks_like_unquoted_heredoc_with_term()));
        if (expect && self.looks_like_heredoc()) || allow_unexpect_heredoc {
            let placeholder = self.read_heredoc_header()?;
            self.expect_term = false;
            self.prev_word = None;
            return Ok(Some(Token {
                kind: TokenKind::Str(placeholder),
                line,
            }));
        }
        Ok(None)
    }

    #[inline(never)]
    fn try_lex_filetest_cold(&mut self) -> Option<TokenKind> {
        let c = self.peek_at(1)?;
        if matches!(
            c,
            'e' | 'f' | 'd' | 'r' | 'w' | 'x' | 'o' | 'R' | 'W' | 'X' | 'O'
                | 'z' | 's' | 'l' | 'p' | 'S' | 'b' | 'c' | 't' | 'u' | 'g'
                | 'k' | 'T' | 'B' | 'M' | 'A' | 'C'
        ) {
            let is_boundary = match self.peek_at(2) {
                None => true,
                Some(ac) => !ac.is_ascii_alphanumeric() && ac != '_',
            };
            if is_boundary {
                self.bump();
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                return Some(TokenKind::FileTest(c));
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn try_lex_package_version(&mut self) -> Option<Token> {
        if self.tokens.len() > 2
            && !matches!(
                self.tokens[self.tokens.len() - 3].kind,
                TokenKind::Semi
                    | TokenKind::LBrace
                    | TokenKind::RBrace
                    | TokenKind::Colon
                    | TokenKind::LineFile(_)
            )
        {
            return None;
        }
        let ch = self.peek()?;
        if matches!(ch, ';' | '{' | '}' | ')' | ',' | '#')
            || (ch == '=' && self.peek_at(1) == Some('>'))
        {
            return None;
        }
        let vline = self.line;
        let mut raw = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() || matches!(c, ';' | '{' | '}' | ')' | ',' | '#') {
                break;
            }
            raw.push(c);
            self.bump();
        }
        self.expect_term = false;
        self.prev_word = None;
        Some(Token {
            kind: TokenKind::PackageVersion(raw),
            line: vline,
        })
    }

    #[cold]
    #[inline(never)]
    fn lex_backtick_qx(&mut self) -> Result<TokenKind, String> {
        let raw = self.read_delimited_raw('`', '`', true)?;
        self.expect_term = false;
        self.prev_word = None;
        let mut parts = tokenize_interp_str(&raw);
        if parts.iter().any(|p| matches!(p, RawInterpPart::ExprCode(c) if c.contains("<<"))) {
            self.extract_heredocs_in_interp_parts(&mut parts);
        }
        Ok(TokenKind::Qx(parts))
    }

    #[cold]
    #[inline(never)]
    fn lex_unrecognized_char(&mut self, other: char, line: u32) -> Result<Token, String> {
        let code = other as u32;
        if self.signatures_mode && code >= 0x80 && self.is_in_sub_signature_param_start() {
            self.bump();
            self.expect_term = false;
            self.prev_word = None;
            return Ok(Token {
                kind: TokenKind::Ident(other.to_string()),
                line,
            });
        }
        if self.utf8_from_hint_h && (0x80..=0xFF).contains(&code) {
            return Err(self.format_malformed_utf8_err(code as u8, line));
        }
        let mut ls = self.pos;
        while ls > 0 && self.chars[ls - 1] != '\n' {
            ls -= 1;
        }
        let before_start = ls.max(self.pos.saturating_sub(10));
        let before: String = self.chars[before_start..self.pos].iter().collect();
        let col = self.pos - ls + 1;
        let hex = if other == '\u{10FFFE}' {
            if let Some(seq_len) = self.try_ext_utf8_sentinel_len_cold() {
                let hex_str: String = self.chars[self.pos + 3..self.pos + seq_len - 1]
                    .iter()
                    .collect();
                if let Ok(cp) = u64::from_str_radix(&hex_str, 16) {
                    format!("\\x{{{:x}}}", cp)
                } else {
                    format!("\\x{{{:x}}}", code)
                }
            } else {
                format!("\\x{{{:x}}}", code)
            }
        } else if (self.utf8_mode && (code == 0 || code >= 0x80)) || code > 0xFF {
            format!("\\x{{{:x}}}", code)
        } else {
            format!("\\x{:02X}", code)
        };
        let unrec = format!(
            "Unrecognized character {}; marked by <-- HERE after {}<-- HERE near column {} at - line {}.",
            hex, before, col, line
        );
        if !self.pending_bareword_diags.is_empty() {
            return Err(format!(
                "{}\n{}",
                self.pending_bareword_diags.join("\n"),
                unrec
            ));
        }
        Err(unrec)
    }

    fn lex_number(&mut self, expect: bool) -> Result<TokenKind, String> {
        let start = self.pos;
        if let Some(first @ '0'..='9') = (self.begin_overload_const.is_none()
            && self.prev_word.as_deref() != Some("require"))
        .then(|| self.peek())
        .flatten()
        {
            let mut val: u64 = (first as u8 - b'0') as u64;
            let mut digits = 1usize;
            self.bump();
            let mut ok_fast = true;
            if first == '0' {
                if matches!(self.peek(), Some('0'..='9' | 'x' | 'X' | 'b' | 'B' | 'o' | 'O' | '_')) {
                    ok_fast = false;
                }
            } else {
                while let Some(c @ '0'..='9') = self.peek() {
                    if digits >= 18 {
                        ok_fast = false;
                        break;
                    }
                    val = val * 10 + (c as u8 - b'0') as u64;
                    digits += 1;
                    self.bump();
                }
            }
            if ok_fast {
                match self.peek() {
                    Some('.' | 'e' | 'E' | 'p' | 'P' | '_') => {}
                    Some(c) if c.is_ascii_alphabetic() => {}
                    _ => return Ok(TokenKind::Int(val as i64)),
                }
            }
            self.pos = start;
        }
        self.lex_number_slow_cold(expect)
    }

    #[inline(never)]
    fn lex_number_slow_cold(&mut self, expect: bool) -> Result<TokenKind, String> {
        let start = self.pos;
        if self.peek() == Some('0') {
            match self.peek_at(1) {
                Some(prefix_ch @ ('x' | 'X')) => {
                    self.bump();
                    self.bump();
                    let mut hex = String::new();
                    let mut saw_underscore = false;
                    while let Some(c) = self.peek() {
                        if c.is_ascii_hexdigit() {
                            hex.push(c);
                            self.bump();
                        } else if c == '_' {
                            saw_underscore = true;
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    // Hexadecimal floating-point literal: `0x1.fp-2`, `0x0p0`, `0x1.0P+4`
                    // Per Perl 5 grammar, a `p`/`P` exponent is REQUIRED for a hex float;
                    // without `p`/`P`, `0xc.3` is `0xc . 3` (string concatenation `"123"`).
                    let has_hex_exp = {
                        let mut k = 0usize;
                        let mut has_frac_digit = false;
                        if self.peek_at(k) == Some('.')
                            && self.peek_at(k + 1) != Some('.')
                            && self.peek_at(k + 1) != Some('_')
                        {
                            k += 1;
                            while let Some(c) = self.peek_at(k) {
                                if c.is_ascii_hexdigit() {
                                    has_frac_digit = true;
                                    k += 1;
                                } else if c == '_' {
                                    k += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        (!hex.is_empty() || has_frac_digit)
                            && matches!(self.peek_at(k), Some('p' | 'P'))
                            && {
                                let mut ek = k + 1;
                                if matches!(self.peek_at(ek), Some('+' | '-')) {
                                    ek += 1;
                                }
                                self.peek_at(ek).is_some_and(|c| c.is_ascii_digit())
                            }
                    };
                    if has_hex_exp {
                        let mut frac = String::new();
                        if self.peek() == Some('.') {
                            self.bump();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_hexdigit() {
                                    frac.push(c);
                                    self.bump();
                                } else if c == '_' {
                                    self.bump();
                                } else {
                                    break;
                                }
                            }
                        }
                        if hex.is_empty() && frac.is_empty() {
                            return Err(format!("Missing hexadecimal digits in floating point literal at line {}", self.line));
                        }
                        let mut exp: i64 = 0;
                        if matches!(self.peek(), Some('p' | 'P')) {
                            self.bump();
                            let neg_exp = if self.peek() == Some('-') {
                                self.bump();
                                true
                            } else {
                                if self.peek() == Some('+') {
                                    self.bump();
                                }
                                false
                            };
                            let mut exp_str = String::new();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_digit() {
                                    exp_str.push(c);
                                    self.bump();
                                } else if c == '_' {
                                    self.bump();
                                } else {
                                    break;
                                }
                            }
                            if exp_str.is_empty() {
                                return Err(format!("Missing exponent in hexadecimal floating point literal at line {}", self.line));
                            }
                            let e_abs = exp_str.parse::<i64>().unwrap_or(i64::MAX / 4);
                            exp = if neg_exp { -e_abs } else { e_abs };
                        }
                        // Exact binary mantissa + exponent normalization so fractional hex floats
                        // like `0x0.0001p1025` (= 2^1009) never prematurely overflow on raw `exp`.
                        let mut mant: u64 = 0;
                        let mut bits_used: u32 = 0;
                        let mut eff_exp: i64 = exp;
                        let mut sticky = false;
                        let mut guard = false;
                        let mut round_bit = false;
                        let mut extra_bits: u32 = 0;
                        let mut mantissa_overflow = false;
                        let mut feed_nibble = |nib: u32, is_frac: bool, is_last_frac_nib: bool| {
                            let min_bit_i: u32 = if is_frac && is_last_frac_nib && nib != 0 {
                                nib.trailing_zeros()
                            } else {
                                0
                            };
                            for bit_i in (0..4).rev() {
                                let bit = ((nib >> bit_i) & 1) as u64;
                                if bits_used == 0 {
                                    if bit == 0 {
                                        if is_frac {
                                            eff_exp -= 1;
                                        }
                                        continue;
                                    }
                                    mant = 1;
                                    bits_used = 1;
                                    if is_frac {
                                        eff_exp -= 1;
                                    }
                                } else if bits_used < 53 {
                                    mant = (mant << 1) | bit;
                                    bits_used += 1;
                                    if is_frac {
                                        eff_exp -= 1;
                                    }
                                } else {
                                    if !is_frac {
                                        eff_exp += 1;
                                    }
                                    if bit_i >= min_bit_i {
                                        mantissa_overflow = true;
                                    }
                                    if extra_bits == 0 {
                                        guard = bit != 0;
                                    } else if extra_bits == 1 {
                                        round_bit = bit != 0;
                                    } else if bit != 0 {
                                        sticky = true;
                                    }
                                    extra_bits = extra_bits.saturating_add(1);
                                }
                            }
                        };
                        for ch in hex.chars() {
                            feed_nibble(ch.to_digit(16).unwrap_or(0), false, false);
                        }
                        let frac_len = frac.len();
                        for (fi, ch) in frac.chars().enumerate() {
                            feed_nibble(ch.to_digit(16).unwrap_or(0), true, fi + 1 == frac_len);
                        }
                        let fval = if bits_used == 0 {
                            0.0
                        } else {
                            if mantissa_overflow {
                                self.warnings.push((
                                    self.line,
                                    "Hexadecimal float: mantissa overflow".to_owned(),
                                ));
                            }
                            // Round to nearest even on 53-bit significand
                            if guard && (round_bit || sticky || (mant & 1) != 0) {
                                mant += 1;
                                if mant == (1u64 << 53) {
                                    mant >>= 1;
                                    eff_exp += 1;
                                }
                            }
                            // Value = mant * 2^eff_exp where 2^(bits_used-1) <= mant < 2^bits_used
                            let top_exp = eff_exp + (bits_used as i64 - 1);
                            if top_exp > 1023 {
                                self.warnings.push((
                                    self.line,
                                    "Hexadecimal float: exponent overflow".to_owned(),
                                ));
                                f64::INFINITY
                            } else if exp < -1022 {
                                self.warnings.push((
                                    self.line,
                                    "Hexadecimal float: exponent underflow".to_owned(),
                                ));
                                if top_exp < -1075 {
                                    0.0
                                } else {
                                    let mut v = mant as f64;
                                    let mut rem = eff_exp;
                                    while rem < -512 {
                                        v *= 2.0f64.powi(-512);
                                        rem += 512;
                                    }
                                    v * 2.0f64.powi(rem as i32)
                                }
                            } else if top_exp < -1075 {
                                0.0
                            } else {
                                // Scale in two bounded steps so 2.0f64.powi never overflows/underflows
                                let mut v = mant as f64;
                                let mut rem = eff_exp;
                                while rem > 512 {
                                    v *= 2.0f64.powi(512);
                                    rem -= 512;
                                }
                                while rem < -512 {
                                    v *= 2.0f64.powi(-512);
                                    rem += 512;
                                }
                                v * 2.0f64.powi(rem as i32)
                            }
                        };
                        self.check_trailing_float_bareword(start)?;
                        return Ok(TokenKind::Float(fval));
                    }
                    if self.peek() == Some('.')
                        && self.peek_at(1) != Some('.')
                        && self.peek_at(1) != Some('_')
                    {
                        let mut k = 1usize;
                        let mut saw_frac_hex = false;
                        while let Some(c) = self.peek_at(k) {
                            if c.is_ascii_hexdigit() {
                                saw_frac_hex = true;
                                k += 1;
                            } else if c == '_' {
                                k += 1;
                            } else {
                                break;
                            }
                        }
                        if saw_frac_hex && matches!(self.peek_at(k), Some('p' | 'P')) {
                            for _ in 0..k {
                                self.bump();
                            }
                            let mut bad = String::new();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    bad.push(c);
                                    self.bump();
                                } else {
                                    break;
                                }
                            }
                            let l = self.line;
                            return Err(format!(
                                "\x01LEXWARN:{l}:Bareword found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"{bad}\""
                            ));
                        }
                    }
                    if matches!(self.peek(), Some('p' | 'P')) {
                        let mut bad = String::new();
                        while let Some(c) = self.peek() {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                bad.push(c);
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        let l = self.line;
                        return Err(format!(
                            "\x01LEXWARN:{l}:Bareword found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"0x{hex}{bad}\""
                        ));
                    }
                    if !hex.is_empty()
                        && self.peek().is_some_and(|c| {
                            c.is_ascii_alphabetic() && c != 'x' && c != 'X'
                        })
                    {
                        let tlen = self.tokens.len();
                        let allow_fc_star_oct = prefix_ch == 'x'
                            && hex == "0"
                            && matches!(self.peek(), Some('o' | 'O'))
                            && self.saw_feature_fc
                            && !self.force_active_fc_mode
                            && tlen >= 3
                            && matches!(self.tokens[tlen - 1].kind, TokenKind::Star)
                            && matches!(
                                &self.tokens[tlen - 2].kind,
                                TokenKind::Regex(rx)
                                    if rx.pattern.is_empty()
                                        && !rx.flags.is_empty()
                                        && self.declared_subs_lex.iter().any(|s| s == &rx.flags)
                                        && !self.const_subs.iter().any(|s| s == &rx.flags)
                            )
                            && matches!(&self.tokens[tlen - 3].kind, TokenKind::Ident(w) if w == "fc");
                        if !allow_fc_star_oct {
                            let mut bad = String::new();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    bad.push(c);
                                    self.bump();
                                } else {
                                    break;
                                }
                            }
                            let l = self.line;
                            return Err(format!(
                                "\x01LEXWARN:{l}:Bareword found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"0x{hex}{bad}\""
                            ));
                        }
                    }
                    if hex.is_empty() {
                        if self.peek() == Some('.') {
                            return Err(format!("Bareword found where operator expected at line {}", self.line));
                        }
                        if !expect
                            && self.peek() == Some('@')
                            && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Int(0)))
                        {
                            let l = self.line;
                            return Err(format!(
                                "Number found where operator expected at - line {l}, near \"0 0{prefix_ch}\"\n\t(Missing operator before  0{prefix_ch}?)\nArray found where operator expected at - line {l}, near \"0{prefix_ch}@\n;\"\n\t(Missing operator before ;?)\nNo digits found for hexadecimal literal at - line {l}, near \"0 0{prefix_ch}@\"\nsyntax error at - line {l}, near \"0 0{prefix_ch}\"\nExecution of - aborted due to compilation errors."
                            ));
                        }
                        self.record_incomplete_radix_lit_cold(prefix_ch, saw_underscore, self.line);
                    }
                    if matches!(self.begin_overload_const, Some((OverloadConstKind::Binary, _))) && !hex.is_empty() {
                        let raw: String = self.chars[start..self.pos].iter().collect();
                        self.record_overload_const_err_cold(&raw, "at end of line", self.line);
                    }
                    if let Ok(val) = i64::from_str_radix(&hex, 16) {
                        return Ok(TokenKind::Int(val));
                    }
                    if let Ok(u) = u64::from_str_radix(&hex, 16) {
                        return Ok(self.emit_u64_lit_cold(u));
                    }
                    return Ok(TokenKind::Int(0));
                }
                Some(prefix_ch @ ('b' | 'B')) => {
                    self.bump();
                    self.bump();
                    let mut bin = String::new();
                    let mut saw_underscore = false;
                    while let Some(c) = self.peek() {
                        if c == '0' || c == '1' {
                            bin.push(c);
                            self.bump();
                        } else if c == '_' {
                            saw_underscore = true;
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if let Some(fval) = self.maybe_lex_radix_float(2, &bin) {
                        self.check_trailing_float_bareword(start)?;
                        return Ok(TokenKind::Float(fval));
                    }
                    if bin.is_empty() && !matches!(self.peek(), Some('.' | 'p' | 'P')) {
                        self.record_incomplete_radix_lit_cold(prefix_ch, saw_underscore, self.line);
                    }
                    if matches!(self.begin_overload_const, Some((OverloadConstKind::Binary, _))) && !bin.is_empty() {
                        let raw: String = self.chars[start..self.pos].iter().collect();
                        self.record_overload_const_err_cold(&raw, "at end of line", self.line);
                    }
                    if let Ok(val) = i64::from_str_radix(&bin, 2) {
                        return Ok(TokenKind::Int(val));
                    }
                    if let Ok(u) = u64::from_str_radix(&bin, 2) {
                        return Ok(self.emit_u64_lit_cold(u));
                    }
                    return Ok(TokenKind::Int(0));
                }
                Some('o') | Some('O') => {
                    self.bump();
                    self.bump();
                    let mut oct = String::new();
                    while let Some(ch) = self.peek() {
                        if ('0'..='7').contains(&ch) {
                            oct.push(ch);
                            self.bump();
                        } else if ch == '_' {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if matches!(self.peek(), Some('8' | '9')) {
                        let bad_c = self.peek().unwrap_or('8');
                        let mut k = self.pos;
                        while k < self.chars.len()
                            && (self.chars[k].is_ascii_digit() || self.chars[k] == '_')
                        {
                            k += 1;
                        }
                        let is_float_lit = matches!(self.chars.get(k), Some('e' | 'E'))
                            || (self.chars.get(k) == Some(&'.')
                                && self.chars.get(k + 1) != Some(&'.'));
                        if !is_float_lit {
                            return Err(format!(
                                "Illegal octal digit '{}' at - line {}",
                                bad_c, self.line
                            ));
                        }
                    }
                    if let Some(fval) = self.maybe_lex_radix_float(8, &oct) {
                        self.check_trailing_float_bareword(start)?;
                        return Ok(TokenKind::Float(fval));
                    }
                    if let Ok(val) = i64::from_str_radix(&oct, 8) {
                        return Ok(TokenKind::Int(val));
                    }
                    if let Ok(u) = u64::from_str_radix(&oct, 8) {
                        return Ok(self.emit_u64_lit_cold(u));
                    }
                    return Ok(TokenKind::Int(0));
                }
                Some(c) if ('0'..='7').contains(&c) || c == '_' => {
                    self.bump();
                    let mut oct = String::new();
                    while let Some(ch) = self.peek() {
                        if ('0'..='7').contains(&ch) {
                            oct.push(ch);
                            self.bump();
                        } else if ch == '_' {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if matches!(self.peek(), Some('8' | '9')) {
                        let bad_c = self.peek().unwrap_or('8');
                        let mut k = self.pos;
                        while k < self.chars.len()
                            && (self.chars[k].is_ascii_digit() || self.chars[k] == '_')
                        {
                            k += 1;
                        }
                        let is_float_lit = matches!(self.chars.get(k), Some('e' | 'E'))
                            || (self.chars.get(k) == Some(&'.')
                                && self.chars.get(k + 1) != Some(&'.'));
                        if !is_float_lit {
                            return Err(format!(
                                "Illegal octal digit '{}' at - line {}",
                                bad_c, self.line
                            ));
                        }
                    }
                    if let Some(fval) = self.maybe_lex_radix_float(8, &oct) {
                        self.check_trailing_float_bareword(start)?;
                        return Ok(TokenKind::Float(fval));
                    }
                    if let Ok(val) = i64::from_str_radix(&oct, 8) {
                        return Ok(TokenKind::Int(val));
                    }
                    if let Ok(u) = u64::from_str_radix(&oct, 8) {
                        return Ok(self.emit_u64_lit_cold(u));
                    }
                    return Ok(TokenKind::Int(0));
                }
                Some(c @ ('8' | '9')) => {
                    let mut k = self.pos;
                    while k < self.chars.len()
                        && (self.chars[k].is_ascii_digit() || self.chars[k] == '_')
                    {
                        k += 1;
                    }
                    let is_float_lit = matches!(self.chars.get(k), Some('e' | 'E'))
                        || (self.chars.get(k) == Some(&'.')
                            && self.chars.get(k + 1) != Some(&'.'));
                    if !is_float_lit {
                        return Err(format!(
                            "Illegal octal digit '{}' at - line {}",
                            c, self.line
                        ));
                    }
                }
                _ => {}
            }
        }

        let mut buf = String::new();
        let mut is_float = false;
        let mut had_underscore = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                buf.push(c);
                self.bump();
            } else if c == '_' {
                had_underscore = true;
                self.bump();
            } else {
                break;
            }
        }
        let allow_fc_star_dot_rhs = !had_underscore
            && !(buf.len() > 1 && buf.starts_with('0'))
            && self.saw_feature_fc
            && !self.force_active_fc_mode
            && self.tokens.len() >= 3
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::Star)
            && matches!(
                &self.tokens[self.tokens.len() - 2].kind,
                TokenKind::Regex(rx)
                    if rx.pattern.is_empty()
                        && !rx.flags.is_empty()
                        && self.declared_subs_lex.iter().any(|s| s == &rx.flags)
                        && !self.const_subs.iter().any(|s| s == &rx.flags)
            )
            && matches!(&self.tokens[self.tokens.len() - 3].kind, TokenKind::Ident(w) if w == "fc");

        // Decimal point (don't eat `..` range operator!)
        if self.peek() == Some('.') && self.peek_at(1) != Some('.') {
            if self
                .peek_at(1)
                .map(|c| c.is_ascii_digit() || c == '_')
                .unwrap_or(false)
            {
                is_float = true;
                buf.push('.');
                self.bump();
                let frac_start = buf.len();
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        buf.push(c);
                        self.bump();
                    } else if c == '_' {
                        self.bump();
                    } else {
                        break;
                    }
                }
                // Classic Perl multi-segment v-string without leading `v`, e.g. `5.34.1`
                if self.peek() == Some('.')
                    && self
                        .peek_at(1)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                {
                    let dot_pos = frac_start - 1;
                    let mut vs = String::new();
                    if let Ok(n) = buf[..dot_pos].parse::<u32>() {
                        if let Some(ch) = char::from_u32(n) {
                            vs.push(ch);
                        }
                    }
                    if let Ok(n) = buf[frac_start..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(n) {
                            vs.push(ch);
                        }
                    }
                    while self.peek() == Some('.')
                        && self
                            .peek_at(1)
                            .map(|c| c.is_ascii_digit())
                            .unwrap_or(false)
                    {
                        self.bump();
                        let mut seg = String::new();
                        while let Some(d) = self.peek() {
                            if d.is_ascii_digit() {
                                seg.push(d);
                                self.bump();
                            } else if d == '_' {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        if let Ok(n) = seg.parse::<u32>() {
                            if let Some(ch) = char::from_u32(n) {
                                vs.push(ch);
                            }
                        }
                    }
                    return Ok(TokenKind::VStr(vs));
                }
            } else if matches!(self.peek_at(1), Some('e' | 'E')) {
                let mut wk = 1usize;
                let mut e_word = String::new();
                while let Some(c) = self.peek_at(wk) {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        e_word.push(c);
                        wk += 1;
                    } else {
                        break;
                    }
                }
                if e_word == "eq" {
                    // Classic Perl trailing-dot float before string-equality operator: `1.eq "1"` == `1.0 eq "1"`
                    is_float = true;
                    buf.push('.');
                    self.bump();
                } else {
                    let mut elook = 2usize;
                    if matches!(self.peek_at(elook), Some('+' | '-')) {
                        elook += 1;
                    }
                    while self.peek_at(elook) == Some('_') {
                        elook += 1;
                    }
                    if self
                        .peek_at(elook)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                    {
                        // Classic Perl trailing-dot float with exponent: `1.e1`, `1.E1`, `1.e+1`, `1.e-1`, `1.e_1`, `1_.e1`
                        is_float = true;
                        buf.push('.');
                        self.bump();
                    } else if allow_fc_star_dot_rhs {
                        is_float = true;
                        buf.push('.');
                        self.bump();
                    } else {
                        self.bump(); // '.'
                        let mut bad = String::new();
                        while let Some(c) = self.peek() {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                bad.push(c);
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        let l = self.line;
                        return Err(format!(
                            "Bareword found where operator expected at - line {l}, near \"{buf}.{bad}\"\n\t(Missing operator before {bad}?)\nsyntax error at - line {l}, near \"{buf}.{bad}\"\nExecution of - aborted due to compilation errors."
                        ));
                    }
                }
            } else if !allow_fc_star_dot_rhs
                && (matches!(self.peek_at(1), Some('p' | 'P'))
                    || (self.peek_at(1) == Some('_') && {
                        let mut k = 2usize;
                        while matches!(self.peek_at(k), Some('0'..='9' | '_')) {
                            k += 1;
                        }
                        matches!(self.peek_at(k), Some('p' | 'P'))
                    }))
            {
                self.bump(); // '.'
                let mut bad = String::new();
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        bad.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                let l = self.line;
                return Err(format!(
                    "Bareword found where operator expected at - line {l}, near \"{buf}.{bad}\"\n\t(Missing operator before {bad}?)\nsyntax error at - line {l}, near \"{buf}.{bad}\"\nExecution of - aborted due to compilation errors."
                ));
            } else {
                // Classic Perl trailing dot float literal: `1.` == `1.0`
                is_float = true;
                buf.push('.');
                self.bump();
            }
        }
        // Exponent
        if matches!(self.peek(), Some('e') | Some('E')) {
            let mut look = 1;
            if matches!(self.peek_at(look), Some('+') | Some('-')) {
                look += 1;
            }
            while self.peek_at(look) == Some('_') {
                look += 1;
            }
            if self
                .peek_at(look)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                is_float = true;
                if let Some(ec) = self.bump() {
                    buf.push(ec);
                }
                if matches!(self.peek(), Some('+') | Some('-')) {
                    if let Some(sc) = self.bump() {
                        buf.push(sc);
                    }
                }
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        buf.push(c);
                        self.bump();
                    } else if c == '_' {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
        }

        let allow_fc_star_oct_frac = !is_float
            && !buf.is_empty()
            && buf.bytes().all(|b| (b'0'..=b'7').contains(&b))
            && self.saw_feature_fc
            && !self.force_active_fc_mode
            && self.tokens.len() >= 6
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::Dot)
            && matches!(
                &self.tokens[self.tokens.len() - 2].kind,
                TokenKind::Ident(ow)
                    if (ow.starts_with('o') || ow.starts_with('O'))
                        && ow.len() >= 2
                        && ow[1..].bytes().all(|b| (b'0'..=b'7').contains(&b) || b == b'_')
                        && ow[1..].bytes().any(|b| (b'0'..=b'7').contains(&b))
            )
            && matches!(self.tokens[self.tokens.len() - 3].kind, TokenKind::Int(0))
            && matches!(self.tokens[self.tokens.len() - 4].kind, TokenKind::Star)
            && matches!(
                &self.tokens[self.tokens.len() - 5].kind,
                TokenKind::Regex(rx)
                    if rx.pattern.is_empty()
                        && !rx.flags.is_empty()
                        && self.declared_subs_lex.iter().any(|s| s == &rx.flags)
                        && !self.const_subs.iter().any(|s| s == &rx.flags)
            )
            && matches!(&self.tokens[self.tokens.len() - 6].kind, TokenKind::Ident(w) if w == "fc");

        let allow_fc_star_dot_p = is_float && buf.ends_with('.') && allow_fc_star_dot_rhs;

        if !allow_fc_star_oct_frac && !allow_fc_star_dot_p && matches!(self.peek(), Some('p' | 'P')) {
            let mut look = 1usize;
            if matches!(self.peek_at(look), Some('+' | '-')) {
                look += 1;
            }
            let after_dot = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Dot));
            if is_float
                || after_dot
                || self.peek_at(look).is_some_and(|c| c.is_ascii_digit())
            {
                let mut bad = String::new();
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        bad.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                let l = self.line;
                if is_float || after_dot {
                    return Err(format!(
                        "Bareword found where operator expected at - line {l}, near \"{buf}{bad}\"\n\t(Missing operator before {bad}?)\nsyntax error at - line {l}, near \"{buf}{bad}\"\nExecution of - aborted due to compilation errors."
                    ));
                }
                return Err(format!(
                    "\x01LEXWARN:{l}:Number found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"{buf}{bad}\""
                ));
            }
        }

        if !allow_fc_star_dot_p && is_float && self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            let mut look = 0usize;
            let mut tail_word = String::new();
            while let Some(c) = self.peek_at(look) {
                if c.is_ascii_alphanumeric() || c == '_' {
                    tail_word.push(c);
                    look += 1;
                } else {
                    break;
                }
            }
            let is_valid_op = matches!(
                tail_word.as_str(),
                "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "and" | "or" | "xor" | "isa"
                    | "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "x"
            ) || (tail_word.starts_with('x')
                && tail_word.len() >= 2
                && tail_word.as_bytes()[1].is_ascii_digit());
            if !is_valid_op {
                for _ in 0..look {
                    self.bump();
                }
                let l = self.line;
                return Err(format!(
                    "Bareword found where operator expected at - line {l}, near \"{buf}{tail_word}\"\n\t(Missing operator before {tail_word}?)\nsyntax error at - line {l}, near \"{buf}{tail_word}\"\nExecution of - aborted due to compilation errors."
                ));
            }
        }
        if !allow_fc_star_dot_p
            && is_float
            && (matches!(
                self.peek(),
                Some('"' | '\'' | '$' | '@' | '(' | '[' | '{' | '`' | '\\')
            ) || (self.peek() == Some('~') && self.peek_at(1) != Some('~'))
                || (self.peek() == Some('!') && !matches!(self.peek_at(1), Some('=' | '~'))))
        {
            let ch = self.peek().unwrap_or('(');
            let l = self.line;
            return Err(format!(
                "syntax error at - line {l}, near \"{buf}{ch}\"\nExecution of - aborted due to compilation errors."
            ));
        }

        if !is_float && self.prev_word.as_deref() == Some("require") {
            if self.peek().is_some_and(|c| self.is_ident_start(c)) {
                let mut bad = String::new();
                while let Some(c) = self.peek() {
                    if self.is_ident_cont(c) || c == ':' {
                        bad.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                return Err(format!(
                    "syntax error at - line {}, near \"{}{}\"",
                    self.line, buf, bad
                ));
            }
        }

        if is_float {
            if matches!(self.begin_overload_const, Some((OverloadConstKind::Float, _))) {
                self.record_overload_const_err_cold(&buf, "at end of line", self.line);
            }
            let f = buf
                .parse::<f64>()
                .map_err(|_| format!("Invalid float '{}' at line {}", buf, self.line))?;
            Ok(TokenKind::Float(f))
        } else {
            if matches!(self.begin_overload_const, Some((OverloadConstKind::Integer, _))) {
                self.record_overload_const_err_cold(&buf, "at end of line", self.line);
            }
            if let Ok(i) = buf.parse::<i64>() {
                Ok(TokenKind::Int(i))
            } else if let Ok(u) = buf.parse::<u64>() {
                Ok(self.emit_u64_lit_cold(u))
            } else {
                let _ = start;
                let f = buf.parse::<f64>().unwrap_or(0.0);
                Ok(TokenKind::Float(f))
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn emit_u64_lit_cold(&mut self, u: u64) -> TokenKind {
        let line = self.line;
        self.pending_tokens.push(Token {
            kind: TokenKind::RParen,
            line,
        });
        self.pending_tokens.push(Token {
            kind: TokenKind::Str(u.to_string()),
            line,
        });
        self.pending_tokens.push(Token {
            kind: TokenKind::Plus,
            line,
        });
        self.pending_tokens.push(Token {
            kind: TokenKind::Int(0),
            line,
        });
        self.pending_tokens.push(Token {
            kind: TokenKind::LParen,
            line,
        });
        TokenKind::Plus
    }

    fn read_qualified_ident(&mut self) -> String {
        self.read_qualified_ident_inner(true)
    }

    fn read_qualified_ident_inner(&mut self, allow_quotelike_apostrophe: bool) -> String {
        let mut s = String::new();
        while let Some(ch) = self.peek() {
            if self.is_ident_cont(ch) {
                s.push(ch);
                self.bump();
            } else if ch == ':' && self.peek_at(1) == Some(':') {
                let is_quotelike_ctx = !matches!(
                    self.prev_word.as_deref(),
                    Some("package" | "sub")
                ) && !matches!(
                    self.tokens.last().map(|t| &t.kind),
                    Some(TokenKind::Arrow | TokenKind::Amp)
                );
                if (!allow_quotelike_apostrophe || is_quotelike_ctx)
                    && matches!(s.as_str(), "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y")
                {
                    break;
                }
                while self.peek() == Some(':') && self.peek_at(1) == Some(':') {
                    self.bump();
                    self.bump();
                    s.push_str("::");
                }
            } else if ch == '\''
                && self
                    .peek_at(1)
                    .map(|c| self.is_ident_start(c))
                    .unwrap_or(false)
            {
                if !allow_quotelike_apostrophe
                    && matches!(
                        s.as_str(),
                        "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y"
                            | "eval" | "print" | "say" | "die" | "warn" | "return" | "do"
                            | "require" | "use" | "no" | "if" | "unless" | "while" | "until"
                            | "for" | "foreach" | "grep" | "map" | "sort" | "split" | "join"
                            | "push" | "pop" | "shift" | "unshift" | "defined" | "undef"
                            | "ref" | "bless" | "tie" | "untie" | "open" | "close" | "length"
                            | "substr" | "index" | "rindex" | "sprintf" | "printf" | "pack"
                            | "unpack" | "chr" | "ord" | "hex" | "oct" | "int" | "abs"
                            | "scalar" | "keys" | "values" | "each" | "exists" | "delete"
                    )
                {
                    break;
                }
                // Classic Perl 4/5 package separator `Foo'bar`
                s.push_str("::");
                self.bump();
            } else {
                break;
            }
        }
        s
    }

    fn read_var_name(&mut self, sigil: char) -> String {
        let Some(ch) = self.peek() else {
            return String::new();
        };
        if self.is_ident_start(ch) {
            return self.read_qualified_ident();
        }
        if ch == ':' && self.peek_at(1) == Some(':') {
            return self.read_qualified_ident();
        }
        if ch.is_ascii_digit() && sigil == '$' {
            let mut digits = String::new();
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    digits.push(d);
                    self.bump();
                } else {
                    break;
                }
            }
            return digits;
        }
        if ch == '^' {
            self.bump();
            if let Some(c) = self.peek() {
                if c.is_ascii_alphabetic() || matches!(c, '[' | '\\' | ']' | '^' | '_' | '?') {
                    self.bump();
                    return format!("^{}", c);
                }
            }
            return "^".to_owned();
        }
        // Single punctuation variable (`$_`, `$!`, `$@`, `$$`, `$/`, `$\`, `$,`, `$"`, `$|`, `$.`, `$&`, `` $` ``, `$'`, `$+`, `$?`, `$]`, `$(`, `$)`, `$}`, etc.)
        if matches!(
            ch,
            '_' | '!' | '@' | '?' | '$' | '.' | '/' | '\\' | ',' | '"' | '|' | '&' | '`' | '\''
                | '+' | '-' | ']' | '[' | ';' | ':' | '<' | '>' | '%' | '=' | '~' | '#' | '*'
                | '}'
        ) || (sigil == '$' && matches!(ch, '(' | ')'))
            || (!self.utf8_mode && (0xA1..=0xFF).contains(&(ch as u32)) && ch != '\u{00AD}')
        {
            self.bump();
            return ch.to_string();
        }
        String::new()
    }

    #[cold]
    #[inline(never)]
    fn lex_format_decl(&mut self) -> Result<Option<TokenKind>, String> {
        let saved_pos = self.pos;
        let saved_line = self.line;
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.bump();
        }
        let fmt_name = if self.peek().map(|c| self.is_ident_start(c)).unwrap_or(false) {
            self.read_qualified_ident()
        } else {
            "STDOUT".to_owned()
        };
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.bump();
        }
        if self.peek() == Some('=') && self.peek_at(1) != Some('>') && self.peek_at(1) != Some('=') {
            self.bump(); // '='
            while matches!(self.peek(), Some(' ') | Some('\t')) {
                self.bump();
            }
            if self.peek() == Some('#') {
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.bump();
                }
            }
            if self.peek() == Some('\r') {
                self.bump();
            }
            if self.peek() == Some('\n') {
                self.bump();
                let mut body = String::new();
                let mut nested_formats: usize = 0;
                let mut terminated = false;
                let mut pod_cut_line: Option<u32> = None;
                loop {
                    if self.pos >= self.chars.len() {
                        break;
                    }
                    let cur_line = self.line;
                    let mut line_s = String::new();
                    while let Some(c) = self.bump() {
                        if c == '\n' {
                            break;
                        }
                        if c != '\r' {
                            line_s.push(c);
                        }
                    }
                    if line_s == "=cut" || line_s.starts_with("=cut ") || line_s.starts_with("=cut\t") {
                        pod_cut_line = Some(cur_line);
                    }
                    if line_s == "." {
                        if nested_formats == 0 {
                            terminated = true;
                            break;
                        }
                        nested_formats -= 1;
                        body.push_str(".\n");
                        continue;
                    }
                    let tr = line_s.trim();
                    if tr.starts_with("format")
                        && tr
                            .as_bytes()
                            .get(6)
                            .map(|&b| b.is_ascii_whitespace() || b == b'=')
                            .unwrap_or(false)
                    {
                        let no_comment = tr.split('#').next().unwrap_or("").trim_end();
                        if no_comment.ends_with('=') && !no_comment.ends_with("==") && !no_comment.ends_with("!=") {
                            nested_formats += 1;
                        }
                    }
                    body.push_str(&line_s);
                    body.push('\n');
                }
                if !terminated {
                    if let Some(cl) = pod_cut_line {
                        return Err(format!(
                            "syntax error at - line {}, next token ???\nExecution of - aborted due to compilation errors.",
                            cl
                        ));
                    }
                    return Err(format!(
                        "Format not terminated at - line {}, at end of line",
                        saved_line
                    ));
                }
                self.expect_term = true;
                self.prev_word = None;
                return Ok(Some(TokenKind::FormatDecl(Box::new((fmt_name, body)))));
            }
        }
        self.pos = saved_pos;
        self.line = saved_line;
        Ok(None)
    }

    fn lex_word_or_quotelike(&mut self, expect: bool) -> Result<TokenKind, String> {
        let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
        let after_sub = matches!(
            self.prev_word.as_deref(),
            Some("sub" | "package" | "use" | "no" | "require" | "goto")
        );
        let word_start = self.pos;
        let word = self.read_qualified_ident_inner(after_arrow || after_sub);

        if word == "_" && self.is_after_filetest_for_underscore() {
            self.expect_term = false;
            self.prev_word = None;
            return Ok(TokenKind::Str("_".to_owned()));
        }

        if word == "package" && !after_arrow {
            self.const_subs.clear();
            self.declared_subs_lex.clear();
        }
        if self.prev_word.as_deref() == Some("sub")
            && !after_arrow
            && !word.contains("::")
            && !self.declared_subs_lex.iter().any(|s| s == &word)
        {
            self.declared_subs_lex.push(word.clone());
        }
        if word == "utf8" {
            if self.prev_word.as_deref() == Some("use") {
                self.utf8_mode = true;
            } else if self.prev_word.as_deref() == Some("no") {
                self.utf8_mode = false;
            }
        }
        if word.ends_with("::")
            || (self.peek() == Some('\'')
                && (!expect || self.peek_at(1) == Some('\'')))
            || (self.prev_word.as_deref() == Some("require") && self.peek() == Some('\0'))
            || (self.prev_word.as_deref() == Some("sub") && word.starts_with('v'))
            || (word == "sub" && !after_arrow)
            || (!expect
                && !after_arrow
                && !after_sub
                && word.starts_with('x')
                && word.len() >= 2
                && word.as_bytes()[1].is_ascii_digit()
                && !(self.exact_feature_mode
                    && !self.declared_subs_lex.iter().any(|s| s == &word)
                    && !self.const_subs.iter().any(|s| s == &word)
                    && matches!(
                        self.tokens.last().map(|t| &t.kind),
                        Some(TokenKind::Ident(p))
                            if !self.declared_subs_lex.iter().any(|s| s == p)
                                && !self.const_subs.iter().any(|s| s == p)
                                && !matches!(
                                    p.as_str(),
                                    "undef" | "__LINE__" | "__FILE__" | "__PACKAGE__" | "__SUB__"
                                )
                    )))
            || (word == "format" && !after_arrow && !after_sub)
            || (!after_arrow
                && !after_sub
                && matches!(
                    word.as_str(),
                    "__DATA__" | "__END__" | "CORE::__DATA__" | "CORE::__END__"
                ))
        {
            if let Some(tok) = self.lex_word_rare_cold(&word, word_start, expect, after_arrow, after_sub)? {
                return Ok(tok);
            }
        }

        // Check if followed by `=>` (skipping whitespace & `#...\n` comments when whitespace precedes `#`,
        // so `m#(.*)/#` keeps `#` as its regex delimiter instead of a comment!)
        let saved = self.pos;
        let saved_line = self.line;
        if self.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            self.skip_ws_and_comments_no_heredoc();
        }
        let followed_by_fat_arrow = self.peek() == Some('=') && self.peek_at(1) == Some('>');
        let followed_by_paren = self.peek() == Some('(');
        let after_ws_char = self.peek();
        let had_comment_or_nl = self.line != saved_line;
        self.pos = saved;
        self.line = saved_line;

        if !followed_by_fat_arrow
            && matches!(word.as_str(), "s" | "tr" | "y" | "m" | "qr" | "q" | "qq" | "qw" | "qx")
        {
            if let Some(tok) = self.try_lex_quotelike_word_cold(
                &word,
                expect,
                after_ws_char,
                had_comment_or_nl,
            )? {
                return Ok(tok);
            }
        }

        // Classic Perl v-strings (`v65`, `v35`, `v10`, `v5.34.1`, `v1.2_3`)
        if word.starts_with('v')
            && word.len() >= 2
            && word.as_bytes()[1].is_ascii_digit()
            && !followed_by_fat_arrow
        {
            if let Some(tok) = self.try_lex_vstring_cold(&word, after_ws_char) {
                return Ok(tok);
            }
        }

        if !expect && !after_arrow && !after_sub && !followed_by_fat_arrow && !self.in_attr_list {
            if let Some(err) = self.check_runaway_multiline_str_word_cold(&word, word_start) {
                return Err(err);
            }
            if word_start > 0
                && matches!(self.chars[word_start - 1], '"' | '\'')
                && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Str(_)))
                && !(self.tokens.len() >= 2
                    && matches!(&self.tokens[self.tokens.len() - 2].kind, TokenKind::Ident(s) if s == "sub"))
            {
                self.record_bareword_after_str_cold(&word, self.line);
            } else if !self.const_subs.is_empty()
                && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Ident(_)))
            {
                self.record_bareword_after_const_sub_cold(&word, self.line);
            }
        }

        // Update expect_term based on classic Perl keyword classification
        self.prev_word = Some(word.clone());
        if followed_by_fat_arrow {
            self.expect_term = false;
            return Ok(TokenKind::Ident(word));
        }

        // Check `x` / `x=` repetition operator in operator position
        if !expect && !followed_by_paren && word == "x" {
            if self.peek() == Some('=') && self.peek_at(1) != Some('>') {
                self.bump();
                self.expect_term = true;
                return Ok(TokenKind::XEq);
            }
            // handled in parser as operator when in infix position
            self.expect_term = true;
            return Ok(TokenKind::Ident(word));
        }

        // Check `isa` infix operator in operator position
        if !expect && !followed_by_paren && word == "isa" {
            self.expect_term = true;
            return Ok(TokenKind::Ident(word));
        }

        let prev_is_print_fh_intro = self.exact_feature_mode
            && expect
            && !after_arrow
            && !after_sub
            && !followed_by_paren
            && !followed_by_fat_arrow
            && !self.declared_subs_lex.iter().any(|s| s == &word)
            && !matches!(
                word.as_str(),
                "if" | "unless" | "while" | "until" | "for" | "foreach" | "my" | "our" | "local"
                    | "sub" | "do" | "eval" | "undef" | "not"
            )
            && match self.tokens.last().map(|t| &t.kind) {
                Some(TokenKind::Ident(p)) => {
                    matches!(p.as_str(), "print" | "printf" | "CORE::say")
                        || (p == "say" && self.feature_say)
                }
                Some(TokenKind::LParen) => {
                    self.tokens.len() >= 2
                        && matches!(
                            &self.tokens[self.tokens.len() - 2].kind,
                            TokenKind::Ident(p)
                                if matches!(p.as_str(), "print" | "printf" | "CORE::say")
                                    || (p == "say" && self.feature_say)
                        )
                }
                _ => false,
            };

        let prev_is_indirect_pkg_inv = self.exact_feature_mode
            && !after_arrow
            && !after_sub
            && !followed_by_fat_arrow
            && !followed_by_paren
            && self.peek() != Some('-')
            && !self.declared_subs_lex.iter().any(|s| s == &word)
            && !self.const_subs.iter().any(|s| s == &word)
            && (word.ends_with("::")
                || self
                    .declared_packages_lex
                    .iter()
                    .any(|p| p == word.trim_end_matches("::")))
            && matches!(
                self.tokens.last().map(|t| &t.kind),
                Some(TokenKind::Ident(p))
                    if !matches!(
                        p.as_str(),
                        "package" | "use" | "no" | "require" | "sub" | "my" | "our" | "local"
                            | "if" | "unless" | "while" | "until" | "for" | "foreach" | "return"
                            | "print" | "printf" | "CORE::say"
                    ) && !(p == "fc" && self.saw_feature_fc)
                        && !(p == "say" && self.feature_say)
                        && !(p == "state" && self.feature_state)
                        && !self.const_subs.iter().any(|s| s == p)
            );

        self.expect_term = matches!(
            word.as_str(),
            "return" | "print" | "printf" | "CORE::say" | "die" | "warn" | "if" | "unless" | "while"
                | "until" | "for" | "foreach" | "when" | "and" | "or" | "xor" | "not" | "eq" | "ne"
                | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "my" | "our" | "local"
                | "use" | "no" | "require" | "eval" | "do" | "ref" | "defined" | "undef"
                | "push" | "pop" | "shift" | "unshift" | "splice" | "scalar" | "keys"
                | "values" | "each" | "exists" | "delete" | "sort" | "map" | "grep"
                | "join" | "split" | "reverse" | "chomp" | "chop" | "length" | "substr"
                | "open" | "close" | "read" | "seek" | "tell" | "eof" | "binmode" | "select"
                | "getc" | "fileno" | "sysopen" | "sysread" | "syswrite" | "sysseek" | "pipe"
                | "bless" | "system" | "exec" | "exit" | "sleep" | "hex" | "oct" | "chr"
                | "ord" | "lc" | "uc" | "lcfirst" | "ucfirst" | "abs" | "int" | "sqrt"
                | "sin" | "cos" | "atan2" | "exp" | "log" | "rand" | "srand" | "sprintf"
                | "index" | "rindex" | "quotemeta" | "pack" | "unpack" | "vec" | "pos"
                | "stat" | "lstat" | "unlink" | "rename" | "mkdir" | "rmdir" | "chdir"
                | "chmod" | "chown" | "utime" | "link" | "symlink" | "readlink" | "truncate"
                | "umask" | "flock" | "fcntl" | "opendir" | "readdir" | "closedir" | "glob"
                | "caller" | "localtime" | "gmtime" | "tie" | "untie" | "tied"
                | "kill" | "alarm" | "waitpid" | "prototype" | "socket" | "bind" | "listen"
                | "accept" | "connect" | "setsockopt" | "getsockopt" | "getsockname"
                | "getpeername" | "shutdown" | "send" | "recv" | "socketpair"
                | "last" | "next" | "redo" | "goto" | "CORE::dump" | "new" | "package" | "sub" | "elsif"
                | "ok" | "is" | "isnt" | "like" | "unlike" | "cmp_ok" | "pass" | "fail" | "diag" | "note"
        ) || (if self.exact_feature_mode {
            prev_is_print_fh_intro
                || prev_is_indirect_pkg_inv
                || (word == "say" && self.feature_say)
                || (word == "state" && self.feature_state)
                || (word == "fc" && self.saw_feature_fc)
                || (!after_arrow
                    && !after_sub
                    && self.declared_subs_lex.iter().any(|s| s == &word)
                    && !self.const_subs.iter().any(|s| s == &word))
        } else {
            (word == "say" && !self.const_subs.iter().any(|s| s == "say"))
                || (word == "state" && !self.const_subs.iter().any(|s| s == "state"))
                || (word == "fc"
                    && ((self.force_active_fc_mode && self.saw_feature_fc)
                        || !self.const_subs.iter().any(|s| s == "fc")
                        || self.fc_slash_looks_like_regex()))
                || (!after_arrow
                    && !after_sub
                    && word != "fc"
                    && word != "say"
                    && word != "state"
                    && !(word.starts_with('x')
                        && word.len() >= 2
                        && word.as_bytes()[1].is_ascii_digit()
                        && word[1..].bytes().all(|b| b.is_ascii_digit() || b == b'_')
                        && !self.force_active_fc_mode
                        && matches!(
                            self.tokens.last().map(|t| &t.kind),
                            Some(TokenKind::Ident(prev)) if matches!(prev.as_str(), "fc" | "say" | "state")
                        ))
                    && self.declared_subs_lex.iter().any(|s| s == &word)
                    && !self.const_subs.iter().any(|s| s == &word))
        });

        Ok(TokenKind::Ident(word))
    }

    /// Look ahead past horizontal whitespace after `fc` (when `sub fc ()` is in `const_subs`)
    /// to decide whether a following `/` is a regex literal (`/A/, "\n"`, `/ 2 /, "\n"`, `/A/ . "X"`,
    /// multiline `/a\nb/x`) vs division or defined-or (`/ 2`, `/ 2 / 5`, `/ 2, $s =~ /a/`, `// +1`).
    fn fc_slash_looks_like_regex(&self) -> bool {
        if !self.saw_feature_fc {
            return false;
        }
        let chars = &self.chars;
        let mut i = self.pos;
        while i < chars.len() && matches!(chars[i], ' ' | '\t') {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '/' {
            return false;
        }
        let slash_pos = i;
        // `//` is always lexed as `TokenKind::SlashSlash` so `fc // +1` works both
        // without `use feature "fc"` and under active/overridden `use feature "fc"`.
        if chars.get(slash_pos + 1) == Some(&'/') {
            return false;
        }
        i += 1;
        let scan_limit = (slash_pos + 4096).min(chars.len());
        let mut in_class = false;
        let mut last_semi_pos: Option<usize> = None;
        let mut close_pos: Option<usize> = None;
        while i < scan_limit {
            match chars[i] {
                '\n' | '\r' => {
                    if !in_class && last_semi_pos.is_some() {
                        return false;
                    }
                }
                ';' if !in_class => {
                    last_semi_pos = Some(i);
                }
                '\\' => {
                    i += 2;
                    continue;
                }
                '[' if !in_class => {
                    in_class = true;
                }
                ']' if in_class => {
                    in_class = false;
                }
                '/' if !in_class => {
                    close_pos = Some(i);
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        let Some(close_pos) = close_pos else {
            return false;
        };
        // Reject when the candidate closing `/` is actually the opening `/` of a later
        // regex on the same line (e.g. `fc / 2, $s =~ /a/` or `fc / 2; print /a/`).
        let mut p = close_pos;
        while p > slash_pos + 1 && matches!(chars[p - 1], ' ' | '\t' | '\n' | '\r') {
            p -= 1;
        }
        if p >= slash_pos + 3
            && chars[p - 1] == '~'
            && matches!(chars[p - 2], '=' | '!')
        {
            return false;
        }
        if let Some(semi_pos) = last_semi_pos {
            let mut s = semi_pos + 1;
            while s < close_pos && matches!(chars[s], ' ' | '\t' | '\n' | '\r') {
                s += 1;
            }
            if s == close_pos {
                return false;
            }
            if chars[s].is_ascii_alphabetic() || chars[s] == '_' {
                let mut kw = String::new();
                while s < close_pos
                    && (chars[s].is_ascii_alphanumeric() || chars[s] == '_')
                {
                    kw.push(chars[s]);
                    s += 1;
                }
                if matches!(
                    kw.as_str(),
                    "print"
                        | "say"
                        | "return"
                        | "my"
                        | "our"
                        | "local"
                        | "state"
                        | "if"
                        | "unless"
                        | "while"
                        | "until"
                        | "for"
                        | "foreach"
                        | "grep"
                        | "map"
                        | "split"
                        | "fc"
                        | "die"
                        | "warn"
                        | "eval"
                        | "do"
                ) {
                    return false;
                }
            }
            if p > semi_pos + 1 && matches!(chars[p - 1], '(' | ',' | '=' | ';') {
                return false;
            }
        }
        let flags_start = i;
        while i < chars.len()
            && matches!(
                chars[i],
                'm' | 's'
                    | 'i'
                    | 'x'
                    | 'p'
                    | 'o'
                    | 'd'
                    | 'u'
                    | 'a'
                    | 'l'
                    | 'n'
                    | 'g'
                    | 'c'
            )
        {
            i += 1;
        }
        let ate_flags = i > flags_start;
        // Flags cannot be immediately followed by `/` or another identifier char
        // (e.g. `fc / 2, $s =~ /a/` or `fc / 2, $s =~ /if/`).
        if ate_flags
            && i < chars.len()
            && (chars[i] == '/' || chars[i].is_ascii_alphanumeric() || chars[i] == '_')
        {
            return false;
        }
        // Reject when the candidate closing `/` is actually the opening `/` of a later
        // regex on the same line (e.g. `fc / 2, /^a/`, `/.*$/`, `/eq/`, `/==/`,
        // `/eq b/ / 2`, `fc / 2 + /^a/`, `my $v = fc / 2; foo /^a/;`, `fc / 2, /x eq y/`),
        // without rejecting genuine regexes ending in quantifiers/punctuation (`fc /a+/ / 2`,
        // `join("|", fc /a+/, 10 / 2)`, `my $x = fc /a+/; my $y = 10 / 2;`).
        let immediately_attached = close_pos + 1 < chars.len()
            && !matches!(
                chars[close_pos + 1],
                ' ' | '\t' | '\n' | '\r' | ';' | ',' | ')' | ']' | '}' | '#'
            );
        let prev_is_ws = close_pos > slash_pos + 1 && matches!(chars[close_pos - 1], ' ' | '\t');
        let prev_is_strong_opener = last_semi_pos.is_some()
            || (p > slash_pos + 1
                && matches!(
                    chars[p - 1],
                    ',' | ';' | '(' | '{' | '[' | '=' | '~'
                ));
        let prev_is_any_opener = prev_is_strong_opener
            || (p > slash_pos + 1
                && matches!(chars[p - 1], '+' | '-' | '*' | '%' | '&' | '|' | '?' | ':'));
        if immediately_attached && (prev_is_ws || prev_is_any_opener) {
            if !ate_flags {
                // Scan forward on the same line for the matching closing `/` of a later regex
                // (e.g. `^a/`, `.*$/`, `eq/`, `==/`, `eq b/`).
                let mut k = close_pos + 1;
                let mut in_cls2 = false;
                while k < chars.len() && !matches!(chars[k], '\n' | '\r' | ';') {
                    if chars[k] == '\\' {
                        k += 2;
                        continue;
                    }
                    if chars[k] == '[' && !in_cls2 {
                        in_cls2 = true;
                    } else if chars[k] == ']' && in_cls2 {
                        in_cls2 = false;
                    } else if chars[k] == '/' && !in_cls2 {
                        return false;
                    }
                    k += 1;
                }
            } else {
                // `fc / 2 + /i x/`, `fc / 2,/i x/`, `0 ? fc / 2 : /i x/`, `fc / 2 + /a eq b/`,
                // `fc / 2 + /i + 1/`: flag-like lead char followed by whitespace and more regex
                // text terminated by a closing `/` (as opposed to a genuine division `1 / 2` in
                // `fc /a+/i + 1 / 2`, where `/` is followed by a division RHS term).
                let allow_semi_in_rx = prev_is_ws
                    || !matches!(chars[close_pos - 1], '+' | '*' | '?');
                let mut k = i;
                while k < chars.len() && matches!(chars[k], ' ' | '\t') {
                    k += 1;
                }
                if k < chars.len()
                    && (chars[k] != '/' || k > i)
                    && !matches!(chars[k], '\n' | '\r')
                    && (allow_semi_in_rx || chars[k] != ';')
                {
                    let mut m = k;
                    let mut in_cls2 = false;
                    let mut crossed_semi = false;
                    while m < chars.len()
                        && !matches!(chars[m], '\n' | '\r')
                        && (allow_semi_in_rx || chars[m] != ';')
                    {
                        if chars[m] == '\\' {
                            m += 2;
                            continue;
                        }
                        if chars[m] == '[' && !in_cls2 {
                            in_cls2 = true;
                        } else if chars[m] == ']' && in_cls2 {
                            in_cls2 = false;
                        } else if chars[m] == ';' && !in_cls2 {
                            crossed_semi = true;
                        } else if chars[m] == '/' && !in_cls2 {
                            let mut t = m + 1;
                            while t < chars.len()
                                && matches!(
                                    chars[t],
                                    'm' | 's'
                                        | 'i'
                                        | 'x'
                                        | 'p'
                                        | 'o'
                                        | 'd'
                                        | 'u'
                                        | 'a'
                                        | 'l'
                                        | 'n'
                                        | 'g'
                                        | 'c'
                                )
                            {
                                t += 1;
                            }
                            let flags_end = t;
                            while t < chars.len() && matches!(chars[t], ' ' | '\t') {
                                t += 1;
                            }
                            let m_closes_regex = if t >= chars.len() {
                                true
                            } else {
                                match chars[t] {
                                    '/' if crossed_semi && flags_end > m + 1 => false,
                                    '\n' | '\r' | ';' | ',' | ')' | ']' | '}' | '#' | '+'
                                    | '*' | '/' | '%' | '^' | '&' | '|' | '?' | ':' | '='
                                    | '<' | '>' | '.' | '!' => true,
                                    '-' => {
                                        let looks_like_div_neg_rhs = !prev_is_ws
                                            && m > k
                                            && flags_end == m + 1
                                            && matches!(
                                                chars[k],
                                                '+' | '-' | '*' | '%' | ',' | '&' | '|' | '?'
                                                    | ':' | '=' | '<' | '>' | '!'
                                            )
                                            && chars.get(t + 1).is_some_and(|c| {
                                                c.is_ascii_digit()
                                                    || c.is_ascii_alphabetic()
                                                    || matches!(c, '_' | '$' | '@' | '%' | '(')
                                            });
                                        !looks_like_div_neg_rhs
                                    }
                                    c if c.is_ascii_alphabetic() || c == '_' => {
                                        let mut kw = String::new();
                                        let mut u = t;
                                        while u < chars.len()
                                            && (chars[u].is_ascii_alphanumeric()
                                                || chars[u] == '_')
                                        {
                                            kw.push(chars[u]);
                                            u += 1;
                                        }
                                        matches!(
                                            kw.as_str(),
                                            "and" | "or" | "xor" | "if" | "unless" | "while"
                                                | "until" | "for" | "foreach" | "when" | "eq"
                                                | "ne" | "lt" | "gt" | "le" | "ge" | "cmp"
                                                | "x" | "isa"
                                        )
                                    }
                                    _ => false,
                                }
                            };
                            if m_closes_regex {
                                return false;
                            }
                            break;
                        }
                        m += 1;
                    }
                }
            }
        }
        while i < chars.len() && matches!(chars[i], ' ' | '\t') {
            i += 1;
        }
        if i >= chars.len() {
            return true;
        }
        match chars[i] {
            '\n' | '\r' | ';' | ',' | ')' | ']' | '}' | ':' | '?' | '.' | '&'
            | '|' | '=' | '<' | '>' | '+' | '-' | '*' | '%' | '^' | '#' | '/' => true,
            '!' => matches!(chars.get(i + 1), Some('=' | '~')),
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut kw = String::new();
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '_')
                {
                    kw.push(chars[i]);
                    i += 1;
                }
                matches!(
                    kw.as_str(),
                    "and"
                        | "or"
                        | "xor"
                        | "if"
                        | "unless"
                        | "while"
                        | "until"
                        | "for"
                        | "foreach"
                        | "when"
                        | "eq"
                        | "ne"
                        | "lt"
                        | "le"
                        | "gt"
                        | "ge"
                        | "cmp"
                        | "x"
                        | "isa"
                )
            }
            _ => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn lex_word_rare_cold(
        &mut self,
        word: &str,
        word_start: usize,
        expect: bool,
        after_arrow: bool,
        after_sub: bool,
    ) -> Result<Option<TokenKind>, String> {
        if self.prev_word.as_deref() == Some("require") && self.peek() == Some('\0') {
            return Err(format!(
                "syntax error at - line {}, near \"{}\"",
                self.line, word
            ));
        }

        if word.ends_with("::") && matches!(self.peek(), Some('$' | '@' | '%' | '&' | '*')) {
            return Err(self.format_bad_name_err_cold(word, false, expect, self.line));
        }

        if !expect
            && !word.is_empty()
            && self.peek() == Some('\'')
            && self.last_multiline_str.as_ref().is_some_and(|(d, _, el, _)| *d == '\'' && *el == self.line)
        {
            return Err(self.format_bad_name_err_cold(word, true, expect, self.line));
        }

        if !word.is_empty()
            && self.peek() == Some('\'')
            && self.peek_at(1) == Some('\'')
            && self.peek_at(2).is_some_and(|c| self.is_ident_start(c))
            && !matches!(
                word,
                "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y" | "eval" | "print"
                    | "say" | "die" | "warn" | "return" | "do" | "require" | "use" | "no" | "if"
                    | "unless" | "while" | "until" | "for" | "foreach" | "grep" | "map" | "sort"
                    | "split" | "join" | "push" | "pop" | "shift" | "unshift" | "defined" | "undef"
                    | "ref" | "bless" | "tie" | "untie" | "open" | "close" | "length" | "substr"
                    | "index" | "rindex" | "sprintf" | "printf" | "pack" | "unpack" | "chr" | "ord"
                    | "hex" | "oct" | "int" | "abs" | "scalar" | "keys" | "values" | "each"
                    | "exists" | "delete" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp"
                    | "and" | "or" | "xor" | "not" | "x"
            )
        {
            return Err(format!("Bad name after {}' at - line {}.", word, self.line));
        }

        if self.prev_word.as_deref() == Some("sub")
            && word.starts_with('v')
            && word.len() >= 2
            && word[1..].bytes().all(|b| b.is_ascii_digit())
            && !self.declared_v_subs.iter().any(|s| s == word)
        {
            self.declared_v_subs.push(word.to_owned());
        }

        if word == "sub" && !after_arrow {
            if let Some(decl @ ("my" | "our")) = self.prev_word.as_deref() {
                if matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Ident(k)) if k == decl) {
                    self.check_lexical_sub_missing_name(decl)?;
                }
            }
        }

        if !expect
            && !after_arrow
            && !after_sub
            && word.starts_with('x')
            && word.len() >= 2
            && word.as_bytes()[1].is_ascii_digit()
        {
            let tlen = self.tokens.len();
            let fc_hex_tail = word_start > 0
                && matches!(self.chars.get(word_start - 1), Some('0' | '_'))
                && self.saw_feature_fc
                && !self.force_active_fc_mode
                && tlen >= 4
                && matches!(self.tokens[tlen - 1].kind, TokenKind::Int(0))
                && matches!(self.tokens[tlen - 2].kind, TokenKind::Star)
                && matches!(
                    &self.tokens[tlen - 3].kind,
                    TokenKind::Regex(rx)
                        if rx.pattern.is_empty()
                            && !rx.flags.is_empty()
                            && (self.const_subs.iter().any(|s| s == "fc")
                                || (self.declared_subs_lex.iter().any(|s| s == &rx.flags)
                                    && !self.const_subs.iter().any(|s| s == &rx.flags)))
                )
                && matches!(&self.tokens[tlen - 4].kind, TokenKind::Ident(w) if w == "fc");
            if fc_hex_tail
                && self.chars.get(self.pos) == Some(&'.')
                && self.chars.get(self.pos + 1) != Some(&'_')
                && word[1..].bytes().all(|b| b.is_ascii_hexdigit() || b == b'_')
                && word[1..].bytes().any(|b| b.is_ascii_hexdigit())
            {
                let mut k = self.pos + 1;
                while let Some(&c) = self.chars.get(k) {
                    if c.is_ascii_hexdigit() || c == '_' {
                        k += 1;
                    } else {
                        break;
                    }
                }
                let is_valid_bin_float = (word[1..].starts_with("0b") || word[1..].starts_with("0B"))
                    && word[3..].bytes().any(|b| b == b'0' || b == b'1')
                    && word[3..].bytes().all(|b| b == b'0' || b == b'1' || b == b'_')
                    && self.chars[self.pos + 1..k]
                        .iter()
                        .all(|&c| c == '0' || c == '1' || c == '_');
                if !is_valid_bin_float && matches!(self.chars.get(k), Some('p' | 'P')) {
                    let mut ek = k + 1;
                    if matches!(self.chars.get(ek), Some('+' | '-')) {
                        ek += 1;
                    }
                    if self.chars.get(ek).is_some_and(|c| c.is_ascii_digit()) {
                        while self
                            .chars
                            .get(ek)
                            .is_some_and(|c| c.is_ascii_digit() || *c == '_')
                        {
                            ek += 1;
                        }
                        let mut full = word.to_owned();
                        for &ch in &self.chars[self.pos..ek] {
                            full.push(ch);
                        }
                        self.pos = ek;
                        self.expect_term = false;
                        self.prev_word = None;
                        return Ok(Some(TokenKind::Ident(full)));
                    }
                }
            }
            if !Self::is_valid_x_repeat_suffix_with_chars(&word[1..], &self.chars[self.pos..]) {
                if fc_hex_tail {
                    let tail = &word[1..];
                    let valid_hex_or_hexfloat = |s: &str, after: &[char]| -> bool {
                        let sb = s.as_bytes();
                        if sb.is_empty() || !sb[0].is_ascii_hexdigit() {
                            return false;
                        }
                        let mut j = 0usize;
                        while j < sb.len() && (sb[j].is_ascii_hexdigit() || sb[j] == b'_') {
                            j += 1;
                        }
                        if j == sb.len() {
                            return true;
                        }
                        if matches!(sb[j], b'p' | b'P') {
                            let exp = &s[j + 1..];
                            let eb = exp.as_bytes();
                            if eb.is_empty() {
                                return matches!(after.first(), Some('+' | '-'))
                                    && after.get(1).is_some_and(|c| c.is_ascii_digit());
                            }
                            if !eb[0].is_ascii_digit() {
                                return false;
                            }
                            return eb.iter().all(|b| b.is_ascii_digit() || *b == b'_');
                        }
                        false
                    };
                    if valid_hex_or_hexfloat(tail, &self.chars[self.pos..]) {
                        self.expect_term = false;
                        self.prev_word = None;
                        return Ok(Some(TokenKind::Ident(word.to_owned())));
                    }
                    if let Some(x_idx) = tail.find('x') {
                        let hex_part = &tail[..x_idx];
                        let after_x = &tail[x_idx + 1..];
                        if valid_hex_or_hexfloat(hex_part, &[])
                            && Self::is_valid_x_repeat_suffix_with_chars(
                                after_x,
                                &self.chars[self.pos..],
                            )
                        {
                            self.pos = word_start + 1 + hex_part.len();
                            self.expect_term = false;
                            self.prev_word = None;
                            return Ok(Some(TokenKind::Ident(
                                word[..1 + hex_part.len()].to_owned(),
                            )));
                        }
                    }
                }
                return Err(format!(
                    "Bareword found where operator expected at - line {}, near \"{}\"\n",
                    self.line,
                    &word[1..]
                ));
            }
            self.pos = word_start + 1;
            self.expect_term = true;
            self.prev_word = Some("x".to_owned());
            return Ok(Some(TokenKind::Ident("x".to_owned())));
        }

        if word == "format" && !after_arrow && !after_sub {
            if let Some(tok) = self.lex_format_decl()? {
                return Ok(Some(tok));
            }
        }

        let is_data_end_kw = !after_arrow
            && !after_sub
            && (word == "CORE::__DATA__"
                || word == "CORE::__END__"
                || ((word == "__DATA__" || word == "__END__") && {
                    let mut p = self.pos;
                    while matches!(self.chars.get(p), Some(' ' | '\t')) {
                        p += 1;
                    }
                    !(self.chars.get(p) == Some(&'=') && self.chars.get(p + 1) == Some(&'>'))
                }));
        if is_data_end_kw {
            while let Some(c) = self.bump() {
                if c == '\n' {
                    break;
                }
            }
            let rest: String = self.chars[self.pos..].iter().collect();
            self.data_section = Some(rest);
            self.pos = self.chars.len();
            self.expect_term = false;
            return Ok(Some(TokenKind::Eof));
        }

        Ok(None)
    }

    #[cold]
    #[inline(never)]
    fn try_lex_quotelike_word_cold(
        &mut self,
        word: &str,
        expect: bool,
        after_ws_char: Option<char>,
        had_comment_or_nl: bool,
    ) -> Result<Option<TokenKind>, String> {
        let is_quote_op = match after_ws_char {
            Some('=') => self.peek_after_ws_at(1) != Some('>') && self.peek_after_ws_at(1) != Some('='),
            Some('-') => self.peek_after_ws_at(1) != Some('>'),
            Some(';') => {
                matches!(word, "q" | "qq" | "qw" | "qx")
                    || had_comment_or_nl
                    || (self.peek() == Some(';')
                        && self.has_enough_closing_delims(
                            ';',
                            if matches!(word, "s" | "tr" | "y") { 2 } else { 1 },
                        ))
            }
            Some(',') => self.peek() == Some(','),
            Some(':') => {
                let at_stmt_start = matches!(
                    self.tokens.last().map(|t| &t.kind),
                    None | Some(TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace)
                );
                let is_label = at_stmt_start
                    && self.peek() == Some(':')
                    && self.peek_at(1).map(|c| c.is_ascii_whitespace() || c == '{').unwrap_or(false);
                (self.peek() == Some(':')
                    || matches!(
                        self.tokens.last().map(|t| &t.kind),
                        Some(TokenKind::MatchOp | TokenKind::NotMatch)
                    ))
                    && !is_label
            }
            Some(')') | Some('}') | Some(']') => false,
            Some(c) if c.is_ascii_alphanumeric() || c == '_' => {
                self.peek().map(|ch| ch.is_ascii_whitespace()).unwrap_or(false)
                    && ((matches!(word, "m" | "s" | "tr" | "y" | "qr")
                        && matches!(
                            self.tokens.last().map(|t| &t.kind),
                            Some(TokenKind::MatchOp | TokenKind::NotMatch)
                        ))
                        || (expect && self.is_alnum_quotelike_delim(word, c)))
            }
            Some(_) => true,
            None => false,
        };

        let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
        let after_sigil = matches!(
            self.tokens.last().map(|t| &t.kind),
            Some(
                TokenKind::Dollar
                    | TokenKind::At
                    | TokenKind::Percent
                    | TokenKind::Star
                    | TokenKind::Amp
            )
        );
        let after_decl_kw = matches!(self.prev_word.as_deref(), Some("sub" | "package"));
        if self.prev_word.as_deref() == Some("sub")
            && self.tokens.len() >= 2
            && matches!(
                &self.tokens[self.tokens.len() - 2].kind,
                TokenKind::Ident(k) if matches!(k.as_str(), "my" | "state" | "our")
            )
        {
            if let Some(top) = self.lex_sub_scopes.last_mut() {
                if !top.iter().any(|n| n == word) {
                    top.push(word.to_owned());
                }
            }
        }
        let fc_regex_flag_word = self.saw_feature_fc
            && !self.force_active_fc_mode
            && self.const_subs.iter().any(|s| s == "fc")
            && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Slash))
            && self.pos > word.len()
            && self.chars.get(self.pos - word.len() - 1) == Some(&'/')
            && word.bytes().all(|b| {
                matches!(
                    b,
                    b'm' | b's'
                        | b'i'
                        | b'x'
                        | b'p'
                        | b'o'
                        | b'd'
                        | b'u'
                        | b'a'
                        | b'l'
                        | b'n'
                        | b'g'
                        | b'c'
                )
            });
        if is_quote_op
            && !fc_regex_flag_word
            && !after_arrow
            && !after_sigil
            && !after_decl_kw
            && !self.in_attr_list
            && !word.contains("::")
            && !self.is_lex_sub(word)
        {
            let kind = self.read_quotelike(word)?;
            self.expect_term = false;
            self.prev_word = None;
            return Ok(Some(kind));
        }
        Ok(None)
    }

    #[cold]
    #[inline(never)]
    fn try_lex_vstring_cold(&mut self, word: &str, after_ws_char: Option<char>) -> Option<TokenKind> {
        if !word[1..].bytes().all(|b| b.is_ascii_digit() || b == b'_')
            || matches!(self.prev_word.as_deref(), Some("goto" | "package" | "use" | "no" | "sub"))
        {
            return None;
        }
        let at_stmt_start = matches!(
            self.tokens.last().map(|t| &t.kind),
            None | Some(TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace)
        );
        let is_label = at_stmt_start && after_ws_char == Some(':');
        let has_dot = self.peek() == Some('.')
            && self.peek_at(1).map(|c| c.is_ascii_digit()).unwrap_or(false);
        let is_require_bare_v = !has_dot && self.prev_word.as_deref() == Some("require");
        let is_hash_key_v = !has_dot
            && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::LBrace))
            && self.brace_is_stmt.last() == Some(&false)
            && after_ws_char == Some('}');
        let is_declared_v_sub = !has_dot && self.declared_v_subs.iter().any(|s| s == word);
        if is_label
            || is_require_bare_v
            || is_hash_key_v
            || is_declared_v_sub
            || self.in_attr_list
            || word.contains("::")
        {
            return None;
        }
        let mut vs = String::new();
        let first_seg: String = word[1..].chars().filter(|&c| c != '_').collect();
        if let Ok(n) = first_seg.parse::<u32>() {
            if let Some(ch) = char::from_u32(n) {
                vs.push(ch);
            }
        }
        while self.peek() == Some('.')
            && self.peek_at(1).map(|c| c.is_ascii_digit()).unwrap_or(false)
        {
            self.bump();
            let mut seg = String::new();
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    seg.push(d);
                    self.bump();
                } else if d == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
            if let Ok(n) = seg.parse::<u32>() {
                if let Some(ch) = char::from_u32(n) {
                    vs.push(ch);
                }
            }
        }
        if vs.chars().count() == 2
            && self.tokens.len() >= 2
            && matches!(&self.tokens[self.tokens.len() - 2].kind, TokenKind::Ident(u) if u == "use")
            && matches!(&self.tokens[self.tokens.len() - 1].kind, TokenKind::Ident(_))
            && vs.chars().all(|c| c.is_ascii_alphabetic() || c == '_' || c == ':' || c == '-')
            && !matches!(self.peek_after_ws_at(0), Some(',') | Some('='))
        {
            vs.push('\0');
        }
        self.expect_term = false;
        self.prev_word = None;
        Some(TokenKind::VStr(vs))
    }

    #[cold]
    #[inline(never)]
    fn lex_star_cold(&mut self, expect: bool, had_ws: bool, was_indirect_var: bool) -> Result<TokenKind, String> {
        let after_postfix_sigil = match self.tokens.last().map(|t| &t.kind) {
            Some(
                TokenKind::At
                | TokenKind::Percent
                | TokenKind::Dollar
                | TokenKind::Amp,
            ) => true,
            Some(TokenKind::Star) => self
                .tokens
                .len()
                .checked_sub(2)
                .is_some_and(|i| matches!(self.tokens[i].kind, TokenKind::Arrow)),
            _ => false,
        };
        let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
        let allow_unexpect_glob =
            !expect && self.prev_allows_unexpect_sigil(had_ws, was_indirect_var);
        self.bump();
        self.prev_word = None;
        if (expect || allow_unexpect_glob) && self.peek() == Some('\0') {
            self.skip_nul_before_ident();
        }
        if after_postfix_sigil {
            self.expect_term = false;
            Ok(TokenKind::Star)
        } else if expect
            && !after_arrow
            && matches!(self.peek(), Some(' ' | '\t'))
            && matches!(
                self.peek_after_ws_at(0),
                Some(c)
                    if c == '*'
                        || (self.exact_feature_mode && (c.is_ascii_digit() || c == '$'))
            )
        {
            while matches!(self.peek(), Some(' ' | '\t')) {
                self.bump();
            }
            if self.peek() == Some('*') {
                self.bump();
                self.expect_term = false;
                Ok(TokenKind::VarGlob("*".to_owned()))
            } else if self.peek() == Some('$') {
                self.expect_term = true;
                Ok(TokenKind::Star)
            } else {
                let mut digits = String::new();
                while let Some(d) = self.peek() {
                    if d.is_ascii_digit() {
                        digits.push(d);
                        self.bump();
                    } else {
                        break;
                    }
                }
                if digits.len() > 1 && digits.starts_with('0') {
                    return Err(format!(
                        "Numeric variables with more than one digit may not start with '0' at - line {}.\n",
                        self.line
                    ));
                }
                self.expect_term = false;
                Ok(TokenKind::VarGlob(digits))
            }
        } else if self.peek() == Some('*') {
            self.bump();
            if expect && !after_arrow && self.exact_feature_mode {
                self.expect_term = false;
                Ok(TokenKind::VarGlob("*".to_owned()))
            } else {
                self.expect_term = !after_arrow;
                if self.peek() == Some('=') {
                    self.bump();
                    Ok(TokenKind::StarStarEq)
                } else {
                    Ok(TokenKind::StarStar)
                }
            }
        } else if self.peek() == Some('=') {
            self.bump();
            if expect && !after_arrow && self.exact_feature_mode {
                self.expect_term = false;
                Ok(TokenKind::VarGlob("=".to_owned()))
            } else {
                self.expect_term = true;
                Ok(TokenKind::StarEq)
            }
        } else if let Some(nc) = self.peek().filter(|&c| {
            (expect
                && (self.is_ident_start(c)
                    || c == '{'
                    || c == ':'
                    || c == '$'
                    || c.is_ascii_digit()
                    || c == '^'
                    || matches!(
                        c,
                        '_' | '!' | '@' | '?' | '.' | '/' | '\\' | ',' | '"' | '|'
                            | '&' | '`' | '\'' | '+' | '-' | ']' | '[' | ';' | '<'
                            | '>' | '%' | '=' | '~' | '#' | '(' | ')'
                    )))
                || (allow_unexpect_glob
                    && (self.is_ident_start(c) || (c == ':' && self.peek_at(1) == Some(':'))))
        }) {
            if nc == '{' {
                if let Some(ctrl_glob) = self.try_lex_braced_ctrl_glob() {
                    self.expect_term = false;
                    Ok(TokenKind::VarGlob(ctrl_glob))
                } else {
                    self.expect_term = true;
                    Ok(TokenKind::Star)
                }
            } else if nc == '$' {
                self.expect_term = true;
                Ok(TokenKind::Star)
            } else if self.is_ident_start(nc) || nc == ':' {
                let name = self.read_qualified_ident();
                self.expect_term = false;
                Ok(TokenKind::VarGlob(name))
            } else if nc.is_ascii_digit() {
                let mut digits = String::new();
                while let Some(d) = self.peek() {
                    if d.is_ascii_digit() {
                        digits.push(d);
                        self.bump();
                    } else {
                        break;
                    }
                }
                if digits.len() > 1 && digits.starts_with('0') {
                    return Err(format!(
                        "Numeric variables with more than one digit may not start with '0' at - line {}.\n",
                        self.line
                    ));
                }
                self.expect_term = false;
                Ok(TokenKind::VarGlob(digits))
            } else if nc == '^' {
                let name = self.read_var_name('*');
                self.expect_term = false;
                Ok(TokenKind::VarGlob(name))
            } else {
                self.bump();
                self.expect_term = false;
                Ok(TokenKind::VarGlob(nc.to_string()))
            }
        } else {
            self.expect_term = true;
            Ok(TokenKind::Star)
        }
    }

    #[cold]
    #[inline(never)]
    fn lex_dollar_hash_cold(&mut self, line: u32) -> Result<Option<Token>, String> {
        if let Some(nc) = self.peek_at(1) {
            if nc == '{' && self.peek_at(2) == Some('^') {
                self.bump();
                self.bump();
                let mut name = String::new();
                while let Some(c) = self.bump() {
                    if c == '}' {
                        break;
                    }
                    name.push(c);
                }
                self.expect_term = false;
                return Ok(Some(Token {
                    kind: TokenKind::ArrayLastIdx(name),
                    line,
                }));
            } else if self.is_ident_start(nc) || nc == ':' {
                self.bump();
                let name = self.read_qualified_ident();
                self.expect_term = false;
                return Ok(Some(Token {
                    kind: TokenKind::ArrayLastIdx(name),
                    line,
                }));
            } else if nc == '*'
                && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow))
            {
                self.bump();
                self.bump();
                self.expect_term = false;
                return Ok(Some(Token {
                    kind: TokenKind::ArrayLastIdx("\x00STAR".to_owned()),
                    line,
                }));
            } else if matches!(nc, '+' | '-') {
                self.bump();
                self.bump();
                self.expect_term = false;
                return Ok(Some(Token {
                    kind: TokenKind::ArrayLastIdx(nc.to_string()),
                    line,
                }));
            } else if nc == '$' || nc == '{' {
                self.bump();
                self.expect_term = true;
                return Ok(Some(Token {
                    kind: TokenKind::ArrayLastIdx("\x00DEREF".to_owned()),
                    line,
                }));
            }
        }
        let mut k = self.pos + 1;
        while self.chars.get(k).is_some_and(|c| c.is_ascii_whitespace()) {
            k += 1;
        }
        if self.chars.get(k) != Some(&'[') && self.proto_paren_depth == 0 {
            return Err(format!(
                "$# is no longer supported as of Perl 5.30 at - line {}.",
                line
            ));
        }
        Ok(None)
    }

    #[inline(never)]
    fn skip_ws_and_comments_no_heredoc(&mut self) {
        loop {
            while let Some(c) = self.peek() {
                if c.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.bump();
                }
                continue;
            }
            break;
        }
    }

    fn peek_after_ws_at(&self, offset: usize) -> Option<char> {
        let mut i = self.pos;
        loop {
            while let Some(&c) = self.chars.get(i) {
                if c == ' ' || c == '\t' {
                    i += 1;
                } else {
                    break;
                }
            }
            if self.chars.get(i) == Some(&'#') {
                while let Some(&c) = self.chars.get(i) {
                    if c == '\n' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                while let Some(&c) = self.chars.get(i) {
                    if c.is_ascii_whitespace() {
                        i += 1;
                    } else {
                        break;
                    }
                }
                continue;
            }
            break;
        }
        self.chars.get(i + offset).copied()
    }

    #[inline(never)]
    fn read_quotelike(&mut self, op: &str) -> Result<TokenKind, String> {
        if self.peek().map(|c| c.is_ascii_whitespace()).unwrap_or(false) {
            self.skip_ws_and_comments_no_heredoc();
        }
        let Some(open) = self.peek() else {
            return Err(format!("Unexpected EOF after quote-like operator '{}'", op));
        };
        if open == '\u{10FFFE}' {
            if let Some(seq_len) = self.try_ext_utf8_sentinel_len_cold() {
                return self.read_quotelike_ext_delim_cold(op, seq_len);
            }
        } else if (0xF8..=0xFF).contains(&(open as u32)) {
            if let Some(seq_len) = self.try_ext_utf8_raw_delim_len_cold() {
                return self.read_quotelike_ext_delim_cold(op, seq_len);
            }
        }
        let (close, paired) = matching_delim(open);
        let interpolate = open != '\'';

        match op {
            "q" => {
                let q_line = self.line;
                let s = self.read_delimited_raw(open, close, false)?;
                if self.line > q_line {
                    self.record_multiline_str_cold(open, q_line, &s);
                }
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                Ok(TokenKind::Str(s))
            }
            "qq" => {
                let qq_line = self.line;
                let raw = self.read_delimited_raw(open, close, true)?;
                if self.line > qq_line {
                    self.record_multiline_str_cold(open, qq_line, &raw);
                }
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                if self.begin_charnames != BeginCharnamesState::Default {
                    self.check_blocked_charnames_in_str_cold(&raw, qq_line)?;
                }
                check_interp_str_syntax(&raw, qq_line, self.utf8_mode, false)?;
                let mut parts = tokenize_interp_str(&raw);
                if parts.iter().any(|p| matches!(p, RawInterpPart::ExprCode(c) if c.contains("<<"))) {
                    self.extract_heredocs_in_interp_parts(&mut parts);
                }
                Ok(TokenKind::InterpStr(parts))
            }
            "qw" => {
                let raw = self.read_delimited_raw(open, close, false)?;
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                let words: Vec<String> = raw
                    .split_whitespace()
                    .map(|w| w.to_owned())
                    .collect();
                Ok(TokenKind::Qw(words))
            }
            "qx" => {
                let raw = self.read_delimited_raw(open, close, interpolate)?;
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                if interpolate {
                    Ok(TokenKind::Qx(tokenize_interp_str(&raw)))
                } else {
                    Ok(TokenKind::Qx(vec![RawInterpPart::Lit(raw)]))
                }
            }
            "m" => {
                let m_line = self.line;
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                if matches!(self.begin_overload_const, Some((OverloadConstKind::Qr, _)))
                    && pattern_has_const_segment_cold(&pattern, interpolate)
                {
                    let kind = if open == '\'' { "q" } else { "qq" };
                    self.record_overload_const_err_cold(kind, "within pattern", m_line);
                }
                let mut flags = self.read_regex_flags();
                if pattern.as_bytes().iter().any(|&b| matches!(b, b'$' | b'@' | b'\\')) {
                    check_regex_pattern_syntax_cold(&pattern, &flags, m_line, open)?;
                }
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Match, m_line)?;
                if open == '?' {
                    flags.push('?');
                }
                Ok(TokenKind::Regex(Box::new(RegexTok {
                    pattern,
                    interpolate,
                    flags,
                    display_pattern: None,
                })))
            }
            "qr" => {
                let qr_line = self.line;
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                if matches!(self.begin_overload_const, Some((OverloadConstKind::Qr, _)))
                    && pattern_has_const_segment_cold(&pattern, interpolate)
                {
                    let kind = if open == '\'' { "q" } else { "qq" };
                    self.record_overload_const_err_cold(kind, "within pattern", qr_line);
                }
                let flags = self.read_regex_flags();
                if pattern.as_bytes().iter().any(|&b| matches!(b, b'$' | b'@' | b'\\')) {
                    check_regex_pattern_syntax_cold(&pattern, &flags, qr_line, open)?;
                }
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Qr, qr_line)?;
                Ok(TokenKind::Qr(Box::new(RegexTok {
                    pattern,
                    interpolate,
                    flags,
                    display_pattern: None,
                })))
            }
            "s" => {
                let s_line = self.line;
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let (replace, replace_interp) = if paired {
                    if self.peek().map(|c| c.is_ascii_whitespace()).unwrap_or(false) {
                        self.skip_ws_and_comments_no_heredoc();
                    }
                    let Some(open2) = self.peek() else {
                        return Err("Substitution replacement not terminated".to_owned());
                    };
                    let (close2, _) = matching_delim(open2);
                    let r = self.read_delimited_raw(open2, close2, open2 != '\'')?;
                    (r, open2 != '\'')
                } else {
                    let r = self.read_until_delim(close, true)?;
                    (r, interpolate)
                };
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Subst, s_line)?;
                if flags.contains('r') && self.prev_token_is_not_match_cold() {
                    return Err(format!(
                        "Using !~ with s///r doesn't make sense at - line {}.",
                        s_line
                    ));
                }
                if matches!(self.begin_overload_const, Some((OverloadConstKind::Q, _))) {
                    self.record_overload_const_err_cold("s", "within string", s_line);
                }
                let mut replace = replace;
                if flags.contains('e') && replace.contains("<<") {
                    if replace.contains('\n') {
                        replace = resolve_multiline_heredocs_in_str(&replace);
                    } else {
                        replace = self.extract_heredocs_from_subst_eval(&replace);
                    }
                }
                Ok(TokenKind::Subst(Box::new(SubstTok {
                    pattern,
                    pattern_interp: interpolate,
                    replace,
                    replace_interp,
                    flags,
                })))
            }
            "tr" | "y" => {
                let tr_line = self.line;
                let search_start = self.pos + 1;
                let raw_search = self.read_delimited_regex_body(open, close, paired)?;
                let search_end = self.pos.saturating_sub(1);
                let replace_start;
                let raw_replace = if paired {
                    if self.peek().map(|c| c.is_ascii_whitespace()).unwrap_or(false) {
                        self.skip_ws_and_comments_no_heredoc();
                    }
                    let Some(open2) = self.peek() else {
                        return Err("Transliteration replacement not terminated".to_owned());
                    };
                    let (close2, _) = matching_delim(open2);
                    replace_start = self.pos + 1;
                    self.read_delimited_raw(open2, close2, false)?
                } else {
                    replace_start = self.pos;
                    self.read_until_delim(close, false)?
                };
                let replace_end = self.pos.saturating_sub(1);
                if self.utf8_mode || self.utf8_from_hint_h {
                    self.check_tr_malformed_utf8_cold(search_start, search_end, tr_line)?;
                    self.check_tr_malformed_utf8_cold(replace_start, replace_end, tr_line)?;
                }
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, None, RegexFlagsOp::Translit, tr_line)?;
                if flags.contains('r') && self.prev_token_is_not_match_cold() {
                    return Err(format!(
                        "Using !~ with tr///r doesn't make sense at - line {}.",
                        tr_line
                    ));
                }
                if matches!(self.begin_overload_const, Some((OverloadConstKind::Q, _))) {
                    self.record_overload_const_err_cold("tr", "within string", tr_line);
                }
                let search = normalize_and_validate_tr_spec(&raw_search, tr_line)?;
                let replace = normalize_and_validate_tr_spec(&raw_replace, tr_line)?;
                Ok(TokenKind::Translit(Box::new(TranslitTok {
                    search,
                    replace,
                    flags,
                })))
            }
            _ => Err(format!("Unknown quote-like op '{}'", op)),
        }
    }

    fn read_single_quoted(&mut self) -> Result<String, String> {
        let start_line = self.line;
        self.bump(); // opening '
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\'' {
                return Ok(out);
            }
            if ch == '\\' {
                if let Some(next) = self.peek() {
                    if next == '\'' || next == '\\' {
                        self.bump();
                        out.push(next);
                        continue;
                    }
                }
                out.push('\\');
            } else {
                out.push(ch);
            }
        }
        Err(format!(
            "Can't find string terminator \"'\" anywhere before EOF at - line {}.",
            start_line
        ))
    }

    fn read_delimited_raw(
        &mut self,
        open: char,
        close: char,
        keep_escapes: bool,
    ) -> Result<String, String> {
        let start_line = self.line;
        self.bump(); // opening delim
        let paired = open != close;
        let mut depth = 1usize;
        let mut interp_code_depth = 0usize;
        let mut prev_ch = '\0';
        let mut at_bol = false;
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if self.utf8_from_hint_h && (0x80..=0xFF).contains(&(ch as u32)) {
                let ch_pos = self.pos - 1;
                if !self.is_valid_raw_utf8_at_cold(ch_pos) {
                    let saved = self.pos;
                    self.pos = ch_pos;
                    let err = self.format_malformed_utf8_err(ch as u8, self.line);
                    self.pos = saved;
                    return Err(err);
                }
            }
            if keep_escapes && at_bol && interp_code_depth > 0 && ch == '#' {
                self.maybe_apply_interp_line_directive_cold();
            }
            if keep_escapes && ch == '\n' && !self.pending_heredocs.is_empty() {
                self.collect_heredocs()?;
            }
            if ch == '\\' && close != '\\' {
                if let Some(next) = self.bump() {
                    if keep_escapes {
                        if next == close || next == open {
                            out.push(next);
                        } else {
                            out.push('\\');
                            out.push(next);
                        }
                    } else if next == close || next == open || next == '\\' {
                        out.push(next);
                    } else {
                        out.push('\\');
                        out.push(next);
                    }
                    at_bol = next == '\n';
                    prev_ch = '\0';
                    continue;
                }
            }
            if keep_escapes {
                if ch == '{' && (interp_code_depth > 0 || prev_ch == '$' || prev_ch == '@') {
                    interp_code_depth += 1;
                } else if ch == '}' && interp_code_depth > 0 {
                    interp_code_depth -= 1;
                }
            }
            if paired && ch == open {
                depth += 1;
                out.push(ch);
            } else if ch == close {
                depth -= 1;
                if depth == 0 {
                    return Ok(out);
                }
                out.push(ch);
            } else {
                out.push(ch);
            }
            at_bol = ch == '\n';
            prev_ch = ch;
        }
        if let Some(fh_err) = self.check_print_fh_comma_before_err_cold(start_line) {
            return Err(fh_err);
        }
        if close == '"' {
            Err(format!(
                "Can't find string terminator '\"' anywhere before EOF at - line {}.",
                start_line
            ))
        } else {
            Err(format!(
                "Can't find string terminator \"{}\" anywhere before EOF at - line {}.",
                close, start_line
            ))
        }
    }

    #[cold]
    #[inline(never)]
    fn is_after_filetest_for_underscore(&self) -> bool {
        let is_ft_or_stat = |k: &TokenKind| {
            matches!(k, TokenKind::FileTest(_))
                || matches!(
                    k,
                    TokenKind::Ident(w)
                        if matches!(w.as_str(), "stat" | "lstat" | "CORE::stat" | "CORE::lstat")
                )
        };
        if self
            .tokens
            .last()
            .map(|t| &t.kind)
            .is_some_and(is_ft_or_stat)
        {
            return true;
        }
        self.tokens.len() >= 2
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::LParen)
            && is_ft_or_stat(&self.tokens[self.tokens.len() - 2].kind)
            && self.peek_after_ws_at(0) == Some(')')
    }

    #[inline(never)]
    fn prev_token_is_not_match_cold(&self) -> bool {
        let mut idx = self.tokens.len();
        while idx > 0 {
            idx -= 1;
            match self.tokens[idx].kind {
                TokenKind::LParen => continue,
                TokenKind::NotMatch => return true,
                _ => return false,
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn maybe_apply_interp_line_directive_cold(&mut self) {
        let start = self.pos.saturating_sub(1);
        let mut end = start;
        while end < self.chars.len() && self.chars[end] != '\n' {
            end += 1;
        }
        let comment: String = self.chars[start..end].iter().collect();
        if let Some((new_line, opt_file)) = parse_line_directive(comment.trim_end_matches('\r')) {
            self.line = new_line.saturating_sub(1);
            if let Some(f) = opt_file {
                self.pending_line_file = Some(f);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn try_ext_utf8_sentinel_len_cold(&self) -> Option<usize> {
        let rem = self.chars.get(self.pos..)?;
        if rem.len() < 5
            || rem[0] != '\u{10FFFE}'
            || rem[1] != '\u{10FFFF}'
            || rem[2] != '\u{10FFFE}'
        {
            return None;
        }
        let mut j = 3usize;
        while j < rem.len() && rem[j] != '\u{10FFFF}' {
            if !rem[j].is_ascii_hexdigit() || j - 3 >= 16 {
                return None;
            }
            j += 1;
        }
        if j == 3 || j >= rem.len() || rem[j] != '\u{10FFFF}' {
            return None;
        }
        Some(j + 1)
    }

    #[cold]
    #[inline(never)]
    fn try_ext_utf8_raw_delim_len_cold(&self) -> Option<usize> {
        let rem = self.chars.get(self.pos..)?;
        let first = *rem.first()? as u32;
        let need = match first {
            0xF8..=0xFB => 5,
            0xFC..=0xFD => 6,
            0xFE => 7,
            0xFF => 13,
            _ => return None,
        };
        if rem.len() < need {
            return None;
        }
        if rem[1..need].iter().all(|&c| (0x80..=0xBF).contains(&(c as u32))) {
            Some(need)
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn is_valid_raw_utf8_at_cold(&self, start: usize) -> bool {
        let Some(&first_c) = self.chars.get(start) else {
            return true;
        };
        let b = first_c as u32;
        if b < 0x80 || b > 0xFF {
            return true;
        }
        if (0x80..=0xBF).contains(&b) || b == 0xC0 || b == 0xC1 {
            return false;
        }
        let need = match b {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => return false,
        };
        if start + need > self.chars.len() {
            return false;
        }
        self.chars[start + 1..start + need]
            .iter()
            .all(|&c| (0x80..=0xBF).contains(&(c as u32)))
    }

    #[inline(never)]
    fn check_runaway_multiline_str_word_cold(&self, word: &str, word_start: usize) -> Option<String> {
        let (delim, start_line, end_line, ref tail) = self.last_multiline_str.as_ref()?;
        if *end_line != self.line {
            return None;
        }
        if !matches!(
            self.tokens.last().map(|t| &t.kind),
            Some(TokenKind::Str(_) | TokenKind::InterpStr(_))
        ) {
            return None;
        }
        if self.peek() == Some('\'') || word.ends_with("::") {
            return None;
        }
        if matches!(
            word,
            "and" | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x"
                | "isa" | "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                | "else" | "elsif" | "continue"
        ) {
            return None;
        }
        let (close_d, _) = matching_delim(*delim);
        let sp = if word_start > 0 && self.chars[word_start - 1].is_ascii_whitespace() {
            " "
        } else {
            ""
        };
        Some(format!(
            "syntax error at - line {}, near \"{}{}{}\"\n  (Might be a runaway multi-line {}{} string starting on line {})\nExecution of - aborted due to compilation errors.",
            self.line, tail, sp, word, delim, close_d, start_line
        ))
    }

    #[cold]
    #[inline(never)]
    fn read_ext_delimited_body_cold(
        &mut self,
        delim: &[char],
        keep_escapes: bool,
        start_line: u32,
    ) -> Result<String, String> {
        let dlen = delim.len();
        let mut out = String::new();
        while self.pos < self.chars.len() {
            if self.chars[self.pos..].starts_with(delim) {
                for _ in 0..dlen {
                    self.bump();
                }
                return Ok(out);
            }
            let Some(ch) = self.bump() else {
                break;
            };
            if ch == '\\' {
                if self.chars[self.pos..].starts_with(delim) {
                    for _ in 0..dlen {
                        if let Some(dc) = self.bump() {
                            out.push(dc);
                        }
                    }
                    continue;
                }
                if let Some(next) = self.bump() {
                    if !keep_escapes && next == '\\' {
                        out.push('\\');
                    } else {
                        out.push('\\');
                        out.push(next);
                    }
                    continue;
                }
            }
            out.push(ch);
        }
        Err(format!(
            "Can't find string terminator \"\u{FFFD}\" anywhere before EOF at - line {}.",
            start_line
        ))
    }

    #[cold]
    #[inline(never)]
    fn read_quotelike_ext_delim_cold(
        &mut self,
        op: &str,
        seq_len: usize,
    ) -> Result<TokenKind, String> {
        let start_line = self.line;
        let delim: Vec<char> = self.chars[self.pos..self.pos + seq_len].to_vec();
        for _ in 0..seq_len {
            self.bump();
        }
        match op {
            "q" => {
                let s = self.read_ext_delimited_body_cold(&delim, false, start_line)?;
                Ok(TokenKind::Str(s))
            }
            "qq" => {
                let raw = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                if self.begin_charnames != BeginCharnamesState::Default {
                    self.check_blocked_charnames_in_str_cold(&raw, start_line)?;
                }
                check_interp_str_syntax(&raw, start_line, self.utf8_mode, false)?;
                let mut parts = tokenize_interp_str(&raw);
                if parts.iter().any(|p| matches!(p, RawInterpPart::ExprCode(c) if c.contains("<<"))) {
                    self.extract_heredocs_in_interp_parts(&mut parts);
                }
                Ok(TokenKind::InterpStr(parts))
            }
            "qw" => {
                let raw = self.read_ext_delimited_body_cold(&delim, false, start_line)?;
                let words: Vec<String> = raw.split_whitespace().map(|w| w.to_owned()).collect();
                Ok(TokenKind::Qw(words))
            }
            "qx" => {
                let raw = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                Ok(TokenKind::Qx(tokenize_interp_str(&raw)))
            }
            "m" => {
                let pattern = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Match, start_line)?;
                Ok(TokenKind::Regex(Box::new(RegexTok {
                    pattern,
                    interpolate: true,
                    flags,
                    display_pattern: None,
                })))
            }
            "qr" => {
                let pattern = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Qr, start_line)?;
                Ok(TokenKind::Qr(Box::new(RegexTok {
                    pattern,
                    interpolate: true,
                    flags,
                    display_pattern: None,
                })))
            }
            "s" => {
                let pattern = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                let replace = self.read_ext_delimited_body_cold(&delim, true, start_line)?;
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Subst, start_line)?;
                if flags.contains('r') && self.prev_token_is_not_match_cold() {
                    return Err(format!(
                        "Using !~ with s///r doesn't make sense at - line {}.",
                        start_line
                    ));
                }
                Ok(TokenKind::Subst(Box::new(SubstTok {
                    pattern,
                    pattern_interp: true,
                    replace,
                    replace_interp: true,
                    flags,
                })))
            }
            "tr" | "y" => {
                let raw_search = self.read_ext_delimited_body_cold(&delim, false, start_line)?;
                let raw_replace = self.read_ext_delimited_body_cold(&delim, false, start_line)?;
                let flags = self.read_regex_flags();
                validate_regex_flags_cold(&flags, None, RegexFlagsOp::Translit, start_line)?;
                if flags.contains('r') && self.prev_token_is_not_match_cold() {
                    return Err(format!(
                        "Using !~ with tr///r doesn't make sense at - line {}.",
                        start_line
                    ));
                }
                let search = normalize_and_validate_tr_spec(&raw_search, start_line)?;
                let replace = normalize_and_validate_tr_spec(&raw_replace, start_line)?;
                Ok(TokenKind::Translit(Box::new(TranslitTok {
                    search,
                    replace,
                    flags,
                })))
            }
            _ => Err(format!("Unknown quote-like op '{}'", op)),
        }
    }

    #[cold]
    #[inline(never)]
    fn scan_bare_regex_from_chars(&self, start_pos: usize) -> Option<usize> {
        let mut i = start_pos;
        let mut in_class = false;
        let mut class_start = false;
        let mut class_neg = false;
        while i < self.chars.len() {
            let c = self.chars[i];
            if c == '\\' {
                i = (i + 2).min(self.chars.len());
                if in_class {
                    class_start = false;
                    class_neg = false;
                }
                continue;
            }
            if in_class {
                if c == '^' && class_start {
                    class_start = false;
                    class_neg = true;
                } else if c == ']' && !(class_start || class_neg) {
                    in_class = false;
                } else {
                    class_start = false;
                    class_neg = false;
                }
                i += 1;
                continue;
            }
            if c == '[' {
                in_class = true;
                class_start = true;
                class_neg = false;
            } else if c == '/' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn read_re_code_block_into(
        &mut self,
        out: &mut String,
        outer_close: char,
        outer_paired: bool,
        is_postponed: bool,
        start_line: u32,
        code_brace_start: usize,
        rx_heredocs: &mut Vec<(u32, PendingHeredoc)>,
    ) -> Result<bool, String> {
        let mut code_brace_depth = 1usize;
        while let Some(ch) = self.bump() {
            if ch == '\\' && outer_close != '\\' {
                out.push(ch);
                if let Some(next) = self.peek() {
                    if !outer_paired && next == outer_close {
                        // In Perl regexes, escaped outer delimiter becomes unescaped inside pattern.
                        self.bump();
                        out.pop();
                        out.push(next);
                    } else if next == '\\' {
                        // Keep `\\` paired so `\\"` or `\\/` does not swallow the following token.
                        self.bump();
                        out.push(next);
                    }
                }
                continue;
            }
            if !outer_paired && ch == outer_close {
                if ch == '/'
                    && re_code_is_bare_regex_start(out.as_bytes(), out.len(), code_brace_start)
                {
                    if let Some(end_pos) = self.scan_bare_regex_from_chars(self.pos) {
                        out.push('/');
                        while self.pos < end_pos {
                            if let Some(c) = self.bump() {
                                out.push(c);
                            }
                        }
                        continue;
                    }
                }
                return Ok(true);
            }
            if ch == '#' && !out.ends_with('$') {
                out.push(ch);
                while let Some(c) = self.bump() {
                    if !outer_paired && c == outer_close {
                        return Ok(true);
                    }
                    out.push(c);
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            if matches!(ch, '\'' | '"' | '`') && !out.ends_with('$') {
                let is_pkg_sep = ch == '\'' && {
                    let prev_ok = out
                        .as_bytes()
                        .last()
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                    let next_ok = self
                        .peek()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                    if prev_ok && next_ok {
                        let bytes = out.as_bytes();
                        let mut k = bytes.len();
                        while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
                            k -= 1;
                        }
                        k > 0 && matches!(bytes[k - 1], b'$' | b'@' | b'%' | b'*' | b'&')
                    } else {
                        false
                    }
                };
                out.push(ch);
                if is_pkg_sep {
                    continue;
                }
                let q = ch;
                while let Some(c) = self.bump() {
                    if c == '\\' && outer_close != '\\' {
                        out.push(c);
                        if let Some(next) = self.bump() {
                            if !outer_paired && next == outer_close {
                                out.pop();
                            }
                            out.push(next);
                        }
                        continue;
                    }
                    if !outer_paired && c == outer_close {
                        return Ok(true);
                    }
                    out.push(c);
                    if c == q {
                        break;
                    }
                }
                continue;
            }
            if ch == '<' && self.peek() == Some('<') {
                let mut i = self.pos + 1;
                let mut indented = false;
                if self.chars.get(i) == Some(&'~') {
                    indented = true;
                    i += 1;
                }
                while matches!(self.chars.get(i), Some(' ' | '\t')) {
                    i += 1;
                }
                let q = match self.chars.get(i).copied() {
                    Some(c @ ('\'' | '"' | '`')) => {
                        i += 1;
                        Some(c)
                    }
                    _ => None,
                };
                let d_start = i;
                while let Some(&c) = self.chars.get(i) {
                    if let Some(qc) = q {
                        if c == qc {
                            break;
                        }
                        if c == '\\' && self.chars.get(i + 1).is_some() {
                            i += 2;
                            continue;
                        }
                        i += 1;
                    } else if c.is_ascii_alphanumeric() || c == '_' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let delim_ok = match q {
                    Some(qc) => self.chars.get(i) == Some(&qc),
                    None => i > d_start,
                };
                if delim_ok {
                    let delim: String = self.chars[d_start..i].iter().collect();
                    let end_pos = if q.is_some() { i + 1 } else { i };
                    let idx = self.next_heredoc_id;
                    self.next_heredoc_id += 1;
                    while self.collected_heredocs.len() <= idx {
                        self.collected_heredocs.push(TokenKind::Str(String::new()));
                        self.collected_heredoc_raw
                            .push((String::new(), false, self.line));
                    }
                    let mut raw_syntax = String::with_capacity(end_pos - self.pos + 1);
                    raw_syntax.push('<');
                    for &c in &self.chars[self.pos..end_pos] {
                        raw_syntax.push(c);
                    }
                    self.rx_heredoc_displays.push((idx, raw_syntax));
                    rx_heredocs.push((
                        self.line,
                        PendingHeredoc {
                            delimiter: delim,
                            interpolate: q != Some('\''),
                            indented,
                            is_qx: q == Some('`'),
                            placeholder_idx: idx,
                            start_line: self.line,
                        },
                    ));
                    while self.pos < end_pos {
                        self.bump();
                    }
                    out.push_str("\x00HEREDOC:");
                    out.push_str(&idx.to_string());
                    continue;
                }
                out.push(ch);
                continue;
            }
            if ch.is_ascii_alphabetic() {
                let prev_is_ident_or_sigil = out.as_bytes().last().is_some_and(|&b| {
                    b.is_ascii_alphanumeric()
                        || b == b'_'
                        || matches!(b, b'$' | b'@' | b'%' | b'*' | b'&')
                }) || out.ends_with("->") || out.ends_with("::");
                if !prev_is_ident_or_sigil {
                    // Check quote-like operator keyword starting at `ch`
                    let mut kw = String::with_capacity(2);
                    kw.push(ch);
                    if let Some(&c2) = self.chars.get(self.pos) {
                        if c2.is_ascii_alphabetic() {
                            kw.push(c2);
                        }
                    }
                    let matched_kw = match kw.as_str() {
                        "qq" | "qx" | "qw" | "qr" => Some((2usize, false)),
                        "tr" => Some((2usize, true)),
                        _ => match ch {
                            'q' | 'm' => Some((1usize, false)),
                            's' | 'y' => Some((1usize, true)),
                            _ => None,
                        },
                    };
                    if let Some((kw_len, two_part)) = matched_kw {
                        let after_kw = self.pos + (kw_len - 1);
                        let boundary_ok = self
                            .chars
                            .get(after_kw)
                            .is_some_and(|c| !c.is_ascii_alphanumeric() && *c != '_');
                        if boundary_ok {
                            let mut p = after_kw;
                            let mut skipped_ws = false;
                            while let Some(&c) = self.chars.get(p) {
                                if c.is_ascii_whitespace() {
                                    skipped_ws = true;
                                    p += 1;
                                } else {
                                    break;
                                }
                            }
                            let d_opt = self.chars.get(p).copied();
                            if let Some(d1) = d_opt.filter(|&d| {
                                !d.is_ascii_alphanumeric()
                                    && d != '_'
                                    && d != '\\'
                                    && !(d == '=' && self.chars.get(p + 1) == Some(&'>'))
                                    && !(d == ':' && self.chars.get(p + 1) == Some(&':'))
                                    && !(skipped_ws
                                        && matches!(d, ',' | ';' | ')' | ']' | '}' | ':'))
                            }) {
                                // Consume rest of keyword and whitespace
                                out.push(ch);
                                for _ in 1..kw_len {
                                    if let Some(kc) = self.bump() {
                                        out.push(kc);
                                    }
                                }
                                while self.pos < p {
                                    if let Some(wc) = self.bump() {
                                        out.push(wc);
                                    }
                                }
                                // Consume opening delimiter d1
                                let _ = self.bump();
                                if !outer_paired && d1 == outer_close {
                                    return Ok(true);
                                }
                                out.push(d1);
                                let (c1, p1_paired) = matching_delim(d1);
                                let mut pdepth = 1usize;
                                let mut part1_hit_outer = false;
                                while let Some(c) = self.bump() {
                                    if c == '\\' && outer_close != '\\' {
                                        out.push(c);
                                        if let Some(next) = self.bump() {
                                            if !outer_paired && next == outer_close {
                                                out.pop();
                                            }
                                            out.push(next);
                                        }
                                        continue;
                                    }
                                    if !outer_paired && c == outer_close {
                                        part1_hit_outer = true;
                                        break;
                                    }
                                    out.push(c);
                                    if p1_paired && c == d1 {
                                        pdepth += 1;
                                    } else if c == c1 {
                                        pdepth -= 1;
                                        if pdepth == 0 {
                                            break;
                                        }
                                    }
                                }
                                if part1_hit_outer {
                                    return Ok(true);
                                }
                                if two_part && pdepth == 0 {
                                    if p1_paired {
                                        while let Some(c) = self.peek() {
                                            if c.is_ascii_whitespace() {
                                                self.bump();
                                                out.push(c);
                                            } else if c == '#' {
                                                while let Some(cc) = self.bump() {
                                                    if !outer_paired && cc == outer_close {
                                                        return Ok(true);
                                                    }
                                                    out.push(cc);
                                                    if cc == '\n' {
                                                        break;
                                                    }
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                        if let Some(d2) = self.bump() {
                                            if !outer_paired && d2 == outer_close {
                                                return Ok(true);
                                            }
                                            out.push(d2);
                                            let (c2, p2_paired) = matching_delim(d2);
                                            let mut pdepth2 = 1usize;
                                            while let Some(c) = self.bump() {
                                                if c == '\\' && outer_close != '\\' {
                                                    out.push(c);
                                                    if let Some(next) = self.bump() {
                                                        if !outer_paired && next == outer_close {
                                                            out.pop();
                                                        }
                                                        out.push(next);
                                                    }
                                                    continue;
                                                }
                                                if !outer_paired && c == outer_close {
                                                    return Ok(true);
                                                }
                                                out.push(c);
                                                if p2_paired && c == d2 {
                                                    pdepth2 += 1;
                                                } else if c == c2 {
                                                    pdepth2 -= 1;
                                                    if pdepth2 == 0 {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        while let Some(c) = self.bump() {
                                            if c == '\\' && outer_close != '\\' {
                                                out.push(c);
                                                if let Some(next) = self.bump() {
                                                    if !outer_paired && next == outer_close {
                                                        out.pop();
                                                    }
                                                    out.push(next);
                                                }
                                                continue;
                                            }
                                            if !outer_paired && c == outer_close {
                                                return Ok(true);
                                            }
                                            out.push(c);
                                            if c == d1 {
                                                break;
                                            }
                                        }
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
            }
            if ch == '\n' && !rx_heredocs.is_empty() {
                out.push('\n');
                let pending_rx: Vec<PendingHeredoc> =
                    rx_heredocs.drain(..).map(|(_, hd)| hd).collect();
                let saved = std::mem::replace(&mut self.pending_heredocs, pending_rx);
                let res = self.collect_heredocs();
                self.pending_heredocs = saved;
                res?;
                continue;
            }
            if ch == '{' {
                code_brace_depth += 1;
                out.push(ch);
                continue;
            }
            if ch == '}' {
                code_brace_depth -= 1;
                out.push(ch);
                if code_brace_depth == 0 {
                    if self.peek() != Some(')') {
                        return Err(format!(
                            "Sequence ({}{{...}}) not terminated with ')' at - line {}.",
                            if is_postponed { "??" } else { "?" },
                            start_line
                        ));
                    }
                    return Ok(false);
                }
                continue;
            }
            out.push(ch);
        }
        Ok(false)
    }

    #[inline(never)]
    fn read_delimited_regex_body(
        &mut self,
        open: char,
        close: char,
        paired: bool,
    ) -> Result<String, String> {
        let start_line = self.line;
        let interp_escapes = open != '\'';
        self.bump(); // consume open
        let mut depth = 1usize;
        let mut in_char_class = false;
        let mut char_class_start = false;
        let mut char_class_negated = false;
        let mut in_regex_comment = false;
        let mut in_quote_or_case = false;
        let mut u_l_state: u8 = 0;
        let mut seen_hash_on_line = false;
        let mut rx_heredocs: Vec<(u32, PendingHeredoc)> = Vec::new();
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\\' && close != '\\' {
                if let Some(next) = self.bump() {
                    if next == close && !paired {
                        out.push(next);
                    } else {
                        out.push('\\');
                        out.push(next);
                    }
                    if in_char_class {
                        char_class_start = false;
                        char_class_negated = false;
                    } else if interp_escapes && !in_regex_comment {
                        match next {
                            'Q' | 'U' | 'L' | 'F' => {
                                in_quote_or_case = true;
                                u_l_state = 0;
                            }
                            'E' => {
                                in_quote_or_case = false;
                                u_l_state = 0;
                            }
                            'u' | 'l' => {
                                u_l_state = 1;
                            }
                            _ => {
                                u_l_state = 0;
                            }
                        }
                    }
                    continue;
                }
            }
            if in_regex_comment {
                if !paired && ch == close {
                    return Err(format!(
                        "Sequence (?#... not terminated in regex m/{}/ at - line {}.",
                        out, start_line
                    ));
                }
                out.push(ch);
                if ch == ')' {
                    in_regex_comment = false;
                } else if ch == '\n' {
                    seen_hash_on_line = false;
                }
                continue;
            }
            if in_char_class {
                if ch == '\n' {
                    seen_hash_on_line = false;
                }
                if ch == '[' && self.peek().is_some_and(|c| matches!(c, ':' | '=' | '.')) {
                    let kind = self.chars[self.pos];
                    // Only treat `[:` / `[=` / `[.` as a POSIX bracket expression when a
                    // matching `kind]` closes it before an unescaped delimiter or newline.
                    let mut j = self.pos + 1;
                    let mut found_posix_close = false;
                    while j < self.chars.len() {
                        let pc = self.chars[j];
                        if pc == '\n' {
                            break;
                        }
                        if pc == '\\' && close != '\\' {
                            j += 2;
                            continue;
                        }
                        if !paired && pc == close {
                            break;
                        }
                        if pc == kind && self.chars.get(j + 1) == Some(&']') {
                            found_posix_close = true;
                            break;
                        }
                        j += 1;
                    }
                    if found_posix_close {
                        if let Some(kind) = self.bump() {
                            out.push('[');
                            out.push(kind);
                            while let Some(pc) = self.bump() {
                                if pc == '\\' && close != '\\' {
                                    if let Some(next) = self.bump() {
                                        if next == close && !paired {
                                            out.push(next);
                                        } else {
                                            out.push('\\');
                                            out.push(next);
                                        }
                                        continue;
                                    }
                                }
                                out.push(pc);
                                if pc == kind && self.peek() == Some(']') {
                                    self.bump();
                                    out.push(']');
                                    break;
                                }
                            }
                            char_class_start = false;
                            char_class_negated = false;
                            continue;
                        }
                    }
                }
                if ch == '^' && char_class_start {
                    char_class_start = false;
                    char_class_negated = true;
                } else if ch == ']' && !(char_class_start || char_class_negated) {
                    in_char_class = false;
                } else {
                    char_class_start = false;
                    char_class_negated = false;
                }
                if paired && ch == open {
                    depth += 1;
                    out.push(ch);
                } else if ch == close {
                    depth -= 1;
                    if depth == 0 {
                        for (hd_line, hd) in rx_heredocs {
                            if self.line == hd_line {
                                self.pending_heredocs.push(hd);
                            }
                        }
                        return Ok(out);
                    }
                    out.push(ch);
                } else {
                    out.push(ch);
                }
                continue;
            }
            let prev_u_l = u_l_state;
            u_l_state = match (prev_u_l, ch) {
                (1, '(') => 2,
                (2, '?') => 3,
                (3, '?') => 4,
                _ => 0,
            };
            if ch == '\n' {
                seen_hash_on_line = false;
            } else if ch == '#' && !in_quote_or_case && out.ends_with("(?") {
                in_regex_comment = true;
                out.push(ch);
                continue;
            } else if ch == '#' {
                seen_hash_on_line = true;
            } else if ch == '[' && !seen_hash_on_line && !in_quote_or_case {
                in_char_class = true;
                char_class_start = true;
                char_class_negated = false;
            } else if ch == '{'
                && !seen_hash_on_line
                && !in_quote_or_case
                && prev_u_l < 3
                && (out.ends_with("(?") || out.ends_with("(??"))
            {
                let is_postponed = out.ends_with("(??");
                out.push('{');
                let code_brace_start = out.len() - 1;
                let hit_close = self.read_re_code_block_into(
                    &mut out,
                    close,
                    paired,
                    is_postponed,
                    start_line,
                    code_brace_start,
                    &mut rx_heredocs,
                )?;
                if hit_close {
                    depth -= 1;
                    if depth == 0 {
                        for (hd_line, hd) in rx_heredocs {
                            if self.line == hd_line {
                                self.pending_heredocs.push(hd);
                            }
                        }
                        return Ok(out);
                    }
                }
                continue;
            }
            if paired && ch == open {
                depth += 1;
                out.push(ch);
            } else if ch == close {
                depth -= 1;
                if depth == 0 {
                    for (hd_line, hd) in rx_heredocs {
                        if self.line == hd_line {
                            self.pending_heredocs.push(hd);
                        }
                    }
                    return Ok(out);
                }
                out.push(ch);
            } else {
                out.push(ch);
            }
        }
        if in_regex_comment {
            return Err(format!(
                "Sequence (?#... not terminated in regex m/{}/ at - line {}.",
                out, start_line
            ));
        }
        Err(format!("Search pattern not terminated at line {}", start_line))
    }

    #[inline(never)]
    fn read_until_delim(&mut self, close: char, keep_escapes: bool) -> Result<String, String> {
        let start_line = self.line;
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if keep_escapes && ch == '\n' && !self.pending_heredocs.is_empty() {
                self.collect_heredocs()?;
            }
            if ch == '\\' && close != '\\' {
                if let Some(next) = self.bump() {
                    if keep_escapes {
                        if next == close {
                            out.push(next);
                        } else {
                            out.push('\\');
                            out.push(next);
                        }
                    } else if next == close || next == '\\' {
                        out.push(next);
                    } else {
                        out.push('\\');
                        out.push(next);
                    }
                    continue;
                }
            }
            if ch == close {
                return Ok(out);
            }
            out.push(ch);
        }
        Err(format!("Unterminated delimiter starting at line {}", start_line))
    }

    #[inline(never)]
    fn read_regex_literal(&mut self) -> Result<(String, String), String> {
        let rx_line = self.line;
        let pattern = self.read_delimited_regex_body('/', '/', false)?;
        if matches!(self.begin_overload_const, Some((OverloadConstKind::Qr, _)))
            && pattern_has_const_segment_cold(&pattern, true)
        {
            self.record_overload_const_err_cold("qq", "within pattern", rx_line);
        }
        let flags = self.read_regex_flags();
        if pattern.as_bytes().iter().any(|&b| matches!(b, b'$' | b'@' | b'\\')) {
            check_regex_pattern_syntax_cold(&pattern, &flags, rx_line, '/')?;
        }
        validate_regex_flags_cold(&flags, Some(&pattern), RegexFlagsOp::Match, rx_line)?;
        Ok((pattern, flags))
    }

    #[inline(never)]
    fn read_regex_flags(&mut self) -> String {
        let mut flags = String::new();
        while let Some(ch) = self.peek() {
            if self.is_ident_cont(ch) {
                flags.push(ch);
                self.bump();
            } else {
                break;
            }
        }
        flags
    }

    #[inline(never)]
    fn looks_like_heredoc(&self) -> bool {
        let mut i = self.pos + 2;
        if self.chars.get(i) == Some(&'~') {
            i += 1;
        }
        while let Some(&c) = self.chars.get(i) {
            if c == ' ' || c == '\t' {
                i += 1;
            } else {
                break;
            }
        }
        matches!(
            self.chars.get(i),
            Some('\'') | Some('"') | Some('`') | Some('\\')
        ) || matches!(self.chars.get(i), Some(c) if self.is_ident_start(*c))
    }

    #[inline(never)]
    fn check_trailing_float_bareword(&mut self, start: usize) -> Result<(), String> {
        if self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            let mut look = 0usize;
            let mut tail_word = String::new();
            while let Some(c) = self.peek_at(look) {
                if c.is_ascii_alphanumeric() || c == '_' {
                    tail_word.push(c);
                    look += 1;
                } else {
                    break;
                }
            }
            let is_valid_op = matches!(
                tail_word.as_str(),
                "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "and" | "or" | "xor" | "isa"
                    | "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "x"
            ) || (tail_word.starts_with('x')
                && tail_word.len() >= 2
                && tail_word.as_bytes()[1].is_ascii_digit());
            if !is_valid_op {
                let prefix: String = self.chars[start..self.pos].iter().collect();
                for _ in 0..look {
                    self.bump();
                }
                let l = self.line;
                return Err(format!(
                    "Bareword found where operator expected at - line {l}, near \"{prefix}{tail_word}\"\n\t(Missing operator before {tail_word}?)\nsyntax error at - line {l}, near \"{prefix}{tail_word}\"\nExecution of - aborted due to compilation errors."
                ));
            }
        } else if matches!(
            self.peek(),
            Some('"' | '\'' | '$' | '@' | '(' | '[' | '{' | '`' | '\\')
        ) || (self.peek() == Some('~') && self.peek_at(1) != Some('~'))
            || (self.peek() == Some('!') && !matches!(self.peek_at(1), Some('=' | '~')))
        {
            let prefix: String = self.chars[start..self.pos].iter().collect();
            let ch = self.peek().unwrap_or('(');
            let l = self.line;
            return Err(format!(
                "syntax error at - line {l}, near \"{prefix}{ch}\"\nExecution of - aborted due to compilation errors."
            ));
        }
        Ok(())
    }

    #[inline(never)]
    fn maybe_lex_radix_float(&mut self, radix: u32, int_digits: &str) -> Option<f64> {
        let is_digit = |c: char| c.to_digit(radix).is_some();
        let is_frac = self.peek() == Some('.')
            && self.peek_at(1) != Some('.')
            && self
                .peek_at(1)
                .map(|c| is_digit(c) || c == 'p' || c == 'P')
                .unwrap_or(false);
        if !is_frac && !matches!(self.peek(), Some('p' | 'P')) {
            return None;
        }
        // Only treat `.` as radix float if a `p`/`P` exponent follows (otherwise `01.2` is octal + concat!)
        let saved_pos = self.pos;
        let mut frac = String::new();
        if self.peek() == Some('.') {
            self.bump();
            while let Some(c) = self.peek() {
                if is_digit(c) {
                    frac.push(c);
                    self.bump();
                } else if c == '_' {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        if !matches!(self.peek(), Some('p' | 'P')) {
            self.pos = saved_pos;
            return None;
        }
        self.bump();
        let neg_exp = if self.peek() == Some('-') {
            self.bump();
            true
        } else {
            if self.peek() == Some('+') {
                self.bump();
            }
            false
        };
        if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos = saved_pos;
            return None;
        }
        let mut exp_str = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                exp_str.push(c);
                self.bump();
            } else if c == '_' {
                self.bump();
            } else {
                break;
            }
        }
        let e_abs = exp_str.parse::<i32>().unwrap_or(0);
        let exp = if neg_exp { -e_abs } else { e_abs };
        let r_f = radix as f64;
        let mut val = 0.0f64;
        for ch in int_digits.chars() {
            val = val * r_f + (ch.to_digit(radix).unwrap_or(0) as f64);
        }
        let mut scale = 1.0f64 / r_f;
        for ch in frac.chars() {
            val += (ch.to_digit(radix).unwrap_or(0) as f64) * scale;
            scale /= r_f;
        }
        Some(if val == 0.0 { 0.0 } else { val * 2.0f64.powi(exp) })
    }

    #[cold]
    #[inline(never)]
    fn looks_like_quoted_alpha_heredoc(&self) -> bool {
        let mut i = self.pos + 2;
        if self.chars.get(i) == Some(&'~') {
            i += 1;
        }
        while let Some(&c) = self.chars.get(i) {
            if c == ' ' || c == '\t' {
                i += 1;
            } else {
                break;
            }
        }
        let Some(&q) = self.chars.get(i) else {
            return false;
        };
        if !matches!(q, '\'' | '"' | '`') {
            return false;
        }
        i += 1;
        let d_start = i;
        while let Some(&c) = self.chars.get(i) {
            if c == q {
                break;
            }
            if c == '\n' || c == '\r' {
                return false;
            }
            i += 1;
        }
        if self.chars.get(i) != Some(&q) {
            return false;
        }
        let delim: Vec<char> = self.chars[d_start..i].to_vec();
        if delim.is_empty() || delim[0].is_ascii_alphabetic() || delim[0] == '_' {
            return true;
        }
        // For non-alpha quoted delimiters (e.g. `<<'72406'`, `<<'    [perl #114888]'`),
        // confirm a matching terminator line exists later in the source so `$a << "2"` stays bitshift.
        let mut scan = i + 1;
        while scan < self.chars.len() {
            if self.chars[scan] == '\n' {
                let ls = scan + 1;
                let mut le = ls;
                while le < self.chars.len() && self.chars[le] != '\n' && self.chars[le] != '\r' {
                    le += 1;
                }
                if self.chars[ls..le] == delim[..] {
                    return true;
                }
                scan = le;
            } else {
                scan += 1;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn looks_like_unquoted_heredoc_with_term(&self) -> bool {
        let mut i = self.pos + 2;
        let indented = if self.chars.get(i) == Some(&'~') {
            i += 1;
            true
        } else {
            false
        };
        if self.chars.get(i) == Some(&'\\') {
            i += 1;
        }
        let Some(&first) = self.chars.get(i) else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        let d_start = i;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_alphanumeric() || c == '_' {
                i += 1;
            } else {
                break;
            }
        }
        if matches!(self.chars.get(i), Some('(' | '[' | '{')) {
            return false;
        }
        let delim = &self.chars[d_start..i];
        let mut scan = i;
        while scan < self.chars.len() {
            if self.chars[scan] == '\n' {
                let mut ls = scan + 1;
                let mut le = ls;
                while le < self.chars.len() && self.chars[le] != '\n' && self.chars[le] != '\r' {
                    le += 1;
                }
                if indented {
                    while ls < le && matches!(self.chars[ls], ' ' | '\t') {
                        ls += 1;
                    }
                }
                if &self.chars[ls..le] == delim {
                    return true;
                }
                scan = le;
            } else {
                scan += 1;
            }
        }
        false
    }

    #[inline(never)]
    fn read_heredoc_header(&mut self) -> Result<String, String> {
        let start_line = self.line;
        let header_start = self.pos;
        self.bump(); // <
        self.bump(); // <
        let mut indented = false;
        if self.peek() == Some('~') {
            indented = true;
            self.bump();
        }
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' {
                self.bump();
            } else {
                break;
            }
        }
        let mut interpolate = true;
        let mut is_qx = false;
        let delimiter = if let Some(q @ ('\'' | '"' | '`')) = self.peek() {
            self.bump();
            if q == '\'' {
                interpolate = false;
            } else if q == '`' {
                is_qx = true;
            }
            let mut d = String::new();
            let mut closed = false;
            while let Some(c) = self.bump() {
                if c == '\\' {
                    if let Some(esc) = self.bump() {
                        if esc == q || esc == '\\' {
                            d.push(esc);
                        } else {
                            d.push('\\');
                            d.push(esc);
                        }
                        continue;
                    } else {
                        return Err(format!(
                            "Unterminated delimiter for here document at - line {}.\n",
                            start_line
                        ));
                    }
                }
                if c == q {
                    closed = true;
                    break;
                }
                if c == '\n' {
                    return Err(format!(
                        "Unterminated delimiter for here document at - line {}.\n",
                        start_line
                    ));
                }
                d.push(c);
            }
            if !closed {
                return Err(format!(
                    "Unterminated delimiter for here document at - line {}.\n",
                    start_line
                ));
            }
            d
        } else if self.peek() == Some('\\') {
            // `<<\EOF` is identical to `<<'EOF'` (non-interpolating heredoc)
            self.bump();
            interpolate = false;
            let mut d = String::new();
            while let Some(c) = self.peek() {
                if self.is_ident_cont(c) {
                    d.push(c);
                    self.bump();
                } else {
                    break;
                }
            }
            d
        } else {
            let mut d = String::new();
            while let Some(c) = self.peek() {
                if self.is_ident_cont(c) {
                    d.push(c);
                    self.bump();
                } else {
                    break;
                }
            }
            d
        };
        let mut k = self.pos;
        while matches!(self.chars.get(k), Some(' ' | '\t')) {
            k += 1;
        }
        if self.chars.get(k).is_some_and(|c| c.is_ascii_digit()) {
            let mut end = k;
            while self
                .chars
                .get(end)
                .is_some_and(|c| c.is_ascii_digit() || *c == '_' || *c == '.')
            {
                end += 1;
            }
            let num: String = self.chars[k..end].iter().collect();
            let near: String = self.chars[header_start..end].iter().collect();
            return Err(format!(
                "Number found where operator expected at - line {}, near \"{}\"\n\t(Missing operator before {}?)\nsyntax error at - line {}, near \"{}\"",
                start_line, near, num, start_line, near
            ));
        }
        let placeholder_idx = self.next_heredoc_id;
        self.next_heredoc_id += 1;
        self.pending_heredocs.push(PendingHeredoc {
            delimiter,
            interpolate,
            indented,
            is_qx,
            placeholder_idx,
            start_line,
        });
        Ok(format!("\x00HEREDOC:{}", placeholder_idx))
    }

    #[cold]
    #[inline(never)]
    fn extract_heredocs_in_interp_parts(&mut self, parts: &mut [RawInterpPart]) {
        for p in parts.iter_mut() {
            if let RawInterpPart::ExprCode(code) = p {
                if code.contains("<<") {
                    *code = self.extract_heredocs_from_subst_eval(code);
                }
            }
        }
    }

    fn looks_like_diamond(&self) -> bool {
        let mut i = self.pos + 1;
        while let Some(&c) = self.chars.get(i) {
            if c == '>' {
                return true;
            }
            if c == '\n' || c == ';' {
                return false;
            }
            i += 1;
        }
        false
    }

    #[inline(never)]
    fn read_diamond(&mut self) -> Result<String, String> {
        let dline = self.line;
        self.bump(); // <
        let mut inner = String::new();
        while let Some(c) = self.bump() {
            if c == '>' {
                check_interp_str_syntax(&inner, dline, self.utf8_mode, true)?;
                return Ok(inner);
            }
            inner.push(c);
        }
        Err(format!("Unterminated <> at line {}", self.line))
    }
}

fn matching_delim(open: char) -> (char, bool) {
    match open {
        '(' => (')', true),
        '[' => (']', true),
        '{' => ('}', true),
        '<' => ('>', true),
        other => (other, false),
    }
}

/// Tokenize a double-quoted string into literal segments, escape sequences,
/// case-folding modes, and interpolated variable expressions.
#[inline(never)]
pub fn tokenize_interp_str(raw: &str) -> Vec<RawInterpPart> {
    tokenize_interp_impl(raw, false)
}

/// Tokenize an interpolated regex pattern, avoiding greedy array subscript capture
/// for regex character classes like `/$foo[:]/` or `/$foo[$A-Z]/`.
#[inline(never)]
pub fn tokenize_interp_regex(raw: &str) -> Vec<RawInterpPart> {
    tokenize_interp_impl(raw, true)
}

#[cold]
#[inline(never)]
fn looks_like_regex_char_class(inner: &[char]) -> bool {
    if inner.is_empty() {
        return true;
    }
    if matches!(inner[0], ':' | '^') {
        return true;
    }
    let mut prev_bs = false;
    let mut has_sigil = false;
    for &c in inner {
        if prev_bs {
            prev_bs = false;
            continue;
        }
        if c == '\\' {
            prev_bs = true;
            continue;
        }
        if matches!(c, '$' | '@') {
            has_sigil = true;
            break;
        }
    }
    if has_sigil {
        // Perl 5 treats `/$foo[$A-Z]/` (single-letter `$X` range to an ASCII letter)
        // as a character class rather than array subscripting `$foo[$A - Z]`.
        return inner.windows(4).any(|w| {
            w[0] == '$'
                && w[1].is_ascii_alphabetic()
                && w[2] == '-'
                && w[3].is_ascii_alphabetic()
        });
    }
    let digits = inner.strip_prefix(&['-']).unwrap_or(inner);
    if !digits.is_empty() && digits.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    true
}

#[cold]
#[inline(never)]
fn scan_interp_brace_end_char(raw: &str, chars: &[char], brace_char_idx: usize) -> Option<usize> {
    if chars.get(brace_char_idx) != Some(&'{') {
        return None;
    }
    let mut byte_pos = 0usize;
    for &c in &chars[..brace_char_idx] {
        byte_pos += c.len_utf8();
    }
    let close_byte = scan_re_balanced_brace(raw.as_bytes(), byte_pos)?;
    let mut cur_byte = byte_pos;
    let mut j = brace_char_idx;
    while j < chars.len() {
        if cur_byte == close_byte {
            return Some(j + 1);
        }
        cur_byte += chars[j].len_utf8();
        j += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn scan_interp_bracket_end_char(chars: &[char], open_char_idx: usize) -> Option<usize> {
    if chars.get(open_char_idx) != Some(&'[') {
        return None;
    }
    let mut depth = 1usize;
    let mut k = open_char_idx + 1;
    while k < chars.len() && depth > 0 {
        if chars[k] == '[' {
            depth += 1;
        } else if chars[k] == ']' {
            depth -= 1;
        }
        k += 1;
    }
    if depth == 0 { Some(k) } else { None }
}

#[inline(never)]
fn tokenize_interp_impl(raw: &str, in_regex: bool) -> Vec<RawInterpPart> {
    let chars: Vec<char> = raw.chars().collect();
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    let mut in_quote_or_case = false;
    let mut after_single_case = false;
    let mut saw_charname = false;

    while i < chars.len() {
        let ch = chars[i];
        // Inside regexes, skip balanced `(?{...})` / `(??{...})` Perl code blocks verbatim
        // so lexical variables inside code blocks are never prematurely interpolated.
        // Do NOT skip when suppressed by `\Q`/`\U`/`\L`/`\F` or immediately after `\u`/`\l`.
        if in_regex && !in_quote_or_case && !after_single_case && ch == '(' && chars.get(i + 1) == Some(&'?') {
            let (brace_char_idx, is_post) = if chars.get(i + 2) == Some(&'{') {
                (Some(i + 2), false)
            } else if chars.get(i + 2) == Some(&'?') && chars.get(i + 3) == Some(&'{') {
                (Some(i + 3), true)
            } else {
                (None, false)
            };
            if let Some(bstart) = brace_char_idx {
                let mut end_bytes = raw.len();
                let mut byte_pos = 0usize;
                for (ci, &c) in chars.iter().enumerate() {
                    if ci == bstart {
                        break;
                    }
                    byte_pos += c.len_utf8();
                }
                if let Ok((_, close_paren)) =
                    scan_re_code_block_brace(raw.as_bytes(), byte_pos, 1, is_post)
                {
                    end_bytes = close_paren + 1;
                }
                let mut cur_bytes = byte_pos;
                let mut j = bstart;
                while j < chars.len() && cur_bytes < end_bytes {
                    cur_bytes += chars[j].len_utf8();
                    j += 1;
                }
                for &c in &chars[i..j] {
                    lit.push(c);
                }
                i = j;
                continue;
            }
        }
        if ch == '\\' && i + 1 < chars.len() {
            after_single_case = false;
            i += 1;
            match chars[i] {
                'n' => {
                    if in_regex {
                        lit.push_str("\\n");
                    } else {
                        lit.push('\n');
                    }
                }
                'r' => {
                    if in_regex {
                        lit.push_str("\\r");
                    } else {
                        lit.push('\r');
                    }
                }
                't' => {
                    if in_regex {
                        lit.push_str("\\t");
                    } else {
                        lit.push('\t');
                    }
                }
                '0'..='7' | 'N' | 'o' | 'c' | 'x' | 'u' | 'l' | 'U' | 'L' | 'F' | 'Q' | 'E'
                | 'f' | 'b' | 'a' | 'e' => {
                    interp_backslash_rare_cold(
                        &chars,
                        &mut i,
                        in_regex,
                        &mut lit,
                        &mut parts,
                        &mut saw_charname,
                        &mut in_quote_or_case,
                        &mut after_single_case,
                    );
                }
                other => {
                    if in_regex {
                        lit.push('\\');
                    }
                    lit.push(other);
                }
            }
            i += 1;
            continue;
        }
        after_single_case = false;

        if ch == '$' && i + 1 < chars.len() {
            let next = chars[i + 1];
            // ${var} form
            if next == '{' {
                let mut fast_end: Option<usize> = None;
                let mut k = i + 2;
                if k < chars.len()
                    && (chars[k].is_ascii_alphanumeric()
                        || chars[k] == '_'
                        || chars[k] == ':'
                        || chars[k] == '\''
                        || chars[k] == '^')
                {
                    let is_caret = chars[k] == '^';
                    k += 1;
                    while k < chars.len()
                        && (chars[k].is_ascii_alphanumeric()
                            || chars[k] == '_'
                            || (!is_caret && (chars[k] == ':' || chars[k] == '\'')))
                    {
                        k += 1;
                    }
                    if chars.get(k) == Some(&'}') {
                        fast_end = Some(k + 1);
                    }
                }
                if let Some(end) = fast_end.or_else(|| scan_interp_brace_end_char(raw, &chars, i + 1)) {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    let inner: String = chars[i + 2..end - 1].iter().collect();
                    let trimmed = inner.trim();
                    let is_caret_scalar = trimmed.starts_with('^')
                        && !trimmed.contains('[')
                        && !trimmed.contains('{')
                        && !trimmed.contains(char::is_whitespace);
                    let is_simple_ident = trimmed == "$"
                        || (!inner.is_empty()
                            && (inner.chars().all(|c| {
                                c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '\''
                            }) || (inner.chars().count() == 1
                                && inner.chars().next().is_some_and(|ch| {
                                    !matches!(
                                        ch,
                                        '{' | '}'
                                            | '['
                                            | ']'
                                            | '\\'
                                            | '#'
                                            | '$'
                                            | '*'
                                            | '@'
                                            | '%'
                                            | ','
                                            | ';'
                                    ) && !ch.is_whitespace()
                                }))));
                    if is_caret_scalar {
                        parts.push(RawInterpPart::VarScalar(trimmed.to_owned()));
                        i = end;
                    } else if is_simple_ident {
                        parts.push(RawInterpPart::VarScalar(
                            if trimmed == "$" { "$".to_owned() } else { inner },
                        ));
                        i = end;
                    } else {
                        let is_deref_block = trimmed.starts_with('*')
                            || trimmed.starts_with('$')
                            || trimmed.starts_with('\\')
                            || trimmed.starts_with('{')
                            || trimmed.starts_with('(')
                            || trimmed.contains(';');
                        let mut scan = end;
                        if is_deref_block {
                            while scan < chars.len() && (chars[scan] == '{' || chars[scan] == '[')
                            {
                                let open = chars[scan];
                                let close = if open == '[' { ']' } else { '}' };
                                let sub_start = scan;
                                let mut sd = 0usize;
                                let mut cur = scan;
                                while cur < chars.len() {
                                    if chars[cur] == open {
                                        sd += 1;
                                    } else if chars[cur] == close {
                                        sd -= 1;
                                        if sd == 0 {
                                            cur += 1;
                                            break;
                                        }
                                    }
                                    cur += 1;
                                }
                                if sd != 0 {
                                    break;
                                }
                                if in_regex && open == '[' {
                                    let inner_end = cur - 1;
                                    if looks_like_regex_char_class(&chars[sub_start + 1..inner_end]) {
                                        break;
                                    }
                                }
                                scan = cur;
                            }
                        }
                        let sub: String = chars[end..scan].iter().collect();
                        parts.push(RawInterpPart::ExprCode(format!("${{{}}}{}", inner, sub)));
                        i = scan;
                    }
                    continue;
                }
            }
            // Caret variables: $^X, $^O, $^V, etc.
            if next == '^' && i + 2 < chars.len() && chars[i + 2].is_ascii_alphabetic() {
                interp_dollar_caret_cold(&chars, &mut i, &mut lit, &mut parts);
                continue;
            }
            // $$ref scalar deref interpolation (including `$$ref{key}`, `$$ref[0]`) vs $$ (PID)
            if next == '$' {
                interp_dollar_dollar_cold(&chars, &mut i, &mut lit, &mut parts);
                continue;
            }
            // $#arr, $#-, $#+, $#{^CAPTURE}, $#{arr}, $#{$ref} interpolation
            if next == '#'
                && i + 2 < chars.len()
                && (chars[i + 2].is_ascii_alphabetic()
                    || chars[i + 2] == '_'
                    || chars[i + 2] == '{'
                    || matches!(chars[i + 2], '-' | '+'))
            {
                if interp_dollar_hash_cold(raw, &chars, &mut i, &mut lit, &mut parts) {
                    continue;
                }
            }
            // $name, $::name, $a[0], $h{k}, $r->[0], $1, $_, etc.
            let is_leading_colons = next == ':' && chars.get(i + 2) == Some(&':');
            if next.is_alphanumeric()
                || next == '_'
                || is_leading_colons
                || (next == '|' && !in_regex)
                || matches!(
                    next,
                    '!' | '@' | '?' | '.' | '/' | '\\' | ',' | '"' | '&' | '`' | '\'' | '+'
                        | '-' | ']' | '~' | '^' | '=' | '%' | ';' | '<' | '>'
                )
            {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                let start = i;
                i += 1;
                let mut name = String::new();
                if next.is_alphabetic() || next == '_' || is_leading_colons {
                    while i < chars.len() {
                        if chars[i].is_alphanumeric() || chars[i] == '_' {
                            name.push(chars[i]);
                            i += 1;
                        } else if chars[i] == ':'
                            && i + 1 < chars.len()
                            && chars[i + 1] == ':'
                        {
                            name.push_str("::");
                            i += 2;
                        } else if chars[i] == '\''
                            && i + 1 < chars.len()
                            && (chars[i + 1].is_alphabetic() || chars[i + 1] == '_')
                        {
                            name.push_str("::");
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if let Some(rest) = name.strip_prefix("::") {
                        name = format!("main::{}", rest);
                    }
                } else if next.is_ascii_digit() {
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        name.push(chars[i]);
                        i += 1;
                    }
                } else {
                    name.push(next);
                    i += 1;
                }

                // Check postfix subscripting: `[...]`, `{...}`, `->[...]`, `->{...}`
                let mut has_subscript = false;
                loop {
                    if i < chars.len() && (chars[i] == '[' || chars[i] == '{') {
                        let open = chars[i];
                        let close = if open == '[' { ']' } else { '}' };
                        let sub_start = i;
                        let mut depth = 0;
                        let mut scan = i;
                        while scan < chars.len() {
                            if chars[scan] == open {
                                depth += 1;
                            } else if chars[scan] == close {
                                depth -= 1;
                                if depth == 0 {
                                    scan += 1;
                                    break;
                                }
                            }
                            scan += 1;
                        }
                        if in_regex && open == '[' {
                            let inner_end = if scan > sub_start + 1 && chars[scan - 1] == ']' {
                                scan - 1
                            } else {
                                scan
                            };
                            if depth != 0 || looks_like_regex_char_class(&chars[sub_start + 1..inner_end]) {
                                break;
                            }
                        }
                        i = scan;
                        has_subscript = true;
                    } else if i + 2 < chars.len()
                        && chars[i] == '-'
                        && chars[i + 1] == '>'
                        && (chars[i + 2] == '[' || chars[i + 2] == '{')
                    {
                        i += 2;
                        let open = chars[i];
                        let close = if open == '[' { ']' } else { '}' };
                        let mut depth = 0;
                        while i < chars.len() {
                            if chars[i] == open {
                                depth += 1;
                            } else if chars[i] == close {
                                depth -= 1;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            i += 1;
                        }
                        has_subscript = true;
                    } else {
                        break;
                    }
                }

                if has_subscript {
                    let expr_str: String = chars[start..i].iter().collect();
                    parts.push(RawInterpPart::ExprCode(expr_str));
                } else {
                    parts.push(RawInterpPart::VarScalar(name));
                }
                continue;
            }
        }

        if ch == '@' && i + 1 < chars.len() && chars[i + 1] == '{' {
            interp_at_brace_cold(raw, &chars, &mut i, in_regex, &mut lit, &mut parts);
            continue;
        }

        if ch == '@' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == '$'
                && i + 2 < chars.len()
                && (chars[i + 2].is_ascii_alphabetic() || chars[i + 2] == '_' || chars[i + 2] == '{')
            {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                let start_a = i;
                i += 2;
                if chars[i] == '{' {
                    if let Some(end) = scan_interp_brace_end_char(raw, &chars, i) {
                        i = end;
                    } else {
                        i = chars.len();
                    }
                } else {
                    while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                        i += 1;
                    }
                }
                if !in_regex && i < chars.len() {
                    if chars[i] == '{' {
                        if let Some(sub_end) = scan_interp_brace_end_char(raw, &chars, i) {
                            i = sub_end;
                        }
                    } else if chars[i] == '[' {
                        if let Some(sub_end) = scan_interp_bracket_end_char(&chars, i) {
                            i = sub_end;
                        }
                    }
                }
                let expr_str: String = chars[start_a..i].iter().collect();
                parts.push(RawInterpPart::ExprCode(expr_str));
                continue;
            } else if next.is_alphabetic()
                || next == '_'
                || (next == ':' && chars.get(i + 2) == Some(&':'))
            {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                let start_a = i;
                i += 1;
                let mut name = String::new();
                while i < chars.len() {
                    if chars[i].is_alphanumeric() || chars[i] == '_' {
                        name.push(chars[i]);
                        i += 1;
                    } else if chars[i] == ':' && i + 1 < chars.len() && chars[i + 1] == ':' {
                        name.push_str("::");
                        i += 2;
                    } else if chars[i] == '\''
                        && i + 1 < chars.len()
                        && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
                    {
                        name.push_str("::");
                        i += 1;
                    } else {
                        break;
                    }
                }
                if let Some(rest) = name.strip_prefix("::") {
                    name = format!("main::{}", rest);
                }
                // Check for array slice `@arr[0..1]` or hash slice `@hash{k1,k2}` in non-regex interpolation
                if !in_regex && i < chars.len() {
                    if chars[i] == '[' {
                        if let Some(end) = scan_interp_bracket_end_char(&chars, i) {
                            i = end;
                            let expr_str: String = chars[start_a..i].iter().collect();
                            parts.push(RawInterpPart::ExprCode(expr_str));
                            continue;
                        }
                    } else if chars[i] == '{' {
                        if let Some(end) = scan_interp_brace_end_char(raw, &chars, i) {
                            i = end;
                            let expr_str: String = chars[start_a..i].iter().collect();
                            parts.push(RawInterpPart::ExprCode(expr_str));
                            continue;
                        }
                    }
                }
                parts.push(RawInterpPart::VarArray(name));
                continue;
            } else if next.is_ascii_digit() {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                i += 1;
                let mut digits = String::new();
                while i < chars.len() && chars[i].is_ascii_digit() {
                    digits.push(chars[i]);
                    i += 1;
                }
                parts.push(RawInterpPart::VarArray(digits));
                continue;
            } else if next == '+' || next == '-' {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                i += 2;
                parts.push(RawInterpPart::VarArray(next.to_string()));
                continue;
            }
        }

        lit.push(ch);
        i += 1;
    }

    if !lit.is_empty() {
        parts.push(RawInterpPart::Lit(lit));
    }
    if parts.is_empty() {
        parts.push(RawInterpPart::Lit(String::new()));
    }
    if !in_regex && saw_charname {
        parts.push(RawInterpPart::Utf8Mark);
    }
    parts
}

#[cold]
#[inline(never)]
fn push_ext_utf8_sentinel_cold(lit: &mut String, val: u64) {
    lit.push_str("\u{10FFFE}\u{10FFFF}\u{10FFFE}");
    use std::fmt::Write as _;
    let _ = write!(lit, "{:x}", val);
    lit.push('\u{10FFFF}');
}

#[cold]
#[inline(never)]
fn escape_perl_heredoc_lit(body: &str, interpolate: bool) -> String {
    if !interpolate {
        let mut out = String::with_capacity(body.len() + 2);
        out.push('\'');
        for ch in body.chars() {
            if ch == '\\' || ch == '\'' {
                out.push('\\');
            }
            out.push(ch);
        }
        out.push('\'');
        out
    } else {
        if !body.ends_with('\\') {
            for delim in [
                '\x01', '\x02', '\x03', '\x04', '\x05', '\x06', '\x07', '\x1C', '\x1D', '\x1E',
                '\x1F',
            ] {
                if !body.contains(delim) {
                    let mut out = String::with_capacity(body.len() + 4);
                    out.push_str("qq");
                    out.push(delim);
                    out.push_str(body);
                    out.push(delim);
                    return out;
                }
            }
        }
        let mut out = String::with_capacity(body.len() + 2);
        out.push('"');
        for ch in body.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        out
    }
}

#[inline(never)]
fn parse_line_directive(comment: &str) -> Option<(u32, Option<String>)> {
    let rest = comment
        .strip_prefix('#')?
        .trim_start_matches(|c| c == ' ' || c == '\t');
    let rest = rest.strip_prefix("line")?;
    if !rest.starts_with(|c: char| c == ' ' || c == '\t') {
        return None;
    }
    let rest = rest.trim_start_matches(|c| c == ' ' || c == '\t');
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    let line_num = rest[..digits_len].parse::<u32>().ok()?;
    let tail = &rest[digits_len..];
    if !tail.is_empty() && !tail.starts_with(|c: char| c == ' ' || c == '\t' || c == '\r') {
        return None;
    }
    let after = tail.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
    let file = if after.is_empty() {
        None
    } else if after.len() >= 2 && after.starts_with('"') && after.ends_with('"') {
        let inner = &after[1..after.len() - 1];
        if inner.is_empty() {
            None
        } else {
            Some(inner.to_owned())
        }
    } else if after.chars().any(|c| c.is_ascii_whitespace()) {
        return None;
    } else {
        Some(after.to_owned())
    };
    Some((line_num, file))
}

#[cold]
#[inline(never)]
fn resolve_multiline_heredocs_in_str(s: &str) -> String {
    let lines: Vec<&str> = s.split_inclusive('\n').collect();
    if lines.is_empty() {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if let Some(lt_pos) = line.find("<<") {
            let after = &line[lt_pos + 2..];
            let trimmed = after.trim_start_matches(|c| c == ' ' || c == '\t');
            let ws_skip = after.len() - trimmed.len();
            let (interp, delim, consumed) = if let Some(rest) = trimmed.strip_prefix('\\') {
                let d: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                (false, d.clone(), 1 + d.len())
            } else if let Some(rest) = trimmed.strip_prefix('\'') {
                let d: String = rest.chars().take_while(|&c| c != '\'').collect();
                (false, d.clone(), 1 + d.len() + usize::from(rest.len() > d.len()))
            } else if let Some(rest) = trimmed.strip_prefix('"') {
                let d: String = rest.chars().take_while(|&c| c != '"').collect();
                (true, d.clone(), 1 + d.len() + usize::from(rest.len() > d.len()))
            } else {
                let d: String = trimmed.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                (true, d.clone(), d.len())
            };
            if !delim.is_empty() && i < lines.len() {
                let mut body = String::new();
                let mut found = false;
                let mut j = i;
                while j < lines.len() {
                    let bl = lines[j];
                    j += 1;
                    if bl.trim_end_matches(&['\r', '\n'][..]) == delim {
                        found = true;
                        break;
                    }
                    body.push_str(bl);
                }
                if found {
                    let end_pos = lt_pos + 2 + ws_skip + consumed;
                    let inside_dq = {
                        let mut q_open = false;
                        let mut esc = false;
                        for c in line[..lt_pos].chars() {
                            if esc {
                                esc = false;
                                continue;
                            }
                            if c == '\\' {
                                esc = true;
                            } else if c == '"' {
                                q_open = !q_open;
                            }
                        }
                        q_open
                    };
                    let lit = if inside_dq {
                        let mut b = String::with_capacity(body.len() + 8);
                        b.push_str("qq{");
                        for ch in body.chars() {
                            match ch {
                                '\\' => b.push_str("\\\\"),
                                '{' => b.push_str("\\{"),
                                '}' => b.push_str("\\}"),
                                '"' => b.push_str("\\x22"),
                                '$' if !interp => b.push_str("\\$"),
                                '@' if !interp => b.push_str("\\@"),
                                _ => b.push(ch),
                            }
                        }
                        b.push('}');
                        b
                    } else {
                        escape_perl_heredoc_lit(&body, interp)
                    };
                    out.push_str(&line[..lt_pos]);
                    out.push_str(&lit);
                    out.push_str(&line[end_pos..]);
                    i = j;
                    continue;
                }
            }
        }
        out.push_str(line);
    }
    out
}

/// Apply Perl `\u`, `\l`, `\U...\E`, `\L...\E`, `\F...\E`, `\Q...\E` case modes to a sequence of evaluated pieces.
#[cold]
#[inline(never)]
pub fn apply_case_modes(parts: Vec<(Option<CaseMode>, String)>) -> String {
    apply_case_modes_capped(parts, usize::MAX).unwrap_or_default()
}

/// Bounded variant of `apply_case_modes` returning `Err(())` before the materialized output
/// exceeds `max_bytes` (covering `\Q` 2x escaping and `\U`/`\F` multi-byte Unicode expansion).
#[cold]
#[inline(never)]
pub fn apply_case_modes_capped(
    parts: Vec<(Option<CaseMode>, String)>,
    max_bytes: usize,
) -> Result<String, ()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SpanMode {
        UpperAll,
        LowerAll,
        FoldAll,
        QuoteMeta,
    }

    let mut out = String::new();
    // Perl maintains a stack of `\Q` and case-span (`\U`/`\L`/`\F`) scopes; `\E` pops only the innermost frame,
    // while `\U`/`\L`/`\F` replace an active case-span on the same tier.
    let mut stack: Vec<SpanMode> = Vec::new();
    let mut upper_next = false;
    let mut lower_next = false;

    for (mode, text) in parts {
        if let Some(m) = mode {
            match m {
                CaseMode::UpperNext => {
                    upper_next = true;
                    lower_next = false;
                }
                CaseMode::LowerNext => {
                    lower_next = true;
                    upper_next = false;
                }
                CaseMode::UpperAll | CaseMode::LowerAll => {
                    let sm = if matches!(m, CaseMode::UpperAll) {
                        SpanMode::UpperAll
                    } else {
                        SpanMode::LowerAll
                    };
                    if let Some(pos) = stack
                        .iter()
                        .rposition(|x| matches!(x, SpanMode::UpperAll | SpanMode::LowerAll | SpanMode::FoldAll))
                    {
                        stack[pos] = sm;
                    } else {
                        stack.push(sm);
                    }
                }
                CaseMode::QuoteMeta => {
                    stack.push(SpanMode::QuoteMeta);
                }
                CaseMode::End => {
                    upper_next = false;
                    lower_next = false;
                    stack.pop();
                }
            }
            continue;
        }
        if text == "\u{FDD0}\u{FDD1}FC\u{FDD0}" {
            if let Some(pos) = stack
                .iter()
                .rposition(|x| matches!(x, SpanMode::UpperAll | SpanMode::LowerAll | SpanMode::FoldAll))
            {
                stack[pos] = SpanMode::FoldAll;
            }
            continue;
        }
        let quote_meta = stack.iter().any(|x| matches!(x, SpanMode::QuoteMeta));
        let case_span = stack
            .iter()
            .rev()
            .find(|x| matches!(x, SpanMode::UpperAll | SpanMode::LowerAll | SpanMode::FoldAll))
            .copied();
        let has_wide = quote_meta && text.chars().any(|c| (c as u32) > 0xFF);
        for ch in text.chars() {
            let mut c_str = if upper_next {
                upper_next = false;
                lexer_titlecase_char(ch)
            } else if lower_next {
                lower_next = false;
                ch.to_lowercase().to_string()
            } else if matches!(case_span, Some(SpanMode::UpperAll)) {
                ch.to_uppercase().to_string()
            } else if matches!(case_span, Some(SpanMode::FoldAll)) {
                lexer_foldcase_char(ch)
            } else if matches!(case_span, Some(SpanMode::LowerAll)) {
                ch.to_lowercase().to_string()
            } else {
                ch.to_string()
            };
            if quote_meta {
                let mut q = String::new();
                for qc in c_str.chars() {
                    let is_word = if has_wide || (qc as u32) > 0xFF {
                        qc.is_alphanumeric() || qc == '_'
                    } else {
                        qc.is_ascii_alphanumeric() || qc == '_'
                    };
                    if !is_word {
                        q.push('\\');
                    }
                    q.push(qc);
                }
                c_str = q;
            }
            if out.len().saturating_add(c_str.len()) > max_bytes {
                return Err(());
            }
            out.push_str(&c_str);
        }
    }
    Ok(out)
}

#[cold]
#[inline(never)]
fn lookup_unicode_script_digit(up: &str) -> Option<char> {
    let (prefix, digit_word) = up.rsplit_once("DIGIT ")?;
    let offset: u32 = match digit_word {
        "ZERO" => 0,
        "ONE" => 1,
        "TWO" => 2,
        "THREE" => 3,
        "FOUR" => 4,
        "FIVE" => 5,
        "SIX" => 6,
        "SEVEN" => 7,
        "EIGHT" => 8,
        "NINE" => 9,
        _ => return None,
    };
    let base: u32 = match prefix {
        "" => 0x0030,
        "ARABIC-INDIC " => 0x0660,
        "EXTENDED ARABIC-INDIC " => 0x06F0,
        "NKO " => 0x07C0,
        "DEVANAGARI " => 0x0966,
        "BENGALI " => 0x09E6,
        "GURMUKHI " => 0x0A66,
        "GUJARATI " => 0x0AE6,
        "ORIYA " => 0x0B66,
        "TAMIL " => 0x0BE6,
        "TELUGU " => 0x0C66,
        "KANNADA " => 0x0CE6,
        "MALAYALAM " => 0x0D66,
        "SINHALA LITH " => 0x0DE6,
        "THAI " => 0x0E50,
        "LAO " => 0x0ED0,
        "TIBETAN " => 0x0F20,
        "MYANMAR " => 0x1040,
        "KHMER " => 0x17E0,
        "MONGOLIAN " => 0x1810,
        "FULLWIDTH " => 0xFF10,
        "CHAKMA " => 0x11136,
        _ => return None,
    };
    char::from_u32(base + offset)
}

#[cold]
#[inline(never)]
fn lookup_unicode_char_name(name: &str) -> Option<char> {
    let up = name.trim().to_ascii_uppercase();
    // Single-letter ASCII names: LATIN CAPITAL LETTER X / LATIN SMALL LETTER X
    if let Some(rest) = up.strip_prefix("LATIN CAPITAL LETTER ") {
        if rest.len() == 1 {
            let b = rest.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some(b as char);
            }
        }
    }
    if let Some(rest) = up.strip_prefix("LATIN SMALL LETTER ") {
        if rest.len() == 1 {
            let b = rest.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some((b + 32) as char);
            }
        }
    }
    if let Some(d) = lookup_unicode_script_digit(&up) {
        return Some(d);
    }
    Some(match up.as_str() {
        "NULL" | "NUL" => '\u{0000}',
        "CHARACTER TABULATION" | "TAB" | "HT" => '\t',
        "LINE FEED" | "LF" | "NEW LINE" | "NL" => '\n',
        "LINE TABULATION" | "VT" => '\u{000B}',
        "FORM FEED" | "FF" => '\u{000C}',
        "CARRIAGE RETURN" | "CR" => '\r',
        "ESCAPE" | "ESC" => '\u{001B}',
        "SPACE" | "SP" => ' ',
        "EXCLAMATION MARK" => '!',
        "QUOTATION MARK" => '"',
        "NUMBER SIGN" => '#',
        "DOLLAR SIGN" => '$',
        "PERCENT SIGN" => '%',
        "AMPERSAND" => '&',
        "APOSTROPHE" => '\'',
        "LEFT PARENTHESIS" => '(',
        "RIGHT PARENTHESIS" => ')',
        "ASTERISK" => '*',
        "PLUS SIGN" => '+',
        "COMMA" => ',',
        "HYPHEN-MINUS" => '-',
        "FULL STOP" => '.',
        "SOLIDUS" => '/',
        "COLON" => ':',
        "SEMICOLON" => ';',
        "LESS-THAN SIGN" => '<',
        "EQUALS SIGN" => '=',
        "GREATER-THAN SIGN" => '>',
        "QUESTION MARK" => '?',
        "COMMERCIAL AT" => '@',
        "LEFT SQUARE BRACKET" => '[',
        "REVERSE SOLIDUS" => '\\',
        "RIGHT SQUARE BRACKET" => ']',
        "CIRCUMFLEX ACCENT" => '^',
        "LOW LINE" => '_',
        "GRAVE ACCENT" => '`',
        "LEFT CURLY BRACKET" => '{',
        "VERTICAL LINE" => '|',
        "RIGHT CURLY BRACKET" => '}',
        "TILDE" => '~',
        "DELETE" | "DEL" => '\u{007F}',
        "NEXT LINE" | "NEL" => '\u{0085}',
        "NO-BREAK SPACE" | "NBSP" => '\u{00A0}',
        "LATIN CAPITAL LETTER A WITH GRAVE" => '\u{00C0}',
        "LATIN CAPITAL LETTER A WITH ACUTE" => '\u{00C1}',
        "LATIN CAPITAL LETTER A WITH CIRCUMFLEX" => '\u{00C2}',
        "LATIN CAPITAL LETTER A WITH TILDE" => '\u{00C3}',
        "LATIN CAPITAL LETTER A WITH DIAERESIS" => '\u{00C4}',
        "LATIN CAPITAL LETTER A WITH RING ABOVE" => '\u{00C5}',
        "LATIN CAPITAL LETTER AE" => '\u{00C6}',
        "LATIN CAPITAL LETTER C WITH CEDILLA" => '\u{00C7}',
        "LATIN CAPITAL LETTER E WITH GRAVE" => '\u{00C8}',
        "LATIN CAPITAL LETTER E WITH ACUTE" => '\u{00C9}',
        "LATIN CAPITAL LETTER E WITH CIRCUMFLEX" => '\u{00CA}',
        "LATIN CAPITAL LETTER E WITH DIAERESIS" => '\u{00CB}',
        "LATIN CAPITAL LETTER I WITH GRAVE" => '\u{00CC}',
        "LATIN CAPITAL LETTER I WITH ACUTE" => '\u{00CD}',
        "LATIN CAPITAL LETTER I WITH CIRCUMFLEX" => '\u{00CE}',
        "LATIN CAPITAL LETTER I WITH DIAERESIS" => '\u{00CF}',
        "LATIN CAPITAL LETTER ETH" => '\u{00D0}',
        "LATIN CAPITAL LETTER N WITH TILDE" => '\u{00D1}',
        "LATIN CAPITAL LETTER O WITH GRAVE" => '\u{00D2}',
        "LATIN CAPITAL LETTER O WITH ACUTE" => '\u{00D3}',
        "LATIN CAPITAL LETTER O WITH CIRCUMFLEX" => '\u{00D4}',
        "LATIN CAPITAL LETTER O WITH TILDE" => '\u{00D5}',
        "LATIN CAPITAL LETTER O WITH DIAERESIS" => '\u{00D6}',
        "LATIN CAPITAL LETTER O WITH STROKE" => '\u{00D8}',
        "LATIN CAPITAL LETTER U WITH GRAVE" => '\u{00D9}',
        "LATIN CAPITAL LETTER U WITH ACUTE" => '\u{00DA}',
        "LATIN CAPITAL LETTER U WITH CIRCUMFLEX" => '\u{00DB}',
        "LATIN CAPITAL LETTER U WITH DIAERESIS" => '\u{00DC}',
        "LATIN CAPITAL LETTER Y WITH ACUTE" => '\u{00DD}',
        "LATIN CAPITAL LETTER THORN" => '\u{00DE}',
        "LATIN SMALL LETTER SHARP S" => '\u{00DF}',
        "LATIN SMALL LETTER A WITH GRAVE" => '\u{00E0}',
        "LATIN SMALL LETTER A WITH ACUTE" => '\u{00E1}',
        "LATIN SMALL LETTER A WITH CIRCUMFLEX" => '\u{00E2}',
        "LATIN SMALL LETTER A WITH TILDE" => '\u{00E3}',
        "LATIN SMALL LETTER A WITH DIAERESIS" => '\u{00E4}',
        "LATIN SMALL LETTER A WITH RING ABOVE" => '\u{00E5}',
        "LATIN SMALL LETTER AE" => '\u{00E6}',
        "LATIN SMALL LETTER C WITH CEDILLA" => '\u{00E7}',
        "LATIN SMALL LETTER E WITH GRAVE" => '\u{00E8}',
        "LATIN SMALL LETTER E WITH ACUTE" => '\u{00E9}',
        "LATIN SMALL LETTER E WITH CIRCUMFLEX" => '\u{00EA}',
        "LATIN SMALL LETTER E WITH DIAERESIS" => '\u{00EB}',
        "LATIN SMALL LETTER I WITH GRAVE" => '\u{00EC}',
        "LATIN SMALL LETTER I WITH ACUTE" => '\u{00ED}',
        "LATIN SMALL LETTER I WITH CIRCUMFLEX" => '\u{00EE}',
        "LATIN SMALL LETTER I WITH DIAERESIS" => '\u{00EF}',
        "LATIN SMALL LETTER ETH" => '\u{00F0}',
        "LATIN SMALL LETTER N WITH TILDE" => '\u{00F1}',
        "LATIN SMALL LETTER O WITH GRAVE" => '\u{00F2}',
        "LATIN SMALL LETTER O WITH ACUTE" => '\u{00F3}',
        "LATIN SMALL LETTER O WITH CIRCUMFLEX" => '\u{00F4}',
        "LATIN SMALL LETTER O WITH TILDE" => '\u{00F5}',
        "LATIN SMALL LETTER O WITH DIAERESIS" => '\u{00F6}',
        "LATIN SMALL LETTER O WITH STROKE" => '\u{00F8}',
        "LATIN SMALL LETTER U WITH GRAVE" => '\u{00F9}',
        "LATIN SMALL LETTER U WITH ACUTE" => '\u{00FA}',
        "LATIN SMALL LETTER U WITH CIRCUMFLEX" => '\u{00FB}',
        "LATIN SMALL LETTER U WITH DIAERESIS" => '\u{00FC}',
        "LATIN SMALL LETTER Y WITH ACUTE" => '\u{00FD}',
        "LATIN SMALL LETTER THORN" => '\u{00FE}',
        "LATIN CAPITAL LETTER SHARP S" => '\u{1E9E}',
        "LATIN SMALL LETTER Y WITH DIAERESIS" => '\u{00FF}',
        "LATIN CAPITAL LETTER A WITH MACRON" => '\u{0100}',
        "LATIN CAPITAL LETTER Y WITH DIAERESIS" => '\u{0178}',
        "LATIN SMALL LETTER LONG S" => '\u{017F}',
        "LATIN SMALL LETTER B WITH STROKE" => '\u{0180}',
        "LATIN CAPITAL LETTER I WITH DOT ABOVE" => '\u{0130}',
        "LATIN SMALL LETTER DOTLESS I" => '\u{0131}',
        "MODIFIER LETTER SMALL Y" => '\u{02B8}',
        "MODIFIER LETTER PRIME" => '\u{02B9}',
        "COMBINING GRAVE ACCENT" => '\u{0300}',
        "COMBINING ACUTE ACCENT" => '\u{0301}',
        "COMBINING TILDE" => '\u{0303}',
        "COMBINING DIAERESIS" => '\u{0308}',
        "COMBINING CEDILLA" => '\u{0327}',
        "GREEK CAPITAL LETTER ALPHA" => '\u{0391}',
        "GREEK CAPITAL LETTER ALPHA WITH VRACHY" => '\u{1FB8}',
        "GREEK SMALL LETTER ALPHA WITH VRACHY" => '\u{1FB0}',
        "SNOWFLAKE" => '\u{2744}',
        "GREEK CAPITAL LETTER GAMMA" => '\u{0393}',
        "GREEK CAPITAL LETTER PI" => '\u{03A0}',
        "GREEK SMALL LETTER PI" => '\u{03C0}',
        "HEBREW POINT RAFE" => '\u{05BF}',
        "COFFIN" => '\u{26B0}',
        "HIRAGANA LETTER SMALL A" => '\u{3041}',
        "KATAKANA LETTER SMALL A" => '\u{30A1}',
        "GREEK CAPITAL LETTER SIGMA" => '\u{03A3}',
        "GREEK SMALL LETTER MU" => '\u{03BC}',
        "GREEK SMALL LETTER FINAL SIGMA" => '\u{03C2}',
        "GREEK SMALL LETTER SIGMA" => '\u{03C3}',
        "CYRILLIC SMALL LETTER A" => '\u{0430}',
        "CYRILLIC SMALL LETTER ER" => '\u{0440}',
        "CYRILLIC SMALL LETTER U" => '\u{0443}',
        "CYRILLIC THOUSANDS SIGN" => '\u{0482}',
        "COMBINING CYRILLIC TITLO" => '\u{0483}',
        "COMBINING CYRILLIC PALATALIZATION" => '\u{0484}',
        "HEBREW LETTER ALEF" => '\u{05D0}',
        "HEBREW LETTER TAV" => '\u{05EA}',
        "ARABIC NUMBER SIGN" => '\u{0600}',
        "ARABIC COMMA" => '\u{060C}',
        "ARABIC LETTER HAMZA" => '\u{0621}',
        "ARABIC LETTER ALEF" => '\u{0627}',
        "THAANA LETTER HAA" => '\u{0780}',
        "DEVANAGARI STRESS SIGN UDATTA" => '\u{0951}',
        "DEVANAGARI STRESS SIGN ANUDATTA" => '\u{0952}',
        "DEVANAGARI DANDA" => '\u{0964}',
        "DEVANAGARI DOUBLE DANDA" => '\u{0965}',
        "BENGALI LETTER A" => '\u{0985}',
        "SINHALA LETTER RAYANNA" => '\u{0DBB}',
        "THAI CHARACTER SARA I" => '\u{0E34}',
        "GEORGIAN PARAGRAPH SEPARATOR" => '\u{10FB}',
        "VEDIC TONE YAJURVEDIC KATHAKA INDEPENDENT SVARITA" => '\u{1CD7}',
        "NORTH INDIC FRACTION ONE QUARTER" => '\u{A830}',
        "NORTH INDIC QUANTITY MARK" => '\u{A839}',
        "DEVANAGARI SIGN CANDRABINDU VIRAMA" => '\u{A8F3}',
        "JAVANESE PANGRANGKEP" => '\u{A9CF}',
        "MICRO SIGN" => '\u{00B5}',
        "ZERO WIDTH NON-JOINER" | "ZWNJ" => '\u{200C}',
        "ZERO WIDTH JOINER" | "ZWJ" => '\u{200D}',
        "LINE SEPARATOR" => '\u{2028}',
        "PARAGRAPH SEPARATOR" => '\u{2029}',
        "KELVIN SIGN" => '\u{212A}',
        "ANGSTROM SIGN" => '\u{212B}',
        "ROMAN NUMERAL ONE" => '\u{2160}',
        "SMALL ROMAN NUMERAL ONE" => '\u{2170}',
        "WHITE SMILING FACE" => '\u{263A}',
        "GLAGOLITIC CAPITAL LETTER AZU" => '\u{2C00}',
        "LATIN SMALL LIGATURE FF" => '\u{FB00}',
        "LATIN SMALL LIGATURE FI" => '\u{FB01}',
        "LATIN SMALL LIGATURE FL" => '\u{FB02}',
        "LATIN SMALL LIGATURE FFI" => '\u{FB03}',
        "LATIN SMALL LIGATURE FFL" => '\u{FB04}',
        "LATIN SMALL LIGATURE LONG S T" => '\u{FB05}',
        "LATIN SMALL LIGATURE ST" => '\u{FB06}',
        "IDEOGRAPHIC SPACE" => '\u{3000}',
        "BOM" | "BYTE ORDER MARK" | "ZERO WIDTH NO-BREAK SPACE" => '\u{FEFF}',
        "FULLWIDTH LEFT PARENTHESIS" => '\u{FF08}',
        "FULLWIDTH RIGHT PARENTHESIS" => '\u{FF09}',
        "REPLACEMENT CHARACTER" => '\u{FFFD}',
        "OLD PERMIC LETTER AN" => '\u{10350}',
        "DESERET SMALL LETTER LONG I" => '\u{10428}',
        "DESERET SMALL LETTER WU" => '\u{10436}',
        "DROMEDARY CAMEL" => '\u{1F42A}',
        "EM DASH" => '\u{2014}',
        "POUND SIGN" => '\u{00A3}',
        "SOFT HYPHEN" | "SHY" => '\u{00AD}',
        "THIN SPACE" => '\u{2009}',
        "COMBINING ENCLOSING CIRCLE BACKSLASH" => '\u{20E0}',
        _ => return None,
    })
}

#[cold]
#[inline(never)]
fn lexer_titlecase_char(c: char) -> String {
    match c {
        '\u{00DF}' => "Ss".to_owned(),
        '\u{0149}' => "\u{02BC}N".to_owned(),
        '\u{01C4}' | '\u{01C5}' | '\u{01C6}' => "\u{01C5}".to_owned(),
        '\u{01C7}' | '\u{01C8}' | '\u{01C9}' => "\u{01C8}".to_owned(),
        '\u{01CA}' | '\u{01CB}' | '\u{01CC}' => "\u{01CB}".to_owned(),
        '\u{01F1}' | '\u{01F2}' | '\u{01F3}' => "\u{01F2}".to_owned(),
        '\u{0587}' => "\u{0535}\u{0582}".to_owned(),
        '\u{FB00}' => "Ff".to_owned(),
        '\u{FB01}' => "Fi".to_owned(),
        '\u{FB02}' => "Fl".to_owned(),
        '\u{FB03}' => "Ffi".to_owned(),
        '\u{FB04}' => "Ffl".to_owned(),
        '\u{FB05}' | '\u{FB06}' => "St".to_owned(),
        '\u{FB13}' => "\u{0544}\u{0576}".to_owned(),
        '\u{FB14}' => "\u{0544}\u{0565}".to_owned(),
        '\u{FB15}' => "\u{0544}\u{056B}".to_owned(),
        '\u{FB16}' => "\u{054E}\u{0576}".to_owned(),
        '\u{FB17}' => "\u{0544}\u{056D}".to_owned(),
        _ => {
            let mut it = c.to_uppercase();
            let Some(first) = it.next() else {
                return String::new();
            };
            let rest: String = it.collect();
            if rest.is_empty() {
                first.to_string()
            } else {
                let mut out = first.to_string();
                out.push_str(&rest.to_lowercase());
                out
            }
        }
    }
}

#[cold]
#[inline(never)]
fn lexer_foldcase_char(c: char) -> String {
    if c.is_ascii() {
        return c.to_ascii_lowercase().to_string();
    }
    match c {
        '\u{00B5}' => "\u{03BC}".to_owned(),
        '\u{00DF}' | '\u{1E9E}' => "ss".to_owned(),
        '\u{0130}' => "i\u{0307}".to_owned(),
        '\u{0149}' => "\u{02BC}n".to_owned(),
        '\u{017F}' => "s".to_owned(),
        '\u{01F0}' => "j\u{030C}".to_owned(),
        '\u{0345}' => "\u{03B9}".to_owned(),
        '\u{0390}' => "\u{03B9}\u{0308}\u{0301}".to_owned(),
        '\u{03B0}' => "\u{03C5}\u{0308}\u{0301}".to_owned(),
        '\u{03C2}' => "\u{03C3}".to_owned(),
        '\u{03D0}' => "\u{03B2}".to_owned(),
        '\u{03D1}' => "\u{03B8}".to_owned(),
        '\u{03D5}' => "\u{03C6}".to_owned(),
        '\u{03D6}' => "\u{03C0}".to_owned(),
        '\u{03F0}' => "\u{03BA}".to_owned(),
        '\u{03F1}' => "\u{03C1}".to_owned(),
        '\u{03F4}' => "\u{03B8}".to_owned(),
        '\u{03F5}' => "\u{03B5}".to_owned(),
        '\u{0587}' => "\u{0565}\u{0582}".to_owned(),
        '\u{1C80}' => "\u{0432}".to_owned(),
        '\u{1C81}' => "\u{0434}".to_owned(),
        '\u{1C82}' => "\u{043E}".to_owned(),
        '\u{1C83}' => "\u{0441}".to_owned(),
        '\u{1C84}' | '\u{1C85}' => "\u{0442}".to_owned(),
        '\u{1C86}' => "\u{044A}".to_owned(),
        '\u{1C87}' => "\u{0463}".to_owned(),
        '\u{1C88}' => "\u{A64B}".to_owned(),
        '\u{1E96}' => "h\u{0331}".to_owned(),
        '\u{1E97}' => "t\u{0308}".to_owned(),
        '\u{1E98}' => "w\u{030A}".to_owned(),
        '\u{1E99}' => "y\u{030A}".to_owned(),
        '\u{1E9A}' => "a\u{02BE}".to_owned(),
        '\u{1E9B}' => "\u{1E61}".to_owned(),
        '\u{1F50}' => "\u{03C5}\u{0313}".to_owned(),
        '\u{1F52}' => "\u{03C5}\u{0313}\u{0300}".to_owned(),
        '\u{1F54}' => "\u{03C5}\u{0313}\u{0301}".to_owned(),
        '\u{1F56}' => "\u{03C5}\u{0313}\u{0342}".to_owned(),
        '\u{1F80}'..='\u{1F87}' => {
            let base = char::from_u32(0x1F00 + (c as u32 - 0x1F80)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1F88}'..='\u{1F8F}' => {
            let base = char::from_u32(0x1F00 + (c as u32 - 0x1F88)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1F90}'..='\u{1F97}' => {
            let base = char::from_u32(0x1F20 + (c as u32 - 0x1F90)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1F98}'..='\u{1F9F}' => {
            let base = char::from_u32(0x1F20 + (c as u32 - 0x1F98)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1FA0}'..='\u{1FA7}' => {
            let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA0)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1FA8}'..='\u{1FAF}' => {
            let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA8)).unwrap_or(c);
            format!("{}\u{03B9}", base)
        }
        '\u{1FB2}' => "\u{1F70}\u{03B9}".to_owned(),
        '\u{1FB3}' | '\u{1FBC}' => "\u{03B1}\u{03B9}".to_owned(),
        '\u{1FB4}' => "\u{03AC}\u{03B9}".to_owned(),
        '\u{1FB6}' => "\u{03B1}\u{0342}".to_owned(),
        '\u{1FB7}' => "\u{03B1}\u{0342}\u{03B9}".to_owned(),
        '\u{1FBE}' => "\u{03B9}".to_owned(),
        '\u{1FC2}' => "\u{1F74}\u{03B9}".to_owned(),
        '\u{1FC3}' | '\u{1FCC}' => "\u{03B7}\u{03B9}".to_owned(),
        '\u{1FC4}' => "\u{03AE}\u{03B9}".to_owned(),
        '\u{1FC6}' => "\u{03B7}\u{0342}".to_owned(),
        '\u{1FC7}' => "\u{03B7}\u{0342}\u{03B9}".to_owned(),
        '\u{1FD2}' => "\u{03B9}\u{0308}\u{0300}".to_owned(),
        '\u{1FD3}' => "\u{03B9}\u{0308}\u{0301}".to_owned(),
        '\u{1FD6}' => "\u{03B9}\u{0342}".to_owned(),
        '\u{1FD7}' => "\u{03B9}\u{0308}\u{0342}".to_owned(),
        '\u{1FE2}' => "\u{03C5}\u{0308}\u{0300}".to_owned(),
        '\u{1FE3}' => "\u{03C5}\u{0308}\u{0301}".to_owned(),
        '\u{1FE4}' => "\u{03C1}\u{0313}".to_owned(),
        '\u{1FE6}' => "\u{03C5}\u{0342}".to_owned(),
        '\u{1FE7}' => "\u{03C5}\u{0308}\u{0342}".to_owned(),
        '\u{1FF2}' => "\u{1F7C}\u{03B9}".to_owned(),
        '\u{1FF3}' | '\u{1FFC}' => "\u{03C9}\u{03B9}".to_owned(),
        '\u{1FF4}' => "\u{03CE}\u{03B9}".to_owned(),
        '\u{1FF6}' => "\u{03C9}\u{0342}".to_owned(),
        '\u{1FF7}' => "\u{03C9}\u{0342}\u{03B9}".to_owned(),
        '\u{FB00}' => "ff".to_owned(),
        '\u{FB01}' => "fi".to_owned(),
        '\u{FB02}' => "fl".to_owned(),
        '\u{FB03}' => "ffi".to_owned(),
        '\u{FB04}' => "ffl".to_owned(),
        '\u{FB05}' | '\u{FB06}' => "st".to_owned(),
        '\u{FB13}' => "\u{0574}\u{0576}".to_owned(),
        '\u{FB14}' => "\u{0574}\u{0565}".to_owned(),
        '\u{FB15}' => "\u{0574}\u{056B}".to_owned(),
        '\u{FB16}' => "\u{057E}\u{0576}".to_owned(),
        '\u{FB17}' => "\u{0574}\u{056D}".to_owned(),
        _ => c.to_lowercase().to_string(),
    }
}

// Exact Perl 5.34.1 (Unicode 13.0) `_Perl_IDStart` ranges for code points >= 0x80 (628 ranges).
static PERL_ID_START_RANGES: [(u32, u32); 628] = [
    (0x00AA, 0x00AA), (0x00B5, 0x00B5), (0x00BA, 0x00BA), (0x00C0, 0x00D6),
    (0x00D8, 0x00F6), (0x00F8, 0x02C1), (0x02C6, 0x02D1), (0x02E0, 0x02E4),
    (0x02EC, 0x02EC), (0x02EE, 0x02EE), (0x0370, 0x0374), (0x0376, 0x0377),
    (0x037B, 0x037D), (0x037F, 0x037F), (0x0386, 0x0386), (0x0388, 0x038A),
    (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x03F5), (0x03F7, 0x0481),
    (0x048A, 0x052F), (0x0531, 0x0556), (0x0559, 0x0559), (0x0560, 0x0588),
    (0x05D0, 0x05EA), (0x05EF, 0x05F2), (0x0620, 0x064A), (0x066E, 0x066F),
    (0x0671, 0x06D3), (0x06D5, 0x06D5), (0x06E5, 0x06E6), (0x06EE, 0x06EF),
    (0x06FA, 0x06FC), (0x06FF, 0x06FF), (0x0710, 0x0710), (0x0712, 0x072F),
    (0x074D, 0x07A5), (0x07B1, 0x07B1), (0x07CA, 0x07EA), (0x07F4, 0x07F5),
    (0x07FA, 0x07FA), (0x0800, 0x0815), (0x081A, 0x081A), (0x0824, 0x0824),
    (0x0828, 0x0828), (0x0840, 0x0858), (0x0860, 0x086A), (0x08A0, 0x08B4),
    (0x08B6, 0x08C7), (0x0904, 0x0939), (0x093D, 0x093D), (0x0950, 0x0950),
    (0x0958, 0x0961), (0x0971, 0x0980), (0x0985, 0x098C), (0x098F, 0x0990),
    (0x0993, 0x09A8), (0x09AA, 0x09B0), (0x09B2, 0x09B2), (0x09B6, 0x09B9),
    (0x09BD, 0x09BD), (0x09CE, 0x09CE), (0x09DC, 0x09DD), (0x09DF, 0x09E1),
    (0x09F0, 0x09F1), (0x09FC, 0x09FC), (0x0A05, 0x0A0A), (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28), (0x0A2A, 0x0A30), (0x0A32, 0x0A33), (0x0A35, 0x0A36),
    (0x0A38, 0x0A39), (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E), (0x0A72, 0x0A74),
    (0x0A85, 0x0A8D), (0x0A8F, 0x0A91), (0x0A93, 0x0AA8), (0x0AAA, 0x0AB0),
    (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABD, 0x0ABD), (0x0AD0, 0x0AD0),
    (0x0AE0, 0x0AE1), (0x0AF9, 0x0AF9), (0x0B05, 0x0B0C), (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33), (0x0B35, 0x0B39),
    (0x0B3D, 0x0B3D), (0x0B5C, 0x0B5D), (0x0B5F, 0x0B61), (0x0B71, 0x0B71),
    (0x0B83, 0x0B83), (0x0B85, 0x0B8A), (0x0B8E, 0x0B90), (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F), (0x0BA3, 0x0BA4),
    (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9), (0x0BD0, 0x0BD0), (0x0C05, 0x0C0C),
    (0x0C0E, 0x0C10), (0x0C12, 0x0C28), (0x0C2A, 0x0C39), (0x0C3D, 0x0C3D),
    (0x0C58, 0x0C5A), (0x0C60, 0x0C61), (0x0C80, 0x0C80), (0x0C85, 0x0C8C),
    (0x0C8E, 0x0C90), (0x0C92, 0x0CA8), (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9),
    (0x0CBD, 0x0CBD), (0x0CDE, 0x0CDE), (0x0CE0, 0x0CE1), (0x0CF1, 0x0CF2),
    (0x0D04, 0x0D0C), (0x0D0E, 0x0D10), (0x0D12, 0x0D3A), (0x0D3D, 0x0D3D),
    (0x0D4E, 0x0D4E), (0x0D54, 0x0D56), (0x0D5F, 0x0D61), (0x0D7A, 0x0D7F),
    (0x0D85, 0x0D96), (0x0D9A, 0x0DB1), (0x0DB3, 0x0DBB), (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6), (0x0E01, 0x0E30), (0x0E32, 0x0E32), (0x0E40, 0x0E46),
    (0x0E81, 0x0E82), (0x0E84, 0x0E84), (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3),
    (0x0EA5, 0x0EA5), (0x0EA7, 0x0EB0), (0x0EB2, 0x0EB2), (0x0EBD, 0x0EBD),
    (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6), (0x0EDC, 0x0EDF), (0x0F00, 0x0F00),
    (0x0F40, 0x0F47), (0x0F49, 0x0F6C), (0x0F88, 0x0F8C), (0x1000, 0x102A),
    (0x103F, 0x103F), (0x1050, 0x1055), (0x105A, 0x105D), (0x1061, 0x1061),
    (0x1065, 0x1066), (0x106E, 0x1070), (0x1075, 0x1081), (0x108E, 0x108E),
    (0x10A0, 0x10C5), (0x10C7, 0x10C7), (0x10CD, 0x10CD), (0x10D0, 0x10FA),
    (0x10FC, 0x1248), (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258),
    (0x125A, 0x125D), (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0),
    (0x12B2, 0x12B5), (0x12B8, 0x12BE), (0x12C0, 0x12C0), (0x12C2, 0x12C5),
    (0x12C8, 0x12D6), (0x12D8, 0x1310), (0x1312, 0x1315), (0x1318, 0x135A),
    (0x1380, 0x138F), (0x13A0, 0x13F5), (0x13F8, 0x13FD), (0x1401, 0x166C),
    (0x166F, 0x167F), (0x1681, 0x169A), (0x16A0, 0x16EA), (0x16EE, 0x16F8),
    (0x1700, 0x170C), (0x170E, 0x1711), (0x1720, 0x1731), (0x1740, 0x1751),
    (0x1760, 0x176C), (0x176E, 0x1770), (0x1780, 0x17B3), (0x17D7, 0x17D7),
    (0x17DC, 0x17DC), (0x1820, 0x1878), (0x1880, 0x18A8), (0x18AA, 0x18AA),
    (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1950, 0x196D), (0x1970, 0x1974),
    (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x1A00, 0x1A16), (0x1A20, 0x1A54),
    (0x1AA7, 0x1AA7), (0x1B05, 0x1B33), (0x1B45, 0x1B4B), (0x1B83, 0x1BA0),
    (0x1BAE, 0x1BAF), (0x1BBA, 0x1BE5), (0x1C00, 0x1C23), (0x1C4D, 0x1C4F),
    (0x1C5A, 0x1C7D), (0x1C80, 0x1C88), (0x1C90, 0x1CBA), (0x1CBD, 0x1CBF),
    (0x1CE9, 0x1CEC), (0x1CEE, 0x1CF3), (0x1CF5, 0x1CF6), (0x1CFA, 0x1CFA),
    (0x1D00, 0x1DBF), (0x1E00, 0x1F15), (0x1F18, 0x1F1D), (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC), (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC),
    (0x2071, 0x2071), (0x207F, 0x207F), (0x2090, 0x209C), (0x2102, 0x2102),
    (0x2107, 0x2107), (0x210A, 0x2113), (0x2115, 0x2115), (0x2119, 0x211D),
    (0x2124, 0x2124), (0x2126, 0x2126), (0x2128, 0x2128), (0x212A, 0x212D),
    (0x212F, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149), (0x214E, 0x214E),
    (0x2160, 0x2188), (0x2C00, 0x2C2E), (0x2C30, 0x2C5E), (0x2C60, 0x2CE4),
    (0x2CEB, 0x2CEE), (0x2CF2, 0x2CF3), (0x2D00, 0x2D25), (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D), (0x2D30, 0x2D67), (0x2D6F, 0x2D6F), (0x2D80, 0x2D96),
    (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE), (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE), (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE),
    (0x3005, 0x3007), (0x3021, 0x3029), (0x3031, 0x3035), (0x3038, 0x303C),
    (0x3041, 0x3096), (0x309D, 0x309F), (0x30A1, 0x30FA), (0x30FC, 0x30FF),
    (0x3105, 0x312F), (0x3131, 0x318E), (0x31A0, 0x31BF), (0x31F0, 0x31FF),
    (0x3400, 0x4DBF), (0x4E00, 0x9FFC), (0xA000, 0xA48C), (0xA4D0, 0xA4FD),
    (0xA500, 0xA60C), (0xA610, 0xA61F), (0xA62A, 0xA62B), (0xA640, 0xA66E),
    (0xA67F, 0xA69D), (0xA6A0, 0xA6EF), (0xA717, 0xA71F), (0xA722, 0xA788),
    (0xA78B, 0xA7BF), (0xA7C2, 0xA7CA), (0xA7F5, 0xA801), (0xA803, 0xA805),
    (0xA807, 0xA80A), (0xA80C, 0xA822), (0xA840, 0xA873), (0xA882, 0xA8B3),
    (0xA8F2, 0xA8F7), (0xA8FB, 0xA8FB), (0xA8FD, 0xA8FE), (0xA90A, 0xA925),
    (0xA930, 0xA946), (0xA960, 0xA97C), (0xA984, 0xA9B2), (0xA9CF, 0xA9CF),
    (0xA9E0, 0xA9E4), (0xA9E6, 0xA9EF), (0xA9FA, 0xA9FE), (0xAA00, 0xAA28),
    (0xAA40, 0xAA42), (0xAA44, 0xAA4B), (0xAA60, 0xAA76), (0xAA7A, 0xAA7A),
    (0xAA7E, 0xAAAF), (0xAAB1, 0xAAB1), (0xAAB5, 0xAAB6), (0xAAB9, 0xAABD),
    (0xAAC0, 0xAAC0), (0xAAC2, 0xAAC2), (0xAADB, 0xAADD), (0xAAE0, 0xAAEA),
    (0xAAF2, 0xAAF4), (0xAB01, 0xAB06), (0xAB09, 0xAB0E), (0xAB11, 0xAB16),
    (0xAB20, 0xAB26), (0xAB28, 0xAB2E), (0xAB30, 0xAB5A), (0xAB5C, 0xAB69),
    (0xAB70, 0xABE2), (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D), (0xFA70, 0xFAD9), (0xFB00, 0xFB06), (0xFB13, 0xFB17),
    (0xFB1D, 0xFB1D), (0xFB1F, 0xFB28), (0xFB2A, 0xFB36), (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E), (0xFB40, 0xFB41), (0xFB43, 0xFB44), (0xFB46, 0xFBB1),
    (0xFBD3, 0xFC5D), (0xFC64, 0xFD3D), (0xFD50, 0xFD8F), (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDF9), (0xFE71, 0xFE71), (0xFE73, 0xFE73), (0xFE77, 0xFE77),
    (0xFE79, 0xFE79), (0xFE7B, 0xFE7B), (0xFE7D, 0xFE7D), (0xFE7F, 0xFEFC),
    (0xFF21, 0xFF3A), (0xFF41, 0xFF5A), (0xFF66, 0xFF9D), (0xFFA0, 0xFFBE),
    (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7), (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B), (0x1000D, 0x10026), (0x10028, 0x1003A), (0x1003C, 0x1003D),
    (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA), (0x10140, 0x10174),
    (0x10280, 0x1029C), (0x102A0, 0x102D0), (0x10300, 0x1031F), (0x1032D, 0x1034A),
    (0x10350, 0x10375), (0x10380, 0x1039D), (0x103A0, 0x103C3), (0x103C8, 0x103CF),
    (0x103D1, 0x103D5), (0x10400, 0x1049D), (0x104B0, 0x104D3), (0x104D8, 0x104FB),
    (0x10500, 0x10527), (0x10530, 0x10563), (0x10600, 0x10736), (0x10740, 0x10755),
    (0x10760, 0x10767), (0x10800, 0x10805), (0x10808, 0x10808), (0x1080A, 0x10835),
    (0x10837, 0x10838), (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10860, 0x10876),
    (0x10880, 0x1089E), (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x10900, 0x10915),
    (0x10920, 0x10939), (0x10980, 0x109B7), (0x109BE, 0x109BF), (0x10A00, 0x10A00),
    (0x10A10, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35), (0x10A60, 0x10A7C),
    (0x10A80, 0x10A9C), (0x10AC0, 0x10AC7), (0x10AC9, 0x10AE4), (0x10B00, 0x10B35),
    (0x10B40, 0x10B55), (0x10B60, 0x10B72), (0x10B80, 0x10B91), (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2), (0x10CC0, 0x10CF2), (0x10D00, 0x10D23), (0x10E80, 0x10EA9),
    (0x10EB0, 0x10EB1), (0x10F00, 0x10F1C), (0x10F27, 0x10F27), (0x10F30, 0x10F45),
    (0x10FB0, 0x10FC4), (0x10FE0, 0x10FF6), (0x11003, 0x11037), (0x11083, 0x110AF),
    (0x110D0, 0x110E8), (0x11103, 0x11126), (0x11144, 0x11144), (0x11147, 0x11147),
    (0x11150, 0x11172), (0x11176, 0x11176), (0x11183, 0x111B2), (0x111C1, 0x111C4),
    (0x111DA, 0x111DA), (0x111DC, 0x111DC), (0x11200, 0x11211), (0x11213, 0x1122B),
    (0x11280, 0x11286), (0x11288, 0x11288), (0x1128A, 0x1128D), (0x1128F, 0x1129D),
    (0x1129F, 0x112A8), (0x112B0, 0x112DE), (0x11305, 0x1130C), (0x1130F, 0x11310),
    (0x11313, 0x11328), (0x1132A, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339),
    (0x1133D, 0x1133D), (0x11350, 0x11350), (0x1135D, 0x11361), (0x11400, 0x11434),
    (0x11447, 0x1144A), (0x1145F, 0x11461), (0x11480, 0x114AF), (0x114C4, 0x114C5),
    (0x114C7, 0x114C7), (0x11580, 0x115AE), (0x115D8, 0x115DB), (0x11600, 0x1162F),
    (0x11644, 0x11644), (0x11680, 0x116AA), (0x116B8, 0x116B8), (0x11700, 0x1171A),
    (0x11800, 0x1182B), (0x118A0, 0x118DF), (0x118FF, 0x11906), (0x11909, 0x11909),
    (0x1190C, 0x11913), (0x11915, 0x11916), (0x11918, 0x1192F), (0x1193F, 0x1193F),
    (0x11941, 0x11941), (0x119A0, 0x119A7), (0x119AA, 0x119D0), (0x119E1, 0x119E1),
    (0x119E3, 0x119E3), (0x11A00, 0x11A00), (0x11A0B, 0x11A32), (0x11A3A, 0x11A3A),
    (0x11A50, 0x11A50), (0x11A5C, 0x11A89), (0x11A9D, 0x11A9D), (0x11AC0, 0x11AF8),
    (0x11C00, 0x11C08), (0x11C0A, 0x11C2E), (0x11C40, 0x11C40), (0x11C72, 0x11C8F),
    (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D30), (0x11D46, 0x11D46),
    (0x11D60, 0x11D65), (0x11D67, 0x11D68), (0x11D6A, 0x11D89), (0x11D98, 0x11D98),
    (0x11EE0, 0x11EF2), (0x11FB0, 0x11FB0), (0x12000, 0x12399), (0x12400, 0x1246E),
    (0x12480, 0x12543), (0x13000, 0x1342E), (0x14400, 0x14646), (0x16800, 0x16A38),
    (0x16A40, 0x16A5E), (0x16AD0, 0x16AED), (0x16B00, 0x16B2F), (0x16B40, 0x16B43),
    (0x16B63, 0x16B77), (0x16B7D, 0x16B8F), (0x16E40, 0x16E7F), (0x16F00, 0x16F4A),
    (0x16F50, 0x16F50), (0x16F93, 0x16F9F), (0x16FE0, 0x16FE1), (0x16FE3, 0x16FE3),
    (0x17000, 0x187F7), (0x18800, 0x18CD5), (0x18D00, 0x18D08), (0x1B000, 0x1B11E),
    (0x1B150, 0x1B152), (0x1B164, 0x1B167), (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A),
    (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88), (0x1BC90, 0x1BC99), (0x1D400, 0x1D454),
    (0x1D456, 0x1D49C), (0x1D49E, 0x1D49F), (0x1D4A2, 0x1D4A2), (0x1D4A5, 0x1D4A6),
    (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9), (0x1D4BB, 0x1D4BB), (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A), (0x1D50D, 0x1D514), (0x1D516, 0x1D51C),
    (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E), (0x1D540, 0x1D544), (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5), (0x1D6A8, 0x1D6C0), (0x1D6C2, 0x1D6DA),
    (0x1D6DC, 0x1D6FA), (0x1D6FC, 0x1D714), (0x1D716, 0x1D734), (0x1D736, 0x1D74E),
    (0x1D750, 0x1D76E), (0x1D770, 0x1D788), (0x1D78A, 0x1D7A8), (0x1D7AA, 0x1D7C2),
    (0x1D7C4, 0x1D7CB), (0x1E100, 0x1E12C), (0x1E137, 0x1E13D), (0x1E14E, 0x1E14E),
    (0x1E2C0, 0x1E2EB), (0x1E800, 0x1E8C4), (0x1E900, 0x1E943), (0x1E94B, 0x1E94B),
    (0x1EE00, 0x1EE03), (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22), (0x1EE24, 0x1EE24),
    (0x1EE27, 0x1EE27), (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37), (0x1EE39, 0x1EE39),
    (0x1EE3B, 0x1EE3B), (0x1EE42, 0x1EE42), (0x1EE47, 0x1EE47), (0x1EE49, 0x1EE49),
    (0x1EE4B, 0x1EE4B), (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52), (0x1EE54, 0x1EE54),
    (0x1EE57, 0x1EE57), (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B), (0x1EE5D, 0x1EE5D),
    (0x1EE5F, 0x1EE5F), (0x1EE61, 0x1EE62), (0x1EE64, 0x1EE64), (0x1EE67, 0x1EE6A),
    (0x1EE6C, 0x1EE72), (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C), (0x1EE7E, 0x1EE7E),
    (0x1EE80, 0x1EE89), (0x1EE8B, 0x1EE9B), (0x1EEA1, 0x1EEA3), (0x1EEA5, 0x1EEA9),
    (0x1EEAB, 0x1EEBB), (0x20000, 0x2A6DD), (0x2A700, 0x2B734), (0x2B740, 0x2B81D),
    (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0), (0x2F800, 0x2FA1D), (0x30000, 0x3134A),
];

// Exact Perl 5.34.1 (Unicode 13.0) `_Perl_IDCont` ranges for code points >= 0x80 (733 ranges).
static PERL_ID_CONT_RANGES: [(u32, u32); 733] = [
    (0x00AA, 0x00AA), (0x00B5, 0x00B5), (0x00BA, 0x00BA), (0x00C0, 0x00D6),
    (0x00D8, 0x00F6), (0x00F8, 0x02C1), (0x02C6, 0x02D1), (0x02E0, 0x02E4),
    (0x02EC, 0x02EC), (0x02EE, 0x02EE), (0x0300, 0x0374), (0x0376, 0x0377),
    (0x037B, 0x037D), (0x037F, 0x037F), (0x0386, 0x0386), (0x0388, 0x038A),
    (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x03F5), (0x03F7, 0x0481),
    (0x0483, 0x0487), (0x048A, 0x052F), (0x0531, 0x0556), (0x0559, 0x0559),
    (0x0560, 0x0588), (0x0591, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2),
    (0x05C4, 0x05C5), (0x05C7, 0x05C7), (0x05D0, 0x05EA), (0x05EF, 0x05F2),
    (0x0610, 0x061A), (0x0620, 0x0669), (0x066E, 0x06D3), (0x06D5, 0x06DC),
    (0x06DF, 0x06E8), (0x06EA, 0x06FC), (0x06FF, 0x06FF), (0x0710, 0x074A),
    (0x074D, 0x07B1), (0x07C0, 0x07F5), (0x07FA, 0x07FA), (0x07FD, 0x07FD),
    (0x0800, 0x082D), (0x0840, 0x085B), (0x0860, 0x086A), (0x08A0, 0x08B4),
    (0x08B6, 0x08C7), (0x08D3, 0x08E1), (0x08E3, 0x0963), (0x0966, 0x096F),
    (0x0971, 0x0983), (0x0985, 0x098C), (0x098F, 0x0990), (0x0993, 0x09A8),
    (0x09AA, 0x09B0), (0x09B2, 0x09B2), (0x09B6, 0x09B9), (0x09BC, 0x09C4),
    (0x09C7, 0x09C8), (0x09CB, 0x09CE), (0x09D7, 0x09D7), (0x09DC, 0x09DD),
    (0x09DF, 0x09E3), (0x09E6, 0x09F1), (0x09FC, 0x09FC), (0x09FE, 0x09FE),
    (0x0A01, 0x0A03), (0x0A05, 0x0A0A), (0x0A0F, 0x0A10), (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30), (0x0A32, 0x0A33), (0x0A35, 0x0A36), (0x0A38, 0x0A39),
    (0x0A3C, 0x0A3C), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51), (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E), (0x0A66, 0x0A75),
    (0x0A81, 0x0A83), (0x0A85, 0x0A8D), (0x0A8F, 0x0A91), (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0), (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABC, 0x0AC5),
    (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACD), (0x0AD0, 0x0AD0), (0x0AE0, 0x0AE3),
    (0x0AE6, 0x0AEF), (0x0AF9, 0x0AFF), (0x0B01, 0x0B03), (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10), (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33),
    (0x0B35, 0x0B39), (0x0B3C, 0x0B44), (0x0B47, 0x0B48), (0x0B4B, 0x0B4D),
    (0x0B55, 0x0B57), (0x0B5C, 0x0B5D), (0x0B5F, 0x0B63), (0x0B66, 0x0B6F),
    (0x0B71, 0x0B71), (0x0B82, 0x0B83), (0x0B85, 0x0B8A), (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95), (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4), (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9), (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCD), (0x0BD0, 0x0BD0), (0x0BD7, 0x0BD7),
    (0x0BE6, 0x0BEF), (0x0C00, 0x0C0C), (0x0C0E, 0x0C10), (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39), (0x0C3D, 0x0C44), (0x0C46, 0x0C48), (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56), (0x0C58, 0x0C5A), (0x0C60, 0x0C63), (0x0C66, 0x0C6F),
    (0x0C80, 0x0C83), (0x0C85, 0x0C8C), (0x0C8E, 0x0C90), (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9), (0x0CBC, 0x0CC4), (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CDE, 0x0CDE), (0x0CE0, 0x0CE3),
    (0x0CE6, 0x0CEF), (0x0CF1, 0x0CF2), (0x0D00, 0x0D0C), (0x0D0E, 0x0D10),
    (0x0D12, 0x0D44), (0x0D46, 0x0D48), (0x0D4A, 0x0D4E), (0x0D54, 0x0D57),
    (0x0D5F, 0x0D63), (0x0D66, 0x0D6F), (0x0D7A, 0x0D7F), (0x0D81, 0x0D83),
    (0x0D85, 0x0D96), (0x0D9A, 0x0DB1), (0x0DB3, 0x0DBB), (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6), (0x0DCA, 0x0DCA), (0x0DCF, 0x0DD4), (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF), (0x0DE6, 0x0DEF), (0x0DF2, 0x0DF3), (0x0E01, 0x0E3A),
    (0x0E40, 0x0E4E), (0x0E50, 0x0E59), (0x0E81, 0x0E82), (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3), (0x0EA5, 0x0EA5), (0x0EA7, 0x0EBD),
    (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6), (0x0EC8, 0x0ECD), (0x0ED0, 0x0ED9),
    (0x0EDC, 0x0EDF), (0x0F00, 0x0F00), (0x0F18, 0x0F19), (0x0F20, 0x0F29),
    (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39), (0x0F3E, 0x0F47),
    (0x0F49, 0x0F6C), (0x0F71, 0x0F84), (0x0F86, 0x0F97), (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6), (0x1000, 0x1049), (0x1050, 0x109D), (0x10A0, 0x10C5),
    (0x10C7, 0x10C7), (0x10CD, 0x10CD), (0x10D0, 0x10FA), (0x10FC, 0x1248),
    (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258), (0x125A, 0x125D),
    (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0), (0x12B2, 0x12B5),
    (0x12B8, 0x12BE), (0x12C0, 0x12C0), (0x12C2, 0x12C5), (0x12C8, 0x12D6),
    (0x12D8, 0x1310), (0x1312, 0x1315), (0x1318, 0x135A), (0x135D, 0x135F),
    (0x1380, 0x138F), (0x13A0, 0x13F5), (0x13F8, 0x13FD), (0x1401, 0x166C),
    (0x166F, 0x167F), (0x1681, 0x169A), (0x16A0, 0x16EA), (0x16EE, 0x16F8),
    (0x1700, 0x170C), (0x170E, 0x1714), (0x1720, 0x1734), (0x1740, 0x1753),
    (0x1760, 0x176C), (0x176E, 0x1770), (0x1772, 0x1773), (0x1780, 0x17D3),
    (0x17D7, 0x17D7), (0x17DC, 0x17DD), (0x17E0, 0x17E9), (0x180B, 0x180D),
    (0x1810, 0x1819), (0x1820, 0x1878), (0x1880, 0x18AA), (0x18B0, 0x18F5),
    (0x1900, 0x191E), (0x1920, 0x192B), (0x1930, 0x193B), (0x1946, 0x196D),
    (0x1970, 0x1974), (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x19D0, 0x19D9),
    (0x1A00, 0x1A1B), (0x1A20, 0x1A5E), (0x1A60, 0x1A7C), (0x1A7F, 0x1A89),
    (0x1A90, 0x1A99), (0x1AA7, 0x1AA7), (0x1AB0, 0x1ABD), (0x1ABF, 0x1AC0),
    (0x1B00, 0x1B4B), (0x1B50, 0x1B59), (0x1B6B, 0x1B73), (0x1B80, 0x1BF3),
    (0x1C00, 0x1C37), (0x1C40, 0x1C49), (0x1C4D, 0x1C7D), (0x1C80, 0x1C88),
    (0x1C90, 0x1CBA), (0x1CBD, 0x1CBF), (0x1CD0, 0x1CD2), (0x1CD4, 0x1CFA),
    (0x1D00, 0x1DF9), (0x1DFB, 0x1F15), (0x1F18, 0x1F1D), (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC), (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC),
    (0x203F, 0x2040), (0x2054, 0x2054), (0x2071, 0x2071), (0x207F, 0x207F),
    (0x2090, 0x209C), (0x20D0, 0x20DC), (0x20E1, 0x20E1), (0x20E5, 0x20F0),
    (0x2102, 0x2102), (0x2107, 0x2107), (0x210A, 0x2113), (0x2115, 0x2115),
    (0x2119, 0x211D), (0x2124, 0x2124), (0x2126, 0x2126), (0x2128, 0x2128),
    (0x212A, 0x212D), (0x212F, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149),
    (0x214E, 0x214E), (0x2160, 0x2188), (0x2C00, 0x2C2E), (0x2C30, 0x2C5E),
    (0x2C60, 0x2CE4), (0x2CEB, 0x2CF3), (0x2D00, 0x2D25), (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D), (0x2D30, 0x2D67), (0x2D6F, 0x2D6F), (0x2D7F, 0x2D96),
    (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE), (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE), (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE),
    (0x2DE0, 0x2DFF), (0x3005, 0x3007), (0x3021, 0x302F), (0x3031, 0x3035),
    (0x3038, 0x303C), (0x3041, 0x3096), (0x3099, 0x309A), (0x309D, 0x309F),
    (0x30A1, 0x30FA), (0x30FC, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E),
    (0x31A0, 0x31BF), (0x31F0, 0x31FF), (0x3400, 0x4DBF), (0x4E00, 0x9FFC),
    (0xA000, 0xA48C), (0xA4D0, 0xA4FD), (0xA500, 0xA60C), (0xA610, 0xA62B),
    (0xA640, 0xA66F), (0xA674, 0xA67D), (0xA67F, 0xA6F1), (0xA717, 0xA71F),
    (0xA722, 0xA788), (0xA78B, 0xA7BF), (0xA7C2, 0xA7CA), (0xA7F5, 0xA827),
    (0xA82C, 0xA82C), (0xA840, 0xA873), (0xA880, 0xA8C5), (0xA8D0, 0xA8D9),
    (0xA8E0, 0xA8F7), (0xA8FB, 0xA8FB), (0xA8FD, 0xA92D), (0xA930, 0xA953),
    (0xA960, 0xA97C), (0xA980, 0xA9C0), (0xA9CF, 0xA9D9), (0xA9E0, 0xA9FE),
    (0xAA00, 0xAA36), (0xAA40, 0xAA4D), (0xAA50, 0xAA59), (0xAA60, 0xAA76),
    (0xAA7A, 0xAAC2), (0xAADB, 0xAADD), (0xAAE0, 0xAAEF), (0xAAF2, 0xAAF6),
    (0xAB01, 0xAB06), (0xAB09, 0xAB0E), (0xAB11, 0xAB16), (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E), (0xAB30, 0xAB5A), (0xAB5C, 0xAB69), (0xAB70, 0xABEA),
    (0xABEC, 0xABED), (0xABF0, 0xABF9), (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB), (0xF900, 0xFA6D), (0xFA70, 0xFAD9), (0xFB00, 0xFB06),
    (0xFB13, 0xFB17), (0xFB1D, 0xFB28), (0xFB2A, 0xFB36), (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E), (0xFB40, 0xFB41), (0xFB43, 0xFB44), (0xFB46, 0xFBB1),
    (0xFBD3, 0xFC5D), (0xFC64, 0xFD3D), (0xFD50, 0xFD8F), (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDF9), (0xFE00, 0xFE0F), (0xFE20, 0xFE2F), (0xFE33, 0xFE34),
    (0xFE4D, 0xFE4F), (0xFE71, 0xFE71), (0xFE73, 0xFE73), (0xFE77, 0xFE77),
    (0xFE79, 0xFE79), (0xFE7B, 0xFE7B), (0xFE7D, 0xFE7D), (0xFE7F, 0xFEFC),
    (0xFF10, 0xFF19), (0xFF21, 0xFF3A), (0xFF3F, 0xFF3F), (0xFF41, 0xFF5A),
    (0xFF66, 0xFFBE), (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC), (0x10000, 0x1000B), (0x1000D, 0x10026), (0x10028, 0x1003A),
    (0x1003C, 0x1003D), (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA),
    (0x10140, 0x10174), (0x101FD, 0x101FD), (0x10280, 0x1029C), (0x102A0, 0x102D0),
    (0x102E0, 0x102E0), (0x10300, 0x1031F), (0x1032D, 0x1034A), (0x10350, 0x1037A),
    (0x10380, 0x1039D), (0x103A0, 0x103C3), (0x103C8, 0x103CF), (0x103D1, 0x103D5),
    (0x10400, 0x1049D), (0x104A0, 0x104A9), (0x104B0, 0x104D3), (0x104D8, 0x104FB),
    (0x10500, 0x10527), (0x10530, 0x10563), (0x10600, 0x10736), (0x10740, 0x10755),
    (0x10760, 0x10767), (0x10800, 0x10805), (0x10808, 0x10808), (0x1080A, 0x10835),
    (0x10837, 0x10838), (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10860, 0x10876),
    (0x10880, 0x1089E), (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x10900, 0x10915),
    (0x10920, 0x10939), (0x10980, 0x109B7), (0x109BE, 0x109BF), (0x10A00, 0x10A03),
    (0x10A05, 0x10A06), (0x10A0C, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35),
    (0x10A38, 0x10A3A), (0x10A3F, 0x10A3F), (0x10A60, 0x10A7C), (0x10A80, 0x10A9C),
    (0x10AC0, 0x10AC7), (0x10AC9, 0x10AE6), (0x10B00, 0x10B35), (0x10B40, 0x10B55),
    (0x10B60, 0x10B72), (0x10B80, 0x10B91), (0x10C00, 0x10C48), (0x10C80, 0x10CB2),
    (0x10CC0, 0x10CF2), (0x10D00, 0x10D27), (0x10D30, 0x10D39), (0x10E80, 0x10EA9),
    (0x10EAB, 0x10EAC), (0x10EB0, 0x10EB1), (0x10F00, 0x10F1C), (0x10F27, 0x10F27),
    (0x10F30, 0x10F50), (0x10FB0, 0x10FC4), (0x10FE0, 0x10FF6), (0x11000, 0x11046),
    (0x11066, 0x1106F), (0x1107F, 0x110BA), (0x110D0, 0x110E8), (0x110F0, 0x110F9),
    (0x11100, 0x11134), (0x11136, 0x1113F), (0x11144, 0x11147), (0x11150, 0x11173),
    (0x11176, 0x11176), (0x11180, 0x111C4), (0x111C9, 0x111CC), (0x111CE, 0x111DA),
    (0x111DC, 0x111DC), (0x11200, 0x11211), (0x11213, 0x11237), (0x1123E, 0x1123E),
    (0x11280, 0x11286), (0x11288, 0x11288), (0x1128A, 0x1128D), (0x1128F, 0x1129D),
    (0x1129F, 0x112A8), (0x112B0, 0x112EA), (0x112F0, 0x112F9), (0x11300, 0x11303),
    (0x11305, 0x1130C), (0x1130F, 0x11310), (0x11313, 0x11328), (0x1132A, 0x11330),
    (0x11332, 0x11333), (0x11335, 0x11339), (0x1133B, 0x11344), (0x11347, 0x11348),
    (0x1134B, 0x1134D), (0x11350, 0x11350), (0x11357, 0x11357), (0x1135D, 0x11363),
    (0x11366, 0x1136C), (0x11370, 0x11374), (0x11400, 0x1144A), (0x11450, 0x11459),
    (0x1145E, 0x11461), (0x11480, 0x114C5), (0x114C7, 0x114C7), (0x114D0, 0x114D9),
    (0x11580, 0x115B5), (0x115B8, 0x115C0), (0x115D8, 0x115DD), (0x11600, 0x11640),
    (0x11644, 0x11644), (0x11650, 0x11659), (0x11680, 0x116B8), (0x116C0, 0x116C9),
    (0x11700, 0x1171A), (0x1171D, 0x1172B), (0x11730, 0x11739), (0x11800, 0x1183A),
    (0x118A0, 0x118E9), (0x118FF, 0x11906), (0x11909, 0x11909), (0x1190C, 0x11913),
    (0x11915, 0x11916), (0x11918, 0x11935), (0x11937, 0x11938), (0x1193B, 0x11943),
    (0x11950, 0x11959), (0x119A0, 0x119A7), (0x119AA, 0x119D7), (0x119DA, 0x119E1),
    (0x119E3, 0x119E4), (0x11A00, 0x11A3E), (0x11A47, 0x11A47), (0x11A50, 0x11A99),
    (0x11A9D, 0x11A9D), (0x11AC0, 0x11AF8), (0x11C00, 0x11C08), (0x11C0A, 0x11C36),
    (0x11C38, 0x11C40), (0x11C50, 0x11C59), (0x11C72, 0x11C8F), (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6), (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D36),
    (0x11D3A, 0x11D3A), (0x11D3C, 0x11D3D), (0x11D3F, 0x11D47), (0x11D50, 0x11D59),
    (0x11D60, 0x11D65), (0x11D67, 0x11D68), (0x11D6A, 0x11D8E), (0x11D90, 0x11D91),
    (0x11D93, 0x11D98), (0x11DA0, 0x11DA9), (0x11EE0, 0x11EF6), (0x11FB0, 0x11FB0),
    (0x12000, 0x12399), (0x12400, 0x1246E), (0x12480, 0x12543), (0x13000, 0x1342E),
    (0x14400, 0x14646), (0x16800, 0x16A38), (0x16A40, 0x16A5E), (0x16A60, 0x16A69),
    (0x16AD0, 0x16AED), (0x16AF0, 0x16AF4), (0x16B00, 0x16B36), (0x16B40, 0x16B43),
    (0x16B50, 0x16B59), (0x16B63, 0x16B77), (0x16B7D, 0x16B8F), (0x16E40, 0x16E7F),
    (0x16F00, 0x16F4A), (0x16F4F, 0x16F87), (0x16F8F, 0x16F9F), (0x16FE0, 0x16FE1),
    (0x16FE3, 0x16FE4), (0x16FF0, 0x16FF1), (0x17000, 0x187F7), (0x18800, 0x18CD5),
    (0x18D00, 0x18D08), (0x1B000, 0x1B11E), (0x1B150, 0x1B152), (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A), (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99), (0x1BC9D, 0x1BC9E), (0x1D165, 0x1D169), (0x1D16D, 0x1D172),
    (0x1D17B, 0x1D182), (0x1D185, 0x1D18B), (0x1D1AA, 0x1D1AD), (0x1D242, 0x1D244),
    (0x1D400, 0x1D454), (0x1D456, 0x1D49C), (0x1D49E, 0x1D49F), (0x1D4A2, 0x1D4A2),
    (0x1D4A5, 0x1D4A6), (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9), (0x1D4BB, 0x1D4BB),
    (0x1D4BD, 0x1D4C3), (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A), (0x1D50D, 0x1D514),
    (0x1D516, 0x1D51C), (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E), (0x1D540, 0x1D544),
    (0x1D546, 0x1D546), (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5), (0x1D6A8, 0x1D6C0),
    (0x1D6C2, 0x1D6DA), (0x1D6DC, 0x1D6FA), (0x1D6FC, 0x1D714), (0x1D716, 0x1D734),
    (0x1D736, 0x1D74E), (0x1D750, 0x1D76E), (0x1D770, 0x1D788), (0x1D78A, 0x1D7A8),
    (0x1D7AA, 0x1D7C2), (0x1D7C4, 0x1D7CB), (0x1D7CE, 0x1D7FF), (0x1DA00, 0x1DA36),
    (0x1DA3B, 0x1DA6C), (0x1DA75, 0x1DA75), (0x1DA84, 0x1DA84), (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF), (0x1E000, 0x1E006), (0x1E008, 0x1E018), (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E100, 0x1E12C), (0x1E130, 0x1E13D),
    (0x1E140, 0x1E149), (0x1E14E, 0x1E14E), (0x1E2C0, 0x1E2F9), (0x1E800, 0x1E8C4),
    (0x1E8D0, 0x1E8D6), (0x1E900, 0x1E94B), (0x1E950, 0x1E959), (0x1EE00, 0x1EE03),
    (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22), (0x1EE24, 0x1EE24), (0x1EE27, 0x1EE27),
    (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37), (0x1EE39, 0x1EE39), (0x1EE3B, 0x1EE3B),
    (0x1EE42, 0x1EE42), (0x1EE47, 0x1EE47), (0x1EE49, 0x1EE49), (0x1EE4B, 0x1EE4B),
    (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52), (0x1EE54, 0x1EE54), (0x1EE57, 0x1EE57),
    (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B), (0x1EE5D, 0x1EE5D), (0x1EE5F, 0x1EE5F),
    (0x1EE61, 0x1EE62), (0x1EE64, 0x1EE64), (0x1EE67, 0x1EE6A), (0x1EE6C, 0x1EE72),
    (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C), (0x1EE7E, 0x1EE7E), (0x1EE80, 0x1EE89),
    (0x1EE8B, 0x1EE9B), (0x1EEA1, 0x1EEA3), (0x1EEA5, 0x1EEA9), (0x1EEAB, 0x1EEBB),
    (0x1FBF0, 0x1FBF9), (0x20000, 0x2A6DD), (0x2A700, 0x2B734), (0x2B740, 0x2B81D),
    (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0), (0x2F800, 0x2FA1D), (0x30000, 0x3134A),
    (0xE0100, 0xE01EF),
];

#[cold]
#[inline(never)]
fn in_u32_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

#[cold]
#[inline(never)]
fn is_unicode_xid_start(c: char) -> bool {
    in_u32_ranges(c as u32, &PERL_ID_START_RANGES)
}

#[cold]
#[inline(never)]
fn is_unicode_xid_cont(c: char) -> bool {
    in_u32_ranges(c as u32, &PERL_ID_CONT_RANGES)
}

#[cold]
#[inline(never)]
fn is_valid_unicode_u_plus_spec(spec: &str) -> bool {
    let trimmed = spec.trim_end_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return false;
    }
    for seg in trimmed.split('.') {
        if seg.is_empty() || seg.starts_with('_') || seg.ends_with('_') {
            return false;
        }
        let mut prev_underscore = false;
        for c in seg.chars() {
            if c == '_' {
                if prev_underscore {
                    return false;
                }
                prev_underscore = true;
            } else if c.is_ascii_hexdigit() {
                prev_underscore = false;
            } else {
                return false;
            }
        }
    }
    true
}

#[cold]
#[inline(never)]
fn is_regex_quantifier_brace(body: &str) -> bool {
    let s = body.trim_matches(|c: char| c.is_ascii_whitespace());
    if s.is_empty() {
        return false;
    }
    if let Some((min, max)) = s.split_once(',') {
        let min = min.trim_end_matches(|c: char| c.is_ascii_whitespace());
        let max = max.trim_start_matches(|c: char| c.is_ascii_whitespace());
        !min.is_empty()
            && min.bytes().all(|b| b.is_ascii_digit())
            && max.bytes().all(|b| b.is_ascii_digit())
    } else {
        s.bytes().all(|b| b.is_ascii_digit())
    }
}

#[derive(Clone, Copy)]
enum RegexFlagsOp {
    Match,
    Qr,
    Subst,
    Translit,
}

#[cold]
#[inline(never)]
fn has_unterminated_regex_switch_cold(pattern: &str) -> bool {
    if !pattern.contains("(?(") {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut stack: Vec<bool> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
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
            continue;
        }
        if b == b'(' {
            if bytes.get(i..i + 3) == Some(b"(?(") {
                stack.push(true);  // outer switch `(?(`
                stack.push(false); // inner condition `(`
                i += 3;
                continue;
            }
            stack.push(false);
        } else if b == b')' {
            stack.pop();
        }
        i += 1;
    }
    stack.into_iter().any(|is_sw| is_sw)
}

#[cold]
#[inline(never)]
fn validate_regex_flags_cold(flags: &str, pattern: Option<&str>, op: RegexFlagsOp, line: u32) -> Result<(), String> {
    if flags.is_empty() {
        return Ok(());
    }
    let mut charset_seen: Option<char> = None;
    let mut a_count: u8 = 0;
    let mut errors: Vec<String> = Vec::new();
    let is_tr = matches!(op, RegexFlagsOp::Translit);
    for ch in flags.chars() {
        if !is_tr && matches!(ch, 'a' | 'd' | 'l' | 'u') {
            match charset_seen {
                None => {
                    charset_seen = Some(ch);
                    if ch == 'a' {
                        a_count = 1;
                    }
                }
                Some(prev) if prev == ch => {
                    if ch == 'a' {
                        if a_count < 2 {
                            a_count += 1;
                        } else {
                            errors.push(format!(
                                "Regexp modifier \"/a\" may appear a maximum of twice at - line {}, at end of line",
                                line
                            ));
                        }
                    } else {
                        errors.push(format!(
                            "Regexp modifier \"/{}\" may not appear twice at - line {}, at end of line",
                            ch, line
                        ));
                    }
                }
                Some(prev) => {
                    errors.push(format!(
                        "Regexp modifiers \"/{}\" and \"/{}\" are mutually exclusive at - line {}, at end of line",
                        prev, ch, line
                    ));
                }
            }
        } else {
            let ok = match op {
                RegexFlagsOp::Match => {
                    matches!(ch, 'i' | 'm' | 's' | 'x' | 'p' | 'g' | 'c' | 'o' | 'n')
                }
                RegexFlagsOp::Qr => {
                    matches!(ch, 'i' | 'm' | 's' | 'x' | 'p' | 'o' | 'n')
                }
                RegexFlagsOp::Subst => matches!(
                    ch,
                    'i' | 'm' | 's' | 'x' | 'p' | 'g' | 'c' | 'o' | 'n' | 'e' | 'r'
                ),
                RegexFlagsOp::Translit => matches!(ch, 'c' | 'd' | 'r' | 's'),
            };
            if !ok {
                errors.push(format!(
                    "Unknown regexp modifier \"/{}\" at - line {}, at end of line",
                    ch, line
                ));
            }
        }
        if errors.len() >= 10 {
            errors.push("- has too many errors.".to_owned());
            return Err(errors.join("\n"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        if !is_tr {
            if let Some(pat) = pattern {
                if has_unterminated_regex_switch_cold(pat) {
                    errors.push(format!(
                        "Switch (?(condition)... not terminated in regex; marked by <-- HERE in m/{} <-- HERE / at - line {}.",
                        pat, line
                    ));
                }
            }
        }
        Err(errors.join("\n"))
    }
}

#[cold]
#[inline(never)]
fn check_regex_pattern_syntax_cold(
    pattern: &str,
    flags: &str,
    rx_line: u32,
    delim: char,
) -> Result<(), String> {
    let scrubbed;
    let check_pat = if pattern.contains("(?{") || pattern.contains("(??{") {
        scrubbed = scrub_re_code_blocks_for_syntax(pattern);
        scrubbed.as_str()
    } else {
        pattern
    };
    if has_empty_var_brace_subscript(check_pat) {
        return Err(format!(
            "syntax error at - line {}, near \"{{}}\"\nExecution of - aborted due to compilation errors.",
            rx_line
        ));
    }
    let chars: Vec<char> = check_pat.chars().collect();
    let mut i = 0usize;
    let mut in_class = false;
    let mut in_quote = false;
    let mut x_mode = flags.contains('x');
    let mut paren_x_stack: Vec<bool> = Vec::new();
    while i < chars.len() {
        if !in_class && !in_quote && x_mode && chars[i] == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if !in_class && !in_quote && chars[i] == '(' {
            if chars.get(i + 1) == Some(&'?') {
                if chars.get(i + 2) == Some(&'#') {
                    let mut j = i + 3;
                    while j < chars.len() && chars[j] != ')' {
                        j += 1;
                    }
                    i = if j < chars.len() { j + 1 } else { chars.len() };
                    continue;
                }
                let mut j = i + 2;
                let mut neg = false;
                let mut set_x: Option<bool> = None;
                let mut is_mod = false;
                while j < chars.len() {
                    match chars[j] {
                        '-' if !neg => {
                            neg = true;
                            is_mod = true;
                        }
                        '^' if j == i + 2 => {
                            is_mod = true;
                            set_x = Some(false);
                        }
                        'x' => {
                            is_mod = true;
                            set_x = Some(!neg);
                        }
                        'a' | 'd' | 'l' | 'u' | 'i' | 'm' | 's' | 'n' | 'p' => {
                            is_mod = true;
                        }
                        _ => break,
                    }
                    j += 1;
                }
                if is_mod && chars.get(j) == Some(&')') {
                    if let Some(nx) = set_x {
                        x_mode = nx;
                    }
                    i = j + 1;
                    continue;
                }
                if is_mod && chars.get(j) == Some(&':') {
                    paren_x_stack.push(x_mode);
                    if let Some(nx) = set_x {
                        x_mode = nx;
                    }
                    i = j + 1;
                    continue;
                }
            }
            paren_x_stack.push(x_mode);
            i += 1;
            continue;
        }
        if !in_class && chars[i] == ')' {
            if let Some(prev_x) = paren_x_stack.pop() {
                x_mode = prev_x;
            }
            i += 1;
            continue;
        }
        if !in_class && chars[i] == '[' {
            in_class = true;
            i += 1;
            if chars.get(i) == Some(&'^') {
                i += 1;
            }
            if chars.get(i) == Some(&']') {
                i += 1;
            }
            continue;
        }
        if in_class && chars[i] == ']' {
            in_class = false;
            i += 1;
            continue;
        }
        if chars[i] == '\\' && i + 1 < chars.len() {
            if chars[i + 1] == 'Q' {
                in_quote = true;
                i += 2;
                continue;
            }
            if chars[i + 1] == 'E' {
                in_quote = false;
                i += 2;
                continue;
            }
            if !in_quote && matches!(chars[i + 1], 'p' | 'P') && chars.get(i + 2) == Some(&'{') {
                let mut end = i + 3;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end < chars.len() {
                    check_unterminated_uniprop_wildcard_cold(&chars, i, end, rx_line)?;
                    i = end + 1;
                    continue;
                }
            }
            if !in_quote && chars[i + 1] == 'N' {
                if chars.get(i + 2) == Some(&'{') {
                    let mut end = i + 3;
                    while end < chars.len() && chars[end] != '}' {
                        end += 1;
                    }
                    if end >= chars.len() {
                        return Err(format!(
                            "Missing right brace on \\N{{}} or unescaped left brace after \\N at - line {}, within pattern\nExecution of - aborted due to compilation errors.",
                            rx_line
                        ));
                    }
                    let inner: String = chars[i + 3..end].iter().collect();
                    if let Some(spec) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+"))
                    {
                        if !is_valid_unicode_u_plus_spec(spec) {
                            return Err(format!(
                                "Invalid hexadecimal number in \\N{{U+...}} at - line {}, within pattern\nExecution of - aborted due to compilation errors.",
                                rx_line
                            ));
                        }
                    }
                    i = end + 1;
                    continue;
                }
                if !in_class && x_mode && chars.get(i + 2).is_some_and(|c| c.is_ascii_whitespace())
                {
                    let mut ws_end = i + 2;
                    while ws_end < chars.len() && chars[ws_end].is_ascii_whitespace() {
                        ws_end += 1;
                    }
                    if chars.get(ws_end) == Some(&'{') {
                        let mut end = ws_end + 1;
                        while end < chars.len() && chars[end] != '}' {
                            end += 1;
                        }
                        let ok_quant = end < chars.len()
                            && is_regex_quantifier_brace(
                                &chars[ws_end + 1..end].iter().collect::<String>(),
                            );
                        if !ok_quant {
                            let before: String = chars[..i + 2].iter().collect();
                            let after: String = chars[i + 2..].iter().collect();
                            return Err(format!(
                                "Missing braces on \\N{{}} in regex; marked by <-- HERE in m/{} <-- HERE {}/ at - line {}.\nExecution of - aborted due to compilation errors.",
                                before, after, rx_line
                            ));
                        }
                        i = end + 1;
                        continue;
                    }
                }
            }
            i += 2;
            continue;
        }
        if chars[i] == '@' && chars.get(i + 1) == Some(&'{') {
            let mut j = i + 2;
            let mut depth = 1usize;
            while j < chars.len() && depth > 0 {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    j += 2;
                    continue;
                }
                if chars[j] == '{' {
                    depth += 1;
                } else if chars[j] == '}' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth > 0 {
                let tail: String = chars[i + 2..].iter().collect();
                if tail.contains("})") {
                    return Err(format!(
                        "syntax error at - line {}, near \"}})\"\nExecution of - aborted due to compilation errors.",
                        rx_line
                    ));
                }
            }
        }
        if chars[i] == '$' && i + 2 < chars.len() && chars[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if chars.get(j) == Some(&'[')
                && chars.get(j + 1) == Some(&'\n')
                && chars.get(j + 2) == Some(&'=')
                && chars.get(j + 3) == Some(&'=')
            {
                return Err(format!(
                    "syntax error at - line {}, near \"[\n==\"\n  (Might be a runaway multi-line {}{} string starting on line {})\nExecution of - aborted due to compilation errors.",
                    rx_line + 1, delim, delim, rx_line
                ));
            }
        }
        i += 1;
    }
    if has_unclosed_var_bracket_subscript(check_pat) {
        return Err(format!(
            "Missing right curly or square bracket at - line {}, within pattern\nsyntax error at - line {}, at EOF\nExecution of - aborted due to compilation errors.",
            rx_line, rx_line
        ));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_unterminated_uniprop_wildcard_cold(
    chars: &[char],
    start: usize,
    end: usize,
    rx_line: u32,
) -> Result<(), String> {
    let inner: String = chars[start + 3..end].iter().collect();
    if inner.contains(['$', '@', '\n']) {
        return Ok(());
    }
    let Some((prop, rhs_raw)) = inner.split_once('=') else {
        return Ok(());
    };
    let norm_prop: String = prop
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '\t'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if !matches!(
        norm_prop.as_str(),
        "nv"
            | "numericvalue"
            | "gc"
            | "generalcategory"
            | "sc"
            | "script"
            | "scx"
            | "scriptextensions"
            | "age"
            | "blk"
            | "block"
            | "in"
            | "nt"
            | "numerictype"
    ) {
        return Ok(());
    }
    let rhs = rhs_raw.trim();
    if !rhs.starts_with('\\') {
        return Ok(());
    }
    let unterminated = if rhs == "\\" {
        true
    } else if let Some(d) = rhs.chars().nth(1) {
        if d == '\\' {
            rhs.len() < 4 || !rhs.ends_with("\\\\")
        } else if !d.is_ascii_alphanumeric() && d != '_' {
            let mut close = String::with_capacity(1 + d.len_utf8());
            close.push('\\');
            close.push(d);
            rhs.len() < 2 * close.len() || !rhs.ends_with(&close)
        } else {
            false
        }
    } else {
        false
    };
    if unterminated {
        let before: String = chars[..=end].iter().collect();
        let after: String = chars[end + 1..].iter().collect();
        return Err(format!(
            "Unicode property wildcard not terminated \"{}\" in regex; marked by <-- HERE in m/{} <-- HERE {}/ at - line {}.",
            inner, before, after, rx_line
        ));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn has_empty_var_brace_subscript(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '$' && i + 3 < chars.len() {
            let mut j = i + 1;
            if chars[j].is_ascii_digit() {
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                if chars.get(j) == Some(&'{') && chars.get(j + 1) == Some(&'}') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[cold]
#[inline(never)]
fn has_malformed_utf8_multibyte_cold(raw_bytes: &[u8]) -> bool {
    if std::str::from_utf8(raw_bytes).is_ok() {
        return false;
    }
    raw_bytes.windows(2).any(|w| {
        matches!(w[0], 0xC0 | 0xC1 | 0xF5..=0xFF)
            || ((0xC2..=0xF4).contains(&w[0]) && (0x80..=0xBF).contains(&w[1]))
    }) || raw_bytes
        .last()
        .is_some_and(|&b| matches!(b, 0xC0 | 0xC1 | 0xF5..=0xFF))
}

#[cold]
#[inline(never)]
fn validate_interp_charname_cold(inner: &str, line: u32) -> Result<(), String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() || trimmed.starts_with("U+") || trimmed.starts_with("u+") {
        return Ok(());
    }
    if let Some(pos) = inner.find("  ") {
        let before = &inner[..pos + 2];
        let after = &inner[pos + 2..];
        return Err(format!(
            "charnames alias definitions may not contain a sequence of multiple spaces; marked by <-- HERE in \\N{{{}<-- HERE {}}} at - line {}, within string\nExecution of - aborted due to compilation errors.",
            before, after, line
        ));
    }
    if let Some(pos) = inner.find('\u{00A0}') {
        let end_ch = pos + '\u{00A0}'.len_utf8();
        return Err(format!(
            "Invalid character in \\N{{...}}; marked by <-- HERE in \\N{{{}<-- HERE {}}} at - line {}, within string\nExecution of - aborted due to compilation errors.",
            &inner[..end_ch], &inner[end_ch..], line
        ));
    }
    Ok(())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn interp_backslash_rare_cold(
    chars: &[char],
    i: &mut usize,
    in_regex: bool,
    lit: &mut String,
    parts: &mut Vec<RawInterpPart>,
    saw_charname: &mut bool,
    in_quote_or_case: &mut bool,
    after_single_case: &mut bool,
) {
    match chars[*i] {
        'f' => {
            if in_regex { lit.push_str("\\f"); } else { lit.push('\x0c'); }
        }
        'b' => {
            if in_regex { lit.push_str("\\b"); } else { lit.push('\x08'); }
        }
        'a' => {
            if in_regex { lit.push_str("\\a"); } else { lit.push('\x07'); }
        }
        'e' => lit.push('\x1b'),
        '0'..='7' => {
            if in_regex {
                lit.push('\\');
                lit.push(chars[*i]);
            } else {
                let mut val = (chars[*i] as u8 - b'0') as u32;
                for _ in 0..2 {
                    if *i + 1 < chars.len() && matches!(chars[*i + 1], '0'..='7') {
                        *i += 1;
                        val = val * 8 + (chars[*i] as u8 - b'0') as u32;
                    } else {
                        break;
                    }
                }
                lit.push(char::from_u32(val).unwrap_or('\0'));
            }
        }
        'N' => {
            if *i + 1 < chars.len() && chars[*i + 1] == '{' {
                let start = *i + 2;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end < chars.len() {
                    let inner: String = chars[start..end].iter().collect();
                    let trimmed = inner.trim();
                    if let Some(hex) = trimmed.strip_prefix("U+").or_else(|| trimmed.strip_prefix("u+")) {
                        let clean: String = hex.chars().filter(|&c| c != '_').collect();
                        if let Ok(val) = u32::from_str_radix(&clean, 16) {
                            if in_regex {
                                lit.push_str(&format!("\\N{{{}}}", inner));
                            } else {
                                lit.push(char::from_u32(val).unwrap_or('\0'));
                                *saw_charname = true;
                            }
                            *i = end;
                            return;
                        }
                    } else if let Some(ch) = lookup_unicode_char_name(trimmed) {
                        if in_regex {
                            lit.push_str(&format!("\\N{{U+{:02X}}}", ch as u32));
                        } else {
                            lit.push(ch);
                            *saw_charname = true;
                        }
                        *i = end;
                        return;
                    } else if !in_regex && !trimmed.is_empty() {
                        if !lit.is_empty() {
                            parts.push(RawInterpPart::Lit(std::mem::take(lit)));
                        }
                        parts.push(RawInterpPart::CustomCharName(trimmed.to_owned()));
                        *saw_charname = true;
                        *i = end;
                        return;
                    }
                }
            }
            if in_regex { lit.push_str("\\N"); } else { lit.push('N'); }
        }
        'o' => {
            if in_regex {
                lit.push_str("\\o");
            } else if *i + 1 < chars.len() && chars[*i + 1] == '{' {
                let start = *i + 2;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                let mut j = start;
                while j < end && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                let mut val: u64 = 0;
                let mut prev_underscore = false;
                while j < end {
                    let c = chars[j];
                    if c == '_' {
                        if prev_underscore { break; }
                        prev_underscore = true;
                        j += 1;
                        continue;
                    }
                    if let Some(d) = c.to_digit(8) {
                        prev_underscore = false;
                        val = val.saturating_mul(8).saturating_add(d as u64);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if val > 0x10_FFFF || (0xD800..=0xDFFF).contains(&val) {
                    push_ext_utf8_sentinel_cold(lit, val);
                } else {
                    lit.push(char::from_u32(val as u32).unwrap_or('\0'));
                }
                *i = end;
            } else {
                lit.push('o');
            }
        }
        'c' => {
            if *i + 1 < chars.len() {
                *i += 1;
                let c = chars[*i];
                lit.push(((c.to_ascii_uppercase() as u8) ^ 0x40) as char);
            }
        }
        'x' => {
            if in_regex {
                lit.push_str("\\x");
            } else if *i + 1 < chars.len() && chars[*i + 1] == '{' {
                let start = *i + 2;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                let mut j = start;
                while j < end && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                let mut val: u64 = 0;
                let mut prev_underscore = false;
                while j < end {
                    let c = chars[j];
                    if c == '_' {
                        if prev_underscore { break; }
                        prev_underscore = true;
                        j += 1;
                        continue;
                    }
                    if let Some(d) = c.to_digit(16) {
                        prev_underscore = false;
                        val = val.saturating_mul(16).saturating_add(d as u64);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if val > 0x10_FFFF || (0xD800..=0xDFFF).contains(&val) {
                    push_ext_utf8_sentinel_cold(lit, val);
                } else {
                    lit.push(char::from_u32(val as u32).unwrap_or('\0'));
                }
                *i = end;
            } else {
                let mut val: u8 = 0;
                for _ in 0..2 {
                    if let Some(d) = chars.get(*i + 1).and_then(|c| c.to_digit(16)) {
                        *i += 1;
                        val = (val << 4) | d as u8;
                    } else {
                        break;
                    }
                }
                lit.push(val as char);
            }
        }
        'u' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::UpperNext));
            *after_single_case = true;
        }
        'l' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::LowerNext));
            *after_single_case = true;
        }
        'U' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::UpperAll));
            *in_quote_or_case = true;
            *after_single_case = false;
        }
        'L' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::LowerAll));
            *in_quote_or_case = true;
            *after_single_case = false;
        }
        'F' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::LowerAll));
            parts.push(RawInterpPart::Lit("\u{FDD0}\u{FDD1}FC\u{FDD0}".to_owned()));
            *in_quote_or_case = true;
            *after_single_case = false;
        }
        'Q' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::QuoteMeta));
            *in_quote_or_case = true;
        }
        'E' => {
            if !lit.is_empty() { parts.push(RawInterpPart::Lit(std::mem::take(lit))); }
            parts.push(RawInterpPart::CaseMode(CaseMode::End));
            *in_quote_or_case = false;
        }
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn interp_dollar_caret_cold(
    chars: &[char],
    i: &mut usize,
    lit: &mut String,
    parts: &mut Vec<RawInterpPart>,
) {
    if !lit.is_empty() {
        parts.push(RawInterpPart::Lit(std::mem::take(lit)));
    }
    let cv = format!("^{}", chars[*i + 2]);
    *i += 3;
    parts.push(RawInterpPart::VarScalar(cv));
}

#[cold]
#[inline(never)]
fn interp_dollar_dollar_cold(
    chars: &[char],
    i: &mut usize,
    lit: &mut String,
    parts: &mut Vec<RawInterpPart>,
) {
    if !lit.is_empty() {
        parts.push(RawInterpPart::Lit(std::mem::take(lit)));
    }
    if *i + 2 < chars.len()
        && (chars[*i + 2].is_ascii_alphabetic() || chars[*i + 2] == '_')
    {
        let start_d = *i;
        *i += 2;
        while *i < chars.len() && (chars[*i].is_ascii_alphanumeric() || chars[*i] == '_') {
            *i += 1;
        }
        while *i < chars.len() && (chars[*i] == '{' || chars[*i] == '[') {
            let open = chars[*i];
            let close = if open == '{' { '}' } else { ']' };
            let mut depth = 1usize;
            let mut k = *i + 1;
            while k < chars.len() && depth > 0 {
                if chars[k] == open {
                    depth += 1;
                } else if chars[k] == close {
                    depth -= 1;
                }
                k += 1;
            }
            if depth == 0 {
                *i = k;
            } else {
                break;
            }
        }
        let expr_str: String = chars[start_d..*i].iter().collect();
        parts.push(RawInterpPart::ExprCode(expr_str));
    } else {
        *i += 2;
        parts.push(RawInterpPart::VarScalar("$".to_owned()));
    }
}

#[cold]
#[inline(never)]
fn interp_dollar_hash_cold(
    raw: &str,
    chars: &[char],
    i: &mut usize,
    lit: &mut String,
    parts: &mut Vec<RawInterpPart>,
) -> bool {
    if chars[*i + 2] == '{' {
        if let Some(end) = scan_interp_brace_end_char(raw, chars, *i + 2) {
            if !lit.is_empty() {
                parts.push(RawInterpPart::Lit(std::mem::take(lit)));
            }
            let expr_str: String = chars[*i..end].iter().collect();
            *i = end;
            parts.push(RawInterpPart::ExprCode(expr_str));
            return true;
        }
        return false;
    }
    if !lit.is_empty() {
        parts.push(RawInterpPart::Lit(std::mem::take(lit)));
    }
    *i += 2;
    let mut name = String::new();
    if matches!(chars[*i], '-' | '+') {
        name.push(chars[*i]);
        *i += 1;
    } else {
        while *i < chars.len() && (chars[*i].is_ascii_alphanumeric() || chars[*i] == '_') {
            name.push(chars[*i]);
            *i += 1;
        }
    }
    parts.push(RawInterpPart::ExprCode(format!("$#{}", name)));
    true
}

#[cold]
#[inline(never)]
fn interp_at_brace_cold(
    raw: &str,
    chars: &[char],
    i: &mut usize,
    in_regex: bool,
    lit: &mut String,
    parts: &mut Vec<RawInterpPart>,
) {
    if !lit.is_empty() {
        parts.push(RawInterpPart::Lit(std::mem::take(lit)));
    }
    let start = *i;
    let brace_end = if let Some(end) = scan_interp_brace_end_char(raw, chars, *i + 1) {
        end
    } else {
        chars.len()
    };
    *i = brace_end;
    if !in_regex && brace_end > start + 2 && chars[brace_end - 1] == '}' {
        let inner: String = chars[start + 2..brace_end - 1].iter().collect();
        let trimmed = inner.trim();
        let is_deref_block = trimmed.starts_with('*')
            || trimmed.starts_with('$')
            || trimmed.starts_with('\\')
            || trimmed.starts_with('{')
            || trimmed.starts_with('(')
            || trimmed.contains(';');
        if is_deref_block && *i < chars.len() {
            if chars[*i] == '{' {
                if let Some(sub_end) = scan_interp_brace_end_char(raw, chars, *i) {
                    *i = sub_end;
                }
            } else if chars[*i] == '[' {
                if let Some(sub_end) = scan_interp_bracket_end_char(chars, *i) {
                    *i = sub_end;
                }
            }
        }
    }
    let expr_str: String = chars[start..*i].iter().collect();
    parts.push(RawInterpPart::ExprCode(expr_str));
}

#[inline]
fn check_interp_str_syntax(
    raw: &str,
    line: u32,
    utf8_mode: bool,
    in_diamond: bool,
) -> Result<(), String> {
    let b = raw.as_bytes();
    if !in_diamond {
        let mut end = b.len();
        while end > 0 && b[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if end > 0 && b[end - 1] == b'$' {
            return check_interp_str_syntax_cold(raw, line, utf8_mode, in_diamond);
        }
    }
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if let Some(&next) = b.get(i + 1) {
                    if next == b'L'
                        || (!in_diamond && matches!(next, b'x' | b'o' | b'N' | b'c'))
                    {
                        return check_interp_str_syntax_cold(raw, line, utf8_mode, in_diamond);
                    }
                    i += 2;
                    continue;
                }
            }
            b'$' if !in_diamond => {
                if let Some(&next) = b.get(i + 1) {
                    if next == b'{' || (utf8_mode && next >= 0x80) {
                        return check_interp_str_syntax_cold(raw, line, utf8_mode, in_diamond);
                    }
                }
            }
            b'@' if !in_diamond => {
                if b.get(i + 1) == Some(&b'{') {
                    return check_interp_str_syntax_cold(raw, line, utf8_mode, in_diamond);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_interp_str_syntax_cold(
    raw: &str,
    line: u32,
    utf8_mode: bool,
    in_diamond: bool,
) -> Result<(), String> {
    if !in_diamond && has_final_unescaped_dollar(raw) {
        return Err(format!(
            "Final $ should be \\$ or $name at - line {}.\n",
            line
        ));
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == 'L' && chars.get(i + 2) == Some(&'\\') && chars.get(i + 3) == Some(&'L') {
                return Err(format!(
                    "syntax error at - line {}, near \"\\L\\L\"\nExecution of - aborted due to compilation errors.",
                    line
                ));
            }
            if !in_diamond {
                match next {
                    'x' if chars.get(i + 2) == Some(&'{') => {
                        let mut end = i + 3;
                        while end < chars.len() && chars[end] != '}' {
                            end += 1;
                        }
                        if end >= chars.len() {
                            return Err(format!(
                                "Missing right brace on \\x{{}} at - line {}, within string",
                                line
                            ));
                        }
                        check_brace_codepoint_limit_cold(&chars[i + 3..end], 16, line)?;
                    }
                    'o' => {
                        if chars.get(i + 2) == Some(&'{') {
                            let mut end = i + 3;
                            while end < chars.len() && chars[end] != '}' {
                                end += 1;
                            }
                            if end >= chars.len() {
                                return Err(format!(
                                    "Missing right brace on \\o{{}} at - line {}, within string",
                                    line
                                ));
                            }
                            check_brace_codepoint_limit_cold(&chars[i + 3..end], 8, line)?;
                        } else {
                            return Err(format!(
                                "Missing braces on \\o{{}} at - line {}, within string",
                                line
                            ));
                        }
                    }
                    'N' => {
                        if chars.get(i + 2) == Some(&'{') {
                            let mut end = i + 3;
                            while end < chars.len() && chars[end] != '}' {
                                end += 1;
                            }
                            if end >= chars.len() {
                                return Err(format!(
                                    "Missing right brace on \\N{{}} at - line {}, within string\nExecution of - aborted due to compilation errors.",
                                    line
                                ));
                            }
                            if utf8_mode {
                                let has_high_latin1 = chars[i + 3..end]
                                    .iter()
                                    .any(|&c| (0x80..=0xFF).contains(&(c as u32)));
                                if has_high_latin1
                                    && chars[i + 3..end].iter().all(|&c| (c as u32) <= 0xFF)
                                {
                                    let raw_bytes: Vec<u8> =
                                        chars[i + 3..end].iter().map(|&c| c as u8).collect();
                                    if has_malformed_utf8_multibyte_cold(&raw_bytes) {
                                        return Err(format!(
                                            "Malformed UTF-8 character (fatal) at - line {}.",
                                            line
                                        ));
                                    }
                                }
                            }
                            let inner: String = chars[i + 3..end].iter().collect();
                            validate_interp_charname_cold(&inner, line)?;
                        } else {
                            return Err(format!(
                                "Missing braces on \\N{{}} at - line {}, within string",
                                line
                            ));
                        }
                    }
                    'c' => {
                        if i + 2 >= chars.len() {
                            return Err(format!(
                                "Missing control char name in \\c at - line {}, within string\nExecution of - aborted due to compilation errors.",
                                line
                            ));
                        }
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            i += 2;
            continue;
        }
        if !in_diamond && chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            let rest = &chars[i + 2..];
            if rest.len() >= 3 && rest[0] == '<' && rest[1] == '<' && !rest.contains(&'}') {
                let mut k = 2usize;
                while k < rest.len() && (rest[k] == ' ' || rest[k] == '\t') {
                    k += 1;
                }
                let q = if matches!(rest.get(k), Some('\'' | '"')) {
                    let qc = rest[k];
                    k += 1;
                    Some(qc)
                } else {
                    None
                };
                let dstart = k;
                while k < rest.len() && (rest[k].is_ascii_alphanumeric() || rest[k] == '_') {
                    k += 1;
                }
                let ok_q = match q {
                    Some(qc) => rest.get(k) == Some(&qc),
                    None => true,
                };
                if k > dstart && ok_q {
                    let delim: String = rest[dstart..k].iter().collect();
                    return Err(format!(
                        "Can't find string terminator \"{}\" anywhere before EOF at - line {}.",
                        delim, line
                    ));
                }
            }
        }
        if !in_diamond && chars[i] == '@' && chars.get(i + 1) == Some(&'{') {
            let mut j = i + 2;
            let mut depth = 1usize;
            while j < chars.len() && depth > 0 {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    j += 2;
                    continue;
                }
                if chars[j] == '{' {
                    depth += 1;
                } else if chars[j] == '}' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth > 0 {
                let tail: String = chars[i + 2..].iter().collect();
                if tail.contains(")(") {
                    return Err(format!(
                        "syntax error at - line {}, near \")(\"\nExecution of - aborted due to compilation errors.",
                        line
                    ));
                }
                return Err(format!(
                    "Missing right curly or square bracket at - line {}, within string\nsyntax error at - line {}, at EOF\nExecution of - aborted due to compilation errors.",
                    line, line
                ));
            }
            i = j;
            continue;
        }
        if !in_diamond && utf8_mode && chars[i] == '$' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == '$' {
                i += 2;
                continue;
            }
            if !next.is_ascii() && !is_unicode_xid_start(next) {
                return Err(format!(
                    "syntax error at - line {}, near \"${}\"\nExecution of - aborted due to compilation errors.",
                    line, next
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn format_tr_range_char(c: char) -> String {
    let code = c as u32;
    if (0x20..=0x7E).contains(&code) {
        c.to_string()
    } else if code > 0xFF {
        format!("\\x{{{:04x}}}", code)
    } else {
        format!("\\x{{{:02x}}}", code)
    }
}

#[inline(never)]
fn push_tr_normalized_char(out: &mut String, c: char) {
    match c {
        '\\' => out.push_str("\\\\"),
        '-' => out.push_str("\\-"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x0c' => out.push_str("\\f"),
        '\x08' => out.push_str("\\b"),
        '\x07' => out.push_str("\\a"),
        '\x1b' => out.push_str("\\e"),
        _ if (c as u32) < 0x20 || (c as u32) == 0x7F => {
            out.push_str(&format!("\\x{:02x}", c as u32));
        }
        _ => out.push(c),
    }
}

#[inline(never)]
fn decode_one_tr_unit(chars: &[char], i: &mut usize, line: u32) -> Result<(char, bool), String> {
    let ch = chars[*i];
    if ch != '\\' || *i + 1 >= chars.len() {
        *i += 1;
        return Ok((ch, false));
    }
    *i += 1;
    let esc = chars[*i];
    *i += 1;
    let c = match esc {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'f' => '\x0c',
        'b' => '\x08',
        'a' => '\x07',
        'e' => '\x1b',
        'c' => {
            if *i < chars.len() {
                let cc = chars[*i];
                *i += 1;
                ((cc.to_ascii_uppercase() as u8) ^ 0x40) as char
            } else {
                '\0'
            }
        }
        'x' => {
            if *i < chars.len() && chars[*i] == '{' {
                *i += 1;
                let mut val: u64 = 0;
                while *i < chars.len() && chars[*i] != '}' {
                    let hc = chars[*i];
                    if hc == '_' || hc.is_ascii_whitespace() {
                        *i += 1;
                        continue;
                    }
                    if let Some(d) = hc.to_digit(16) {
                        val = (val << 4) | (d as u64);
                        if val > 0x10_FFFF {
                            val = 0x10_FFFF;
                        }
                        *i += 1;
                    } else {
                        while *i < chars.len() && chars[*i] != '}' {
                            *i += 1;
                        }
                        break;
                    }
                }
                if *i < chars.len() && chars[*i] == '}' {
                    *i += 1;
                }
                char::from_u32(val as u32).unwrap_or('\0')
            } else {
                let mut val: u32 = 0;
                for _ in 0..2 {
                    if *i < chars.len() {
                        if let Some(d) = chars[*i].to_digit(16) {
                            val = (val << 4) | d;
                            *i += 1;
                            continue;
                        }
                    }
                    break;
                }
                char::from_u32(val).unwrap_or('\0')
            }
        }
        'o' => {
            if *i < chars.len() && chars[*i] == '{' {
                *i += 1;
                let mut val: u64 = 0;
                while *i < chars.len() && chars[*i] != '}' {
                    let oc = chars[*i];
                    if oc == '_' || oc.is_ascii_whitespace() {
                        *i += 1;
                        continue;
                    }
                    if let Some(d) = oc.to_digit(8) {
                        val = (val << 3) | (d as u64);
                        if val > 0x10_FFFF {
                            val = 0x10_FFFF;
                        }
                        *i += 1;
                    } else {
                        while *i < chars.len() && chars[*i] != '}' {
                            *i += 1;
                        }
                        break;
                    }
                }
                if *i < chars.len() && chars[*i] == '}' {
                    *i += 1;
                }
                char::from_u32(val as u32).unwrap_or('\0')
            } else {
                return Err(format!(
                    "Missing braces on \\o{{}} at - line {}, within string\nExecution of - aborted due to compilation errors.",
                    line
                ));
            }
        }
        '0'..='7' => {
            let mut val = (esc as u8 - b'0') as u32;
            for _ in 0..2 {
                if *i < chars.len() && matches!(chars[*i], '0'..='7') {
                    val = val * 8 + (chars[*i] as u8 - b'0') as u32;
                    *i += 1;
                } else {
                    break;
                }
            }
            char::from_u32(val).unwrap_or('\0')
        }
        'N' => {
            if *i < chars.len() && chars[*i] == '{' {
                let start = *i + 1;
                let mut end = start;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end < chars.len() {
                    let inner: String = chars[start..end].iter().collect();
                    let trimmed = inner.trim();
                    *i = end + 1;
                    if trimmed.is_empty() {
                        return Err(format!(
                            "Unknown charname '' at - line {}, within string\nExecution of - aborted due to compilation errors.",
                            line
                        ));
                    }
                    if trimmed.eq_ignore_ascii_case("KATAKANA LETTER AINU P") {
                        return Err(format!(
                            "\\N{{{}}} must not be a named sequence in transliteration operator at - line {}.",
                            trimmed, line
                        ));
                    }
                    if let Some(hex) = trimmed
                        .strip_prefix("U+")
                        .or_else(|| trimmed.strip_prefix("u+"))
                    {
                        let clean: String = hex.chars().filter(|&c| c != '_').collect();
                        if let Ok(val) = u32::from_str_radix(&clean, 16) {
                            return Ok((char::from_u32(val).unwrap_or('\0'), true));
                        }
                    }
                    if let Some(found) = lookup_unicode_char_name(trimmed) {
                        return Ok((found, true));
                    }
                    return Err(format!("Unknown charname '{}' at - line {}.", trimmed, line));
                }
            }
            'N'
        }
        other => other,
    };
    Ok((c, true))
}

#[inline(never)]
fn normalize_and_validate_tr_spec(raw: &str, line: u32) -> Result<String, String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut units: Vec<(char, bool)> = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        units.push(decode_one_tr_unit(&chars, &mut i, line)?);
    }
    let mut out = String::with_capacity(raw.len());
    let mut idx = 0usize;
    let n = units.len();
    while idx < n {
        let (c, _esc) = units[idx];
        // Range: `c` followed by unescaped `-` followed by another unit
        if idx + 2 < n && units[idx + 1] == ('-', false) {
            let (end_c, _) = units[idx + 2];
            if (c as u32) > (end_c as u32) {
                return Err(format!(
                    "Invalid range \"{}-{}\" in transliteration operator at - line {}.",
                    format_tr_range_char(c),
                    format_tr_range_char(end_c),
                    line
                ));
            }
            // Ambiguous range like `a-z-9` (range immediately followed by unescaped `-` and another char)
            if idx + 4 < n && units[idx + 3] == ('-', false) {
                return Err(format!(
                    "Ambiguous range in transliteration operator at - line {}.",
                    line
                ));
            }
            push_tr_normalized_char(&mut out, c);
            out.push('-');
            push_tr_normalized_char(&mut out, end_c);
            idx += 3;
        } else {
            push_tr_normalized_char(&mut out, c);
            idx += 1;
        }
    }
    Ok(out)
}

#[inline(never)]
fn check_brace_codepoint_limit_cold(slice: &[char], radix: u32, line: u32) -> Result<(), String> {
    let mut j = 0usize;
    while j < slice.len() && slice[j].is_ascii_whitespace() {
        j += 1;
    }
    let mut val: u128 = 0;
    let mut overflow = false;
    let mut prev_underscore = false;
    let mut saw_digit = false;
    while j < slice.len() {
        let c = slice[j];
        if c == '_' {
            if prev_underscore {
                break;
            }
            prev_underscore = true;
            j += 1;
            continue;
        }
        if let Some(d) = c.to_digit(radix) {
            saw_digit = true;
            prev_underscore = false;
            if let Some(next) = val
                .checked_mul(radix as u128)
                .and_then(|v| v.checked_add(d as u128))
            {
                val = next;
            } else {
                overflow = true;
            }
            j += 1;
        } else {
            break;
        }
    }
    if saw_digit && (overflow || val > 0x7FFF_FFFF_FFFF_FFFFu128) {
        return Err(format!(
            "Use of code point 0x{:X} is not allowed; the permissible max is 0x7FFFFFFFFFFFFFFF at - line {}.",
            val, line
        ));
    }
    Ok(())
}

#[inline(never)]
fn has_final_unescaped_dollar(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end == 0 || bytes[end - 1] != b'$' {
        return false;
    }
    let mut i = 0usize;
    while i < end {
        if bytes[i] == b'\\' {
            if i + 2 < end && bytes[i + 1] == b'c' {
                i += 3;
            } else {
                i += 2;
            }
            continue;
        }
        if bytes[i] == b'$' {
            if i + 1 == end {
                return true;
            }
            if bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

impl Lexer {
    #[inline(never)]
    fn try_lex_braced_punct_var(&mut self, ch: char) -> Option<TokenKind> {
        if self.tokens.len() < 2
            || !matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::LBrace)
            || !matches!(
                self.tokens[self.tokens.len() - 2].kind,
                TokenKind::Dollar | TokenKind::At | TokenKind::Percent
            )
            || !matches!(
                ch,
                '$' | '@' | '%' | '*' | '&' | '+' | '-' | '!' | '?' | '/' | '\\' | ',' | '"'
                    | '\'' | '`' | '|' | ';' | ':' | '=' | '~' | '<' | '>' | '[' | ']' | '('
                    | ')' | '.'
            )
        {
            return None;
        }
        let mut i = self.pos + 1;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        if self.chars.get(i) == Some(&'}') {
            self.bump();
            self.expect_term = false;
            self.prev_word = None;
            return Some(TokenKind::Ident(ch.to_string()));
        }
        None
    }

    #[inline(never)]
    fn starts_with_block_label(&self) -> bool {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        let Some(&first) = self.chars.get(i) else {
            return false;
        };
        if !self.is_ident_start(first) {
            return false;
        }
        let start = i;
        i += 1;
        while let Some(&c) = self.chars.get(i) {
            if self.is_ident_cont(c) {
                i += 1;
            } else {
                break;
            }
        }
        let label_len = i - start;
        if label_len == 2 || label_len == 3 || label_len == 5 {
            let word: String = self.chars[start..i].iter().collect();
            if matches!(word.as_str(), "sub" | "my" | "our" | "state") {
                return false;
            }
        }
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        self.chars.get(i) == Some(&':') && self.chars.get(i + 1) != Some(&':')
    }

    #[inline(never)]
    fn try_lex_braced_ctrl_glob(&mut self) -> Option<String> {
        let saved_pos = self.pos;
        let saved_line = self.line;
        if self.bump() != Some('{') {
            return None;
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
        if self.peek() == Some('^') {
            self.bump();
            if let Some(c) = self.peek() {
                if c.is_ascii_alphabetic() || matches!(c, '[' | '\\' | ']' | '^' | '_' | '?') {
                    self.bump();
                    let ctrl = if c == '?' {
                        '\x7f'
                    } else {
                        ((c.to_ascii_uppercase() as u8) ^ 64) as char
                    };
                    let mut name = String::new();
                    name.push(ctrl);
                    while let Some(nc) = self.peek() {
                        if self.is_ident_cont(nc) {
                            name.push(nc);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    while let Some(ws) = self.peek() {
                        if ws.is_ascii_whitespace() {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if self.peek() == Some('}') {
                        self.bump();
                        return Some(name);
                    }
                }
            }
        }
        self.pos = saved_pos;
        self.line = saved_line;
        None
    }

    #[inline(never)]
    fn check_unclosed_or_invalid_dollar_brace(&self, line: u32, expect: bool) -> Result<(), String> {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        if self.chars.get(i) != Some(&'{') {
            return Ok(());
        }
        i += 1;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        match self.chars.get(i) {
            None => {
                if !expect {
                    Ok(())
                } else {
                    Err(format!("syntax error at - line {}, at EOF", line))
                }
            }
            Some(&sym @ ('#' | '*')) => {
                let mut j = i + 1;
                while let Some(&c) = self.chars.get(j) {
                    if c.is_ascii_whitespace() {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if self.chars.get(j) == Some(&'}') {
                    let mut k = j + 1;
                    while self.chars.get(k).is_some_and(|c| c.is_ascii_whitespace()) {
                        k += 1;
                    }
                    if !matches!(self.chars.get(k), Some('[' | '{')) {
                        return Err(format!(
                            "${} is no longer supported as of Perl 5.30 at - line {}.",
                            sym, line
                        ));
                    }
                }
                Ok(())
            }
            Some(&q @ ('"' | '\'')) => {
                if let (Some(&sym @ ('#' | '*')), Some(&q2)) =
                    (self.chars.get(i + 1), self.chars.get(i + 2))
                {
                    if q2 == q {
                        let mut j = i + 3;
                        while let Some(&c) = self.chars.get(j) {
                            if c.is_ascii_whitespace() {
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        if self.chars.get(j) == Some(&'}') {
                            let mut k = j + 1;
                            while self.chars.get(k).is_some_and(|c| c.is_ascii_whitespace()) {
                                k += 1;
                            }
                            if !matches!(self.chars.get(k), Some('[' | '{')) {
                                return Err(format!(
                                    "${} is no longer supported as of Perl 5.30 at - line {}.",
                                    sym, line
                                ));
                            }
                        }
                    }
                }
                Ok(())
            }
            Some(&'=') => {
                // POD directive inside `${ \n =pod ... =cut \n foo }` starts at column 0 (`\n=word`).
                let preceded_by_nl = i > 0 && self.chars[i - 1] == '\n';
                let followed_by_alpha = self
                    .chars
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic());
                if preceded_by_nl && followed_by_alpha {
                    return Ok(());
                }
                let mut j = i + 1;
                while let Some(&c) = self.chars.get(j) {
                    if c.is_ascii_whitespace() {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if self.chars.get(j) == Some(&'}') {
                    Ok(())
                } else {
                    Err(format!("syntax error at - line {}, near \"${{ =\"", line))
                }
            }
            _ => Ok(()),
        }
    }

    #[cold]
    #[inline(never)]
    fn check_bare_dollar_syntax_err(&self, line: u32) -> Result<(), String> {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        match self.chars.get(i) {
            None => {
                if self.tokens.len() >= 2
                    && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::Ident(_))
                {
                    if let TokenKind::Ident(ref op) = self.tokens[self.tokens.len() - 2].kind {
                        if matches!(
                            op.as_str(),
                            "flock"
                                | "fcntl"
                                | "ioctl"
                                | "bind"
                                | "connect"
                                | "listen"
                                | "shutdown"
                                | "accept"
                                | "pipe"
                                | "seek"
                                | "sysseek"
                                | "opendir"
                                | "truncate"
                                | "link"
                                | "symlink"
                                | "rename"
                        ) {
                            return Err(format!(
                                "Not enough arguments for {} at - line {}, at EOF\nsyntax error at - line {}, at EOF",
                                op, line, line
                            ));
                        }
                    }
                }
                Err(format!("syntax error at - line {}, at EOF", line))
            }
            _ => Ok(()),
        }
    }

    #[cold]
    #[inline(never)]
    fn has_enough_closing_delims(&self, delim: char, needed: usize) -> bool {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        if self.chars.get(i) != Some(&delim) {
            return false;
        }
        i += 1;
        let mut found = 0usize;
        while let Some(&c) = self.chars.get(i) {
            if c == '\\' && i + 1 < self.chars.len() {
                i += 2;
                continue;
            }
            if c == delim {
                found += 1;
                if found >= needed {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn is_alnum_quotelike_delim(&self, op: &str, delim: char) -> bool {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        if self.chars.get(i) != Some(&delim) {
            return false;
        }
        if delim.is_ascii_alphabetic() {
            let mut j = i;
            while let Some(&c) = self.chars.get(j) {
                if c.is_ascii_alphanumeric() || c == '_' {
                    j += 1;
                } else {
                    break;
                }
            }
            let next_word: String = self.chars[i..j].iter().collect();
            if matches!(
                next_word.as_str(),
                "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and" | "or"
                    | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "isa"
            ) {
                return false;
            }
        }
        let needed = if matches!(op, "s" | "tr" | "y") { 2 } else { 1 };
        self.has_enough_closing_delims(delim, needed)
    }

    #[inline(never)]
    fn inspect_begin_block_cold(&mut self, start_tok: usize) {
        let toks = &self.tokens[start_tok..];
        let mut saw_inc = false;
        let mut saw_charnames_pm = false;
        let mut charnames_hint: Option<BeginCharnamesState> = None;
        let mut overload_kind: Option<OverloadConstKind> = None;
        let mut saw_undef_hint_h = false;
        let mut saw_qr_hint_hash = false;
        let mut saw_hint_new_re = false;
        let mut saw_hint_clear = false;
        for i in 0..toks.len() {
            match &toks[i].kind {
                TokenKind::Ident(w) if w == "overload::constant" => {
                    if let Some(TokenKind::Ident(k) | TokenKind::Str(k)) =
                        toks.get(i + 1).map(|t| &t.kind)
                    {
                        let kind = match k.as_str() {
                            "integer" => Some(OverloadConstKind::Integer),
                            "float" => Some(OverloadConstKind::Float),
                            "binary" => Some(OverloadConstKind::Binary),
                            "q" => Some(OverloadConstKind::Q),
                            "qr" => Some(OverloadConstKind::Qr),
                            _ => None,
                        };
                        if let Some(ovk) = kind {
                            if matches!(
                                toks.get(i + 2).map(|t| &t.kind),
                                Some(TokenKind::FatArrow | TokenKind::Comma)
                            ) && matches!(
                                toks.get(i + 3).map(|t| &t.kind),
                                Some(TokenKind::Ident(s)) if s == "sub"
                            ) && matches!(
                                toks.get(i + 4).map(|t| &t.kind),
                                Some(TokenKind::LBrace)
                            ) && matches!(
                                toks.get(i + 5).map(|t| &t.kind),
                                Some(TokenKind::RBrace)
                            ) {
                                overload_kind = Some(ovk);
                            }
                        }
                    }
                }
                TokenKind::Ident(w) if w == "undef" => {
                    if matches!(
                        toks.get(i + 1).map(|t| &t.kind),
                        Some(TokenKind::VarGlob(g)) if g == "^H"
                    ) {
                        saw_undef_hint_h = true;
                    }
                }
                TokenKind::VarArray(n) | TokenKind::VarHash(n) if n == "INC" => {
                    saw_inc = true;
                }
                TokenKind::Str(s) if s == "charnames.pm" => {
                    saw_charnames_pm = true;
                }
                TokenKind::VarScalar(n) if n == "^H" => {
                    if let Some(op) = toks.get(i + 1) {
                        if matches!(op.kind, TokenKind::Eq | TokenKind::BitOrEq) {
                            match toks.get(i + 2).map(|t| &t.kind) {
                                Some(TokenKind::Int(v)) => {
                                    if (*v & 0x0080_0000) != 0 {
                                        self.utf8_from_hint_h = true;
                                    }
                                    if (*v & 0x0001_0000) != 0 {
                                        saw_hint_new_re = true;
                                    } else if matches!(op.kind, TokenKind::Eq) {
                                        saw_hint_clear = true;
                                    }
                                }
                                Some(TokenKind::Minus | TokenKind::Tilde) => {
                                    self.utf8_from_hint_h = true;
                                }
                                Some(TokenKind::Ident(w))
                                    if w == "hex"
                                        && matches!(
                                            toks.get(i + 3).map(|t| &t.kind),
                                            Some(TokenKind::Tilde | TokenKind::Minus)
                                        ) =>
                                {
                                    self.utf8_from_hint_h = true;
                                    if matches!(
                                        toks.get(i + 3).map(|t| &t.kind),
                                        Some(TokenKind::Tilde)
                                    ) && matches!(
                                        toks.get(i + 4).map(|t| &t.kind),
                                        Some(TokenKind::Int(0))
                                    ) {
                                        self.begin_hex_overflow_line = Some(toks[i + 2].line);
                                    }
                                }
                                _ => {}
                            }
                        } else if matches!(op.kind, TokenKind::LBrace)
                            && matches!(
                                toks.get(i + 2).map(|t| &t.kind),
                                Some(TokenKind::Ident(k) | TokenKind::Str(k)) if k == "qr"
                            )
                            && matches!(toks.get(i + 3).map(|t| &t.kind), Some(TokenKind::RBrace))
                            && matches!(toks.get(i + 4).map(|t| &t.kind), Some(TokenKind::Eq))
                        {
                            saw_qr_hint_hash = true;
                        } else if matches!(op.kind, TokenKind::LBrace)
                            && matches!(
                                toks.get(i + 2).map(|t| &t.kind),
                                Some(TokenKind::Ident(k) | TokenKind::Str(k)) if k == "charnames"
                            )
                            && matches!(toks.get(i + 3).map(|t| &t.kind), Some(TokenKind::RBrace))
                            && matches!(toks.get(i + 4).map(|t| &t.kind), Some(TokenKind::Eq))
                        {
                            match toks.get(i + 5).map(|t| &t.kind) {
                                Some(TokenKind::Str(s)) => {
                                    charnames_hint =
                                        Some(BeginCharnamesState::BlockedStr(s.clone()));
                                }
                                Some(TokenKind::Backslash) => {
                                    charnames_hint = Some(BeginCharnamesState::BlockedNonCodeRef);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if saw_inc && saw_charnames_pm {
            self.begin_charnames = charnames_hint.unwrap_or(BeginCharnamesState::Blocked);
        }
        if let Some(ovk) = overload_kind {
            self.begin_overload_const = Some((ovk, saw_undef_hint_h));
        } else if saw_hint_new_re && !saw_qr_hint_hash {
            self.begin_overload_const = Some((OverloadConstKind::Qr, true));
        } else if saw_hint_clear
            && matches!(self.begin_overload_const, Some((OverloadConstKind::Qr, true)))
        {
            self.begin_overload_const = None;
        }
    }

    #[cold]
    #[inline(never)]
    fn record_overload_const_err_cold(&mut self, desc: &str, where_str: &str, line: u32) {
        let Some((ovk, undef_h)) = self.begin_overload_const else {
            return;
        };
        let msg = if undef_h {
            format!("Constant({}) unknown at - line {}, {}", desc, line, where_str)
        } else {
            let key = match ovk {
                OverloadConstKind::Integer => "integer",
                OverloadConstKind::Float => "float",
                OverloadConstKind::Binary => "binary",
                OverloadConstKind::Q => "q",
                OverloadConstKind::Qr => "qr",
            };
            format!(
                "Constant({}): Call to &{{$^H{{{}}}}} did not return a defined value at - line {}, {}",
                desc, key, line, where_str
            )
        };
        self.warnings.push((line, format!("\x02ERR:{}", msg)));
    }

    #[cold]
    #[inline(never)]
    fn record_multiline_str_cold(&mut self, delim: char, start_line: u32, content: &str) {
        let last_line = content.rsplit('\n').next().unwrap_or("").trim_start();
        self.last_multiline_str = Some((delim, start_line, self.line, format!("{}{}", last_line, delim)));
    }

    #[cold]
    #[inline(never)]
    fn format_bad_name_err_cold(&self, word: &str, trailing_quote: bool, expect: bool, line: u32) -> String {
        let bad_tail = if trailing_quote {
            format!("Bad name after {}' at - line {}.", word, line)
        } else {
            format!("Bad name after {} at - line {}.", word, line)
        };
        if !expect {
            if let Some((delim, start_line, end_line, ref tail)) = self.last_multiline_str {
                if end_line == line {
                    let word_base = word.trim_end_matches("::");
                    let first_ident: String = tail
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    let predeclare = if !first_ident.is_empty() {
                        format!("\n\t(Do you need to predeclare {}?)", first_ident)
                    } else {
                        String::new()
                    };
                    return format!(
                        "Bareword found where operator expected at - line {}, near \"{}{}\"\n  (Might be a runaway multi-line {}{} string starting on line {}){}\n{}",
                        line, tail, word_base, delim, delim, start_line, predeclare, bad_tail
                    );
                }
            }
        }
        bad_tail
    }

    #[cold]
    #[inline(never)]
    fn record_incomplete_radix_lit_cold(&mut self, prefix_ch: char, saw_underscore: bool, line: u32) {
        let kind_name = if matches!(prefix_ch, 'x' | 'X') {
            "hexadecimal"
        } else {
            "binary"
        };
        let next_ch = self.peek().map(|c| c.to_string()).unwrap_or_default();
        let near = if saw_underscore {
            format!("0{}_{}", prefix_ch, next_ch)
        } else {
            format!("0{}{}", prefix_ch, next_ch)
        };
        self.warnings.push((
            line,
            format!(
                "\x02ERR:No digits found for {} literal at - line {}, near \"{}\"",
                kind_name, line, near
            ),
        ));
    }

    #[cold]
    #[inline(never)]
    fn check_blocked_charnames_in_str_cold(&self, raw: &str, line: u32) -> Result<(), String> {
        let chars: Vec<char> = raw.chars().collect();
        let mut i = 0usize;
        while i + 3 < chars.len() {
            if chars[i] == '\\' {
                if chars[i + 1] == 'N' && chars[i + 2] == '{' {
                    let start = i + 3;
                    let mut end = start;
                    while end < chars.len() && chars[end] != '}' {
                        end += 1;
                    }
                    if end < chars.len() {
                        let inner: String = chars[start..end].iter().collect();
                        let trimmed = inner.trim();
                        if !trimmed.starts_with("U+") && !trimmed.starts_with("u+") {
                            return match &self.begin_charnames {
                                BeginCharnamesState::Blocked => Err(format!(
                                    "Constant(\\N{{{}}}) unknown at - line {}, within string\nExecution of - aborted due to compilation errors.",
                                    inner, line
                                )),
                                BeginCharnamesState::BlockedStr(sub_name) => Err(format!(
                                    "Undefined subroutine &main::{} called at - line {}.\nPropagated at - line {}, within string\nExecution of - aborted due to compilation errors.",
                                    sub_name, line, line
                                )),
                                BeginCharnamesState::BlockedNonCodeRef => Err(format!(
                                    "Not a CODE reference at - line {}.\nPropagated at - line {}, within string\nExecution of - aborted due to compilation errors.",
                                    line, line
                                )),
                                BeginCharnamesState::Default => Ok(()),
                            };
                        }
                    }
                }
                i += 2;
                continue;
            }
            i += 1;
        }
        Ok(())
    }

    #[inline(never)]
    fn is_attr_list_colon_cold(&self) -> bool {
        if self.in_attr_list {
            return true;
        }
        let len = self.tokens.len();
        if len == 0 {
            return false;
        }
        let mut idx = len - 1;
        match &self.tokens[idx].kind {
            TokenKind::Ident(w) if w == "sub" => {
                return idx == 0 || !matches!(self.tokens[idx - 1].kind, TokenKind::Question);
            }
            TokenKind::Ident(_) => {
                if idx >= 1 && matches!(&self.tokens[idx - 1].kind, TokenKind::Ident(w) if w == "sub") {
                    return idx == 1 || !matches!(self.tokens[idx - 2].kind, TokenKind::Question);
                }
                return false;
            }
            TokenKind::VarScalar(_) | TokenKind::VarArray(_) | TokenKind::VarHash(_) => {
                if idx == 0 {
                    return false;
                }
                idx -= 1;
            }
            TokenKind::RParen => {
                let mut depth = 1usize;
                while idx > 0 && depth > 0 {
                    idx -= 1;
                    match self.tokens[idx].kind {
                        TokenKind::RParen => depth += 1,
                        TokenKind::LParen => depth -= 1,
                        _ => {}
                    }
                }
                if depth != 0 || idx == 0 {
                    return false;
                }
                idx -= 1;
                if matches!(&self.tokens[idx].kind, TokenKind::Ident(w) if w == "sub") {
                    return idx == 0 || !matches!(self.tokens[idx - 1].kind, TokenKind::Question);
                }
                if matches!(self.tokens[idx].kind, TokenKind::Ident(_))
                    && idx >= 1
                    && matches!(&self.tokens[idx - 1].kind, TokenKind::Ident(w) if w == "sub")
                {
                    return idx == 1 || !matches!(self.tokens[idx - 2].kind, TokenKind::Question);
                }
            }
            _ => return false,
        }
        // Check `my`/`our`/`state` [ClassName] immediately before var or `(vars)`
        if matches!(&self.tokens[idx].kind, TokenKind::Ident(w) if matches!(w.as_str(), "my" | "our" | "state")) {
            return idx == 0 || !matches!(self.tokens[idx - 1].kind, TokenKind::Question);
        }
        if matches!(self.tokens[idx].kind, TokenKind::Ident(_))
            && idx >= 1
            && matches!(&self.tokens[idx - 1].kind, TokenKind::Ident(w) if matches!(w.as_str(), "my" | "our" | "state"))
        {
            return idx == 1 || !matches!(self.tokens[idx - 2].kind, TokenKind::Question);
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn lex_attr_param_body_cold(&mut self) -> Token {
        self.expect_attr_param_body = false;
        let start_line = self.line;
        let mut out = String::new();
        let mut depth = 1usize;
        while let Some(ch) = self.peek() {
            if ch == '\\' {
                self.bump();
                out.push('\\');
                if let Some(next) = self.bump() {
                    out.push(next);
                }
                continue;
            }
            if ch == '(' {
                depth += 1;
                self.bump();
                out.push('(');
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                self.bump();
                out.push(')');
            } else {
                self.bump();
                out.push(ch);
            }
        }
        self.expect_term = false;
        self.prev_word = None;
        Token {
            kind: TokenKind::Str(out),
            line: start_line,
        }
    }

    #[cold]
    #[inline(never)]
    fn record_bareword_after_str_cold(&mut self, word: &str, line: u32) {
        if matches!(
            word,
            "and" | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "isa"
                | "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "else"
                | "elsif"
        ) {
            return;
        }
        if let Some(TokenKind::Str(prev_str)) = self.tokens.last().map(|t| &t.kind) {
            let near = format!("\"{}\"{}", prev_str, word);
            self.pending_bareword_diags.push(format!(
                "Bareword found where operator expected at - line {}, near \"{}\"\n\t(Missing operator before {}?)\nsyntax error at - line {}, near \"{}\"",
                line, near, word, line, near
            ));
        }
    }

    #[cold]
    #[inline(never)]
    fn record_bareword_after_const_sub_cold(&mut self, word: &str, line: u32) {
        if matches!(
            word,
            "and" | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "isa"
                | "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "else"
                | "elsif"
        ) {
            return;
        }
        if let Some(TokenKind::Ident(prev)) = self.tokens.last().map(|t| &t.kind) {
            if self.const_subs.iter().any(|c| c == prev) {
                self.pending_bareword_diags.push(format!(
                    "Bareword found where operator expected at - line {}, near \"{} {}\"\n\t(Do you need to predeclare {}?)\nsyntax error at - line {}, near \"{} {}\"",
                    line, prev, word, prev, line, prev, word
                ));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn check_print_fh_comma_before_err_cold(&self, start_line: u32) -> Option<String> {
        let len = self.tokens.len();
        for i in 0..len.saturating_sub(2) {
            if self.tokens[i].line != start_line {
                continue;
            }
            if matches!(&self.tokens[i].kind, TokenKind::Ident(w) if matches!(w.as_str(), "print" | "say" | "printf"))
                && matches!(self.tokens[i + 2].kind, TokenKind::Comma)
            {
                if let TokenKind::Ident(ref fh) = self.tokens[i + 1].kind {
                    if !fh.is_ascii()
                        || !matches!(
                            fh.as_str(),
                            "undef" | "defined" | "scalar" | "ref" | "shift" | "pop" | "time"
                                | "wantarray" | "__LINE__" | "__FILE__" | "__PACKAGE__"
                        )
                    {
                        return Some(format!(
                            "No comma allowed after filehandle at - line {}.",
                            start_line
                        ));
                    }
                }
            }
        }
        None
    }

    #[inline(never)]
    fn check_tr_malformed_utf8_cold(
        &mut self,
        start: usize,
        end: usize,
        line: u32,
    ) -> Result<(), String> {
        if start >= end || start >= self.chars.len() {
            return Ok(());
        }
        if !self.utf8_from_hint_h && self.chars.iter().any(|&c| (c as u32) > 0xFF) {
            return Ok(());
        }
        let lim = end.min(self.chars.len());
        let mut i = start;
        while i < lim {
            let code = self.chars[i] as u32;
            if (0x80..=0xFF).contains(&code) {
                if !self.is_valid_raw_utf8_at_cold(i) {
                    let saved = self.pos;
                    self.pos = i;
                    let err = self.format_malformed_utf8_err(code as u8, line);
                    self.pos = saved;
                    return Err(err);
                }
                let step = match code {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF7 => 4,
                    _ => 1,
                };
                i += step;
                continue;
            }
            i += 1;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn format_malformed_utf8_err(&self, b: u8, line: u32) -> String {
        let prefix = if let Some(wline) = self.begin_hex_overflow_line {
            format!("Integer overflow in hexadecimal number at - line {}.\n", wline)
        } else {
            String::new()
        };
        if (0x80..=0xBF).contains(&b) {
            return format!(
                "{}Malformed UTF-8 character: \\x{:02x} (unexpected continuation byte 0x{:02x}, with no preceding start byte) at - line {}.\nMalformed UTF-8 character (fatal) at - line {}.",
                prefix, b, b, line, line
            );
        }
        let need: usize = match b {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            0xF8..=0xFB => 5,
            0xFC..=0xFD => 6,
            0xFE => 7,
            _ => 13,
        };
        let mut avail = 1usize;
        let mut idx = self.pos + 1;
        let mut bad_next: Option<u8> = None;
        while avail < need {
            if let Some(&nc) = self.chars.get(idx) {
                let nc_u32 = nc as u32;
                if (0x80..=0xBF).contains(&nc_u32) {
                    avail += 1;
                    idx += 1;
                    continue;
                }
                if nc_u32 <= 0xFF {
                    bad_next = Some(nc_u32 as u8);
                }
            }
            break;
        }
        if let Some(nb) = bad_next {
            let overlong = if b == 0xC0 || b == 0xC1 {
                format!(
                    "\nMalformed UTF-8 character: \\x{:02x}\\x{:02x} (any UTF-8 sequence that starts with \"\\x{:02x}\" is overlong which can and should be represented with a different, shorter sequence) at - line {}.",
                    b, nb, b, line
                )
            } else {
                String::new()
            };
            return format!(
                "{}Malformed UTF-8 character: \\x{:02x}\\x{:02x} (unexpected non-continuation byte 0x{:02x}, immediately after start byte 0x{:02x}; need {} bytes, got {}) at - line {}.{} \nMalformed UTF-8 character (fatal) at - line {}.",
                prefix, b, nb, nb, b, need, avail, line, overlong, line
            ).replace(". \n", ".\n");
        }
        let unit = if avail == 1 { "byte" } else { "bytes" };
        format!(
            "{}Malformed UTF-8 character: \\x{:02x} (too short; {} {} available, need {}) at - line {}.\nMalformed UTF-8 character (fatal) at - line {}.",
            prefix, b, avail, unit, need, line, line
        )
    }

    #[cold]
    #[inline(never)]
    fn maybe_update_signatures_mode(&mut self) {
        let len = self.tokens.len();
        let lookback = len.saturating_sub(8);
        let mut saw_feature = false;
        for tok in self.tokens[lookback..].iter().rev() {
            match &tok.kind {
                TokenKind::Semi | TokenKind::LBrace | TokenKind::RBrace => break,
                TokenKind::Ident(w) if w == "feature" => saw_feature = true,
                TokenKind::Ident(w) if saw_feature && w == "use" => {
                    self.signatures_mode = true;
                    return;
                }
                TokenKind::Ident(w) if saw_feature && w == "no" => {
                    self.signatures_mode = false;
                    return;
                }
                _ => {}
            }
        }
    }

    #[inline(never)]
    fn starts_sub_proto_cold(&self) -> bool {
        let len = self.tokens.len();
        if len >= 1 && matches!(&self.tokens[len - 1].kind, TokenKind::Ident(w) if w == "sub") {
            return len == 1 || !matches!(self.tokens[len - 2].kind, TokenKind::Question);
        }
        if len >= 2
            && matches!(self.tokens[len - 1].kind, TokenKind::Ident(_))
            && matches!(&self.tokens[len - 2].kind, TokenKind::Ident(w) if w == "sub")
        {
            return true;
        }
        if len >= 3
            && matches!(self.tokens[len - 1].kind, TokenKind::Ident(_) | TokenKind::Int(_))
            && matches!(self.tokens[len - 2].kind, TokenKind::DoubleColon | TokenKind::Str(_))
            && matches!(&self.tokens[len - 3].kind, TokenKind::Ident(w) if w == "sub")
        {
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn is_in_sub_signature_param_start(&self) -> bool {
        let len = self.tokens.len();
        if len >= 2
            && matches!(self.tokens[len - 1].kind, TokenKind::LParen)
            && matches!(&self.tokens[len - 2].kind, TokenKind::Ident(w) if w == "sub")
        {
            return true;
        }
        if len >= 3
            && matches!(self.tokens[len - 1].kind, TokenKind::LParen)
            && matches!(self.tokens[len - 2].kind, TokenKind::Ident(_))
            && matches!(&self.tokens[len - 3].kind, TokenKind::Ident(w) if w == "sub")
        {
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn check_lexical_sub_missing_name(&self, decl: &str) -> Result<(), String> {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() || c == '\0' {
                i += 1;
            } else if c == '#' {
                while let Some(&cc) = self.chars.get(i) {
                    i += 1;
                    if cc == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        if self.chars.get(i) == Some(&'=') && self.chars.get(i + 1) == Some(&'>') {
            return Ok(());
        }
        match self.chars.get(i) {
            Some(&c) if self.is_ident_start(c) || c == ':' => Ok(()),
            _ => Err(format!(
                "Missing name in \"{} sub\" at - line {}.",
                decl, self.line
            )),
        }
    }
}

#[cold]
#[inline(never)]
fn has_unclosed_var_bracket_subscript(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if matches!(chars[i], '$' | '@') && i + 2 < chars.len() {
            let mut j = i + 1;
            if chars[j].is_ascii_alphabetic() || chars[j] == '_' {
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                if chars.get(j) == Some(&'[')
                    && !matches!(chars.get(j + 1), Some('^' | ':' | '['))
                {
                    let mut k = j + 1;
                    let mut depth = 1usize;
                    while k < chars.len() && depth > 0 {
                        if chars[k] == '\\' {
                            k += 2;
                            continue;
                        }
                        if chars[k] == '[' {
                            depth += 1;
                        } else if chars[k] == ']' {
                            depth -= 1;
                        }
                        k += 1;
                    }
                    if depth > 0 {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReCodeBlockKind {
    Eval,     // (?{ ... })
    Post,     // (??{ ... })
    CondEval, // (?(?{ ... })yes|no)
    CondPost, // (?(??{ ... })yes|no)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReCodeBlockSpan {
    /// Start byte offset in `pattern` to replace with the sentinel placeholder.
    pub start: usize,
    /// Exclusive end byte offset in `pattern` (byte right after closing `)`).
    pub end: usize,
    /// Byte offset inside `{ ... }` (exclusive of outer `{`).
    pub code_start: usize,
    /// Exclusive byte offset of closing `}`.
    pub code_end: usize,
    pub kind: ReCodeBlockKind,
    /// Number of `\n` bytes before `code_start`.
    pub line_offset: u32,
}

#[cold]
fn re_code_paired_close(open: u8) -> Option<u8> {
    match open {
        b'(' => Some(b')'),
        b'[' => Some(b']'),
        b'{' => Some(b'}'),
        b'<' => Some(b'>'),
        _ => None,
    }
}

#[cold]
fn re_code_scan_delimited(bytes: &[u8], start: usize, open: u8) -> Option<usize> {
    let (close, paired) = match re_code_paired_close(open) {
        Some(c) => (c, true),
        None => (open, false),
    };
    let mut i = start;
    let mut depth = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if paired && b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

#[cold]
fn re_code_is_quotelike_kw(bytes: &[u8], i: usize, brace_pos: usize) -> Option<(usize, bool)> {
    if i > brace_pos {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric()
            || prev == b'_'
            || matches!(prev, b'$' | b'@' | b'%' | b'*' | b'&')
        {
            return None;
        }
        if i >= brace_pos + 2
            && ((bytes[i - 2] == b'-' && prev == b'>') || (bytes[i - 2] == b':' && prev == b':'))
        {
            return None;
        }
    }
    let rest = &bytes[i..];
    let (len, two_part) = if rest.starts_with(b"qq")
        || rest.starts_with(b"qx")
        || rest.starts_with(b"qw")
        || rest.starts_with(b"qr")
    {
        (2, false)
    } else if rest.starts_with(b"tr") {
        (2, true)
    } else if matches!(rest[0], b'q' | b'm') {
        (1, false)
    } else if matches!(rest[0], b's' | b'y') {
        (1, true)
    } else {
        return None;
    };
    let end = i + len;
    if end >= bytes.len() {
        return None;
    }
    let after = bytes[end];
    if after.is_ascii_alphanumeric() || after == b'_' {
        return None;
    }
    Some((end, two_part))
}

#[cold]
fn re_code_match_quotelike(bytes: &[u8], kw_start: usize, brace_pos: usize) -> Option<usize> {
    let (kw_end, two_part) = re_code_is_quotelike_kw(bytes, kw_start, brace_pos)?;
    let mut p = kw_end;
    let mut skipped_ws = false;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        skipped_ws = true;
        p += 1;
    }
    let d1 = *bytes.get(p)?;
    if d1.is_ascii_alphanumeric()
        || d1 == b'_'
        || d1 == b'\\'
        || (d1 == b'=' && bytes.get(p + 1) == Some(&b'>'))
        || (d1 == b':' && bytes.get(p + 1) == Some(&b':'))
        || (skipped_ws && matches!(d1, b',' | b';' | b')' | b']' | b'}' | b':'))
    {
        return None;
    }
    let p1_paired = re_code_paired_close(d1).is_some();
    let after_p1 = re_code_scan_delimited(bytes, p + 1, d1)?;
    if !two_part {
        return Some(after_p1);
    }
    if p1_paired {
        let mut q = after_p1;
        while q < bytes.len() {
            if bytes[q].is_ascii_whitespace() {
                q += 1;
            } else if bytes[q] == b'#' {
                while q < bytes.len() && bytes[q] != b'\n' {
                    q += 1;
                }
            } else {
                break;
            }
        }
        let d2 = *bytes.get(q)?;
        re_code_scan_delimited(bytes, q + 1, d2)
    } else {
        // Non-paired 2-part operator (e.g. s#a#b#, tr/a/b/, y|a|b|)
        let mut q = after_p1;
        while q < bytes.len() {
            let b = bytes[q];
            if b == b'\\' {
                q = (q + 2).min(bytes.len());
                continue;
            }
            if b == d1 {
                return Some(q + 1);
            }
            q += 1;
        }
        None
    }
}

#[cold]
fn re_code_is_bare_regex_start(bytes: &[u8], i: usize, brace_pos: usize) -> bool {
    let mut k = i;
    while k > brace_pos + 1 && bytes[k - 1].is_ascii_whitespace() {
        k -= 1;
    }
    if k <= brace_pos + 1 {
        return true;
    }
    let prev = bytes[k - 1];
    if matches!(
        prev,
        b'(' | b',' | b';' | b'{' | b'=' | b'~' | b'!' | b'?' | b':' | b'&' | b'|' | b'^'
    ) {
        return true;
    }
    if prev.is_ascii_alphanumeric() || prev == b'_' {
        let w_end = k;
        while k > brace_pos + 1 && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_') {
            k -= 1;
        }
        matches!(
            &bytes[k..w_end],
            b"if" | b"unless"
                | b"while"
                | b"until"
                | b"and"
                | b"or"
                | b"not"
                | b"return"
                | b"print"
                | b"say"
                | b"die"
                | b"warn"
                | b"split"
                | b"grep"
                | b"map"
        )
    } else {
        false
    }
}

#[cold]
fn re_code_scan_bare_regex(bytes: &[u8], slash_pos: usize) -> Option<usize> {
    let mut i = slash_pos + 1;
    let mut in_class = false;
    let mut class_start = false;
    let mut class_neg = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            if in_class {
                class_start = false;
                class_neg = false;
            }
            continue;
        }
        if in_class {
            if b == b'^' && class_start {
                class_start = false;
                class_neg = true;
            } else if b == b']' && !(class_start || class_neg) {
                in_class = false;
            } else {
                class_start = false;
                class_neg = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = true;
            class_neg = false;
        } else if b == b'/' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Scans a balanced `{ ... }` Perl code block starting at `brace_pos`.
/// Returns `Some(close_brace)` when a matching `}` is found, respecting
/// comments, strings, bare regexes, and quote-like operators.
#[cold]
#[inline(never)]
fn scan_re_balanced_brace(bytes: &[u8], brace_pos: usize) -> Option<usize> {
    let mut i = brace_pos + 1;
    let mut depth = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            // In Perl code, `\` is the reference operator (e.g. `\"a"`, `\'a'`, `\}`),
            // not a general character escape. Only keep `\\` paired so `\\"` starts a string.
            i += if bytes.get(i + 1) == Some(&b'\\') { 2 } else { 1 };
            continue;
        }
        if b == b'#' && (i == brace_pos + 1 || bytes[i - 1] != b'$') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') && (i == brace_pos + 1 || bytes[i - 1] != b'$') {
            // Package separator `$main'x` is not a single-quoted string
            if b == b'\''
                && i > brace_pos + 1
                && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
                && bytes
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                let mut k = i;
                while k > brace_pos + 1
                    && (bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_')
                {
                    k -= 1;
                }
                if k > brace_pos + 1 && matches!(bytes[k - 1], b'$' | b'@' | b'%' | b'*' | b'&') {
                    i += 1;
                    continue;
                }
            }
            if let Some(end) = re_code_scan_delimited(bytes, i + 1, b) {
                i = end;
                continue;
            }
            break;
        }
        if b == b'/' && re_code_is_bare_regex_start(bytes, i, brace_pos) {
            if let Some(end) = re_code_scan_bare_regex(bytes, i) {
                i = end;
                continue;
            }
        }
        if b.is_ascii_alphabetic() {
            if let Some(end) = re_code_match_quotelike(bytes, i, brace_pos) {
                i = end;
                continue;
            }
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Scans a balanced `(?{ ... })` or `(??{ ... })` Perl code block starting at the
/// opening `{` byte offset `brace_pos`. Returns `Ok((close_brace, close_paren))`
/// where `close_paren == close_brace + 1` and `bytes[close_paren] == b')'`.
#[cold]
#[inline(never)]
fn replace_heredoc_displays_cold(s: &str, displays: &[(usize, String)]) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find("\x00HEREDOC:") {
        out.push_str(&rest[..p]);
        let after = &rest[p + 9..];
        let dlen = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if dlen > 0 {
            if let Ok(idx) = after[..dlen].parse::<usize>() {
                if let Some((_, disp)) = displays.iter().find(|(id, _)| *id == idx) {
                    out.push_str(disp);
                    rest = &after[dlen..];
                    continue;
                }
            }
        }
        out.push_str("\x00HEREDOC:");
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cold]
#[inline(never)]
pub fn check_unclosed_dollar_brace_cold(raw: &str, line: u32) -> Result<(), String> {
    if !raw.contains("${") {
        return Ok(());
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if let Some(&nb) = bytes.get(i + 1) {
                i += if nb.is_ascii() { 2 } else { 1 };
                continue;
            }
            break;
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
            let mut k = i + 2;
            if k < bytes.len()
                && (bytes[k].is_ascii_alphanumeric()
                    || bytes[k] == b'_'
                    || bytes[k] == b':'
                    || bytes[k] == b'\''
                    || bytes[k] == b'^')
            {
                let is_caret = bytes[k] == b'^';
                k += 1;
                while k < bytes.len()
                    && (bytes[k].is_ascii_alphanumeric()
                        || bytes[k] == b'_'
                        || (!is_caret && (bytes[k] == b':' || bytes[k] == b'\'')))
                {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'}') {
                    i = k + 1;
                    continue;
                }
            }
            if let Some(close) = scan_re_balanced_brace(bytes, i + 1) {
                i = close + 1;
                continue;
            }
            return Err(format!(
                "Missing right curly or square bracket at - line {}, within pattern\nsyntax error at - line {}, at EOF\nExecution of - aborted due to compilation errors.",
                line, line
            ));
        }
        i += 1;
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub fn scan_re_code_block_brace(
    bytes: &[u8],
    brace_pos: usize,
    outer_line: u32,
    is_postponed: bool,
) -> Result<(usize, usize), String> {
    if let Some(close_brace) = scan_re_balanced_brace(bytes, brace_pos) {
        if bytes.get(close_brace + 1) == Some(&b')') {
            return Ok((close_brace, close_brace + 1));
        }
        return Err(format!(
            "Sequence ({}{{...}}) not terminated with ')' at - line {}.",
            if is_postponed { "??" } else { "?" },
            outer_line
        ));
    }
    Err(format!(
        "Missing right curly or square bracket at - line {}, within pattern\nExecution of - aborted due to compilation errors.",
        outer_line
    ))
}

#[cold]
fn re_skip_char_class(bytes: &[u8], open_bracket: usize, line_offset: &mut u32) -> usize {
    let mut i = open_bracket + 1;
    let mut at_start = true;
    let mut after_caret = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            *line_offset = line_offset.saturating_add(1);
        }
        if b == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                *line_offset = line_offset.saturating_add(1);
            }
            i = (i + 2).min(bytes.len());
            at_start = false;
            after_caret = false;
            continue;
        }
        if b == b'[' && bytes.get(i + 1).is_some_and(|c| matches!(c, b':' | b'=' | b'.')) {
            let kind = bytes[i + 1];
            let mut j = i + 2;
            let mut found_posix_close = false;
            while j < bytes.len() {
                let pc = bytes[j];
                if pc == b'\n' {
                    break;
                }
                if pc == b'\\' {
                    j += 2;
                    continue;
                }
                if pc == kind && bytes.get(j + 1) == Some(&b']') {
                    found_posix_close = true;
                    break;
                }
                j += 1;
            }
            if found_posix_close {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == kind && bytes.get(i + 1) == Some(&b']') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                at_start = false;
                after_caret = false;
                continue;
            }
        }
        if b == b'^' && at_start {
            at_start = false;
            after_caret = true;
        } else if b == b']' && !(at_start || after_caret) {
            return i + 1;
        } else {
            at_start = false;
            after_caret = false;
        }
        i += 1;
    }
    i
}

#[cold]
fn re_parse_inline_x(bytes: &[u8], after_q: usize, cur_x: bool) -> Option<(bool, bool, usize)> {
    let mut i = after_q;
    let mut new_x = cur_x;
    let mut neg = false;
    let mut saw_any = false;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'x' => {
                new_x = !neg;
                saw_any = true;
            }
            b'-' => {
                neg = true;
                saw_any = true;
            }
            b'^' => {
                new_x = false;
                neg = false;
                saw_any = true;
            }
            b'i' | b'm' | b's' | b'p' | b'a' | b'd' | b'l' | b'u' | b'n' => {
                saw_any = true;
            }
            b':' => return if saw_any { Some((new_x, true, i + 1)) } else { None },
            b')' => return if saw_any { Some((new_x, false, i + 1)) } else { None },
            _ => return None,
        }
        i += 1;
    }
    None
}

/// Finds all compile-time literal `(?{...})`, `(??{...})`, `(?(?{...})...)`, and
/// `(?(??{...})...)` blocks inside `pattern`, respecting character classes `[...]`,
/// comments `(?#...)`, `/x` whitespace/comments (including inline `(?x)` / `(?-x:...)`),
/// `\Q...\E` (when `interpolate`), backslash escapes, and balanced Perl code blocks.
#[cold]
#[inline(never)]
pub fn find_re_code_blocks(
    pattern: &str,
    flags: &str,
    interpolate: bool,
    base_line: u32,
) -> Result<Vec<ReCodeBlockSpan>, String> {
    let bytes = pattern.as_bytes();
    let mut spans = Vec::new();
    let mut is_x = flags.contains('x');
    let mut x_stack: Vec<bool> = Vec::new();
    let mut line_offset = 0u32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line_offset = line_offset.saturating_add(1);
            i += 1;
            continue;
        }
        if b == b'\\' {
            if interpolate && matches!(bytes.get(i + 1), Some(b'Q' | b'U' | b'L' | b'F')) {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        line_offset = line_offset.saturating_add(1);
                    }
                    if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if interpolate && matches!(bytes.get(i + 1), Some(b'u' | b'l')) {
                i += 2;
                if bytes.get(i) == Some(&b'(')
                    && bytes.get(i + 1) == Some(&b'?')
                    && (bytes.get(i + 2) == Some(&b'{')
                        || (bytes.get(i + 2) == Some(&b'?') && bytes.get(i + 3) == Some(&b'{')))
                {
                    x_stack.push(is_x);
                    i += 1;
                }
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\n') {
                line_offset = line_offset.saturating_add(1);
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if is_x && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'[' {
            i = re_skip_char_class(bytes, i, &mut line_offset);
            continue;
        }
        if interpolate && matches!(b, b'$' | b'@') && bytes.get(i + 1) == Some(&b'{') {
            if let Some(close_brace) = scan_re_balanced_brace(bytes, i + 1) {
                let nl_in_interp = bytes[i + 1..=close_brace]
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count() as u32;
                line_offset = line_offset.saturating_add(nl_in_interp);
                i = close_brace + 1;
                continue;
            }
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                if bytes.get(i + 2) == Some(&b'#') {
                    i += 3;
                    while i < bytes.len() {
                        if bytes[i] == b'\n' {
                            line_offset = line_offset.saturating_add(1);
                        }
                        if bytes[i] == b')' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'(') && bytes.get(i + 3) == Some(&b'?') {
                    let (cond_brace, kind, is_post) = if bytes.get(i + 4) == Some(&b'{') {
                        (Some(i + 4), ReCodeBlockKind::CondEval, false)
                    } else if bytes.get(i + 4) == Some(&b'?') && bytes.get(i + 5) == Some(&b'{') {
                        (Some(i + 5), ReCodeBlockKind::CondPost, true)
                    } else {
                        (None, ReCodeBlockKind::CondEval, false)
                    };
                    if let Some(brace_pos) = cond_brace {
                        let outer_line = base_line.saturating_add(line_offset);
                        let (close_brace, close_paren) =
                            scan_re_code_block_brace(bytes, brace_pos, outer_line, is_post)?;
                        let nl_in_code = bytes[brace_pos + 1..close_brace]
                            .iter()
                            .filter(|&&c| c == b'\n')
                            .count() as u32;
                        spans.push(ReCodeBlockSpan {
                            start: i + 2,
                            end: close_paren + 1,
                            code_start: brace_pos + 1,
                            code_end: close_brace,
                            kind,
                            line_offset,
                        });
                        line_offset = line_offset.saturating_add(nl_in_code);
                        x_stack.push(is_x);
                        i = close_paren + 1;
                        continue;
                    }
                }
                if bytes.get(i + 2) == Some(&b'{') {
                    let outer_line = base_line.saturating_add(line_offset);
                    let (close_brace, close_paren) =
                        scan_re_code_block_brace(bytes, i + 2, outer_line, false)?;
                    let nl_in_code = bytes[i + 3..close_brace]
                        .iter()
                        .filter(|&&c| c == b'\n')
                        .count() as u32;
                    spans.push(ReCodeBlockSpan {
                        start: i,
                        end: close_paren + 1,
                        code_start: i + 3,
                        code_end: close_brace,
                        kind: ReCodeBlockKind::Eval,
                        line_offset,
                    });
                    line_offset = line_offset.saturating_add(nl_in_code);
                    i = close_paren + 1;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'?') && bytes.get(i + 3) == Some(&b'{') {
                    let outer_line = base_line.saturating_add(line_offset);
                    let (close_brace, close_paren) =
                        scan_re_code_block_brace(bytes, i + 3, outer_line, true)?;
                    let nl_in_code = bytes[i + 4..close_brace]
                        .iter()
                        .filter(|&&c| c == b'\n')
                        .count() as u32;
                    spans.push(ReCodeBlockSpan {
                        start: i,
                        end: close_paren + 1,
                        code_start: i + 4,
                        code_end: close_brace,
                        kind: ReCodeBlockKind::Post,
                        line_offset,
                    });
                    line_offset = line_offset.saturating_add(nl_in_code);
                    i = close_paren + 1;
                    continue;
                }
                if let Some((new_x, scoped, next_pos)) = re_parse_inline_x(bytes, i + 2, is_x) {
                    if scoped {
                        x_stack.push(is_x);
                    }
                    is_x = new_x;
                    i = next_pos;
                    continue;
                }
            }
            x_stack.push(is_x);
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some(prev_x) = x_stack.pop() {
                is_x = prev_x;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    Ok(spans)
}

#[cold]
#[inline(never)]
fn scrub_re_code_blocks_for_syntax(pattern: &str) -> String {
    let Ok(spans) = find_re_code_blocks(pattern, "", false, 1) else {
        return pattern.to_owned();
    };
    if spans.is_empty() {
        return pattern.to_owned();
    }
    let mut out = String::with_capacity(pattern.len());
    let mut cursor = 0usize;
    for sp in spans {
        out.push_str(&pattern[cursor..sp.start]);
        out.push_str("(?{})");
        cursor = sp.end;
    }
    out.push_str(&pattern[cursor..]);
    out
}

#[cold]
#[inline(never)]
fn pattern_has_const_segment_cold(pattern: &str, interpolate: bool) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !interpolate {
        return true;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'$' && bytes[i] != b'@' {
            return true;
        }
        i += 1;
        if i >= bytes.len() {
            return true;
        }
        if bytes[i] == b'{' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'}' {
                if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b':') {
                    return true;
                }
                i += 1;
            }
            if i == start || i >= bytes.len() {
                return true;
            }
            i += 1;
        } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b':')
            {
                i += 1;
            }
        } else {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod re_code_block_tests {
    use super::*;

    #[test]
    fn scans_balanced_blocks_quotes_comments_and_quotelikes() {
        let cases = [
            r#"(?{ "{" })"#,
            r#"(?{ '}' })"#,
            r#"(?{ `echo }` })"#,
            "(?{ # } comment\n1 })",
            r#"(?{ my $x = { a => 1 }; $x })"#,
            r#"(?{ q{a{b}c} })"#,
            r#"(?{ qq{ \{ \} } })"#,
            r#"(?{ qx{echo hi} })"#,
            r#"(?{ qw{a b c} })"#,
            r#"(?{ m{x} })"#,
            r#"(?{ qr{y} })"#,
            r#"(?{ s{a}{b} })"#,
            r#"(?{ tr{a}{b} })"#,
            r#"(?{ y{a}{b} })"#,
            r#"(?{ print q#}# })"#,
            r#"(?{ my $s = "a"; $s =~ s#}#x# })"#,
            r#"(?{ my $x = $' . $" . $`; 1 })"#,
            r#"(?{ my %h = (q => 1, m => 2, s => 3, y => 4) })"#,
            r#"(?{ $main'x = 1 })"#,
            r#"(?{ my $r = /}/; 1 })"#,
            r#"(?{ my $s = "a\"b"; 1 })"#,
            r#"(?{ *a = \"a" })"#,
            r#"(?{ *a = \'a' })"#,
            r#"(?{ *a = \\"a" })"#,
            r#"(?{ my $x = \`cmd` })"#,
        ];
        for pat in cases {
            let spans = find_re_code_blocks(pat, "", true, 1)
                .unwrap_or_else(|e| panic!("failed on {pat}: {e}"));
            assert_eq!(spans.len(), 1, "expected 1 span for {pat}, got {spans:?}");
            assert_eq!(spans[0].start, 0, "start mismatch for {pat}");
            assert_eq!(spans[0].end, pat.len(), "end mismatch for {pat}");
            assert_eq!(spans[0].kind, ReCodeBlockKind::Eval);
        }
    }

    #[test]
    fn skips_char_classes_comments_escapes_quotemeta_and_x_comments() {
        let skipped = [
            (r"[(?{]", "", true),
            (r"[]?(?{]", "", true),
            (r"[^](?{]", "", true),
            (r"[[:alpha:](?{]", "", true),
            (r"a(?# (?{ )b", "", true),
            ("a # (?{\nb", "x", true),
            ("a(?x) # (?{\nb", "", true),
            (r"\(?{1}\)", "", true),
            (r"\Q(?{1})\E", "", true),
            (r"^\Q(?{\E1\}\)$", "", true),
            (r#"^\U(??{"$a\Ea"})$"#, "", true),
            (r#"^\L(??{"$B\Ea"})$"#, "", true),
            (r#"^\F(??{"$B\Ea"})$"#, "", true),
            (r#"^\u(??{"$a"})$"#, "", true),
            (r#"^\l(??{"$B"})$"#, "", true),
            (r"^\u(?{1})$", "", true),
        ];
        for (pat, flags, interp) in skipped {
            let spans = find_re_code_blocks(pat, flags, interp, 1)
                .unwrap_or_else(|e| panic!("unexpected err on {pat}: {e}"));
            assert!(spans.is_empty(), "expected no spans for {pat}, got {spans:?}");
        }
        // Under m'\Q(?{1})\E' (no interpolation), (?{1}) is NOT suppressed by \Q
        let spans = find_re_code_blocks(r"\Q(?{1})\E", "", false, 1).expect("find_re_code_blocks");
        assert_eq!(spans.len(), 1);
        // After \E, a subsequent literal code block IS found
        let spans_after = find_re_code_blocks(r"^\Q(?{\E(?{2})$", "", true, 1).expect("find_re_code_blocks");
        assert_eq!(spans_after.len(), 1);
        assert_eq!(&r"^\Q(?{\E(?{2})$"[spans_after[0].start..spans_after[0].end], "(?{2})");
        // After \u followed by a literal char, a subsequent (?{1}) IS found
        let spans_u = find_re_code_blocks(r"^\ua(?{1})$", "", true, 1).expect("find_re_code_blocks");
        assert_eq!(spans_u.len(), 1);
    }

    #[test]
    fn finds_postponed_and_conditional_blocks_with_line_offsets() {
        let pat = "a\n(?(?{ $x > 0 })b(??{ 'c' })|d(?{ 1 }))\n(?(??{ 'e' })f|g)";
        let spans = find_re_code_blocks(pat, "", true, 10).expect("find_re_code_blocks");
        assert_eq!(spans.len(), 4);
        assert_eq!(spans[0].kind, ReCodeBlockKind::CondEval);
        assert_eq!(&pat[spans[0].start..spans[0].end], "(?{ $x > 0 })");
        assert_eq!(spans[0].line_offset, 1);
        assert_eq!(spans[1].kind, ReCodeBlockKind::Post);
        assert_eq!(&pat[spans[1].start..spans[1].end], "(??{ 'c' })");
        assert_eq!(spans[2].kind, ReCodeBlockKind::Eval);
        assert_eq!(&pat[spans[2].start..spans[2].end], "(?{ 1 })");
        assert_eq!(spans[3].kind, ReCodeBlockKind::CondPost);
        assert_eq!(&pat[spans[3].start..spans[3].end], "(??{ 'e' })");
        assert_eq!(spans[3].line_offset, 2);
    }

    #[test]
    fn rejects_unterminated_code_block() {
        let err1 = find_re_code_blocks("(?{ 1 }", "", true, 1).unwrap_err();
        assert!(err1.contains("Sequence (?{...}) not terminated with ')'"), "got {err1}");
        let err2 = find_re_code_blocks("(??{ 1 }", "", true, 1).unwrap_err();
        assert!(err2.contains("Sequence (??{...}) not terminated with ')'"), "got {err2}");
        let err3 = find_re_code_blocks("a(?{f()+", "", true, 1).unwrap_err();
        assert!(err3.contains("Missing right curly or square bracket"), "got {err3}");
        let err4 = find_re_code_blocks("a(?{{1}+", "", true, 1).unwrap_err();
        assert!(err4.contains("Missing right curly or square bracket"), "got {err4}");
    }

    #[test]
    fn skips_interp_blocks_in_find_re_code_blocks() {
        let skipped = [
            r#"b${\do { package baz; qr|(?{ $::pack = __PACKAGE__ })a| }}"#,
            r#"b${\do { use re "/i"; qr|(?{ $::re = qr-- })a| }}"#,
            r#"${\'(?{ $::pack = __PACKAGE__ })a'}"#,
            r#"@{[ qr/(?{ 1 })a/ ]}"#,
            r#"${\do { my $x = '}'; qr|(?{ 2 })a| }}"#,
        ];
        for pat in skipped {
            let spans = find_re_code_blocks(pat, "", true, 1)
                .unwrap_or_else(|e| panic!("unexpected err on {pat}: {e}"));
            assert!(spans.is_empty(), "expected no spans for {pat}, got {spans:?}");
        }
        // After an interpolated block, a subsequent literal code block IS found with right line offset
        let pat = "b${\ndo { package baz; qr|(?{ 1 })a| }\n}(?{ 2 })";
        let spans = find_re_code_blocks(pat, "", true, 10).expect("find_re_code_blocks");
        assert_eq!(spans.len(), 1, "got {spans:?}");
        assert_eq!(&pat[spans[0].start..spans[0].end], "(?{ 2 })");
        assert_eq!(spans[0].line_offset, 2);
        // With interpolate == false (e.g. m'...'), ${...} does NOT suppress a literal (?{...})
        let pat_no_interp = r#"${\do { qr|(?{ 1 })a| }}"#;
        let spans_no_interp = find_re_code_blocks(pat_no_interp, "", false, 1).expect("find_re_code_blocks");
        assert_eq!(spans_no_interp.len(), 1, "got {spans_no_interp:?}");
    }

    #[test]
    fn lexer_handles_char_class_comment_quotelike_and_malformed() {
        let ok = [
            r#""A" =~ /(?{"{"})/"#,
            r#""a" =~ /[(?{]/"#,
            r#""a" =~ /a(?# (?{ )/"#,
            "\"a\" =~ /a # (?{\n/x",
            r#""a" =~ m{(?{ my $x = q{a}; 1 })}"#,
            r#""a" =~ /(?{ print q#}# })/"#,
            r#""hello" =~ /(?{*a = \"a"})./"#,
            r#""a:[b]:" =~ m'([[:]+)'"#,
            r#""a=[b]=" =~ m'([[=]+)'"#,
            r#""a.[b]." =~ m'([[.]+)'"#,
            r#""abc" =~ m'[a[:]b[:c]'"#,
            r#""x" =~ m'[a[:xyz:'"#,
            r#"'Ia' =~ /^\U(??{"$a\Ea"})$/"#,
            r#"'ja' =~ /^\L(??{"$B\Ea"})$/"#,
            r#"'(?{1})' =~ /^\Q(?{\E1\}\)$/"#,
            "/(?{<<\"\"})/\n0\n",
            "/(?{ $x = <<EOF })a/\nhello\nEOF\n",
        ];
        for src in ok {
            Lexer::new(src)
                .tokenize_all_with_warnings()
                .unwrap_or_else(|e| panic!("lexer failed on {src}: {e}"));
        }
        let err_hd = Lexer::new("/(?{<<\"\"})/")
            .tokenize_all_with_warnings()
            .unwrap_err();
        assert!(
            err_hd.contains("Can't find string terminator \"\" anywhere before EOF"),
            "got {err_hd}"
        );
        // Inside \U...\E, $a must be interpolated rather than skipped as a code block
        let parts = tokenize_interp_impl(r#"^\U(??{"$a\Ea"})$"#, true);
        assert!(
            parts.iter().any(|p| matches!(p, RawInterpPart::VarScalar(v) if v == "a")),
            "expected $a to be interpolated inside \\U...\\E, got {parts:?}"
        );
        // Outside \U...\E, variables inside (?{...}) remain verbatim
        let parts_code = tokenize_interp_impl(r#"^(?{ $a })$"#, true);
        assert!(
            !parts_code.iter().any(|p| matches!(p, RawInterpPart::VarScalar(_))),
            "expected (?{{ $a }}) to stay verbatim, got {parts_code:?}"
        );
        let err = Lexer::new(r#""a" =~ /(?{ 1 }/"#)
            .tokenize_all_with_warnings()
            .unwrap_err();
        assert!(err.contains("Sequence (?{...}) not terminated with ')'"), "got {err}");
        let err_cmt1 = Lexer::new(r#"m'x(?#'"#)
            .tokenize_all_with_warnings()
            .unwrap_err();
        assert!(err_cmt1.contains("Sequence (?#... not terminated"), "got {err_cmt1}");
        let err_cmt2 = Lexer::new(r#"m':x(?#:'"#)
            .tokenize_all_with_warnings()
            .unwrap_err();
        assert!(err_cmt2.contains("Sequence (?#... not terminated"), "got {err_cmt2}");
    }

    #[test]
    fn interpolates_hash_and_deref_slices_in_strings_only() {
        assert_eq!(
            tokenize_interp_str("@a{a,b}"),
            vec![RawInterpPart::ExprCode("@a{a,b}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@$href{a,b}"),
            vec![RawInterpPart::ExprCode("@$href{a,b}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@{$href}{a,b}"),
            vec![RawInterpPart::ExprCode("@{$href}{a,b}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@{a{a,b}}"),
            vec![RawInterpPart::ExprCode("@{a{a,b}}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str(r#"@a{"}"}"#),
            vec![RawInterpPart::ExprCode(r#"@a{"}"}"#.to_owned())]
        );
        assert_eq!(
            tokenize_interp_str(r#"<@a{$output .= ("$&"),/[$&]/g}>"#),
            vec![
                RawInterpPart::Lit("<".to_owned()),
                RawInterpPart::ExprCode(r#"@a{$output .= ("$&"),/[$&]/g}"#.to_owned()),
                RawInterpPart::Lit(">".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str("@a{a,b}tail"),
            vec![
                RawInterpPart::ExprCode("@a{a,b}".to_owned()),
                RawInterpPart::Lit("tail".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str("@a{()}"),
            vec![RawInterpPart::ExprCode("@a{()}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@main::a{a,b}"),
            vec![RawInterpPart::ExprCode("@main::a{a,b}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("é@a{a,b}ü"),
            vec![
                RawInterpPart::Lit("é".to_owned()),
                RawInterpPart::ExprCode("@a{a,b}".to_owned()),
                RawInterpPart::Lit("ü".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str("@{$aref}[0,1]"),
            vec![RawInterpPart::ExprCode("@{$aref}[0,1]".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@$aref[0,1]"),
            vec![RawInterpPart::ExprCode("@$aref[0,1]".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("@{a}[0]"),
            vec![
                RawInterpPart::ExprCode("@{a}".to_owned()),
                RawInterpPart::Lit("[0]".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str("@{h}{a,b}"),
            vec![
                RawInterpPart::ExprCode("@{h}".to_owned()),
                RawInterpPart::Lit("{a,b}".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_regex("@a{1,2}"),
            vec![
                RawInterpPart::VarArray("a".to_owned()),
                RawInterpPart::Lit("{1,2}".to_owned()),
            ]
        );
    }

    #[test]
    fn dollar_brace_interp_respects_quoted_unbalanced_braces() {
        assert_eq!(
            tokenize_interp_regex(r#"^a${\'(??{"{"})'}$"#),
            vec![
                RawInterpPart::Lit("^a".to_owned()),
                RawInterpPart::ExprCode(r#"${\'(??{"{"})'}"#.to_owned()),
                RawInterpPart::Lit("$".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str(r#"x${\'(??{"a{"})'}y"#),
            vec![
                RawInterpPart::Lit("x".to_owned()),
                RawInterpPart::ExprCode(r#"${\'(??{"a{"})'}"#.to_owned()),
                RawInterpPart::Lit("y".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_regex(r#"${foo}"#),
            vec![RawInterpPart::VarScalar("foo".to_owned())]
        );
        // Single-letter/two-letter quote-like names inside `${...}` are variable names,
        // not `q}` / `m}` / `s}` / `qq}` quote operators (pat_re_eval #297..#384).
        assert_eq!(
            tokenize_interp_str(r#"${q}A${m}B${s}C${qq}D"#),
            vec![
                RawInterpPart::VarScalar("q".to_owned()),
                RawInterpPart::Lit("A".to_owned()),
                RawInterpPart::VarScalar("m".to_owned()),
                RawInterpPart::Lit("B".to_owned()),
                RawInterpPart::VarScalar("s".to_owned()),
                RawInterpPart::Lit("C".to_owned()),
                RawInterpPart::VarScalar("qq".to_owned()),
                RawInterpPart::Lit("D".to_owned()),
            ]
        );
        assert_eq!(
            tokenize_interp_str(r#"${^X}"#),
            vec![RawInterpPart::VarScalar("^X".to_owned())]
        );
    }

    #[test]
    fn validate_interp_charname_rejects_double_space_and_nbsp() {
        let e1 = check_interp_str_syntax(r"\N{TOO  MANY SPACES}", 1, false, false).unwrap_err();
        assert!(
            e1.contains("charnames alias definitions may not contain a sequence of multiple spaces"),
            "got: {e1}"
        );
        let e2 = check_interp_str_syntax("\\N{NBSP\u{00A0}SEPARATED\u{00A0}SPACE}", 1, false, false)
            .unwrap_err();
        assert!(e2.contains(r"Invalid character in \N{...}"), "got: {e2}");
        let e3 = check_interp_str_syntax("\\N{NBSP\u{00A0}SEPARATED\u{00A0}SPACE}", 1, true, false)
            .unwrap_err();
        assert!(e3.contains(r"Invalid character in \N{...}"), "got: {e3}");
        let e4 = check_interp_str_syntax("\\N{abc\u{00C0}\u{00A0}}", 1, true, false).unwrap_err();
        assert!(e4.contains("Malformed UTF-8 character (fatal)"), "got: {e4}");
        assert!(check_interp_str_syntax("\\N{GAR\u{00C7}ON}", 1, true, false).is_ok());
        assert!(check_interp_str_syntax(r"\N{LATIN SMALL LETTER A}", 1, false, false).is_ok());
        assert!(check_interp_str_syntax(r"\N{U+0041}", 1, false, false).is_ok());
        assert!(check_interp_str_syntax(r"\N{}", 1, false, false).is_ok());
    }

    #[test]
    fn interp_array_last_idx_braced_and_nested_re_begin_regex() {
        assert_eq!(
            tokenize_interp_str("$#{^CAPTURE}"),
            vec![RawInterpPart::ExprCode("$#{^CAPTURE}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("$#{arr}"),
            vec![RawInterpPart::ExprCode("$#{arr}".to_owned())]
        );
        assert_eq!(
            tokenize_interp_str("$#{$ref}"),
            vec![RawInterpPart::ExprCode("$#{$ref}".to_owned())]
        );
        let (toks, _) = Lexer::new(r#""ABBCA" =~ /^(.)(B)(??{ BEGIN { "X" =~ /X/ } $1 })(C)\1$/"#)
            .tokenize_all()
            .expect("nested regex in BEGIN inside (??{...}) must lex cleanly");
        assert!(toks.iter().any(|t| matches!(&t.kind, TokenKind::Regex(rx) if rx.pattern.contains(r#"BEGIN { "X" =~ /X/ }"#))));
    }

    #[test]
    fn ctrl_d_and_ctrl_z_terminate_as_eof() {
        for ch in ["\x04", "\x1a"] {
            let src = format!("{ch}garbage");
            let (toks, _) = Lexer::new(&src).tokenize_all().expect("EOF on ^D/^Z");
            assert_eq!(toks.len(), 1);
            assert_eq!(toks[0].kind, TokenKind::Eof);

            let src2 = format!("1;{ch}bad syntax");
            let (toks2, _) = Lexer::new(&src2).tokenize_all().expect("EOF mid-stream on ^D/^Z");
            assert_eq!(toks2.len(), 3);
            assert_eq!(toks2[2].kind, TokenKind::Eof);

            // ^D/^Z remain usable as quote-like delimiters.
            let src3 = format!("qr{ch}abc{ch}i");
            let (toks3, _) = Lexer::new(&src3).tokenize_all().expect("^D/^Z delimiter");
            assert!(matches!(&toks3[0].kind, TokenKind::Qr(rx) if rx.pattern == "abc" && rx.flags == "i"));
        }
    }

    #[test]
    fn unterminated_backslash_uniprop_wildcard_rejected_before_trailing_slash() {
        let err = Lexer::new(r"qr/\p{nv=\\\}(?0)|\337ss|\337ss//")
            .tokenize_all()
            .unwrap_err();
        assert!(
            err.contains(r#"Unicode property wildcard not terminated "nv=\\\""#),
            "got: {err}"
        );
        // Valid escaped-backslash wildcard and non-wildcard escapes must pass lexing.
        for ok_src in [
            r"qr/\p{nv=\\\\}/",
            r"qr/\p{nv=\\\\\}/",
            r"qr/\p{nv=\b5\b}/",
            r"qr/\p{foo=\\}/",
            r"qr/\Q\p{nv=\\\}\E/",
            r"qr/\p{nv=$x}/",
        ] {
            assert!(Lexer::new(ok_src).tokenize_all().is_ok(), "unexpected error for {ok_src}");
        }
    }

    #[test]
    fn lex_t_regression_guards() {
        // $^foo[$A-Z]$ must treat [$A-Z] as a char class, while [$A] stays a subscript.
        let parts_cc = tokenize_interp_regex(r"^$foo[$A-Z]$");
        assert!(matches!(&parts_cc[1], RawInterpPart::VarScalar(n) if n == "foo"));
        let parts_sub = tokenize_interp_regex(r"^$foo[$A]$");
        assert!(matches!(&parts_sub[1], RawInterpPart::ExprCode(c) if c == "$foo[$A]"));

        // ${s} must not trigger quote-like `s}` scanning; ${foo#} must error.
        assert!(check_unclosed_dollar_brace_cold(r"(?:a${s}t|a${m}f)", 1).is_ok());
        assert!(check_unclosed_dollar_brace_cold(r"${foo#}", 1).is_err());

        // Single-line qr/(?{<<END})/ preserves display syntax while expanding body for execution.
        let (toks, _) = Lexer::new("qr/(?{<<END})/;\nfoo\nEND\n")
            .tokenize_all()
            .expect("qr heredoc");
        let Some(TokenKind::Qr(rx)) = toks.first().map(|t| &t.kind) else {
            panic!("expected Qr token");
        };
        assert_eq!(rx.display_pattern.as_deref(), Some("(?{<<END})"));
        assert!(rx.pattern.contains("foo\n"), "got pattern: {:?}", rx.pattern);

        // Multiline (?{print <<END\n...\nEND\n}) collects heredoc inside code block.
        let (toks2, _) = Lexer::new("/(?{print <<END\nok 69 - here-doc in re-eval\nEND\n})/;")
            .tokenize_all()
            .expect("multiline re-eval heredoc");
        let Some(TokenKind::Regex(rx2)) = toks2.first().map(|t| &t.kind) else {
            panic!("expected Regex token");
        };
        assert!(rx2.pattern.contains("ok 69 - here-doc in re-eval"), "got: {:?}", rx2.pattern);
    }

    #[test]
    fn validates_regex_modifiers_perl534() {
        let japh_err = Lexer::new(r#""" =~ //rekcaH_lreP_rehtona_tsuJ"#)
            .tokenize_all()
            .unwrap_err();
        assert_eq!(
            japh_err,
            concat!(
                "Unknown regexp modifier \"/r\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/e\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/k\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/H\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/_\" at - line 1, at end of line\n",
                "Regexp modifiers \"/a\" and \"/l\" are mutually exclusive at - line 1, at end of line\n",
                "Unknown regexp modifier \"/r\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/e\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/P\" at - line 1, at end of line\n",
                "Unknown regexp modifier \"/_\" at - line 1, at end of line\n",
                "- has too many errors."
            )
        );

        let err_cases = [
            (r#""" =~ //_a"#, "Unknown regexp modifier \"/_\" at - line 1, at end of line"),
            (r#""" =~ //1"#, "Unknown regexp modifier \"/1\" at - line 1, at end of line"),
            (r#""" =~ //foo"#, "Unknown regexp modifier \"/f\" at - line 1, at end of line"),
            (r#""" =~ m//foo"#, "Unknown regexp modifier \"/f\" at - line 1, at end of line"),
            (r#""" =~ qr//g"#, "Unknown regexp modifier \"/g\" at - line 1, at end of line"),
            (r#""" =~ qr//c"#, "Unknown regexp modifier \"/c\" at - line 1, at end of line"),
            (r#""" =~ s///z"#, "Unknown regexp modifier \"/z\" at - line 1, at end of line"),
            (r#""" =~ tr///z"#, "Unknown regexp modifier \"/z\" at - line 1, at end of line"),
            (r#""" =~ y///z"#, "Unknown regexp modifier \"/z\" at - line 1, at end of line"),
            (r#""" =~ m?x?z"#, "Unknown regexp modifier \"/z\" at - line 1, at end of line"),
            (r#""" =~ /x/z"#, "Unknown regexp modifier \"/z\" at - line 1, at end of line"),
            (
                r#""" =~ //al"#,
                "Regexp modifiers \"/a\" and \"/l\" are mutually exclusive at - line 1, at end of line",
            ),
            (
                r#""" =~ //du"#,
                "Regexp modifiers \"/d\" and \"/u\" are mutually exclusive at - line 1, at end of line",
            ),
            (
                r#""" =~ //au"#,
                "Regexp modifiers \"/a\" and \"/u\" are mutually exclusive at - line 1, at end of line",
            ),
            (
                r#""" =~ //aaa"#,
                "Regexp modifier \"/a\" may appear a maximum of twice at - line 1, at end of line",
            ),
            (
                r#""" =~ //dd"#,
                "Regexp modifier \"/d\" may not appear twice at - line 1, at end of line",
            ),
            (
                r#""" =~ //ll"#,
                "Regexp modifier \"/l\" may not appear twice at - line 1, at end of line",
            ),
            (
                r#""" =~ //uu"#,
                "Regexp modifier \"/u\" may not appear twice at - line 1, at end of line",
            ),
        ];
        for (src, expected) in err_cases {
            let err = Lexer::new(src)
                .tokenize_all()
                .expect_err(&format!("expected error for: {src}"));
            assert_eq!(err, expected, "src={src}");
        }

        // Nine errors must not emit the "too many errors" line.
        let nine = Lexer::new(r#""" =~ //zzzzzzzzz"#).tokenize_all().unwrap_err();
        assert_eq!(nine.lines().count(), 9);
        assert!(!nine.contains("too many errors"));

        // Valid cases must keep lexing cleanly.
        let ok_cases = [
            r#""" =~ //aa"#,
            r#""" =~ m//cgimnopsxaa"#,
            r#""" =~ m?x?g"#,
            r#""" =~ m?x?c"#,
            r#""" =~ qr//imsxponaa"#,
            r#""" =~ s///cgimnoprsxeaa"#,
            r#""" =~ tr///cdsr"#,
            r#""" =~ tr///ccddssrr"#,
            r#"my $x = 1 / 2;"#,
            r#"my $a = 1; my $b = 2; $a // $b"#,
        ];
        for src in ok_cases {
            Lexer::new(src)
                .tokenize_all()
                .unwrap_or_else(|e| panic!("unexpected error for {src}: {e}"));
        }
    }
}
