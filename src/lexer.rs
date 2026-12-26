use crate::ast::CaseMode;

#[derive(Clone, Debug, PartialEq)]
pub struct RegexTok {
    pub pattern: String,
    pub interpolate: bool,
    pub flags: String,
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
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RawInterpPart {
    Lit(String),
    VarScalar(String),
    VarArray(String),
    ExprCode(String), // e.g. `$a[0]`, `$h{k}`, `$r->[0]`
    CaseMode(CaseMode),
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
    collected_heredoc_raw: Vec<(String, bool)>,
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
    utf8_mode: bool,
    utf8_from_hint_h: bool,
    begin_brace_start: Option<(usize, usize)>,
    signatures_mode: bool,
    pub warnings: Vec<(u32, String)>,
}

impl Lexer {
    pub fn new(source: &str) -> Self {
        Self::new_with_utf8(source, false)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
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
            utf8_mode,
            utf8_from_hint_h: false,
            begin_brace_start: None,
            signatures_mode: false,
            warnings: Vec::new(),
        }
    }

    #[inline]
    fn is_ident_start(&self, c: char) -> bool {
        c.is_ascii_alphabetic()
            || c == '_'
            || ((self.utf8_mode || (c as u32) > 0xFF) && is_unicode_xid_start(c))
    }

    #[inline]
    fn is_ident_cont(&self, c: char) -> bool {
        c.is_ascii_alphanumeric()
            || c == '_'
            || ((self.utf8_mode || (c as u32) > 0xFF) && is_unicode_xid_cont(c))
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
                        )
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

    pub fn tokenize_all(self) -> Result<(Vec<Token>, Option<String>), String> {
        let (toks, data, _) = self.tokenize_all_with_warnings()?;
        Ok((toks, data))
    }

    pub fn tokenize_all_with_warnings(
        mut self,
    ) -> Result<(Vec<Token>, Option<String>, Vec<(u32, String)>), String> {
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            if is_eof && !self.pending_heredocs.is_empty() {
                self.collect_heredocs()?;
            }
            self.tokens.push(tok);
            if is_eof {
                break;
            }
        }
        // Patch heredoc placeholders back into tokens (including s///e replacements and InterpStr)
        if !self.collected_heredocs.is_empty() {
            let raw_hd = &self.collected_heredoc_raw;
            let patch_str_placeholders = |s: &mut String| {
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
                            if let Some((body, interp)) = raw_hd.get(idx) {
                                let inside_dq = {
                                    let mut q_open = false;
                                    let mut esc = false;
                                    for c in out.chars() {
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
                                    out.push_str(&escape_perl_heredoc_lit(body, *interp));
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
                match &mut tok.kind {
                    TokenKind::Str(ref s) => {
                        if let Some(rest) = s.strip_prefix("\x00HEREDOC:") {
                            if let Ok(idx) = rest.parse::<usize>() {
                                if let Some(hd) = self.collected_heredocs.get(idx) {
                                    tok.kind = hd.clone();
                                }
                            }
                        }
                    }
                    TokenKind::Subst(st) => {
                        patch_str_placeholders(&mut st.replace);
                    }
                    TokenKind::InterpStr(parts) | TokenKind::Qx(parts) => {
                        for p in parts.iter_mut() {
                            match p {
                                RawInterpPart::Lit(s) | RawInterpPart::ExprCode(s) => {
                                    patch_str_placeholders(s);
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok((self.tokens, self.data_section, self.warnings))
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
                    // Skip POD directives at column 0
                    self.skip_pod_if_at_bol();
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
            if self.pos == 0 || self.chars.get(self.pos - 1) == Some(&'\n') {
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
                if at_bol {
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

    #[cold]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    #[inline(never)]
    fn collect_heredocs(&mut self) -> Result<(), String> {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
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
                self.collected_heredoc_raw.push((String::new(), false));
            }
            self.set_collected_heredoc(hd.placeholder_idx, tok_kind, body, hd.interpolate);
        }
        Ok(())
    }

    fn set_collected_heredoc(
        &mut self,
        idx: usize,
        tok_kind: TokenKind,
        body: String,
        interp: bool,
    ) {
        self.collected_heredocs[idx] = tok_kind;
        self.collected_heredoc_raw[idx] = (body, interp);
    }

    #[cold]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn next_token(&mut self) -> Result<Token, String> {
        if self.pending_semi {
            self.pending_semi = false;
            self.expect_term = true;
            self.prev_word = None;
            return Ok(Token {
                kind: TokenKind::Semi,
                line: self.line,
            });
        }
        let pos_before_ws = self.pos;
        self.skip_ws_and_comments()?;
        let had_ws = self.pos > pos_before_ws;
        let was_indirect_var = self.prev_was_indirect_var;
        self.prev_was_indirect_var = false;
        let line = self.line;
        if let Some(fname) = self.pending_line_file.take() {
            return Ok(Token {
                kind: TokenKind::LineFile(fname),
                line,
            });
        }
        // Raw version token immediately after `package NAME` (e.g. `package Foo 1.23;`, `package Baz v1.2.3{}`)
        if self.tokens.len() >= 2
            && matches!(self.tokens[self.tokens.len() - 1].kind, TokenKind::Ident(_))
            && matches!(&self.tokens[self.tokens.len() - 2].kind, TokenKind::Ident(w) if w == "package")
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

        let expect = self.expect_term;
        if let Some(punct_ident) = self.try_lex_braced_punct_var(ch) {
            return Ok(Token {
                kind: punct_ident,
                line,
            });
        }
        let kind = match ch {
            '(' => {
                self.bump();
                let is_cond = matches!(
                    self.prev_word.as_deref(),
                    Some("if" | "elsif" | "unless" | "while" | "until" | "for" | "foreach")
                );
                self.paren_is_cond.push(is_cond);
                self.last_rparen_was_cond = false;
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LParen
            }
            ')' => {
                self.bump();
                self.last_rparen_was_cond = self.paren_is_cond.pop().unwrap_or(false);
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
                let prev_tok_is_expr = matches!(
                    self.tokens.last().map(|t| &t.kind),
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
                            | TokenKind::Colon
                            | TokenKind::VarScalar(_)
                            | TokenKind::VarArray(_)
                            | TokenKind::VarHash(_)
                            | TokenKind::VarGlob(_)
                            | TokenKind::ArrayLastIdx(_)
                            | TokenKind::RBracket
                            | TokenKind::RBrace
                    )
                );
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
                        if self.check_begin_utf8_hint(start_tok) {
                            self.utf8_from_hint_h = true;
                        }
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
                if !expect && self.peek() == Some('~') {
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
                    self.lex_number()?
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
                let after_postfix_sigil = matches!(
                    self.tokens.last().map(|t| &t.kind),
                    Some(
                        TokenKind::At
                            | TokenKind::Percent
                            | TokenKind::Dollar
                            | TokenKind::Amp
                            | TokenKind::Star
                    )
                );
                let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
                let allow_unexpect_glob =
                    !expect && self.prev_allows_unexpect_sigil(had_ws, was_indirect_var);
                self.bump();
                self.prev_word = None;
                if expect || allow_unexpect_glob {
                    self.skip_nul_before_ident();
                }
                if after_postfix_sigil {
                    self.expect_term = false;
                    TokenKind::Star
                } else if self.peek() == Some('*') {
                    self.bump();
                    self.expect_term = !after_arrow;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::StarStarEq
                    } else {
                        TokenKind::StarStar
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::StarEq
                } else if (expect
                    && self
                        .peek()
                        .map(|c| {
                            self.is_ident_start(c)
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
                                )
                        })
                        .unwrap_or(false))
                    || (allow_unexpect_glob
                        && self.peek().is_some_and(|c| {
                            self.is_ident_start(c) || (c == ':' && self.peek_at(1) == Some(':'))
                        }))
                {
                    let nc = self.peek().unwrap();
                    if nc == '{' {
                        if let Some(ctrl_glob) = self.try_lex_braced_ctrl_glob() {
                            self.expect_term = false;
                            TokenKind::VarGlob(ctrl_glob)
                        } else {
                            self.expect_term = true;
                            TokenKind::Star
                        }
                    } else if nc == '$' {
                        self.expect_term = true;
                        TokenKind::Star
                    } else if self.is_ident_start(nc) || nc == ':' {
                        let name = self.read_qualified_ident();
                        self.expect_term = false;
                        TokenKind::VarGlob(name)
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
                        self.expect_term = false;
                        TokenKind::VarGlob(digits)
                    } else if nc == '^' {
                        let name = self.read_var_name('*');
                        self.expect_term = false;
                        TokenKind::VarGlob(name)
                    } else {
                        self.bump();
                        self.expect_term = false;
                        TokenKind::VarGlob(nc.to_string())
                    }
                } else {
                    self.expect_term = true;
                    TokenKind::Star
                }
            }
            '/' => {
                let indirect_regex = !expect
                    && was_indirect_var
                    && had_ws
                    && self
                        .peek_at(1)
                        .is_some_and(|c| !c.is_ascii_whitespace() && c != '/' && c != '=');
                if indirect_regex
                    || (expect
                        && !(self.peek_at(1) == Some('/')
                            && matches!(self.prev_word.as_deref(), Some("shift") | Some("pop") | Some("undef"))))
                {
                    // Bare regex literal `/pattern/flags`
                    let (pattern, flags) = self.read_regex_literal()?;
                    self.expect_term = false;
                    self.prev_word = None;
                    TokenKind::Regex(Box::new(RegexTok {
                        pattern,
                        interpolate: true,
                        flags,
                    }))
                } else {
                    self.bump();
                    self.prev_word = None;
                    if self.peek() == Some('/') {
                        self.bump();
                        self.expect_term = true;
                        if self.peek() == Some('=') {
                            self.bump();
                            TokenKind::SlashSlashEq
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
                if expect || allow_unexpect_hash {
                    self.skip_nul_before_ident();
                }
                if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::PercentEq
                } else if self.peek() == Some('{')
                    || self.peek() == Some('$')
                    || self.peek_after_ws_at(0) == Some('{')
                    || (after_arrow && matches!(self.peek(), Some('[' | '*')))
                {
                    self.expect_term = true;
                    TokenKind::Percent
                } else if (expect
                    && self
                        .peek()
                        .map(|c| {
                            self.is_ident_start(c)
                                || matches!(
                                    c,
                                    '!' | '+' | '-' | ':' | '^' | ';' | '_' | '?' | '@' | '"'
                                        | '/' | '\\' | ',' | '.' | '|' | '&' | '`' | '\'' | '<'
                                        | '>' | '~' | '[' | ']' | '}' | '#'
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
                self.skip_nul_before_ident();
                if self.peek() == Some('#') {
                    if let Some(nc) = self.peek_at(1) {
                        if nc.is_ascii_digit() {
                            return Err(format!(
                                "$# is no longer supported as of Perl 5.30 at - line {}.",
                                line
                            ));
                        }
                        if nc == '{' && self.peek_at(2) == Some('^') {
                            // `$#{^CAPTURE}` etc.
                            self.bump(); // #
                            self.bump(); // {
                            let mut name = String::new();
                            while let Some(c) = self.bump() {
                                if c == '}' {
                                    break;
                                }
                                name.push(c);
                            }
                            self.expect_term = false;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx(name),
                                line,
                            });
                        } else if nc.is_ascii_alphabetic() || nc == '_' || nc == ':' {
                            self.bump();
                            let name = self.read_qualified_ident();
                            self.expect_term = false;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx(name),
                                line,
                            });
                        } else if nc == '*'
                            && matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow))
                        {
                            self.bump(); // #
                            self.bump(); // *
                            self.expect_term = false;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx("\x00STAR".to_owned()),
                                line,
                            });
                        } else if matches!(nc, '+' | '-') {
                            self.bump(); // #
                            self.bump(); // + or -
                            self.expect_term = false;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx(nc.to_string()),
                                line,
                            });
                        } else if nc == '$' || nc == '{' {
                            self.bump();
                            self.expect_term = true;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx("\x00DEREF".to_owned()),
                                line,
                            });
                        }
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
                        if self.peek() == Some('{') {
                            self.check_unclosed_or_invalid_dollar_brace(line)?;
                        }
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
                self.skip_nul_before_ident();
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
                if expect || allow_unexpect_code {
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
                    self.expect_term = true;
                    TokenKind::AmpEq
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
                        TokenKind::ShlEq
                    } else {
                        TokenKind::Shl
                    }
                } else if expect && self.looks_like_diamond() {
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
                let s = self.read_single_quoted()?;
                if s == "signatures" {
                    self.maybe_update_signatures_mode();
                }
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::Str(s)
            }
            '"' => {
                let raw = self.read_delimited_raw('"', '"', true)?;
                if raw == "signatures" {
                    self.maybe_update_signatures_mode();
                }
                self.expect_term = false;
                self.prev_word = None;
                if raw.contains('$') || raw.contains('@') || raw.contains('\\') {
                    check_interp_str_syntax(&raw, line, self.utf8_mode, false)?;
                    let mut parts = tokenize_interp_str(&raw);
                    self.extract_heredocs_in_interp_parts(&mut parts);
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
                    TokenKind::Str(raw)
                }
            }
            '`' => self.lex_backtick_qx()?,
            '0'..='9' => {
                let num = self.lex_number()?;
                self.expect_term = false;
                self.prev_word = None;
                num
            }
            c if self.is_ident_start(c) => {
                let tok = self.lex_word_or_quotelike(expect)?;
                tok
            }
            other => return self.lex_unrecognized_char(other, line),
        };

        Ok(Token { kind, line })
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn err_require_double_colon_cold(&mut self, line: u32) -> String {
        let name = self.read_qualified_ident();
        format!(
            "Bareword in require must not start with a double-colon: ::{} at - line {}.",
            name, line
        )
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn lex_backtick_qx(&mut self) -> Result<TokenKind, String> {
        let raw = self.read_delimited_raw('`', '`', true)?;
        self.expect_term = false;
        self.prev_word = None;
        let mut parts = tokenize_interp_str(&raw);
        self.extract_heredocs_in_interp_parts(&mut parts);
        Ok(TokenKind::Qx(parts))
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
        let before: String = self.chars[ls..self.pos].iter().collect();
        let col = self.pos - ls + 1;
        let hex = if (self.utf8_mode && (code == 0 || code >= 0x80)) || code > 0xFF {
            format!("\\x{{{:x}}}", code)
        } else {
            format!("\\x{:02X}", code)
        };
        Err(format!(
            "Unrecognized character {}; marked by <-- HERE after {}<-- HERE near column {} at - line {}.",
            hex, before, col, line
        ))
    }

    fn lex_number(&mut self) -> Result<TokenKind, String> {
        let start = self.pos;
        if self.peek() == Some('0') {
            match self.peek_at(1) {
                Some('x') | Some('X') => {
                    self.bump();
                    self.bump();
                    let mut hex = String::new();
                    while let Some(c) = self.peek() {
                        if c.is_ascii_hexdigit() {
                            hex.push(c);
                            self.bump();
                        } else if c == '_' {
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
                        if self.peek_at(k) == Some('.') && self.peek_at(k + 1) != Some('.') {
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
                        return Ok(TokenKind::Float(fval));
                    }
                    if hex.is_empty() {
                        if self.peek() == Some('.') {
                            return Err(format!("Bareword found where operator expected at line {}", self.line));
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
                                "\x01LEXWARN:{l}:Bareword found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"0x{bad}\""
                            ));
                        }
                    }
                    let val = i64::from_str_radix(&hex, 16)
                        .or_else(|_| u64::from_str_radix(&hex, 16).map(|u| u as i64))
                        .unwrap_or(0);
                    return Ok(TokenKind::Int(val));
                }
                Some('b') | Some('B') => {
                    self.bump();
                    self.bump();
                    let mut bin = String::new();
                    while let Some(c) = self.peek() {
                        if c == '0' || c == '1' {
                            bin.push(c);
                            self.bump();
                        } else if c == '_' {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if let Some(fval) = self.maybe_lex_radix_float(2, &bin) {
                        return Ok(TokenKind::Float(fval));
                    }
                    let val = i64::from_str_radix(&bin, 2)
                        .or_else(|_| u64::from_str_radix(&bin, 2).map(|u| u as i64))
                        .unwrap_or(0);
                    return Ok(TokenKind::Int(val));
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
                    if let Some(fval) = self.maybe_lex_radix_float(8, &oct) {
                        return Ok(TokenKind::Float(fval));
                    }
                    let val = i64::from_str_radix(&oct, 8)
                        .or_else(|_| u64::from_str_radix(&oct, 8).map(|u| u as i64))
                        .unwrap_or(0);
                    return Ok(TokenKind::Int(val));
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
                    if let Some(fval) = self.maybe_lex_radix_float(8, &oct) {
                        return Ok(TokenKind::Float(fval));
                    }
                    let val = i64::from_str_radix(&oct, 8)
                        .or_else(|_| u64::from_str_radix(&oct, 8).map(|u| u as i64))
                        .unwrap_or(0);
                    return Ok(TokenKind::Int(val));
                }
                _ => {}
            }
        }

        let mut buf = String::new();
        let mut is_float = false;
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
        // Decimal point (don't eat `..` range operator!)
        if self.peek() == Some('.') && self.peek_at(1) != Some('.') {
            if self
                .peek_at(1)
                .map(|c| c.is_ascii_digit())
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
                    return Ok(TokenKind::Str(vs));
                }
            } else if matches!(
                self.peek_at(1),
                Some(';') | Some(',') | Some(')') | Some(']') | Some('}') | Some(' ') | Some('\t')
                    | Some('\n') | Some('\r') | Some('+') | Some('-') | Some('*') | Some('/')
                    | Some('=') | Some('<') | Some('>') | Some('!') | Some('?') | Some(':')
                    | Some('&') | Some('|') | None
            ) {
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
            if self
                .peek_at(look)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                is_float = true;
                buf.push(self.bump().unwrap());
                if matches!(self.peek(), Some('+') | Some('-')) {
                    buf.push(self.bump().unwrap());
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

        if !is_float && matches!(self.peek(), Some('p' | 'P')) {
            let mut look = 1usize;
            if matches!(self.peek_at(look), Some('+' | '-')) {
                look += 1;
            }
            if self.peek_at(look).is_some_and(|c| c.is_ascii_digit()) {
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
                    "\x01LEXWARN:{l}:Number found where operator expected\n\t(Missing operator before {bad}?)\x01syntax error at line {l}, near \"{buf}{bad}\""
                ));
            }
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
            let f = buf
                .parse::<f64>()
                .map_err(|_| format!("Invalid float '{}' at line {}", buf, self.line))?;
            Ok(TokenKind::Float(f))
        } else if let Ok(i) = buf.parse::<i64>() {
            Ok(TokenKind::Int(i))
        } else {
            let _ = start;
            let f = buf.parse::<f64>().unwrap_or(0.0);
            Ok(TokenKind::Float(f))
        }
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    #[inline(never)]
    fn lex_format_decl(&mut self) -> Option<TokenKind> {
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
                loop {
                    if self.pos >= self.chars.len() {
                        break;
                    }
                    let mut line_s = String::new();
                    while let Some(c) = self.bump() {
                        if c == '\n' {
                            break;
                        }
                        if c != '\r' {
                            line_s.push(c);
                        }
                    }
                    if line_s == "." {
                        if nested_formats == 0 {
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
                self.expect_term = true;
                self.prev_word = None;
                return Some(TokenKind::FormatDecl(Box::new((fmt_name, body))));
            }
        }
        self.pos = saved_pos;
        self.line = saved_line;
        None
    }

    fn lex_word_or_quotelike(&mut self, expect: bool) -> Result<TokenKind, String> {
        let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
        let after_sub = matches!(
            self.prev_word.as_deref(),
            Some("sub" | "package" | "use" | "no" | "require" | "goto")
        );
        let word_start = self.pos;
        let word = self.read_qualified_ident_inner(after_arrow || after_sub);

        if self.prev_word.as_deref() == Some("require") && self.peek() == Some('\0') {
            return Err(format!(
                "syntax error at - line {}, near \"{}\"",
                self.line, word
            ));
        }

        if word.ends_with("::") && matches!(self.peek(), Some('$' | '@' | '%' | '&' | '*')) {
            return Err(format!("Bad name after {} at - line {}.", word, self.line));
        }

        if !word.is_empty()
            && self.peek() == Some('\'')
            && self.peek_at(1) == Some('\'')
            && self.peek_at(2).is_some_and(|c| self.is_ident_start(c))
            && !matches!(
                word.as_str(),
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
            && !self.declared_v_subs.iter().any(|s| s == &word)
        {
            self.declared_v_subs.push(word.clone());
        }

        if word == "utf8" {
            if self.prev_word.as_deref() == Some("use") {
                self.utf8_mode = true;
            } else if self.prev_word.as_deref() == Some("no") {
                self.utf8_mode = false;
            }
        }

        if word == "sub" && !after_arrow {
            if let Some(decl @ ("my" | "our" | "state")) = self.prev_word.as_deref() {
                if matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Ident(k)) if k == decl) {
                    self.check_lexical_sub_missing_name(decl)?;
                }
            }
        }

        // Classic Perl repeat operator without space before digits: `"a" x5`, `(1) x10`
        if !expect
            && !after_arrow
            && !after_sub
            && word.starts_with('x')
            && word.len() >= 2
            && word[1..].bytes().all(|b| b.is_ascii_digit())
        {
            self.pos = word_start + 1;
            self.expect_term = true;
            self.prev_word = Some("x".to_owned());
            return Ok(TokenKind::Ident("x".to_owned()));
        }

        // Classic Perl `format [NAME] = \n ... \n .`
        if word == "format" && !after_arrow && !after_sub {
            if let Some(tok) = self.lex_format_decl() {
                return Ok(tok);
            }
        }

        // Capture __DATA__ / __END__
        if word == "__DATA__" || word == "__END__" {
            while let Some(c) = self.bump() {
                if c == '\n' {
                    break;
                }
            }
            let rest: String = self.chars[self.pos..].iter().collect();
            self.data_section = Some(rest);
            self.pos = self.chars.len();
            self.expect_term = false;
            return Ok(TokenKind::Eof);
        }

        // Check if followed by `=>` (skipping whitespace & `#...\n` comments when whitespace precedes `#`,
        // so `m#(.*)/#` keeps `#` as its regex delimiter instead of a comment!)
        let saved = self.pos;
        let saved_line = self.line;
        if self.peek() != Some('#') {
            self.skip_ws_and_comments_no_heredoc();
        }
        let followed_by_fat_arrow = self.peek() == Some('=') && self.peek_at(1) == Some('>');
        let followed_by_paren = self.peek() == Some('(');
        let after_ws_char = self.peek();
        let had_comment_or_nl = self.line != saved_line;
        self.pos = saved;
        self.line = saved_line;

        if !followed_by_fat_arrow && (expect || self.prev_word.as_deref() == Some("=~") || matches!(word.as_str(), "s" | "tr" | "y" | "m" | "qr" | "q" | "qq" | "qw" | "qx")) {
            // Check quote-like operators (including `;` delim for q/qq/qw/qx and comments before delim)
            let is_quote_op = match word.as_str() {
                "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y" => {
                    match after_ws_char {
                        Some('=') => self.peek_after_ws_at(1) != Some('>') && self.peek_after_ws_at(1) != Some('='),
                        Some('-') => self.peek_after_ws_at(1) != Some('>'),
                        Some(';') => {
                            matches!(word.as_str(), "q" | "qq" | "qw" | "qx")
                                || had_comment_or_nl
                                || (self.peek() == Some(';')
                                    && self.has_enough_closing_delims(
                                        ';',
                                        if matches!(word.as_str(), "s" | "tr" | "y") { 2 } else { 1 },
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
                                && ((matches!(word.as_str(), "m" | "s" | "tr" | "y" | "qr")
                                    && matches!(
                                        self.tokens.last().map(|t| &t.kind),
                                        Some(TokenKind::MatchOp | TokenKind::NotMatch)
                                    ))
                                    || (expect && self.is_alnum_quotelike_delim(word.as_str(), c)))
                        }
                        Some(_) => true,
                        None => false,
                    }
                }
                _ => false,
            };

            // Only treat bare `q`/`m`/etc. as quote-like if not preceded by `->`
            let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
            // Also don't treat `sub s { ... }` or `package q;` as quote-like ops
            let after_decl_kw = matches!(
                self.prev_word.as_deref(),
                Some("sub" | "package")
            );
            if self.prev_word.as_deref() == Some("sub")
                && self.tokens.len() >= 2
                && matches!(
                    &self.tokens[self.tokens.len() - 2].kind,
                    TokenKind::Ident(k) if matches!(k.as_str(), "my" | "state" | "our")
                )
            {
                if let Some(top) = self.lex_sub_scopes.last_mut() {
                    if !top.iter().any(|n| n == &word) {
                        top.push(word.clone());
                    }
                }
            }
            if is_quote_op
                && !after_arrow
                && !after_decl_kw
                && !word.contains("::")
                && !self.is_lex_sub(&word)
            {
                let kind = self.read_quotelike(&word)?;
                self.expect_term = false;
                self.prev_word = None;
                return Ok(kind);
            }
        }

        // Classic Perl v-strings (`v65`, `v35`, `v10`, `v5.34.1`, `v1.2_3`) when not a label/package/goto/sub target
        if word.starts_with('v')
            && word.len() >= 2
            && word.as_bytes()[1].is_ascii_digit()
            && word[1..].bytes().all(|b| b.is_ascii_digit() || b == b'_')
            && !followed_by_fat_arrow
            && !matches!(self.prev_word.as_deref(), Some("goto" | "package" | "use" | "no" | "sub"))
        {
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
            let is_declared_v_sub = !has_dot && self.declared_v_subs.iter().any(|s| s == &word);
            if !is_label && !is_require_bare_v && !is_hash_key_v && !is_declared_v_sub && !word.contains("::") {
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
                self.expect_term = false;
                self.prev_word = None;
                return Ok(TokenKind::Str(vs));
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

        self.expect_term = matches!(
            word.as_str(),
            "return" | "print" | "say" | "printf" | "die" | "warn" | "if" | "unless" | "while"
                | "until" | "for" | "foreach" | "when" | "and" | "or" | "xor" | "not" | "eq" | "ne"
                | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "my" | "our" | "state" | "local"
                | "use" | "no" | "require" | "eval" | "do" | "ref" | "defined" | "undef"
                | "push" | "pop" | "shift" | "unshift" | "splice" | "scalar" | "keys"
                | "values" | "each" | "exists" | "delete" | "sort" | "map" | "grep"
                | "join" | "split" | "reverse" | "chomp" | "chop" | "length" | "substr"
                | "open" | "close" | "read" | "seek" | "tell" | "eof" | "binmode" | "select"
                | "getc" | "fileno" | "sysopen" | "sysread" | "syswrite" | "sysseek" | "pipe"
                | "bless" | "system" | "exec" | "exit" | "sleep" | "hex" | "oct" | "chr"
                | "ord" | "lc" | "uc" | "lcfirst" | "ucfirst" | "fc" | "abs" | "int" | "sqrt"
                | "sin" | "cos" | "atan2" | "exp" | "log" | "rand" | "srand" | "sprintf"
                | "index" | "rindex" | "quotemeta" | "pack" | "unpack" | "vec" | "pos"
                | "stat" | "lstat" | "unlink" | "rename" | "mkdir" | "rmdir" | "chdir"
                | "chmod" | "chown" | "utime" | "link" | "symlink" | "readlink" | "truncate"
                | "umask" | "flock" | "fcntl" | "opendir" | "readdir" | "closedir" | "glob"
                | "caller" | "localtime" | "gmtime" | "tie" | "untie" | "tied"
                | "kill" | "alarm" | "waitpid" | "prototype" | "socket" | "bind" | "listen"
                | "accept" | "connect" | "setsockopt" | "getsockopt" | "getsockname"
                | "getpeername" | "shutdown" | "send" | "recv" | "socketpair"
                | "last" | "next" | "redo" | "goto" | "new" | "package" | "sub" | "elsif"
                | "ok" | "is" | "isnt" | "like" | "unlike" | "cmp_ok" | "pass" | "fail" | "diag" | "note"
        );

        Ok(TokenKind::Ident(word))
    }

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

    #[cold]
    #[inline(never)]
    fn read_quotelike(&mut self, op: &str) -> Result<TokenKind, String> {
        if self.peek().map(|c| c.is_ascii_whitespace()).unwrap_or(false) {
            self.skip_ws_and_comments_no_heredoc();
        }
        let Some(open) = self.peek() else {
            return Err(format!("Unexpected EOF after quote-like operator '{}'", op));
        };
        let (close, paired) = matching_delim(open);
        let interpolate = open != '\'';

        match op {
            "q" => {
                let s = self.read_delimited_raw(open, close, false)?;
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                Ok(TokenKind::Str(s))
            }
            "qq" => {
                let qq_line = self.line;
                let raw = self.read_delimited_raw(open, close, true)?;
                if open == ':' && self.peek().is_some_and(|c| self.is_ident_start(c)) {
                    return Err("Bareword found where operator expected".to_owned());
                }
                check_interp_str_syntax(&raw, qq_line, self.utf8_mode, false)?;
                let mut parts = tokenize_interp_str(&raw);
                self.extract_heredocs_in_interp_parts(&mut parts);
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
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let mut flags = self.read_regex_flags();
                if flags.bytes().any(|b| !matches!(b, b'i' | b'm' | b's' | b'x' | b'p' | b'g' | b'c' | b'o' | b'a' | b'd' | b'l' | b'u' | b'n')) {
                    return Err(format!("Unknown regexp modifier in '{}'", flags));
                }
                if open == '?' {
                    flags.push('?');
                }
                Ok(TokenKind::Regex(Box::new(RegexTok {
                    pattern,
                    interpolate,
                    flags,
                })))
            }
            "qr" => {
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let flags = self.read_regex_flags();
                if flags.bytes().any(|b| !matches!(b, b'i' | b'm' | b's' | b'x' | b'p' | b'o' | b'a' | b'd' | b'l' | b'u' | b'n')) {
                    return Err(format!("Unknown regexp modifier in '{}'", flags));
                }
                Ok(TokenKind::Qr(Box::new(RegexTok {
                    pattern,
                    interpolate,
                    flags,
                })))
            }
            "s" => {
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
                let raw_search = self.read_delimited_regex_body(open, close, paired)?;
                let raw_replace = if paired {
                    if self.peek().map(|c| c.is_ascii_whitespace()).unwrap_or(false) {
                        self.skip_ws_and_comments_no_heredoc();
                    }
                    let Some(open2) = self.peek() else {
                        return Err("Transliteration replacement not terminated".to_owned());
                    };
                    let (close2, _) = matching_delim(open2);
                    self.read_delimited_raw(open2, close2, false)?
                } else {
                    self.read_until_delim(close, false)?
                };
                let flags = self.read_regex_flags();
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
                        out.push(self.bump().unwrap());
                        continue;
                    }
                }
                out.push('\\');
            } else {
                out.push(ch);
            }
        }
        Err(format!("Unterminated single-quoted string starting at line {}", start_line))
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
        let mut out = String::new();
        while let Some(ch) = self.bump() {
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
                    continue;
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
        }
        Err(format!(
            "Unterminated string starting at line {}",
            start_line
        ))
    }

    #[cold]
    #[inline(never)]
    fn read_delimited_regex_body(
        &mut self,
        open: char,
        close: char,
        paired: bool,
    ) -> Result<String, String> {
        let start_line = self.line;
        self.bump(); // consume open
        let mut depth = 1usize;
        let mut code_brace_depth = 0usize;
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
                    continue;
                }
            }
            if code_brace_depth > 0 && ch == '<' && self.peek() == Some('<') {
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
                    Some(c @ ('\'' | '"')) => {
                        i += 1;
                        Some(c)
                    }
                    _ => None,
                };
                let d_start = i;
                while let Some(&c) = self.chars.get(i) {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let delim_ok = i > d_start
                    && match q {
                        Some(qc) => self.chars.get(i) == Some(&qc),
                        None => true,
                    };
                if delim_ok {
                    let delim: String = self.chars[d_start..i].iter().collect();
                    rx_heredocs.push((
                        self.line,
                        PendingHeredoc {
                            delimiter: delim,
                            interpolate: false,
                            indented,
                            is_qx: false,
                            placeholder_idx: usize::MAX,
                            start_line: self.line,
                        },
                    ));
                }
            }
            if ch == '{' && (code_brace_depth > 0 || out.ends_with("(?") || out.ends_with("(??")) {
                code_brace_depth += 1;
            } else if ch == '}' && code_brace_depth > 0 {
                code_brace_depth -= 1;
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
        Err(format!("Search pattern not terminated at line {}", start_line))
    }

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

    fn read_regex_literal(&mut self) -> Result<(String, String), String> {
        let rx_line = self.line;
        let pattern = self.read_delimited_regex_body('/', '/', false)?;
        if has_empty_var_brace_subscript(&pattern) {
            return Err(format!(
                "syntax error at - line {}, near \"{{}}\"\nExecution of - aborted due to compilation errors.",
                rx_line
            ));
        }
        if has_unclosed_var_bracket_subscript(&pattern) {
            return Err(format!(
                "Missing right curly or square bracket at - line {}, within pattern\nsyntax error at - line {}, at EOF\nExecution of - aborted due to compilation errors.",
                rx_line, rx_line
            ));
        }
        let flags = self.read_regex_flags();
        Ok((pattern, flags))
    }

    fn read_regex_flags(&mut self) -> String {
        let mut flags = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphabetic() {
                flags.push(ch);
                self.bump();
            } else {
                break;
            }
        }
        flags
    }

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
        ) || matches!(self.chars.get(i), Some(c) if c.is_ascii_alphabetic() || *c == '_')
    }

    #[cold]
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

    #[cold]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
                if c.is_ascii_alphanumeric() || c == '_' {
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
                if c.is_ascii_alphanumeric() || c == '_' {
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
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
pub fn tokenize_interp_str(raw: &str) -> Vec<RawInterpPart> {
    tokenize_interp_impl(raw, false)
}

/// Tokenize an interpolated regex pattern, avoiding greedy array subscript capture
/// for regex character classes like `/$foo[:]/` or `/$foo[$A-Z]/`.
pub fn tokenize_interp_regex(raw: &str) -> Vec<RawInterpPart> {
    tokenize_interp_impl(raw, true)
}

fn looks_like_regex_char_class(inner: &[char]) -> bool {
    if inner.is_empty() {
        return true;
    }
    if matches!(inner[0], ':' | '^') {
        return true;
    }
    for w in inner.windows(3) {
        if w[1] == '-'
            && (w[0].is_ascii_alphanumeric() || w[0] == '_')
            && (w[2].is_ascii_alphanumeric() || w[2] == '_')
        {
            return true;
        }
    }
    false
}

fn tokenize_interp_impl(raw: &str, in_regex: bool) -> Vec<RawInterpPart> {
    let chars: Vec<char> = raw.chars().collect();
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        // Inside regexes, skip balanced `(?{...})` / `(??{...})` Perl code blocks verbatim
        // so lexical variables inside code blocks are never prematurely interpolated.
        if in_regex && ch == '(' && chars.get(i + 1) == Some(&'?') {
            let brace_idx = if chars.get(i + 2) == Some(&'{') {
                Some(i + 2)
            } else if chars.get(i + 2) == Some(&'?') && chars.get(i + 3) == Some(&'{') {
                Some(i + 3)
            } else {
                None
            };
            if let Some(bstart) = brace_idx {
                let mut j = bstart + 1;
                let mut depth = 1usize;
                let mut in_sq = false;
                let mut in_dq = false;
                while j < chars.len() && depth > 0 {
                    let c = chars[j];
                    if c == '\\' && j + 1 < chars.len() {
                        j += 2;
                        continue;
                    }
                    if in_sq {
                        if c == '\'' {
                            in_sq = false;
                        }
                    } else if in_dq {
                        if c == '"' {
                            in_dq = false;
                        }
                    } else if c == '#' {
                        while j < chars.len() && chars[j] != '\n' {
                            j += 1;
                        }
                        continue;
                    } else if c == '\'' && chars.get(j.wrapping_sub(1)) != Some(&'$') {
                        in_sq = true;
                    } else if c == '"' && chars.get(j.wrapping_sub(1)) != Some(&'$') {
                        in_dq = true;
                    } else if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                    }
                    j += 1;
                }
                if depth == 0 && chars.get(j) == Some(&')') {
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
                'f' => {
                    if in_regex {
                        lit.push_str("\\f");
                    } else {
                        lit.push('\x0c');
                    }
                }
                'b' => {
                    if in_regex {
                        lit.push_str("\\b");
                    } else {
                        lit.push('\x08');
                    }
                }
                'a' => {
                    if in_regex {
                        lit.push_str("\\a");
                    } else {
                        lit.push('\x07');
                    }
                }
                'e' => lit.push('\x1b'),
                '0'..='7' => {
                    if in_regex && chars[i] != '0' {
                        lit.push('\\');
                        lit.push(chars[i]);
                    } else {
                        let mut val = (chars[i] as u8 - b'0') as u32;
                        for _ in 0..2 {
                            if i + 1 < chars.len() && matches!(chars[i + 1], '0'..='7') {
                                i += 1;
                                val = val * 8 + (chars[i] as u8 - b'0') as u32;
                            } else {
                                break;
                            }
                        }
                        lit.push(char::from_u32(val).unwrap_or('\0'));
                    }
                }
                'N' => {
                    if i + 1 < chars.len() && chars[i + 1] == '{' {
                        let start = i + 2;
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
                                        lit.push_str(&format!("\\x{{{:X}}}", val));
                                    } else {
                                        lit.push(char::from_u32(val).unwrap_or('\0'));
                                    }
                                    i = end;
                                    i += 1;
                                    continue;
                                }
                            } else if let Some(ch) = lookup_unicode_char_name(trimmed) {
                                if in_regex {
                                    lit.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                } else {
                                    lit.push(ch);
                                }
                                i = end;
                                i += 1;
                                continue;
                            }
                        }
                    }
                    if in_regex {
                        lit.push_str("\\N");
                    } else {
                        lit.push('N');
                    }
                }
                'o' => {
                    if i + 1 < chars.len() && chars[i + 1] == '{' {
                        let start = i + 2;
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
                                if prev_underscore {
                                    break;
                                }
                                prev_underscore = true;
                                j += 1;
                                continue;
                            }
                            if let Some(d) = c.to_digit(8) {
                                prev_underscore = false;
                                val = (val << 3) | (d as u64);
                                if val > 0x10_FFFF {
                                    val = 0x10_FFFF;
                                }
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        lit.push(char::from_u32(val as u32).unwrap_or('\0'));
                        i = end;
                    } else {
                        if in_regex {
                            lit.push('\\');
                        }
                        lit.push('o');
                    }
                }
                'c' => {
                    if i + 1 < chars.len() {
                        i += 1;
                        let c = chars[i];
                        lit.push(((c.to_ascii_uppercase() as u8) ^ 0x40) as char);
                    }
                }
                'x' => {
                    if in_regex {
                        lit.push_str("\\x");
                    } else if i + 1 < chars.len() && chars[i + 1] == '{' {
                        let start = i + 2;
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
                                if prev_underscore {
                                    break;
                                }
                                prev_underscore = true;
                                j += 1;
                                continue;
                            }
                            if let Some(d) = c.to_digit(16) {
                                prev_underscore = false;
                                val = (val << 4) | (d as u64);
                                if val > 0x10_FFFF {
                                    val = 0x10_FFFF;
                                }
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        lit.push(char::from_u32(val as u32).unwrap_or('\0'));
                        i = end;
                    } else {
                        let mut val: u8 = 0;
                        for _ in 0..2 {
                            if i + 1 < chars.len() && chars[i + 1].is_ascii_hexdigit() {
                                i += 1;
                                val = (val << 4) | chars[i].to_digit(16).unwrap() as u8;
                            } else {
                                break;
                            }
                        }
                        lit.push(val as char);
                    }
                }
                'u' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::UpperNext));
                }
                'l' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::LowerNext));
                }
                'U' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::UpperAll));
                }
                'L' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::LowerAll));
                }
                'F' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::LowerAll));
                    parts.push(RawInterpPart::Lit("\u{FDD0}\u{FDD1}FC\u{FDD0}".to_owned()));
                }
                'Q' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::QuoteMeta));
                }
                'E' => {
                    if !lit.is_empty() {
                        parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(RawInterpPart::CaseMode(CaseMode::End));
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

        if ch == '$' && i + 1 < chars.len() {
            let next = chars[i + 1];
            // ${var} form
            if next == '{' {
                let mut end = i + 2;
                let mut depth = 1;
                while end < chars.len() && depth > 0 {
                    if chars[end] == '{' {
                        depth += 1;
                    } else if chars[end] == '}' {
                        depth -= 1;
                    }
                    end += 1;
                }
                if depth == 0 {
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
                                && !matches!(
                                    inner.chars().next().unwrap(),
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
                                )
                                && !inner.chars().next().unwrap().is_whitespace())));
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
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                let cv = format!("^{}", chars[i + 2]);
                i += 3;
                parts.push(RawInterpPart::VarScalar(cv));
                continue;
            }
            // $$ref scalar deref interpolation (including `$$ref{key}`, `$$ref[0]`) vs $$ (PID)
            if next == '$' {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                if i + 2 < chars.len()
                    && (chars[i + 2].is_ascii_alphabetic() || chars[i + 2] == '_')
                {
                    let start_d = i;
                    i += 2;
                    while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_')
                    {
                        i += 1;
                    }
                    // Optional trailing `{...}` or `[...]` subscript (`$$_{code}`, `$$r[0]`)
                    while i < chars.len() && (chars[i] == '{' || chars[i] == '[') {
                        let open = chars[i];
                        let close = if open == '{' { '}' } else { ']' };
                        let mut depth = 1usize;
                        let mut k = i + 1;
                        while k < chars.len() && depth > 0 {
                            if chars[k] == open {
                                depth += 1;
                            } else if chars[k] == close {
                                depth -= 1;
                            }
                            k += 1;
                        }
                        if depth == 0 {
                            i = k;
                        } else {
                            break;
                        }
                    }
                    let expr_str: String = chars[start_d..i].iter().collect();
                    parts.push(RawInterpPart::ExprCode(expr_str));
                } else {
                    i += 2;
                    parts.push(RawInterpPart::VarScalar("$".to_owned()));
                }
                continue;
            }
            // $#arr interpolation
            if next == '#'
                && i + 2 < chars.len()
                && (chars[i + 2].is_ascii_alphabetic() || chars[i + 2] == '_')
            {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                i += 2;
                let mut name = String::new();
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    name.push(chars[i]);
                    i += 1;
                }
                parts.push(RawInterpPart::ExprCode(format!("$#{}", name)));
                continue;
            }
            // $name, $::name, $a[0], $h{k}, $r->[0], $1, $_, etc.
            let is_leading_colons = next == ':' && chars.get(i + 2) == Some(&':');
            if next.is_alphanumeric()
                || next == '_'
                || is_leading_colons
                || matches!(
                    next,
                    '!' | '@' | '?' | '.' | '/' | '\\' | ',' | '"' | '|' | '&' | '`' | '\'' | '+'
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
            if !lit.is_empty() {
                parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
            }
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < chars.len() && depth > 0 {
                if chars[i] == '{' {
                    depth += 1;
                } else if chars[i] == '}' {
                    depth -= 1;
                }
                i += 1;
            }
            let expr_str: String = chars[start..i].iter().collect();
            parts.push(RawInterpPart::ExprCode(expr_str));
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
                    let mut depth = 1usize;
                    i += 1;
                    while i < chars.len() && depth > 0 {
                        if chars[i] == '{' {
                            depth += 1;
                        } else if chars[i] == '}' {
                            depth -= 1;
                        }
                        i += 1;
                    }
                } else {
                    while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                        i += 1;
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
                // Check for array slice `@arr[0..1]` in non-regex interpolation
                if !in_regex && i < chars.len() && chars[i] == '[' {
                    let mut depth = 1usize;
                    let mut k = i + 1;
                    while k < chars.len() && depth > 0 {
                        if chars[k] == '[' {
                            depth += 1;
                        } else if chars[k] == ']' {
                            depth -= 1;
                        }
                        k += 1;
                    }
                    if depth == 0 {
                        i = k;
                        let expr_str: String = chars[start_a..i].iter().collect();
                        parts.push(RawInterpPart::ExprCode(expr_str));
                        continue;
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
    parts
}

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

fn parse_line_directive(comment: &str) -> Option<(u32, Option<String>)> {
    let rest = comment.strip_prefix('#')?.trim_start();
    let rest = rest.strip_prefix("line")?;
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let rest = rest.trim_start();
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    let line_num = rest[..digits_len].parse::<u32>().ok()?;
    let after = rest[digits_len..].trim();
    let file = if after.is_empty() {
        None
    } else if let Some(q) = after.strip_prefix('"') {
        q.find('"').map(|end| q[..end].to_owned())
    } else {
        Some(after.split_whitespace().next().unwrap_or(after).to_owned())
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
pub fn apply_case_modes(parts: Vec<(Option<CaseMode>, String)>) -> String {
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
            out.push_str(&c_str);
        }
    }
    out
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
        _ => return None,
    };
    char::from_u32(base + offset)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
        "LATIN CAPITAL LETTER Y WITH DIAERESIS" => '\u{0178}',
        "LATIN SMALL LETTER LONG S" => '\u{017F}',
        "LATIN CAPITAL LETTER I WITH DOT ABOVE" => '\u{0130}',
        "LATIN SMALL LETTER DOTLESS I" => '\u{0131}',
        "MODIFIER LETTER SMALL Y" => '\u{02B8}',
        "MODIFIER LETTER PRIME" => '\u{02B9}',
        "COMBINING GRAVE ACCENT" => '\u{0300}',
        "COMBINING ACUTE ACCENT" => '\u{0301}',
        "COMBINING DIAERESIS" => '\u{0308}',
        "COMBINING CEDILLA" => '\u{0327}',
        "GREEK CAPITAL LETTER GAMMA" => '\u{0393}',
        "GREEK CAPITAL LETTER SIGMA" => '\u{03A3}',
        "GREEK SMALL LETTER MU" => '\u{03BC}',
        "GREEK SMALL LETTER FINAL SIGMA" => '\u{03C2}',
        "GREEK SMALL LETTER SIGMA" => '\u{03C3}',
        "CYRILLIC SMALL LETTER A" => '\u{0430}',
        "CYRILLIC SMALL LETTER ER" => '\u{0440}',
        "CYRILLIC THOUSANDS SIGN" => '\u{0482}',
        "COMBINING CYRILLIC TITLO" => '\u{0483}',
        "COMBINING CYRILLIC PALATALIZATION" => '\u{0484}',
        "HEBREW LETTER ALEF" => '\u{05D0}',
        "HEBREW LETTER TAV" => '\u{05EA}',
        "ARABIC LETTER HAMZA" => '\u{0621}',
        "ARABIC LETTER ALEF" => '\u{0627}',
        "THAANA LETTER HAA" => '\u{0780}',
        "BENGALI LETTER A" => '\u{0985}',
        "THAI CHARACTER SARA I" => '\u{0E34}',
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            let base = char::from_u32(0x1F00 + (c as u32 - 0x1F80)).unwrap();
            format!("{}\u{03B9}", base)
        }
        '\u{1F88}'..='\u{1F8F}' => {
            let base = char::from_u32(0x1F00 + (c as u32 - 0x1F88)).unwrap();
            format!("{}\u{03B9}", base)
        }
        '\u{1F90}'..='\u{1F97}' => {
            let base = char::from_u32(0x1F20 + (c as u32 - 0x1F90)).unwrap();
            format!("{}\u{03B9}", base)
        }
        '\u{1F98}'..='\u{1F9F}' => {
            let base = char::from_u32(0x1F20 + (c as u32 - 0x1F98)).unwrap();
            format!("{}\u{03B9}", base)
        }
        '\u{1FA0}'..='\u{1FA7}' => {
            let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA0)).unwrap();
            format!("{}\u{03B9}", base)
        }
        '\u{1FA8}'..='\u{1FAF}' => {
            let base = char::from_u32(0x1F60 + (c as u32 - 0x1FA8)).unwrap();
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_unicode_combining_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
            | 0x200C
            | 0x200D
    )
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_unicode_xid_start(c: char) -> bool {
    c.is_alphabetic() && !is_unicode_combining_mark(c) && !matches!(c as u32, 0x037A | 0x0E33 | 0x0EB3)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_unicode_xid_cont(c: char) -> bool {
    c.is_alphanumeric() || is_unicode_combining_mark(c)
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
fn check_interp_str_syntax(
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
            if utf8_mode && next == 'N' && chars.get(i + 2) == Some(&'{') {
                let mut end = i + 3;
                while end < chars.len() && chars[end] != '}' {
                    end += 1;
                }
                if end < chars.len() {
                    let has_high_latin1 = chars[i + 3..end]
                        .iter()
                        .any(|&c| (0x80..=0xFF).contains(&(c as u32)));
                    if has_high_latin1
                        && chars[i + 3..end].iter().all(|&c| (c as u32) <= 0xFF)
                    {
                        let raw_bytes: Vec<u8> =
                            chars[i + 3..end].iter().map(|&c| c as u8).collect();
                        if std::str::from_utf8(&raw_bytes).is_err() {
                            return Err(format!(
                                "Malformed UTF-8 character (fatal) at - line {}.",
                                line
                            ));
                        }
                    }
                }
            }
            i += 2;
            continue;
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

#[cold]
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

#[cold]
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
                'o'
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
                        return Err(format!("Unknown charname '' at - line {}.", line));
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

#[cold]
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

#[cold]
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
    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn check_unclosed_or_invalid_dollar_brace(&self, line: u32) -> Result<(), String> {
        let mut i = self.pos + 1;
        while let Some(&c) = self.chars.get(i) {
            if c.is_ascii_whitespace() {
                i += 1;
            } else {
                break;
            }
        }
        match self.chars.get(i) {
            None => Err(format!("syntax error at - line {}, at EOF", line)),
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            None => Err(format!("syntax error at - line {}, at EOF", line)),
            _ => Ok(()),
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn check_begin_utf8_hint(&self, start_tok: usize) -> bool {
        let toks = &self.tokens[start_tok..];
        for i in 0..toks.len() {
            if matches!(&toks[i].kind, TokenKind::VarScalar(n) if n == "^H") {
                if let Some(op) = toks.get(i + 1) {
                    if matches!(op.kind, TokenKind::Eq | TokenKind::BitOrEq) {
                        match toks.get(i + 2).map(|t| &t.kind) {
                            Some(TokenKind::Int(v)) if (*v & 0x0080_0000) != 0 => return true,
                            Some(TokenKind::Minus | TokenKind::Tilde) => return true,
                            Some(TokenKind::Ident(w))
                                if w == "hex"
                                    && matches!(
                                        toks.get(i + 3).map(|t| &t.kind),
                                        Some(TokenKind::Tilde | TokenKind::Minus)
                                    ) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn format_malformed_utf8_err(&self, b: u8, line: u32) -> String {
        if (0x80..=0xBF).contains(&b) {
            return format!(
                "Malformed UTF-8 character: \\x{:02x} (unexpected continuation byte 0x{:02x}, with no preceding start byte) at - line {}.\nMalformed UTF-8 character (fatal) at - line {}.",
                b, b, line, line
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
        while avail < need {
            if let Some(&nc) = self.chars.get(idx) {
                let nc_u32 = nc as u32;
                if (0x80..=0xBF).contains(&nc_u32) {
                    avail += 1;
                    idx += 1;
                    continue;
                }
            }
            break;
        }
        let unit = if avail == 1 { "byte" } else { "bytes" };
        format!(
            "Malformed UTF-8 character: \\x{:02x} (too short; {} {} available, need {}) at - line {}.\nMalformed UTF-8 character (fatal) at - line {}.",
            b, avail, unit, need, line, line
        )
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
