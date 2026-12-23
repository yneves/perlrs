use crate::ast::CaseMode;

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    // Literals
    Int(i64),
    Float(f64),
    Str(String),
    InterpStr(Vec<RawInterpPart>),
    Qw(Vec<String>),
    Qx(Vec<RawInterpPart>),
    Regex {
        pattern: String,
        interpolate: bool,
        flags: String,
    },
    Qr {
        pattern: String,
        interpolate: bool,
        flags: String,
    },
    Subst {
        pattern: String,
        pattern_interp: bool,
        replace: String,
        replace_interp: bool,
        flags: String,
    },
    Translit {
        search: String,
        replace: String,
        flags: String,
    },
    Diamond(String), // "" for <>, "FH", "$fh", or glob pattern

    // Identifiers & Variables
    Ident(String),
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
    Bang,
    Eq,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    Spaceship, // <=>
    MatchOp,   // =~
    NotMatch,  // !~
    AndAnd,
    OrOr,
    SlashSlash, // //
    Shl,
    Shr,
    BitOr,
    BitXor,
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
    ShlEq,
    ShrEq,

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
    placeholder_idx: usize,
}

pub struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: u32,
    pub expect_term: bool,
    pub data_section: Option<String>,
    pending_heredocs: Vec<PendingHeredoc>,
    collected_heredocs: Vec<TokenKind>,
    next_heredoc_id: usize,
    tokens: Vec<Token>,
    /// Tracks whether the previous token was a word that accepts a bare quote/etc.
    prev_word: Option<String>,
}

impl Lexer {
    pub fn new(source: &str) -> Self {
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
            next_heredoc_id: 0,
            tokens: Vec::new(),
            prev_word: None,
        }
    }

    pub fn tokenize_all(mut self) -> Result<(Vec<Token>, Option<String>), String> {
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            self.tokens.push(tok);
            if is_eof {
                break;
            }
        }
        // Patch heredoc placeholders back into tokens
        if !self.collected_heredocs.is_empty() {
            for tok in &mut self.tokens {
                if let TokenKind::Str(ref s) = tok.kind {
                    if let Some(rest) = s.strip_prefix("\x00HEREDOC:") {
                        if let Ok(idx) = rest.parse::<usize>() {
                            if let Some(hd) = self.collected_heredocs.get(idx) {
                                tok.kind = hd.clone();
                            }
                        }
                    }
                }
            }
        }
        Ok((self.tokens, self.data_section))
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

    fn skip_ws_and_comments(&mut self) {
        loop {
            // Skip whitespace
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    self.bump();
                    // Collect any pending heredocs right after newline
                    if !self.pending_heredocs.is_empty() {
                        self.collect_heredocs();
                    }
                    // Skip POD directives at column 0
                    self.skip_pod_if_at_bol();
                } else if ch.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            // Check POD at very start of file
            if self.pos == 0 {
                self.skip_pod_if_at_bol();
            }
            // Skip `#` comment to end of line
            if self.peek() == Some('#') {
                while let Some(ch) = self.peek() {
                    if ch == '\n' {
                        break;
                    }
                    self.bump();
                }
                continue;
            }
            break;
        }
    }

    fn skip_pod_if_at_bol(&mut self) {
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
                    }
                }
            }
        }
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

    fn collect_heredocs(&mut self) {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
            let mut body = String::new();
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
                let trimmed = line_str.trim_end_matches(&['\r', '\n'][..]);
                let cmp = if hd.indented { trimmed.trim_start() } else { trimmed };
                if cmp == hd.delimiter {
                    break;
                }
                if line_start == self.pos {
                    break;
                }
                body.push_str(&line_str);
            }
            if hd.indented {
                // Find minimum leading whitespace of non-empty lines and strip
                let min_indent = body
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.len() - l.trim_start().len())
                    .min()
                    .unwrap_or(0);
                if min_indent > 0 {
                    let mut stripped = String::with_capacity(body.len());
                    for l in body.split_inclusive('\n') {
                        if l.len() >= min_indent && l[..min_indent].trim().is_empty() {
                            stripped.push_str(&l[min_indent..]);
                        } else {
                            stripped.push_str(l);
                        }
                    }
                    body = stripped;
                }
            }
            if hd.placeholder_idx == usize::MAX {
                continue;
            }
            let tok_kind = if hd.interpolate {
                let parts = tokenize_interp_str(&body);
                TokenKind::InterpStr(parts)
            } else {
                TokenKind::Str(body)
            };
            while self.collected_heredocs.len() <= hd.placeholder_idx {
                self.collected_heredocs.push(TokenKind::Str(String::new()));
            }
            self.collected_heredocs[hd.placeholder_idx] = tok_kind;
        }
    }

    pub fn next_token(&mut self) -> Result<Token, String> {
        self.skip_ws_and_comments();
        let line = self.line;
        let Some(ch) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                line,
            });
        };

        let expect = self.expect_term;
        let kind = match ch {
            '(' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LParen
            }
            ')' => {
                self.bump();
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::RParen
            }
            '[' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LBracket
            }
            ']' => {
                self.bump();
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::RBracket
            }
            '{' => {
                self.bump();
                self.expect_term = true;
                self.prev_word = None;
                TokenKind::LBrace
            }
            '}' => {
                self.bump();
                self.expect_term = false;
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
                self.bump();
                self.prev_word = None;
                if self.peek() == Some(':') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::DoubleColon
                } else {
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
                TokenKind::Tilde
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
                if expect {
                    if let Some(c) = self.peek_at(1) {
                        if matches!(
                            c,
                            'e' | 'f' | 'd' | 'r' | 'w' | 'x' | 'o' | 'R' | 'W' | 'X' | 'O'
                                | 'z' | 's' | 'l' | 'p' | 'S' | 'b' | 'c' | 't' | 'u' | 'g'
                                | 'k' | 'T' | 'B' | 'M' | 'A' | 'C'
                        ) {
                            let after = self.peek_at(2);
                            let is_boundary = match after {
                                None => true,
                                Some(ac) => !ac.is_ascii_alphanumeric() && ac != '_',
                            };
                            if is_boundary {
                                self.bump();
                                self.bump();
                                self.expect_term = true;
                                self.prev_word = None;
                                return Ok(Token {
                                    kind: TokenKind::FileTest(c),
                                    line,
                                });
                            }
                        }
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
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('*') {
                    self.bump();
                    self.expect_term = true;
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
                } else if expect
                    && self
                        .peek()
                        .map(|c| c.is_ascii_alphabetic() || c == '_' || c == '{')
                        .unwrap_or(false)
                {
                    if self.peek() == Some('{') {
                        self.expect_term = true;
                        TokenKind::Star
                    } else {
                        let name = self.read_qualified_ident();
                        self.expect_term = false;
                        TokenKind::VarGlob(name)
                    }
                } else {
                    self.expect_term = true;
                    TokenKind::Star
                }
            }
            '/' => {
                if expect {
                    // Bare regex literal `/pattern/flags`
                    let (pattern, flags) = self.read_regex_literal()?;
                    self.expect_term = false;
                    self.prev_word = None;
                    TokenKind::Regex {
                        pattern,
                        interpolate: true,
                        flags,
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
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::PercentEq
                } else if self.peek() == Some('{') || self.peek() == Some('$') {
                    self.expect_term = true;
                    TokenKind::Percent
                } else if self
                    .peek()
                    .map(|c| {
                        c.is_ascii_alphabetic()
                            || c == '_'
                            || c == '!'
                            || c == '+'
                            || c == '-'
                            || c == ':'
                    })
                    .unwrap_or(false)
                    && expect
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
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('#') {
                    if let Some(nc) = self.peek_at(1) {
                        if nc.is_ascii_alphabetic() || nc == '_' || nc == ':' {
                            self.bump();
                            let name = self.read_qualified_ident();
                            self.expect_term = false;
                            return Ok(Token {
                                kind: TokenKind::ArrayLastIdx(name),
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
                if self.peek() == Some('{') || self.peek() == Some('$') {
                    // Check `$$` (PID) vs `$$ref` (deref)
                    if self.peek() == Some('$') {
                        let after = self.peek_at(1);
                        let is_deref = matches!(after, Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '{' || c == '$');
                        if is_deref {
                            self.expect_term = true;
                            TokenKind::Dollar
                        } else {
                            self.bump();
                            self.expect_term = false;
                            TokenKind::VarScalar("$".to_owned())
                        }
                    } else {
                        self.expect_term = true;
                        TokenKind::Dollar
                    }
                } else {
                    let name = self.read_var_name('$');
                    if name.is_empty() {
                        self.expect_term = true;
                        TokenKind::Dollar
                    } else {
                        self.expect_term = false;
                        TokenKind::VarScalar(name)
                    }
                }
            }
            '@' => {
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('{') || self.peek() == Some('$') {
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
                self.bump();
                self.prev_word = None;
                if self.peek() == Some('&') {
                    self.bump();
                    self.expect_term = true;
                    if self.peek() == Some('=') {
                        self.bump();
                        TokenKind::AndAndEq
                    } else {
                        TokenKind::AndAnd
                    }
                } else if self.peek() == Some('=') {
                    self.bump();
                    self.expect_term = true;
                    TokenKind::AmpEq
                } else if expect
                    && self
                        .peek()
                        .map(|c| c.is_ascii_alphabetic() || c == '_' || c == ':')
                        .unwrap_or(false)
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
                if self.peek() == Some('=') {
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
                    // Check heredoc vs bitshift `<<`
                    if expect && self.looks_like_heredoc() {
                        let placeholder = self.read_heredoc_header()?;
                        self.expect_term = false;
                        self.prev_word = None;
                        return Ok(Token {
                            kind: TokenKind::Str(placeholder),
                            line,
                        });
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
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::Str(s)
            }
            '"' => {
                let raw = self.read_delimited_raw('"', '"', true)?;
                self.expect_term = false;
                self.prev_word = None;
                if raw.contains('$') || raw.contains('@') || raw.contains('\\') {
                    let parts = tokenize_interp_str(&raw);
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
            '`' => {
                let raw = self.read_delimited_raw('`', '`', true)?;
                self.expect_term = false;
                self.prev_word = None;
                TokenKind::Qx(tokenize_interp_str(&raw))
            }
            '0'..='9' => {
                let num = self.lex_number()?;
                self.expect_term = false;
                self.prev_word = None;
                num
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let tok = self.lex_word_or_quotelike(expect)?;
                tok
            }
            other => {
                return Err(format!("Unexpected character '{}' at line {}", other, line));
            }
        };

        Ok(Token { kind, line })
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
                    let val = i64::from_str_radix(&bin, 2).unwrap_or(0);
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
                    let val = i64::from_str_radix(&oct, 8).unwrap_or(0);
                    return Ok(TokenKind::Int(val));
                }
                Some(c) if ('0'..='7').contains(&c) => {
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
                    let val = i64::from_str_radix(&oct, 8).unwrap_or(0);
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
            if ch.is_ascii_alphanumeric() || ch == '_' {
                s.push(ch);
                self.bump();
            } else if ch == ':' && self.peek_at(1) == Some(':') {
                s.push_str("::");
                self.bump();
                self.bump();
            } else if ch == '\''
                && self
                    .peek_at(1)
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
            {
                if !allow_quotelike_apostrophe
                    && matches!(s.as_str(), "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y")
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
        if ch.is_ascii_alphabetic() || ch == '_' {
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
            if let Some(c) = self.bump() {
                return format!("^{}", c);
            }
            return "^".to_owned();
        }
        // Single punctuation variable (`$_`, `$!`, `$@`, `$$`, `$/`, `$\`, `$,`, `$"`, `$|`, `$.`, `$&`, `` $` ``, `$'`, `$+`, `$?`, `$]`, etc.)
        if matches!(
            ch,
            '_' | '!' | '@' | '?' | '$' | '.' | '/' | '\\' | ',' | '"' | '|' | '&' | '`' | '\''
                | '+' | '-' | ']' | '[' | ';' | ':' | '<' | '>' | '%' | '=' | '~' | '#' | '*'
        ) {
            self.bump();
            return ch.to_string();
        }
        String::new()
    }

    fn lex_word_or_quotelike(&mut self, expect: bool) -> Result<TokenKind, String> {
        let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
        let after_sub = matches!(self.prev_word.as_deref(), Some("sub"));
        let word = self.read_qualified_ident_inner(after_arrow || after_sub);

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

        // Check if followed by `=>` (fat comma auto-quotes left bareword!)
        let saved = self.pos;
        let saved_line = self.line;
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' {
                self.bump();
            } else {
                break;
            }
        }
        let followed_by_fat_arrow = self.peek() == Some('=') && self.peek_at(1) == Some('>');
        let followed_by_paren = self.peek() == Some('(');
        let after_ws_char = self.peek();
        self.pos = saved;
        self.line = saved_line;

        if !followed_by_fat_arrow && (expect || self.prev_word.as_deref() == Some("=~") || matches!(word.as_str(), "s" | "tr" | "y" | "m" | "qr" | "q" | "qq" | "qw" | "qx")) {
            // Check quote-like operators
            let is_quote_op = match word.as_str() {
                "q" | "qq" | "qw" | "qx" | "m" | "qr" | "s" | "tr" | "y" => {
                    // Do not treat `m->foo` or `q => 1` or `q = 1` as quote-like op
                    match after_ws_char {
                        Some('=') => self.peek_after_ws_at(1) != Some('>') && self.peek_after_ws_at(1) != Some('='),
                        Some('-') => self.peek_after_ws_at(1) != Some('>'),
                        Some(':') | Some(',') | Some(';') | Some(')') | Some('}') | Some(']') => false,
                        Some(c) if c.is_ascii_alphanumeric() || c == '_' => false,
                        Some(_) => true,
                        None => false,
                    }
                }
                _ => false,
            };

            // Only treat bare `q`/`m`/etc. as quote-like if not preceded by `->`
            let after_arrow = matches!(self.tokens.last().map(|t| &t.kind), Some(TokenKind::Arrow));
            // Also don't treat `sub s { ... }` as s///
            let after_sub = matches!(self.prev_word.as_deref(), Some("sub"));
            if is_quote_op && !after_arrow && !after_sub && !word.contains("::") {
                let kind = self.read_quotelike(&word)?;
                self.expect_term = false;
                self.prev_word = None;
                return Ok(kind);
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

        self.expect_term = matches!(
            word.as_str(),
            "return" | "print" | "say" | "printf" | "die" | "warn" | "if" | "unless" | "while"
                | "until" | "for" | "foreach" | "and" | "or" | "xor" | "not" | "eq" | "ne"
                | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "my" | "our" | "state" | "local"
                | "use" | "no" | "require" | "eval" | "do" | "ref" | "defined" | "undef"
                | "push" | "pop" | "shift" | "unshift" | "splice" | "scalar" | "keys"
                | "values" | "each" | "exists" | "delete" | "sort" | "map" | "grep"
                | "join" | "split" | "reverse" | "chomp" | "chop" | "length" | "substr"
                | "open" | "close" | "read" | "seek" | "tell" | "eof" | "binmode" | "select"
                | "bless" | "system" | "exec" | "exit" | "sleep" | "hex" | "oct" | "chr"
                | "ord" | "lc" | "uc" | "lcfirst" | "ucfirst" | "fc" | "abs" | "int" | "sqrt"
                | "sin" | "cos" | "atan2" | "exp" | "log" | "rand" | "srand" | "sprintf"
                | "index" | "rindex" | "quotemeta" | "pack" | "unpack" | "stat" | "lstat"
                | "unlink" | "rename" | "mkdir" | "rmdir" | "chdir" | "chmod" | "opendir"
                | "readdir" | "closedir" | "glob" | "caller" | "localtime" | "gmtime"
                | "last" | "next" | "redo" | "goto" | "new" | "package" | "sub" | "elsif"
        );

        Ok(TokenKind::Ident(word))
    }

    fn peek_after_ws_at(&self, offset: usize) -> Option<char> {
        let mut i = self.pos;
        while let Some(&c) = self.chars.get(i) {
            if c == ' ' || c == '\t' {
                i += 1;
            } else {
                break;
            }
        }
        self.chars.get(i + offset).copied()
    }

    fn read_quotelike(&mut self, op: &str) -> Result<TokenKind, String> {
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
        let Some(open) = self.peek() else {
            return Err(format!("Unexpected EOF after quote-like operator '{}'", op));
        };
        let (close, paired) = matching_delim(open);
        let interpolate = open != '\'';

        match op {
            "q" => {
                let s = self.read_delimited_raw(open, close, false)?;
                Ok(TokenKind::Str(s))
            }
            "qq" => {
                let raw = self.read_delimited_raw(open, close, true)?;
                Ok(TokenKind::InterpStr(tokenize_interp_str(&raw)))
            }
            "qw" => {
                let raw = self.read_delimited_raw(open, close, false)?;
                let words: Vec<String> = raw
                    .split_whitespace()
                    .map(|w| w.to_owned())
                    .collect();
                Ok(TokenKind::Qw(words))
            }
            "qx" => {
                let raw = self.read_delimited_raw(open, close, interpolate)?;
                if interpolate {
                    Ok(TokenKind::Qx(tokenize_interp_str(&raw)))
                } else {
                    Ok(TokenKind::Qx(vec![RawInterpPart::Lit(raw)]))
                }
            }
            "m" => {
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let flags = self.read_regex_flags();
                Ok(TokenKind::Regex {
                    pattern,
                    interpolate,
                    flags,
                })
            }
            "qr" => {
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let flags = self.read_regex_flags();
                Ok(TokenKind::Qr {
                    pattern,
                    interpolate,
                    flags,
                })
            }
            "s" => {
                let pattern = self.read_delimited_regex_body(open, close, paired)?;
                let (replace, replace_interp) = if paired {
                    while let Some(c) = self.peek() {
                        if c.is_ascii_whitespace() {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let Some(open2) = self.peek() else {
                        return Err("Unexpected EOF in s/// replacement".to_owned());
                    };
                    let (close2, _) = matching_delim(open2);
                    let r = self.read_delimited_raw(open2, close2, open2 != '\'')?;
                    (r, open2 != '\'')
                } else {
                    let r = self.read_until_delim(close, true)?;
                    (r, interpolate)
                };
                let flags = self.read_regex_flags();
                if flags.contains('e') && !replace.contains('\n') && replace.contains("<<") {
                    let chars: Vec<char> = replace.chars().collect();
                    let mut i = 0usize;
                    while i + 2 < chars.len() {
                        if chars[i] == '<'
                            && chars[i + 1] == '<'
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
                            let q = match chars.get(j).copied() {
                                Some(c @ ('\'' | '"')) => {
                                    j += 1;
                                    Some(c)
                                }
                                _ => None,
                            };
                            let d_start = j;
                            while let Some(&c) = chars.get(j) {
                                if c.is_ascii_alphanumeric() || c == '_' {
                                    j += 1;
                                } else {
                                    break;
                                }
                            }
                            let delim_ok = j > d_start
                                && match q {
                                    Some(qc) => chars.get(j) == Some(&qc),
                                    None => true,
                                };
                            if delim_ok {
                                let delimiter: String = chars[d_start..j].iter().collect();
                                self.pending_heredocs.push(PendingHeredoc {
                                    delimiter,
                                    interpolate: false,
                                    indented,
                                    placeholder_idx: usize::MAX,
                                });
                                i = j + usize::from(q.is_some());
                                continue;
                            }
                        }
                        i += 1;
                    }
                }
                Ok(TokenKind::Subst {
                    pattern,
                    pattern_interp: interpolate,
                    replace,
                    replace_interp,
                    flags,
                })
            }
            "tr" | "y" => {
                let search = self.read_delimited_regex_body(open, close, paired)?;
                let replace = if paired {
                    while let Some(c) = self.peek() {
                        if c.is_ascii_whitespace() {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let Some(open2) = self.peek() else {
                        return Err("Unexpected EOF in tr/// replacement".to_owned());
                    };
                    let (close2, _) = matching_delim(open2);
                    self.read_delimited_raw(open2, close2, false)?
                } else {
                    self.read_until_delim(close, false)?
                };
                let flags = self.read_regex_flags();
                Ok(TokenKind::Translit {
                    search,
                    replace,
                    flags,
                })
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
            if ch == '\\' {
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
            if ch == '\\' {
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
                            placeholder_idx: usize::MAX,
                        },
                    ));
                }
            }
            if ch == '{' && (code_brace_depth > 0 || out.ends_with("(?")) {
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
        Err(format!("Unterminated regex starting at line {}", start_line))
    }

    fn read_until_delim(&mut self, close: char, keep_escapes: bool) -> Result<String, String> {
        let start_line = self.line;
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\\' {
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
        let pattern = self.read_delimited_regex_body('/', '/', false)?;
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

    fn read_heredoc_header(&mut self) -> Result<String, String> {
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
        let delimiter = if let Some(q @ ('\'' | '"')) = self.peek() {
            self.bump();
            if q == '\'' {
                interpolate = false;
            }
            let mut d = String::new();
            while let Some(c) = self.bump() {
                if c == q {
                    break;
                }
                d.push(c);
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
        let placeholder_idx = self.next_heredoc_id;
        self.next_heredoc_id += 1;
        self.pending_heredocs.push(PendingHeredoc {
            delimiter,
            interpolate,
            indented,
            placeholder_idx,
        });
        Ok(format!("\x00HEREDOC:{}", placeholder_idx))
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

    fn read_diamond(&mut self) -> Result<String, String> {
        self.bump(); // <
        let mut inner = String::new();
        while let Some(c) = self.bump() {
            if c == '>' {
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
        if ch == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => lit.push('\n'),
                'r' => lit.push('\r'),
                't' => lit.push('\t'),
                'f' => lit.push('\x0c'),
                'b' => lit.push('\x08'),
                'a' => lit.push('\x07'),
                'e' => lit.push('\x1b'),
                '0' => lit.push('\0'),
                'x' => {
                    if i + 1 < chars.len() && chars[i + 1] == '{' {
                        let start = i + 2;
                        let mut end = start;
                        while end < chars.len() && chars[end] != '}' {
                            end += 1;
                        }
                        let hex: String = chars[start..end].iter().collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(code) {
                                lit.push(c);
                            }
                        }
                        i = end;
                    } else {
                        let mut hex = String::new();
                        for _ in 0..2 {
                            if i + 1 < chars.len() && chars[i + 1].is_ascii_hexdigit() {
                                i += 1;
                                hex.push(chars[i]);
                            }
                        }
                        if let Ok(code) = u8::from_str_radix(&hex, 16) {
                            lit.push(code as char);
                        }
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
                other => lit.push(other),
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
                    parts.push(RawInterpPart::VarScalar(inner));
                    i = end;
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
            // $$ref scalar deref interpolation
            if next == '$'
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
                parts.push(RawInterpPart::ExprCode(format!("$${}", name)));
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
            // $name, $a[0], $h{k}, $r->[0], $1, $_, etc.
            if next.is_ascii_alphanumeric()
                || next == '_'
                || matches!(
                    next,
                    '!' | '@' | '?' | '.' | '/' | '\\' | ',' | '"' | '|' | '&' | '`' | '\'' | '+'
                        | ']'
                )
            {
                if !lit.is_empty() {
                    parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
                }
                let start = i;
                i += 1;
                let mut name = String::new();
                if next.is_ascii_alphabetic() || next == '_' {
                    while i < chars.len() {
                        if chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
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
                            && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
                        {
                            name.push_str("::");
                            i += 1;
                        } else {
                            break;
                        }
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

        if ch == '@' && i + 1 < chars.len() && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_') {
            if !lit.is_empty() {
                parts.push(RawInterpPart::Lit(std::mem::take(&mut lit)));
            }
            i += 1;
            let mut name = String::new();
            while i < chars.len() {
                if chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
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
            parts.push(RawInterpPart::VarArray(name));
            continue;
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

/// Apply Perl `\u`, `\l`, `\U...\E`, `\L...\E`, `\Q...\E` case modes to a sequence of evaluated pieces.
pub fn apply_case_modes(parts: Vec<(Option<CaseMode>, String)>) -> String {
    let mut out = String::new();
    let mut upper_all = false;
    let mut lower_all = false;
    let mut quote_meta = false;
    let mut upper_next = false;
    let mut lower_next = false;

    for (mode, text) in parts {
        if let Some(m) = mode {
            match m {
                CaseMode::UpperNext => upper_next = true,
                CaseMode::LowerNext => lower_next = true,
                CaseMode::UpperAll => {
                    upper_all = true;
                    lower_all = false;
                }
                CaseMode::LowerAll => {
                    lower_all = true;
                    upper_all = false;
                }
                CaseMode::QuoteMeta => quote_meta = true,
                CaseMode::End => {
                    upper_all = false;
                    lower_all = false;
                    quote_meta = false;
                }
            }
            continue;
        }
        for ch in text.chars() {
            let mut c_str = if upper_next {
                upper_next = false;
                ch.to_uppercase().to_string()
            } else if lower_next {
                lower_next = false;
                ch.to_lowercase().to_string()
            } else if upper_all {
                ch.to_uppercase().to_string()
            } else if lower_all {
                ch.to_lowercase().to_string()
            } else {
                ch.to_string()
            };
            if quote_meta {
                let mut q = String::new();
                for qc in c_str.chars() {
                    if !qc.is_ascii_alphanumeric() && qc != '_' {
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
