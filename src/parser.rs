use rustc_hash::{FxHashMap, FxHashSet};
use crate::ast::*;
use crate::lexer::{Lexer, RawInterpPart, Token, TokenKind};

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    data_section: Option<String>,
    declared_subs: FxHashSet<String>,
    sub_protos: FxHashMap<String, String>,
    current_package: String,
    expr_depth: usize,
}

impl Parser {
    pub fn parse_source(source: &str) -> Result<Program, String> {
        Self::parse_source_with_subs(source, &[])
    }

    pub fn parse_source_with_subs(source: &str, extra_subs: &[String]) -> Result<Program, String> {
        let (tokens, data_section) = Lexer::new(source).tokenize_all()?;
        let mut declared_subs = FxHashSet::default();
        for s in extra_subs {
            declared_subs.insert(s.clone());
        }
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs,
            sub_protos: FxHashMap::default(),
            current_package: "main".to_owned(),
            expr_depth: 0,
        };
        let stmts = parser.parse_stmts(false)?;
        Ok(Program {
            stmts,
            data_section: parser.data_section,
        })
    }

    pub fn parse_expr_source(source: &str) -> Result<Expr, String> {
        let (tokens, data_section) = Lexer::new(source).tokenize_all()?;
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: FxHashSet::default(),
            sub_protos: FxHashMap::default(),
            current_package: "main".to_owned(),
            expr_depth: 0,
        };
        let expr = parser.parse_expr(0)?;
        if !parser.at(&TokenKind::Eof) {
            return Err(format!(
                "Syntax error near {:?} at line {}",
                parser.peek().kind,
                parser.peek().line
            ));
        }
        Ok(expr)
    }

    #[inline]
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    #[inline]
    fn peek_at(&self, off: usize) -> &Token {
        self.tokens
            .get(self.pos + off)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    #[inline]
    fn line(&self) -> u32 {
        self.peek().line
    }

    #[inline]
    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    #[inline]
    fn at(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(&self.peek().kind) == std::mem::discriminant(kind)
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.at(kind) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, msg: &str) -> Result<Token, String> {
        if self.at(kind) {
            Ok(self.bump())
        } else {
            Err(format!(
                "Syntax error at line {}: expected {}, got {:?}",
                self.line(),
                msg,
                self.peek().kind
            ))
        }
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(&self.peek().kind, TokenKind::Ident(s) if s == w)
    }

    fn eat_word(&mut self, w: &str) -> bool {
        if self.is_word(w) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn parse_stmts(&mut self, stop_at_rbrace: bool) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::Eof) {
            if stop_at_rbrace && self.at(&TokenKind::RBrace) {
                break;
            }
            if self.eat(&TokenKind::Semi) {
                continue;
            }
            let stmt = self.parse_stmt()?;
            stmts.push(stmt);
        }
        Ok(stmts)
    }

    fn looks_like_hashref_stmt(&self) -> bool {
        let Some(first) = self.tokens.get(self.pos + 1) else {
            return false;
        };
        if matches!(first.kind, TokenKind::RBrace) {
            return matches!(
                self.tokens.get(self.pos + 2).map(|t| &t.kind),
                Some(
                    TokenKind::RBrace
                        | TokenKind::Arrow
                        | TokenKind::RParen
                        | TokenKind::Comma
                        | TokenKind::FatArrow
                )
            );
        }
        if let TokenKind::Ident(w) = &first.kind {
            if matches!(
                w.as_str(),
                "my" | "our"
                    | "local"
                    | "state"
                    | "if"
                    | "unless"
                    | "while"
                    | "until"
                    | "for"
                    | "foreach"
                    | "sub"
                    | "package"
                    | "use"
                    | "no"
                    | "return"
                    | "last"
                    | "next"
                    | "redo"
                    | "BEGIN"
                    | "END"
                    | "INIT"
                    | "CHECK"
                    | "eval"
                    | "do"
                    | "print"
                    | "say"
                    | "die"
                    | "warn"
                    | "open"
                    | "close"
                    | "push"
                    | "pop"
                    | "shift"
                    | "unshift"
                    | "splice"
                    | "delete"
                    | "undef"
            ) {
                return false;
            }
        }
        let mut brace_d = 1usize;
        let mut paren_d = 0usize;
        let mut brack_d = 0usize;
        let mut saw_fat_arrow = false;
        let mut i = self.pos + 1;
        let mut close_idx = None;
        while let Some(tok) = self.tokens.get(i) {
            match &tok.kind {
                TokenKind::LBrace => brace_d += 1,
                TokenKind::RBrace => {
                    brace_d -= 1;
                    if brace_d == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                TokenKind::LParen => paren_d += 1,
                TokenKind::RParen => paren_d = paren_d.saturating_sub(1),
                TokenKind::LBracket => brack_d += 1,
                TokenKind::RBracket => brack_d = brack_d.saturating_sub(1),
                _ if brace_d == 1 && paren_d == 0 && brack_d == 0 => match &tok.kind {
                    TokenKind::Semi
                    | TokenKind::Eq
                    | TokenKind::PlusEq
                    | TokenKind::MinusEq
                    | TokenKind::StarEq
                    | TokenKind::SlashEq
                    | TokenKind::PercentEq
                    | TokenKind::StarStarEq
                    | TokenKind::DotEq
                    | TokenKind::XEq
                    | TokenKind::AndAndEq
                    | TokenKind::OrOrEq
                    | TokenKind::SlashSlashEq
                    | TokenKind::AmpEq
                    | TokenKind::BitOrEq
                    | TokenKind::BitXorEq
                    | TokenKind::ShlEq
                    | TokenKind::ShrEq => return false,
                    TokenKind::FatArrow => saw_fat_arrow = true,
                    _ => {}
                },
                _ => {}
            }
            i += 1;
        }
        let Some(ci) = close_idx else {
            return false;
        };
        match self.tokens.get(ci + 1).map(|t| &t.kind) {
            Some(TokenKind::Ident(w)) if w == "continue" => false,
            Some(TokenKind::Arrow) => true,
            _ => saw_fat_arrow,
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        let line = self.line();
        self.expr_depth += 1;
        if self.expr_depth > 128 {
            self.expr_depth -= 1;
            return Err(format!("Block nested too deeply at line {}", line));
        }
        let saved_pkg = self.current_package.clone();
        let res = (|| {
            self.expect(&TokenKind::LBrace, "'{'")?;
            let stmts = self.parse_stmts(true)?;
            self.expect(&TokenKind::RBrace, "'}'")?;
            Ok(stmts)
        })();
        self.current_package = saved_pkg;
        self.expr_depth -= 1;
        res
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        self.expr_depth += 1;
        if self.expr_depth > 128 {
            self.expr_depth -= 1;
            return Err(format!("Statement nested too deeply at line {}", line));
        }
        let res = self.parse_stmt_inner();
        self.expr_depth -= 1;
        res
    }

    #[cold]
    #[inline(never)]
    fn parse_given_when_stmt(&mut self, line: u32) -> Result<Option<Stmt>, String> {
        if self.is_word("given") && matches!(self.peek_at(1).kind, TokenKind::LParen) {
            self.bump();
            self.expect(&TokenKind::LParen, "'('")?;
            let topic = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::Given { topic, body },
                line,
            }));
        }
        if self.is_word("when") && matches!(self.peek_at(1).kind, TokenKind::LParen) {
            self.bump();
            self.expect(&TokenKind::LParen, "'('")?;
            let cond = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::When { cond, body },
                line,
            }));
        }
        if self.is_word("default") && matches!(self.peek_at(1).kind, TokenKind::LBrace) {
            self.bump();
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::Default { body },
                line,
            }));
        }
        if self.is_word("break")
            && matches!(
                self.peek_at(1).kind,
                TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
            )
        {
            self.bump();
            self.eat(&TokenKind::Semi);
            return Ok(Some(Stmt {
                kind: StmtKind::Break,
                line,
            }));
        }
        if self.is_word("continue")
            && matches!(
                self.peek_at(1).kind,
                TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
            )
        {
            self.bump();
            self.eat(&TokenKind::Semi);
            return Ok(Some(Stmt {
                kind: StmtKind::ContinueWhen,
                line,
            }));
        }
        Ok(None)
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        if let TokenKind::LineFile(fname) = self.peek().kind.clone() {
            self.bump();
            return Ok(Stmt {
                kind: StmtKind::SetFile(fname),
                line,
            });
        }
        if let TokenKind::FormatDecl { name, body } = self.peek().kind.clone() {
            self.bump();
            let lines = parse_format_body(&body, line)?;
            return Ok(Stmt {
                kind: StmtKind::FormatDef { name, lines },
                line,
            });
        }
        if self.eat(&TokenKind::Semi) {
            return Ok(Stmt {
                kind: StmtKind::Empty,
                line,
            });
        }

        // Check label `LABEL: stmt`
        if let TokenKind::Ident(name) = self.peek().kind.clone() {
            if matches!(self.peek_at(1).kind, TokenKind::Colon)
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !matches!(
                    name.as_str(),
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "sub" | "package"
                        | "use" | "no" | "BEGIN" | "END" | "INIT" | "CHECK"
                )
            {
                self.bump(); // ident
                self.bump(); // :
                let inner = self.parse_stmt()?;
                let inner = match inner.kind {
                    StmtKind::While {
                        cond,
                        body,
                        continue_block,
                        negated,
                        label: _,
                    } => Stmt {
                        kind: StmtKind::While {
                            cond,
                            body,
                            continue_block,
                            negated,
                            label: Some(name),
                        },
                        line,
                    },
                    StmtKind::CFor {
                        init,
                        cond,
                        step,
                        body,
                        continue_block,
                        label: _,
                    } => Stmt {
                        kind: StmtKind::CFor {
                            init,
                            cond,
                            step,
                            body,
                            continue_block,
                            label: Some(name),
                        },
                        line,
                    },
                    StmtKind::Foreach {
                        var,
                        decl,
                        list,
                        body,
                        continue_block,
                        label: _,
                    } => Stmt {
                        kind: StmtKind::Foreach {
                            var,
                            decl,
                            list,
                            body,
                            continue_block,
                            label: Some(name),
                        },
                        line,
                    },
                    _ => Stmt {
                        kind: StmtKind::Labeled {
                            label: name,
                            stmt: Box::new(inner),
                        },
                        line,
                    },
                };
                return Ok(inner);
            }
        }

        // Compound statements
        if self.at(&TokenKind::LBrace) && !self.looks_like_hashref_stmt() {
            let body = self.parse_block()?;
            if self.eat_word("continue") {
                let continue_block = self.parse_block()?;
                return Ok(Stmt {
                    kind: StmtKind::BlockContinue {
                        body,
                        continue_block,
                    },
                    line,
                });
            }
            return Ok(Stmt {
                kind: StmtKind::Block(body),
                line,
            });
        }
        if self.is_word("if") {
            return self.parse_if(false);
        }
        if self.is_word("unless") {
            return self.parse_if(true);
        }
        if self.is_word("while") {
            return self.parse_while(false);
        }
        if self.is_word("until") {
            return self.parse_while(true);
        }
        if self.is_word("for") || self.is_word("foreach") {
            return self.parse_for();
        }
        if self.is_word("given")
            || self.is_word("when")
            || self.is_word("default")
            || self.is_word("break")
            || self.is_word("continue")
        {
            if let Some(stmt) = self.parse_given_when_stmt(line)? {
                return Ok(stmt);
            }
        }
        if self.is_word("sub") {
            // Distinguish `sub name { ... }` from anonymous `sub { ... }` expression
            if matches!(self.peek_at(1).kind, TokenKind::Ident(_)) {
                return self.parse_sub_def();
            }
        }
        if self.is_word("BEGIN")
            || self.is_word("END")
            || self.is_word("INIT")
            || self.is_word("CHECK")
        {
            let phase = match self.bump().kind {
                TokenKind::Ident(s) => s,
                _ => unreachable!(),
            };
            let body = self.parse_block()?;
            return Ok(Stmt {
                kind: StmtKind::PhaseBlock { phase, body },
                line,
            });
        }
        if self.is_word("package") {
            return self.parse_package();
        }
        if self.is_word("use") {
            return self.parse_use(false);
        }
        if self.is_word("no") {
            return self.parse_use(true);
        }

        // Expression statement (possibly with trailing modifier: `expr if cond;`)
        let expr = self.parse_expr(0)?;
        let mut stmt = Stmt {
            kind: StmtKind::Expr(expr),
            line,
        };

        // Trailing statement modifiers
        loop {
            let mod_kind = if self.eat_word("if") {
                Some(ModifierKind::If)
            } else if self.eat_word("unless") {
                Some(ModifierKind::Unless)
            } else if self.eat_word("while") {
                Some(ModifierKind::While)
            } else if self.eat_word("until") {
                Some(ModifierKind::Until)
            } else if self.eat_word("for") || self.eat_word("foreach") {
                Some(ModifierKind::For)
            } else {
                None
            };
            if let Some(mk) = mod_kind {
                let cond = self.parse_expr(0)?;
                stmt = Stmt {
                    kind: StmtKind::Modifier {
                        stmt: Box::new(stmt),
                        kind: mk,
                        expr: cond,
                    },
                    line,
                };
            } else {
                break;
            }
        }

        if !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            self.eat(&TokenKind::Semi);
        }
        Ok(stmt)
    }

    fn parse_if(&mut self, is_unless: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // if/unless
        self.expect(&TokenKind::LParen, "'('")?;
        let cond = self.parse_expr(0)?;
        self.expect(&TokenKind::RParen, "')'")?;
        let then_block = self.parse_block()?;
        let mut elsifs = Vec::new();
        while self.eat_word("elsif") {
            self.expect(&TokenKind::LParen, "'('")?;
            let ec = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "')'")?;
            let eb = self.parse_block()?;
            elsifs.push((ec, eb));
        }
        if self.is_word("elseif") {
            return Err(format!("elseif should be elsif at line {}", self.line()));
        }
        let else_block = if self.eat_word("else") {
            Some(self.parse_block()?)
        } else {
            None
        };
        Ok(Stmt {
            kind: if is_unless {
                StmtKind::Unless {
                    cond,
                    then_block,
                    elsifs,
                    else_block,
                }
            } else {
                StmtKind::If {
                    cond,
                    then_block,
                    elsifs,
                    else_block,
                }
            },
            line,
        })
    }

    fn parse_while(&mut self, negated: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump();
        self.expect(&TokenKind::LParen, "'('")?;
        let cond = self.parse_expr(0)?;
        self.expect(&TokenKind::RParen, "')'")?;
        let body = self.parse_block()?;
        let continue_block = if self.eat_word("continue") {
            Some(self.parse_block()?)
        } else {
            None
        };
        Ok(Stmt {
            kind: StmtKind::While {
                cond,
                body,
                continue_block,
                negated,
                label: None,
            },
            line,
        })
    }

    fn parse_for(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // for/foreach

        // Check foreach with explicit loop variable: `for my $x (@list)` or `for $x (@list)`
        let mut decl = None;
        let mut var = None;
        if self.is_word("my") || self.is_word("our") || self.is_word("local") || self.is_word("state") {
            decl = Some(match self.bump().kind {
                TokenKind::Ident(s) => match s.as_str() {
                    "my" => DeclKind::My,
                    "our" => DeclKind::Our,
                    "local" => DeclKind::Local,
                    "state" => DeclKind::State,
                    _ => DeclKind::My,
                },
                _ => DeclKind::My,
            });
            let v = self.parse_primary()?;
            var = Some(v);
        } else if matches!(self.peek().kind, TokenKind::VarScalar(_)) {
            let v = self.parse_primary()?;
            var = Some(v);
        }

        if var.is_some() {
            self.expect(&TokenKind::LParen, "'('")?;
            let list = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            let continue_block = if self.eat_word("continue") {
                Some(self.parse_block()?)
            } else {
                None
            };
            return Ok(Stmt {
                kind: StmtKind::Foreach {
                    var,
                    decl,
                    list,
                    body,
                    continue_block,
                    label: None,
                },
                line,
            });
        }

        // Distinguish C-style `for (init; cond; step)` from `for (@list)`
        self.expect(&TokenKind::LParen, "'('")?;
        if self.is_c_for_header() {
            let init = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(self.parse_expr(0)?)
            };
            self.expect(&TokenKind::Semi, "';'")?;
            let cond = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(self.parse_expr(0)?)
            };
            self.expect(&TokenKind::Semi, "';'")?;
            let step = if self.at(&TokenKind::RParen) {
                None
            } else {
                Some(self.parse_expr(0)?)
            };
            self.expect(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            let continue_block = if self.eat_word("continue") {
                Some(self.parse_block()?)
            } else {
                None
            };
            Ok(Stmt {
                kind: StmtKind::CFor {
                    init,
                    cond,
                    step,
                    body,
                    continue_block,
                    label: None,
                },
                line,
            })
        } else {
            let list = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            let continue_block = if self.eat_word("continue") {
                Some(self.parse_block()?)
            } else {
                None
            };
            Ok(Stmt {
                kind: StmtKind::Foreach {
                    var: None,
                    decl: None,
                    list,
                    body,
                    continue_block,
                    label: None,
                },
                line,
            })
        }
    }

    fn is_c_for_header(&self) -> bool {
        let mut depth = 0i32;
        let mut i = self.pos;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                TokenKind::Semi if depth == 0 => return true,
                TokenKind::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    fn parse_sub_def(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // sub
        let name = match self.bump().kind {
            TokenKind::Ident(s) => s,
            other => {
                return Err(format!(
                    "Expected sub name at line {}, got {:?}",
                    line, other
                ))
            }
        };
        let proto = self.maybe_parse_proto();
        // Skip optional subroutine attributes like `:lvalue`
        if self.eat(&TokenKind::Colon) {
            while let TokenKind::Ident(_) = self.peek().kind {
                self.bump();
                if self.eat(&TokenKind::LParen) {
                    let mut d = 1;
                    while d > 0 && !self.at(&TokenKind::Eof) {
                        if self.eat(&TokenKind::LParen) {
                            d += 1;
                        } else if self.eat(&TokenKind::RParen) {
                            d -= 1;
                        } else {
                            self.bump();
                        }
                    }
                }
            }
        }
        // Forward declaration `sub foo;`
        self.declared_subs.insert(name.clone());
        if !name.contains("::") && self.current_package != "main" {
            self.declared_subs
                .insert(format!("{}::{}", self.current_package, name));
        }
        if let Some(ref p) = proto {
            self.sub_protos.insert(name.clone(), p.clone());
            if !name.contains("::") {
                self.sub_protos
                    .insert(format!("{}::{}", self.current_package, name), p.clone());
            }
        }
        if self.eat(&TokenKind::Semi) {
            return Ok(Stmt {
                kind: StmtKind::Empty,
                line,
            });
        }
        let body = self.parse_block()?;
        Ok(Stmt {
            kind: StmtKind::SubDef { name, proto, body },
            line,
        })
    }

    fn maybe_parse_proto(&mut self) -> Option<String> {
        if !self.at(&TokenKind::LParen) {
            return None;
        }
        self.bump();
        let mut proto = String::new();
        let mut depth = 1;
        while depth > 0 && !self.at(&TokenKind::Eof) {
            let t = self.bump();
            match t.kind {
                TokenKind::LParen => {
                    depth += 1;
                    proto.push('(');
                }
                TokenKind::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        proto.push(')');
                    }
                }
                TokenKind::Dollar => proto.push('$'),
                TokenKind::At => proto.push('@'),
                TokenKind::Percent => proto.push('%'),
                TokenKind::Amp => proto.push('&'),
                TokenKind::Star => proto.push('*'),
                TokenKind::Backslash => proto.push('\\'),
                TokenKind::Semi => proto.push(';'),
                TokenKind::LBracket => proto.push('['),
                TokenKind::RBracket => proto.push(']'),
                TokenKind::Plus => proto.push('+'),
                TokenKind::VarScalar(n) => {
                    proto.push('$');
                    proto.push_str(&n);
                }
                TokenKind::VarArray(n) => {
                    proto.push('@');
                    proto.push_str(&n);
                }
                TokenKind::VarHash(n) => {
                    proto.push('%');
                    proto.push_str(&n);
                }
                TokenKind::VarCode(n) => {
                    proto.push('&');
                    proto.push_str(&n);
                }
                TokenKind::VarGlob(n) => {
                    proto.push('*');
                    proto.push_str(&n);
                }
                TokenKind::Ident(s) => proto.push_str(&s),
                _ => {}
            }
        }
        Some(proto)
    }

    fn parse_package(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // package
        let name = match self.bump().kind {
            TokenKind::Ident(s) => s,
            other => {
                return Err(format!(
                    "Expected package name at line {}, got {:?}",
                    line, other
                ))
            }
        };
        let version = match &self.peek().kind {
            TokenKind::Float(f) => {
                let s = f.to_string();
                self.bump();
                Some(s)
            }
            TokenKind::Int(i) => {
                let s = i.to_string();
                self.bump();
                Some(s)
            }
            _ => None,
        };
        let block = if self.at(&TokenKind::LBrace) {
            let saved_pkg = std::mem::replace(&mut self.current_package, name.clone());
            let b = self.parse_block();
            self.current_package = saved_pkg;
            Some(b?)
        } else {
            self.eat(&TokenKind::Semi);
            self.current_package = name.clone();
            None
        };
        Ok(Stmt {
            kind: StmtKind::Package {
                name,
                version,
                block,
            },
            line,
        })
    }

    fn parse_use(&mut self, negated: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // use/no
        let mut version = None;
        let module = match self.peek().kind.clone() {
            TokenKind::Ident(s) => {
                self.bump();
                // Check `use v5.34;` / `use v5.22;`
                if s.starts_with('v') && s[1..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let mut full = s.clone();
                    while self.eat(&TokenKind::Dot) {
                        if let TokenKind::Int(n) = self.peek().kind {
                            self.bump();
                            full.push('.');
                            full.push_str(&n.to_string());
                        } else {
                            break;
                        }
                    }
                    version = Some(full.clone());
                    full
                } else {
                    s
                }
            }
            TokenKind::Str(v) => {
                self.bump();
                version = Some(v.clone());
                v
            }
            TokenKind::Float(f) => {
                self.bump();
                let v = f.to_string();
                version = Some(v.clone());
                v
            }
            TokenKind::Int(i) => {
                self.bump();
                let v = i.to_string();
                version = Some(v.clone());
                v
            }
            other => {
                return Err(format!(
                    "Expected module name after use/no at line {}, got {:?}",
                    line, other
                ))
            }
        };
        let args = if self.at(&TokenKind::Semi) || self.at(&TokenKind::RBrace) || self.at(&TokenKind::Eof) {
            None
        } else {
            Some(self.parse_expr(0)?)
        };
        if !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            self.eat(&TokenKind::Semi);
        }
        if !negated && module == "constant" {
            if let Some(ref expr) = args {
                match &expr.kind {
                    ExprKind::Binary {
                        op: BinOp::Comma, ..
                    } => {
                        let mut cur = expr;
                        while let ExprKind::Binary {
                            op: BinOp::Comma,
                            lhs,
                            ..
                        } = &cur.kind
                        {
                            cur = lhs;
                        }
                        if let ExprKind::Str(cname) | ExprKind::Bareword(cname) = &cur.kind {
                            self.declared_subs.insert(cname.clone());
                            self.sub_protos.insert(cname.clone(), String::new());
                        }
                    }
                    ExprKind::HashRef(items) => {
                        for k in items.iter().step_by(2) {
                            if let ExprKind::Str(cname) | ExprKind::Bareword(cname) = &k.kind {
                                self.declared_subs.insert(cname.clone());
                                self.sub_protos.insert(cname.clone(), String::new());
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if !negated && module == "subs" {
            if let Some(ref expr) = args {
                match &expr.kind {
                    ExprKind::Qw(names) => {
                        for n in names {
                            self.declared_subs.insert(n.clone());
                        }
                    }
                    ExprKind::Str(n) => {
                        self.declared_subs.insert(n.clone());
                    }
                    ExprKind::List(items) => {
                        for it in items {
                            if let ExprKind::Str(n) = &it.kind {
                                self.declared_subs.insert(n.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(Stmt {
            kind: StmtKind::Use {
                negated,
                module,
                version,
                args,
            },
            line,
        })
    }

    // =========================================================================
    // Pratt Expression Parser respecting classic Perl 5 precedence
    // =========================================================================

    pub fn parse_expr(&mut self, min_bp: u8) -> Result<Expr, String> {
        self.expr_depth += 1;
        if self.expr_depth > 128 {
            self.expr_depth -= 1;
            return Err("Expression nested too deeply".to_owned());
        }
        let res = self.parse_expr_inner(min_bp);
        self.expr_depth -= 1;
        res
    }

    fn parse_expr_inner(&mut self, min_bp: u8) -> Result<Expr, String> {
        let mut lhs = self.parse_prefix_expr()?;

        loop {
            let line = self.line();
            // Postfix operators (arrow, indexing, call, ++, --)
            if self.eat(&TokenKind::Arrow) {
                lhs = self.parse_arrow_postfix(lhs, line)?;
                continue;
            }
            if self.eat(&TokenKind::PlusPlus) {
                lhs = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::PostInc,
                        operand: Box::new(lhs),
                    },
                    line,
                };
                continue;
            }
            if self.eat(&TokenKind::MinusMinus) {
                lhs = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::PostDec,
                        operand: Box::new(lhs),
                    },
                    line,
                };
                continue;
            }
            // Subscripting: `$a[i]`, `$h{k}`, `@a[1,2]`, `@h{a,b}`, `%h{@k}`, `%a[@i]`, `(expr)[idx]`
            if self.at(&TokenKind::LBracket)
                && matches!(
                    lhs.kind,
                    ExprKind::Var { .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Slice { .. }
                        | ExprKind::Deref { .. }
                        | ExprKind::List(_)
                        | ExprKind::Qw(_)
                        | ExprKind::Map { .. }
                        | ExprKind::Grep { .. }
                        | ExprKind::Sort { .. }
                        | ExprKind::Call { .. }
                )
            {
                self.bump();
                let idx = self.parse_expr(0)?;
                self.expect(&TokenKind::RBracket, "']'")?;
                lhs = match lhs.kind {
                    ExprKind::Var {
                        sigil: VarSigil::Array,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv: false,
                        },
                        line,
                    },
                    ExprKind::Var {
                        sigil: VarSigil::Hash,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv: true,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Array,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv: false,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Hash,
                        operand,
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(Expr {
                                kind: ExprKind::Deref {
                                    sigil: VarSigil::Array,
                                    operand,
                                },
                                line,
                            }),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv: true,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Scalar,
                        operand,
                    } => Expr {
                        kind: ExprKind::Index {
                            target: operand,
                            index: Box::new(idx),
                            is_hash: false,
                            is_arrow: true,
                        },
                        line,
                    },
                    ExprKind::List(_)
                    | ExprKind::Qw(_)
                    | ExprKind::Map { .. }
                    | ExprKind::Grep { .. }
                    | ExprKind::Sort { .. } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv: false,
                        },
                        line,
                    },
                    _ => Expr {
                        kind: ExprKind::Index {
                            target: Box::new(lhs),
                            index: Box::new(idx),
                            is_hash: false,
                            is_arrow: false,
                        },
                        line,
                    },
                };
                continue;
            }
            if self.at(&TokenKind::LBrace)
                && matches!(
                    lhs.kind,
                    ExprKind::Var { .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Slice { .. }
                        | ExprKind::Deref { .. }
                )
            {
                self.bump();
                let key = self.parse_hash_key_expr()?;
                self.expect(&TokenKind::RBrace, "'}'")?;
                lhs = match lhs.kind {
                    ExprKind::Var {
                        sigil: VarSigil::Array,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv: false,
                        },
                        line,
                    },
                    ExprKind::Var {
                        sigil: VarSigil::Hash,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv: true,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Array,
                        operand,
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(Expr {
                                kind: ExprKind::Deref {
                                    sigil: VarSigil::Hash,
                                    operand,
                                },
                                line,
                            }),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv: false,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Hash,
                        ..
                    } => Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(lhs),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv: true,
                        },
                        line,
                    },
                    ExprKind::Deref {
                        sigil: VarSigil::Scalar,
                        operand,
                    } => Expr {
                        kind: ExprKind::Index {
                            target: operand,
                            index: Box::new(key),
                            is_hash: true,
                            is_arrow: true,
                        },
                        line,
                    },
                    _ => Expr {
                        kind: ExprKind::Index {
                            target: Box::new(lhs),
                            index: Box::new(key),
                            is_hash: true,
                            is_arrow: false,
                        },
                        line,
                    },
                };
                continue;
            }
            // Function call with parens: `foo(a, b)`, `&foo(a, b)`, `&$cb(a, b)`, `&{$expr}(a, b)`
            if self.at(&TokenKind::LParen)
                && matches!(
                    lhs.kind,
                    ExprKind::Bareword(_)
                        | ExprKind::Var { sigil: VarSigil::Code, .. }
                        | ExprKind::Deref { sigil: VarSigil::Code, .. }
                )
            {
                let args = self.parse_paren_args()?;
                lhs = Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(lhs),
                        args,
                        filehandle: None,
                    },
                    line,
                };
                continue;
            }

            // Ternary `?:` (precedence 24, right-assoc)
            if self.at(&TokenKind::Question) {
                let (l_bp, _) = (25, 24);
                if l_bp < min_bp {
                    break;
                }
                self.bump();
                let then_expr = self.parse_expr(0)?;
                self.expect(&TokenKind::Colon, "':'")?;
                let else_expr = self.parse_expr(24)?;
                lhs = Expr {
                    kind: ExprKind::Ternary {
                        cond: Box::new(lhs),
                        then_expr: Box::new(then_expr),
                        else_expr: Box::new(else_expr),
                    },
                    line,
                };
                continue;
            }

            // Fat comma `=>` auto-quotes left bareword
            if self.at(&TokenKind::FatArrow) {
                let (l_bp, r_bp) = (15, 14);
                if l_bp < min_bp {
                    break;
                }
                self.bump();
                autoquote_fat_arrow_lhs(&mut lhs);
                if matches!(
                    self.peek().kind,
                    TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                        | TokenKind::Semi
                        | TokenKind::Eof
                ) {
                    continue;
                }
                let rhs = self.parse_expr(r_bp)?;
                lhs = Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Comma,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    line,
                };
                continue;
            }

            // Binary operator binding powers (matching Perl perlop precedence table)
            let Some((op, l_bp, r_bp)) = self.peek_infix_op() else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.bump();

            if op == BinOp::Comma
                && matches!(
                    self.peek().kind,
                    TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                        | TokenKind::Semi
                        | TokenKind::Eof
                )
            {
                continue;
            }

            // Special handling for `=~` / `!~` with regex/subst/translit
            if matches!(op, BinOp::Match | BinOp::NotMatch) {
                let negated = op == BinOp::NotMatch;
                match self.peek().kind.clone() {
                    TokenKind::Regex {
                        pattern,
                        interpolate,
                        flags,
                    } => {
                        self.bump();
                        let lit = make_regex_lit(pattern, interpolate, flags)?;
                        lhs = Expr {
                            kind: ExprKind::Match {
                                target: Some(Box::new(lhs)),
                                regex: Box::new(lit),
                                negated,
                            },
                            line,
                        };
                        continue;
                    }
                    TokenKind::Subst {
                        pattern,
                        pattern_interp,
                        replace,
                        replace_interp,
                        flags,
                    } => {
                        self.bump();
                        let lit = make_subst_lit(
                            pattern,
                            pattern_interp,
                            replace,
                            replace_interp,
                            flags,
                        )?;
                        lhs = Expr {
                            kind: ExprKind::Subst {
                                target: Some(Box::new(lhs)),
                                subst: Box::new(lit),
                                negated,
                            },
                            line,
                        };
                        continue;
                    }
                    TokenKind::Translit {
                        search,
                        replace,
                        flags,
                    } => {
                        self.bump();
                        lhs = Expr {
                            kind: ExprKind::Translit {
                                target: Some(Box::new(lhs)),
                                translit: Box::new(TranslitLit {
                                    search,
                                    replace,
                                    flags,
                                }),
                                negated,
                            },
                            line,
                        };
                        continue;
                    }
                    _ => {}
                }
            }

            let rhs = self.parse_expr(r_bp)?;
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                line,
            };
        }

        Ok(lhs)
    }

    fn peek_infix_op(&self) -> Option<(BinOp, u8, u8)> {
        let tok = &self.peek().kind;
        Some(match tok {
            // Loose logical words (lowest)
            TokenKind::Ident(w) if w == "or" => (BinOp::Or, 3, 4),
            TokenKind::Ident(w) if w == "xor" => (BinOp::LogXor, 5, 6),
            TokenKind::Ident(w) if w == "and" => (BinOp::And, 7, 8),
            // Comma (list separator)
            TokenKind::Comma => (BinOp::Comma, 15, 16),
            // Assignment (right-assoc)
            TokenKind::Eq => (BinOp::Assign, 21, 20),
            TokenKind::PlusEq => (BinOp::AddAssign, 21, 20),
            TokenKind::MinusEq => (BinOp::SubAssign, 21, 20),
            TokenKind::StarEq => (BinOp::MulAssign, 21, 20),
            TokenKind::SlashEq => (BinOp::DivAssign, 21, 20),
            TokenKind::PercentEq => (BinOp::ModAssign, 21, 20),
            TokenKind::StarStarEq => (BinOp::PowAssign, 21, 20),
            TokenKind::DotEq => (BinOp::ConcatAssign, 21, 20),
            TokenKind::XEq => (BinOp::RepeatAssign, 21, 20),
            TokenKind::AndAndEq => (BinOp::AndAssign, 21, 20),
            TokenKind::OrOrEq => (BinOp::OrAssign, 21, 20),
            TokenKind::SlashSlashEq => (BinOp::DefOrAssign, 21, 20),
            TokenKind::AmpEq => (BinOp::BitAndAssign, 21, 20),
            TokenKind::BitOrEq => (BinOp::BitOrAssign, 21, 20),
            TokenKind::BitXorEq => (BinOp::BitXorAssign, 21, 20),
            TokenKind::ShlEq => (BinOp::ShlAssign, 21, 20),
            TokenKind::ShrEq => (BinOp::ShrAssign, 21, 20),
            // Range
            TokenKind::DotDot => (BinOp::Range, 29, 30),
            TokenKind::DotDotDot => (BinOp::Range3, 29, 30),
            // Tight logical
            TokenKind::OrOr => (BinOp::Or, 31, 32),
            TokenKind::SlashSlash => (BinOp::DefOr, 31, 32),
            TokenKind::AndAnd => (BinOp::And, 33, 34),
            // Bitwise
            TokenKind::BitOr => (BinOp::BitOr, 37, 38),
            TokenKind::BitXor => (BinOp::BitXor, 37, 38),
            TokenKind::Amp => (BinOp::BitAnd, 39, 40),
            // Equality
            TokenKind::EqEq => (BinOp::NumEq, 41, 42),
            TokenKind::BangEq => (BinOp::NumNe, 41, 42),
            TokenKind::Spaceship => (BinOp::NumCmp, 41, 42),
            TokenKind::Ident(w) if w == "eq" => (BinOp::StrEq, 41, 42),
            TokenKind::Ident(w) if w == "ne" => (BinOp::StrNe, 41, 42),
            TokenKind::Ident(w) if w == "cmp" => (BinOp::StrCmp, 41, 42),
            // Relational
            TokenKind::Lt => (BinOp::NumLt, 43, 44),
            TokenKind::Le => (BinOp::NumLe, 43, 44),
            TokenKind::Gt => (BinOp::NumGt, 43, 44),
            TokenKind::Ge => (BinOp::NumGe, 43, 44),
            TokenKind::Ident(w) if w == "lt" => (BinOp::StrLt, 43, 44),
            TokenKind::Ident(w) if w == "le" => (BinOp::StrLe, 43, 44),
            TokenKind::Ident(w) if w == "gt" => (BinOp::StrGt, 43, 44),
            TokenKind::Ident(w) if w == "ge" => (BinOp::StrGe, 43, 44),
            // Shift
            TokenKind::Shl => (BinOp::Shl, 47, 48),
            TokenKind::Shr => (BinOp::Shr, 47, 48),
            // Additive & string concat
            TokenKind::Plus => (BinOp::Add, 49, 50),
            TokenKind::Minus => (BinOp::Sub, 49, 50),
            TokenKind::Dot => (BinOp::Concat, 49, 50),
            // Multiplicative & string repeat
            TokenKind::Star => (BinOp::Mul, 51, 52),
            TokenKind::Slash => (BinOp::Div, 51, 52),
            TokenKind::Percent => (BinOp::Mod, 51, 52),
            TokenKind::Ident(w) if w == "x" => (BinOp::Repeat, 51, 52),
            // Regex match binding
            TokenKind::MatchOp => (BinOp::Match, 53, 54),
            TokenKind::NotMatch => (BinOp::NotMatch, 53, 54),
            // Exponentiation (right-assoc)
            TokenKind::StarStar => (BinOp::Pow, 59, 58),
            _ => return None,
        })
    }

    fn parse_arrow_postfix(&mut self, lhs: Expr, line: u32) -> Result<Expr, String> {
        // Postfix deref: `$r->@*`, `$r->%*`, `$r->$*`
        if matches!(&self.peek().kind, TokenKind::VarArray(s) if s == "*") {
            self.bump();
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Array,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if matches!(&self.peek().kind, TokenKind::VarHash(s) if s == "*") {
            self.bump();
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Hash,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if matches!(&self.peek().kind, TokenKind::VarScalar(s) if s == "*") {
            self.bump();
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Scalar,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if self.eat(&TokenKind::At) {
            if self.eat(&TokenKind::LBracket) {
                let idx = self.parse_expr(0)?;
                self.expect(&TokenKind::RBracket, "']'")?;
                return Ok(Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Array,
                                operand: Box::new(lhs),
                            },
                            line,
                        }),
                        indices: Box::new(idx),
                        is_hash: false,
                        is_kv: false,
                    },
                    line,
                });
            }
            if self.eat(&TokenKind::LBrace) {
                let key = self.parse_hash_key_expr()?;
                self.expect(&TokenKind::RBrace, "'}'")?;
                return Ok(Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Hash,
                                operand: Box::new(lhs),
                            },
                            line,
                        }),
                        indices: Box::new(key),
                        is_hash: true,
                        is_kv: false,
                    },
                    line,
                });
            }
            self.expect(&TokenKind::Star, "'*'")?;
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Array,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if self.eat(&TokenKind::Percent) {
            if self.eat(&TokenKind::LBracket) {
                let idx = self.parse_expr(0)?;
                self.expect(&TokenKind::RBracket, "']'")?;
                return Ok(Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Array,
                                operand: Box::new(lhs),
                            },
                            line,
                        }),
                        indices: Box::new(idx),
                        is_hash: false,
                        is_kv: true,
                    },
                    line,
                });
            }
            if self.eat(&TokenKind::LBrace) {
                let key = self.parse_hash_key_expr()?;
                self.expect(&TokenKind::RBrace, "'}'")?;
                return Ok(Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Hash,
                                operand: Box::new(lhs),
                            },
                            line,
                        }),
                        indices: Box::new(key),
                        is_hash: true,
                        is_kv: true,
                    },
                    line,
                });
            }
            self.expect(&TokenKind::Star, "'*'")?;
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Hash,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if self.at(&TokenKind::Dollar) && matches!(self.peek_at(1).kind, TokenKind::Star) {
            self.bump();
            self.bump();
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Scalar,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        // `$r->[idx]`
        if self.eat(&TokenKind::LBracket) {
            let idx = self.parse_expr(0)?;
            self.expect(&TokenKind::RBracket, "']'")?;
            return Ok(Expr {
                kind: ExprKind::Index {
                    target: Box::new(lhs),
                    index: Box::new(idx),
                    is_hash: false,
                    is_arrow: true,
                },
                line,
            });
        }
        // `$r->{key}`
        if self.eat(&TokenKind::LBrace) {
            let key = self.parse_hash_key_expr()?;
            self.expect(&TokenKind::RBrace, "'}'")?;
            return Ok(Expr {
                kind: ExprKind::Index {
                    target: Box::new(lhs),
                    index: Box::new(key),
                    is_hash: true,
                    is_arrow: true,
                },
                line,
            });
        }
        // `$cb->(@args)`
        if self.at(&TokenKind::LParen) {
            let args = self.parse_paren_args()?;
            return Ok(Expr {
                kind: ExprKind::Call {
                    callee: Box::new(lhs),
                    args,
                    filehandle: None,
                },
                line,
            });
        }
        // Dynamic method call: `$obj->$method(@args)`
        if matches!(self.peek().kind, TokenKind::VarScalar(_)) {
            let mexpr = self.parse_primary()?;
            let args = if self.at(&TokenKind::LParen) {
                self.parse_paren_args()?
            } else {
                Vec::new()
            };
            return Ok(Expr {
                kind: ExprKind::MethodCall {
                    invocant: Box::new(lhs),
                    method: MethodName::Dynamic(Box::new(mexpr)),
                    args,
                    super_call: false,
                },
                line,
            });
        }
        // Static method call: `$obj->foo(@args)` or `$obj->SUPER::foo(@args)`
        let mname = match self.bump().kind {
            TokenKind::Ident(s) => s,
            other => {
                return Err(format!(
                    "Expected method name after '->' at line {}, got {:?}",
                    line, other
                ))
            }
        };
        let (method_name, super_call) = if let Some(rest) = mname.strip_prefix("SUPER::") {
            (rest.to_owned(), true)
        } else {
            (mname, false)
        };
        let args = if self.at(&TokenKind::LParen) {
            self.parse_paren_args()?
        } else {
            Vec::new()
        };
        Ok(Expr {
            kind: ExprKind::MethodCall {
                invocant: Box::new(lhs),
                method: MethodName::Static(method_name),
                args,
                super_call,
            },
            line,
        })
    }

    fn parse_hash_key_expr(&mut self) -> Result<Expr, String> {
        // Auto-quote bare identifier inside `{key}` (e.g. `$h{foo}`)
        let line = self.line();
        if let TokenKind::Ident(s) = self.peek().kind.clone() {
            if self.peek_at(1).kind == TokenKind::RBrace {
                self.bump();
                return Ok(Expr {
                    kind: ExprKind::Str(s),
                    line,
                });
            }
        }
        self.parse_expr(0)
    }

    fn parse_paren_args(&mut self) -> Result<Vec<Expr>, String> {
        self.expect(&TokenKind::LParen, "'('")?;
        if self.eat(&TokenKind::RParen) {
            return Ok(Vec::new());
        }
        let expr = self.parse_expr(0)?;
        self.expect(&TokenKind::RParen, "')'")?;
        Ok(flatten_comma(expr))
    }

    fn parse_prefix_expr(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.peek().kind.clone() {
            TokenKind::Minus => {
                self.bump();
                if let TokenKind::Ident(s) = self.peek().kind.clone() {
                    if !self.declared_subs.contains(&s)
                        && !is_zero_arg_builtin(&s)
                        && !is_unparen_unary_op(&s)
                        && !is_unparen_list_op(&s)
                        && !matches!(
                            s.as_str(),
                            "not" | "and" | "or" | "xor" | "if" | "unless" | "while" | "until"
                                | "for" | "foreach" | "eval" | "do" | "sub" | "my" | "our"
                                | "local" | "state" | "undef" | "return" | "last" | "next"
                                | "redo" | "goto" | "map" | "grep" | "sort" | "print" | "say"
                                | "printf" | "require"
                        )
                        && !matches!(self.peek_at(1).kind, TokenKind::LParen | TokenKind::Arrow)
                        && (matches!(self.peek_at(1).kind, TokenKind::FatArrow)
                            || !s.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                    {
                        self.bump();
                        return Ok(Expr {
                            kind: ExprKind::Str(format!("-{}", s)),
                            line,
                        });
                    }
                }
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Neg,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Plus => {
                self.bump();
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Pos,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Bang => {
                self.bump();
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Not,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Ident(ref w) if w == "not" => {
                self.bump();
                let operand = self.parse_expr(9)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Not,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Tilde => {
                self.bump();
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::BitNot,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Backslash => {
                self.bump();
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::PlusPlus => {
                self.bump();
                let operand = self.parse_expr(62)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::PreInc,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::MinusMinus => {
                self.bump();
                let operand = self.parse_expr(62)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::PreDec,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::FileTest(flag) => {
                self.bump();
                let operand = if self.starts_term() {
                    self.parse_expr(45)?
                } else {
                    Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: "_".to_owned(),
                        },
                        line,
                    }
                };
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::FileTest(flag),
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.peek().kind.clone() {
            TokenKind::Int(i) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Int(i),
                    line,
                })
            }
            TokenKind::Float(f) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Float(f),
                    line,
                })
            }
            TokenKind::Str(s) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Str(s),
                    line,
                })
            }
            TokenKind::InterpStr(raw_parts) => {
                self.bump();
                let parts = convert_raw_interp(raw_parts)?;
                Ok(Expr {
                    kind: ExprKind::InterpStr(parts),
                    line,
                })
            }
            TokenKind::Qw(words) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Qw(words),
                    line,
                })
            }
            TokenKind::Qx(raw_parts) => {
                self.bump();
                let parts = convert_raw_interp(raw_parts)?;
                let cmd = Expr {
                    kind: ExprKind::InterpStr(parts),
                    line,
                };
                Ok(Expr {
                    kind: ExprKind::Qx(Box::new(cmd)),
                    line,
                })
            }
            TokenKind::Regex {
                pattern,
                interpolate,
                flags,
            } => {
                self.bump();
                let lit = make_regex_lit(pattern, interpolate, flags)?;
                Ok(Expr {
                    kind: ExprKind::Match {
                        target: None,
                        regex: Box::new(lit),
                        negated: false,
                    },
                    line,
                })
            }
            TokenKind::Qr {
                pattern,
                interpolate,
                flags,
            } => {
                self.bump();
                let lit = make_regex_lit(pattern, interpolate, flags)?;
                Ok(Expr {
                    kind: ExprKind::Qr(Box::new(lit)),
                    line,
                })
            }
            TokenKind::Subst {
                pattern,
                pattern_interp,
                replace,
                replace_interp,
                flags,
            } => {
                self.bump();
                let lit =
                    make_subst_lit(pattern, pattern_interp, replace, replace_interp, flags)?;
                Ok(Expr {
                    kind: ExprKind::Subst {
                        target: None,
                        subst: Box::new(lit),
                        negated: false,
                    },
                    line,
                })
            }
            TokenKind::Translit {
                search,
                replace,
                flags,
            } => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Translit {
                        target: None,
                        translit: Box::new(TranslitLit {
                            search,
                            replace,
                            flags,
                        }),
                        negated: false,
                    },
                    line,
                })
            }
            TokenKind::Diamond(inner) => {
                self.bump();
                let trimmed = inner.trim();
                if trimmed.is_empty() {
                    Ok(Expr {
                        kind: ExprKind::Readline(None),
                        line,
                    })
                } else if trimmed.starts_with('$') {
                    let fh = Parser::parse_expr_source(trimmed)?;
                    Ok(Expr {
                        kind: ExprKind::Readline(Some(Box::new(fh))),
                        line,
                    })
                } else if trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                {
                    Ok(Expr {
                        kind: ExprKind::Readline(Some(Box::new(Expr {
                            kind: ExprKind::Bareword(trimmed.to_owned()),
                            line,
                        }))),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::GlobLit(inner),
                        line,
                    })
                }
            }
            TokenKind::Lt => {
                self.bump();
                if self.eat(&TokenKind::Gt) {
                    return Ok(Expr {
                        kind: ExprKind::Readline(None),
                        line,
                    });
                }
                if let TokenKind::VarScalar(name) = self.peek().kind.clone() {
                    if self.peek_at(1).kind == TokenKind::Gt {
                        self.bump();
                        self.bump();
                        return Ok(Expr {
                            kind: ExprKind::Readline(Some(Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name,
                                },
                                line,
                            }))),
                            line,
                        });
                    }
                }
                if let TokenKind::Ident(fh) = self.peek().kind.clone() {
                    if self.peek_at(1).kind == TokenKind::Gt {
                        self.bump();
                        self.bump();
                        return Ok(Expr {
                            kind: ExprKind::Readline(Some(Box::new(Expr {
                                kind: ExprKind::Bareword(fh),
                                line,
                            }))),
                            line,
                        });
                    }
                }
                let mut glob_pat = String::new();
                while !self.at(&TokenKind::Gt) && !self.at(&TokenKind::Eof) {
                    let tok = self.bump();
                    match tok.kind {
                        TokenKind::Ident(s) => glob_pat.push_str(&s),
                        TokenKind::Star => glob_pat.push('*'),
                        TokenKind::Question => glob_pat.push('?'),
                        TokenKind::Dot => glob_pat.push('.'),
                        TokenKind::Slash => glob_pat.push('/'),
                        TokenKind::Minus => glob_pat.push('-'),
                        TokenKind::VarScalar(v) => {
                            glob_pat.push('$');
                            glob_pat.push_str(&v);
                        }
                        TokenKind::Str(s) => glob_pat.push_str(&s),
                        TokenKind::Int(i) => glob_pat.push_str(&i.to_string()),
                        _ => {}
                    }
                }
                self.expect(&TokenKind::Gt, "'>'")?;
                Ok(Expr {
                    kind: ExprKind::GlobLit(glob_pat),
                    line,
                })
            }
            TokenKind::VarScalar(name) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    },
                    line,
                })
            }
            TokenKind::VarArray(name) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Array,
                        name,
                    },
                    line,
                })
            }
            TokenKind::VarHash(name) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name,
                    },
                    line,
                })
            }
            TokenKind::VarCode(name) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Code,
                        name,
                    },
                    line,
                })
            }
            TokenKind::Amp => {
                if let TokenKind::Ident(name) = self.peek_at(1).kind.clone() {
                    self.bump();
                    self.bump();
                    Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Code,
                            name,
                        },
                        line,
                    })
                } else if let TokenKind::VarScalar(name) = self.peek_at(1).kind.clone() {
                    self.bump();
                    self.bump();
                    Ok(Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Code,
                            operand: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name,
                                },
                                line,
                            }),
                        },
                        line,
                    })
                } else if matches!(
                    self.peek_at(1).kind,
                    TokenKind::LBrace | TokenKind::Dollar
                ) {
                    self.bump();
                    let operand = self.parse_deref_operand()?;
                    Ok(Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Code,
                            operand: Box::new(operand),
                        },
                        line,
                    })
                } else {
                    let tok = self.bump();
                    Err(format!("Unexpected token {:?} at line {}", tok.kind, tok.line))
                }
            }
            TokenKind::VarGlob(name) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name,
                    },
                    line,
                })
            }
            TokenKind::Star => {
                if let TokenKind::Ident(name) = self.peek_at(1).kind.clone() {
                    self.bump();
                    self.bump();
                    Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name,
                        },
                        line,
                    })
                } else if matches!(
                    self.peek_at(1).kind,
                    TokenKind::LBrace | TokenKind::VarScalar(_) | TokenKind::Dollar
                ) {
                    self.bump();
                    let operand = self.parse_deref_operand()?;
                    Ok(Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Glob,
                            operand: Box::new(operand),
                        },
                        line,
                    })
                } else {
                    let tok = self.bump();
                    Err(format!("Unexpected token {:?} at line {}", tok.kind, tok.line))
                }
            }
            TokenKind::ArrayLastIdx(name) => {
                self.bump();
                if name == "\x00DEREF" {
                    let inner = self.parse_deref_operand()?;
                    Ok(Expr {
                        kind: ExprKind::RefLastIdx(Box::new(inner)),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::ArrayLastIdx(name),
                        line,
                    })
                }
            }
            // Dereference: `$$r`, `${$r}`, `@$r`, `@{$r}`, `%$r`, `%{$r}`
            // Also extended caret variables: `${^TAINT}`, `$ {^XY}`, `@{^TEST}`, `%{^TEST}`
            TokenKind::Dollar => {
                self.bump();
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::BitXor)
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                {
                    self.bump(); // {
                    self.bump(); // ^
                    let name = match self.bump().kind {
                        TokenKind::Ident(n) => format!("^{}", n),
                        _ => unreachable!(),
                    };
                    if self.eat(&TokenKind::LBracket) {
                        let idx = self.parse_expr(0)?;
                        self.expect(&TokenKind::RBracket, "']'")?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        return Ok(Expr {
                            kind: ExprKind::Index {
                                target: Box::new(Expr {
                                    kind: ExprKind::Var { sigil: VarSigil::Array, name },
                                    line,
                                }),
                                index: Box::new(idx),
                                is_hash: false,
                                is_arrow: false,
                            },
                            line,
                        });
                    }
                    if self.eat(&TokenKind::LBrace) {
                        let key = self.parse_hash_key_expr()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        return Ok(Expr {
                            kind: ExprKind::Index {
                                target: Box::new(Expr {
                                    kind: ExprKind::Var { sigil: VarSigil::Hash, name },
                                    line,
                                }),
                                index: Box::new(key),
                                is_hash: true,
                                is_arrow: false,
                            },
                            line,
                        });
                    }
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name,
                        },
                        line,
                    });
                }
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                    && matches!(
                        self.peek_at(2).kind,
                        TokenKind::LBracket | TokenKind::LBrace | TokenKind::RBrace
                    )
                {
                    let name = match self.peek_at(1).kind.clone() {
                        TokenKind::Ident(n) => n,
                        _ => unreachable!(),
                    };
                    self.bump(); // {
                    self.bump(); // ident
                    if self.eat(&TokenKind::LBracket) {
                        let idx = self.parse_expr(0)?;
                        self.expect(&TokenKind::RBracket, "']'")?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        return Ok(Expr {
                            kind: ExprKind::Index {
                                target: Box::new(Expr {
                                    kind: ExprKind::Var { sigil: VarSigil::Array, name },
                                    line,
                                }),
                                index: Box::new(idx),
                                is_hash: false,
                                is_arrow: false,
                            },
                            line,
                        });
                    }
                    if self.eat(&TokenKind::LBrace) {
                        let key = self.parse_hash_key_expr()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        return Ok(Expr {
                            kind: ExprKind::Index {
                                target: Box::new(Expr {
                                    kind: ExprKind::Var { sigil: VarSigil::Hash, name },
                                    line,
                                }),
                                index: Box::new(key),
                                is_hash: true,
                                is_arrow: false,
                            },
                            line,
                        });
                    }
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name,
                        },
                        line,
                    });
                }
                let operand = self.parse_deref_operand()?;
                if self.at(&TokenKind::LBrace)
                    && matches!(operand.kind, ExprKind::Unary { op: UnOp::Ref, .. })
                {
                    self.bump();
                    let key = self.parse_hash_key_expr()?;
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    return Ok(Expr {
                        kind: ExprKind::Index {
                            target: Box::new(operand),
                            index: Box::new(key),
                            is_hash: true,
                            is_arrow: true,
                        },
                        line,
                    });
                }
                Ok(Expr {
                    kind: ExprKind::Deref {
                        sigil: VarSigil::Scalar,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::At => {
                self.bump();
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::BitXor)
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(3).kind, TokenKind::RBrace)
                {
                    self.bump(); // {
                    self.bump(); // ^
                    let name = match self.bump().kind {
                        TokenKind::Ident(n) => format!("^{}", n),
                        _ => unreachable!(),
                    };
                    self.bump(); // }
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Array,
                            name,
                        },
                        line,
                    });
                }
                let operand = self.parse_deref_operand()?;
                Ok(Expr {
                    kind: ExprKind::Deref {
                        sigil: VarSigil::Array,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Percent => {
                self.bump();
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::BitXor)
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(3).kind, TokenKind::RBrace)
                {
                    self.bump(); // {
                    self.bump(); // ^
                    let name = match self.bump().kind {
                        TokenKind::Ident(n) => format!("^{}", n),
                        _ => unreachable!(),
                    };
                    self.bump(); // }
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Hash,
                            name,
                        },
                        line,
                    });
                }
                let operand = self.parse_deref_operand()?;
                Ok(Expr {
                    kind: ExprKind::Deref {
                        sigil: VarSigil::Hash,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            // Grouped expr or list: `(a, b, c)` or `()`
            TokenKind::LParen => {
                self.bump();
                if self.eat(&TokenKind::RParen) {
                    return Ok(Expr {
                        kind: ExprKind::List(Vec::new()),
                        line,
                    });
                }
                let inner = self.parse_expr(0)?;
                self.expect(&TokenKind::RParen, "')'")?;
                let items = flatten_comma(inner);
                let force_list = matches!(self.peek().kind, TokenKind::Ident(ref w) if w == "x")
                    || self.at(&TokenKind::LBracket);
                if items.len() == 1 && !force_list {
                    Ok(items.into_iter().next().unwrap())
                } else {
                    Ok(Expr {
                        kind: ExprKind::List(items),
                        line,
                    })
                }
            }
            // Arrayref `[...]`
            TokenKind::LBracket => {
                self.bump();
                if self.eat(&TokenKind::RBracket) {
                    return Ok(Expr {
                        kind: ExprKind::ArrayRef(Vec::new()),
                        line,
                    });
                }
                let inner = self.parse_expr(0)?;
                self.expect(&TokenKind::RBracket, "']'")?;
                Ok(Expr {
                    kind: ExprKind::ArrayRef(flatten_comma(inner)),
                    line,
                })
            }
            // Hashref `{...}`
            TokenKind::LBrace => {
                self.bump();
                if self.eat(&TokenKind::RBrace) {
                    return Ok(Expr {
                        kind: ExprKind::HashRef(Vec::new()),
                        line,
                    });
                }
                let inner = self.parse_expr(0)?;
                self.expect(&TokenKind::RBrace, "'}'")?;
                Ok(Expr {
                    kind: ExprKind::HashRef(flatten_comma(inner)),
                    line,
                })
            }
            TokenKind::DotDotDot => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("die".to_owned()),
                            line,
                        }),
                        args: vec![Expr {
                            kind: ExprKind::Str("Unimplemented".to_owned()),
                            line,
                        }],
                        filehandle: None,
                    },
                    line,
                })
            }
            TokenKind::DoubleColon => {
                self.bump();
                match self.bump().kind {
                    TokenKind::Ident(name) => {
                        let fq = format!("main::{}", name);
                        self.parse_word_primary(fq, line)
                    }
                    other => Err(format!(
                        "Unexpected token DoubleColon followed by {:?} at line {}",
                        other, line
                    )),
                }
            }
            TokenKind::Ident(word) => {
                self.bump();
                let word = word.strip_prefix("CORE::").map(|s| s.to_owned()).unwrap_or(word);
                self.parse_word_primary(word, line)
            }
            other => Err(format!(
                "Unexpected token {:?} at line {}",
                other, line
            )),
        }
    }

    fn parse_deref_operand(&mut self) -> Result<Expr, String> {
        let line = self.line();
        self.expr_depth += 1;
        if self.expr_depth > 128 {
            self.expr_depth -= 1;
            return Err(format!("Dereference nested too deeply at line {}", line));
        }
        let res = (|| {
            if self.eat(&TokenKind::LBrace) {
                let mut has_semi = false;
                let mut depth = 1usize;
                let mut off = 0usize;
                while depth > 0 {
                    match self.peek_at(off).kind {
                        TokenKind::LBrace => depth += 1,
                        TokenKind::RBrace => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        TokenKind::Semi if depth == 1 => {
                            has_semi = true;
                            break;
                        }
                        TokenKind::Eof => break,
                        _ => {}
                    }
                    off += 1;
                }
                if has_semi {
                    let line = self.line();
                    let stmts = self.parse_stmts(true)?;
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    Ok(Expr {
                        kind: ExprKind::DoBlock(stmts),
                        line,
                    })
                } else {
                    let e = self.parse_expr(0)?;
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    Ok(e)
                }
            } else {
                self.parse_primary()
            }
        })();
        self.expr_depth -= 1;
        res
    }

    fn parse_word_primary(&mut self, word: String, line: u32) -> Result<Expr, String> {
        if self.at(&TokenKind::FatArrow)
            && (!word.contains("::") || !self.declared_subs.contains(&word))
        {
            return Ok(Expr {
                kind: ExprKind::Str(word),
                line,
            });
        }
        match word.as_str() {
            "undef" => {
                if self.at(&TokenKind::LParen) {
                    if matches!(self.peek_at(1).kind, TokenKind::RParen) {
                        self.bump();
                        self.bump();
                        Ok(Expr {
                            kind: ExprKind::Undef,
                            line,
                        })
                    } else {
                        self.bump();
                        let e = self.parse_expr(0)?;
                        self.expect(&TokenKind::RParen, "')'")?;
                        Ok(Expr {
                            kind: ExprKind::UndefTarget(Box::new(e)),
                            line,
                        })
                    }
                } else if matches!(
                    self.peek().kind,
                    TokenKind::VarScalar(_)
                        | TokenKind::VarArray(_)
                        | TokenKind::VarHash(_)
                        | TokenKind::Dollar
                        | TokenKind::At
                        | TokenKind::Percent
                        | TokenKind::Amp
                ) {
                    let mut target = self.parse_primary()?;
                    loop {
                        if self.at(&TokenKind::LBracket) {
                            self.bump();
                            let idx = self.parse_expr(0)?;
                            self.expect(&TokenKind::RBracket, "']'")?;
                            target = Expr {
                                kind: ExprKind::Index {
                                    target: Box::new(target),
                                    index: Box::new(idx),
                                    is_hash: false,
                                    is_arrow: false,
                                },
                                line,
                            };
                        } else if self.at(&TokenKind::LBrace) {
                            self.bump();
                            let idx = self.parse_expr(0)?;
                            self.expect(&TokenKind::RBrace, "'}'")?;
                            target = Expr {
                                kind: ExprKind::Index {
                                    target: Box::new(target),
                                    index: Box::new(idx),
                                    is_hash: true,
                                    is_arrow: false,
                                },
                                line,
                            };
                        } else if self.eat(&TokenKind::Arrow) {
                            if self.at(&TokenKind::LBracket) {
                                self.bump();
                                let idx = self.parse_expr(0)?;
                                self.expect(&TokenKind::RBracket, "']'")?;
                                target = Expr {
                                    kind: ExprKind::Index {
                                        target: Box::new(target),
                                        index: Box::new(idx),
                                        is_hash: false,
                                        is_arrow: true,
                                    },
                                    line,
                                };
                            } else if self.at(&TokenKind::LBrace) {
                                self.bump();
                                let idx = self.parse_expr(0)?;
                                self.expect(&TokenKind::RBrace, "'}'")?;
                                target = Expr {
                                    kind: ExprKind::Index {
                                        target: Box::new(target),
                                        index: Box::new(idx),
                                        is_hash: true,
                                        is_arrow: true,
                                    },
                                    line,
                                };
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    Ok(Expr {
                        kind: ExprKind::UndefTarget(Box::new(target)),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::Undef,
                        line,
                    })
                }
            }
            "__LINE__" => Ok(Expr {
                kind: ExprKind::SpecialConst(SpecialConst::Line),
                line,
            }),
            "__FILE__" => Ok(Expr {
                kind: ExprKind::SpecialConst(SpecialConst::File),
                line,
            }),
            "__PACKAGE__" => Ok(Expr {
                kind: ExprKind::SpecialConst(SpecialConst::Package),
                line,
            }),
            "__SUB__" => Ok(Expr {
                kind: ExprKind::SpecialConst(SpecialConst::Sub),
                line,
            }),
            "my" | "our" | "state" | "local" => {
                let kind = match word.as_str() {
                    "my" => DeclKind::My,
                    "our" => DeclKind::Our,
                    "state" => DeclKind::State,
                    _ => DeclKind::Local,
                };
                // Preserve single-element parenthesized lists like `my ($a) = @_;` so RHS compiles in List context!
                let target = if self.at(&TokenKind::LParen) {
                    self.bump();
                    if self.eat(&TokenKind::RParen) {
                        Expr {
                            kind: ExprKind::List(Vec::new()),
                            line,
                        }
                    } else {
                        let inner = self.parse_expr(0)?;
                        self.expect(&TokenKind::RParen, "')'")?;
                        Expr {
                            kind: ExprKind::List(flatten_comma(inner)),
                            line,
                        }
                    }
                } else {
                    self.parse_primary()?
                };
                // Handle subscripting right after `local $h{k}` or `local $a[0]`
                let mut t = target;
                loop {
                    if self.at(&TokenKind::LBracket) {
                        self.bump();
                        let idx = self.parse_expr(0)?;
                        self.expect(&TokenKind::RBracket, "']'")?;
                        t = Expr {
                            kind: ExprKind::Index {
                                target: Box::new(t),
                                index: Box::new(idx),
                                is_hash: false,
                                is_arrow: false,
                            },
                            line,
                        };
                    } else if self.at(&TokenKind::LBrace) {
                        self.bump();
                        let key = self.parse_hash_key_expr()?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        t = Expr {
                            kind: ExprKind::Index {
                                target: Box::new(t),
                                index: Box::new(key),
                                is_hash: true,
                                is_arrow: false,
                            },
                            line,
                        };
                    } else {
                        break;
                    }
                }
                Ok(Expr {
                    kind: ExprKind::Decl {
                        kind,
                        target: Box::new(t),
                    },
                    line,
                })
            }
            "sub" => {
                let proto = self.maybe_parse_proto();
                // Skip optional subroutine attributes like `:lvalue`
                if self.eat(&TokenKind::Colon) {
                    while let TokenKind::Ident(_) = self.peek().kind {
                        self.bump();
                        if self.eat(&TokenKind::LParen) {
                            let mut d = 1;
                            while d > 0 && !self.at(&TokenKind::Eof) {
                                if self.eat(&TokenKind::LParen) {
                                    d += 1;
                                } else if self.eat(&TokenKind::RParen) {
                                    d -= 1;
                                } else {
                                    self.bump();
                                }
                            }
                        }
                    }
                }
                let body = self.parse_block()?;
                Ok(Expr {
                    kind: ExprKind::AnonSub { proto, body },
                    line,
                })
            }
            "do" => {
                if self.at(&TokenKind::LBrace) {
                    let body = self.parse_block()?;
                    Ok(Expr {
                        kind: ExprKind::DoBlock(body),
                        line,
                    })
                } else {
                    let e = self.parse_expr(45)?;
                    Ok(Expr {
                        kind: ExprKind::DoFile(Box::new(e)),
                        line,
                    })
                }
            }
            "eval" => {
                if self.at(&TokenKind::LBrace) {
                    let body = self.parse_block()?;
                    Ok(Expr {
                        kind: ExprKind::EvalBlock(body),
                        line,
                    })
                } else if self.at(&TokenKind::LParen) {
                    let args = self.parse_paren_args()?;
                    let e = args.into_iter().next().unwrap_or(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: "_".to_owned(),
                        },
                        line,
                    });
                    Ok(Expr {
                        kind: ExprKind::EvalStr(Box::new(e)),
                        line,
                    })
                } else if self.starts_term() {
                    let e = self.parse_expr(45)?;
                    Ok(Expr {
                        kind: ExprKind::EvalStr(Box::new(e)),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::EvalStr(Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: "_".to_owned(),
                            },
                            line,
                        })),
                        line,
                    })
                }
            }
            "evalbytes" => {
                let e = if self.at(&TokenKind::LParen) {
                    let args = self.parse_paren_args()?;
                    args.into_iter().next().unwrap_or(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: "_".to_owned(),
                        },
                        line,
                    })
                } else if self.starts_term() {
                    self.parse_expr(45)?
                } else {
                    Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: "_".to_owned(),
                        },
                        line,
                    }
                };
                Ok(Expr {
                    kind: ExprKind::EvalBytes(Box::new(e)),
                    line,
                })
            }
            "require" => {
                let e = self.parse_expr(45)?;
                Ok(Expr {
                    kind: ExprKind::Require(Box::new(e)),
                    line,
                })
            }
            "return" => {
                if self.starts_list_arg() {
                    let e = self.parse_expr(11)?;
                    Ok(Expr {
                        kind: ExprKind::Return(Some(Box::new(e))),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::Return(None),
                        line,
                    })
                }
            }
            "readline" => {
                if self.at(&TokenKind::LParen) {
                    let args = self.parse_paren_args()?;
                    let fh = args.into_iter().next().map(Box::new);
                    Ok(Expr {
                        kind: ExprKind::Readline(fh),
                        line,
                    })
                } else if self.starts_term() {
                    let fh = self.parse_expr(45)?;
                    Ok(Expr {
                        kind: ExprKind::Readline(Some(Box::new(fh))),
                        line,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::Readline(None),
                        line,
                    })
                }
            }
            "last" | "next" | "redo" => {
                let label = if let TokenKind::Ident(ref s) = self.peek().kind {
                    if !matches!(s.as_str(), "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or" | "xor") {
                        Some(match self.bump().kind {
                            TokenKind::Ident(l) => l,
                            _ => unreachable!(),
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok(Expr {
                    kind: match word.as_str() {
                        "last" => ExprKind::Last(label),
                        "next" => ExprKind::Next(label),
                        _ => ExprKind::Redo(label),
                    },
                    line,
                })
            }
            "goto" => {
                if matches!(self.peek().kind, TokenKind::VarCode(_) | TokenKind::Amp) {
                    let target = self.parse_primary()?;
                    Ok(Expr {
                        kind: ExprKind::GotoSub(Box::new(target)),
                        line,
                    })
                } else if self.at(&TokenKind::LParen) {
                    let args = self.parse_paren_args()?;
                    if args.len() == 1
                        && matches!(
                            args[0].kind,
                            ExprKind::Var {
                                sigil: VarSigil::Code,
                                ..
                            } | ExprKind::Deref {
                                sigil: VarSigil::Code,
                                ..
                            }
                        )
                    {
                        Ok(Expr {
                            kind: ExprKind::GotoSub(Box::new(args.into_iter().next().unwrap())),
                            line,
                        })
                    } else {
                        Ok(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("goto".to_owned()),
                                    line,
                                }),
                                args,
                                filehandle: None,
                            },
                            line,
                        })
                    }
                } else {
                    let args = if self.starts_term() {
                        vec![self.parse_expr(45)?]
                    } else {
                        Vec::new()
                    };
                    Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("goto".to_owned()),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    })
                }
            }
            "map" | "grep" => {
                let is_map = word == "map";
                let (block_or_expr, list) = if self.at(&TokenKind::LBrace) {
                    let block = self.parse_block()?;
                    let list_expr = self.parse_expr(11)?;
                    (BlockOrExpr::Block(block), flatten_comma(list_expr))
                } else if self.at(&TokenKind::LParen) {
                    self.bump();
                    let first = self.parse_expr(16)?;
                    self.eat(&TokenKind::Comma);
                    let rest = if self.at(&TokenKind::RParen) {
                        Vec::new()
                    } else {
                        flatten_comma(self.parse_expr(0)?)
                    };
                    self.expect(&TokenKind::RParen, "')'")?;
                    (BlockOrExpr::Expr(Box::new(first)), rest)
                } else {
                    let first = self.parse_expr(16)?;
                    self.expect(&TokenKind::Comma, "','")?;
                    let rest = flatten_comma(self.parse_expr(11)?);
                    (BlockOrExpr::Expr(Box::new(first)), rest)
                };
                Ok(Expr {
                    kind: if is_map {
                        ExprKind::Map {
                            block_or_expr,
                            list,
                        }
                    } else {
                        ExprKind::Grep {
                            block_or_expr,
                            list,
                        }
                    },
                    line,
                })
            }
            "sort" => {
                let cmp = if self.at(&TokenKind::LBrace) {
                    Some(SortCmp::Block(self.parse_block()?))
                } else if let TokenKind::VarScalar(v) = self.peek().kind.clone() {
                    if self.peek_at(1).kind != TokenKind::Comma
                        && self.peek_at(1).kind != TokenKind::Semi
                        && self.peek_at(1).kind != TokenKind::RParen
                        && self.peek_at(1).kind != TokenKind::RBrace
                        && self.peek_at(1).kind != TokenKind::Eof
                    {
                        self.bump();
                        Some(SortCmp::Var(v))
                    } else {
                        None
                    }
                } else if let TokenKind::Ident(name) = self.peek().kind.clone() {
                    // `sort by_num @list` (avoid treating `sort keys %h` as cmp sub `keys`)
                    if !is_builtin_list_head(&name)
                        && !matches!(
                            self.peek_at(1).kind,
                            TokenKind::Comma
                                | TokenKind::Semi
                                | TokenKind::RParen
                                | TokenKind::RBrace
                                | TokenKind::Eof
                        )
                    {
                        self.bump();
                        Some(SortCmp::Name(name))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let list = if self.at(&TokenKind::LParen) {
                    self.parse_paren_args()?
                } else if self.starts_list_arg() {
                    flatten_comma(self.parse_expr(11)?)
                } else {
                    Vec::new()
                };
                Ok(Expr {
                    kind: ExprKind::Sort { cmp, list },
                    line,
                })
            }
            "print" | "say" | "printf" => {
                let has_paren = self.at(&TokenKind::LParen);
                let mut filehandle = None;
                let args = if has_paren {
                    self.bump();
                    if self.eat(&TokenKind::RParen) {
                        Vec::new()
                    } else {
                        // Check `print($fh @args)` or `print(STDERR "hi")`
                        if let Some(fh) = self.try_parse_print_fh() {
                            filehandle = Some(Box::new(fh));
                        }
                        let args = if self.at(&TokenKind::RParen) {
                            Vec::new()
                        } else {
                            flatten_comma(self.parse_expr(0)?)
                        };
                        self.expect(&TokenKind::RParen, "')'")?;
                        args
                    }
                } else if self.starts_list_arg() {
                    if let Some(fh) = self.try_parse_print_fh() {
                        filehandle = Some(Box::new(fh));
                    }
                    if self.starts_list_arg() {
                        flatten_comma(self.parse_expr(11)?)
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword(word),
                            line,
                        }),
                        args,
                        filehandle,
                    },
                    line,
                })
            }
            _ => {
                // Block-first syntax: `any { ... } @list`, `all { ... } @list`, or `(&@)`-prototyped subs
                let is_block_proto = matches!(
                    word.as_str(),
                    "any" | "all" | "none" | "first" | "reduce"
                ) || self
                    .sub_protos
                    .get(&word)
                    .map(|p| p.starts_with('&'))
                    .unwrap_or(false);
                if is_block_proto && self.at(&TokenKind::LBrace) {
                    let block = self.parse_block()?;
                    let mut args = vec![Expr {
                        kind: ExprKind::AnonSub {
                            proto: None,
                            body: block,
                        },
                        line,
                    }];
                    if self.starts_list_arg() {
                        args.extend(flatten_comma(self.parse_expr(11)?));
                    }
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                // Check `foo(args)` (and `system({ $prog } @args)` / `exec({ $prog } @args)`)
                if self.at(&TokenKind::LParen) {
                    if matches!(word.as_str(), "system" | "exec")
                        && matches!(self.peek_at(1).kind, TokenKind::LBrace)
                    {
                        self.bump(); // (
                        self.bump(); // {
                        let fh = self.parse_expr(0)?;
                        self.expect(&TokenKind::RBrace, "'}'")?;
                        let args = if self.eat(&TokenKind::RParen) {
                            Vec::new()
                        } else {
                            let inner = self.parse_expr(0)?;
                            self.expect(&TokenKind::RParen, "')'")?;
                            flatten_comma(inner)
                        };
                        return Ok(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword(word),
                                    line,
                                }),
                                args,
                                filehandle: Some(Box::new(fh)),
                            },
                            line,
                        });
                    }
                    let args = self.parse_paren_args()?;
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                // Check indirect object syntax: `new Class(@args)`
                if word == "new" {
                    if let TokenKind::Ident(cls) = self.peek().kind.clone() {
                        if cls.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                            self.bump();
                            let args = if self.at(&TokenKind::LParen) {
                                self.parse_paren_args()?
                            } else if self.starts_list_arg() {
                                flatten_comma(self.parse_expr(11)?)
                            } else {
                                Vec::new()
                            };
                            return Ok(Expr {
                                kind: ExprKind::MethodCall {
                                    invocant: Box::new(Expr {
                                        kind: ExprKind::Bareword(cls),
                                        line,
                                    }),
                                    method: MethodName::Static("new".to_owned()),
                                    args,
                                    super_call: false,
                                },
                                line,
                            });
                        }
                    }
                }
                // Strict 0-arg builtins or `()`-prototyped subs (never consume trailing `+ 1` etc.)
                if is_zero_arg_builtin(&word)
                    || self.sub_protos.get(&word).map(|p| p.as_str()) == Some("")
                {
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    });
                }
                // Check known builtins or declared user subs called without parens: `push @a, 1`, `_print "ok\n"`
                if (is_unparen_list_op(&word) || self.declared_subs.contains(&word)) && self.starts_list_arg() {
                    let args = flatten_comma(self.parse_expr(11)?);
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                if is_unparen_unary_op(&word) && self.starts_term() {
                    let arg = self.parse_expr(45)?;
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args: vec![arg],
                            filehandle: None,
                        },
                        line,
                    });
                }
                if (is_bare_zero_arg_builtin(&word) || self.declared_subs.contains(&word))
                    && (!self.at(&TokenKind::FatArrow) || word.contains("::"))
                {
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(word),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    });
                }
                let bare = if word.len() > 2 {
                    word.strip_suffix("::").unwrap_or(&word).to_owned()
                } else {
                    word
                };
                Ok(Expr {
                    kind: ExprKind::Bareword(bare),
                    line,
                })
            }
        }
    }

    /// Detect `print $fh "hello"` or `print STDERR "err"` (where there is NO comma/operator after the handle).
    fn try_parse_print_fh(&mut self) -> Option<Expr> {
        let line = self.line();
        match self.peek().kind.clone() {
            TokenKind::VarScalar(name) => {
                // If followed by a term-starting token (not `,`, `.`, `+`, `;`, `)`, etc.), it's a filehandle!
                if self.peek_at_starts_print_arg(1) {
                    self.bump();
                    return Some(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name,
                        },
                        line,
                    });
                }
            }
            TokenKind::Ident(name) => {
                if (name == "STDOUT"
                    || name == "STDERR"
                    || name == "STDIN"
                    || name.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                    && self.peek_at_starts_print_arg(1)
                {
                    self.bump();
                    return Some(Expr {
                        kind: ExprKind::Bareword(name),
                        line,
                    });
                }
            }
            TokenKind::LBrace => {
                // Indirect filehandle block: `print { STDERR } "hi"` or `print { $_[0] } "hi"`.
                let mut depth = 0usize;
                let mut off = 0usize;
                let mut has_fat_arrow_or_comma = false;
                let mut close_off = None;
                loop {
                    match &self.peek_at(off).kind {
                        TokenKind::LBrace => depth += 1,
                        TokenKind::RBrace => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                close_off = Some(off);
                                break;
                            }
                        }
                        TokenKind::FatArrow | TokenKind::Comma if depth == 1 => {
                            has_fat_arrow_or_comma = true;
                        }
                        TokenKind::Eof => break,
                        _ => {}
                    }
                    off += 1;
                }
                if let Some(co) = close_off {
                    if !has_fat_arrow_or_comma && co > 1 && self.peek_at_starts_print_arg(co + 1) {
                        let saved_pos = self.pos;
                        self.bump();
                        if let Ok(expr) = self.parse_expr(0) {
                            if self.eat(&TokenKind::RBrace) && self.starts_list_arg() {
                                return Some(expr);
                            }
                        }
                        self.pos = saved_pos;
                    }
                }
            }
            _ => {}
        }
        None
    }

    fn peek_at_starts_print_arg(&self, off: usize) -> bool {
        matches!(
            self.peek_at(off).kind,
            TokenKind::Str(_)
                | TokenKind::InterpStr(_)
                | TokenKind::Int(_)
                | TokenKind::Float(_)
                | TokenKind::VarScalar(_)
                | TokenKind::VarArray(_)
                | TokenKind::VarHash(_)
                | TokenKind::Qw(_)
                | TokenKind::Qx(_)
                | TokenKind::LParen
                | TokenKind::Ident(_)
        ) && !matches!(
            &self.peek_at(off).kind,
            TokenKind::Ident(w)
                if matches!(
                    w.as_str(),
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or"
                        | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x"
                )
        )
    }

    fn starts_term(&self) -> bool {
        match &self.peek().kind {
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::InterpStr(_)
            | TokenKind::Qw(_)
            | TokenKind::Qx(_)
            | TokenKind::Regex { .. }
            | TokenKind::Qr { .. }
            | TokenKind::Subst { .. }
            | TokenKind::Translit { .. }
            | TokenKind::Diamond(_)
            | TokenKind::VarScalar(_)
            | TokenKind::VarArray(_)
            | TokenKind::VarHash(_)
            | TokenKind::VarCode(_)
            | TokenKind::VarGlob(_)
            | TokenKind::ArrayLastIdx(_)
            | TokenKind::FileTest(_)
            | TokenKind::LParen
            | TokenKind::LBracket
            | TokenKind::LBrace
            | TokenKind::Backslash
            | TokenKind::Dollar
            | TokenKind::At
            | TokenKind::Percent
            | TokenKind::Minus
            | TokenKind::Plus
            | TokenKind::PlusPlus
            | TokenKind::MinusMinus
            | TokenKind::Bang
            | TokenKind::Tilde
            | TokenKind::DotDotDot
            | TokenKind::DoubleColon => true,
            TokenKind::Star => matches!(
                self.peek_at(1).kind,
                TokenKind::Ident(_) | TokenKind::LBrace | TokenKind::VarScalar(_) | TokenKind::Dollar
            ),
            TokenKind::Amp => matches!(
                self.peek_at(1).kind,
                TokenKind::Ident(_) | TokenKind::VarScalar(_) | TokenKind::LBrace | TokenKind::Dollar
            ),
            TokenKind::Ident(w) => !matches!(
                w.as_str(),
                "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or" | "xor"
                    | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x" | "elsif" | "else"
            ),
            _ => false,
        }
    }

    fn starts_list_arg(&self) -> bool {
        self.starts_term()
    }
}

fn flatten_comma(expr: Expr) -> Vec<Expr> {
    let mut out = Vec::new();
    flatten_comma_into(expr, &mut out);
    out
}

fn flatten_comma_into(expr: Expr, out: &mut Vec<Expr>) {
    match expr.kind {
        ExprKind::Binary {
            op: BinOp::Comma,
            lhs,
            rhs,
        } => {
            flatten_comma_into(*lhs, out);
            flatten_comma_into(*rhs, out);
        }
        ExprKind::List(items) => {
            for it in items {
                flatten_comma_into(it, out);
            }
        }
        _ => out.push(expr),
    }
}

fn convert_raw_interp(raw_parts: Vec<RawInterpPart>) -> Result<Vec<InterpPart>, String> {
    let mut out = Vec::with_capacity(raw_parts.len());
    for part in raw_parts {
        match part {
            RawInterpPart::Lit(s) => out.push(InterpPart::Lit(s)),
            RawInterpPart::VarScalar(name) => out.push(InterpPart::Expr(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name,
                },
                line: 0,
            })),
            RawInterpPart::VarArray(name) => out.push(InterpPart::Expr(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Array,
                    name,
                },
                line: 0,
            })),
            RawInterpPart::ExprCode(code) => {
                let expr = Parser::parse_expr_source(&code)?;
                out.push(InterpPart::Expr(expr));
            }
            RawInterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
        }
    }
    Ok(out)
}

fn convert_raw_interp_regex(raw_parts: Vec<RawInterpPart>) -> Result<Vec<InterpPart>, String> {
    let mut out = Vec::with_capacity(raw_parts.len());
    for part in raw_parts {
        match part {
            RawInterpPart::Lit(s) => out.push(InterpPart::Lit(s)),
            RawInterpPart::VarScalar(name) => out.push(InterpPart::Expr(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name,
                },
                line: 0,
            })),
            RawInterpPart::VarArray(name) => out.push(InterpPart::Expr(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Array,
                    name,
                },
                line: 0,
            })),
            RawInterpPart::ExprCode(code) => {
                if let Ok(expr) = Parser::parse_expr_source(&code) {
                    out.push(InterpPart::Expr(expr));
                } else if code.starts_with("${") && code.contains('#') {
                    return Err("Missing right curly or square bracket".to_owned());
                } else if let Some(bpos) = code.find('[') {
                    let var_name = code[1..bpos].to_owned();
                    let tail = code[bpos..].to_owned();
                    out.push(InterpPart::Expr(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: var_name,
                        },
                        line: 0,
                    }));
                    out.push(InterpPart::Lit(tail));
                } else {
                    out.push(InterpPart::Lit(code));
                }
            }
            RawInterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
        }
    }
    Ok(out)
}

/// Returns `Some(inner_code)` ONLY when `pattern.trim()` is a single balanced
/// `(?{ ... })` wrapper with zero text, `$var`, or second `(?{` outside it.
pub fn extract_pure_code_eval(pattern: &str) -> Option<&str> {
    let trimmed = pattern.trim();
    if !trimmed.starts_with("(?{") || !trimmed.ends_with("})") {
        return None;
    }
    let after = &trimmed[3..];
    let mut depth = 1usize;
    for (idx, ch) in after.char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return if idx + 2 == after.len() {
                    Some(&after[..idx])
                } else {
                    None
                };
            }
        }
    }
    None
}

fn make_regex_lit(pattern: String, interpolate: bool, flags: String) -> Result<RegexLit, String> {
    let interp_parts = if extract_pure_code_eval(&pattern).is_some() {
        None
    } else if interpolate && has_var_interp(&pattern) {
        let raw = crate::lexer::tokenize_interp_regex(&pattern);
        Some(convert_raw_interp_regex(raw)?)
    } else {
        None
    };
    Ok(RegexLit {
        pattern,
        interp_parts,
        flags,
    })
}

fn make_subst_lit(
    pattern: String,
    pattern_interp: bool,
    replace: String,
    replace_interp: bool,
    flags: String,
) -> Result<SubstLit, String> {
    let p_interp = if pattern_interp && has_var_interp(&pattern) {
        let raw = crate::lexer::tokenize_interp_regex(&pattern);
        Some(convert_raw_interp_regex(raw)?)
    } else {
        None
    };
    let eval_depth = flags.bytes().filter(|&b| b == b'e').count().min(255) as u8;
    let is_eval = eval_depth > 0;
    let (r_interp, replace_eval) = if is_eval {
        let expr = if replace.trim().is_empty() {
            Expr {
                kind: ExprKind::Str(String::new()),
                line: 0,
            }
        } else {
            Parser::parse_expr_source(&replace)?
        };
        (None, Some(expr))
    } else if replace_interp && has_var_interp(&replace) {
        let raw = crate::lexer::tokenize_interp_str(&replace);
        (Some(convert_raw_interp(raw)?), None)
    } else {
        (None, None)
    };
    Ok(SubstLit {
        pattern,
        pattern_interp: p_interp,
        replace,
        replace_interp: r_interp,
        replace_eval,
        eval_depth,
        flags,
    })
}

fn has_var_interp(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if (bytes[i] == b'$' || bytes[i] == b'@') && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            // Don't treat regex end anchor `$` followed by `)`, `|`, `/`, etc. as interpolation
            if next.is_ascii_alphabetic() || next == b'_' || next == b'{' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_builtin_list_head(w: &str) -> bool {
    matches!(
        w,
        "keys" | "values" | "reverse" | "sort" | "map" | "grep" | "split" | "scalar"
    )
}

fn is_zero_arg_builtin(w: &str) -> bool {
    matches!(
        w,
        "time" | "fork" | "wait" | "wantarray" | "getppid" | "done_testing"
            | "times" | "getlogin"
            | "getpwent" | "setpwent" | "endpwent"
            | "getgrent" | "setgrent" | "endgrent"
            | "gethostent" | "endhostent"
            | "getnetent" | "endnetent"
            | "getprotoent" | "endprotoent"
            | "getservent" | "endservent"
    )
}

fn is_bare_zero_arg_builtin(w: &str) -> bool {
    matches!(
        w,
        "split" | "shift" | "pop" | "uc" | "lc" | "fc" | "ucfirst" | "lcfirst"
            | "length" | "chomp" | "chop" | "caller" | "wantarray" | "wait" | "fork"
            | "rand" | "srand" | "time" | "eof" | "tell" | "getc" | "pos"
            | "localtime" | "gmtime" | "close" | "select" | "exit" | "sleep" | "die"
            | "warn" | "reverse" | "glob" | "stat" | "lstat" | "defined" | "ref"
            | "ord" | "chr" | "hex" | "oct" | "abs" | "int" | "sqrt" | "sin" | "cos"
            | "exp" | "log" | "quotemeta" | "getppid" | "done_testing"
            | "times" | "getlogin" | "getpgrp" | "setpgrp" | "chroot" | "write"
            | "reset" | "study" | "dump" | "evalbytes" | "readpipe" | "umask" | "readlink"
            | "getpwent" | "setpwent" | "endpwent"
            | "getgrent" | "setgrent" | "endgrent"
            | "gethostent" | "sethostent" | "endhostent"
            | "getnetent" | "setnetent" | "endnetent"
            | "getprotoent" | "setprotoent" | "endprotoent"
            | "getservent" | "setservent" | "endservent"
    )
}

fn is_unparen_list_op(w: &str) -> bool {
    matches!(
        w,
        "push" | "unshift" | "splice" | "join" | "split" | "die" | "warn" | "open" | "printf"
            | "sprintf" | "bless" | "system" | "exec" | "chmod" | "rename" | "unlink"
            | "mkdir" | "rmdir" | "substr" | "index" | "rindex" | "pack" | "unpack"
            | "chomp" | "chop" | "reverse" | "seek" | "read" | "atan2" | "vec" | "ok" | "is"
            | "isnt" | "like" | "unlike" | "cmp_ok" | "is_deeply" | "plan" | "diag" | "pass"
            | "fail" | "carp" | "croak" | "cluck" | "confess" | "done_testing"
            | "tie" | "untie" | "tied" | "binmode" | "select"
            | "waitpid" | "pipe" | "kill" | "sysopen" | "sysread" | "syswrite" | "sysseek"
            | "socket" | "bind" | "listen" | "accept" | "connect" | "setsockopt"
            | "getsockopt" | "getsockname" | "getpeername" | "shutdown" | "send" | "recv"
            | "socketpair" | "flock"
            | "seekdir" | "setpgrp" | "getpriority" | "setpriority" | "crypt" | "ioctl" | "syscall"
            | "gethostbyaddr" | "getnetbyaddr" | "getservbyname" | "getservbyport"
            | "shmget" | "shmctl" | "shmread" | "shmwrite"
            | "semget" | "semctl" | "semop"
            | "msgget" | "msgctl" | "msgsnd" | "msgrcv"
            | "formline" | "dbmopen" | "import"
            | "chown" | "fcntl" | "link" | "symlink" | "truncate" | "utime"
    )
}

fn is_unparen_unary_op(w: &str) -> bool {
    matches!(
        w,
        "defined" | "ref" | "scalar" | "keys" | "values" | "each" | "exists" | "delete"
            | "pop" | "shift" | "length" | "lc" | "uc" | "lcfirst" | "ucfirst" | "fc"
            | "chr" | "ord" | "hex" | "oct" | "abs" | "int" | "sqrt" | "sin" | "cos"
            | "exp" | "log" | "rand" | "srand" | "quotemeta" | "close" | "tell" | "eof"
            | "exit" | "sleep" | "stat" | "lstat" | "chdir"
            | "opendir" | "readdir" | "closedir" | "glob" | "localtime" | "gmtime"
            | "caller" | "getc" | "alarm" | "fileno" | "prototype" | "pos"
            | "rewinddir" | "telldir" | "getpgrp" | "chroot" | "write" | "dbmclose"
            | "evalbytes" | "readpipe" | "reset" | "study" | "lock" | "dump"
            | "getpwnam" | "getpwuid" | "getgrnam" | "getgrgid"
            | "gethostbyname" | "sethostent" | "getnetbyname" | "setnetent"
            | "getprotobyname" | "getprotobynumber" | "setprotoent" | "setservent"
            | "readlink" | "umask"
    )
}

fn format_line_has_fields(line: &str) -> bool {
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if (bytes[i] == b'@' || bytes[i] == b'^')
            && matches!(bytes[i + 1], b'<' | b'>' | b'|' | b'#' | b'*')
        {
            return true;
        }
    }
    false
}

#[cold]
#[inline(never)]
fn parse_format_body(body: &str, base_line: u32) -> Result<Vec<(String, Vec<Expr>)>, String> {
    let raw_lines: Vec<&str> = body.lines().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < raw_lines.len() {
        let pic = raw_lines[idx];
        idx += 1;
        if pic.trim_start().starts_with('#') {
            continue;
        }
        let pic_nl = format!("{}\n", pic);
        if format_line_has_fields(pic) && idx < raw_lines.len() {
            let expr_line = raw_lines[idx].trim();
            idx += 1;
            let exprs = if expr_line.is_empty() {
                Vec::new()
            } else {
                let e = Parser::parse_expr_source(expr_line)?;
                flatten_comma_exprs(e)
            };
            out.push((pic_nl, exprs));
        } else {
            out.push((pic_nl, Vec::new()));
        }
    }
    let _ = base_line;
    Ok(out)
}

fn flatten_comma_exprs(expr: Expr) -> Vec<Expr> {
    match expr.kind {
        ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
            let mut out = flatten_comma_exprs(*lhs);
            out.extend(flatten_comma_exprs(*rhs));
            out
        }
        _ => vec![expr],
    }
}

fn autoquote_fat_arrow_lhs(expr: &mut Expr) {
    match &mut expr.kind {
        ExprKind::Bareword(w) => {
            let owned = std::mem::take(w);
            expr.kind = ExprKind::Str(owned);
        }
        ExprKind::Binary { op: BinOp::Comma, rhs, .. } => {
            autoquote_fat_arrow_lhs(rhs);
        }
        _ => {}
    }
}
