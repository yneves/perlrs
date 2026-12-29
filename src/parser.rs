use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use crate::ast::*;
use crate::lexer::{Lexer, RawInterpPart, Token, TokenKind};

#[cold]
#[inline(never)]
pub fn extract_file_sub_protos(src: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("sub ") else {
            continue;
        };
        let rest = rest.trim_start();
        let name_end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        if name_end == 0 {
            continue;
        }
        let name = &rest[..name_end];
        let after = rest[name_end..].trim_start();
        let mut proto_opt = None;
        if let Some(p_rest) = after.strip_prefix('(') {
            if let Some(close) = p_rest.find(')') {
                let proto = p_rest[..close].trim();
                if proto.bytes().all(|b| matches!(b, b'$' | b'@' | b'%' | b'&' | b'*' | b';' | b'\\' | b'[' | b']' | b'+' | b'_' | b' ')) {
                    proto_opt = Some(proto.to_owned());
                }
            }
        }
        out.push((name.to_owned(), proto_opt));
    }
    out
}

#[derive(Clone, Debug)]
struct LexSubEntry {
    fq_name: String,
    is_our: bool,
    is_my: bool,
    scope_depth: usize,
    decl_anon_depth: u32,
}

pub struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    data_section: Option<String>,
    declared_subs: Rc<HashSet<String>>,
    sub_protos: Rc<HashMap<String, String>>,
    lex_subs: Rc<HashMap<String, LexSubEntry>>,
    current_package: String,
    current_file: String,
    expr_depth: usize,
    stmt_depth: usize,
    block_depth: usize,
    sub_parse_depth: usize,
    declared_ref_nodes: Rc<Cell<usize>>,
    brace_deref_depth: usize,
    tmp_counter: usize,
    feature_evalbytes: bool,
    feature_fc: bool,
    feature_state: bool,
    feature_say: bool,
    feature_try: bool,
    feature_signatures: bool,
    feature_declared_refs: bool,
    feature_refaliasing: bool,
    feature_postderef_qq: bool,
    feature_bitwise: bool,
    feature_unicode_strings: bool,
    no_warn_declared_refs: bool,
    no_warn_refaliasing: bool,
    no_warn_illegalproto: bool,
    no_warn_smartmatch: bool,
    warn_redefine_on: bool,
    no_warn_redefine: bool,
    warn_closure_on: bool,
    in_locale: bool,
    re_default_charset: Option<&'static str>,
    re_debug_parse: bool,
    utf8_mode: bool,
    anon_sub_depth: u32,
    has_line_file_directive: bool,
    defined_formats: HashSet<String>,
    declared_packages: Rc<HashSet<String>>,
    typed_my_classes: Vec<(String, String, u32, usize)>,
    typed_var_types: HashMap<String, (String, usize)>,
    begin_count: usize,
    pending_begin_stmts: Vec<Stmt>,
    pending_after_stmts: Vec<Stmt>,
    lex_warnings: Vec<(u32, String)>,
    deferred_errors: Vec<(u32, String)>,
    lexical_scalars: HashSet<String>,
    lexical_hashes: HashSet<String>,
    lexical_arrays: HashSet<String>,
    has_non_pragma_import: bool,
    in_eval: bool,
    pending_use_modules: Vec<(String, u32)>,
    percent_hash_lines: Vec<u32>,
    raw_sub_protos: HashMap<(u32, String), std::collections::VecDeque<String>>,
    has_use_overload: bool,
    source_chars: Vec<char>,
    token_spans: Vec<(usize, usize)>,
    begin_require_resolver: Option<&'a dyn Fn(&str) -> Option<String>>,
    in_use_constant_args: bool,
    suppress_fc_slash_dual: bool,
    current_min_bp: u8,
}

impl Parser<'static> {
    pub fn parse_source(source: &str) -> Result<Program, String> {
        Self::parse_source_with_subs(source, &[])
    }

    pub fn parse_source_with_resolver(
        source: &str,
        begin_require_resolver: Option<&dyn Fn(&str) -> Option<String>>,
    ) -> Result<Program, String> {
        Parser::parse_source_core(source, &[], &[], "main", false, false, begin_require_resolver)
            .map_err(|(e, _)| e)
    }

    pub fn parse_source_partial(source: &str) -> Result<Program, (String, Vec<Stmt>)> {
        Parser::parse_source_core(source, &[], &[], "main", false, false, None)
    }

    pub fn parse_source_with_subs(source: &str, extra_subs: &[String]) -> Result<Program, String> {
        Parser::parse_source_core(source, extra_subs, &[], "main", false, false, None)
            .map_err(|(e, _)| e)
    }

    pub fn parse_source_with_subs_utf8(
        source: &str,
        extra_subs: &[String],
        utf8_mode: bool,
    ) -> Result<Program, String> {
        Parser::parse_source_core(source, extra_subs, &[], "main", utf8_mode, true, None)
            .map_err(|(e, _)| e)
    }

    pub fn parse_source_with_subs_protos_utf8(
        source: &str,
        extra_subs: &[String],
        extra_protos: &[(String, String)],
        initial_pkg: &str,
        utf8_mode: bool,
    ) -> Result<Program, String> {
        Parser::parse_source_core(
            source,
            extra_subs,
            extra_protos,
            initial_pkg,
            utf8_mode,
            true,
            None,
        )
        .map_err(|(e, _)| e)
    }

    #[inline(never)]
    pub fn parse_expr_source(source: &str) -> Result<Expr, String> {
        Parser::<'static>::parse_expr_source_inner(source)
    }
}

impl<'a> Parser<'a> {
    fn parse_source_core(
        source: &str,
        extra_subs: &[String],
        extra_protos: &[(String, String)],
        initial_pkg: &str,
        utf8_mode: bool,
        in_eval: bool,
        begin_require_resolver: Option<&'a dyn Fn(&str) -> Option<String>>,
    ) -> Result<Program, (String, Vec<Stmt>)> {
        let normalized_src = if source.contains("format")
            && (source.contains('\'') || source.contains("::"))
        {
            normalize_legacy_format_names(source)
        } else {
            std::borrow::Cow::Borrowed(source)
        };
        let src_ref: &str = normalized_src.as_ref();
        let percent_hash_lines = if src_ref.contains("%#") {
            collect_percent_hash_lines(src_ref)
        } else {
            Vec::new()
        };
        let mut sub_protos = HashMap::new();
        for (name, proto) in extra_protos {
            sub_protos.insert(name.clone(), proto.clone());
        }
        let track_fc_spans = src_ref.contains("fc");
        let mut lexer = Lexer::new_with_utf8(src_ref, utf8_mode);
        if !sub_protos.is_empty() {
            let mut seed_decl: HashSet<String> = HashSet::new();
            let pkg_prefix = format!("{}::", initial_pkg);
            for k in sub_protos.keys() {
                if initial_pkg == "main" {
                    if !k.contains("::") || k.starts_with("main::") {
                        seed_decl.insert(k.clone());
                    }
                } else if k.starts_with(&pkg_prefix) {
                    seed_decl.insert(k.clone());
                }
            }
            lexer.seed_known_subs(&seed_decl, &sub_protos, initial_pkg);
        }
        if track_fc_spans {
            lexer.enable_spans();
        }
        let (tokens, data_section, raw_lex_warnings, token_spans) = lexer
            .tokenize_all_with_warnings_and_spans()
            .map_err(|e| (maybe_translate_sig_lex_error(src_ref, e), Vec::new()))?;
        let source_chars: Vec<char> = if track_fc_spans {
            src_ref
                .strip_prefix('\u{feff}')
                .unwrap_or(src_ref)
                .chars()
                .collect()
        } else {
            Vec::new()
        };
        let mut lex_warnings = Vec::new();
        let mut deferred_errors = Vec::new();
        for (l, w) in raw_lex_warnings {
            if let Some(err_msg) = w.strip_prefix("\x02ERR:") {
                deferred_errors.push((l, err_msg.to_owned()));
            } else {
                lex_warnings.push((l, w));
            }
        }
        let mut declared_subs = HashSet::new();
        if source.contains("utf8::") {
            for s in [
                "utf8::encode",
                "utf8::decode",
                "utf8::upgrade",
                "utf8::downgrade",
                "utf8::is_utf8",
                "utf8::valid",
                "utf8::native_to_unicode",
                "utf8::unicode_to_native",
            ] {
                declared_subs.insert(s.to_owned());
            }
        }
        if source.contains("Internals::") {
            for s in [
                "Internals::SvREADONLY",
                "Internals::SvREFCNT",
                "Internals::hv_clear_placeholders",
                "Internals::getcwd",
            ] {
                declared_subs.insert(s.to_owned());
            }
        }
        if source.contains("PerlIO::") {
            declared_subs.insert("PerlIO::get_layers".to_owned());
        }
        if source.contains("overload::") {
            for s in [
                "overload::constant",
                "overload::remove_constant",
                "overload::Overloaded",
                "overload::StrVal",
                "overload::Method",
                "overload::AddrRef",
            ] {
                declared_subs.insert(s.to_owned());
            }
        }
        for s in extra_subs {
            declared_subs.insert(s.clone());
            if !s.contains("::") {
                declared_subs.insert(format!("main::{}", s));
            } else if let Some(short) = s.strip_prefix("main::") {
                declared_subs.insert(short.to_owned());
            } else if let Some(short) = s.strip_prefix("::") {
                declared_subs.insert(short.to_owned());
                declared_subs.insert(format!("main::{}", short));
            }
        }
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::new(declared_subs),
            sub_protos: Rc::new(sub_protos),
            lex_subs: Rc::new(HashMap::new()),
            current_package: initial_pkg.to_owned(),
            current_file: "-".to_owned(),
            expr_depth: 0,
            stmt_depth: 0,
            block_depth: 0,
            sub_parse_depth: 0,
            declared_ref_nodes: Rc::new(Cell::new(0)),
            brace_deref_depth: 0,
            tmp_counter: 0,
            feature_evalbytes: false,
            feature_fc: false,
            feature_state: false,
            feature_say: false,
            feature_try: false,
            feature_signatures: false,
            feature_declared_refs: false,
            feature_refaliasing: false,
            feature_postderef_qq: false,
            feature_bitwise: false,
            feature_unicode_strings: false,
            no_warn_declared_refs: false,
            no_warn_refaliasing: false,
            no_warn_illegalproto: false,
            no_warn_smartmatch: false,
            warn_redefine_on: false,
            no_warn_redefine: false,
            warn_closure_on: false,
            in_locale: false,
            re_default_charset: None,
            re_debug_parse: false,
            utf8_mode,
            anon_sub_depth: 0,
            has_line_file_directive: false,
            defined_formats: HashSet::new(),
            declared_packages: Rc::new(HashSet::new()),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: 0,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings,
            deferred_errors,
            lexical_scalars: HashSet::new(),
            lexical_hashes: HashSet::new(),
            lexical_arrays: HashSet::new(),
            has_non_pragma_import: false,
            in_eval,
            pending_use_modules: Vec::new(),
            percent_hash_lines,
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars,
            token_spans,
            begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let mut has_format = false;
        let mut has_tie_or_overload = false;
        let mut has_phase = false;
        let mut has_use = false;
        let mut has_sub = false;
        let mut prev_was_use = false;
        for t in &parser.tokens {
            let mut is_use_tok = false;
            match &t.kind {
                TokenKind::FormatDecl(_) => has_format = true,
                TokenKind::Ident(s) => match s.as_str() {
                    "tie" | "dbmopen" | "CORE::tie" | "CORE::dbmopen" => {
                        has_tie_or_overload = true;
                    }
                    "overload" => {
                        has_tie_or_overload = true;
                        if prev_was_use {
                            parser.has_use_overload = true;
                        }
                    }
                    "BEGIN" | "END" | "INIT" | "CHECK" | "UNITCHECK" => has_phase = true,
                    "use" => {
                        has_use = true;
                        is_use_tok = true;
                    }
                    "no" => has_use = true,
                    "sub" => has_sub = true,
                    _ => {}
                },
                _ => {}
            }
            prev_was_use = is_use_tok;
        }
        if has_sub && src_ref.contains('(') {
            let has_sub_proto = parser.tokens.windows(3).any(|w| {
                matches!(&w[0].kind, TokenKind::Ident(s) if s == "sub")
                    && (matches!(&w[1].kind, TokenKind::LParen)
                        || (matches!(&w[1].kind, TokenKind::Ident(_))
                            && matches!(&w[2].kind, TokenKind::LParen)))
            });
            if has_sub_proto {
                parser.raw_sub_protos = collect_raw_sub_protos(src_ref);
            }
        }
        let needs_phase_lexical_scan = has_phase || (has_use && has_sub);
        let mut stmts = Vec::new();
        let mut parse_errors: Vec<String> = Vec::new();
        while !parser.at(&TokenKind::Eof) {
            if parser.eat(&TokenKind::Semi) {
                continue;
            }
            if parser.at(&TokenKind::RBrace) {
                parser.handle_unmatched_rbrace_cold();
                continue;
            }
            match parser.parse_stmt() {
                Ok(stmt) => {
                    if parse_errors.is_empty() {
                        if !parser.pending_begin_stmts.is_empty() {
                            stmts.append(&mut parser.pending_begin_stmts);
                        }
                        stmts.push(stmt);
                        if !parser.pending_after_stmts.is_empty() {
                            stmts.append(&mut parser.pending_after_stmts);
                        }
                    }
                }
                Err(e) => {
                    if !parser.in_eval {
                        return Err((e, stmts));
                    }
                    parse_errors.push(e);
                    if parse_errors.len() >= 10 {
                        parse_errors.push(format!("{} has too many errors.", parser.current_file));
                        break;
                    }
                    let mut advanced = false;
                    while !parser.at(&TokenKind::Eof) {
                        if parser.eat(&TokenKind::Semi) {
                            advanced = true;
                            break;
                        }
                        parser.bump();
                        advanced = true;
                    }
                    if !advanced {
                        break;
                    }
                }
            }
        }
        if !parse_errors.is_empty() {
            return Err((parse_errors.join("\n"), stmts));
        }
        if !parser.deferred_errors.is_empty() {
            return Err((parser.format_deferred_errors_cold(), stmts));
        }
        let typed_field_checks = if parser.typed_var_types.is_empty() {
            Vec::new()
        } else {
            collect_typed_field_checks(&stmts, &parser.typed_var_types)
        };
        if !typed_field_checks.is_empty() && src_ref.contains("%FIELDS") {
            prepend_fields_vivify_begins_cold(&mut stmts);
        }
        if src_ref.contains("^H") || src_ref.contains("overload::constant") {
            apply_overload_constants_cold(&mut stmts);
        }
        if utf8_mode && in_eval {
            stmts.insert(
                0,
                Stmt {
                    kind: StmtKind::Use {
                        negated: false,
                        module: "utf8".to_owned(),
                        version: None,
                        args: None,
                    },
                    line: 1,
                },
            );
        }
        Ok(Program {
            stmts,
            data_section: parser.data_section,
            typed_my_classes: parser.typed_my_classes,
            typed_field_checks,
            lex_warnings: parser.lex_warnings,
            has_format,
            has_tie_or_overload,
            needs_phase_lexical_scan,
        })
    }

    #[inline(never)]
    fn parse_expr_source_inner(source: &str) -> Result<Expr, String> {
        let (tokens, data_section) = Lexer::new(source).tokenize_all()?;
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::new(HashSet::new()),
            sub_protos: Rc::new(HashMap::new()),
            lex_subs: Rc::new(HashMap::new()),
            current_package: "main".to_owned(),
            current_file: "-".to_owned(),
            expr_depth: 0,
            stmt_depth: 0,
            block_depth: 0,
            sub_parse_depth: 0,
            declared_ref_nodes: Rc::new(Cell::new(0)),
            brace_deref_depth: 0,
            tmp_counter: 0,
            feature_evalbytes: false,
            feature_fc: false,
            feature_state: false,
            feature_say: false,
            feature_try: false,
            feature_signatures: false,
            feature_declared_refs: false,
            feature_refaliasing: false,
            feature_postderef_qq: false,
            feature_bitwise: false,
            feature_unicode_strings: false,
            no_warn_declared_refs: false,
            no_warn_refaliasing: false,
            no_warn_illegalproto: false,
            no_warn_smartmatch: false,
            warn_redefine_on: false,
            no_warn_redefine: false,
            warn_closure_on: false,
            in_locale: false,
            re_default_charset: None,
            re_debug_parse: false,
            utf8_mode: false,
            anon_sub_depth: 0,
            has_line_file_directive: false,
            defined_formats: HashSet::new(),
            declared_packages: Rc::new(HashSet::new()),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: 0,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: HashSet::new(),
            lexical_hashes: HashSet::new(),
            lexical_arrays: HashSet::new(),
            has_non_pragma_import: false,
            in_eval: false,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: None,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let expr = parser.parse_expr(0)?;
        if !parser.deferred_errors.is_empty() {
            return Err(parser.format_deferred_errors_cold());
        }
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

    fn expect_token(&mut self, kind: &TokenKind, msg: &str) -> Result<Token, String> {
        if self.at(kind) {
            Ok(self.bump())
        } else if self.at(&TokenKind::Eof) && matches!(kind, TokenKind::RBrace | TokenKind::RBracket) {
            Err(self.missing_right_bracket_eof_err())
        } else {
            Err(format!(
                "Syntax error at line {}: expected {}, got {:?}",
                self.line(),
                msg,
                self.peek().kind
            ))
        }
    }

    #[cold]
    #[inline(never)]
    fn missing_right_bracket_eof_err(&self) -> String {
        if let Some(use_err) = self.check_missing_use_module_before_eof_cold() {
            return use_err;
        }
        let line = self.line();
        format!(
            "Missing right curly or square bracket at {} line {}, at end of line\nsyntax error at {} line {}, at EOF",
            self.current_file, line, self.current_file, line
        )
    }

    #[cold]
    #[inline(never)]
    fn check_missing_use_module_before_eof_cold(&self) -> Option<String> {
        for (module, use_line) in &self.pending_use_modules {
            let norm = module.trim_end_matches("::");
            if norm.is_empty()
                || self.declared_packages.contains(norm)
                || matches!(
                    norm,
                    "strict" | "warnings" | "feature" | "utf8" | "bytes" | "integer" | "vars"
                        | "subs" | "constant" | "overload" | "fields" | "base" | "parent" | "lib"
                        | "open" | "locale" | "re" | "charnames" | "mro" | "experimental" | "less"
                        | "sort" | "ops" | "sigtrap" | "diagnostics" | "autodie" | "bignum"
                        | "bigint" | "bigrat" | "encoding" | "Carp" | "Exporter" | "Scalar::Util"
                        | "List::Util" | "File::Spec" | "File::Basename" | "File::Path"
                        | "File::Temp" | "Cwd" | "POSIX" | "Config" | "Data::Dumper" | "Encode"
                        | "Fcntl" | "IO::File" | "IO::Handle" | "Symbol" | "Time::HiRes"
                        | "Time::Local" | "Storable" | "JSON::PP" | "MIME::Base64" | "Digest::MD5"
                        | "Digest::SHA" | "B" | "Test::More" | "Test::Simple" | "attributes"
                        | "UNIVERSAL" | "XSLoader" | "DynaLoader" | "SelectSaver" | "Tie::Hash"
                        | "Tie::Array" | "Tie::Scalar" | "Tie::Handle" | "FileHandle" | "DirHandle"
                        | "Getopt::Long" | "Getopt::Std" | "FindBin" | "Benchmark" | "Errno"
                        | "File::Find" | "File::Copy" | "Text::ParseWords" | "Text::Wrap"
                        | "Text::Tabs" | "IPC::Open2" | "IPC::Open3" | "Socket" | "Sys::Hostname"
                        | "Term::Cap" | "Time::Piece" | "version" | "if" | "deprecate" | "meta"
                )
            {
                continue;
            }
            let rel = format!("{}.pm", norm.replace("::", "/"));
            #[cfg(not(target_arch = "wasm32"))]
            {
                if std::path::Path::new(&rel).exists()
                    || std::path::Path::new("lib").join(&rel).exists()
                    || std::path::Path::new("../lib").join(&rel).exists()
                {
                    continue;
                }
            }
            return Some(format!(
                "Can't locate {} in @INC at {} line {}.\nBEGIN failed--compilation aborted at {} line {}.\n",
                rel, self.current_file, use_line, self.current_file, use_line
            ));
        }
        None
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
            if !self.pending_begin_stmts.is_empty() {
                stmts.append(&mut self.pending_begin_stmts);
            }
            stmts.push(stmt);
            if !self.pending_after_stmts.is_empty() {
                stmts.append(&mut self.pending_after_stmts);
            }
        }
        Ok(stmts)
    }

    #[inline(never)]
    fn looks_like_hashref_stmt(&self) -> bool {
        let Some(first) = self.tokens.get(self.pos + 1) else {
            return false;
        };
        if matches!(first.kind, TokenKind::RBrace) {
            return match self.tokens.get(self.pos + 2).map(|t| &t.kind) {
                Some(
                    TokenKind::RBrace
                        | TokenKind::Arrow
                        | TokenKind::RParen
                        | TokenKind::Comma
                        | TokenKind::FatArrow
                        | TokenKind::SmartMatch
                        | TokenKind::EqEq
                        | TokenKind::BangEq
                        | TokenKind::Lt
                        | TokenKind::Le
                        | TokenKind::Gt
                        | TokenKind::Ge
                        | TokenKind::Spaceship
                        | TokenKind::Dot
                        | TokenKind::MatchOp
                        | TokenKind::NotMatch
                        | TokenKind::AndAnd
                        | TokenKind::OrOr
                        | TokenKind::SlashSlash
                        | TokenKind::Question
                        | TokenKind::Eq,
                ) => true,
                Some(TokenKind::Ident(w))
                    if matches!(
                        w.as_str(),
                        "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "and" | "or" | "xor"
                    ) =>
                {
                    true
                }
                _ => false,
            };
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
        let is_simple_pair_list = if !saw_fat_arrow && ci > self.pos + 1 {
            let first_is_val = matches!(
                self.tokens.get(self.pos + 1).map(|t| &t.kind),
                Some(
                    TokenKind::Str(_)
                        | TokenKind::VStr(_)
                        | TokenKind::InterpStr(_)
                        | TokenKind::Int(_)
                        | TokenKind::Float(_)
                        | TokenKind::VarScalar(_)
                )
            );
            let mut comma_count = 0usize;
            let mut sub_depth = 0usize;
            for k in (self.pos + 1)..ci {
                match self.tokens[k].kind {
                    TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => sub_depth += 1,
                    TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                        sub_depth = sub_depth.saturating_sub(1);
                    }
                    TokenKind::Comma if sub_depth == 0 => comma_count += 1,
                    _ => {}
                }
            }
            first_is_val && comma_count >= 1
        } else {
            false
        };
        match self.tokens.get(ci + 1).map(|t| &t.kind) {
            Some(TokenKind::Ident(w)) if w == "continue" => false,
            Some(TokenKind::Arrow) => true,
            _ => saw_fat_arrow || is_simple_pair_list,
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, String> {
        let line = self.line();
        self.block_depth += 1;
        if self.block_depth > 200 {
            self.block_depth -= 1;
            return Err(format!("Block nested too deeply at line {}", line));
        }
        let saved_pkg = self.current_package.clone();
        let saved_lex_subs = if self.lex_subs.is_empty() {
            None
        } else {
            Some(Rc::clone(&self.lex_subs))
        };
        let saved_evalbytes = self.feature_evalbytes;
        let saved_fc = self.feature_fc;
        let saved_state = self.feature_state;
        let saved_say = self.feature_say;
        let saved_try = self.feature_try;
        let saved_signatures = self.feature_signatures;
        let saved_declared_refs = self.feature_declared_refs;
        let saved_refaliasing = self.feature_refaliasing;
        let saved_postderef_qq = self.feature_postderef_qq;
        let saved_bitwise = self.feature_bitwise;
        let saved_unicode_strings = self.feature_unicode_strings;
        let saved_no_warn_declared_refs = self.no_warn_declared_refs;
        let saved_no_warn_refaliasing = self.no_warn_refaliasing;
        let saved_no_warn_illegalproto = self.no_warn_illegalproto;
        let saved_no_warn_smartmatch = self.no_warn_smartmatch;
        let saved_warn_redefine_on = self.warn_redefine_on;
        let saved_no_warn_redefine = self.no_warn_redefine;
        let saved_warn_closure_on = self.warn_closure_on;
        let saved_in_locale = self.in_locale;
        let saved_re_default_charset = self.re_default_charset;
        let saved_re_debug_parse = self.re_debug_parse;
        let res = (|| {
            self.expect_token(&TokenKind::LBrace, "'{'")?;
            if self.at(&TokenKind::RBracket) {
                return Err(self.err_at_near("syntax error", self.line(), "{]"));
            }
            let stmts = self.parse_stmts(true)?;
            if self.at(&TokenKind::Eof) {
                return Err(self.missing_right_bracket_eof_err());
            }
            self.expect_token(&TokenKind::RBrace, "'}'")?;
            if stmts.len() > 1
                && stmts[1..].iter().any(|s| matches!(s.kind, StmtKind::SubDef { .. }))
                && !stmts.iter().any(|s| matches!(s.kind, StmtKind::Package { .. }))
            {
                Ok(hoist_block_subdefs(stmts))
            } else {
                Ok(stmts)
            }
        })();
        self.current_package = saved_pkg;
        if let Some(s) = saved_lex_subs {
            self.lex_subs = s;
        } else if !self.lex_subs.is_empty() {
            Rc::make_mut(&mut self.lex_subs).clear();
        }
        self.feature_evalbytes = saved_evalbytes;
        self.feature_fc = saved_fc;
        self.feature_state = saved_state;
        self.feature_say = saved_say;
        self.feature_try = saved_try;
        self.feature_signatures = saved_signatures;
        self.feature_declared_refs = saved_declared_refs;
        self.feature_refaliasing = saved_refaliasing;
        self.feature_postderef_qq = saved_postderef_qq;
        self.feature_bitwise = saved_bitwise;
        self.feature_unicode_strings = saved_unicode_strings;
        self.no_warn_declared_refs = saved_no_warn_declared_refs;
        self.no_warn_refaliasing = saved_no_warn_refaliasing;
        self.no_warn_illegalproto = saved_no_warn_illegalproto;
        self.no_warn_smartmatch = saved_no_warn_smartmatch;
        self.warn_redefine_on = saved_warn_redefine_on;
        self.no_warn_redefine = saved_no_warn_redefine;
        self.warn_closure_on = saved_warn_closure_on;
        self.in_locale = saved_in_locale;
        self.re_default_charset = saved_re_default_charset;
        self.re_debug_parse = saved_re_debug_parse;
        self.block_depth -= 1;
        res
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        self.stmt_depth += 1;
        if self.stmt_depth > 200 {
            self.stmt_depth -= 1;
            return Err(format!("Statement nested too deeply at line {}", line));
        }
        let res = self.parse_stmt_inner();
        self.stmt_depth -= 1;
        res
    }

    #[cold]
    #[inline(never)]
    fn parse_given_when_stmt(&mut self, line: u32) -> Result<Option<Stmt>, String> {
        if self.feature_try
            && self.is_word("try")
            && matches!(self.peek_at(1).kind, TokenKind::LBrace)
        {
            self.bump();
            let try_body = self.parse_block()?;
            let catch_line = self.line();
            if !self.is_word("catch") {
                return Err(format!("Expected 'catch' after 'try' block at line {}", catch_line));
            }
            self.bump();
            self.expect_token(&TokenKind::LParen, "'('")?;
            let catch_var = match self.bump().kind {
                TokenKind::VarScalar(n) => n,
                other => {
                    return Err(format!(
                        "Expected scalar variable in catch(...), got {:?} at line {}",
                        other, catch_line
                    ))
                }
            };
            self.expect_token(&TokenKind::RParen, "')'")?;
            let catch_body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::TryCatch {
                    try_body,
                    catch_var,
                    catch_body,
                    catch_line,
                },
                line,
            }));
        }
        if (self.is_word("given") || self.is_word("CORE::given"))
            && matches!(self.peek_at(1).kind, TokenKind::LParen)
        {
            self.bump();
            self.expect_token(&TokenKind::LParen, "'('")?;
            let topic = self.parse_expr(0)?;
            self.expect_token(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::Given { topic: Box::new(topic), body },
                line,
            }));
        }
        if (self.is_word("when") || self.is_word("CORE::when"))
            && matches!(self.peek_at(1).kind, TokenKind::LParen)
        {
            self.bump();
            self.expect_token(&TokenKind::LParen, "'('")?;
            let cond = self.parse_expr(0)?;
            self.expect_token(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::When { cond: Box::new(cond), body },
                line,
            }));
        }
        if (self.is_word("default") || self.is_word("CORE::default"))
            && matches!(self.peek_at(1).kind, TokenKind::LBrace)
        {
            self.bump();
            let body = self.parse_block()?;
            return Ok(Some(Stmt {
                kind: StmtKind::Default { body },
                line,
            }));
        }
        if (self.is_word("break") || self.is_word("CORE::break"))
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
        if (self.is_word("continue") || self.is_word("CORE::continue"))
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

    #[inline(never)]
    fn parse_format_or_yada_stmt(&mut self, line: u32) -> Result<Stmt, String> {
        if let TokenKind::FormatDecl(fb) = self.peek().kind.clone() {
            let (name, body) = *fb;
            self.bump();
            let fq_fmt = if name.contains("::") {
                name.clone()
            } else {
                format!("{}::{}", self.current_package, name)
            };
            if !self.defined_formats.insert(fq_fmt) {
                if self.warn_redefine_on {
                    self.push_experimental_warning(&format!("Format {} redefined", name), line);
                } else if !self.no_warn_redefine {
                    self.push_format_redefine_if_w_cold(&name, line);
                }
            }
            let lines = self.parse_format_body(&body, line)?;
            return Ok(Stmt {
                kind: StmtKind::FormatDef { name, lines },
                line,
            });
        }
        if matches!(
            self.peek_at(1).kind,
            TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
        ) {
            self.bump();
            self.eat(&TokenKind::Semi);
            return Ok(Stmt {
                kind: StmtKind::Expr(Expr {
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
                }),
                line,
            });
        }
        Err(format!("syntax error at line {}, near \"...\"", line))
    }

    #[inline(never)]
    fn parse_phase_block_stmt(&mut self, line: u32) -> Result<Stmt, String> {
        let phase = match self.bump().kind {
            TokenKind::Ident(s) => s,
            _ => unreachable!(),
        };
        let mut body = self.parse_block()?;
        if phase == "BEGIN" {
            self.postprocess_begin_block_cold(&mut body);
        }
        if phase == "BEGIN" || phase == "UNITCHECK" {
            self.begin_count += 1;
        }
        Ok(Stmt {
            kind: StmtKind::PhaseBlock { phase, body },
            line,
        })
    }

    #[inline(never)]
    fn postprocess_begin_block_cold(&mut self, body: &mut [Stmt]) {
        {
            let mut eval_strs: Vec<String> = Vec::new();
            #[inline(never)]
            fn collect_eval_use_strs(e: &Expr, out: &mut Vec<String>) {
                match &e.kind {
                    ExprKind::EvalStr(inner) => {
                        if let ExprKind::Str(s) = &inner.kind {
                            out.push(s.clone());
                        }
                    }
                    ExprKind::Unary { operand, .. } => collect_eval_use_strs(operand, out),
                    ExprKind::Binary { lhs, rhs, .. } => {
                        collect_eval_use_strs(lhs, out);
                        collect_eval_use_strs(rhs, out);
                    }
                    ExprKind::Call { args, .. } => {
                        for a in args {
                            collect_eval_use_strs(a, out);
                        }
                    }
                    _ => {}
                }
            }
            let mut begin_const_names: Vec<String> = Vec::new();
            #[inline(never)]
            fn collect_begin_const_imports(e: &mut Expr, out: &mut Vec<String>) {
                match &mut e.kind {
                    ExprKind::MethodCall {
                        invocant,
                        method: MethodName::Static(m),
                        args,
                        ..
                    } if m == "import"
                        && matches!(
                            &invocant.kind,
                            ExprKind::Bareword(w) | ExprKind::Str(w) if w == "constant"
                        ) =>
                    {
                        if let Some(first) = args.first() {
                            match &first.kind {
                                ExprKind::Str(cname) | ExprKind::Bareword(cname) => {
                                    out.push(cname.clone());
                                }
                                ExprKind::HashRef(items) => {
                                    let mut expect_key = true;
                                    for item in items {
                                        match &item.kind {
                                            ExprKind::Qw(words) => {
                                                for w in words {
                                                    if expect_key {
                                                        out.push(w.clone());
                                                    }
                                                    expect_key = !expect_key;
                                                }
                                            }
                                            ExprKind::Str(cname) | ExprKind::Bareword(cname) => {
                                                if expect_key {
                                                    out.push(cname.clone());
                                                }
                                                expect_key = !expect_key;
                                            }
                                            _ => {
                                                expect_key = !expect_key;
                                            }
                                        }
                                    }
                                }
                                ExprKind::Qw(words) => {
                                    if let Some(cname) = words.first() {
                                        out.push(cname.clone());
                                    }
                                }
                                _ => {}
                            }
                        }
                        // Ensure rvalue glob-slot expressions like `*Config::{NAME}` passed to
                        // `constant->import(...)` are evaluated as rvalues rather than lvalue elems.
                        for arg in args.iter_mut().skip(1) {
                            let is_glob_slot = matches!(
                                &arg.kind,
                                ExprKind::Index {
                                    target,
                                    is_hash: true,
                                    ..
                                } if matches!(
                                    &target.kind,
                                    ExprKind::Var { sigil: VarSigil::Glob, .. }
                                        | ExprKind::Deref { sigil: VarSigil::Glob, .. }
                                )
                            );
                            if is_glob_slot {
                                let line = arg.line;
                                let inner = std::mem::replace(
                                    arg,
                                    Expr {
                                        kind: ExprKind::Undef,
                                        line,
                                    },
                                );
                                *arg = Expr {
                                    kind: ExprKind::Unary {
                                        op: UnOp::Pos,
                                        operand: Box::new(inner),
                                    },
                                    line,
                                };
                            }
                        }
                    }
                    ExprKind::Unary { operand, .. } => collect_begin_const_imports(operand, out),
                    ExprKind::Binary { lhs, rhs, .. } => {
                        collect_begin_const_imports(lhs, out);
                        collect_begin_const_imports(rhs, out);
                    }
                    _ => {}
                }
            }
            for st in body.iter_mut() {
                let mut req_path = None;
                if let StmtKind::Expr(e) = &mut st.kind {
                    collect_eval_use_strs(e, &mut eval_strs);
                    collect_begin_const_imports(e, &mut begin_const_names);
                    if let ExprKind::Require(inner) = &e.kind {
                        if let ExprKind::Str(p) = &inner.kind {
                            req_path = Some(p.clone());
                        }
                    }
                } else if let StmtKind::Modifier { stmt, expr, .. } = &mut st.kind {
                    collect_eval_use_strs(expr, &mut eval_strs);
                    if let StmtKind::Expr(e) = &mut stmt.kind {
                        collect_eval_use_strs(e, &mut eval_strs);
                        collect_begin_const_imports(e, &mut begin_const_names);
                        if let ExprKind::Require(inner) = &e.kind {
                            if let ExprKind::Str(p) = &inner.kind {
                                req_path = Some(p.clone());
                            }
                        }
                    }
                }
                if let Some(path) = req_path {
                    if path.ends_with(".pl") || path.ends_with(".pm") {
                        if let Some(src) = self
                            .begin_require_resolver
                            .and_then(|resolver| resolver(&path))
                        {
                            for (name, proto_opt) in extract_file_sub_protos(&src) {
                                let dsubs = Rc::make_mut(&mut self.declared_subs);
                                dsubs.insert(name.clone());
                                let fq = format!("main::{}", name);
                                dsubs.insert(fq.clone());
                                if let Some(proto) = proto_opt {
                                    let sprotos = Rc::make_mut(&mut self.sub_protos);
                                    sprotos.entry(name).or_insert_with(|| proto.clone());
                                    sprotos.entry(fq).or_insert(proto);
                                }
                            }
                        }
                    }
                }
            }
            for cname in begin_const_names {
                self.register_declared_sub(&cname, Some(""));
            }
            for es in eval_strs {
                if let Some(pos) = es.find("qw(") {
                    let rest = &es[pos + 3..];
                    if let Some(end) = rest.find(')') {
                        let dsubs = Rc::make_mut(&mut self.declared_subs);
                        for tok in rest[..end].split_whitespace() {
                            if !tok.is_empty()
                                && !tok.starts_with(':')
                                && !tok.starts_with('-')
                                && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                            {
                                dsubs.insert(tok.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_special_sub_stmt(&mut self, line: u32) -> Result<Stmt, String> {
        let name = match self.bump().kind {
            TokenKind::Ident(s) => s,
            _ => unreachable!(),
        };
        Rc::make_mut(&mut self.declared_subs).insert(name.clone());
        let body = self.parse_block()?;
        Ok(Stmt {
            kind: StmtKind::SubDef {
                name,
                proto: None,
                body,
            },
            line,
        })
    }

    #[inline(never)]
    fn parse_primary_qx(&mut self, raw_parts: Vec<RawInterpPart>, line: u32) -> Result<Expr, String> {
        self.bump();
        let parts = self.convert_raw_interp(raw_parts, line)?;
        let cmd = Expr {
            kind: ExprKind::InterpStr(parts),
            line,
        };
        Ok(Expr {
            kind: ExprKind::Qx(Box::new(cmd)),
            line,
        })
    }

    #[inline(never)]
    fn parse_primary_lt(&mut self, line: u32) -> Result<Expr, String> {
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
        self.parse_primary_glob_cold(line)
    }

    #[cold]
    #[inline(never)]
    fn parse_primary_glob_cold(&mut self, line: u32) -> Result<Expr, String> {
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
                TokenKind::Tilde => glob_pat.push('~'),
                TokenKind::VarScalar(v) => {
                    glob_pat.push('$');
                    glob_pat.push_str(&v);
                }
                TokenKind::Str(s) | TokenKind::VStr(s) => glob_pat.push_str(&s),
                TokenKind::Int(i) => glob_pat.push_str(&i.to_string()),
                _ => {}
            }
        }
        self.expect_token(&TokenKind::Gt, "'>'")?;
        Ok(Expr {
            kind: ExprKind::GlobLit(glob_pat),
            line,
        })
    }

    #[inline(never)]
    fn try_parse_dollar_braced_cold(&mut self, line: u32) -> Result<Option<Expr>, String> {
        if matches!(self.peek_at(1).kind, TokenKind::BitXor)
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
                self.expect_token(&TokenKind::RBracket, "']'")?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                return Ok(Some(Expr {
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
                }));
            }
            if self.eat(&TokenKind::LBrace) {
                let key = self.parse_hash_key_expr()?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                return Ok(Some(Expr {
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
                }));
            }
            self.expect_token(&TokenKind::RBrace, "'}'")?;
            return Ok(Some(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name,
                },
                line,
            }));
        }
        if matches!(self.peek_at(1).kind, TokenKind::Ident(_))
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
                self.expect_token(&TokenKind::RBracket, "']'")?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                return Ok(Some(Expr {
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
                }));
            }
            if self.eat(&TokenKind::LBrace) {
                let key = self.parse_hash_key_expr()?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                return Ok(Some(Expr {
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
                }));
            }
            self.expect_token(&TokenKind::RBrace, "'}'")?;
            return Ok(Some(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name,
                },
                line,
            }));
        }
        if matches!(self.peek_at(2).kind, TokenKind::RBrace) {
            if let Some(punct_name) = braced_punct_var_name(&self.peek_at(1).kind) {
                self.bump(); // {
                self.bump(); // punct
                self.bump(); // }
                return Ok(Some(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name: punct_name,
                    },
                    line,
                }));
            }
        }
        Ok(None)
    }

    #[inline(never)]
    fn parse_primary_amp_cold(&mut self, line: u32) -> Result<Expr, String> {
        if let TokenKind::Ident(mut name) = self.peek_at(1).kind.clone() {
            self.bump();
            self.bump();
            if !self.lex_subs.is_empty() && !name.contains("::") {
                if let Some(entry) = self.lex_subs.get(&name) {
                    name = entry.fq_name.clone();
                }
            }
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
        } else if matches!(self.peek_at(1).kind, TokenKind::LBrace)
            && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
            && matches!(self.peek_at(3).kind, TokenKind::RBrace)
        {
            self.bump();
            self.bump();
            let mut name = match self.bump().kind {
                TokenKind::Ident(n) => n,
                _ => unreachable!(),
            };
            self.bump();
            if !self.lex_subs.is_empty() && !name.contains("::") {
                if let Some(entry) = self.lex_subs.get(&name) {
                    name = entry.fq_name.clone();
                }
            }
            Ok(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Code,
                    name,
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

    #[inline(never)]
    fn parse_primary_array_last_idx_cold(&mut self, name: String, line: u32) -> Result<Expr, String> {
        self.bump();
        if name == "\x00DEREF" {
            let inner = self.parse_deref_operand()?;
            Ok(Expr {
                kind: ExprKind::RefLastIdx(Box::new(inner)),
                line,
            })
        } else {
            if ident_segment_too_long(&name, 251) {
                return Err(self.err_at_line("Identifier too long", line));
            }
            Ok(Expr {
                kind: ExprKind::ArrayLastIdx(name),
                line,
            })
        }
    }

    #[cold]
    #[inline(never)]
    fn try_parse_braced_slice_cold(&mut self, is_kv: bool, line: u32) -> Result<Option<Expr>, String> {
        let saved = self.pos;
        let name = match self.peek_at(1).kind.clone() {
            TokenKind::Ident(n) => n,
            _ => return Ok(None),
        };
        self.bump(); // {
        self.bump(); // ident
        if self.eat(&TokenKind::LBrace) {
            if let Ok(key) = self.parse_hash_slice_key_expr() {
                if self.eat(&TokenKind::RBrace) && self.eat(&TokenKind::RBrace) {
                    return Ok(Some(Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Hash,
                                    name,
                                },
                                line,
                            }),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv,
                        },
                        line,
                    }));
                }
            }
        } else if self.eat(&TokenKind::LBracket) {
            if let Ok(idx) = self.parse_expr(0) {
                if self.eat(&TokenKind::RBracket) && self.eat(&TokenKind::RBrace) {
                    return Ok(Some(Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Array,
                                    name,
                                },
                                line,
                            }),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv,
                        },
                        line,
                    }));
                }
            }
        }
        self.pos = saved;
        Ok(None)
    }

    #[cold]
    #[inline(never)]
    fn parse_sigil_braced_ident_cold(&mut self, sigil: VarSigil, line: u32) -> Expr {
        self.bump(); // {
        let name = if matches!(self.peek().kind, TokenKind::BitXor) {
            self.bump();
            match self.bump().kind {
                TokenKind::Ident(n) => format!("^{}", n),
                _ => unreachable!(),
            }
        } else {
            match self.bump().kind {
                TokenKind::Plus => "+".to_owned(),
                TokenKind::Minus => "-".to_owned(),
                TokenKind::Ident(n) => n,
                _ => unreachable!(),
            }
        };
        self.bump(); // }
        Expr {
            kind: ExprKind::Var { sigil, name },
            line,
        }
    }

    #[inline(never)]
    fn parse_labeled_stmt(&mut self, name: String, line: u32) -> Result<Stmt, String> {
        self.bump(); // ident
        self.bump(); // :
        if matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof | TokenKind::Semi) {
            let _ = self.eat(&TokenKind::Semi);
            return Ok(Stmt {
                kind: StmtKind::Labeled {
                    label: name,
                    stmt: Box::new(Stmt {
                        kind: StmtKind::Empty,
                        line,
                    }),
                },
                line,
            });
        }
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
        Ok(inner)
    }

    #[cold]
    #[inline(never)]
    fn check_for_refalias_cold(&mut self, decl_ref: bool, refalias: bool, line: u32) -> Result<(), String> {
        if decl_ref {
            if !self.feature_declared_refs {
                return Err(self.err_at_line("The experimental declared_refs feature is not enabled", line));
            }
            if !self.no_warn_declared_refs {
                self.push_experimental_warning("Declaring references is experimental", line);
            }
        }
        if refalias {
            if !self.feature_refaliasing {
                if decl_ref && !self.no_warn_declared_refs {
                    self.pending_begin_stmts.pop();
                    return Err(format!(
                        "\x01LEXWARN:{}:Declaring references is experimental\x01Experimental aliasing via reference not enabled at {} line {}.\n",
                        line, self.current_file, line
                    ));
                }
                return Err(self.err_at_line("Experimental aliasing via reference not enabled", line));
            }
            if !self.no_warn_refaliasing {
                self.push_experimental_warning("Aliasing via reference is experimental", line);
            }
        }
        Ok(())
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        let line = self.line();
        if let TokenKind::LineFile(fname) = self.peek().kind.clone() {
            self.bump();
            self.current_file = fname.clone();
            self.has_line_file_directive = true;
            return Ok(Stmt {
                kind: StmtKind::SetFile(fname),
                line,
            });
        }
        if matches!(self.peek().kind, TokenKind::FormatDecl(_) | TokenKind::DotDotDot) {
            return self.parse_format_or_yada_stmt(line);
        }
        if self.eat(&TokenKind::Semi) {
            return Ok(Stmt {
                kind: StmtKind::Empty,
                line,
            });
        }
        if let Some(vcs_err) = self.check_vcs_conflict_marker() {
            self.deferred_errors
                .push((line, vcs_err.trim_end_matches('\n').to_owned()));
            while !self.at(&TokenKind::Eof) && self.line() == line {
                self.bump();
            }
            return Ok(Stmt {
                kind: StmtKind::Empty,
                line,
            });
        }

        // Check label `LABEL: stmt`
        if matches!(self.peek_at(1).kind, TokenKind::Colon) {
            if let TokenKind::Ident(name) = self.peek().kind.clone() {
                if name.chars().all(|c| c.is_alphanumeric() || c == '_')
                    && !matches!(
                        name.as_str(),
                        "if" | "unless" | "while" | "until" | "for" | "foreach" | "sub" | "package"
                            | "use" | "no" | "BEGIN" | "END" | "INIT" | "CHECK" | "UNITCHECK"
                    )
                {
                    return self.parse_labeled_stmt(name, line);
                }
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
        if self.is_word("if") && !self.lex_subs.contains_key("if") {
            return self.parse_if(false);
        }
        if self.is_word("unless") && !self.lex_subs.contains_key("unless") {
            return self.parse_if(true);
        }
        if self.is_word("while") && !self.lex_subs.contains_key("while") {
            return self.parse_while(false);
        }
        if self.is_word("until") && !self.lex_subs.contains_key("until") {
            return self.parse_while(true);
        }
        if (self.is_word("for") && !self.lex_subs.contains_key("for"))
            || (self.is_word("foreach") && !self.lex_subs.contains_key("foreach"))
        {
            return self.parse_for();
        }
        if (self.is_word("given") && !self.lex_subs.contains_key("given"))
            || self.is_word("CORE::given")
            || (self.is_word("when") && !self.lex_subs.contains_key("when"))
            || self.is_word("CORE::when")
            || (self.is_word("default") && !self.lex_subs.contains_key("default"))
            || self.is_word("CORE::default")
            || (self.feature_try && self.is_word("try") && !self.lex_subs.contains_key("try"))
            || (self.is_word("break") && !self.lex_subs.contains_key("break"))
            || self.is_word("CORE::break")
            || (self.is_word("continue") && !self.lex_subs.contains_key("continue"))
            || self.is_word("CORE::continue")
        {
            if let Some(stmt) = self.parse_given_when_stmt(line)? {
                return Ok(stmt);
            }
        }
        if self.is_word("sub") {
            // Distinguish `sub name { ... }`, `sub ::name { ... }`, `sub ::72 { ... }`,
            // and Perl 4 `sub 'Pkg'_name` from anonymous `sub { ... }` expression
            if matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                || (matches!(self.peek_at(1).kind, TokenKind::DoubleColon)
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_) | TokenKind::Int(_)))
                || (matches!(self.peek_at(1).kind, TokenKind::Str(_))
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_)))
            {
                return self.parse_sub_def(None);
            }
        }
        if (self.is_word("my") || self.is_word("our") || self.is_word("state"))
            && matches!(self.peek_at(1).kind, TokenKind::Ident(ref w) if w == "sub")
            && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
        {
            let lex_kind = match self.bump().kind {
                TokenKind::Ident(ref w) if w == "our" => DeclKind::Our,
                TokenKind::Ident(ref w) if w == "state" => DeclKind::State,
                _ => DeclKind::My,
            };
            return self.parse_sub_def(Some(lex_kind));
        }
        if (self.is_word("BEGIN")
            || self.is_word("END")
            || self.is_word("INIT")
            || self.is_word("CHECK")
            || self.is_word("UNITCHECK"))
            && matches!(self.peek_at(1).kind, TokenKind::LBrace)
        {
            return self.parse_phase_block_stmt(line);
        }
        if (self.is_word("BEGIN")
            || self.is_word("END")
            || self.is_word("INIT")
            || self.is_word("CHECK")
            || self.is_word("UNITCHECK"))
            && matches!(self.peek_at(1).kind, TokenKind::Diamond(_) | TokenKind::Lt)
        {
            if let TokenKind::Ident(kw) = self.peek().kind.clone() {
                return Err(format!(
                    "Illegal declaration of subroutine {} at {} line {}.",
                    kw, self.current_file, line
                ));
            }
        }
        if (self.is_word("DESTROY") || self.is_word("AUTOLOAD"))
            && matches!(self.peek_at(1).kind, TokenKind::LBrace)
        {
            return self.parse_special_sub_stmt(line);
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
        if self.feature_fc
            && self.sub_parse_depth == 0
            && !self.suppress_fc_slash_dual
            && self.lookup_sub_proto("fc") == Some("")
            && self.stmt_has_bare_fc_slash()
        {
            return self.parse_fc_slash_dual_stmt_cold(line);
        }
        let expr = self.parse_expr(0)?;
        let mut stmt = Stmt {
            kind: StmtKind::Expr(expr),
            line,
        };

        // Trailing statement modifier (Classic Perl 5 permits at most one modifier per statement)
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
        } else if self.eat_word("when") {
            Some(ModifierKind::When)
        } else {
            None
        };
        if let Some(mk) = mod_kind {
            let cond = self.parse_expr(0)?;
            stmt = Stmt {
                kind: StmtKind::Modifier {
                    stmt: Box::new(stmt),
                    kind: mk,
                    expr: Box::new(cond),
                },
                line,
            };
            if let TokenKind::Ident(w) = &self.peek().kind {
                if matches!(
                    w.as_str(),
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                ) {
                    return Err(format!(
                        "syntax error at {} line {}, near \"{}\"\n",
                        self.current_file,
                        self.line(),
                        w
                    ));
                }
            }
        }

        if !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            if !self.eat(&TokenKind::Semi) {
                if let Some(err) = self.missing_operator_or_semi_err_cold(&stmt) {
                    return Err(err);
                }
            }
        }
        Ok(stmt)
    }

    fn parse_if(&mut self, is_unless: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // if/unless
        self.expect_token(&TokenKind::LParen, "'('")?;
        let cond = self.parse_expr(0)?;
        self.expect_token(&TokenKind::RParen, "')'")?;
        let then_block = self.parse_block()?;
        let mut elsifs = Vec::new();
        while self.eat_word("elsif") {
            self.expect_token(&TokenKind::LParen, "'('")?;
            let ec = self.parse_expr(0)?;
            self.expect_token(&TokenKind::RParen, "')'")?;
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
                    cond: Box::new(cond),
                    then_block,
                    elsifs,
                    else_block,
                }
            } else {
                StmtKind::If {
                    cond: Box::new(cond),
                    then_block,
                    elsifs,
                    else_block,
                }
            },
            line,
        })
    }

    #[inline(never)]
    fn parse_while(&mut self, negated: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump();
        self.expect_token(&TokenKind::LParen, "'('")?;
        let cond = if self.at(&TokenKind::RParen) {
            Expr {
                kind: ExprKind::Int(1),
                line,
            }
        } else {
            self.parse_expr(0)?
        };
        self.expect_token(&TokenKind::RParen, "')'")?;
        let body = self.parse_block()?;
        let continue_block = if self.eat_word("continue") {
            Some(self.parse_block()?)
        } else {
            None
        };
        Ok(Stmt {
            kind: StmtKind::While {
                cond: Box::new(cond),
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

        if self.at(&TokenKind::LParen) && self.is_c_for_header() {
            self.bump(); // (
            let init = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(Box::new(self.parse_expr(0)?))
            };
            self.expect_token(&TokenKind::Semi, "';'")?;
            let cond = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(Box::new(self.parse_expr(0)?))
            };
            self.expect_token(&TokenKind::Semi, "';'")?;
            let step = if self.at(&TokenKind::RParen) {
                None
            } else {
                Some(Box::new(self.parse_expr(0)?))
            };
            self.expect_token(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            let continue_block = if self.eat_word("continue") {
                Some(self.parse_block()?)
            } else {
                None
            };
            return Ok(Stmt {
                kind: StmtKind::CFor {
                    init,
                    cond,
                    step,
                    body,
                    continue_block,
                    label: None,
                },
                line,
            });
        }
        self.parse_foreach_cold(line)
    }

    #[cold]
    #[inline(never)]
    fn parse_foreach_cold(&mut self, line: u32) -> Result<Stmt, String> {
        // Check foreach with explicit loop variable: `for my $x (@list)`, `for $x (@list)`,
        // or refaliasing `for \%_ (@list)` / `for \my $x (@list)` / `for my \$x (@list)`
        let mut decl = None;
        let mut var = None;
        let leading_backslash = self.eat(&TokenKind::Backslash);
        let mut refalias = leading_backslash;
        let mut decl_ref = false;
        if self.is_word("my")
            || self.is_word("our")
            || self.is_word("local")
            || self.is_word("state")
            || self.is_word("CORE::state")
        {
            decl = Some(match self.bump().kind {
                TokenKind::Ident(s) => match s.as_str() {
                    "my" => DeclKind::My,
                    "our" => DeclKind::Our,
                    "local" => DeclKind::Local,
                    "state" | "CORE::state" => DeclKind::State,
                    _ => DeclKind::My,
                },
                _ => DeclKind::My,
            });
            if let TokenKind::Ident(class_name) = self.peek().kind.clone() {
                if matches!(
                    self.peek_at(1).kind,
                    TokenKind::VarScalar(_)
                        | TokenKind::VarArray(_)
                        | TokenKind::VarHash(_)
                        | TokenKind::Backslash
                ) {
                    self.bump();
                    let norm_cls = class_name.trim_end_matches("::").to_owned();
                    if !self.declared_packages.contains(&norm_cls) {
                        self.typed_my_classes.push((
                            class_name,
                            self.current_package.clone(),
                            line,
                            self.begin_count,
                        ));
                    }
                }
            }
            if !refalias && self.eat(&TokenKind::Backslash) {
                refalias = true;
                decl_ref = true;
            }
            if decl_ref || refalias {
                self.check_for_refalias_cold(decl_ref, refalias, line)?;
            }
            let v = self.parse_primary()?;
            if !refalias && !matches!(v.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }) {
                return Err(format!(
                    "Missing $ on loop variable at {} line {}.",
                    self.current_file, line
                ));
            }
            var = Some(if refalias {
                Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(v),
                    },
                    line,
                }
            } else {
                v
            });
        } else if refalias
            && matches!(
                self.peek().kind,
                TokenKind::VarScalar(_)
                    | TokenKind::VarArray(_)
                    | TokenKind::VarHash(_)
                    | TokenKind::VarCode(_)
            )
        {
            if !self.feature_refaliasing {
                return Err(self.err_at_line("Experimental aliasing via reference not enabled", line));
            }
            if !self.no_warn_refaliasing {
                self.push_experimental_warning("Aliasing via reference is experimental", line);
            }
            let v = self.parse_primary()?;
            var = Some(Expr {
                kind: ExprKind::Unary {
                    op: UnOp::Ref,
                    operand: Box::new(v),
                },
                line,
            });
        } else if matches!(self.peek().kind, TokenKind::VarScalar(_)) {
            let v = self.parse_primary()?;
            var = Some(v);
        }

        if var.is_some() {
            self.expect_token(&TokenKind::LParen, "'('")?;
            let list = self.parse_expr(0)?;
            self.expect_token(&TokenKind::RParen, "')'")?;
            let body = self.parse_block()?;
            let continue_block = if self.eat_word("continue") {
                Some(self.parse_block()?)
            } else {
                None
            };
            let effective_decl = if refalias && decl == Some(DeclKind::State) {
                Some(DeclKind::My)
            } else {
                decl
            };
            return Ok(Stmt {
                kind: StmtKind::Foreach {
                    var: var.map(Box::new),
                    decl: effective_decl,
                    list: Box::new(list),
                    body,
                    continue_block,
                    label: None,
                },
                line,
            });
        }

        if let TokenKind::Ident(bad_word) = &self.peek().kind {
            if let TokenKind::VarScalar(vn) = &self.peek_at(1).kind {
                if vn.len() > 251 {
                    let err_line = self.peek_at(1).line + 1;
                    return Err(format!(
                        "syntax error at {} line {}, near \"foreach {}\n\"\nIdentifier too long at {} line {}.",
                        self.current_file, err_line, bad_word, self.current_file, err_line
                    ));
                }
            }
            if !self.at(&TokenKind::LParen) {
                if ident_segment_too_long(bad_word, 252) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
                return Err(self.err_at_line("Missing $ on loop variable", line));
            }
        }

        self.expect_token(&TokenKind::LParen, "'('")?;
        let list = self.parse_expr(0)?;
        self.expect_token(&TokenKind::RParen, "')'")?;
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
                list: Box::new(list),
                body,
                continue_block,
                label: None,
            },
            line,
        })
    }

    fn is_c_for_header(&self) -> bool {
        let mut depth = 0i32;
        let mut brace_depth = 0i32;
        let mut i = self.pos + 1;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                TokenKind::LBrace => brace_depth += 1,
                TokenKind::RBrace => brace_depth = (brace_depth - 1).max(0),
                TokenKind::Semi if depth == 0 && brace_depth == 0 => return true,
                TokenKind::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn parse_sub_def_sig_header(
        &mut self,
        proto: &mut Option<String>,
        fq_name_for_attrs: &str,
        line: u32,
    ) -> Result<(Option<Vec<SigParam>>, Vec<String>), String> {
        let (has_const_attr, cattrs) = if self.at(&TokenKind::Colon) {
            self.parse_attrs(proto, true, Some(fq_name_for_attrs), true)?
        } else {
            (false, Vec::new())
        };
        if has_const_attr {
            return Err(self.err_at_line(":const is not permitted on named subroutines", line));
        }
        if self.at(&TokenKind::LParen) {
            let sig = self.parse_signature()?;
            if self.at(&TokenKind::Colon) {
                return Err(self.err_at_line("Subroutine attributes must come before the signature", self.line()));
            }
            return Ok((Some(sig), cattrs));
        }
        Ok((None, cattrs))
    }

    #[inline(never)]
    fn parse_sub_def(&mut self, lex_kind: Option<DeclKind>) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // sub
        let name = match self.bump().kind {
            TokenKind::Ident(mut s) => {
                if s.ends_with("::") {
                    if let TokenKind::Int(n) = self.peek().kind {
                        self.bump();
                        s.push_str(&n.to_string());
                    }
                }
                s
            }
            TokenKind::DoubleColon => match self.bump().kind {
                TokenKind::Ident(rest) => format!("::{}", rest),
                TokenKind::Int(n) => format!("::{}", n),
                other => {
                    return Err(format!(
                        "Expected sub name at line {}, got {:?}",
                        line, other
                    ))
                }
            },
            TokenKind::Str(pkg_part) => match self.bump().kind {
                TokenKind::Ident(rest) => format!("{}::{}", pkg_part, rest),
                other => {
                    return Err(format!(
                        "Expected sub name at line {}, got {:?}",
                        line, other
                    ))
                }
            },
            other => {
                return Err(format!(
                    "Expected sub name at line {}, got {:?}",
                    line, other
                ))
            }
        };
        let (emit_name, fq_name_for_attrs, is_lex_only, lex_binding) = match lex_kind {
            Some(DeclKind::Our) => {
                if name.contains("::") {
                    return Err(format_lex_sub_pkg_err_cold(
                        DeclKind::Our,
                        &name,
                        &self.current_file,
                        line,
                    ));
                }
                let fq = format!("{}::{}", self.current_package, name);
                let binding = Some((
                    name.clone(),
                    LexSubEntry {
                        fq_name: fq.clone(),
                        is_our: true,
                        is_my: false,
                        scope_depth: self.block_depth,
                        decl_anon_depth: 0,
                    },
                ));
                (fq.clone(), fq, false, binding)
            }
            Some(lk @ (DeclKind::My | DeclKind::State)) => {
                if name.contains("::") {
                    let kw = if lk == DeclKind::State { "state" } else { "my" };
                    self.deferred_errors.push((
                        line,
                        format!(
                            "\"{}\" subroutine &{} can't be in a package at {} line {}, near \"{} sub {}\"",
                            kw, name, self.current_file, line, kw, name
                        ),
                    ));
                    while !self.at(&TokenKind::Semi)
                        && !self.at(&TokenKind::RBrace)
                        && !self.at(&TokenKind::Eof)
                    {
                        if self.at(&TokenKind::LBrace) {
                            let _ = self.parse_block();
                            break;
                        }
                        self.bump();
                    }
                    self.eat(&TokenKind::Semi);
                    return Ok(Stmt {
                        kind: StmtKind::Empty,
                        line,
                    });
                }
                static NEXT_LEXSUB_ID: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(1);
                let id = NEXT_LEXSUB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let tag = if lk == DeclKind::State { 's' } else { 'm' };
                let fq = format!("__perlrs_lexsub_{}{}::{}", tag, id, name);
                let binding = Some((
                    name.clone(),
                    LexSubEntry {
                        fq_name: fq.clone(),
                        is_our: false,
                        is_my: lk == DeclKind::My,
                        scope_depth: self.block_depth,
                        decl_anon_depth: self.anon_sub_depth,
                    },
                ));
                (fq, name.clone(), true, binding)
            }
            _ => {
                if !name.contains("::") {
                    if let Some(existing) = self.lex_subs.get(&name).cloned() {
                        let diag = if existing.is_our {
                            existing.fq_name.clone()
                        } else {
                            name.clone()
                        };
                        (existing.fq_name, diag, !existing.is_our, None)
                    } else {
                        let fq = format!("{}::{}", self.current_package, name);
                        (name.clone(), fq, false, None)
                    }
                } else {
                    let fq = name
                        .strip_prefix("::")
                        .map(|s| format!("main::{}", s))
                        .unwrap_or_else(|| name.clone());
                    (name.clone(), fq, false, None)
                }
            }
        };
        if let Some(lk @ (DeclKind::My | DeclKind::State)) = lex_kind {
            if let Some(prev) = self.lex_subs.get(&name) {
                if !prev.is_our && prev.scope_depth == self.block_depth {
                    let kw = if lk == DeclKind::State { "state" } else { "my" };
                    let msg = format!(
                        "\"{}\" subroutine &{} masks earlier declaration in same scope",
                        kw, name
                    );
                    if self.current_file != "-" {
                        self.push_line_file_misc_warning_cold(&msg, line);
                    } else {
                        self.lex_warnings.push((line, msg));
                    }
                }
            }
        }
        let mut proto: Option<String> = None;
        let mut sig_opt: Option<Vec<SigParam>> = None;
        let sub_cattrs: Vec<String>;
        if self.feature_signatures {
            let (s, ca) = self.parse_sub_def_sig_header(&mut proto, &fq_name_for_attrs, line)?;
            sig_opt = s;
            sub_cattrs = ca;
        } else {
            proto = if self.at(&TokenKind::LParen) {
                let parsed = self.maybe_parse_proto()?;
                if let Some(raw) = self
                    .raw_sub_protos
                    .get_mut(&(line, name.clone()))
                    .and_then(|q| q.pop_front())
                {
                    Some(raw)
                } else {
                    parsed
                }
            } else {
                None
            };
            // Parse optional subroutine attributes like `:lvalue`, `:prototype($)`, `:const`
            let (has_const_attr, cattrs) = if self.at(&TokenKind::Colon) {
                self.parse_attrs(&mut proto, true, Some(&fq_name_for_attrs), false)?
            } else {
                (false, Vec::new())
            };
            sub_cattrs = cattrs;
            if has_const_attr {
                return Err(self.err_at_line(":const is not permitted on named subroutines", line));
            }
            if self.at(&TokenKind::LParen) {
                return Err(self.err_at_near("syntax error", self.line(), "("));
            }
        }
        let mut suppress_compiler_illegalproto = false;
        if !self.feature_signatures && !self.no_warn_illegalproto {
            if let Some(ref p) = proto {
                let clean_p = if p == "\x01lvalue" {
                    None
                } else if let Some(rest) = p.strip_prefix("\x01lvalue:") {
                    Some(rest)
                } else {
                    Some(p.as_str())
                };
                if let Some(cp) = clean_p {
                    if is_lex_only {
                        suppress_compiler_illegalproto =
                            self.emit_lex_sub_proto_warning_cold(&fq_name_for_attrs, cp, line);
                    }
                    self.maybe_push_extra_proto_warnings(&fq_name_for_attrs, cp, line);
                }
            }
        }
        if self.eat(&TokenKind::Semi) || self.at(&TokenKind::RBrace) || self.at(&TokenKind::Eof) {
            self.register_declared_sub(&emit_name, proto.as_deref());
            if let Some((short, entry)) = lex_binding {
                Rc::make_mut(&mut self.lex_subs).insert(short, entry);
            }
            if !sub_cattrs.is_empty() {
                self.queue_sub_attr_calls(&emit_name, &sub_cattrs, line);
            }
            let stmt = Stmt {
                kind: StmtKind::SubDecl {
                    name: emit_name,
                    proto,
                },
                line,
            };
            return Ok(if suppress_compiler_illegalproto {
                wrap_no_illegalproto_stmt_cold(stmt, line)
            } else {
                stmt
            });
        }
        if !self.at(&TokenKind::LBrace) {
            return Err(self.err_at_line_parts("Illegal declaration of subroutine ", &fq_name_for_attrs, "", line));
        }
        let user_body = self.parse_block()?;
        self.register_declared_sub(&emit_name, proto.as_deref());
        if let Some((short, entry)) = lex_binding {
            Rc::make_mut(&mut self.lex_subs).insert(short, entry);
        }
        if !sub_cattrs.is_empty() {
            self.queue_sub_attr_calls(&emit_name, &sub_cattrs, line);
        }
        let mut body = if let Some(sig) = sig_opt {
            self.desugar_signature_body(&fq_name_for_attrs, sig, user_body, line)
        } else {
            user_body
        };
        if matches!(body.last().map(|s| &s.kind), Some(StmtKind::Labeled { .. })) {
            patch_trailing_empty_label_sub_body_cold(&mut body);
        }
        if self.has_line_file_directive && !body.is_empty() {
            let is_const_lit = proto.as_deref() == Some("")
                && body.len() == 1
                && matches!(
                    &body[0].kind,
                    StmtKind::Expr(e)
                        if matches!(
                            e.kind,
                            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Str(_) | ExprKind::VStr(_)
                        )
                );
            if !is_const_lit {
                body.insert(
                    0,
                    Stmt {
                        kind: StmtKind::SetFile(self.current_file.clone()),
                        line,
                    },
                );
            }
        }
        let stmt = Stmt {
            kind: StmtKind::SubDef {
                name: emit_name,
                proto,
                body,
            },
            line,
        };
        Ok(if suppress_compiler_illegalproto {
            wrap_no_illegalproto_stmt_cold(stmt, line)
        } else {
            stmt
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_attrs(
        &mut self,
        proto_out: &mut Option<String>,
        is_sub: bool,
        sub_fq_name: Option<&str>,
        allow_sig_paren: bool,
    ) -> Result<(bool, Vec<String>), String> {
        let mut is_const = false;
        let mut is_lvalue = false;
        let mut custom_attrs: Vec<String> = Vec::new();
        if self.at(&TokenKind::ColonEq) {
            return Err(self.err_at_line(
                "Use of := for an empty attribute list is not allowed",
                self.line(),
            ));
        }
        if !self.eat(&TokenKind::Colon) {
            return Ok((false, custom_attrs));
        }
        let had_classic_proto = is_sub && proto_out.is_some();
        let mut saw_proto_attr = false;
        loop {
            while self.eat(&TokenKind::Colon) {}
            // Check valid terminators of an attribute list
            let is_term = if is_sub {
                matches!(
                    self.peek().kind,
                    TokenKind::Semi
                        | TokenKind::LBrace
                        | TokenKind::RBrace
                        | TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::Comma
                        | TokenKind::FatArrow
                        | TokenKind::Eof
                ) || (allow_sig_paren && self.at(&TokenKind::LParen))
            } else {
                matches!(
                    self.peek().kind,
                    TokenKind::Semi
                        | TokenKind::Eq
                        | TokenKind::Comma
                        | TokenKind::RParen
                        | TokenKind::RBrace
                        | TokenKind::RBracket
                        | TokenKind::LBracket
                        | TokenKind::LBrace
                        | TokenKind::AndAnd
                        | TokenKind::OrOr
                        | TokenKind::SlashSlash
                        | TokenKind::Eof
                ) || matches!(
                    &self.peek().kind,
                    TokenKind::Ident(w) if matches!(
                        w.as_str(),
                        "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or" | "xor"
                    )
                )
            };
            if is_term {
                break;
            }
            let attr_line = self.line();
            let attr_name = match self.peek().kind.clone() {
                TokenKind::Ident(s) => {
                    self.bump();
                    if s.contains("::") || s.contains('\'') {
                        return Err(self.err_at_line("Invalid separator character ':' in attribute list", attr_line));
                    }
                    s
                }
                TokenKind::Int(n) => {
                    return Err(format!(
                        "syntax error at {} line {}, near \": {}\"\n",
                        self.current_file, attr_line, n
                    ));
                }
                TokenKind::Float(f) => {
                    return Err(format!(
                        "syntax error at {} line {}, near \": {}\"\n",
                        self.current_file, attr_line, f
                    ));
                }
                ref other => {
                    let sep_ch = match other {
                        TokenKind::Plus => '+',
                        TokenKind::Minus => '-',
                        TokenKind::Star => '*',
                        TokenKind::Slash => '/',
                        TokenKind::Percent => '%',
                        TokenKind::Dot => '.',
                        TokenKind::Bang => '!',
                        TokenKind::Amp => '&',
                        TokenKind::BitOr => '|',
                        TokenKind::BitXor => '^',
                        TokenKind::Tilde => '~',
                        TokenKind::Question => '?',
                        TokenKind::Lt => '<',
                        TokenKind::Gt => '>',
                        TokenKind::Dollar => '$',
                        TokenKind::At => '@',
                        _ => {
                            return Err(self.err_at_near("syntax error", attr_line, ":"));
                        }
                    };
                    return Err(format!(
                        "Invalid separator character '{}' in attribute list at {} line {}.\n",
                        sep_ch, self.current_file, attr_line
                    ));
                }
            };
            if is_sub {
                if attr_name == "const" {
                    is_const = true;
                } else if attr_name == "lvalue" {
                    is_lvalue = true;
                }
            }
            // Built-in parameterless attributes (`:method`, `:lvalue`, `:const`, `:locked`, `:shared`, `:unique`)
            // must NOT consume a following `(...)` because under `use feature 'signatures'` that `(...)`
            // is the subroutine signature (e.g. `sub t104 :method ($a) {}`, `sub f :lvalue ($a = ...) {}`).
            let takes_no_arg = matches!(
                attr_name.as_str(),
                "method" | "lvalue" | "const" | "locked" | "shared" | "unique"
            );
            let mut param_opt: Option<String> = None;
            if !takes_no_arg && self.at(&TokenKind::LParen) {
                let pv = self.parse_attr_param(attr_line, attr_name == "prototype")?;
                if is_sub && attr_name == "prototype" {
                    if saw_proto_attr {
                        self.push_experimental_warning(
                            &format!(
                                "Attribute prototype({}) discards earlier prototype attribute in same sub",
                                pv
                            ),
                            attr_line,
                        );
                    } else if had_classic_proto {
                        if let Some(old_p) = proto_out.as_deref() {
                            let illegal_fq = sub_fq_name.unwrap_or("?");
                            if !self.no_warn_illegalproto && proto_has_illegal_chars(old_p) {
                                self.lex_warnings.push((
                                    attr_line,
                                    format!("Illegal character in prototype for {} : {}", illegal_fq, old_p),
                                ));
                            }
                            let override_fq_owned;
                            let override_fq = match sub_fq_name {
                                Some(fq) => fq,
                                None => {
                                    override_fq_owned = format!("{}::__ANON__", self.current_package);
                                    &override_fq_owned
                                }
                            };
                            self.push_after_warning(
                                &format!(
                                    "Prototype '{}' overridden by attribute 'prototype({})' in {}",
                                    old_p, pv, override_fq
                                ),
                                attr_line,
                            );
                        }
                    }
                    saw_proto_attr = true;
                    *proto_out = Some(pv.clone());
                }
                param_opt = Some(pv);
            }
            if is_sub
                && !matches!(
                    attr_name.as_str(),
                    "prototype" | "lvalue" | "const" | "locked" | "unique"
                )
            {
                if let Some(pv) = param_opt {
                    custom_attrs.push(format!("{}({})", attr_name, pv));
                } else {
                    custom_attrs.push(attr_name);
                }
            } else if !is_sub && attr_name != "unique" {
                if let Some(pv) = param_opt {
                    custom_attrs.push(format!("{}({})", attr_name, pv));
                } else {
                    custom_attrs.push(attr_name);
                }
            }
        }
        if is_lvalue && !is_const {
            if let Some(clean) = proto_out.take() {
                *proto_out = Some(format!("\x01lvalue:{}", clean));
            } else {
                *proto_out = Some("\x01lvalue".to_owned());
            }
        }
        Ok((is_const, custom_attrs))
    }

    #[cold]
    #[inline(never)]
    fn parse_attr_param(&mut self, attr_line: u32, is_proto: bool) -> Result<String, String> {
        self.bump(); // (
        let mut out = String::new();
        let mut depth = 1usize;
        while depth > 0 && !self.at(&TokenKind::Eof) {
            let t = self.bump();
            match t.kind {
                TokenKind::LParen => {
                    depth += 1;
                    out.push('(');
                }
                TokenKind::RParen => {
                    depth -= 1;
                    if depth > 0 {
                        out.push(')');
                    }
                }
                TokenKind::Dollar => out.push('$'),
                TokenKind::At => out.push('@'),
                TokenKind::Percent => out.push('%'),
                TokenKind::Amp => out.push('&'),
                TokenKind::AndAnd => out.push_str("&&"),
                TokenKind::Star => out.push('*'),
                TokenKind::StarStar => out.push_str("**"),
                TokenKind::Backslash => out.push('\\'),
                TokenKind::Semi => out.push(';'),
                TokenKind::Comma => out.push(','),
                TokenKind::Eq => out.push('='),
                TokenKind::LBracket => out.push('['),
                TokenKind::RBracket => out.push(']'),
                TokenKind::LBrace => out.push('{'),
                TokenKind::RBrace => out.push('}'),
                TokenKind::Plus => out.push('+'),
                TokenKind::Minus => out.push('-'),
                TokenKind::Colon => out.push(':'),
                TokenKind::ColonEq => out.push_str(":="),
                TokenKind::Int(n) => out.push_str(&n.to_string()),
                TokenKind::Float(f) => out.push_str(&f.to_string()),
                TokenKind::Str(s) | TokenKind::VStr(s) => {
                    if !is_proto {
                        let mut chars = s.chars().peekable();
                        while let Some(c) = chars.next() {
                            if c == '\\' {
                                out.push('\\');
                                if let Some(nc) = chars.next() {
                                    out.push(nc);
                                }
                            } else if c == '(' {
                                depth += 1;
                                out.push('(');
                            } else if c == ')' {
                                depth = depth.saturating_sub(1);
                                if depth > 0 {
                                    out.push(')');
                                }
                            } else {
                                out.push(c);
                            }
                        }
                    } else {
                        out.push_str(&s);
                    }
                }
                TokenKind::VarScalar(n) => {
                    out.push('$');
                    if n == ")" {
                        depth -= 1;
                        if depth > 0 {
                            out.push(')');
                        }
                    } else if n == "(" {
                        depth += 1;
                        out.push('(');
                    } else {
                        out.push_str(&n);
                    }
                }
                TokenKind::VarArray(n) => {
                    out.push('@');
                    out.push_str(&n);
                }
                TokenKind::VarHash(n) => {
                    out.push('%');
                    out.push_str(&n);
                }
                TokenKind::VarCode(n) => {
                    out.push('&');
                    out.push_str(&n);
                }
                TokenKind::VarGlob(n) => {
                    out.push('*');
                    if n == ")" {
                        depth -= 1;
                        if depth > 0 {
                            out.push(')');
                        }
                    } else if n == "(" {
                        depth += 1;
                        out.push('(');
                    } else {
                        out.push_str(&n);
                    }
                }
                TokenKind::Ident(s) => out.push_str(&s),
                _ => {}
            }
        }
        if depth > 0 {
            return Err(format!(
                "Unterminated attribute parameter in attribute list at {} line {}.",
                self.current_file, attr_line
            ));
        }
        Ok(out)
    }

    #[inline(never)]
    fn maybe_parse_proto(&mut self) -> Result<Option<String>, String> {
        if !self.at(&TokenKind::LParen) {
            return Ok(None);
        }
        let proto_line = self.line();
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
                TokenKind::AndAnd => proto.push_str("&&"),
                TokenKind::Star => proto.push('*'),
                TokenKind::StarStar => proto.push_str("**"),
                TokenKind::Backslash => proto.push('\\'),
                TokenKind::Semi => proto.push(';'),
                TokenKind::Comma => proto.push(','),
                TokenKind::Eq => proto.push('='),
                TokenKind::ColonEq => proto.push_str(":="),
                TokenKind::LBracket => proto.push('['),
                TokenKind::RBracket => proto.push(']'),
                TokenKind::Plus => proto.push('+'),
                TokenKind::VarScalar(n) => {
                    proto.push('$');
                    if n == ")" {
                        depth -= 1;
                        if depth > 0 {
                            proto.push(')');
                        }
                    } else if n == "(" {
                        depth += 1;
                        proto.push('(');
                    } else {
                        proto.push_str(&n);
                    }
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
                    if n == ")" {
                        depth -= 1;
                        if depth > 0 {
                            proto.push(')');
                        }
                    } else if n == "(" {
                        depth += 1;
                        proto.push('(');
                    } else {
                        proto.push_str(&n);
                    }
                }
                TokenKind::Ident(s) => proto.push_str(&s),
                _ => {}
            }
        }
        if depth > 0 {
            return Err(format!(
                "Prototype not terminated at {} line {}.",
                self.current_file, proto_line
            ));
        }
        Ok(Some(proto))
    }

    #[inline(never)]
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
            TokenKind::PackageVersion(raw) => {
                let raw = raw.clone();
                self.bump();
                Some(validate_strict_package_version(&raw, line)?)
            }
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
        Rc::make_mut(&mut self.declared_packages).insert(name.trim_end_matches("::").to_owned());
        if version.is_some() {
            self.begin_count += 1;
        }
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

    #[cold]
    #[inline(never)]
    fn parse_use(&mut self, negated: bool) -> Result<Stmt, String> {
        let line = self.line();
        self.bump(); // use/no
        let mut version = None;
        let module = match self.peek().kind.clone() {
            TokenKind::Ident(s) => {
                self.bump();
                // Check `use v5.34;` / `use v5.5.640;`
                if s.starts_with('v') && s[1..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let mut full = s.clone();
                    while self.eat(&TokenKind::Dot) {
                        match self.peek().kind {
                            TokenKind::Int(n) => {
                                self.bump();
                                full.push('.');
                                full.push_str(&n.to_string());
                            }
                            TokenKind::Float(f) => {
                                self.bump();
                                full.push('.');
                                full.push_str(&f.to_string());
                            }
                            _ => break,
                        }
                    }
                    version = Some(full.clone());
                    full
                } else {
                    s
                }
            }
            TokenKind::Str(v) | TokenKind::VStr(v) => {
                self.bump();
                version = Some(v.clone());
                v
            }
            TokenKind::Float(f) => {
                self.bump();
                let mut v = f.to_string();
                while self.eat(&TokenKind::Dot) {
                    match self.peek().kind {
                        TokenKind::Int(n) => {
                            self.bump();
                            v.push('.');
                            v.push_str(&n.to_string());
                        }
                        TokenKind::Float(f2) => {
                            self.bump();
                            v.push('.');
                            v.push_str(&f2.to_string());
                        }
                        _ => break,
                    }
                }
                version = Some(v.clone());
                v
            }
            TokenKind::Int(i) => {
                self.bump();
                let mut v = i.to_string();
                while self.eat(&TokenKind::Dot) {
                    match self.peek().kind {
                        TokenKind::Int(n) => {
                            self.bump();
                            v.push('.');
                            v.push_str(&n.to_string());
                        }
                        TokenKind::Float(f2) => {
                            self.bump();
                            v.push('.');
                            v.push_str(&f2.to_string());
                        }
                        _ => break,
                    }
                }
                version = Some(v.clone());
                v
            }
            _other => {
                let kw = if negated { "no" } else { "use" };
                return Err(self.err_at_near("syntax error", line, kw))
            }
        };
        if module.ends_with("::") && self.at(&TokenKind::LBrace) {
            return Err(self.err_at_near("syntax error", line, &format!("use {}{{", module)));
        }
        if !negated
            && version.is_none()
            && !matches!(
                module.as_str(),
                "strict" | "warnings" | "feature" | "utf8" | "bytes" | "integer" | "vars"
                    | "subs" | "constant" | "overload" | "fields" | "base" | "parent" | "lib"
                    | "open" | "locale" | "re" | "charnames" | "mro" | "experimental" | "less"
                    | "sort" | "ops" | "sigtrap" | "diagnostics" | "autodie" | "bignum"
                    | "bigint" | "bigrat" | "encoding"
            )
        {
            self.has_non_pragma_import = true;
            self.pending_use_modules.push((module.clone(), line));
        }
        let prev_in_const = self.in_use_constant_args;
        if !negated && module == "constant" {
            self.in_use_constant_args = true;
        }
        let args_res: Result<Option<Expr>, String> = if self.at(&TokenKind::Semi)
            || self.at(&TokenKind::RBrace)
            || self.at(&TokenKind::Eof)
        {
            Ok(None)
        } else if version.is_none()
            && matches!(self.peek().kind, TokenKind::VStr(_))
            && matches!(
                self.peek_at(1).kind,
                TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
            )
        {
            let vline = self.line();
            let v = match self.bump().kind {
                TokenKind::VStr(s) => s,
                _ => unreachable!(),
            };
            Ok(Some(Expr {
                kind: ExprKind::VStr(v),
                line: vline,
            }))
        } else if !negated
            && version.is_none()
            && !module.is_empty()
            && matches!(
                self.peek().kind,
                TokenKind::Float(_) | TokenKind::Int(_) | TokenKind::VStr(_)
            )
            && !matches!(
                self.peek_at(1).kind,
                TokenKind::Semi
                    | TokenKind::RBrace
                    | TokenKind::Eof
                    | TokenKind::Comma
                    | TokenKind::FatArrow
            )
            && matches!(
                self.peek_at(1).kind,
                TokenKind::LBrace
                    | TokenKind::LParen
                    | TokenKind::Plus
                    | TokenKind::Qw(_)
                    | TokenKind::Ident(_)
                    | TokenKind::Str(_)
                    | TokenKind::InterpStr(_)
                    | TokenKind::VarScalar(_)
                    | TokenKind::VarArray(_)
                    | TokenKind::VarHash(_)
                    | TokenKind::Backslash
            )
        {
            (|| -> Result<Option<Expr>, String> {
                let ver_expr = self.parse_primary()?;
                let raw_import = if self.at(&TokenKind::LParen) {
                    let e = self.parse_expr(0)?;
                    match e.kind {
                        ExprKind::List(_) => e,
                        _ => Expr {
                            line: e.line,
                            kind: ExprKind::List(vec![e]),
                        },
                    }
                } else {
                    self.parse_expr(0)?
                };
                let import_expr = match raw_import.kind {
                    ExprKind::Unary { op: UnOp::Pos, operand }
                        if matches!(operand.kind, ExprKind::HashRef(_) | ExprKind::Qw(_)) =>
                    {
                        *operand
                    }
                    _ => raw_import,
                };
                Ok(Some(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("\x00use_mod_ver".to_owned()),
                            line,
                        }),
                        args: vec![ver_expr, import_expr],
                        filehandle: None,
                    },
                    line,
                }))
            })()
        } else if self.at(&TokenKind::LParen) {
            self.parse_expr(0).map(|e| {
                Some(match e.kind {
                    ExprKind::List(_) => e,
                    _ => Expr {
                        line: e.line,
                        kind: ExprKind::List(vec![e]),
                    },
                })
            })
        } else {
            self.parse_expr(0).map(|raw_import| {
                let unwrapped = match raw_import.kind {
                    ExprKind::Unary { op: UnOp::Pos, operand }
                        if !negated
                            && module == "constant"
                            && matches!(operand.kind, ExprKind::HashRef(_) | ExprKind::Qw(_)) =>
                    {
                        *operand
                    }
                    _ => raw_import,
                };
                Some(unwrapped)
            })
        };
        self.in_use_constant_args = prev_in_const;
        let args = args_res?;
        if version.is_none() || args.is_some() {
            self.begin_count += 1;
        }
        if !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            self.eat(&TokenKind::Semi);
        }
        let eff_args = args.as_ref().map(|raw_expr| match &raw_expr.kind {
            ExprKind::Call { callee, args: cargs, .. }
                if matches!(&callee.kind, ExprKind::Bareword(b) if b == "\x00use_mod_ver")
                    && cargs.len() == 2 =>
            {
                &cargs[1]
            }
            _ => raw_expr,
        });
        if !negated && module == "constant" {
            if let Some(expr) = eff_args {
                fn extract_cname(e: &Expr) -> Option<&str> {
                    match &e.kind {
                        ExprKind::Str(cname) | ExprKind::Bareword(cname) => Some(cname.as_str()),
                        ExprKind::Call { callee, args: cargs, .. }
                            if matches!(&callee.kind, ExprKind::Bareword(b) if b == "\x00const_feat_key")
                                && cargs.len() == 1 =>
                        {
                            match &cargs[0].kind {
                                ExprKind::Str(cname) => Some(cname.as_str()),
                                _ => None,
                            }
                        }
                        _ => None,
                    }
                }
                let is_core_non_feat_kw = |w: &str| -> bool {
                    matches!(
                        w,
                        "print" | "printf" | "open" | "close" | "die" | "warn" | "eval" | "do"
                            | "sort" | "map" | "grep" | "split" | "join" | "push" | "pop"
                            | "shift" | "unshift" | "splice" | "substr" | "index" | "rindex"
                            | "length" | "ref" | "defined" | "undef" | "exists" | "delete"
                            | "keys" | "values" | "each" | "scalar" | "reverse" | "chomp"
                            | "chop" | "lc" | "uc" | "lcfirst" | "ucfirst" | "ord" | "chr"
                            | "hex" | "oct" | "abs" | "int" | "sqrt" | "sin" | "cos" | "exp"
                            | "log" | "rand" | "srand" | "time" | "sleep" | "exit" | "system"
                            | "exec" | "read" | "write" | "seek" | "tell" | "eof" | "stat"
                            | "lstat" | "chmod" | "chown" | "unlink" | "rename" | "mkdir"
                            | "rmdir" | "chdir" | "glob" | "pack" | "unpack" | "vec" | "caller"
                            | "wantarray" | "prototype" | "bless" | "tie" | "untie" | "tied"
                            | "binmode" | "select" | "sprintf" | "quotemeta" | "pos" | "return"
                            | "if" | "unless" | "elsif" | "else" | "while" | "until" | "for"
                            | "foreach" | "my" | "our" | "local" | "sub" | "use" | "no"
                            | "package" | "and" | "or" | "xor" | "not" | "eq" | "ne" | "lt"
                            | "gt" | "le" | "ge" | "cmp"
                    )
                };
                let reg_const_name = |parser: &mut Self, cname: &str| {
                    if !is_core_non_feat_kw(cname) {
                        parser.register_declared_sub(cname, Some(""));
                    }
                };
                let reg_hash_items = |parser: &mut Self, items: &[Expr]| {
                    let mut expect_key = true;
                    for item in items {
                        match &item.kind {
                            ExprKind::Qw(words) => {
                                for w in words {
                                    if expect_key {
                                        reg_const_name(parser, w);
                                    }
                                    expect_key = !expect_key;
                                }
                            }
                            _ => {
                                if expect_key {
                                    if let Some(cname) = extract_cname(item) {
                                        reg_const_name(parser, cname);
                                    }
                                }
                                expect_key = !expect_key;
                            }
                        }
                    }
                };
                let mut unpos = expr;
                while let ExprKind::Unary { op: UnOp::Pos, operand } = &unpos.kind {
                    unpos = operand;
                }
                match &unpos.kind {
                    ExprKind::Binary {
                        op: BinOp::Comma, ..
                    } => {
                        let mut cur = unpos;
                        while let ExprKind::Binary {
                            op: BinOp::Comma,
                            lhs,
                            ..
                        } = &cur.kind
                        {
                            cur = lhs;
                        }
                        while let ExprKind::Unary { op: UnOp::Pos, operand } = &cur.kind {
                            cur = operand;
                        }
                        if let ExprKind::Qw(words) = &cur.kind {
                            if let Some(cname) = words.first() {
                                reg_const_name(self, cname);
                            }
                        } else if let Some(cname) = extract_cname(cur) {
                            reg_const_name(self, cname);
                        }
                    }
                    ExprKind::Qw(words) => {
                        if let Some(cname) = words.first() {
                            reg_const_name(self, cname);
                        }
                    }
                    ExprKind::HashRef(items) => {
                        reg_hash_items(self, items);
                    }
                    ExprKind::List(list_items) if !list_items.is_empty() => {
                        let mut head = &list_items[0];
                        while let ExprKind::Unary { op: UnOp::Pos, operand } = &head.kind {
                            head = operand;
                        }
                        if list_items.len() == 1 {
                            if let ExprKind::HashRef(items) = &head.kind {
                                reg_hash_items(self, items);
                            } else if let ExprKind::Qw(words) = &head.kind {
                                if let Some(cname) = words.first() {
                                    reg_const_name(self, cname);
                                }
                            } else if let Some(cname) = extract_cname(head) {
                                reg_const_name(self, cname);
                            }
                        } else if let ExprKind::Qw(words) = &head.kind {
                            if let Some(cname) = words.first() {
                                reg_const_name(self, cname);
                            }
                        } else if let Some(cname) = extract_cname(head) {
                            reg_const_name(self, cname);
                        }
                    }
                    ExprKind::Float(_) | ExprKind::Int(_) | ExprKind::VStr(_) => {
                        // Versioned `use constant 1.03 { fc => 12 }` or `use constant 1.03 fc => 12`:
                        // register constant sub names ahead of time so subsequent statements on
                        // the same or later lines see the `()` prototype.
                        let mut k = 0usize;
                        if self.peek_at(k).kind == TokenKind::LParen {
                            k += 1;
                        }
                        if self.peek_at(k).kind == TokenKind::Plus {
                            k += 1;
                        }
                        if self.peek_at(k).kind == TokenKind::LBrace {
                            let mut depth = 0usize;
                            let mut expect_key = true;
                            let mut inner_depth = 0usize;
                            loop {
                                let tk = self.peek_at(k).kind.clone();
                                if tk == TokenKind::Eof {
                                    break;
                                }
                                match tk {
                                    TokenKind::LBrace => depth += 1,
                                    TokenKind::RBrace => {
                                        if depth <= 1 {
                                            break;
                                        }
                                        depth -= 1;
                                    }
                                    TokenKind::LParen | TokenKind::LBracket if depth == 1 => {
                                        inner_depth += 1;
                                    }
                                    TokenKind::RParen | TokenKind::RBracket
                                        if depth == 1 && inner_depth > 0 =>
                                    {
                                        inner_depth -= 1;
                                    }
                                    TokenKind::Qw(words) if depth == 1 && inner_depth == 0 => {
                                        for w in words {
                                            if expect_key {
                                                self.register_declared_sub(&w, Some(""));
                                            }
                                            expect_key = !expect_key;
                                        }
                                    }
                                    TokenKind::FatArrow | TokenKind::Comma
                                        if depth == 1 && inner_depth == 0 =>
                                    {
                                        if expect_key && k > 0 {
                                            if let TokenKind::Ident(cname) | TokenKind::Str(cname) =
                                                &self.peek_at(k - 1).kind
                                            {
                                                self.register_declared_sub(&cname.clone(), Some(""));
                                            }
                                            expect_key = false;
                                        } else {
                                            expect_key = true;
                                        }
                                    }
                                    _ => {}
                                }
                                k += 1;
                            }
                        } else if let TokenKind::Qw(words) = self.peek_at(k).kind.clone() {
                            if let Some(cname) = words.first() {
                                self.register_declared_sub(cname, Some(""));
                            }
                        } else if let TokenKind::Ident(cname) | TokenKind::Str(cname) =
                            &self.peek_at(k).kind
                        {
                            self.register_declared_sub(&cname.clone(), Some(""));
                        }
                    }
                    _ => {
                        if let Some(cname) = extract_cname(unpos) {
                            self.register_declared_sub(cname, Some(""));
                        }
                    }
                }
            }
        } else if !negated && module == "subs" {
            if let Some(expr) = eff_args {
                match &expr.kind {
                    ExprKind::Qw(names) => {
                        for n in names {
                            self.register_declared_sub(n, None);
                        }
                    }
                    ExprKind::Str(n) => {
                        self.register_declared_sub(n, None);
                    }
                    ExprKind::List(items) => {
                        for it in items {
                            if let ExprKind::Str(n) = &it.kind {
                                self.register_declared_sub(n, None);
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if !negated && module == "if" {
            if let Some(expr) = eff_args {
                let items = flatten_comma(expr.clone());
                if let Some(mod_item) = items.get(1) {
                    if matches!(
                        &mod_item.kind,
                        ExprKind::Str(m) | ExprKind::Bareword(m) if m == "File::Spec::Functions"
                    ) {
                        self.register_file_spec_functions_subs_cold(true);
                    }
                }
                for it in items.into_iter().skip(2) {
                    match it.kind {
                        ExprKind::Str(n) | ExprKind::Bareword(n) if !n.starts_with(':') && !n.starts_with('-') => {
                            self.register_declared_sub(&n, None);
                        }
                        ExprKind::Qw(names) => {
                            for n in names {
                                if !n.starts_with(':') && !n.starts_with('-') {
                                    self.register_declared_sub(&n, None);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        } else if module == "feature" {
            if let Some(expr) = eff_args {
                let items = flatten_comma(expr.clone());
                let mut touched = false;
                let mut touched_fc = false;
                let mut touched_state = false;
                let mut touched_say = false;
                let mut touched_try = false;
                let mut touched_sigs = false;
                let mut touched_decl_refs = false;
                let mut touched_refalias = false;
                let mut touched_postderef_qq = false;
                let mut touched_bitwise = false;
                let mut touched_unicode_strings = false;
                for it in items {
                    let check_name = |n: &str,
                                      touched: &mut bool,
                                      touched_fc: &mut bool,
                                      touched_state: &mut bool,
                                      touched_say: &mut bool,
                                      touched_try: &mut bool,
                                      touched_sigs: &mut bool,
                                      touched_decl_refs: &mut bool,
                                      touched_refalias: &mut bool,
                                      touched_postderef_qq: &mut bool,
                                      touched_bitwise: &mut bool,
                                      touched_unicode_strings: &mut bool| {
                        if matches!(
                            n,
                            "evalbytes" | ":5.16" | ":5.18" | ":5.20" | ":5.22" | ":5.24"
                                | ":5.26" | ":5.28" | ":5.30" | ":5.32" | ":5.34" | ":5.36"
                                | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched = true;
                        }
                        if matches!(
                            n,
                            "fc" | ":5.16" | ":5.18" | ":5.20" | ":5.22" | ":5.24"
                                | ":5.26" | ":5.28" | ":5.30" | ":5.32" | ":5.34" | ":5.36"
                                | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_fc = true;
                        }
                        if matches!(
                            n,
                            "state" | ":5.10" | ":5.12" | ":5.14" | ":5.16" | ":5.18"
                                | ":5.20" | ":5.22" | ":5.24" | ":5.26" | ":5.28" | ":5.30"
                                | ":5.32" | ":5.34" | ":5.36" | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_state = true;
                        }
                        if matches!(
                            n,
                            "say" | ":5.10" | ":5.12" | ":5.14" | ":5.16" | ":5.18"
                                | ":5.20" | ":5.22" | ":5.24" | ":5.26" | ":5.28" | ":5.30"
                                | ":5.32" | ":5.34" | ":5.36" | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_say = true;
                        }
                        if n == "try" {
                            *touched_try = true;
                        }
                        if matches!(n, "signatures" | ":5.36" | ":5.38" | ":5.40") {
                            *touched_sigs = true;
                        }
                        if n == "declared_refs" || n == ":all" {
                            *touched_decl_refs = true;
                        }
                        if n == "refaliasing" || n == ":all" {
                            *touched_refalias = true;
                        }
                        if matches!(
                            n,
                            "postderef_qq" | ":5.24" | ":5.26" | ":5.28" | ":5.30" | ":5.32"
                                | ":5.34" | ":5.36" | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_postderef_qq = true;
                        }
                        if matches!(
                            n,
                            "bitwise" | ":5.28" | ":5.30" | ":5.32" | ":5.34" | ":5.36"
                                | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_bitwise = true;
                        }
                        if matches!(
                            n,
                            "unicode_strings" | ":5.12" | ":5.14" | ":5.16" | ":5.18"
                                | ":5.20" | ":5.22" | ":5.24" | ":5.26" | ":5.28" | ":5.30"
                                | ":5.32" | ":5.34" | ":5.36" | ":5.38" | ":5.40" | ":all"
                        ) {
                            *touched_unicode_strings = true;
                        }
                    };
                    match it.kind {
                        ExprKind::Str(n) | ExprKind::Bareword(n) => {
                            check_name(
                                &n,
                                &mut touched,
                                &mut touched_fc,
                                &mut touched_state,
                                &mut touched_say,
                                &mut touched_try,
                                &mut touched_sigs,
                                &mut touched_decl_refs,
                                &mut touched_refalias,
                                &mut touched_postderef_qq,
                                &mut touched_bitwise,
                                &mut touched_unicode_strings,
                            );
                        }
                        ExprKind::Qw(names) => {
                            for n in names {
                                check_name(
                                    &n,
                                    &mut touched,
                                    &mut touched_fc,
                                    &mut touched_state,
                                    &mut touched_say,
                                    &mut touched_try,
                                    &mut touched_sigs,
                                    &mut touched_decl_refs,
                                    &mut touched_refalias,
                                    &mut touched_postderef_qq,
                                    &mut touched_bitwise,
                                    &mut touched_unicode_strings,
                                );
                            }
                        }
                        _ => {}
                    }
                }
                if touched {
                    self.feature_evalbytes = !negated;
                }
                if touched_fc {
                    self.feature_fc = !negated;
                }
                if touched_state {
                    self.feature_state = !negated;
                }
                if touched_say {
                    self.feature_say = !negated;
                }
                if touched_try {
                    self.feature_try = !negated;
                }
                if touched_sigs {
                    self.feature_signatures = !negated;
                }
                if touched_decl_refs {
                    self.feature_declared_refs = !negated;
                }
                if touched_refalias {
                    self.feature_refaliasing = !negated;
                }
                if touched_postderef_qq {
                    self.feature_postderef_qq = !negated;
                }
                if touched_bitwise {
                    self.feature_bitwise = !negated;
                }
                if touched_unicode_strings {
                    self.feature_unicode_strings = !negated;
                }
            } else if negated {
                self.feature_evalbytes = false;
                self.feature_fc = false;
                self.feature_state = false;
                self.feature_say = false;
                self.feature_try = false;
                self.feature_signatures = false;
                self.feature_declared_refs = false;
                self.feature_refaliasing = false;
                self.feature_postderef_qq = false;
                self.feature_bitwise = false;
                self.feature_unicode_strings = false;
            }
        } else if module == "experimental" {
            if let Some(expr) = eff_args {
                let items = flatten_comma(expr.clone());
                for it in items {
                    let mut names_vec = Vec::new();
                    match it.kind {
                        ExprKind::Str(n) | ExprKind::Bareword(n) => names_vec.push(n),
                        ExprKind::Qw(ns) => names_vec.extend(ns),
                        _ => {}
                    }
                    for n in names_vec {
                        match n.as_str() {
                            "signatures" => self.feature_signatures = !negated,
                            "declared_refs" => {
                                self.feature_declared_refs = !negated;
                                self.feature_refaliasing = !negated;
                                if !negated {
                                    self.no_warn_declared_refs = true;
                                    self.no_warn_refaliasing = true;
                                }
                            }
                            "refaliasing" => {
                                self.feature_refaliasing = !negated;
                                if !negated {
                                    self.no_warn_refaliasing = true;
                                }
                            }
                            "postderef_qq" => self.feature_postderef_qq = !negated,
                            "bitwise" => self.feature_bitwise = !negated,
                            "try" => self.feature_try = !negated,
                            "smartmatch" => {
                                if !negated {
                                    self.no_warn_smartmatch = true;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        } else if module == "warnings" || module == "locale" || module == "re" {
            self.update_use_pragma_flags_cold(&module, negated, args.as_ref());
        }
        if let Some(ref ver) = version {
            let vtrim = ver.trim_start_matches('v');
            let mut parts: Vec<u32> = vtrim.split('.').filter_map(|p| p.parse().ok()).collect();
            if parts.len() < 2 {
                let vchars: Vec<u32> = ver.chars().map(|c| c as u32).collect();
                if vchars.len() >= 2 && vchars[0] >= 5 && vchars[0] <= 20 && vchars[1] <= 100 {
                    parts = vchars;
                }
            }
            let (enables_510, enables_512, enables_516, enables_524, enables_536) =
                if parts.len() >= 2 && parts[0] >= 5 {
                    let minor = if parts[1] >= 100 { parts[1] / 1000 } else { parts[1] };
                    (
                        parts[0] > 5 || minor >= 10,
                        parts[0] > 5 || minor >= 11,
                        parts[0] > 5 || minor >= 15,
                        parts[0] > 5 || minor >= 24,
                        parts[0] > 5 || minor >= 36,
                    )
                } else {
                    (false, false, false, false, false)
                };
            if enables_510 {
                self.feature_state = !negated;
                self.feature_say = !negated;
            } else if !negated {
                self.feature_state = false;
                self.feature_say = false;
            }
            if enables_512 {
                self.feature_unicode_strings = !negated;
            }
            if enables_516 {
                self.feature_evalbytes = !negated;
                self.feature_fc = !negated;
            } else if !negated {
                self.feature_fc = false;
            }
            if enables_524 {
                self.feature_postderef_qq = !negated;
            }
            if enables_536 {
                self.feature_signatures = !negated;
            }
        }
        if !negated && module == "threads" {
            let empty_import = matches!(
                args.as_ref().map(|e| &e.kind),
                Some(ExprKind::List(items)) if items.is_empty()
            );
            if !empty_import {
                self.register_declared_sub("async", None);
            }
        }
        if !negated && module == "Scalar::Util" {
            if let Some(ref expr) = args {
                for it in flatten_comma(expr.clone()) {
                    match it.kind {
                        ExprKind::Str(n) | ExprKind::Bareword(n) => {
                            if !n.starts_with(':') {
                                self.register_declared_sub(&n, None);
                            }
                        }
                        ExprKind::Qw(names) => {
                            for n in names {
                                if !n.starts_with(':') {
                                    self.register_declared_sub(&n, None);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if !negated && module == "Filter::Util::Call" {
            let empty_import = matches!(
                args.as_ref().map(|e| &e.kind),
                Some(ExprKind::List(items)) if items.is_empty()
            );
            if !empty_import {
                for fn_name in ["filter_add", "filter_del", "filter_read", "filter_read_exact"] {
                    self.register_declared_sub(fn_name, None);
                }
            }
        }
        if !negated && module == "threads::shared" {
            for (fn_name, proto) in [
                ("share", Some("\\[$@%]")),
                ("shared_clone", Some("$")),
                ("is_shared", Some("\\[$@%]")),
                ("cond_wait", Some("\\[$@%];\\[$@%]")),
                ("cond_timedwait", Some("\\[$@%]$;\\[$@%]")),
                ("cond_signal", Some("\\[$@%]")),
                ("cond_broadcast", Some("\\[$@%]")),
                ("lock", Some("\\[$@%]")),
            ] {
                self.register_declared_sub(fn_name, proto);
            }
        }
        if !negated && module == "File::Spec::Functions" {
            self.register_file_spec_functions_subs_cold(false);
        }
        if module == "mro" {
            let dsubs = Rc::make_mut(&mut self.declared_subs);
            for fn_name in [
                "mro::get_isarev",
                "mro::get_linear_isa",
                "mro::set_mro",
                "mro::get_mro",
                "mro::get_pkg_gen",
                "mro::method_changed_in",
                "mro::invalidate_all_method_caches",
                "mro::is_universal",
            ] {
                dsubs.insert(fn_name.to_owned());
            }
        }
        Ok(Stmt {
            kind: StmtKind::Use {
                negated,
                module,
                version,
                args: args.map(Box::new),
            },
            line,
        })
    }

    // =========================================================================
    // Pratt Expression Parser respecting classic Perl 5 precedence
    // =========================================================================

    #[cold]
    #[inline(never)]
    fn expr_depth_overflow_err(&self) -> String {
        if self.has_unclosed_bracket_to_eof() {
            format!(
                "Missing right curly or square bracket at {} line {}, at end of line\n",
                self.current_file,
                self.line()
            )
        } else {
            "Expression nested too deeply".to_owned()
        }
    }

    #[inline(never)]
    fn validate_assign_lhs_cold(&mut self, lhs: &Expr, line: u32) -> Result<(), String> {
        if matches!(
            lhs.kind,
            ExprKind::List(_)
                | ExprKind::Ternary { .. }
                | ExprKind::Unary { op: UnOp::Ref, .. }
                | ExprKind::Translit { .. }
                | ExprKind::Call { .. }
        ) {
            if let Some(err) = check_assign_lhs_errors(lhs, &self.current_file, line) {
                return Err(err);
            }
        }
        if is_refalias_lhs(lhs) {
            let is_deferred_state_ref = matches!(
                &lhs.kind,
                ExprKind::Unary { op: UnOp::Ref, operand }
                    if matches!(
                        &operand.kind,
                        ExprKind::Decl { kind: DeclKind::State, target, .. }
                            if !matches!(target.kind, ExprKind::List(_))
                    )
            );
            if !self.feature_refaliasing {
                if !is_deferred_state_ref {
                    return Err(self.err_at_line("Experimental aliasing via reference not enabled", line));
                }
            } else if !self.no_warn_refaliasing {
                self.push_experimental_warning("Aliasing via reference is experimental", line);
            }
        }
        Ok(())
    }

    #[inline]
    fn bump_expr_depth(&mut self) -> Result<(), String> {
        self.expr_depth += 1;
        if self.expr_depth > 200 {
            return Err(self.expr_depth_overflow_err());
        }
        Ok(())
    }

    pub fn parse_expr(&mut self, min_bp: u8) -> Result<Expr, String> {
        self.expr_depth += 1;
        if self.expr_depth > 200 {
            self.expr_depth -= 1;
            return Err(self.expr_depth_overflow_err());
        }
        let prev_min_bp = self.current_min_bp;
        self.current_min_bp = min_bp;
        let res = self.parse_expr_inner(min_bp);
        self.current_min_bp = prev_min_bp;
        self.expr_depth -= 1;
        res
    }

    fn parse_expr_inner(&mut self, min_bp: u8) -> Result<Expr, String> {
        let lhs = self.parse_prefix_expr()?;
        self.parse_expr_rest(lhs, min_bp)
    }

    fn parse_expr_rest(&mut self, lhs: Expr, min_bp: u8) -> Result<Expr, String> {
        let saved_depth = self.expr_depth;
        let res = self.parse_expr_rest_inner(lhs, min_bp);
        self.expr_depth = saved_depth;
        res
    }

    fn parse_expr_rest_inner(&mut self, mut lhs: Expr, min_bp: u8) -> Result<Expr, String> {

        loop {
            let line = self.line();
            // Postfix operators (arrow, indexing, call, ++, --)
            if self.eat(&TokenKind::Arrow) {
                self.bump_expr_depth()?;
                lhs = self.parse_arrow_postfix(lhs, line)?;
                continue;
            }
            if self.eat(&TokenKind::PlusPlus) {
                self.bump_expr_depth()?;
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
                self.bump_expr_depth()?;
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
                self.bump_expr_depth()?;
                self.bump();
                let idx = self.parse_expr(0)?;
                self.expect_token(&TokenKind::RBracket, "']'")?;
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
                    ExprKind::Slice { is_kv: true, .. } => {
                        return Err(format!(
                            "syntax error at {} line {}, near \"}}[\"\n",
                            self.current_file, line
                        ));
                    }
                    ExprKind::Call { .. } | ExprKind::Slice { .. } => Expr {
                        kind: ExprKind::Index {
                            target: Box::new(lhs),
                            index: Box::new(idx),
                            is_hash: false,
                            is_arrow: true,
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
                && (matches!(
                    lhs.kind,
                    ExprKind::Var { .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Slice { .. }
                        | ExprKind::Deref { .. }
                ) || matches!(
                    &lhs.kind,
                    ExprKind::Call { callee, .. } if !matches!(callee.kind, ExprKind::Bareword(_))
                ))
            {
                self.bump_expr_depth()?;
                self.bump();
                let is_hash_slice = matches!(
                    lhs.kind,
                    ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
                );
                let key = if is_hash_slice {
                    self.parse_hash_slice_key_expr()?
                } else {
                    self.parse_hash_key_expr()?
                };
                self.expect_token(&TokenKind::RBrace, "'}'")?;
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
                    ExprKind::Slice { is_kv: true, .. } => {
                        return Err(format!(
                            "syntax error at {} line {}, near \"}}{{\"\n",
                            self.current_file, line
                        ));
                    }
                    ExprKind::Call { .. } | ExprKind::Slice { .. } => Expr {
                        kind: ExprKind::Index {
                            target: Box::new(lhs),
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
                && (matches!(
                    lhs.kind,
                    ExprKind::Bareword(_)
                        | ExprKind::Var { sigil: VarSigil::Code, .. }
                        | ExprKind::Deref { sigil: VarSigil::Code, .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Slice { .. }
                ) || matches!(
                    &lhs.kind,
                    ExprKind::Call { callee, .. } if !matches!(callee.kind, ExprKind::Bareword(_))
                ))
            {
                self.bump_expr_depth()?;
                let args = self.parse_paren_args()?;
                if !args.is_empty()
                    && matches!(
                        &lhs.kind,
                        ExprKind::Var { sigil: VarSigil::Code, name } if name == "CORE::__SUB__"
                    )
                {
                    lhs = self.build_core_sub_call_with_args_cold(args, line);
                } else {
                    lhs = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(lhs),
                            args,
                            filehandle: None,
                        },
                        line,
                    };
                }
                continue;
            }

            // Ternary `?:` (precedence 24, right-assoc); parse deep right-nested chains iteratively
            if self.at(&TokenKind::Question) {
                let (l_bp, _) = (25, 24);
                if l_bp < min_bp {
                    break;
                }
                self.bump_expr_depth()?;
                self.bump();
                let then_expr = self.parse_expr(0)?;
                self.expect_token(&TokenKind::Colon, "':'")?;
                let mut branches: Vec<(Expr, Expr, u32)> = vec![(lhs, then_expr, line)];
                let mut open_parens: usize = 0;
                let mut first_paren: Option<(usize, usize)> = None;
                let mut else_expr = loop {
                    if branches.len() < 100_000 {
                        let saved_pos = self.pos;
                        let had_paren = if self.at(&TokenKind::LParen) {
                            self.bump();
                            true
                        } else {
                            false
                        };
                        let next_line = self.peek().line;
                        if let Ok(next_cond) = self.parse_expr(26) {
                            if self.at(&TokenKind::Question) {
                                self.bump();
                                let next_then = self.parse_expr(0)?;
                                self.expect_token(&TokenKind::Colon, "':'")?;
                                if had_paren {
                                    if first_paren.is_none() {
                                        first_paren = Some((saved_pos, branches.len()));
                                    }
                                    open_parens += 1;
                                }
                                branches.push((next_cond, next_then, next_line));
                                continue;
                            }
                        }
                        self.pos = saved_pos;
                    }
                    break self.parse_expr(24)?;
                };
                if open_parens > 0 {
                    let mut closed_ok = true;
                    for _ in 0..open_parens {
                        if !self.eat(&TokenKind::RParen) {
                            closed_ok = false;
                            break;
                        }
                    }
                    let safe_after_paren = closed_ok
                        && matches!(
                            &self.peek().kind,
                            TokenKind::Semi
                                | TokenKind::Comma
                                | TokenKind::FatArrow
                                | TokenKind::RParen
                                | TokenKind::RBracket
                                | TokenKind::RBrace
                                | TokenKind::Colon
                                | TokenKind::Eof
                        )
                        || (closed_ok
                            && matches!(
                                &self.peek().kind,
                                TokenKind::Ident(w)
                                    if matches!(
                                        w.as_str(),
                                        "and" | "or" | "xor" | "if" | "unless" | "while"
                                            | "until" | "for" | "foreach" | "when"
                                    )
                            ));
                    if !safe_after_paren {
                        if let Some((rewind_pos, saved_len)) = first_paren {
                            self.pos = rewind_pos;
                            branches.truncate(saved_len);
                            else_expr = self.parse_expr(24)?;
                        }
                    }
                }
                lhs = if branches.len() <= 8 {
                    let mut acc = else_expr;
                    while let Some((c, t, l)) = branches.pop() {
                        acc = Expr {
                            kind: ExprKind::Ternary {
                                cond: Box::new(c),
                                then_expr: Box::new(t),
                                else_expr: Box::new(acc),
                            },
                            line: l,
                        };
                    }
                    acc
                } else {
                    Expr {
                        kind: ExprKind::TernaryChain {
                            branches,
                            else_expr: Box::new(else_expr),
                        },
                        line,
                    }
                };
                continue;
            }

            // Fat comma `=>` auto-quotes left bareword (left-associative like Comma)
            if self.at(&TokenKind::FatArrow) {
                let (l_bp, r_bp) = (15, 16);
                if l_bp < min_bp {
                    break;
                }
                self.bump();
                autoquote_fat_arrow_lhs(&mut lhs);
                if self.at(&TokenKind::Arrow) {
                    break;
                }
                if matches!(
                    self.peek().kind,
                    TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                        | TokenKind::Semi
                        | TokenKind::Eof
                        | TokenKind::Comma
                        | TokenKind::FatArrow
                        | TokenKind::OrOr
                        | TokenKind::AndAnd
                        | TokenKind::SlashSlash
                        | TokenKind::Eq
                ) || matches!(
                    &self.peek().kind,
                    TokenKind::Ident(w)
                        if matches!(
                            w.as_str(),
                            "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and" | "or" | "xor"
                        ) && !matches!(self.peek_at(1).kind, TokenKind::FatArrow)
                ) {
                    continue;
                }
                let rhs = self.parse_expr(r_bp)?;
                self.bump_expr_depth()?;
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

            // Check for VCS conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) after a value
            if let Some(vcs_err) = self.check_vcs_conflict_marker() {
                return Err(vcs_err);
            }
            // Binary operator binding powers (matching Perl perlop precedence table)
            let Some((op, l_bp, r_bp)) = self.peek_infix_op() else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            let bumped = self.bump();
            if op == BinOp::SmartMatch && matches!(bumped.kind, TokenKind::Tilde) {
                self.bump(); // consume second `~` in `undef ~~ undef`
            }

            if op == BinOp::Comma && self.at(&TokenKind::Arrow) {
                break;
            }
            if op == BinOp::Comma
                && (matches!(
                    self.peek().kind,
                    TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                        | TokenKind::Semi
                        | TokenKind::Eof
                        | TokenKind::Comma
                        | TokenKind::FatArrow
                        | TokenKind::OrOr
                        | TokenKind::AndAnd
                        | TokenKind::SlashSlash
                        | TokenKind::Eq
                ) || matches!(
                    &self.peek().kind,
                    TokenKind::Ident(w)
                        if matches!(
                            w.as_str(),
                            "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and" | "or" | "xor"
                        ) && !matches!(self.peek_at(1).kind, TokenKind::FatArrow)
                ))
            {
                continue;
            }

            self.bump_expr_depth()?;

            // Special handling for `=~` / `!~` with regex/subst/translit
            if matches!(op, BinOp::Match | BinOp::NotMatch) {
                lhs = self.parse_match_rhs_cold(lhs, op, r_bp, line)?;
                continue;
            }

            // Chained / non-associative comparison operators (Perl 5.32+):
            // Equality (l_bp == 41): chainable == != eq ne; non-chainable <=> cmp ~~
            // Relational (l_bp == 43): chainable < <= > >= lt le gt ge; non-chainable isa
            if l_bp == 41 || l_bp == 43 {
                let rhs = self.parse_expr(r_bp)?;
                if let Some((next_op, next_l_bp, _)) = self.peek_infix_op() {
                    if next_l_bp == l_bp {
                        lhs = self.parse_cmp_chain(lhs, op, rhs, next_op, l_bp, line)?;
                        continue;
                    }
                }
                lhs = Expr {
                    kind: ExprKind::Binary {
                        op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    line,
                };
                continue;
            }

            let rhs = self.parse_expr(r_bp)?;
            if op == BinOp::Assign {
                if matches!(
                    lhs.kind,
                    ExprKind::List(_)
                        | ExprKind::Ternary { .. }
                        | ExprKind::Translit { .. }
                        | ExprKind::Call { .. }
                ) || is_refalias_lhs(&lhs)
                {
                    self.validate_assign_lhs_cold(&lhs, line)?;
                }
                if matches!(
                    lhs.kind,
                    ExprKind::Var { sigil: VarSigil::Glob, .. }
                        | ExprKind::Deref { sigil: VarSigil::Glob, .. }
                ) {
                    if let ExprKind::Binary {
                        op: BinOp::Assign,
                        lhs: ref inner_lhs,
                        ..
                    } = rhs.kind
                    {
                        if let ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name: inner_glob_name,
                        } = &inner_lhs.kind
                        {
                            let gname = inner_glob_name.clone();
                            let inner_line = inner_lhs.line;
                            lhs = Expr {
                                kind: ExprKind::DoBlock(vec![
                                    Stmt {
                                        kind: StmtKind::Expr(rhs),
                                        line: inner_line,
                                    },
                                    Stmt {
                                        kind: StmtKind::Expr(Expr {
                                            kind: ExprKind::Binary {
                                                op: BinOp::Assign,
                                                lhs: Box::new(lhs),
                                                rhs: Box::new(Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: VarSigil::Glob,
                                                        name: gname,
                                                    },
                                                    line: inner_line,
                                                }),
                                            },
                                            line,
                                        }),
                                        line,
                                    },
                                ]),
                                line,
                            };
                            continue;
                        }
                    }
                }
            }
            if op == BinOp::RepeatAssign {
                if matches!(lhs.kind, ExprKind::Deref { sigil: VarSigil::Hash, .. } | ExprKind::Var { sigil: VarSigil::Hash, .. }) {
                    return Err(self.err_at_line("Can't modify hash dereference in repeat (x)", line));
                }
            }
            if matches!(
                op,
                BinOp::BitAndAssign
                    | BinOp::BitOrAssign
                    | BinOp::BitXorAssign
                    | BinOp::StrBitAndAssign
                    | BinOp::StrBitOrAssign
                    | BinOp::StrBitXorAssign
            ) && matches!(
                lhs.kind,
                ExprKind::Var { sigil: VarSigil::Array, .. }
                    | ExprKind::Deref { sigil: VarSigil::Array, .. }
            ) {
                return Err(err_bitwise_assign_on_array_cold(
                    op,
                    self.feature_bitwise,
                    &rhs,
                    &self.current_file,
                    line,
                ));
            }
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

    #[cold]
    #[inline(never)]
    fn parse_cmp_chain(
        &mut self,
        first: Expr,
        first_op: BinOp,
        first_rhs: Expr,
        second_op: BinOp,
        level_bp: u8,
        line: u32,
    ) -> Result<Expr, String> {
        let is_chainable = |o: BinOp| {
            if level_bp == 41 {
                matches!(o, BinOp::NumEq | BinOp::NumNe | BinOp::StrEq | BinOp::StrNe)
            } else {
                matches!(
                    o,
                    BinOp::NumLt
                        | BinOp::NumLe
                        | BinOp::NumGt
                        | BinOp::NumGe
                        | BinOp::StrLt
                        | BinOp::StrLe
                        | BinOp::StrGt
                        | BinOp::StrGe
                )
            }
        };
        if !is_chainable(first_op) || !is_chainable(second_op) {
            return Err(format!("syntax error at line {}", self.line()));
        }
        let mut chain: Vec<(BinOp, Expr)> = vec![(first_op, first_rhs)];
        while let Some((next_op, next_l_bp, next_r_bp)) = self.peek_infix_op() {
            if next_l_bp != level_bp {
                break;
            }
            if !is_chainable(next_op) {
                return Err(format!("syntax error at line {}", self.line()));
            }
            if self.expr_depth + chain.len() >= 200 {
                return Err(self.expr_depth_overflow_err());
            }
            self.bump();
            let next_rhs = self.parse_expr(next_r_bp)?;
            chain.push((next_op, next_rhs));
        }
        // Lower `e0 op0 e1 op1 e2 ... op_{k-1} e_k` into:
        //   do { my $__cmp_0; ...; (e0 op0 ($__cmp_0 = e1)) && ($__cmp_0 op1 ($__cmp_1 = e2)) && ... && ($__cmp_{k-2} op_{k-1} e_k) }
        // so each intermediate operand is evaluated once in strict left-to-right short-circuit order.
        let n = chain.len();
        let mut stmts: Vec<Stmt> = Vec::with_capacity(n);
        let mut tmp_names: Vec<String> = Vec::with_capacity(n - 1);
        for _ in 0..(n - 1) {
            let id = self.tmp_counter;
            self.tmp_counter += 1;
            let name = format!("__perlrs_cmp_{}", id);
            stmts.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::My,
                        target: Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: name.clone(),
                            },
                            line,
                        }),
                        typed_pkg: None,
                    },
                    line,
                }),
                line,
            });
            tmp_names.push(name);
        }
        let mut iter = chain.into_iter().enumerate();
        let (_, (op0, rhs0)) = iter.next().unwrap();
        let rhs0_assign = Expr {
            kind: ExprKind::Binary {
                op: BinOp::Assign,
                lhs: Box::new(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name: tmp_names[0].clone(),
                    },
                    line,
                }),
                rhs: Box::new(rhs0),
            },
            line,
        };
        let mut acc = Expr {
            kind: ExprKind::Binary {
                op: op0,
                lhs: Box::new(first),
                rhs: Box::new(rhs0_assign),
            },
            line,
        };
        for (i, (op_i, rhs_i)) in iter {
            let lhs_tmp = Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name: tmp_names[i - 1].clone(),
                },
                line,
            };
            let rhs_expr = if i < n - 1 {
                Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Assign,
                        lhs: Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: tmp_names[i].clone(),
                            },
                            line,
                        }),
                        rhs: Box::new(rhs_i),
                    },
                    line,
                }
            } else {
                rhs_i
            };
            let cmp_expr = Expr {
                kind: ExprKind::Binary {
                    op: op_i,
                    lhs: Box::new(lhs_tmp),
                    rhs: Box::new(rhs_expr),
                },
                line,
            };
            acc = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    lhs: Box::new(acc),
                    rhs: Box::new(cmp_expr),
                },
                line,
            };
        }
        stmts.push(Stmt {
            kind: StmtKind::Expr(acc),
            line,
        });
        Ok(Expr {
            kind: ExprKind::DoBlock(stmts),
            line,
        })
    }

    #[inline(never)]
    fn parse_paren_list_iter(&mut self, first: Expr, line: u32) -> Result<Expr, String> {
        let mut items: Vec<Expr> = vec![first];
        let mut frames: Vec<(usize, u32)> = Vec::new();
        let mut after_sep = false;

        loop {
            if !after_sep {
                if self.eat(&TokenKind::Comma) {
                    after_sep = true;
                    continue;
                }
                if self.eat(&TokenKind::FatArrow) {
                    if let Some(last) = items.last_mut() {
                        autoquote_fat_arrow_lhs(last);
                    }
                    after_sep = true;
                    continue;
                }
                if self.at(&TokenKind::RParen) {
                    self.bump();
                    if let Some((start_idx, open_line)) = frames.pop() {
                        if matches!(
                            self.peek().kind,
                            TokenKind::Comma | TokenKind::FatArrow | TokenKind::RParen
                        ) && !items[start_idx..].iter().any(is_paren_pragma_guard)
                        {
                            continue;
                        }
                        let sub_items: Vec<Expr> = items.drain(start_idx..).collect();
                        let force_list = matches!(self.peek().kind, TokenKind::Ident(ref w) if w == "x")
                            || self.at(&TokenKind::LBracket)
                            || self.at(&TokenKind::Eq)
                            || sub_items.iter().any(is_paren_pragma_guard);
                        let sub_expr = if sub_items.len() == 1 && !force_list {
                            sub_items.into_iter().next().unwrap()
                        } else {
                            Expr {
                                kind: ExprKind::List(sub_items),
                                line: open_line,
                            }
                        };
                        let full = self.parse_expr_rest(sub_expr, 16)?;
                        items.push(full);
                        continue;
                    } else {
                        let force_list = matches!(self.peek().kind, TokenKind::Ident(ref w) if w == "x")
                            || self.at(&TokenKind::LBracket)
                            || self.at(&TokenKind::Eq);
                        if items.len() == 1 && !force_list {
                            return Ok(items.into_iter().next().unwrap());
                        }
                        let list_expr = Expr {
                            kind: ExprKind::List(items),
                            line,
                        };
                        if !force_list
                            && matches!(&list_expr.kind, ExprKind::List(v) if v.len() > 1024)
                        {
                            return Ok(Expr {
                                kind: ExprKind::DoBlock(vec![Stmt {
                                    kind: StmtKind::Expr(list_expr),
                                    line,
                                }]),
                                line,
                            });
                        }
                        return Ok(list_expr);
                    }
                }
                // Lower-precedence operator inside parens (e.g. `and`, `or`, `xor`) or unexpected token
                let start_idx = frames.last().map(|&(idx, _)| idx).unwrap_or(0);
                let cur_line = frames.last().map(|&(_, l)| l).unwrap_or(line);
                let frame_items: Vec<Expr> = items.drain(start_idx..).collect();
                if self.expr_depth + frame_items.len() > 200 {
                    return Err(self.expr_depth_overflow_err());
                }
                let mut folded = frame_items
                    .into_iter()
                    .reduce(|acc, e| Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Comma,
                            lhs: Box::new(acc),
                            rhs: Box::new(e),
                        },
                        line: cur_line,
                    })
                    .unwrap_or(Expr {
                        kind: ExprKind::List(Vec::new()),
                        line: cur_line,
                    });
                let before_pos = self.pos;
                folded = self.parse_expr_rest(folded, 0)?;
                if self.pos == before_pos {
                    self.expect_token(&TokenKind::RParen, "')'")?;
                }
                for it in flatten_comma(folded) {
                    items.push(it);
                }
                continue;
            }

            after_sep = false;
            if self.at(&TokenKind::RParen)
                || self.at(&TokenKind::Comma)
                || self.at(&TokenKind::FatArrow)
            {
                continue;
            }
            if self.at(&TokenKind::LParen) {
                let open_line = self.line();
                self.bump();
                frames.push((items.len(), open_line));
                if self.at(&TokenKind::RParen) {
                    continue;
                }
                let inner_first = self.parse_expr(16)?;
                items.push(inner_first);
                continue;
            }
            let next_item = self.parse_expr(16)?;
            items.push(next_item);
        }
    }

    fn peek_infix_op(&self) -> Option<(BinOp, u8, u8)> {
        let tok = &self.peek().kind;
        Some(match tok {
            // Loose logical words (lowest)
            TokenKind::Ident(w) if w == "or" && !matches!(self.peek_at(1).kind, TokenKind::FatArrow) => (BinOp::LowOr, 3, 4),
            TokenKind::Ident(w) if w == "xor" && !matches!(self.peek_at(1).kind, TokenKind::FatArrow) => (BinOp::LogXor, 5, 6),
            TokenKind::Ident(w) if w == "and" && !matches!(self.peek_at(1).kind, TokenKind::FatArrow) => (BinOp::LowAnd, 7, 8),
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
            TokenKind::AmpDotEq => (BinOp::StrBitAndAssign, 21, 20),
            TokenKind::BitOrDotEq => (BinOp::StrBitOrAssign, 21, 20),
            TokenKind::BitXorDotEq => (BinOp::StrBitXorAssign, 21, 20),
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
            TokenKind::BitOrDot => (BinOp::StrBitOr, 37, 38),
            TokenKind::BitXorDot => (BinOp::StrBitXor, 37, 38),
            TokenKind::Amp => (BinOp::BitAnd, 39, 40),
            TokenKind::AmpDot => (BinOp::StrBitAnd, 39, 40),
            // Equality & Smartmatch
            TokenKind::EqEq => (BinOp::NumEq, 41, 42),
            TokenKind::BangEq => (BinOp::NumNe, 41, 42),
            TokenKind::Spaceship => (BinOp::NumCmp, 41, 42),
            TokenKind::SmartMatch => (BinOp::SmartMatch, 41, 42),
            TokenKind::Tilde if matches!(self.peek_at(1).kind, TokenKind::Tilde) => {
                (BinOp::SmartMatch, 41, 42)
            }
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
            TokenKind::Ident(w) if w == "isa" => (BinOp::Isa, 43, 44),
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

    #[cold]
    #[inline(never)]
    fn try_parse_fc_proto0_dual(&mut self, line: u32) -> Result<Option<Expr>, String> {
        let fq_fc = format!("{}::fc", self.current_package);
        let make_ovr_fc = || Expr {
            kind: ExprKind::Call {
                callee: Box::new(Expr {
                    kind: ExprKind::Bareword(fq_fc.clone()),
                    line,
                }),
                args: Vec::new(),
                filehandle: None,
            },
            line,
        };
        let make_dual = |mode: &str, ovr_expr: Expr, act_expr: Expr| Expr {
            kind: ExprKind::Call {
                callee: Box::new(Expr {
                    kind: ExprKind::Bareword("\x00fc_proto0_dual".to_owned()),
                    line,
                }),
                args: vec![
                    Expr {
                        kind: ExprKind::Str(mode.to_owned()),
                        line,
                    },
                    ovr_expr,
                    act_expr,
                ],
                filehandle: None,
            },
            line,
        };
        fn fold_pratt(
            init: Expr,
            ops: &[(BinOp, u8, u8, Expr)],
            pos: &mut usize,
            min_bp: u8,
            line: u32,
        ) -> Expr {
            let mut lhs = init;
            while *pos < ops.len() {
                let (op, lbp, rbp, ref rhs_atom) = ops[*pos];
                if lbp < min_bp {
                    break;
                }
                *pos += 1;
                let rhs = fold_pratt(rhs_atom.clone(), ops, pos, rbp, line);
                lhs = Expr {
                    kind: ExprKind::Binary {
                        op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    line,
                };
            }
            lhs
        }
        fn wrap_leftmost_scalar_deref(e: &Expr, var_name: &str, deref_sigil: VarSigil) -> Expr {
            match &e.kind {
                ExprKind::Var { sigil: VarSigil::Scalar, name } if name == var_name => Expr {
                    kind: ExprKind::Deref {
                        sigil: deref_sigil,
                        operand: Box::new(e.clone()),
                    },
                    line: e.line,
                },
                ExprKind::Index { target, index, is_hash, is_arrow } => Expr {
                    kind: ExprKind::Index {
                        target: Box::new(wrap_leftmost_scalar_deref(target, var_name, deref_sigil)),
                        index: index.clone(),
                        is_hash: *is_hash,
                        is_arrow: *is_arrow,
                    },
                    line: e.line,
                },
                ExprKind::MethodCall { invocant, method, args, super_call } => Expr {
                    kind: ExprKind::MethodCall {
                        invocant: Box::new(wrap_leftmost_scalar_deref(invocant, var_name, deref_sigil)),
                        method: method.clone(),
                        args: args.clone(),
                        super_call: *super_call,
                    },
                    line: e.line,
                },
                ExprKind::Call { callee, args, filehandle: None }
                    if !matches!(&callee.kind, ExprKind::Bareword(_)) =>
                {
                    Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(wrap_leftmost_scalar_deref(callee, var_name, deref_sigil)),
                            args: args.clone(),
                            filehandle: None,
                        },
                        line: e.line,
                    }
                }
                ExprKind::Deref { sigil, operand } => Expr {
                    kind: ExprKind::Deref {
                        sigil: *sigil,
                        operand: Box::new(wrap_leftmost_scalar_deref(operand, var_name, deref_sigil)),
                    },
                    line: e.line,
                },
                ExprKind::Slice { target, indices, is_hash, is_kv } => Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(wrap_leftmost_scalar_deref(target, var_name, deref_sigil)),
                        indices: indices.clone(),
                        is_hash: *is_hash,
                        is_kv: *is_kv,
                    },
                    line: e.line,
                },
                ExprKind::Match { target: Some(t), regex, negated } => Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(wrap_leftmost_scalar_deref(t, var_name, deref_sigil))),
                        regex: regex.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Subst { target: Some(t), subst, negated } => Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(wrap_leftmost_scalar_deref(t, var_name, deref_sigil))),
                        subst: subst.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Translit { target: Some(t), translit, negated } => Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(wrap_leftmost_scalar_deref(t, var_name, deref_sigil))),
                        translit: translit.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                _ => Expr {
                    kind: ExprKind::Deref {
                        sigil: deref_sigil,
                        operand: Box::new(e.clone()),
                    },
                    line: e.line,
                },
            }
        }
        fn wrap_leftmost_match_neg(e: &Expr) -> Expr {
            match &e.kind {
                ExprKind::Match { target: Some(t), regex, negated } => Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(wrap_leftmost_match_neg(t))),
                        regex: regex.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Subst { target: Some(t), subst, negated } => Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(wrap_leftmost_match_neg(t))),
                        subst: subst.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Translit { target: Some(t), translit, negated } => Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(wrap_leftmost_match_neg(t))),
                        translit: translit.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                _ => Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Neg,
                        operand: Box::new(e.clone()),
                    },
                    line: e.line,
                },
            }
        }
        fn swap_leftmost_match_target(e: &Expr, replacement: Expr) -> Expr {
            match &e.kind {
                ExprKind::Match { target: Some(t), regex, negated } => Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(swap_leftmost_match_target(t, replacement))),
                        regex: regex.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Subst { target: Some(t), subst, negated } => Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(swap_leftmost_match_target(t, replacement))),
                        subst: subst.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Translit { target: Some(t), translit, negated } => Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(swap_leftmost_match_target(t, replacement))),
                        translit: translit.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Binary { op: BinOp::Pow, lhs, rhs } => Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Pow,
                        lhs: Box::new(swap_leftmost_match_target(lhs, replacement)),
                        rhs: rhs.clone(),
                    },
                    line: e.line,
                },
                _ => replacement,
            }
        }
        fn wrap_leftmost_bareword_glob(e: &Expr, glob_name: &str) -> Option<Expr> {
            match &e.kind {
                ExprKind::Bareword(w) if w == glob_name => Some(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name: glob_name.to_owned(),
                    },
                    line: e.line,
                }),
                ExprKind::Call { args, filehandle: None, .. } if args.is_empty() => Some(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name: glob_name.to_owned(),
                    },
                    line: e.line,
                }),
                ExprKind::Match { target: Some(t), regex, negated } => Some(Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(wrap_leftmost_bareword_glob(t, glob_name)?)),
                        regex: regex.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                }),
                ExprKind::Subst { target: Some(t), subst, negated } => Some(Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(wrap_leftmost_bareword_glob(t, glob_name)?)),
                        subst: subst.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                }),
                ExprKind::Translit { target: Some(t), translit, negated } => Some(Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(wrap_leftmost_bareword_glob(t, glob_name)?)),
                        translit: translit.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                }),
                ExprKind::Binary { op: BinOp::Pow, lhs, rhs } => Some(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Pow,
                        lhs: Box::new(wrap_leftmost_bareword_glob(lhs, glob_name)?),
                        rhs: rhs.clone(),
                    },
                    line: e.line,
                }),
                _ => None,
            }
        }
        fn swap_leftmost_expr_base(e: &Expr, replacement: Expr) -> Expr {
            match &e.kind {
                ExprKind::Index { target, is_arrow: false, .. }
                    if matches!(
                        &target.kind,
                        ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Array, .. }
                    ) =>
                {
                    replacement
                }
                ExprKind::Index { target, index, is_hash, is_arrow } => Expr {
                    kind: ExprKind::Index {
                        target: Box::new(swap_leftmost_expr_base(target, replacement)),
                        index: index.clone(),
                        is_hash: *is_hash,
                        is_arrow: *is_arrow,
                    },
                    line: e.line,
                },
                ExprKind::Slice { target, indices, is_hash, is_kv } => Expr {
                    kind: ExprKind::Slice {
                        target: Box::new(swap_leftmost_expr_base(target, replacement)),
                        indices: indices.clone(),
                        is_hash: *is_hash,
                        is_kv: *is_kv,
                    },
                    line: e.line,
                },
                ExprKind::MethodCall { invocant, method, args, super_call } => Expr {
                    kind: ExprKind::MethodCall {
                        invocant: Box::new(swap_leftmost_expr_base(invocant, replacement)),
                        method: method.clone(),
                        args: args.clone(),
                        super_call: *super_call,
                    },
                    line: e.line,
                },
                ExprKind::Call { callee, args, filehandle: None }
                    if !matches!(&callee.kind, ExprKind::Bareword(_)) =>
                {
                    Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(swap_leftmost_expr_base(callee, replacement)),
                            args: args.clone(),
                            filehandle: None,
                        },
                        line: e.line,
                    }
                }
                ExprKind::Deref { sigil, operand } => Expr {
                    kind: ExprKind::Deref {
                        sigil: *sigil,
                        operand: Box::new(swap_leftmost_expr_base(operand, replacement)),
                    },
                    line: e.line,
                },
                ExprKind::Match { target: Some(t), regex, negated } => Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(swap_leftmost_expr_base(t, replacement))),
                        regex: regex.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Subst { target: Some(t), subst, negated } => Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(swap_leftmost_expr_base(t, replacement))),
                        subst: subst.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Translit { target: Some(t), translit, negated } => Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(swap_leftmost_expr_base(t, replacement))),
                        translit: translit.clone(),
                        negated: *negated,
                    },
                    line: e.line,
                },
                ExprKind::Binary { op: BinOp::Pow, lhs, rhs } => Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Pow,
                        lhs: Box::new(swap_leftmost_expr_base(lhs, replacement)),
                        rhs: rhs.clone(),
                    },
                    line: e.line,
                },
                _ => replacement,
            }
        }
        fn contains_hash_deref_arrow_index(e: &Expr) -> bool {
            match &e.kind {
                ExprKind::Index { target, is_arrow: true, .. } => {
                    matches!(&target.kind, ExprKind::Deref { sigil: VarSigil::Hash, .. })
                        || contains_hash_deref_arrow_index(target)
                }
                ExprKind::Slice { target, .. } => contains_hash_deref_arrow_index(target),
                ExprKind::MethodCall { invocant, .. } => contains_hash_deref_arrow_index(invocant),
                ExprKind::Call { callee, filehandle: None, .. } => {
                    contains_hash_deref_arrow_index(callee)
                }
                ExprKind::Deref { operand, .. } => contains_hash_deref_arrow_index(operand),
                ExprKind::Match { target: Some(t), .. }
                | ExprKind::Subst { target: Some(t), .. }
                | ExprKind::Translit { target: Some(t), .. } => contains_hash_deref_arrow_index(t),
                ExprKind::Binary { op: BinOp::Pow, lhs, .. } => {
                    contains_hash_deref_arrow_index(lhs)
                }
                _ => false,
            }
        }
        // `stop_bp = 52`: consumes `=~`/`!~` (lbp 53) and `**` (lbp 59) inside each atom
        // while stopping before `*`/`/`/`%`/`x` (51), `+`/`-`/`.` (49), and `<<`/`>>` (47).
        let collect_tail = |parser: &mut Self| -> Result<Vec<(BinOp, u8, u8, Expr)>, String> {
            let mut tail = Vec::new();
            while let Some((op, lbp, rbp)) = parser.peek_infix_op() {
                if lbp < 47 || matches!(op, BinOp::Match | BinOp::NotMatch) {
                    break;
                }
                parser.bump();
                let rhs = parser.parse_expr(52)?;
                tail.push((op, lbp, rbp, rhs));
            }
            Ok(tail)
        };
        // Collects operators tighter than `//`/`||` (`lbp >= 33`) and looser than named-unary `fc` (`lbp < 47`).
        let collect_mid_tail = |parser: &mut Self| -> Result<Vec<(BinOp, u8, u8, Expr)>, String> {
            let mut mid = Vec::new();
            while let Some((op, lbp, rbp)) = parser.peek_infix_op() {
                if !(33..47).contains(&lbp) {
                    break;
                }
                parser.bump();
                let rhs = parser.parse_expr(rbp)?;
                mid.push((op, lbp, rbp, rhs));
            }
            Ok(mid)
        };

        match self.peek().kind.clone() {
            TokenKind::Plus | TokenKind::Minus => {
                let is_plus = matches!(self.bump().kind, TokenKind::Plus);
                let atom0 = self.parse_expr(52)?;
                let tail = collect_tail(self)?;
                let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                ovr_ops.push((
                    if is_plus { BinOp::Add } else { BinOp::Sub },
                    49,
                    50,
                    atom0.clone(),
                ));
                ovr_ops.extend(tail.iter().cloned());
                let mut p_ovr = 0;
                let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                let act_init = if is_plus {
                    atom0
                } else {
                    wrap_leftmost_match_neg(&atom0)
                };
                let mut p_act = 0;
                let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                Ok(Some(make_dual("both", ovr_expr, act_expr)))
            }
            TokenKind::Slash => {
                if self.suppress_fc_slash_dual {
                    return Ok(None);
                }
                let slash_tok_idx = self.pos;
                self.bump();
                let atom0 = self.parse_expr(52)?;
                let tail = collect_tail(self)?;
                let mid_tail = collect_mid_tail(self)?;
                let end_tok_idx = self.pos;
                let mut ovr_ops = Vec::with_capacity(1 + tail.len() + mid_tail.len());
                ovr_ops.push((BinOp::Div, 51, 52, atom0));
                ovr_ops.extend(tail);
                ovr_ops.extend(mid_tail);
                if let Some(raw_slice) = self.raw_slice_for_token_range(slash_tok_idx, end_tok_idx)
                {
                    if let Some(act_expr) =
                        self.try_parse_active_fc_dual_slice(&raw_slice, line, None)
                    {
                        let mut p_ovr = 0;
                        let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                        return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                    }
                }
                // Handle lower-precedence binary operators (`&`, `|`, `^`, `&&`, `||`, `//`,
                // `..`, `...`, `and`, `xor`, `or`) whose lbp >= caller's Pratt min_bp.
                let cur_min_bp = self.current_min_bp;
                let peek_low_op = |tok: &TokenKind| -> Option<(BinOp, u8, u8)> {
                    let cand = match tok {
                        TokenKind::Amp => Some((BinOp::BitAnd, 39, 40)),
                        TokenKind::AmpDot => Some((BinOp::StrBitAnd, 39, 40)),
                        TokenKind::BitOr => Some((BinOp::BitOr, 37, 38)),
                        TokenKind::BitXor => Some((BinOp::BitXor, 37, 38)),
                        TokenKind::BitOrDot => Some((BinOp::StrBitOr, 37, 38)),
                        TokenKind::BitXorDot => Some((BinOp::StrBitXor, 37, 38)),
                        TokenKind::AndAnd => Some((BinOp::And, 33, 34)),
                        TokenKind::OrOr => Some((BinOp::Or, 31, 32)),
                        TokenKind::SlashSlash => Some((BinOp::DefOr, 31, 32)),
                        TokenKind::DotDot => Some((BinOp::Range, 29, 30)),
                        TokenKind::DotDotDot => Some((BinOp::Range3, 29, 30)),
                        TokenKind::Ident(w) if w == "and" => Some((BinOp::LowAnd, 7, 8)),
                        TokenKind::Ident(w) if w == "xor" => Some((BinOp::LogXor, 5, 6)),
                        TokenKind::Ident(w) if w == "or" => Some((BinOp::LowOr, 3, 4)),
                        _ => None,
                    };
                    cand.filter(|&(_, lbp, _)| lbp >= cur_min_bp)
                };
                if peek_low_op(&self.peek().kind).is_some() {
                    let saved_pos = self.pos;
                    let mut low_ops: Vec<(BinOp, u8, u8, Expr)> = Vec::new();
                    while let Some((op, lbp, rbp)) = peek_low_op(&self.peek().kind) {
                        self.bump();
                        match self.parse_expr(rbp) {
                            Ok(rhs) => {
                                low_ops.push((op, lbp, rbp, rhs));
                                let ext_end = self.pos;
                                if let Some(raw_slice) =
                                    self.raw_slice_for_token_range(slash_tok_idx, ext_end)
                                {
                                    if let Some(act_expr) =
                                        self.try_parse_active_fc_dual_slice(&raw_slice, line, None)
                                    {
                                        ovr_ops.extend(low_ops);
                                        let mut p_ovr = 0;
                                        let ovr_expr = fold_pratt(
                                            make_ovr_fc(),
                                            &ovr_ops,
                                            &mut p_ovr,
                                            0,
                                            line,
                                        );
                                        return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    self.pos = saved_pos;
                }
                let mut p_ovr = 0;
                let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                Ok(Some(make_dual(
                    "act_err_slash",
                    ovr_expr,
                    Expr {
                        kind: ExprKind::Undef,
                        line,
                    },
                )))
            }
            TokenKind::SlashSlash => {
                self.bump();
                let empty_rx = Expr {
                    kind: ExprKind::Match {
                        target: None,
                        regex: Box::new(RegexLit {
                            pattern: String::new(),
                            interp_parts: None,
                            flags: String::new(),
                            code_blocks: Vec::new(),
                        }),
                        negated: false,
                    },
                    line,
                };
                if matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus) {
                    let is_plus = matches!(self.bump().kind, TokenKind::Plus);
                    let atom0 = self.parse_expr(52)?;
                    let tight_tail = collect_tail(self)?;
                    let mid_tail = collect_mid_tail(self)?;
                    let ovr_init = if is_plus {
                        atom0.clone()
                    } else {
                        Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::Neg,
                                operand: Box::new(atom0.clone()),
                            },
                            line,
                        }
                    };
                    let mut ovr_all_tail = Vec::with_capacity(tight_tail.len() + mid_tail.len());
                    ovr_all_tail.extend(tight_tail.iter().cloned());
                    ovr_all_tail.extend(mid_tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_rhs = fold_pratt(ovr_init, &ovr_all_tail, &mut p_ovr, 0, line);
                    let ovr_expr = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::DefOr,
                            lhs: Box::new(make_ovr_fc()),
                            rhs: Box::new(ovr_rhs),
                        },
                        line,
                    };
                    let mut act_ops = Vec::with_capacity(1 + tight_tail.len());
                    act_ops.push((
                        if is_plus { BinOp::Add } else { BinOp::Sub },
                        49,
                        50,
                        atom0,
                    ));
                    act_ops.extend(tight_tail);
                    let mut p_act = 0;
                    let act_fc_arg = fold_pratt(empty_rx, &act_ops, &mut p_act, 0, line);
                    let act_fc = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("CORE::fc".to_owned()),
                                line,
                            }),
                            args: vec![act_fc_arg],
                            filehandle: None,
                        },
                        line,
                    };
                    let mut p_mid = 0;
                    let act_expr = fold_pratt(act_fc, &mid_tail, &mut p_mid, 0, line);
                    return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                }
                let is_empty_rx_end = self.peek_infix_op().is_some()
                    || matches!(
                        &self.peek().kind,
                        TokenKind::Question
                            | TokenKind::Comma
                            | TokenKind::RParen
                            | TokenKind::RBracket
                            | TokenKind::RBrace
                            | TokenKind::Semi
                            | TokenKind::Eof
                            | TokenKind::FatArrow
                    )
                    || matches!(
                        &self.peek().kind,
                        TokenKind::Ident(w)
                            if matches!(
                                w.as_str(),
                                "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                                    | "and" | "or" | "xor"
                            )
                    );
                if is_empty_rx_end {
                    let act_base = if matches!(
                        self.peek().kind,
                        TokenKind::MatchOp | TokenKind::NotMatch | TokenKind::StarStar
                    ) {
                        self.parse_expr_rest(empty_rx, 52)?
                    } else {
                        empty_rx
                    };
                    let tail = collect_tail(self)?;
                    let mut p_act = 0;
                    let act_expr = fold_pratt(act_base, &tail, &mut p_act, 0, line);
                    return Ok(Some(make_dual(
                        "ovr_err_regex",
                        Expr {
                            kind: ExprKind::Undef,
                            line,
                        },
                        act_expr,
                    )));
                }
                let ovr_rhs = self.parse_expr(32)?;
                let ovr_expr = Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::DefOr,
                        lhs: Box::new(make_ovr_fc()),
                        rhs: Box::new(ovr_rhs),
                    },
                    line,
                };
                Ok(Some(make_dual(
                    "act_err_slash",
                    ovr_expr,
                    Expr {
                        kind: ExprKind::Undef,
                        line,
                    },
                )))
            }
            TokenKind::Regex(rx_clone) => {
                let is_ss_flags =
                    rx_clone.display_pattern.as_deref() == Some("\x00slashslash_flags");
                let raw_pat = rx_clone.pattern.clone();
                let raw_flags = rx_clone.flags.clone();
                let rx_expr = self.parse_primary_regex(line)?;
                if is_ss_flags {
                    let is_binary_after_zero_arg = matches!(
                        self.peek().kind,
                        TokenKind::Plus
                            | TokenKind::Minus
                            | TokenKind::Percent
                            | TokenKind::Star
                            | TokenKind::Amp
                    );
                    if self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) == Some("")
                        && self.starts_term()
                        && !is_binary_after_zero_arg
                    {
                        return Err(format!(
                            "Number found where operator expected at {} line {}, near \"{} \"\n",
                            self.current_file, line, raw_flags
                        ));
                    }
                    if self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) != Some("")
                        && matches!(self.peek().kind, TokenKind::Regex(_))
                    {
                        let rx_tok_idx = self.pos;
                        let match_arg = self.parse_primary_regex(line)?;
                        let is_unary = self
                            .lookup_sub_proto(&raw_flags)
                            .is_some_and(is_unary_proto_str);
                        // Bogus bare term after `/pat/` (e.g. `fc //i /a/ 2`): invalid in
                        // overridden mode, but valid division `(//i / a()) / 2` in active mode.
                        if !self.at(&TokenKind::Comma)
                            && self.peek_infix_op().is_none()
                            && self.starts_term()
                        {
                            let _ = self.parse_expr(32)?;
                            let end_tok_idx = self.pos;
                            if let Some(raw_slice) =
                                self.raw_slice_for_token_range(rx_tok_idx, end_tok_idx)
                            {
                                if let Some(after_slash) = raw_slice.strip_prefix('/') {
                                    if let Some(act_expr) = self.try_parse_active_fc_dual_slice(
                                        after_slash,
                                        line,
                                        Some(rx_expr),
                                    ) {
                                        return Ok(Some(make_dual(
                                            "ovr_err_raw",
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            },
                                            act_expr,
                                        )));
                                    }
                                }
                            }
                            return Err(format!(
                                "Number found where operator expected at {} line {}\n",
                                self.current_file, line
                            ));
                        }
                        let tight_tail = collect_tail(self)?;
                        let mid_tail = collect_mid_tail(self)?;
                        let end_tok_idx = self.pos;
                        let (ovr_first_arg, ovr_outer_mid) = if is_unary {
                            let mut p_ovr = 0;
                            (
                                fold_pratt(match_arg, &tight_tail, &mut p_ovr, 0, line),
                                Some(&mid_tail),
                            )
                        } else {
                            let mut ovr_all_tail =
                                Vec::with_capacity(tight_tail.len() + mid_tail.len());
                            ovr_all_tail.extend(tight_tail.iter().cloned());
                            ovr_all_tail.extend(mid_tail.iter().cloned());
                            let mut p_ovr = 0;
                            (
                                fold_pratt(match_arg, &ovr_all_tail, &mut p_ovr, 0, line),
                                None,
                            )
                        };
                        let mut ovr_args = vec![ovr_first_arg];
                        let extra_comma = if !is_unary && self.eat(&TokenKind::Comma) {
                            let extra = flatten_comma(self.parse_expr(11)?);
                            ovr_args.extend(extra.iter().cloned());
                            extra
                        } else {
                            Vec::new()
                        };
                        let ovr_call = Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword(raw_flags),
                                    line,
                                }),
                                args: ovr_args,
                                filehandle: None,
                            },
                            line,
                        };
                        let ovr_rhs = if let Some(om) = ovr_outer_mid {
                            let mut p_om = 0;
                            fold_pratt(ovr_call, om, &mut p_om, 0, line)
                        } else {
                            ovr_call
                        };
                        let ovr_expr = Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::DefOr,
                                lhs: Box::new(make_ovr_fc()),
                                rhs: Box::new(ovr_rhs),
                            },
                            line,
                        };
                        if let Some(raw_slice) =
                            self.raw_slice_for_token_range(rx_tok_idx, end_tok_idx)
                        {
                            if let Some(after_slash) = raw_slice.strip_prefix('/') {
                                if let Some(mut act_expr) = self.try_parse_active_fc_dual_slice(
                                    after_slash,
                                    line,
                                    Some(rx_expr),
                                ) {
                                    if !extra_comma.is_empty() {
                                        let mut items = Vec::with_capacity(1 + extra_comma.len());
                                        items.push(act_expr);
                                        items.extend(extra_comma);
                                        act_expr = Expr {
                                            kind: ExprKind::List(items),
                                            line,
                                        };
                                    }
                                    return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                                }
                            }
                        }
                        return Ok(Some(make_dual(
                            "act_err_slash",
                            ovr_expr,
                            Expr {
                                kind: ExprKind::Undef,
                                line,
                            },
                        )));
                    }
                    if self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) != Some("")
                        && self.at(&TokenKind::Slash)
                    {
                        self.bump(); // consume '/' for active-mode `fc(//i / rhs)`
                        let div_rhs = self.parse_expr(52)?;
                        let act_init = Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Div,
                                lhs: Box::new(rx_expr),
                                rhs: Box::new(div_rhs),
                            },
                            line,
                        };
                        let tight_tail = collect_tail(self)?;
                        let mid_tail = collect_mid_tail(self)?;
                        let mut p_act = 0;
                        let act_fc_arg = fold_pratt(act_init, &tight_tail, &mut p_act, 0, line);
                        let act_fc = Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("CORE::fc".to_owned()),
                                    line,
                                }),
                                args: vec![act_fc_arg],
                                filehandle: None,
                            },
                            line,
                        };
                        let mut p_mid = 0;
                        let act_expr = fold_pratt(act_fc, &mid_tail, &mut p_mid, 0, line);
                        return Ok(Some(make_dual(
                            "ovr_err_slash",
                            Expr {
                                kind: ExprKind::Undef,
                                line,
                            },
                            act_expr,
                        )));
                    }
                    if self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) != Some("")
                        && matches!(
                            self.peek().kind,
                            TokenKind::Star
                                | TokenKind::Plus
                                | TokenKind::Minus
                                | TokenKind::Percent
                        )
                        && (self.starts_term()
                            || (matches!(self.peek().kind, TokenKind::Star)
                                && matches!(
                                    self.peek_at(1).kind,
                                    TokenKind::Float(_) | TokenKind::LParen
                                )))
                    {
                        let op_tok = self.peek().kind.clone();
                        let bin_op = match op_tok {
                            TokenKind::Star => BinOp::Mul,
                            TokenKind::Plus => BinOp::Add,
                            TokenKind::Minus => BinOp::Sub,
                            TokenKind::Percent => BinOp::Mod,
                            _ => unreachable!(),
                        };
                        let is_unary = self
                            .lookup_sub_proto(&raw_flags)
                            .is_some_and(is_unary_proto_str);
                        let mut ovr_compile_err = false;
                        let mut act_compile_err: Option<&'static str> = None;
                        let mut ovr_prepend_op: Option<(BinOp, u8, u8, Expr)> = None;
                        let mut act_prepend_op: Option<(BinOp, u8, u8, Expr)> = None;
                        let mut ovr_trailing_dot = false;
                        let (ovr_arg0, act_rhs0) = match op_tok {
                            TokenKind::Star => {
                                self.bump(); // consume '*'
                                match self.peek().kind.clone() {
                                    TokenKind::Int(n) => {
                                        let int_idx = self.pos;
                                        self.bump();
                                        let raw_i = self
                                            .raw_slice_for_token_range(int_idx, int_idx + 1)
                                            .unwrap_or_else(|| n.to_string());
                                        let next_contiguous = self
                                            .token_spans
                                            .get(int_idx)
                                            .zip(self.token_spans.get(self.pos))
                                            .is_some_and(|(a, b)| a.1 == b.0);
                                        let ovr_expr_i = if let Some(rest) =
                                            raw_i.strip_prefix("0x")
                                        {
                                            let mut rep_opt = if let Some(bin_rest) = rest
                                                .strip_prefix("0b")
                                                .or_else(|| rest.strip_prefix("0B"))
                                            {
                                                let bits = bin_rest.replace('_', "");
                                                if !bits.is_empty()
                                                    && bits.bytes().all(|b| b == b'0' || b == b'1')
                                                {
                                                    u64::from_str_radix(&bits, 2)
                                                        .ok()
                                                        .and_then(|v| i64::try_from(v).ok())
                                                } else {
                                                    None
                                                }
                                            } else if rest
                                                .starts_with(|c: char| c.is_ascii_digit())
                                                && rest
                                                    .bytes()
                                                    .all(|b| b.is_ascii_digit() || b == b'_')
                                            {
                                                let rest_clean = rest.replace('_', "");
                                                if rest_clean.starts_with('0')
                                                    && rest_clean.len() > 1
                                                {
                                                    u64::from_str_radix(&rest_clean[1..], 8)
                                                        .ok()
                                                        .and_then(|v| i64::try_from(v).ok())
                                                } else {
                                                    rest_clean.parse::<i64>().ok()
                                                }
                                            } else {
                                                None
                                            };
                                            if raw_i == "0x0" && next_contiguous {
                                                let next_k = self.peek().kind.clone();
                                                if matches!(&next_k, TokenKind::Ident(w) if w == "x")
                                                    && matches!(
                                                        self.peek_at(1).kind,
                                                        TokenKind::Int(_)
                                                    )
                                                    && self
                                                        .token_spans
                                                        .get(self.pos)
                                                        .zip(self.token_spans.get(self.pos + 1))
                                                        .is_some_and(|(a, b)| a.1 == b.0)
                                                {
                                                    let d_idx = self.pos + 1;
                                                    let act_d = match self.peek_at(1).kind {
                                                        TokenKind::Int(d) => d,
                                                        _ => 0,
                                                    };
                                                    let hex_raw = self
                                                        .raw_slice_for_token_range(d_idx, d_idx + 1)
                                                        .unwrap_or_else(|| act_d.to_string());
                                                    let hex_clean = hex_raw.replace('_', "");
                                                    if !hex_clean.is_empty()
                                                        && hex_clean
                                                            .bytes()
                                                            .all(|b| b.is_ascii_hexdigit())
                                                    {
                                                        if let Some(hv) =
                                                            u64::from_str_radix(&hex_clean, 16)
                                                                .ok()
                                                                .and_then(|v| i64::try_from(v).ok())
                                                        {
                                                            self.bump(); // 'x'
                                                            self.bump(); // Int
                                                            rep_opt = Some(hv);
                                                            act_prepend_op = Some((
                                                                BinOp::Repeat,
                                                                51,
                                                                52,
                                                                Expr {
                                                                    kind: ExprKind::Int(act_d),
                                                                    line,
                                                                },
                                                            ));
                                                        }
                                                    }
                                                } else if let TokenKind::Ident(w) = next_k {
                                                    if (w.starts_with('x') || w.starts_with('X'))
                                                        && w.len() >= 2
                                                    {
                                                        let hex_rest = &w[1..];
                                                        let hex_clean = hex_rest.replace('_', "");
                                                        if !hex_clean.is_empty()
                                                            && hex_rest.bytes().all(|b| {
                                                                b.is_ascii_hexdigit() || b == b'_'
                                                            })
                                                        {
                                                            if let Some(hv) =
                                                                u64::from_str_radix(&hex_clean, 16)
                                                                    .ok()
                                                                    .and_then(|v| {
                                                                        i64::try_from(v).ok()
                                                                    })
                                                            {
                                                                self.bump(); // x/X<hex>
                                                                rep_opt = Some(hv);
                                                                if w.starts_with('x')
                                                                    && hex_rest.starts_with(
                                                                        |c: char| {
                                                                            c.is_ascii_digit()
                                                                        },
                                                                    )
                                                                    && hex_rest.bytes().all(|b| {
                                                                        b.is_ascii_digit()
                                                                            || b == b'_'
                                                                    })
                                                                {
                                                                    let dc =
                                                                        hex_rest.replace('_', "");
                                                                    let act_d = if dc
                                                                        .starts_with('0')
                                                                        && dc.len() > 1
                                                                    {
                                                                        u64::from_str_radix(
                                                                            &dc[1..],
                                                                            8,
                                                                        )
                                                                        .ok()
                                                                        .and_then(|v| {
                                                                            i64::try_from(v).ok()
                                                                        })
                                                                    } else {
                                                                        dc.parse::<i64>().ok()
                                                                    };
                                                                    if let Some(d) = act_d {
                                                                        act_prepend_op = Some((
                                                                            BinOp::Repeat,
                                                                            51,
                                                                            52,
                                                                            Expr {
                                                                                kind: ExprKind::Int(
                                                                                    d,
                                                                                ),
                                                                                line,
                                                                            },
                                                                        ));
                                                                    } else {
                                                                        act_compile_err = Some(
                                                                            "act_err_kv_subscript",
                                                                        );
                                                                    }
                                                                } else {
                                                                    act_compile_err = Some(
                                                                        "act_err_kv_subscript",
                                                                    );
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if self
                                                .token_spans
                                                .get(int_idx)
                                                .zip(self.token_spans.get(self.pos))
                                                .is_some_and(|(a, b)| a.1 == b.0)
                                                && matches!(&self.peek().kind, TokenKind::Ident(w) if w != "x")
                                            {
                                                return Err(format!(
                                                    "syntax error at {} line {}, near \"{}\"\n",
                                                    self.current_file, line, raw_i
                                                ));
                                            }
                                            if let Some(rep) = rep_opt {
                                                ovr_prepend_op = Some((
                                                    BinOp::Repeat,
                                                    51,
                                                    52,
                                                    Expr {
                                                        kind: ExprKind::Int(rep),
                                                        line,
                                                    },
                                                ));
                                                Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: VarSigil::Glob,
                                                        name: "main::0".to_owned(),
                                                    },
                                                    line,
                                                }
                                            } else {
                                                ovr_compile_err = true;
                                                Expr {
                                                    kind: ExprKind::Undef,
                                                    line,
                                                }
                                            }
                                        } else if raw_i.starts_with("0X")
                                            || raw_i.starts_with("0b")
                                            || raw_i.starts_with("0B")
                                            || raw_i.contains('_')
                                            || (raw_i.starts_with('0') && raw_i.len() > 1)
                                        {
                                            ovr_compile_err = true;
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            }
                                        } else {
                                            Expr {
                                                kind: ExprKind::Var {
                                                    sigil: VarSigil::Glob,
                                                    name: format!("main::{}", n),
                                                },
                                                line,
                                            }
                                        };
                                        (
                                            ovr_expr_i,
                                            Expr {
                                                kind: ExprKind::Int(n),
                                                line,
                                            },
                                        )
                                    }
                                    TokenKind::Float(f) => {
                                        let flt_idx = self.pos;
                                        self.bump();
                                        let raw_f = self
                                            .raw_slice_for_token_range(flt_idx, flt_idx + 1)
                                            .unwrap_or_else(|| f.to_string());
                                        let ovr_expr_f = if !raw_f.contains('.')
                                            || raw_f.starts_with('.')
                                        {
                                            ovr_compile_err = true;
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            }
                                        } else if let Some((ip, fp)) = raw_f.split_once('.') {
                                            let bad_ip = ip.contains('_')
                                                || (ip.starts_with('0') && ip.len() > 1);
                                            let fp_clean = fp.replace('_', "");
                                            let fp_expr_opt = if bad_ip {
                                                None
                                            } else if fp_clean.is_empty() {
                                                ovr_trailing_dot = true;
                                                None
                                            } else if fp_clean.starts_with(['e', 'E'])
                                                && fp_clean[1..].bytes().all(|b| {
                                                    b.is_ascii_alphanumeric() || b == b'_'
                                                })
                                            {
                                                Some(Expr {
                                                    kind: ExprKind::Str(fp.to_owned()),
                                                    line,
                                                })
                                            } else if fp_clean.starts_with('0')
                                                && fp_clean.len() > 1
                                                && !fp_clean.contains(['e', 'E'])
                                            {
                                                u64::from_str_radix(&fp_clean[1..], 8)
                                                    .ok()
                                                    .and_then(|v| i64::try_from(v).ok())
                                                    .map(|v| Expr {
                                                        kind: ExprKind::Int(v),
                                                        line,
                                                    })
                                            } else if let Ok(iv) = fp_clean.parse::<i64>() {
                                                Some(Expr {
                                                    kind: ExprKind::Int(iv),
                                                    line,
                                                })
                                            } else if let Ok(fv) = fp_clean.parse::<f64>() {
                                                if fv.is_finite()
                                                    && fv.fract() == 0.0
                                                    && fv >= (i64::MIN as f64)
                                                    && fv <= (i64::MAX as f64)
                                                {
                                                    Some(Expr {
                                                        kind: ExprKind::Int(fv as i64),
                                                        line,
                                                    })
                                                } else {
                                                    Some(Expr {
                                                        kind: ExprKind::Float(fv),
                                                        line,
                                                    })
                                                }
                                            } else {
                                                None
                                            };
                                            if let Some(fp_expr) = fp_expr_opt {
                                                ovr_prepend_op =
                                                    Some((BinOp::Concat, 49, 50, fp_expr));
                                                Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: VarSigil::Glob,
                                                        name: format!("main::{}", ip),
                                                    },
                                                    line,
                                                }
                                            } else if ovr_trailing_dot {
                                                let is_pure_term_starter = match &self.peek().kind {
                                                    TokenKind::Str(_)
                                                    | TokenKind::InterpStr(_)
                                                    | TokenKind::VarScalar(_)
                                                    | TokenKind::VarArray(_)
                                                    | TokenKind::VarHash(_)
                                                    | TokenKind::VarCode(_)
                                                    | TokenKind::VarGlob(_)
                                                    | TokenKind::ArrayLastIdx(_)
                                                    | TokenKind::Dollar
                                                    | TokenKind::At
                                                    | TokenKind::Diamond(_)
                                                    | TokenKind::VStr(_)
                                                    | TokenKind::Int(_)
                                                    | TokenKind::Float(_)
                                                    | TokenKind::Bang
                                                    | TokenKind::Tilde
                                                    | TokenKind::Backslash
                                                    | TokenKind::LParen
                                                    | TokenKind::LBracket
                                                    | TokenKind::LBrace
                                                    | TokenKind::Qw(_)
                                                    | TokenKind::Regex(_) => true,
                                                    TokenKind::Ident(w) => !matches!(
                                                        w.as_str(),
                                                        "and"
                                                            | "or"
                                                            | "xor"
                                                            | "x"
                                                            | "eq"
                                                            | "ne"
                                                            | "lt"
                                                            | "gt"
                                                            | "le"
                                                            | "ge"
                                                            | "cmp"
                                                            | "isa"
                                                            | "if"
                                                            | "unless"
                                                            | "while"
                                                            | "until"
                                                            | "for"
                                                            | "foreach"
                                                            | "when"
                                                    ),
                                                    _ => false,
                                                };
                                                if is_pure_term_starter {
                                                    let rhs_term = self.parse_expr(52)?;
                                                    ovr_prepend_op = Some((
                                                        BinOp::Concat,
                                                        49,
                                                        50,
                                                        rhs_term,
                                                    ));
                                                    ovr_trailing_dot = false;
                                                    act_compile_err =
                                                        Some("act_err_kv_subscript");
                                                }
                                                Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: VarSigil::Glob,
                                                        name: format!("main::{}", ip),
                                                    },
                                                    line,
                                                }
                                            } else {
                                                ovr_compile_err = true;
                                                Expr {
                                                    kind: ExprKind::Undef,
                                                    line,
                                                }
                                            }
                                        } else {
                                            ovr_compile_err = true;
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            }
                                        };
                                        (
                                            ovr_expr_f,
                                            Expr {
                                                kind: ExprKind::Float(f),
                                                line,
                                            },
                                        )
                                    }
                                    TokenKind::LParen => {
                                        ovr_compile_err = true;
                                        let act_p = self.parse_expr(52)?;
                                        (
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            },
                                            act_p,
                                        )
                                    }
                                    TokenKind::Ident(id) => {
                                        if self.peek_at(1).kind == TokenKind::LParen {
                                            ovr_compile_err = true;
                                            let act_c = self.parse_expr(52)?;
                                            (
                                                Expr {
                                                    kind: ExprKind::Undef,
                                                    line,
                                                },
                                                act_c,
                                            )
                                        } else {
                                            self.bump();
                                            let ovr_g = Expr {
                                                kind: ExprKind::Var {
                                                    sigil: VarSigil::Glob,
                                                    name: id.clone(),
                                                },
                                                line,
                                            };
                                            let act_r = if self.is_declared_sub(&id) {
                                                Expr {
                                                    kind: ExprKind::Call {
                                                        callee: Box::new(Expr {
                                                            kind: ExprKind::Bareword(id),
                                                            line,
                                                        }),
                                                        args: Vec::new(),
                                                        filehandle: None,
                                                    },
                                                    line,
                                                }
                                            } else {
                                                Expr {
                                                    kind: ExprKind::Bareword(id),
                                                    line,
                                                }
                                            };
                                            (ovr_g, act_r)
                                        }
                                    }
                                    TokenKind::VarScalar(vn) => {
                                        self.bump();
                                        (
                                            Expr {
                                                kind: ExprKind::Deref {
                                                    sigil: VarSigil::Glob,
                                                    operand: Box::new(Expr {
                                                        kind: ExprKind::Var {
                                                            sigil: VarSigil::Scalar,
                                                            name: vn.clone(),
                                                        },
                                                        line,
                                                    }),
                                                },
                                                line,
                                            },
                                            Expr {
                                                kind: ExprKind::Var {
                                                    sigil: VarSigil::Scalar,
                                                    name: vn,
                                                },
                                                line,
                                            },
                                        )
                                    }
                                    _ => {
                                        let opnd = self.parse_deref_operand()?;
                                        (
                                            Expr {
                                                kind: ExprKind::Deref {
                                                    sigil: VarSigil::Glob,
                                                    operand: Box::new(opnd.clone()),
                                                },
                                                line,
                                            },
                                            opnd,
                                        )
                                    }
                                }
                            }
                            TokenKind::Plus | TokenKind::Minus => {
                                self.bump();
                                let rhs_atom = self.parse_expr(52)?;
                                let ovr_a = Expr {
                                    kind: ExprKind::Unary {
                                        op: if matches!(op_tok, TokenKind::Plus) {
                                            UnOp::Pos
                                        } else {
                                            UnOp::Neg
                                        },
                                        operand: Box::new(rhs_atom.clone()),
                                    },
                                    line,
                                };
                                (ovr_a, rhs_atom)
                            }
                            TokenKind::Percent => {
                                if let TokenKind::VarScalar(vn) = self.peek_at(1).kind.clone() {
                                    let next2 = self.peek_at(2).kind.clone();
                                    if matches!(next2, TokenKind::LBrace | TokenKind::LBracket) {
                                        self.bump(); // consume '%'
                                        self.bump(); // consume $vn
                                        let is_hash = matches!(next2, TokenKind::LBrace);
                                        self.bump(); // consume '{' or '['
                                        let idx_expr = if is_hash {
                                            let k = self.parse_hash_slice_key_expr()?;
                                            self.expect_token(&TokenKind::RBrace, "'}'")?;
                                            k
                                        } else {
                                            let k = self.parse_expr(0)?;
                                            self.expect_token(&TokenKind::RBracket, "']'")?;
                                            k
                                        };
                                        let act_base = Expr {
                                            kind: ExprKind::Index {
                                                target: Box::new(Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: if is_hash {
                                                            VarSigil::Hash
                                                        } else {
                                                            VarSigil::Array
                                                        },
                                                        name: vn.clone(),
                                                    },
                                                    line,
                                                }),
                                                index: Box::new(idx_expr.clone()),
                                                is_hash,
                                                is_arrow: false,
                                            },
                                            line,
                                        };
                                        let ovr_base = Expr {
                                            kind: ExprKind::Slice {
                                                target: Box::new(Expr {
                                                    kind: ExprKind::Deref {
                                                        sigil: if is_hash {
                                                            VarSigil::Hash
                                                        } else {
                                                            VarSigil::Array
                                                        },
                                                        operand: Box::new(Expr {
                                                            kind: ExprKind::Var {
                                                                sigil: VarSigil::Scalar,
                                                                name: vn,
                                                            },
                                                            line,
                                                        }),
                                                    },
                                                    line,
                                                }),
                                                indices: Box::new(idx_expr),
                                                is_hash,
                                                is_kv: true,
                                            },
                                            line,
                                        };
                                        if matches!(
                                            self.peek().kind,
                                            TokenKind::LBrace | TokenKind::LBracket
                                        ) {
                                            ovr_compile_err = true;
                                        }
                                        let act_atom = self.parse_expr_rest(act_base, 52)?;
                                        let ovr_atom =
                                            swap_leftmost_expr_base(&act_atom, ovr_base);
                                        (ovr_atom, act_atom)
                                    } else {
                                        self.bump(); // consume '%'
                                        let act_atom = self.parse_expr(52)?;
                                        let ovr_cand = wrap_leftmost_scalar_deref(
                                            &act_atom,
                                            &vn,
                                            VarSigil::Hash,
                                        );
                                        if contains_hash_deref_arrow_index(&ovr_cand) {
                                            ovr_compile_err = true;
                                        }
                                        (ovr_cand, act_atom)
                                    }
                                } else if self.peek_at(1).kind == TokenKind::LBrace {
                                    self.bump(); // consume '%'
                                    self.bump(); // consume '{'
                                    let (mut ovr_a, mut act_a) = if self.eat(&TokenKind::RBrace) {
                                        ovr_compile_err = true;
                                        (
                                            Expr {
                                                kind: ExprKind::Undef,
                                                line,
                                            },
                                            Expr {
                                                kind: ExprKind::HashRef(Vec::new()),
                                                line,
                                            },
                                        )
                                    } else {
                                        let mut has_semi = matches!(
                                            &self.peek().kind,
                                            TokenKind::Ident(w)
                                                if matches!(
                                                    w.as_str(),
                                                    "if" | "unless" | "while" | "until" | "for"
                                                        | "foreach" | "sub"
                                                )
                                        );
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
                                            let stmts = self.parse_stmts(true)?;
                                            self.expect_token(&TokenKind::RBrace, "'}'")?;
                                            act_compile_err = Some("act_err_kv_subscript");
                                            (
                                                Expr {
                                                    kind: ExprKind::Deref {
                                                        sigil: VarSigil::Hash,
                                                        operand: Box::new(Expr {
                                                            kind: ExprKind::DoBlock(stmts),
                                                            line,
                                                        }),
                                                    },
                                                    line,
                                                },
                                                Expr {
                                                    kind: ExprKind::Undef,
                                                    line,
                                                },
                                            )
                                        } else {
                                            let inner = self.parse_expr(0)?;
                                            self.expect_token(&TokenKind::RBrace, "'}'")?;
                                            (
                                                Expr {
                                                    kind: ExprKind::Deref {
                                                        sigil: VarSigil::Hash,
                                                        operand: Box::new(inner.clone()),
                                                    },
                                                    line,
                                                },
                                                Expr {
                                                    kind: ExprKind::HashRef(flatten_comma(inner)),
                                                    line,
                                                },
                                            )
                                        }
                                    };
                                    if self.at(&TokenKind::Arrow) {
                                        ovr_compile_err = true;
                                        if act_compile_err.is_none() {
                                            act_a = self.parse_expr_rest(act_a, 52)?;
                                        }
                                    } else if matches!(
                                        self.peek().kind,
                                        TokenKind::LBrace | TokenKind::LBracket
                                    ) {
                                        let is_hash = self.at(&TokenKind::LBrace);
                                        self.bump();
                                        let idx_expr = if is_hash {
                                            let k = self.parse_hash_slice_key_expr()?;
                                            self.expect_token(&TokenKind::RBrace, "'}'")?;
                                            k
                                        } else {
                                            let k = self.parse_expr(0)?;
                                            self.expect_token(&TokenKind::RBracket, "']'")?;
                                            k
                                        };
                                        ovr_a = Expr {
                                            kind: ExprKind::Slice {
                                                target: Box::new(ovr_a),
                                                indices: Box::new(idx_expr),
                                                is_hash,
                                                is_kv: true,
                                            },
                                            line,
                                        };
                                        act_compile_err = Some("act_err_kv_subscript");
                                        if matches!(
                                            self.peek().kind,
                                            TokenKind::LBrace | TokenKind::LBracket
                                        ) {
                                            return Err(format!(
                                                "syntax error at {} line {}, near \"}}\"\n",
                                                self.current_file, line
                                            ));
                                        }
                                        if self.at(&TokenKind::Arrow) {
                                            ovr_a = self.parse_expr_rest(ovr_a, 52)?;
                                        }
                                    }
                                    (ovr_a, act_a)
                                } else {
                                    self.bump();
                                    let rhs_atom = self.parse_expr(52)?;
                                    let ovr_a = Expr {
                                        kind: ExprKind::Deref {
                                            sigil: VarSigil::Hash,
                                            operand: Box::new(rhs_atom.clone()),
                                        },
                                        line,
                                    };
                                    (ovr_a, rhs_atom)
                                }
                            }
                            _ => unreachable!(),
                        };
                        let mut tight_tail = collect_tail(self)?;
                        let mut ovr_trailing_sub_expr: Option<Expr> = None;
                        if ovr_trailing_dot
                            && tight_tail.len() == 1
                            && matches!(tight_tail[0].0, BinOp::Mul | BinOp::Mod)
                            && matches!(tight_tail[0].3.kind, ExprKind::HashRef(_))
                            && matches!(self.peek().kind, TokenKind::LBrace | TokenKind::LBracket)
                        {
                            let first_op = tight_tail[0].0;
                            let base_deref = {
                                let opnd = match &tight_tail[0].3.kind {
                                    ExprKind::HashRef(items) if !items.is_empty() => {
                                        let mut acc = items[0].clone();
                                        for it in &items[1..] {
                                            acc = Expr {
                                                kind: ExprKind::Binary {
                                                    op: BinOp::Comma,
                                                    lhs: Box::new(acc),
                                                    rhs: Box::new(it.clone()),
                                                },
                                                line,
                                            };
                                        }
                                        acc
                                    }
                                    _ => tight_tail[0].3.clone(),
                                };
                                Expr {
                                    kind: ExprKind::Deref {
                                        sigil: if matches!(first_op, BinOp::Mul) {
                                            VarSigil::Glob
                                        } else {
                                            VarSigil::Hash
                                        },
                                        operand: Box::new(opnd),
                                    },
                                    line,
                                }
                            };
                            let is_hash = matches!(self.peek().kind, TokenKind::LBrace);
                            self.bump();
                            let idx_expr = if is_hash {
                                let k = self.parse_hash_slice_key_expr()?;
                                self.expect_token(&TokenKind::RBrace, "'}'")?;
                                k
                            } else {
                                let k = self.parse_expr(0)?;
                                self.expect_token(&TokenKind::RBracket, "']'")?;
                                k
                            };
                            let mut sub_node = if matches!(first_op, BinOp::Mod) {
                                Expr {
                                    kind: ExprKind::Slice {
                                        target: Box::new(base_deref),
                                        indices: Box::new(idx_expr),
                                        is_hash,
                                        is_kv: true,
                                    },
                                    line,
                                }
                            } else {
                                Expr {
                                    kind: ExprKind::Index {
                                        target: Box::new(base_deref),
                                        index: Box::new(idx_expr),
                                        is_hash,
                                        is_arrow: false,
                                    },
                                    line,
                                }
                            };
                            act_compile_err = Some("act_err_kv_subscript");
                            if matches!(self.peek().kind, TokenKind::LBrace | TokenKind::LBracket)
                            {
                                return Err(format!(
                                    "syntax error at {} line {}, near \"}}\"\n",
                                    self.current_file, line
                                ));
                            }
                            if self.at(&TokenKind::Arrow) {
                                sub_node = self.parse_expr_rest(sub_node, 52)?;
                            }
                            ovr_trailing_sub_expr = Some(sub_node);
                            tight_tail.extend(collect_tail(self)?);
                        }
                        let mid_tail = collect_mid_tail(self)?;
                        let mut ovr_tail_src: Vec<(BinOp, u8, u8, Expr)> =
                            Vec::with_capacity(tight_tail.len() + 1);
                        let mut ovr_mid_skip = 0usize;
                        if ovr_trailing_dot {
                            if let Some(sub_node) = ovr_trailing_sub_expr {
                                ovr_tail_src.push((BinOp::Concat, 49, 50, sub_node));
                                ovr_tail_src.extend(tight_tail[1..].iter().cloned());
                            } else if let Some((first_op, _, _, first_rhs)) = tight_tail.first() {
                                let fold_hashref_block = |items: &[Expr]| -> Expr {
                                    let mut acc = items[0].clone();
                                    for it in &items[1..] {
                                        acc = Expr {
                                            kind: ExprKind::Binary {
                                                op: BinOp::Comma,
                                                lhs: Box::new(acc),
                                                rhs: Box::new(it.clone()),
                                            },
                                            line,
                                        };
                                    }
                                    acc
                                };
                                let rhs_term_opt = match first_op {
                                    BinOp::Add => Some(Expr {
                                        kind: ExprKind::Unary {
                                            op: UnOp::Pos,
                                            operand: Box::new(first_rhs.clone()),
                                        },
                                        line,
                                    }),
                                    BinOp::Sub => Some(Expr {
                                        kind: ExprKind::Unary {
                                            op: UnOp::Neg,
                                            operand: Box::new(first_rhs.clone()),
                                        },
                                        line,
                                    }),
                                    BinOp::Mul => Some(match &first_rhs.kind {
                                        ExprKind::Int(n) => Expr {
                                            kind: ExprKind::Var {
                                                sigil: VarSigil::Glob,
                                                name: format!("main::{}", n),
                                            },
                                            line,
                                        },
                                        ExprKind::Bareword(id) => Expr {
                                            kind: ExprKind::Var {
                                                sigil: VarSigil::Glob,
                                                name: id.clone(),
                                            },
                                            line,
                                        },
                                        ExprKind::HashRef(items) if !items.is_empty() => Expr {
                                            kind: ExprKind::Deref {
                                                sigil: VarSigil::Glob,
                                                operand: Box::new(fold_hashref_block(items)),
                                            },
                                            line,
                                        },
                                        _ => Expr {
                                            kind: ExprKind::Deref {
                                                sigil: VarSigil::Glob,
                                                operand: Box::new(first_rhs.clone()),
                                            },
                                            line,
                                        },
                                    }),
                                    BinOp::Mod => Some(match &first_rhs.kind {
                                        ExprKind::Bareword(id) => Expr {
                                            kind: ExprKind::Var {
                                                sigil: VarSigil::Hash,
                                                name: id.clone(),
                                            },
                                            line,
                                        },
                                        ExprKind::HashRef(items) if !items.is_empty() => Expr {
                                            kind: ExprKind::Deref {
                                                sigil: VarSigil::Hash,
                                                operand: Box::new(fold_hashref_block(items)),
                                            },
                                            line,
                                        },
                                        _ => Expr {
                                            kind: ExprKind::Deref {
                                                sigil: VarSigil::Hash,
                                                operand: Box::new(first_rhs.clone()),
                                            },
                                            line,
                                        },
                                    }),
                                    _ => None,
                                };
                                if let Some(rhs_term) = rhs_term_opt {
                                    ovr_tail_src.push((BinOp::Concat, 49, 50, rhs_term));
                                    ovr_tail_src.extend(tight_tail[1..].iter().cloned());
                                } else {
                                    ovr_compile_err = true;
                                }
                            } else if let Some((BinOp::BitAnd, _, _, first_rhs)) = mid_tail.first()
                            {
                                let call_rhs = match &first_rhs.kind {
                                    ExprKind::Int(n) => Some(Expr {
                                        kind: ExprKind::Call {
                                            callee: Box::new(Expr {
                                                kind: ExprKind::Bareword(format!(
                                                    "{}::{}",
                                                    self.current_package, n
                                                )),
                                                line,
                                            }),
                                            args: Vec::new(),
                                            filehandle: None,
                                        },
                                        line,
                                    }),
                                    ExprKind::Bareword(id) => Some(Expr {
                                        kind: ExprKind::Call {
                                            callee: Box::new(Expr {
                                                kind: ExprKind::Bareword(id.clone()),
                                                line,
                                            }),
                                            args: Vec::new(),
                                            filehandle: None,
                                        },
                                        line,
                                    }),
                                    ExprKind::Call { .. } => Some(first_rhs.clone()),
                                    _ => None,
                                };
                                if let Some(rhs_term) = call_rhs {
                                    ovr_tail_src.push((BinOp::Concat, 49, 50, rhs_term));
                                    ovr_mid_skip = 1;
                                } else {
                                    ovr_compile_err = true;
                                }
                            } else {
                                ovr_compile_err = true;
                            }
                        } else {
                            if let Some(op_item) = ovr_prepend_op {
                                ovr_tail_src.push(op_item);
                            }
                            ovr_tail_src.extend(tight_tail.iter().cloned());
                        }
                        let (ovr_first_arg, ovr_outer_mid) = if is_unary {
                            let mut p_ovr = 0;
                            (
                                fold_pratt(ovr_arg0, &ovr_tail_src, &mut p_ovr, 0, line),
                                Some(&mid_tail[ovr_mid_skip..]),
                            )
                        } else {
                            ovr_tail_src.extend(mid_tail[ovr_mid_skip..].iter().cloned());
                            let mut p_ovr = 0;
                            (
                                fold_pratt(ovr_arg0, &ovr_tail_src, &mut p_ovr, 0, line),
                                None,
                            )
                        };
                        let mut ovr_args = vec![ovr_first_arg];
                        let extra_comma = if !is_unary && self.eat(&TokenKind::Comma) {
                            let extra = flatten_comma(self.parse_expr(11)?);
                            ovr_args.extend(extra.iter().cloned());
                            extra
                        } else {
                            Vec::new()
                        };
                        let ovr_call = Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword(raw_flags),
                                    line,
                                }),
                                args: ovr_args,
                                filehandle: None,
                            },
                            line,
                        };
                        let ovr_rhs = if let Some(om) = ovr_outer_mid {
                            let mut p_om = 0;
                            fold_pratt(ovr_call, om, &mut p_om, 0, line)
                        } else {
                            ovr_call
                        };
                        let ovr_expr = Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::DefOr,
                                lhs: Box::new(make_ovr_fc()),
                                rhs: Box::new(ovr_rhs),
                            },
                            line,
                        };
                        let act_init = Expr {
                            kind: ExprKind::Binary {
                                op: bin_op,
                                lhs: Box::new(rx_expr),
                                rhs: Box::new(act_rhs0),
                            },
                            line,
                        };
                        let mut act_tail_full = Vec::with_capacity(
                            tight_tail.len() + usize::from(act_prepend_op.is_some()),
                        );
                        if let Some(op_item) = act_prepend_op {
                            act_tail_full.push(op_item);
                        }
                        act_tail_full.extend(tight_tail.iter().cloned());
                        let mut p_act = 0;
                        let act_fc_arg = fold_pratt(act_init, &act_tail_full, &mut p_act, 0, line);
                        let act_fc = Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("CORE::fc".to_owned()),
                                    line,
                                }),
                                args: vec![act_fc_arg],
                                filehandle: None,
                            },
                            line,
                        };
                        let mut p_mid = 0;
                        let mut act_expr = fold_pratt(act_fc, &mid_tail, &mut p_mid, 0, line);
                        if !extra_comma.is_empty() {
                            let mut items = Vec::with_capacity(1 + extra_comma.len());
                            items.push(act_expr);
                            items.extend(extra_comma);
                            act_expr = Expr {
                                kind: ExprKind::List(items),
                                line,
                            };
                        }
                        if ovr_compile_err && act_compile_err.is_some() {
                            return Err(format!(
                                "syntax error at {} line {}, near \"%\"\n",
                                self.current_file, line
                            ));
                        }
                        if ovr_compile_err {
                            return Ok(Some(make_dual(
                                "ovr_err_raw",
                                Expr {
                                    kind: ExprKind::Undef,
                                    line,
                                },
                                act_expr,
                            )));
                        }
                        if let Some(act_err_mode) = act_compile_err {
                            return Ok(Some(make_dual(
                                act_err_mode,
                                ovr_expr,
                                Expr {
                                    kind: ExprKind::Undef,
                                    line,
                                },
                            )));
                        }
                        return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                    }
                    if self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) != Some("")
                        && self.starts_term()
                    {
                        let is_unary = self
                            .lookup_sub_proto(&raw_flags)
                            .is_some_and(is_unary_proto_str);
                        let ovr_rhs = if self.at(&TokenKind::LParen) {
                            self.bump();
                            let args = if self.eat(&TokenKind::RParen) {
                                Vec::new()
                            } else {
                                let inner = self.parse_expr(0)?;
                                self.expect_token(&TokenKind::RParen, "')'")?;
                                flatten_comma(inner)
                            };
                            let ovr_call = Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(raw_flags),
                                        line,
                                    }),
                                    args,
                                    filehandle: None,
                                },
                                line,
                            };
                            self.parse_expr_rest(ovr_call, 32)?
                        } else if is_unary {
                            let arg0 = self.parse_expr(47)?;
                            let ovr_call = Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(raw_flags),
                                        line,
                                    }),
                                    args: vec![arg0],
                                    filehandle: None,
                                },
                                line,
                            };
                            self.parse_expr_rest(ovr_call, 32)?
                        } else {
                            let args = flatten_comma(self.parse_expr(11)?);
                            Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(raw_flags),
                                        line,
                                    }),
                                    args,
                                    filehandle: None,
                                },
                                line,
                            }
                        };
                        let ovr_expr = Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::DefOr,
                                lhs: Box::new(make_ovr_fc()),
                                rhs: Box::new(ovr_rhs),
                            },
                            line,
                        };
                        return Ok(Some(make_dual(
                            "act_err_slash",
                            ovr_expr,
                            Expr {
                                kind: ExprKind::Undef,
                                line,
                            },
                        )));
                    }
                    let ovr_sub_rejects_op = self.is_declared_sub(&raw_flags)
                        && self.lookup_sub_proto(&raw_flags) != Some("")
                        && (matches!(
                            self.peek().kind,
                            TokenKind::Amp | TokenKind::StarStar | TokenKind::SlashSlash
                        ) || matches!(&self.peek().kind, TokenKind::Ident(w) if w == "x"));
                    let ovr_needs_arg = ovr_sub_rejects_op
                        || self.lookup_sub_proto(&raw_flags).is_some_and(|p| {
                            !p.is_empty()
                                && !p.starts_with(';')
                                && !p.starts_with('@')
                                && !p.starts_with('%')
                                && !p.starts_with('*')
                        });
                    let ovr_atom_base = if self.is_declared_sub(&raw_flags) {
                        Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword(raw_flags),
                                    line,
                                }),
                                args: Vec::new(),
                                filehandle: None,
                            },
                            line,
                        }
                    } else {
                        Expr {
                            kind: ExprKind::Bareword(raw_flags),
                            line,
                        }
                    };
                    let (ovr_atom, act_base) = if matches!(
                        self.peek().kind,
                        TokenKind::MatchOp | TokenKind::NotMatch | TokenKind::StarStar
                    ) {
                        let full_ovr = self.parse_expr_rest(ovr_atom_base, 52)?;
                        let full_act = swap_leftmost_match_target(&full_ovr, rx_expr);
                        (full_ovr, full_act)
                    } else {
                        (ovr_atom_base, rx_expr)
                    };
                    let tight_tail = collect_tail(self)?;
                    let mid_tail = collect_mid_tail(self)?;
                    let mut ovr_all_tail = Vec::with_capacity(tight_tail.len() + mid_tail.len());
                    ovr_all_tail.extend(tight_tail.iter().cloned());
                    ovr_all_tail.extend(mid_tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_rhs = fold_pratt(ovr_atom, &ovr_all_tail, &mut p_ovr, 0, line);
                    let ovr_expr = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::DefOr,
                            lhs: Box::new(make_ovr_fc()),
                            rhs: Box::new(ovr_rhs),
                        },
                        line,
                    };
                    let mut p_act = 0;
                    let act_fc_arg = fold_pratt(act_base, &tight_tail, &mut p_act, 0, line);
                    let act_fc = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("CORE::fc".to_owned()),
                                line,
                            }),
                            args: vec![act_fc_arg],
                            filehandle: None,
                        },
                        line,
                    };
                    let mut p_mid = 0;
                    let act_expr = fold_pratt(act_fc, &mid_tail, &mut p_mid, 0, line);
                    if ovr_needs_arg {
                        return Ok(Some(make_dual(
                            "ovr_err_raw",
                            Expr {
                                kind: ExprKind::Undef,
                                line,
                            },
                            act_expr,
                        )));
                    }
                    return Ok(Some(make_dual("both_raw", ovr_expr, act_expr)));
                }
                if raw_flags.is_empty()
                    && matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus)
                {
                    if let Some(pat_expr) = self.try_parse_inline_expr(&raw_pat, line) {
                        let is_plus = matches!(self.bump().kind, TokenKind::Plus);
                        let atom_rhs = self.parse_expr(52)?;
                        let tail = collect_tail(self)?;
                        let unary_rhs = if is_plus {
                            atom_rhs.clone()
                        } else {
                            Expr {
                                kind: ExprKind::Unary {
                                    op: UnOp::Neg,
                                    operand: Box::new(atom_rhs.clone()),
                                },
                                line,
                            }
                        };
                        let mut ovr_ops = Vec::with_capacity(2 + tail.len());
                        ovr_ops.push((BinOp::Div, 51, 52, pat_expr));
                        ovr_ops.push((BinOp::Div, 51, 52, unary_rhs));
                        ovr_ops.extend(tail.iter().cloned());
                        let mut p_ovr = 0;
                        let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                        let mut act_ops = Vec::with_capacity(1 + tail.len());
                        act_ops.push((
                            if is_plus { BinOp::Add } else { BinOp::Sub },
                            49,
                            50,
                            atom_rhs,
                        ));
                        act_ops.extend(tail);
                        let mut p_act = 0;
                        let act_expr = fold_pratt(rx_expr, &act_ops, &mut p_act, 0, line);
                        return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                    }
                }
                let act_base = if matches!(
                    self.peek().kind,
                    TokenKind::MatchOp | TokenKind::NotMatch | TokenKind::StarStar
                ) {
                    self.parse_expr_rest(rx_expr, 52)?
                } else {
                    rx_expr
                };
                let tail = collect_tail(self)?;
                let mut p_act = 0;
                let act_expr = fold_pratt(act_base, &tail, &mut p_act, 0, line);
                Ok(Some(make_dual(
                    "ovr_err_regex",
                    Expr {
                        kind: ExprKind::Undef,
                        line,
                    },
                    act_expr,
                )))
            }
            TokenKind::VarGlob(gname) => {
                self.bump();
                let ovr_atom_base = if self.is_declared_sub(&gname) {
                    Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(gname.clone()),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    }
                } else {
                    Expr {
                        kind: ExprKind::Bareword(gname.clone()),
                        line,
                    }
                };
                let act_init_base = Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name: gname,
                    },
                    line,
                };
                let (ovr_base, act_base) = if matches!(
                    self.peek().kind,
                    TokenKind::MatchOp | TokenKind::NotMatch | TokenKind::StarStar
                ) {
                    let full_ovr = self.parse_expr_rest(ovr_atom_base, 52)?;
                    let full_act = swap_leftmost_match_target(&full_ovr, act_init_base);
                    (full_ovr, full_act)
                } else {
                    (ovr_atom_base, act_init_base)
                };
                let tail = collect_tail(self)?;
                let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                ovr_ops.push((BinOp::Mul, 51, 52, ovr_base));
                ovr_ops.extend(tail.iter().cloned());
                let mut p_ovr = 0;
                let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                let mut p_act = 0;
                let act_expr = fold_pratt(act_base, &tail, &mut p_act, 0, line);
                Ok(Some(make_dual("both", ovr_expr, act_expr)))
            }
            TokenKind::Star => {
                if matches!(self.peek_at(1).kind, TokenKind::LBrace | TokenKind::Dollar) {
                    self.bump();
                    let operand = self.parse_deref_operand()?;
                    let tail = collect_tail(self)?;
                    let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                    ovr_ops.push((BinOp::Mul, 51, 52, operand.clone()));
                    ovr_ops.extend(tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                    let act_init = Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Glob,
                            operand: Box::new(operand),
                        },
                        line,
                    };
                    let mut p_act = 0;
                    let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                    return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                }
                if let TokenKind::VarScalar(vn) = self.peek_at(1).kind.clone() {
                    self.bump(); // consume '*'
                    let ovr_atom = self.parse_expr(52)?;
                    let tail = collect_tail(self)?;
                    let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                    ovr_ops.push((BinOp::Mul, 51, 52, ovr_atom.clone()));
                    ovr_ops.extend(tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                    let act_init = wrap_leftmost_scalar_deref(&ovr_atom, &vn, VarSigil::Glob);
                    let mut p_act = 0;
                    let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                    return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                }
                self.bump(); // consume '*'
                let bare_glob_ident = if let TokenKind::Ident(w) = &self.peek().kind {
                    if !matches!(
                        self.peek_at(1).kind,
                        TokenKind::LParen
                            | TokenKind::Arrow
                            | TokenKind::LBrace
                            | TokenKind::LBracket
                            | TokenKind::DoubleColon
                    ) {
                        Some(w.clone())
                    } else {
                        None
                    }
                } else {
                    None
                };
                let atom0 = self.parse_expr(52)?;
                let tail = collect_tail(self)?;
                let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                ovr_ops.push((BinOp::Mul, 51, 52, atom0.clone()));
                ovr_ops.extend(tail.iter().cloned());
                let mut p_ovr = 0;
                let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                let act_init = if let Some(ref w) = bare_glob_ident {
                    if let Some(wrapped) = wrap_leftmost_bareword_glob(&atom0, w) {
                        wrapped
                    } else {
                        Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Glob,
                                operand: Box::new(atom0),
                            },
                            line,
                        }
                    }
                } else {
                    match &atom0.kind {
                        ExprKind::Int(n) if *n >= 0 => Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Glob,
                                name: n.to_string(),
                            },
                            line,
                        },
                        ExprKind::Bareword(w) => Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Glob,
                                name: w.clone(),
                            },
                            line,
                        },
                        _ => Expr {
                            kind: ExprKind::Deref {
                                sigil: VarSigil::Glob,
                                operand: Box::new(atom0),
                            },
                            line,
                        },
                    }
                };
                let mut p_act = 0;
                let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                Ok(Some(make_dual("both", ovr_expr, act_expr)))
            }
            TokenKind::Percent => {
                if matches!(self.peek_at(1).kind, TokenKind::LBrace | TokenKind::Dollar) {
                    self.bump();
                    let operand = self.parse_deref_operand()?;
                    let tail = collect_tail(self)?;
                    let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                    ovr_ops.push((BinOp::Mod, 51, 52, operand.clone()));
                    ovr_ops.extend(tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                    let act_init = Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Hash,
                            operand: Box::new(operand),
                        },
                        line,
                    };
                    let mut p_act = 0;
                    let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                    return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                }
                if let TokenKind::VarScalar(vn) = self.peek_at(1).kind.clone() {
                    let next2 = self.peek_at(2).kind.clone();
                    if matches!(next2, TokenKind::LBrace | TokenKind::LBracket) {
                        self.bump(); // consume '%'
                        self.bump(); // consume $vn
                        let is_hash = matches!(next2, TokenKind::LBrace);
                        self.bump(); // consume '{' or '['
                        let idx_expr = if is_hash {
                            let k = self.parse_hash_slice_key_expr()?;
                            self.expect_token(&TokenKind::RBrace, "'}'")?;
                            k
                        } else {
                            let k = self.parse_expr(0)?;
                            self.expect_token(&TokenKind::RBracket, "']'")?;
                            k
                        };
                        let ovr_atom_base = Expr {
                            kind: ExprKind::Index {
                                target: Box::new(Expr {
                                    kind: ExprKind::Var {
                                        sigil: if is_hash { VarSigil::Hash } else { VarSigil::Array },
                                        name: vn.clone(),
                                    },
                                    line,
                                }),
                                index: Box::new(idx_expr.clone()),
                                is_hash,
                                is_arrow: false,
                            },
                            line,
                        };
                        let act_init_base = Expr {
                            kind: ExprKind::Slice {
                                target: Box::new(Expr {
                                    kind: ExprKind::Deref {
                                        sigil: if is_hash { VarSigil::Hash } else { VarSigil::Array },
                                        operand: Box::new(Expr {
                                            kind: ExprKind::Var {
                                                sigil: VarSigil::Scalar,
                                                name: vn,
                                            },
                                            line,
                                        }),
                                    },
                                    line,
                                }),
                                indices: Box::new(idx_expr),
                                is_hash,
                                is_kv: true,
                            },
                            line,
                        };
                        let next_is_implicit_subscript = matches!(
                            self.peek().kind,
                            TokenKind::LBrace | TokenKind::LBracket
                        );
                        let ovr_atom = self.parse_expr_rest(ovr_atom_base, 52)?;
                        let tail = collect_tail(self)?;
                        let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                        ovr_ops.push((BinOp::Mod, 51, 52, ovr_atom.clone()));
                        ovr_ops.extend(tail.iter().cloned());
                        let mut p_ovr = 0;
                        let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                        if next_is_implicit_subscript {
                            return Ok(Some(make_dual(
                                "act_err_kv_subscript",
                                ovr_expr,
                                Expr {
                                    kind: ExprKind::Undef,
                                    line,
                                },
                            )));
                        }
                        let act_init = swap_leftmost_expr_base(&ovr_atom, act_init_base);
                        let mut p_act = 0;
                        let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                        return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                    }
                    self.bump(); // consume '%'
                    let ovr_atom = self.parse_expr(52)?;
                    let tail = collect_tail(self)?;
                    let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                    ovr_ops.push((BinOp::Mod, 51, 52, ovr_atom.clone()));
                    ovr_ops.extend(tail.iter().cloned());
                    let mut p_ovr = 0;
                    let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                    let act_init = wrap_leftmost_scalar_deref(&ovr_atom, &vn, VarSigil::Hash);
                    if contains_hash_deref_arrow_index(&act_init) {
                        return Ok(Some(make_dual(
                            "act_err_hash_ref",
                            ovr_expr,
                            Expr {
                                kind: ExprKind::Undef,
                                line,
                            },
                        )));
                    }
                    let mut p_act = 0;
                    let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                    return Ok(Some(make_dual("both", ovr_expr, act_expr)));
                }
                self.bump(); // consume '%'
                let atom0 = self.parse_expr(52)?;
                let tail = collect_tail(self)?;
                let mut ovr_ops = Vec::with_capacity(1 + tail.len());
                ovr_ops.push((BinOp::Mod, 51, 52, atom0.clone()));
                ovr_ops.extend(tail.iter().cloned());
                let mut p_ovr = 0;
                let ovr_expr = fold_pratt(make_ovr_fc(), &ovr_ops, &mut p_ovr, 0, line);
                let act_init = match &atom0.kind {
                    ExprKind::Int(n) if *n >= 0 => Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Hash,
                            name: n.to_string(),
                        },
                        line,
                    },
                    _ => Expr {
                        kind: ExprKind::Deref {
                            sigil: VarSigil::Hash,
                            operand: Box::new(atom0),
                        },
                        line,
                    },
                };
                let mut p_act = 0;
                let act_expr = fold_pratt(act_init, &tail, &mut p_act, 0, line);
                Ok(Some(make_dual("both", ovr_expr, act_expr)))
            }
            _ => Ok(None),
        }
    }

    #[inline]
    fn raw_slice_for_token_range(&self, start_tok: usize, end_tok_excl: usize) -> Option<String> {
        if start_tok >= end_tok_excl || end_tok_excl > self.token_spans.len() {
            return None;
        }
        let s = self.token_spans[start_tok].0;
        let e = self.token_spans[end_tok_excl - 1].1;
        if s < e && e <= self.source_chars.len() {
            Some(self.source_chars[s..e].iter().collect())
        } else {
            None
        }
    }

    fn stmt_has_bare_fc_slash(&self) -> bool {
        let mut idx = self.pos;
        let mut brace_depth = 0usize;
        while idx < self.tokens.len() {
            match &self.tokens[idx].kind {
                TokenKind::Eof => break,
                TokenKind::Semi if brace_depth == 0 => break,
                TokenKind::LBrace => brace_depth += 1,
                TokenKind::RBrace => {
                    if brace_depth == 0 {
                        break;
                    }
                    brace_depth -= 1;
                }
                TokenKind::Ident(w) if w == "fc" => {
                    let prev_disqual = idx > self.pos
                        && match &self.tokens[idx - 1].kind {
                            TokenKind::Arrow | TokenKind::DoubleColon | TokenKind::Amp => true,
                            TokenKind::Ident(pw)
                                if matches!(pw.as_str(), "sub" | "use" | "no") =>
                            {
                                true
                            }
                            _ => false,
                        };
                    if !prev_disqual
                        && self
                            .tokens
                            .get(idx + 1)
                            .is_some_and(|t| matches!(t.kind, TokenKind::Slash))
                    {
                        return true;
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn try_parse_active_fc_stmt_slice(
        &self,
        raw_stmt: &str,
        line: u32,
    ) -> Result<Stmt, String> {
        if self.sub_parse_depth >= 8 {
            return Err(format!("syntax error at {} line {}, near \"/\"\n", self.current_file, line));
        }
        let fq_fc = format!("{}::fc", self.current_package);
        let mut act_declared = (*self.declared_subs).clone();
        act_declared.remove("fc");
        act_declared.remove(&fq_fc);
        let mut act_protos = (*self.sub_protos).clone();
        act_protos.remove("fc");
        act_protos.remove(&fq_fc);
        let mut lex = crate::lexer::Lexer::new_with_utf8(raw_stmt, self.utf8_mode);
        lex.seed_known_subs(&act_declared, &act_protos, &self.current_package);
        lex.set_saw_feature_fc(true);
        let (mut tokens, data_section) = lex.tokenize_all()?;
        let delta = line.saturating_sub(1);
        if delta > 0 {
            for t in &mut tokens {
                t.line = t.line.saturating_add(delta);
            }
        }
        let mut sub_p = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::new(act_declared),
            sub_protos: Rc::new(act_protos),
            lex_subs: Rc::clone(&self.lex_subs),
            current_package: self.current_package.clone(),
            current_file: self.current_file.clone(),
            expr_depth: self.expr_depth.saturating_add(1),
            stmt_depth: self.stmt_depth.saturating_add(1),
            block_depth: self.block_depth,
            sub_parse_depth: self.sub_parse_depth.saturating_add(1),
            declared_ref_nodes: Rc::clone(&self.declared_ref_nodes),
            brace_deref_depth: 0,
            tmp_counter: self.tmp_counter,
            feature_evalbytes: self.feature_evalbytes,
            feature_fc: true,
            feature_state: self.feature_state,
            feature_say: self.feature_say,
            feature_try: self.feature_try,
            feature_signatures: self.feature_signatures,
            feature_declared_refs: self.feature_declared_refs,
            feature_refaliasing: self.feature_refaliasing,
            feature_postderef_qq: self.feature_postderef_qq,
            feature_bitwise: self.feature_bitwise,
            feature_unicode_strings: self.feature_unicode_strings,
            no_warn_declared_refs: self.no_warn_declared_refs,
            no_warn_refaliasing: self.no_warn_refaliasing,
            no_warn_illegalproto: self.no_warn_illegalproto,
            no_warn_smartmatch: self.no_warn_smartmatch,
            warn_redefine_on: self.warn_redefine_on,
            no_warn_redefine: self.no_warn_redefine,
            warn_closure_on: self.warn_closure_on,
            in_locale: self.in_locale,
            re_default_charset: self.re_default_charset,
            re_debug_parse: self.re_debug_parse,
            utf8_mode: self.utf8_mode,
            anon_sub_depth: self.anon_sub_depth,
            has_line_file_directive: false,
            defined_formats: HashSet::new(),
            declared_packages: Rc::clone(&self.declared_packages),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: 0,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: self.lexical_scalars.clone(),
            lexical_hashes: self.lexical_hashes.clone(),
            lexical_arrays: self.lexical_arrays.clone(),
            has_non_pragma_import: false,
            in_eval: self.in_eval,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: self.begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: true,
            current_min_bp: 0,
        };
        let act_stmt = sub_p.parse_stmt()?;
        if !sub_p.deferred_errors.is_empty() {
            return Err(sub_p.format_deferred_errors_cold());
        }
        while sub_p.eat(&TokenKind::Semi) {}
        if !sub_p.at(&TokenKind::Eof) {
            return Err(format!(
                "syntax error at {} line {}, near \"/\"\n",
                self.current_file, line
            ));
        }
        Ok(act_stmt)
    }

    #[cold]
    #[inline(never)]
    fn parse_fc_slash_dual_stmt_cold(&mut self, line: u32) -> Result<Stmt, String> {
        let stmt_start = self.pos;
        let prev_sup = self.suppress_fc_slash_dual;
        let saved_scalars = self.lexical_scalars.clone();
        let saved_arrays = self.lexical_arrays.clone();
        let saved_hashes = self.lexical_hashes.clone();
        self.suppress_fc_slash_dual = true;
        let ovr_res: Result<(Stmt, usize), String> = (|| {
            let expr = self.parse_expr(0)?;
            let mut stmt = Stmt {
                kind: StmtKind::Expr(expr),
                line,
            };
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
            } else if self.eat_word("when") {
                Some(ModifierKind::When)
            } else {
                None
            };
            if let Some(mk) = mod_kind {
                let cond = self.parse_expr(0)?;
                stmt = Stmt {
                    kind: StmtKind::Modifier {
                        stmt: Box::new(stmt),
                        kind: mk,
                        expr: Box::new(cond),
                    },
                    line,
                };
                if let TokenKind::Ident(w) = &self.peek().kind {
                    if matches!(
                        w.as_str(),
                        "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                    ) {
                        return Err(format!(
                            "syntax error at {} line {}, near \"{}\"\n",
                            self.current_file,
                            self.line(),
                            w
                        ));
                    }
                }
            }
            let stmt_end = self.pos;
            if !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
                if !self.eat(&TokenKind::Semi) {
                    if let Some(err) = self.missing_operator_or_semi_err_cold(&stmt) {
                        return Err(err);
                    }
                }
            }
            Ok((stmt, stmt_end))
        })();
        self.suppress_fc_slash_dual = prev_sup;
        match ovr_res {
            Ok((ovr_stmt, stmt_end)) => {
                if let Some(raw_stmt) = self.raw_slice_for_token_range(stmt_start, stmt_end) {
                    match self.try_parse_active_fc_stmt_slice(&raw_stmt, line) {
                        Ok(act_stmt) => Ok(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword("\x00fc_stmt_dual".to_owned()),
                                        line,
                                    }),
                                    args: vec![
                                        Expr {
                                            kind: ExprKind::Str("both".to_owned()),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::DoBlock(vec![ovr_stmt]),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::DoBlock(vec![act_stmt]),
                                            line,
                                        },
                                    ],
                                    filehandle: None,
                                },
                                line,
                            }),
                            line,
                        }),
                        Err(act_err) => Ok(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword("\x00fc_stmt_dual".to_owned()),
                                        line,
                                    }),
                                    args: vec![
                                        Expr {
                                            kind: ExprKind::Str("act_err".to_owned()),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::DoBlock(vec![ovr_stmt]),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::Str(act_err),
                                            line,
                                        },
                                    ],
                                    filehandle: None,
                                },
                                line,
                            }),
                            line,
                        }),
                    }
                } else {
                    Ok(ovr_stmt)
                }
            }
            Err(ovr_err) => {
                self.pos = stmt_start;
                self.lexical_scalars = saved_scalars;
                self.lexical_arrays = saved_arrays;
                self.lexical_hashes = saved_hashes;
                let mut scan = stmt_start;
                let mut depth = 0usize;
                while scan < self.tokens.len() {
                    match self.tokens[scan].kind {
                        TokenKind::Eof => break,
                        TokenKind::Semi if depth == 0 => break,
                        TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket => depth += 1,
                        TokenKind::RBrace | TokenKind::RParen | TokenKind::RBracket => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        _ => {}
                    }
                    scan += 1;
                }
                if let Some(raw_stmt) = self.raw_slice_for_token_range(stmt_start, scan) {
                    if let Ok(act_stmt) = self.try_parse_active_fc_stmt_slice(&raw_stmt, line) {
                        self.pos = scan;
                        self.eat(&TokenKind::Semi);
                        return Ok(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword("\x00fc_stmt_dual".to_owned()),
                                        line,
                                    }),
                                    args: vec![
                                        Expr {
                                            kind: ExprKind::Str("ovr_err".to_owned()),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::Str(ovr_err),
                                            line,
                                        },
                                        Expr {
                                            kind: ExprKind::DoBlock(vec![act_stmt]),
                                            line,
                                        },
                                    ],
                                    filehandle: None,
                                },
                                line,
                            }),
                            line,
                        });
                    }
                }
                Err(ovr_err)
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn try_parse_active_fc_dual_slice(
        &self,
        raw_slice: &str,
        line: u32,
        prepend_lhs: Option<Expr>,
    ) -> Option<Expr> {
        if self.sub_parse_depth >= 8 {
            return None;
        }
        let mut lex = crate::lexer::Lexer::new_with_utf8(raw_slice, self.utf8_mode);
        lex.seed_known_subs(&self.declared_subs, &self.sub_protos, &self.current_package);
        let (mut tokens, data_section) = lex.tokenize_all().ok()?;
        let delta = line.saturating_sub(1);
        if delta > 0 {
            for t in &mut tokens {
                t.line = t.line.saturating_add(delta);
            }
        }
        let mut sub_p = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::clone(&self.declared_subs),
            sub_protos: Rc::clone(&self.sub_protos),
            lex_subs: Rc::clone(&self.lex_subs),
            current_package: self.current_package.clone(),
            current_file: self.current_file.clone(),
            expr_depth: self.expr_depth.saturating_add(1),
            stmt_depth: self.stmt_depth,
            block_depth: self.block_depth,
            sub_parse_depth: self.sub_parse_depth.saturating_add(1),
            declared_ref_nodes: Rc::clone(&self.declared_ref_nodes),
            brace_deref_depth: 0,
            tmp_counter: self.tmp_counter,
            feature_evalbytes: self.feature_evalbytes,
            feature_fc: true,
            feature_state: self.feature_state,
            feature_say: self.feature_say,
            feature_try: self.feature_try,
            feature_signatures: self.feature_signatures,
            feature_declared_refs: self.feature_declared_refs,
            feature_refaliasing: self.feature_refaliasing,
            feature_postderef_qq: self.feature_postderef_qq,
            feature_bitwise: self.feature_bitwise,
            feature_unicode_strings: self.feature_unicode_strings,
            no_warn_declared_refs: self.no_warn_declared_refs,
            no_warn_refaliasing: self.no_warn_refaliasing,
            no_warn_illegalproto: self.no_warn_illegalproto,
            no_warn_smartmatch: self.no_warn_smartmatch,
            warn_redefine_on: self.warn_redefine_on,
            no_warn_redefine: self.no_warn_redefine,
            warn_closure_on: self.warn_closure_on,
            in_locale: self.in_locale,
            re_default_charset: self.re_default_charset,
            re_debug_parse: self.re_debug_parse,
            utf8_mode: self.utf8_mode,
            anon_sub_depth: self.anon_sub_depth,
            has_line_file_directive: false,
            defined_formats: HashSet::new(),
            declared_packages: Rc::clone(&self.declared_packages),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: 0,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: self.lexical_scalars.clone(),
            lexical_hashes: self.lexical_hashes.clone(),
            lexical_arrays: self.lexical_arrays.clone(),
            has_non_pragma_import: false,
            in_eval: self.in_eval,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: self.begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let collect_tail_sub =
            |parser: &mut Self| -> Result<Vec<(BinOp, u8, u8, Expr)>, String> {
                let mut tail = Vec::new();
                while let Some((op, lbp, rbp)) = parser.peek_infix_op() {
                    if lbp < 47 || matches!(op, BinOp::Match | BinOp::NotMatch) {
                        break;
                    }
                    parser.bump();
                    let rhs = parser.parse_expr(52)?;
                    tail.push((op, lbp, rbp, rhs));
                }
                Ok(tail)
            };
        let collect_mid_sub =
            |parser: &mut Self| -> Result<Vec<(BinOp, u8, u8, Expr)>, String> {
                let mut mid = Vec::new();
                while let Some((op, lbp, rbp)) = parser.peek_infix_op() {
                    if !(33..47).contains(&lbp) {
                        break;
                    }
                    parser.bump();
                    let rhs = parser.parse_expr(rbp)?;
                    mid.push((op, lbp, rbp, rhs));
                }
                Ok(mid)
            };
        fn fold_sub(
            mut lhs: Expr,
            ops: &[(BinOp, u8, u8, Expr)],
            pos: &mut usize,
            min_bp: u8,
            line: u32,
        ) -> Expr {
            while *pos < ops.len() {
                let (op, lbp, rbp, ref rhs_atom) = ops[*pos];
                if lbp < min_bp {
                    break;
                }
                *pos += 1;
                let rhs = fold_sub(rhs_atom.clone(), ops, pos, rbp, line);
                lhs = Expr {
                    kind: ExprKind::Binary {
                        op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    line,
                };
            }
            lhs
        }
        fn has_proto_arity_error(
            e: &Expr,
            protos: &HashMap<String, String>,
            cur_pkg: &str,
        ) -> bool {
            match &e.kind {
                ExprKind::Call { callee, args, filehandle: None } => {
                    if let ExprKind::Bareword(name) = &callee.kind {
                        let proto = if name.contains("::") || cur_pkg == "main" {
                            protos.get(name)
                        } else {
                            protos
                                .get(&format!("{}::{}", cur_pkg, name))
                                .or_else(|| protos.get(name))
                        };
                        if let Some(p) = proto {
                            let req_prefix = p.split(';').next().unwrap_or("");
                            let mut min_req = 0usize;
                            let mut saw_slurpy = false;
                            let mut chars = req_prefix.chars().peekable();
                            while let Some(c) = chars.next() {
                                match c {
                                    '\\' => {
                                        if chars.peek() == Some(&'[') {
                                            while let Some(cc) = chars.next() {
                                                if cc == ']' {
                                                    break;
                                                }
                                            }
                                        } else {
                                            let _ = chars.next();
                                        }
                                        min_req += 1;
                                    }
                                    '$' | '*' | '&' | '+' => min_req += 1,
                                    '@' | '%' => {
                                        saw_slurpy = true;
                                        break;
                                    }
                                    '_' => {}
                                    _ => {}
                                }
                            }
                            if args.len() < min_req
                                || (p.is_empty() && !args.is_empty())
                                || (!saw_slurpy
                                    && !p.contains('@')
                                    && !p.contains('%')
                                    && args.len() > p.chars().filter(|c| matches!(c, '$' | '*' | '&' | '+' | '_')).count())
                            {
                                return true;
                            }
                        }
                    }
                    args.iter().any(|a| has_proto_arity_error(a, protos, cur_pkg))
                }
                ExprKind::Binary { lhs, rhs, .. } => {
                    has_proto_arity_error(lhs, protos, cur_pkg)
                        || has_proto_arity_error(rhs, protos, cur_pkg)
                }
                ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
                    has_proto_arity_error(operand, protos, cur_pkg)
                }
                ExprKind::Index { target, index, .. } => {
                    has_proto_arity_error(target, protos, cur_pkg)
                        || has_proto_arity_error(index, protos, cur_pkg)
                }
                ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
                    items.iter().any(|it| has_proto_arity_error(it, protos, cur_pkg))
                }
                ExprKind::Ternary { cond, then_expr, else_expr } => {
                    has_proto_arity_error(cond, protos, cur_pkg)
                        || has_proto_arity_error(then_expr, protos, cur_pkg)
                        || has_proto_arity_error(else_expr, protos, cur_pkg)
                }
                _ => false,
            }
        }
        let result = if let Some(lhs_rx) = prepend_lhs {
            let rhs0 = sub_p.parse_expr(52).ok()?;
            let init = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Div,
                    lhs: Box::new(lhs_rx),
                    rhs: Box::new(rhs0),
                },
                line,
            };
            let tight_tail = collect_tail_sub(&mut sub_p).ok()?;
            let mid_tail = collect_mid_sub(&mut sub_p).ok()?;
            if !sub_p.at(&TokenKind::Eof) || !sub_p.deferred_errors.is_empty() {
                return None;
            }
            let mut p_act = 0;
            let act_fc_arg = fold_sub(init, &tight_tail, &mut p_act, 0, line);
            let act_fc = Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("CORE::fc".to_owned()),
                        line,
                    }),
                    args: vec![act_fc_arg],
                    filehandle: None,
                },
                line,
            };
            let mut p_mid = 0;
            fold_sub(act_fc, &mid_tail, &mut p_mid, 0, line)
        } else {
            let atom0 = sub_p.parse_expr(52).ok()?;
            let tight_tail = collect_tail_sub(&mut sub_p).ok()?;
            let mid_tail = collect_mid_sub(&mut sub_p).ok()?;
            if !sub_p.at(&TokenKind::Eof) || !sub_p.deferred_errors.is_empty() {
                return None;
            }
            let mut p_act = 0;
            let act_fc_arg = fold_sub(atom0, &tight_tail, &mut p_act, 0, line);
            let act_fc = Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("CORE::fc".to_owned()),
                        line,
                    }),
                    args: vec![act_fc_arg],
                    filehandle: None,
                },
                line,
            };
            let mut p_mid = 0;
            fold_sub(act_fc, &mid_tail, &mut p_mid, 0, line)
        };
        if has_proto_arity_error(&result, &self.sub_protos, &self.current_package) {
            return None;
        }
        Some(result)
    }

    #[cold]
    #[inline(never)]
    fn try_parse_inline_expr(&self, raw: &str, line: u32) -> Option<Expr> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lex = crate::lexer::Lexer::new(trimmed);
        let (tokens, data_section) = lex.tokenize_all().ok()?;
        let mut sub_p = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::clone(&self.declared_subs),
            sub_protos: Rc::clone(&self.sub_protos),
            lex_subs: Rc::clone(&self.lex_subs),
            current_package: self.current_package.clone(),
            current_file: self.current_file.clone(),
            expr_depth: self.expr_depth,
            stmt_depth: self.stmt_depth,
            block_depth: self.block_depth,
            sub_parse_depth: self.sub_parse_depth,
            declared_ref_nodes: Rc::clone(&self.declared_ref_nodes),
            brace_deref_depth: 0,
            tmp_counter: self.tmp_counter,
            feature_evalbytes: self.feature_evalbytes,
            feature_fc: self.feature_fc,
            feature_state: self.feature_state,
            feature_say: self.feature_say,
            feature_try: self.feature_try,
            feature_signatures: self.feature_signatures,
            feature_declared_refs: self.feature_declared_refs,
            feature_refaliasing: self.feature_refaliasing,
            feature_postderef_qq: self.feature_postderef_qq,
            feature_bitwise: self.feature_bitwise,
            feature_unicode_strings: self.feature_unicode_strings,
            no_warn_declared_refs: self.no_warn_declared_refs,
            no_warn_refaliasing: self.no_warn_refaliasing,
            no_warn_illegalproto: self.no_warn_illegalproto,
            no_warn_smartmatch: self.no_warn_smartmatch,
            warn_redefine_on: self.warn_redefine_on,
            no_warn_redefine: self.no_warn_redefine,
            warn_closure_on: self.warn_closure_on,
            in_locale: self.in_locale,
            re_default_charset: self.re_default_charset,
            re_debug_parse: self.re_debug_parse,
            utf8_mode: self.utf8_mode,
            anon_sub_depth: self.anon_sub_depth,
            has_line_file_directive: false,
            defined_formats: HashSet::new(),
            declared_packages: Rc::clone(&self.declared_packages),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: 0,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: self.lexical_scalars.clone(),
            lexical_hashes: self.lexical_hashes.clone(),
            lexical_arrays: self.lexical_arrays.clone(),
            has_non_pragma_import: false,
            in_eval: self.in_eval,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: self.begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let mut expr = sub_p.parse_expr(0).ok()?;
        if !matches!(sub_p.peek().kind, TokenKind::Eof) {
            return None;
        }
        expr.line = line;
        Some(expr)
    }

    #[cold]
    #[inline(never)]
    fn parse_arrow_postderef(&mut self, mut lhs: Expr, line: u32) -> Result<Expr, String> {
        if let ExprKind::Bareword(w) = lhs.kind {
            lhs.kind = ExprKind::Str(w);
        }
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
                self.expect_token(&TokenKind::RBracket, "']'")?;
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
                let key = self.parse_hash_slice_key_expr()?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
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
            self.expect_token(&TokenKind::Star, "'*'")?;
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
                self.expect_token(&TokenKind::RBracket, "']'")?;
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
                let key = self.parse_hash_slice_key_expr()?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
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
            self.expect_token(&TokenKind::Star, "'*'")?;
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Hash,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        // Postfix code deref: `$r->&*` / `$r->&*(...)`
        if self.eat(&TokenKind::Amp) {
            self.expect_token(&TokenKind::Star, "'*'")?;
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
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Code,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        // Postfix glob deref: `$r->**` and glob slot `$r->*{SLOT}`
        let is_post_glob = if self.eat(&TokenKind::StarStar) {
            true
        } else if matches!(&self.peek().kind, TokenKind::VarGlob(s) if s == "*") {
            self.bump();
            true
        } else if self.at(&TokenKind::Star) && matches!(self.peek_at(1).kind, TokenKind::Star) {
            self.bump();
            self.bump();
            true
        } else {
            false
        };
        if is_post_glob {
            if let ExprKind::Str(s) = lhs.kind {
                if !s.is_empty() {
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name: s.replace('\'', "::"),
                        },
                        line,
                    });
                }
                return Ok(Expr {
                    kind: ExprKind::Deref {
                        sigil: VarSigil::Glob,
                        operand: Box::new(Expr {
                            kind: ExprKind::Str(s),
                            line,
                        }),
                    },
                    line,
                });
            }
            return Ok(Expr {
                kind: ExprKind::Deref {
                    sigil: VarSigil::Glob,
                    operand: Box::new(lhs),
                },
                line,
            });
        }
        if self.at(&TokenKind::Star) && matches!(self.peek_at(1).kind, TokenKind::LBrace) {
            self.bump();
            self.bump();
            let is_hash_slice = matches!(
                lhs.kind,
                ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                    | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. }
            );
            let key = if is_hash_slice {
                self.parse_hash_slice_key_expr()?
            } else {
                self.parse_hash_key_expr()?
            };
            self.expect_token(&TokenKind::RBrace, "'}'")?;
            let target = match lhs.kind {
                ExprKind::Str(s) if !s.is_empty() => Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name: s.replace('\'', "::"),
                    },
                    line,
                },
                ExprKind::Var { sigil: VarSigil::Glob, .. } => lhs,
                _ => Expr {
                    kind: ExprKind::Deref {
                        sigil: VarSigil::Glob,
                        operand: Box::new(lhs),
                    },
                    line,
                },
            };
            return Ok(Expr {
                kind: ExprKind::Index {
                    target: Box::new(target),
                    index: Box::new(key),
                    is_hash: true,
                    is_arrow: false,
                },
                line,
            });
        }
        if matches!(&self.peek().kind, TokenKind::ArrayLastIdx(s) if s == "\x00STAR") {
            self.bump();
            return Ok(Expr {
                kind: ExprKind::RefLastIdx(Box::new(lhs)),
                line,
            });
        }
        self.bump();
        self.bump();
        Ok(Expr {
            kind: ExprKind::Deref {
                sigil: VarSigil::Scalar,
                operand: Box::new(lhs),
            },
            line,
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_match_rhs_cold(
        &mut self,
        lhs: Expr,
        op: BinOp,
        r_bp: u8,
        line: u32,
    ) -> Result<Expr, String> {
        let negated = op == BinOp::NotMatch;
        match self.peek().kind.clone() {
            TokenKind::Regex(rt) => {
                let is_empty_rx = rt.pattern.is_empty() && rt.display_pattern.is_none();
                self.bump();
                if is_empty_rx {
                    match &self.peek().kind {
                        TokenKind::Ident(w)
                            if !matches!(
                                w.as_str(),
                                "if" | "unless"
                                    | "while"
                                    | "until"
                                    | "for"
                                    | "foreach"
                                    | "when"
                                    | "and"
                                    | "or"
                                    | "xor"
                                    | "eq"
                                    | "ne"
                                    | "lt"
                                    | "gt"
                                    | "le"
                                    | "ge"
                                    | "cmp"
                                    | "x"
                                    | "isa"
                            ) =>
                        {
                            return Err(format!(
                                "Bareword found where operator expected at {} line {}, near \"// {}\"\n",
                                self.current_file, line, w
                            ));
                        }
                        TokenKind::Int(_) | TokenKind::Float(_) | TokenKind::LParen => {
                            return Err(format!(
                                "syntax error at {} line {}, near \"//{}\"\n",
                                self.current_file, line, rt.flags
                            ));
                        }
                        _ => {}
                    }
                }
                let followed_by_rparen = self.at(&TokenKind::RParen);
                let lit = self.make_regex_lit(rt.pattern, rt.interpolate, rt.flags, line, followed_by_rparen, rt.display_pattern.as_deref())?;
                Ok(Expr {
                    kind: ExprKind::Match {
                        target: Some(Box::new(lhs)),
                        regex: Box::new(lit),
                        negated,
                    },
                    line,
                })
            }
            TokenKind::Subst(st) => {
                self.bump();
                if !st.flags.contains('r')
                    && !matches!(
                        lhs.kind,
                        ExprKind::Var { sigil: VarSigil::Scalar, .. }
                            | ExprKind::Index { .. }
                            | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                    )
                {
                    if let Some(err) = check_binding_lhs_modifiable(
                        &lhs,
                        "substitution (s///)",
                        &self.current_file,
                        line,
                        self.in_eval,
                        &self.lexical_arrays,
                        &self.lexical_hashes,
                    ) {
                        return Err(err);
                    }
                }
                let lit = self.make_subst_lit(
                    st.pattern,
                    st.pattern_interp,
                    st.replace,
                    st.replace_interp,
                    st.flags,
                    line,
                )?;
                Ok(Expr {
                    kind: ExprKind::Subst {
                        target: Some(Box::new(lhs)),
                        subst: Box::new(lit),
                        negated,
                    },
                    line,
                })
            }
            TokenKind::Translit(tt) => {
                self.bump();
                let is_count_only = !tt.flags.contains('d')
                    && !tt.flags.contains('s')
                    && (tt.replace.is_empty()
                        || (!tt.flags.contains('c') && tt.replace == tt.search));
                if !tt.flags.contains('r')
                    && !is_count_only
                    && !matches!(
                        lhs.kind,
                        ExprKind::Var { sigil: VarSigil::Scalar, .. }
                            | ExprKind::Index { .. }
                            | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                    )
                {
                    if let Some(err) = check_binding_lhs_modifiable(
                        &lhs,
                        "transliteration (tr///)",
                        &self.current_file,
                        line,
                        self.in_eval,
                        &self.lexical_arrays,
                        &self.lexical_hashes,
                    ) {
                        return Err(err);
                    }
                }
                Ok(Expr {
                    kind: ExprKind::Translit {
                        target: Some(Box::new(lhs)),
                        translit: Box::new(TranslitLit {
                            search: tt.search,
                            replace: tt.replace,
                            flags: tt.flags,
                        }),
                        negated,
                    },
                    line,
                })
            }
            _ => {
                let rhs_raw = self.parse_expr(r_bp)?;
                let rhs = if self.has_use_overload
                    && !matches!(
                        rhs_raw.kind,
                        ExprKind::Str(_)
                            | ExprKind::VStr(_)
                            | ExprKind::Int(_)
                            | ExprKind::Float(_)
                            | ExprKind::Qr(_)
                    )
                {
                    Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(
                                    "overload::_resolve_qr".to_owned(),
                                ),
                                line,
                            }),
                            args: vec![rhs_raw],
                            filehandle: None,
                        },
                        line,
                    }
                } else {
                    rhs_raw
                };
                Ok(Expr {
                    kind: ExprKind::Binary {
                        op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    line,
                })
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_arrow_postfix(&mut self, lhs: Expr, line: u32) -> Result<Expr, String> {
        // Autoquote bareword LHS before postfix derefs (e.g. `foo->@*`, `foo->@[0,1]`, `foo->@{foo}`)
        let is_postderef = matches!(
            &self.peek().kind,
            TokenKind::VarArray(s) | TokenKind::VarHash(s) | TokenKind::VarScalar(s) | TokenKind::VarGlob(s)
                if s == "*"
        ) || matches!(
            &self.peek().kind,
            TokenKind::At | TokenKind::Percent | TokenKind::Amp | TokenKind::StarStar
        ) || matches!(
            &self.peek().kind,
            TokenKind::ArrayLastIdx(s) if s == "\x00STAR"
        ) || (self.at(&TokenKind::Star)
            && matches!(self.peek_at(1).kind, TokenKind::Star | TokenKind::LBrace))
            || (self.at(&TokenKind::Dollar) && matches!(self.peek_at(1).kind, TokenKind::Star));
        if is_postderef {
            return self.parse_arrow_postderef(lhs, line);
        }
        // `$obj->${expr}(@args)` / `$obj->$$meth(@args)`
        if self.at(&TokenKind::Dollar)
            && matches!(self.peek_at(1).kind, TokenKind::LBrace | TokenKind::VarScalar(_) | TokenKind::Dollar)
        {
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
        // `$r->[idx]`
        if self.eat(&TokenKind::LBracket) {
            let idx = self.parse_expr(0)?;
            self.expect_token(&TokenKind::RBracket, "']'")?;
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
            if matches!(
                lhs.kind,
                ExprKind::Var { sigil: VarSigil::Hash, .. }
                    | ExprKind::Deref { sigil: VarSigil::Hash, .. }
            ) {
                return Err(format!("Can't use a hash as a reference at line {}.\n", line));
            }
            let key = self.parse_hash_key_expr()?;
            self.expect_token(&TokenKind::RBrace, "'}'")?;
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

    #[inline(never)]
    fn parse_hash_slice_key_expr(&mut self) -> Result<Expr, String> {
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
        if let TokenKind::FileTest(flag) = self.peek().kind {
            if self.peek_at(1).kind == TokenKind::RBrace {
                self.bump();
                return Ok(Expr {
                    kind: ExprKind::Str(format!("-{}", flag)),
                    line,
                });
            }
        }
        self.parse_expr(0)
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
        if let TokenKind::FileTest(flag) = self.peek().kind {
            if self.peek_at(1).kind == TokenKind::RBrace {
                self.bump();
                return Ok(Expr {
                    kind: ExprKind::Str(format!("-{}", flag)),
                    line,
                });
            }
        }
        let expr = self.parse_expr(0)?;
        if matches!(expr.kind, ExprKind::Binary { op: BinOp::Comma, .. }) {
            let mut items = flatten_comma(expr);
            let mut args = Vec::with_capacity(items.len() + 1);
            args.push(Expr {
                kind: ExprKind::Var {
                    sigil: VarSigil::Scalar,
                    name: ";".to_owned(),
                },
                line,
            });
            args.append(&mut items);
            return Ok(Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("join".to_owned()),
                        line,
                    }),
                    args,
                    filehandle: None,
                },
                line,
            });
        }
        Ok(expr)
    }

    fn parse_paren_args(&mut self) -> Result<Vec<Expr>, String> {
        self.expect_token(&TokenKind::LParen, "'('")?;
        if self.eat(&TokenKind::RParen) {
            return Ok(Vec::new());
        }
        let expr = self.parse_expr(0)?;
        self.expect_token(&TokenKind::RParen, "')'")?;
        Ok(flatten_comma_exprs(expr))
    }

    fn parse_prefix_expr(&mut self) -> Result<Expr, String> {
        let line = self.line();
        match self.peek().kind.clone() {
            TokenKind::Minus => {
                self.bump();
                if matches!(self.peek().kind, TokenKind::Ident(_)) {
                    return self.parse_prefix_minus_ident_cold(line);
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
            TokenKind::Plus
            | TokenKind::Bang
            | TokenKind::Tilde
            | TokenKind::TildeDot
            | TokenKind::Backslash
            | TokenKind::PlusPlus
            | TokenKind::MinusMinus
            | TokenKind::FileTest(_) => self.parse_prefix_cold(line),
            TokenKind::Ident(ref w)
                if w == "not" && self.peek_at(1).kind != TokenKind::FatArrow =>
            {
                self.parse_prefix_cold(line)
            }
            _ => self.parse_primary(),
        }
    }

    #[inline(never)]
    fn parse_prefix_cold(&mut self, line: u32) -> Result<Expr, String> {
        match self.peek().kind.clone() {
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
                let operand = if self.at(&TokenKind::LParen) {
                    self.parse_primary()?
                } else {
                    self.parse_expr(9)?
                };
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
            TokenKind::TildeDot => {
                self.bump();
                let operand = self.parse_expr(56)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::StrBitNot,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            TokenKind::Backslash => {
                self.bump();
                if self.at(&TokenKind::LParen) {
                    let saved = self.pos;
                    self.bump();
                    let items = if self.eat(&TokenKind::RParen) {
                        Vec::new()
                    } else {
                        let inner = self.parse_expr(0)?;
                        self.expect_token(&TokenKind::RParen, "')'")?;
                        flatten_comma(inner)
                    };
                    if !matches!(self.peek().kind, TokenKind::LBracket | TokenKind::LBrace | TokenKind::Arrow) {
                        return Ok(Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::Ref,
                                operand: Box::new(Expr {
                                    kind: ExprKind::List(items),
                                    line,
                                }),
                            },
                            line,
                        });
                    }
                    self.pos = saved;
                }
                let operand = self.parse_expr(56)?;
                if let ExprKind::Decl { kind, target, typed_pkg } = operand.kind {
                    if kind != DeclKind::State && typed_pkg.is_none() {
                        if let ExprKind::List(items) = target.kind {
                            let mapped: Vec<Expr> = items
                                .into_iter()
                                .map(|it| Expr {
                                    kind: ExprKind::Decl {
                                        kind,
                                        target: Box::new(it),
                                        typed_pkg: None,
                                    },
                                    line,
                                })
                                .collect();
                            return Ok(Expr {
                                kind: ExprKind::Unary {
                                    op: UnOp::Ref,
                                    operand: Box::new(Expr {
                                        kind: ExprKind::List(mapped),
                                        line,
                                    }),
                                },
                                line,
                            });
                        }
                    }
                    let rebuilt = Expr {
                        kind: ExprKind::Decl { kind, target, typed_pkg },
                        line: operand.line,
                    };
                    return Ok(Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::Ref,
                            operand: Box::new(rebuilt),
                        },
                        line,
                    });
                }
                if let ExprKind::List(items) = operand.kind {
                    if items.iter().any(|it| {
                        matches!(
                            &it.kind,
                            ExprKind::Decl { target, .. }
                                if matches!(
                                    target.kind,
                                    ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                )
                        )
                    }) {
                        let mapped: Vec<Expr> = items
                            .into_iter()
                            .map(|it| match it.kind {
                                ExprKind::Decl { kind, target, .. }
                                    if matches!(
                                        target.kind,
                                        ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
                                    ) =>
                                {
                                    build_single_declared_ref(kind, *target, 0, false, line)
                                }
                                ExprKind::List(mut sub) if sub.len() == 2 && matches!(sub[0].kind, ExprKind::Ternary { .. }) => {
                                    let val = sub.pop().unwrap();
                                    sub.push(Expr {
                                        kind: ExprKind::Unary {
                                            op: UnOp::Ref,
                                            operand: Box::new(val),
                                        },
                                        line,
                                    });
                                    Expr {
                                        kind: ExprKind::List(sub),
                                        line,
                                    }
                                }
                                _ => Expr {
                                    kind: ExprKind::Unary {
                                        op: UnOp::Ref,
                                        operand: Box::new(it),
                                    },
                                    line,
                                },
                            })
                            .collect();
                        return Ok(Expr {
                            kind: ExprKind::List(mapped),
                            line,
                        });
                    }
                    return Ok(Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::Ref,
                            operand: Box::new(Expr {
                                kind: ExprKind::List(items),
                                line,
                            }),
                        },
                        line,
                    });
                }
                let operand = match operand {
                    Expr {
                        kind: ExprKind::Deref { sigil: VarSigil::Code, operand: inner },
                        line: dline,
                    } if matches!(inner.kind, ExprKind::Str(_)) => {
                        let ExprKind::Str(s) = inner.kind else { unreachable!() };
                        Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Code,
                                name: s.replace('\'', "::"),
                            },
                            line: dline,
                        }
                    }
                    other => other,
                };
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
                if self.at(&TokenKind::FatArrow) {
                    return Ok(Expr {
                        kind: ExprKind::Str(format!("-{}", flag)),
                        line,
                    });
                }
                if self.at(&TokenKind::Minus) && matches!(self.peek_at(1).kind, TokenKind::Eof) {
                    return Err(format!(
                        "Warning: Use of \"-{}-\" without parentheses is ambiguous at {} line {}.\nsyntax error at {} line {}, at EOF\nExecution of {} aborted due to compilation errors.\n",
                        flag, self.current_file, line, self.current_file, line, self.current_file
                    ));
                }
                let mut stacked = vec![flag];
                while let TokenKind::FileTest(next_flag) = self.peek().kind {
                    if self.expr_depth + stacked.len() >= 200 {
                        return Err(self.expr_depth_overflow_err());
                    }
                    self.bump();
                    stacked.push(next_flag);
                }
                let operand = if self.at(&TokenKind::LParen)
                    && matches!(self.peek_at(1).kind, TokenKind::RParen)
                {
                    // `-f()` empty parens defaults to `$_` (or STDIN for `-t`)
                    self.bump();
                    self.bump();
                    if stacked.last() == Some(&'t') {
                        Expr {
                            kind: ExprKind::Bareword("STDIN".to_owned()),
                            line,
                        }
                    } else {
                        Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: "_".to_owned(),
                            },
                            line,
                        }
                    }
                } else if self.starts_term() {
                    self.parse_expr(45)?
                } else if stacked.last() == Some(&'t') {
                    Expr {
                        kind: ExprKind::Bareword("STDIN".to_owned()),
                        line,
                    }
                } else {
                    Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: "_".to_owned(),
                        },
                        line,
                    }
                };
                if stacked.len() == 1 {
                    Ok(Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::FileTest(stacked[0]),
                            operand: Box::new(operand),
                        },
                        line,
                    })
                } else {
                    // Stacked filetests `-a -b $x` evaluate right-to-left: `(-b $x) && (-a _)`
                    // using `_` so `$x` is evaluated once and the stat buffer is reused.
                    let mut flags_rev = stacked.into_iter().rev();
                    let first_flag = flags_rev.next().unwrap();
                    let mut acc = Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::FileTest(first_flag),
                            operand: Box::new(operand),
                        },
                        line,
                    };
                    for f in flags_rev {
                        let next_test = Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::FileTest(f),
                                operand: Box::new(Expr {
                                    kind: ExprKind::Bareword("_".to_owned()),
                                    line,
                                }),
                            },
                            line,
                        };
                        acc = Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::And,
                                lhs: Box::new(acc),
                                rhs: Box::new(next_test),
                            },
                            line,
                        };
                    }
                    Ok(acc)
                }
            }
            _ => unreachable!(),
        }
    }

    #[inline(never)]
    fn parse_primary_regex(&mut self, line: u32) -> Result<Expr, String> {
        match self.peek().kind.clone() {
            TokenKind::Regex(rt) => {
                let is_empty_rx = rt.pattern.is_empty() && rt.display_pattern.is_none();
                self.bump();
                if is_empty_rx {
                    match &self.peek().kind {
                        TokenKind::Ident(w)
                            if !matches!(
                                w.as_str(),
                                "if" | "unless"
                                    | "while"
                                    | "until"
                                    | "for"
                                    | "foreach"
                                    | "when"
                                    | "and"
                                    | "or"
                                    | "xor"
                                    | "eq"
                                    | "ne"
                                    | "lt"
                                    | "gt"
                                    | "le"
                                    | "ge"
                                    | "cmp"
                                    | "x"
                                    | "isa"
                            ) =>
                        {
                            return Err(format!(
                                "Bareword found where operator expected at {} line {}, near \"// {}\"\n",
                                self.current_file, line, w
                            ));
                        }
                        TokenKind::Int(_) | TokenKind::Float(_) | TokenKind::LParen => {
                            return Err(format!(
                                "syntax error at {} line {}, near \"//{}\"\n",
                                self.current_file, line, rt.flags
                            ));
                        }
                        _ => {}
                    }
                }
                let followed_by_rparen = self.at(&TokenKind::RParen);
                let lit = self.make_regex_lit(rt.pattern, rt.interpolate, rt.flags, line, followed_by_rparen, rt.display_pattern.as_deref())?;
                Ok(Expr {
                    kind: ExprKind::Match {
                        target: None,
                        regex: Box::new(lit),
                        negated: false,
                    },
                    line,
                })
            }
            TokenKind::Qr(rt) => {
                self.bump();
                let followed_by_rparen = self.at(&TokenKind::RParen);
                let lit = self.make_regex_lit(rt.pattern, rt.interpolate, rt.flags, line, followed_by_rparen, rt.display_pattern.as_deref())?;
                Ok(Expr {
                    kind: ExprKind::Qr(Box::new(lit)),
                    line,
                })
            }
            TokenKind::Subst(st) => {
                self.bump();
                let lit = self.make_subst_lit(
                    st.pattern,
                    st.pattern_interp,
                    st.replace,
                    st.replace_interp,
                    st.flags,
                    line,
                )?;
                Ok(Expr {
                    kind: ExprKind::Subst {
                        target: None,
                        subst: Box::new(lit),
                        negated: false,
                    },
                    line,
                })
            }
            TokenKind::Translit(tt) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Translit {
                        target: None,
                        translit: Box::new(TranslitLit {
                            search: tt.search,
                            replace: tt.replace,
                            flags: tt.flags,
                        }),
                        negated: false,
                    },
                    line,
                })
            }
            _ => unreachable!(),
        }
    }

    #[inline(never)]
    fn parse_primary_diamond_io(&mut self, inner: String, line: u32) -> Result<Expr, String> {
        self.bump();
        if inner == "\x00DOUBLE_DIAMOND" {
            return Ok(Expr {
                kind: ExprKind::Readline(Some(Box::new(Expr {
                    kind: ExprKind::Str("\x00DOUBLE_DIAMOND".to_owned()),
                    line,
                }))),
                line,
            });
        }
        let trimmed = inner.trim();
        if trimmed.is_empty() {
            Ok(Expr {
                kind: ExprKind::Readline(None),
                line,
            })
        } else if trimmed.starts_with('$')
            && trimmed.len() >= 2
            && trimmed[1..]
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
        {
            let fh = Parser::parse_expr_source(trimmed)?;
            Ok(Expr {
                kind: ExprKind::Readline(Some(Box::new(fh))),
                line,
            })
        } else if trimmed
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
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

    #[inline(never)]
    fn parse_primary_rare_cold(&mut self, line: u32) -> Result<Expr, String> {
        match self.peek().kind.clone() {
            TokenKind::Qw(words) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::Qw(words),
                    line,
                })
            }
            TokenKind::VarCode(mut name) => {
                self.bump();
                if ident_segment_too_long(&name, 251) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
                if !self.lex_subs.is_empty() && !name.contains("::") {
                    if let Some(entry) = self.lex_subs.get(&name) {
                        name = entry.fq_name.clone();
                    }
                }
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Code,
                        name,
                    },
                    line,
                })
            }
            TokenKind::VarGlob(mut name) => {
                self.bump();
                if ident_segment_too_long(&name, 252) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
                if self.current_package != "main"
                    && matches!(
                        name.as_str(),
                        "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT" | "INC" | "ENV"
                            | "SIG" | "_"
                    )
                {
                    name = format!("main::{}", name);
                }
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Glob,
                        name,
                    },
                    line,
                })
            }
            TokenKind::Star => {
                if let TokenKind::Ident(mut name) = self.peek_at(1).kind.clone() {
                    self.bump();
                    self.bump();
                    if self.current_package != "main"
                        && matches!(
                            name.as_str(),
                            "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT" | "INC" | "ENV"
                                | "SIG" | "_"
                        )
                    {
                        name = format!("main::{}", name);
                    }
                    Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name,
                        },
                        line,
                    })
                } else if matches!(self.peek_at(1).kind, TokenKind::LBrace)
                    && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(3).kind, TokenKind::RBrace)
                {
                    self.bump();
                    self.bump();
                    let mut name = match self.bump().kind {
                        TokenKind::Ident(n) => n,
                        _ => unreachable!(),
                    };
                    self.bump();
                    if self.current_package != "main"
                        && matches!(
                            name.as_str(),
                            "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT" | "INC" | "ENV"
                                | "SIG" | "_"
                        )
                    {
                        name = format!("main::{}", name);
                    }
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
                } else if let TokenKind::Int(n) = self.peek_at(1).kind {
                    self.bump();
                    self.bump();
                    Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name: n.to_string(),
                        },
                        line,
                    })
                } else if matches!(self.peek_at(1).kind, TokenKind::Star) {
                    self.bump();
                    self.bump();
                    Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Glob,
                            name: "*".to_owned(),
                        },
                        line,
                    })
                } else {
                    let tok = self.bump();
                    Err(format!("Unexpected token {:?} at line {}", tok.kind, tok.line))
                }
            }
            TokenKind::Dollar => {
                self.bump();
                if let TokenKind::Ident(name) = self.peek().kind.clone() {
                    self.bump();
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name,
                        },
                        line,
                    });
                }
                if self.at(&TokenKind::LBrace)
                    && ((matches!(self.peek_at(1).kind, TokenKind::BitXor)
                        && matches!(self.peek_at(2).kind, TokenKind::Ident(_)))
                        || (matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                            && matches!(
                                self.peek_at(2).kind,
                                TokenKind::LBracket | TokenKind::LBrace | TokenKind::RBrace
                            ))
                        || matches!(self.peek_at(2).kind, TokenKind::RBrace))
                {
                    if let Some(expr) = self.try_parse_dollar_braced_cold(line)? {
                        return Ok(expr);
                    }
                }
                let operand = self.parse_deref_operand()?;
                if self.at(&TokenKind::LBrace)
                    && matches!(operand.kind, ExprKind::Unary { op: UnOp::Ref, .. })
                {
                    self.bump();
                    let key = self.parse_hash_key_expr()?;
                    self.expect_token(&TokenKind::RBrace, "'}'")?;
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
                if let TokenKind::Ident(name) = self.peek().kind.clone() {
                    self.bump();
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Array,
                            name,
                        },
                        line,
                    });
                }
                if self.at(&TokenKind::LBrace)
                    && ((matches!(self.peek_at(1).kind, TokenKind::BitXor)
                        && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                        && matches!(self.peek_at(3).kind, TokenKind::RBrace))
                        || (matches!(self.peek_at(1).kind, TokenKind::Plus | TokenKind::Minus | TokenKind::Ident(_))
                            && matches!(self.peek_at(2).kind, TokenKind::RBrace)))
                {
                    return Ok(self.parse_sigil_braced_ident_cold(VarSigil::Array, line));
                }
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(2).kind, TokenKind::LBrace | TokenKind::LBracket)
                {
                    if let Some(expr) = self.try_parse_braced_slice_cold(false, line)? {
                        return Ok(expr);
                    }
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
                if self.eat(&TokenKind::Percent) {
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Hash,
                            name: "%".to_owned(),
                        },
                        line,
                    });
                }
                if let TokenKind::Ident(name) = self.peek().kind.clone() {
                    self.bump();
                    return Ok(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Hash,
                            name,
                        },
                        line,
                    });
                }
                if self.at(&TokenKind::LBrace)
                    && ((matches!(self.peek_at(1).kind, TokenKind::BitXor)
                        && matches!(self.peek_at(2).kind, TokenKind::Ident(_))
                        && matches!(self.peek_at(3).kind, TokenKind::RBrace))
                        || (matches!(self.peek_at(1).kind, TokenKind::Plus | TokenKind::Minus | TokenKind::Ident(_))
                            && matches!(self.peek_at(2).kind, TokenKind::RBrace)))
                {
                    return Ok(self.parse_sigil_braced_ident_cold(VarSigil::Hash, line));
                }
                if self.at(&TokenKind::LBrace)
                    && matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(2).kind, TokenKind::LBrace | TokenKind::LBracket)
                {
                    if let Some(expr) = self.try_parse_braced_slice_cold(true, line)? {
                        return Ok(expr);
                    }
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
            _ => unreachable!(),
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_prefix_minus_ident_cold(&mut self, line: u32) -> Result<Expr, String> {
        if let TokenKind::Ident(s) = self.peek().kind.clone() {
            if s.len() == 1
                && s.as_bytes()[0].is_ascii_alphabetic()
                && !self.declared_subs.contains(&s)
                && !self.declared_subs.contains(&format!("{}::{}", self.current_package, s))
                && !matches!(
                    self.peek_at(1).kind,
                    TokenKind::LParen | TokenKind::Arrow | TokenKind::FatArrow
                )
                && matches!(
                    self.peek_at(1).kind,
                    TokenKind::Int(_)
                        | TokenKind::Float(_)
                        | TokenKind::Str(_)
                        | TokenKind::VStr(_)
                        | TokenKind::VarScalar(_)
                        | TokenKind::VarArray(_)
                        | TokenKind::VarHash(_)
                )
            {
                let next_tok = match &self.peek_at(1).kind {
                    TokenKind::Int(n) => n.to_string(),
                    TokenKind::Float(f) => f.to_string(),
                    TokenKind::Str(st) | TokenKind::VStr(st) => format!("\"{}\"", st),
                    TokenKind::VarScalar(v) => format!("${}", v),
                    _ => String::new(),
                };
                return Err(self.err_at_near2("syntax error", line, &s, &next_tok));
            }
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

    #[cold]
    #[inline(never)]
    fn parse_word_readline_io(&mut self, line: u32) -> Result<Expr, String> {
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

    #[inline(never)]
    fn parse_word_kw_cold(&mut self, word: &str, line: u32) -> Result<Expr, String> {
        match word {
            "do" => {
                if self.at(&TokenKind::LBrace) {
                    let body = self.parse_block()?;
                    Ok(Expr {
                        kind: ExprKind::DoBlock(body),
                        line,
                    })
                } else {
                    self.check_do_removed_sub_syntax_cold(line)?;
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
                } else {
                    let raw_e = if self.at(&TokenKind::LParen) {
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
                    let e = if self.feature_signatures
                        || self.feature_declared_refs
                        || self.feature_refaliasing
                        || self.feature_try
                        || self.feature_postderef_qq
                        || self.feature_fc
                        || self.no_warn_illegalproto
                        || !self.lex_subs.is_empty()
                    {
                        self.wrap_eval_with_features(raw_e, line)
                    } else {
                        raw_e
                    };
                    Ok(Expr {
                        kind: ExprKind::EvalStr(Box::new(e)),
                        line,
                    })
                }
            }
            "CORE::not" => {
                let operand = if self.at(&TokenKind::LParen) {
                    let args = self.parse_paren_args()?;
                    if args.is_empty() {
                        Expr {
                            kind: ExprKind::List(Vec::new()),
                            line,
                        }
                    } else if args.len() == 1 {
                        args.into_iter().next().unwrap()
                    } else {
                        Expr {
                            kind: ExprKind::List(args),
                            line,
                        }
                    }
                } else if self.starts_term() {
                    self.parse_expr(45)?
                } else {
                    Expr {
                        kind: ExprKind::List(Vec::new()),
                        line,
                    }
                };
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Not,
                        operand: Box::new(operand),
                    },
                    line,
                })
            }
            "CORE::fc" => {
                let args = if self.at(&TokenKind::LParen) {
                    self.parse_paren_args()?
                } else if self.starts_term() {
                    vec![self.parse_expr(45)?]
                } else {
                    Vec::new()
                };
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("CORE::fc".to_owned()),
                            line,
                        }),
                        args,
                        filehandle: None,
                    },
                    line,
                })
            }
            "CORE::evalbytes" | "evalbytes" => {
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
            "CORE::require" => {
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
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("CORE::require".to_owned()),
                            line,
                        }),
                        args: vec![e],
                        filehandle: None,
                    },
                    line,
                })
            }
            "require" => {
                self.has_non_pragma_import = true;
                if let Some(ver_expr) = self.try_parse_require_version(line)? {
                    return Ok(ver_expr);
                }
                if let Some(bw_expr) = self.try_parse_require_bareword_cold(line) {
                    return Ok(bw_expr);
                }
                let e = if self.starts_term() {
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
            "last" | "next" | "redo" => {
                let label = if let TokenKind::Ident(ref s) = self.peek().kind {
                    if !matches!(s.as_str(), "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and" | "or" | "xor") {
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
                    kind: match word {
                        "last" => ExprKind::Last(label),
                        "next" => ExprKind::Next(label),
                        _ => ExprKind::Redo(label),
                    },
                    line,
                })
            }
            "continue" => Ok(Expr {
                kind: ExprKind::DoBlock(vec![Stmt {
                    kind: StmtKind::ContinueWhen,
                    line,
                }]),
                line,
            }),
            "break" => Ok(Expr {
                kind: ExprKind::DoBlock(vec![Stmt {
                    kind: StmtKind::Break,
                    line,
                }]),
                line,
            }),
            _ => unreachable!(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let line = self.line();
        if let Some(vcs_err) = self.check_vcs_conflict_marker() {
            return Err(vcs_err);
        }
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
            TokenKind::VStr(s) => {
                self.bump();
                Ok(Expr {
                    kind: ExprKind::VStr(s),
                    line,
                })
            }
            TokenKind::InterpStr(raw_parts) => {
                self.bump();
                if raw_parts.iter().any(|p| {
                    matches!(
                        p,
                        RawInterpPart::Utf8Mark | RawInterpPart::CustomCharName(_)
                    )
                }) {
                    self.build_interp_str_with_charnames_cold(raw_parts, line)
                } else {
                    let parts = self.convert_raw_interp(raw_parts, line)?;
                    Ok(Expr {
                        kind: ExprKind::InterpStr(parts),
                        line,
                    })
                }
            }
            TokenKind::Qx(raw_parts) => self.parse_primary_qx(raw_parts, line),
            TokenKind::Regex(_)
            | TokenKind::Qr(_)
            | TokenKind::Subst(_)
            | TokenKind::Translit(_) => self.parse_primary_regex(line),
            TokenKind::Diamond(inner) => self.parse_primary_diamond_io(inner, line),
            TokenKind::Lt => self.parse_primary_lt(line),
            TokenKind::VarScalar(name) => {
                self.bump();
                if ident_segment_too_long(&name, 251) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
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
                if ident_segment_too_long(&name, 251) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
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
                if ident_segment_too_long(&name, 251) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
                Ok(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name,
                    },
                    line,
                })
            }
            TokenKind::Amp => self.parse_primary_amp_cold(line),
            TokenKind::ArrayLastIdx(name) => self.parse_primary_array_last_idx_cold(name, line),
            TokenKind::Qw(_)
            | TokenKind::VarCode(_)
            | TokenKind::VarGlob(_)
            | TokenKind::Star
            | TokenKind::Dollar
            | TokenKind::At
            | TokenKind::Percent => self.parse_primary_rare_cold(line),
            // Grouped expr or list: `(a, b, c)` or `()`
            TokenKind::LParen => {
                self.bump();
                if self.eat(&TokenKind::RParen) {
                    return Ok(Expr {
                        kind: ExprKind::List(Vec::new()),
                        line,
                    });
                }
                let first = self.parse_expr(16)?;
                if self.eat(&TokenKind::RParen) {
                    let force_list = matches!(self.peek().kind, TokenKind::Ident(ref w) if w == "x")
                        || self.at(&TokenKind::LBracket)
                        || self.at(&TokenKind::Eq)
                        || (self.at(&TokenKind::RParen)
                            && matches!(self.peek_at(1).kind, TokenKind::Eq)
                            && matches!(first.kind, ExprKind::Var { sigil: VarSigil::Scalar, .. }))
                        || is_paren_pragma_guard(&first);
                    if !force_list {
                        return Ok(first);
                    }
                    return Ok(Expr {
                        kind: ExprKind::List(vec![first]),
                        line,
                    });
                }
                if self.at(&TokenKind::Comma) || self.at(&TokenKind::FatArrow) {
                    return self.parse_paren_list_iter(first, line);
                }
                let inner = self.parse_expr_rest(first, 0)?;
                self.expect_token(&TokenKind::RParen, "')'")?;
                let items = flatten_comma(inner);
                let force_list = matches!(self.peek().kind, TokenKind::Ident(ref w) if w == "x")
                    || self.at(&TokenKind::LBracket)
                    || self.at(&TokenKind::Eq)
                    || (items.len() == 1 && is_paren_pragma_guard(&items[0]));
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
                if self.at(&TokenKind::Eof) {
                    return Err(self.missing_right_bracket_eof_err());
                }
                let inner = self.parse_expr(0)?;
                self.expect_token(&TokenKind::RBracket, "']'")?;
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
                if self.at(&TokenKind::Eof) {
                    return Err(self.missing_right_bracket_eof_err());
                }
                let inner = self.parse_expr(0)?;
                if self.eat(&TokenKind::RBrace) {
                    Ok(Expr {
                        kind: ExprKind::HashRef(flatten_comma(inner)),
                        line,
                    })
                } else {
                    self.finish_hashref_primary_cold(inner, line)
                }
            }
            TokenKind::DotDotDot => {
                return Err(format!("syntax error at line {}, near \"...\"", line));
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
                if ident_segment_too_long(&word, 252) {
                    return Err(self.err_at_line("Identifier too long", line));
                }
                if word == "CORE::__SUB__" {
                    return Ok(Expr {
                        kind: ExprKind::Bareword("CORE::__SUB__".to_owned()),
                        line,
                    });
                }
                let word = if word == "CORE::evalbytes"
                    || word == "CORE::require"
                    || word == "CORE::fc"
                    || word == "CORE::say"
                    || word == "CORE::dump"
                    || word == "CORE::not"
                {
                    word
                } else if let Some(rest) = word.strip_prefix("CORE::") {
                    if rest.contains("::") {
                        word
                    } else {
                        rest.to_owned()
                    }
                } else {
                    word
                };
                self.parse_word_primary(word, line)
            }
            other => {
                if matches!(other, TokenKind::Eof) {
                    if self.in_eval {
                        Err(format!(
                            "syntax error at {} line {}, at EOF",
                            self.current_file, line
                        ))
                    } else {
                        Err(format!("Unexpected token Eof at line {}", line))
                    }
                } else {
                    Err(format!(
                        "syntax error at {} line {}, near unexpected token {:?}",
                        self.current_file, line, other
                    ))
                }
            }
        }
    }

    #[inline(never)]
    fn parse_deref_operand(&mut self) -> Result<Expr, String> {
        let line = self.line();
        self.expr_depth += 1;
        if self.expr_depth > 128 {
            self.expr_depth -= 1;
            return Err(format!("Dereference nested too deeply at line {}", line));
        }
        let res = (|| {
            if self.eat(&TokenKind::LBrace) {
                self.brace_deref_depth += 1;
                let inner_res = (|| {
                    if self.at(&TokenKind::DotDotDot)
                        && matches!(self.peek_at(1).kind, TokenKind::RBrace | TokenKind::Semi)
                    {
                        self.bump();
                        self.eat(&TokenKind::Semi);
                        self.expect_token(&TokenKind::RBrace, "'}'")?;
                        return Ok(Expr {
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
                        });
                    }
                    if let TokenKind::Ident(w) = &self.peek().kind {
                        if matches!(self.peek_at(1).kind, TokenKind::RBrace) && w.ends_with("::") {
                            let s = w.clone();
                            self.bump();
                            self.bump();
                            return Ok(Expr {
                                kind: ExprKind::Str(s),
                                line,
                            });
                        }
                    }
                    if matches!(self.peek().kind, TokenKind::DoubleColon)
                        && matches!(self.peek_at(1).kind, TokenKind::RBrace)
                    {
                        self.bump();
                        self.bump();
                        return Ok(Expr {
                            kind: ExprKind::Str("::".to_owned()),
                            line,
                        });
                    }
                    let mut has_semi = matches!(
                        &self.peek().kind,
                        TokenKind::Ident(w)
                            if matches!(
                                w.as_str(),
                                "if" | "unless" | "while" | "until" | "for" | "foreach" | "sub"
                            )
                    );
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
                        self.expect_token(&TokenKind::RBrace, "'}'")?;
                        Ok(Expr {
                            kind: ExprKind::DoBlock(stmts),
                            line,
                        })
                    } else {
                        let e = self.parse_expr(0)?;
                        self.expect_token(&TokenKind::RBrace, "'}'")?;
                        Ok(e)
                    }
                })();
                self.brace_deref_depth -= 1;
                return inner_res;
            } else {
                self.parse_primary()
            }
        })();
        self.expr_depth -= 1;
        res
    }


    #[inline(never)]
    fn parse_word_undef_cold(&mut self, line: u32) -> Result<Expr, String> {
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
                self.expect_token(&TokenKind::RParen, "')'")?;
                if matches!(e.kind, ExprKind::Binary { op: BinOp::Comma, .. }) {
                    let last_arg = flatten_comma(e.clone())
                        .last()
                        .map(expr_short_repr_cold)
                        .unwrap_or_default();
                    self.deferred_errors.push((
                        line,
                        format!(
                            "Too many arguments for undef operator at {} line {}, near \"{})\"",
                            self.current_file, line, last_arg
                        ),
                    ));
                    return Ok(Expr {
                        kind: ExprKind::Undef,
                        line,
                    });
                }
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
                | TokenKind::VarCode(_)
                | TokenKind::VarGlob(_)
                | TokenKind::Dollar
                | TokenKind::At
                | TokenKind::Percent
                | TokenKind::Amp
                | TokenKind::Star
        ) {
            let mut target = self.parse_primary()?;
            let mut chain_depth = 0usize;
            loop {
                if self.at(&TokenKind::LBracket) {
                    chain_depth += 1;
                    if self.expr_depth + chain_depth > 200 {
                        return Err(self.expr_depth_overflow_err());
                    }
                    self.bump();
                    let idx = self.parse_expr(0)?;
                    self.expect_token(&TokenKind::RBracket, "']'")?;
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
                    chain_depth += 1;
                    if self.expr_depth + chain_depth > 200 {
                        return Err(self.expr_depth_overflow_err());
                    }
                    self.bump();
                    let idx = self.parse_hash_key_expr()?;
                    self.expect_token(&TokenKind::RBrace, "'}'")?;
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
                        chain_depth += 1;
                        if self.expr_depth + chain_depth > 200 {
                            return Err(self.expr_depth_overflow_err());
                        }
                        self.bump();
                        let idx = self.parse_expr(0)?;
                        self.expect_token(&TokenKind::RBracket, "']'")?;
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
                        chain_depth += 1;
                        if self.expr_depth + chain_depth > 200 {
                            return Err(self.expr_depth_overflow_err());
                        }
                        self.bump();
                        let idx = self.parse_hash_key_expr()?;
                        self.expect_token(&TokenKind::RBrace, "'}'")?;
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
        } else if matches!(&self.peek().kind, TokenKind::Ident(w)
            if !matches!(
                w.as_str(),
                "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                    | "or" | "and" | "xor" | "eq" | "ne" | "lt" | "gt" | "le" | "ge" | "cmp" | "x" | "isa"
            ) && !matches!(self.peek_at(1).kind, TokenKind::FatArrow))
        {
            let target = self.parse_primary()?;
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

    fn parse_word_decl(&mut self, word: &str, line: u32) -> Result<Expr, String> {
        let kind = match word {
            "my" => DeclKind::My,
            "our" => DeclKind::Our,
            "local" => DeclKind::Local,
            _ => return self.parse_word_decl_cold(word, line),
        };
        #[inline]
        fn simple_decl_var(kind: DeclKind, tok: &TokenKind) -> Option<(VarSigil, &str)> {
            let (sigil, name) = match tok {
                TokenKind::VarScalar(n) => (VarSigil::Scalar, n.as_str()),
                TokenKind::VarArray(n) => (VarSigil::Array, n.as_str()),
                TokenKind::VarHash(n) => (VarSigil::Hash, n.as_str()),
                _ => return None,
            };
            if name.contains("::") {
                return None;
            }
            if kind == DeclKind::My
                && (name == "_"
                    || !name
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphabetic() || (c == '_' && name.len() > 1)))
            {
                return None;
            }
            Some((sigil, name))
        }
        if simple_decl_var(kind, &self.peek().kind).is_some()
            && !matches!(
                self.peek_at(1).kind,
                TokenKind::Colon
                    | TokenKind::ColonEq
                    | TokenKind::LBracket
                    | TokenKind::LBrace
                    | TokenKind::Arrow
            )
        {
            let (sigil, name) = match self.bump().kind {
                TokenKind::VarScalar(n) => (VarSigil::Scalar, n),
                TokenKind::VarArray(n) => (VarSigil::Array, n),
                TokenKind::VarHash(n) => (VarSigil::Hash, n),
                _ => unreachable!(),
            };
            if kind == DeclKind::My {
                match sigil {
                    VarSigil::Scalar => { self.lexical_scalars.insert(name.clone()); }
                    VarSigil::Array => { self.lexical_arrays.insert(name.clone()); }
                    VarSigil::Hash => { self.lexical_hashes.insert(name.clone()); }
                    _ => {}
                }
            }
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind,
                    target: Box::new(Expr {
                        kind: ExprKind::Var { sigil, name },
                        line,
                    }),
                    typed_pkg: None,
                },
                line,
            });
        }
        if self.at(&TokenKind::LParen) {
            let mut off = 1usize;
            let mut count = 0usize;
            let mut ok = false;
            loop {
                if simple_decl_var(kind, &self.peek_at(off).kind).is_some() {
                    count += 1;
                    off += 1;
                    if matches!(self.peek_at(off).kind, TokenKind::Comma) {
                        off += 1;
                        if matches!(self.peek_at(off).kind, TokenKind::RParen) {
                            ok = true;
                            break;
                        }
                        continue;
                    }
                    if matches!(self.peek_at(off).kind, TokenKind::RParen) {
                        ok = true;
                        break;
                    }
                    break;
                } else {
                    break;
                }
            }
            if ok
                && count > 0
                && !matches!(
                    self.peek_at(off + 1).kind,
                    TokenKind::Colon
                        | TokenKind::ColonEq
                        | TokenKind::LBracket
                        | TokenKind::LBrace
                        | TokenKind::Arrow
                )
            {
                self.bump(); // (
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let vline = self.line();
                    let (sigil, name) = match self.bump().kind {
                        TokenKind::VarScalar(n) => (VarSigil::Scalar, n),
                        TokenKind::VarArray(n) => (VarSigil::Array, n),
                        TokenKind::VarHash(n) => (VarSigil::Hash, n),
                        _ => unreachable!(),
                    };
                    if kind == DeclKind::My {
                        match sigil {
                            VarSigil::Scalar => { self.lexical_scalars.insert(name.clone()); }
                            VarSigil::Array => { self.lexical_arrays.insert(name.clone()); }
                            VarSigil::Hash => { self.lexical_hashes.insert(name.clone()); }
                            _ => {}
                        }
                    }
                    items.push(Expr {
                        kind: ExprKind::Var { sigil, name },
                        line: vline,
                    });
                    let _ = self.eat(&TokenKind::Comma);
                }
                self.bump(); // )
                return Ok(Expr {
                    kind: ExprKind::Decl {
                        kind,
                        target: Box::new(Expr {
                            kind: ExprKind::List(items),
                            line,
                        }),
                        typed_pkg: None,
                    },
                    line,
                });
            }
        }
        self.parse_word_decl_cold(word, line)
    }

    #[inline(never)]
    fn parse_word_decl_cold(&mut self, word: &str, line: u32) -> Result<Expr, String> {
        let kind = match word {
            "my" => DeclKind::My,
            "our" => DeclKind::Our,
            "state" => DeclKind::State,
            _ => DeclKind::Local,
        };
        if self.at(&TokenKind::Plus) && matches!(self.peek_at(1).kind, TokenKind::LParen) {
            self.bump();
        }
        // Typed lexical: `my Foo $obj`, `my Foo:: $obj`, `my __PACKAGE__ $obj`, `my Foo ($a, $b)`
        // Also whitespace after sigil: `my Foo $ obj`, `my Foo @ arr`, `my Foo % hash`,
        // `state Obj $foo`, `state Obj $ foo`, `state Obj @bar`, `state Obj %baz`, `state Obj (%foo)`.
        let mut typed_decl_cls: Option<String> = None;
        if matches!(kind, DeclKind::My | DeclKind::Our | DeclKind::State) {
            if let TokenKind::Ident(class_name) = self.peek().kind.clone() {
                let norm_cls = class_name.trim_end_matches("::").to_owned();
                let next_is_var = matches!(
                    self.peek_at(1).kind,
                    TokenKind::VarScalar(_)
                        | TokenKind::VarArray(_)
                        | TokenKind::VarHash(_)
                        | TokenKind::Backslash
                ) || (matches!(self.peek_at(1).kind, TokenKind::LParen)
                    && !(kind == DeclKind::State
                        && !self.declared_packages.contains(&norm_cls)))
                    || (matches!(
                    self.peek_at(1).kind,
                    TokenKind::Dollar | TokenKind::At | TokenKind::Percent
                ) && matches!(self.peek_at(2).kind, TokenKind::Ident(_)))
                    || (kind == DeclKind::State
                        && self.declared_packages.contains(&norm_cls)
                        && matches!(
                            self.peek_at(1).kind,
                            TokenKind::PlusPlus | TokenKind::MinusMinus
                        ));
                if next_is_var {
                    self.bump();
                    typed_decl_cls = Some(norm_cls.clone());
                    if !self.declared_packages.contains(&norm_cls) {
                        self.typed_my_classes.push((
                            class_name,
                            self.current_package.clone(),
                            line,
                            self.begin_count,
                        ));
                    }
                } else if kind != DeclKind::State
                    && matches!(
                        self.peek_at(1).kind,
                        TokenKind::Eq | TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
                    )
                {
                    if !self.declared_packages.contains(&norm_cls) {
                        return Err(format!(
                            "No such class {} at {} line {}, near \"{} {}\"\n",
                            class_name, self.current_file, line, word, class_name
                        ));
                    }
                }
            }
        }
        let mut ref_count = 0usize;
        while self.eat(&TokenKind::Backslash) {
            ref_count += 1;
            if self.expr_depth + ref_count > 200 {
                return Err(self.expr_depth_overflow_err());
            }
        }
        let state_bare_zero = kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && self.lookup_sub_proto("state") == Some("")
            && !matches!(
                self.peek().kind,
                TokenKind::VarScalar(_)
                    | TokenKind::VarArray(_)
                    | TokenKind::VarHash(_)
                    | TokenKind::Dollar
                    | TokenKind::At
                    | TokenKind::LParen
                    | TokenKind::LBrace
                    | TokenKind::LBracket
                    | TokenKind::Backslash
                    | TokenKind::Int(_)
                    | TokenKind::Float(_)
                    | TokenKind::Str(_)
                    | TokenKind::InterpStr(_)
                    | TokenKind::VStr(_)
                    | TokenKind::Qw(_)
                    | TokenKind::Bang
                    | TokenKind::Tilde
            )
            && !(matches!(self.peek().kind, TokenKind::Percent)
                && matches!(
                    self.peek_at(1).kind,
                    TokenKind::Ident(_) | TokenKind::LBrace | TokenKind::Dollar
                ))
            && !matches!(
                &self.peek().kind,
                TokenKind::Ident(w)
                    if !matches!(
                        w.as_str(),
                        "and" | "or" | "xor" | "if" | "unless" | "while" | "until" | "for"
                            | "foreach" | "when" | "eq" | "ne" | "lt" | "le" | "gt" | "ge"
                            | "cmp" | "x" | "isa"
                    )
            );
        let state_bare_optional_or_list = kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && self.is_declared_sub("state")
            && self
                .lookup_sub_proto("state")
                .is_none_or(|p| p.starts_with(';') || p == "@")
            && (matches!(
                self.peek().kind,
                TokenKind::Comma
                    | TokenKind::RParen
                    | TokenKind::RBracket
                    | TokenKind::RBrace
                    | TokenKind::Semi
                    | TokenKind::Eof
                    | TokenKind::FatArrow
                    | TokenKind::Colon
                    | TokenKind::Eq
                    | TokenKind::DotEq
                    | TokenKind::MatchOp
                    | TokenKind::NotMatch
            ) || matches!(
                &self.peek().kind,
                TokenKind::Ident(w)
                    if matches!(
                        w.as_str(),
                        "and" | "or" | "xor" | "if" | "unless" | "while" | "until" | "for"
                            | "foreach" | "when"
                    )
            ));
        if state_bare_zero || state_bare_optional_or_list {
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(Expr {
                        kind: ExprKind::List(Vec::new()),
                        line,
                    }),
                    typed_pkg: Some("\x00bare_state".into()),
                },
                line,
            });
        }
        if kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && self.is_declared_sub("state")
            && self.lookup_sub_proto("state") != Some("")
            && matches!(
                self.peek().kind,
                TokenKind::Plus | TokenKind::Minus | TokenKind::Bang | TokenKind::Tilde
            )
        {
            let pos_arg = self.parse_expr(45)?;
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(Expr {
                        kind: ExprKind::List(vec![pos_arg]),
                        line,
                    }),
                    typed_pkg: Some("\x00bare_state_args".into()),
                },
                line,
            });
        }
        if kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && matches!(
                &self.peek().kind,
                TokenKind::Regex(rx) if rx.pattern.is_empty() && rx.flags.is_empty()
            )
            && self.peek_at(1).kind == TokenKind::Eq
        {
            if self.is_declared_sub("state")
                && self
                    .lookup_sub_proto("state")
                    .is_some_and(is_unary_proto_str)
            {
                let rx_expr = self.parse_primary()?;
                return Ok(Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::State,
                        target: Box::new(Expr {
                            kind: ExprKind::List(vec![rx_expr]),
                            line,
                        }),
                        typed_pkg: Some("\x00bare_state_args".into()),
                    },
                    line,
                });
            }
            return Err(format!(
                "syntax error at {} line {}, near \"state //\"\n",
                self.current_file, line
            ));
        }
        // Overridden `state \++$x`, `state \--$x`, `state \-$x`, `state Foo \++$x`, etc.
        if kind == DeclKind::State
            && ref_count > 0
            && matches!(
                self.peek().kind,
                TokenKind::PlusPlus
                    | TokenKind::MinusMinus
                    | TokenKind::Plus
                    | TokenKind::Minus
                    | TokenKind::Bang
                    | TokenKind::Tilde
            )
        {
            let opnd = self.parse_expr(56)?;
            let mut ref_expr = opnd;
            for _ in 0..ref_count {
                ref_expr = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(ref_expr),
                    },
                    line,
                };
            }
            let err_msg = if !self.feature_declared_refs && typed_decl_cls.is_none() {
                format!(
                    "The experimental declared_refs feature is not enabled at {} line {}.\n",
                    self.current_file, line
                )
            } else {
                format!(
                    "Can't declare unary operator in \"state\" at {} line {}.\n",
                    self.current_file, line
                )
            };
            let sentinel = if let Some(cls) = typed_decl_cls {
                format!("\x00state_bad_ref:{cls}\x00{err_msg}")
            } else {
                format!("\x00state_bad_var:{err_msg}")
            };
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(ref_expr),
                    typed_pkg: Some(sentinel.into_boxed_str()),
                },
                line,
            });
        }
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
                self.expect_token(&TokenKind::RParen, "')'")?;
                Expr {
                    kind: ExprKind::List(flatten_comma(inner)),
                    line,
                }
            }
        } else if kind == DeclKind::State && ref_count == 0 && self.at(&TokenKind::LBrace) {
            let blk = if let Some((block_expr, hash_expr)) = self.try_parse_indirect_block_expr(line) {
                hash_expr.unwrap_or(block_expr)
            } else {
                self.parse_primary()?
            };
            if matches!(blk.kind, ExprKind::DoBlock(_)) {
                typed_decl_cls = Some("\x00indirect_block".to_owned());
            }
            blk
        } else if kind == DeclKind::State
            && ref_count == 0
            && matches!(self.peek().kind, TokenKind::PlusPlus | TokenKind::MinusMinus)
        {
            let pre_op = if matches!(self.bump().kind, TokenKind::PlusPlus) {
                UnOp::PreInc
            } else {
                UnOp::PreDec
            };
            let inner = self.parse_expr(56)?;
            Expr {
                kind: ExprKind::Unary {
                    op: pre_op,
                    operand: Box::new(inner),
                },
                line,
            }
        } else if kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && matches!(
                &self.peek().kind,
                TokenKind::Ident(w)
                    if !matches!(
                        w.as_str(),
                        "undef"
                            | "sub"
                            | "do"
                            | "eval"
                            | "__LINE__"
                            | "__PACKAGE__"
                            | "__FILE__"
                            | "__SUB__"
                            | "not"
                    )
            )
            && !matches!(self.peek_at(1).kind, TokenKind::LParen | TokenKind::Arrow)
            && !matches!(
                &self.peek().kind,
                TokenKind::Ident(w)
                    if self.is_declared_sub(w)
                        && !self.declared_packages.contains(w.trim_end_matches("::"))
                        && !matches!(self.peek_at(1).kind, TokenKind::FatArrow)
            )
            && !matches!(
                &self.peek().kind,
                TokenKind::Ident(w)
                    if (is_bare_zero_arg_builtin(w)
                        || is_unparen_list_op(w)
                        || is_builtin_list_head(w))
                        && !matches!(
                            self.peek_at(1).kind,
                            TokenKind::FatArrow
                                | TokenKind::Comma
                                | TokenKind::Semi
                                | TokenKind::RParen
                                | TokenKind::RBracket
                                | TokenKind::RBrace
                                | TokenKind::Eof
                                | TokenKind::Plus
                                | TokenKind::Minus
                                | TokenKind::Star
                                | TokenKind::Slash
                                | TokenKind::Percent
                                | TokenKind::Dot
                                | TokenKind::Eq
                                | TokenKind::EqEq
                                | TokenKind::BangEq
                                | TokenKind::Lt
                                | TokenKind::Gt
                                | TokenKind::Le
                                | TokenKind::Ge
                                | TokenKind::MatchOp
                                | TokenKind::NotMatch
                                | TokenKind::AndAnd
                                | TokenKind::OrOr
                                | TokenKind::SlashSlash
                                | TokenKind::Question
                                | TokenKind::Colon
                        )
            )
        {
            if let TokenKind::Ident(bname) = self.bump().kind {
                let norm = bname.trim_end_matches("::");
                let tagged = if matches!(self.peek().kind, TokenKind::FatArrow) {
                    format!("\x00autoq:{bname}")
                } else if self.declared_packages.contains(norm) {
                    format!("\x00pkg:{norm}")
                } else {
                    bname
                };
                Expr {
                    kind: ExprKind::Bareword(tagged),
                    line,
                }
            } else {
                unreachable!()
            }
        } else if kind == DeclKind::State
            && ref_count == 0
            && typed_decl_cls.is_none()
            && matches!(&self.peek().kind, TokenKind::Ident(w) if w == "not")
        {
            self.bump();
            let operand = if self.at(&TokenKind::LParen) {
                self.parse_primary()?
            } else {
                self.parse_expr(9)?
            };
            Expr {
                kind: ExprKind::Unary {
                    op: UnOp::Not,
                    operand: Box::new(operand),
                },
                line,
            }
        } else {
            let mut prim = self.parse_primary()?;
            if kind == DeclKind::State
                && matches!(prim.kind, ExprKind::AnonSub { .. })
                && self.at(&TokenKind::Arrow)
            {
                prim = self.parse_expr_rest(prim, 60)?;
            }
            prim
        };
        // After `state {$o}` or `state { ... }`, the lexer resets to term-expecting mode after `}`,
        // so `//=` lexes as an empty `TokenKind::Regex` followed by `=`; Perl 5.34 rejects it with
        // a compile-time syntax error in all modes.
        if kind == DeclKind::State
            && matches!(target.kind, ExprKind::HashRef(_) | ExprKind::DoBlock(_))
            && matches!(&self.peek().kind, TokenKind::Regex(rt) if rt.pattern.is_empty() && rt.flags.is_empty())
            && matches!(self.peek_at(1).kind, TokenKind::Eq)
        {
            return Err(format!(
                "syntax error at {} line {}, near \"//=\"\n",
                self.current_file, line
            ));
        }
        // Indirect-object `state` with trailing arguments under overridden `feature::import`
        // (e.g. `state $o "hi", "yo"`, `state Obj "hi", "yo"`, `state {$o} "hi", "yo"`,
        // `state { my $t = $o; $t } "hi", "yo"`, and `state Obj + 1` / `state Obj - 1`).
        if kind == DeclKind::State
            && ref_count == 0
            && (typed_decl_cls.is_none()
                || typed_decl_cls.as_deref() == Some("\x00indirect_block"))
            && (matches!(
                target.kind,
                ExprKind::Var { sigil: VarSigil::Scalar, .. }
                    | ExprKind::Bareword(_)
                    | ExprKind::DoBlock(_)
            ) || matches!(&target.kind, ExprKind::HashRef(items) if items.len() == 1))
        {
            let is_decl_pkg = matches!(&target.kind, ExprKind::Bareword(s) if s.starts_with("\x00pkg:"));
            if is_decl_pkg {
                let cls_name = match &target.kind {
                    ExprKind::Bareword(raw) => raw[5..].to_owned(),
                    _ => unreachable!(),
                };
                // Declared-package `state Obj <op> rhs` in Perl 5.34 XTERM mode:
                // `* rhs` -> typeglob `*main::<rhs>` / `*$v`, `% rhs` -> hash `%<rhs>` / `%$v`,
                // `/`, `**`, `x`, `&`, `&.`, `<<`, `<`, `<=`, `<=>`, `//` -> compile-time syntax error.
                if matches!(
                    self.peek().kind,
                    TokenKind::Slash
                        | TokenKind::StarStar
                        | TokenKind::Amp
                        | TokenKind::AmpDot
                        | TokenKind::Shl
                        | TokenKind::Lt
                        | TokenKind::Le
                        | TokenKind::Spaceship
                        | TokenKind::SlashSlash
                        | TokenKind::Regex(_)
                ) || matches!(&self.peek().kind, TokenKind::Ident(w) if w == "x")
                {
                    return Err(format!(
                        "syntax error at {} line {}, near \"state {}\"\n",
                        self.current_file, line, cls_name
                    ));
                }
                if matches!(self.peek().kind, TokenKind::Star | TokenKind::Percent) {
                    let is_star = matches!(self.bump().kind, TokenKind::Star);
                    let sigil = if is_star { VarSigil::Glob } else { VarSigil::Hash };
                    let term = match self.peek().kind.clone() {
                        TokenKind::Int(n) => {
                            self.bump();
                            Expr {
                                kind: ExprKind::Var {
                                    sigil,
                                    name: n.to_string(),
                                },
                                line,
                            }
                        }
                        TokenKind::Ident(s) => {
                            self.bump();
                            Expr {
                                kind: ExprKind::Var { sigil, name: s },
                                line,
                            }
                        }
                        _ => {
                            let inner = self.parse_primary()?;
                            Expr {
                                kind: ExprKind::Deref {
                                    sigil,
                                    operand: Box::new(inner),
                                },
                                line,
                            }
                        }
                    };
                    let first_arg = self.parse_expr_rest(term, 11)?;
                    let mut extra_args = vec![first_arg];
                    if self.eat(&TokenKind::Comma) && self.starts_list_arg() {
                        extra_args.extend(flatten_comma(self.parse_expr(11)?));
                    }
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(
                                    "\x00indirect_state_pkg_args".to_owned(),
                                ),
                                line,
                            }),
                            args: extra_args,
                            filehandle: Some(Box::new(Expr {
                                kind: ExprKind::Str(cls_name),
                                line,
                            })),
                        },
                        line,
                    });
                }
            }
            let has_indirect_args = self.peek_at_starts_print_arg(0)
                || (is_decl_pkg
                    && matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus)
                    && self.peek_at_starts_print_arg(1));
            if has_indirect_args {
                let extra_args = flatten_comma(self.parse_expr(11)?);
                let (marker, inv_expr) = match target.kind {
                    ExprKind::Bareword(raw) if raw.starts_with("\x00pkg:") => (
                        "\x00indirect_state_pkg_args",
                        Expr {
                            kind: ExprKind::Str(raw[5..].to_owned()),
                            line,
                        },
                    ),
                    ExprKind::HashRef(mut items) if items.len() == 1 => {
                        ("\x00indirect_state_args", items.pop().unwrap())
                    }
                    other => (
                        "\x00indirect_state_args",
                        Expr { kind: other, line },
                    ),
                };
                return Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword(marker.to_owned()),
                            line,
                        }),
                        args: extra_args,
                        filehandle: Some(Box::new(inv_expr)),
                    },
                    line,
                });
            }
        }
        // Overridden `state \$x++`, `state \$x--`, `state \$x ** 2`, `state \$a[1]`,
        // `state \($x + 1)`, `state (\$x++, \$y--)`, `state Foo \$x++`, etc. must evaluate the
        // full `\` operand when `feature::import` is overridden and error when `state` is active.
        if kind == DeclKind::State
            && (ref_count > 0
                || matches!(&target.kind, ExprKind::List(items) if items.iter().any(|it| {
                    matches!(it.kind, ExprKind::Unary { op: UnOp::Ref, .. })
                })))
        {
            fn is_valid_declref_target(e: &Expr) -> bool {
                match &e.kind {
                    ExprKind::Var { .. } => true,
                    ExprKind::Unary { op: UnOp::Ref, operand } => {
                        is_valid_declref_target(operand)
                    }
                    ExprKind::List(items) => items.iter().all(|it| {
                        matches!(it.kind, ExprKind::Undef) || is_valid_declref_target(it)
                    }),
                    _ => false,
                }
            }
            let has_tight_ref_tail = ref_count > 0
                && matches!(
                    self.peek().kind,
                    TokenKind::PlusPlus
                        | TokenKind::MinusMinus
                        | TokenKind::StarStar
                        | TokenKind::Arrow
                        | TokenKind::LBracket
                        | TokenKind::LBrace
                );
            if has_tight_ref_tail || !is_valid_declref_target(&target) {
                let is_pow = self.at(&TokenKind::StarStar);
                let is_postinc = self.at(&TokenKind::PlusPlus);
                let is_postdec = self.at(&TokenKind::MinusMinus);
                let full_opnd = if has_tight_ref_tail {
                    self.parse_expr_rest(target, 56)?
                } else {
                    target
                };
                let mut ref_expr = full_opnd;
                for _ in 0..ref_count {
                    ref_expr = Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::Ref,
                            operand: Box::new(ref_expr),
                        },
                        line,
                    };
                }
                let err_msg = if !self.feature_declared_refs && typed_decl_cls.is_none() {
                    format!(
                        "The experimental declared_refs feature is not enabled at {} line {}.\n",
                        self.current_file, line
                    )
                } else if is_pow {
                    format!(
                        "Can't declare exponentiation (**) in \"state\" at {} line {}.\n",
                        self.current_file, line
                    )
                } else if is_postinc {
                    format!(
                        "Can't declare postincrement (++) in \"state\" at {} line {}.\n",
                        self.current_file, line
                    )
                } else if is_postdec {
                    format!(
                        "Can't declare postdecrement (--) in \"state\" at {} line {}.\n",
                        self.current_file, line
                    )
                } else {
                    format!(
                        "Can't declare reference expression in \"state\" at {} line {}.\n",
                        self.current_file, line
                    )
                };
                let sentinel = if let Some(cls) = typed_decl_cls {
                    format!("\x00state_bad_ref:{cls}\x00{err_msg}")
                } else {
                    format!("\x00state_bad_var:{err_msg}")
                };
                return Ok(Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::State,
                        target: Box::new(ref_expr),
                        typed_pkg: Some(sentinel.into_boxed_str()),
                    },
                    line,
                });
            }
        }
        // Check `declared_refs` (`my \$x`, `my (\$x)`, `my \($x, $y)`, `my \\$i`)
        let list_has_ref = match &target.kind {
            ExprKind::Unary { op: UnOp::Ref, .. } => true,
            ExprKind::List(items) => items
                .iter()
                .any(|it| matches!(it.kind, ExprKind::Unary { op: UnOp::Ref, .. })),
            _ => false,
        };
        let is_decl_ref = ref_count > 0 || list_has_ref;
        let defer_state_no_declrefs = kind == DeclKind::State
            && is_decl_ref
            && !self.feature_declared_refs
            && typed_decl_cls.is_none();
        let defer_state_declref_dual = kind == DeclKind::State
            && is_decl_ref
            && (self.feature_declared_refs || typed_decl_cls.is_some());
        let mut defer_state_bad_var_err: Option<String> = None;
        // Validate package-qualified variable names in `my`/`our`/`state`
        if matches!(kind, DeclKind::My | DeclKind::Our | DeclKind::State)
            && !defer_state_no_declrefs
        {
            if let Err(err_msg) =
                validate_decl_var_names(kind, &target, &self.current_file, line, self.in_eval)
            {
                if kind == DeclKind::State
                    && typed_decl_cls.is_none()
                    && self.is_declared_sub("state")
                {
                    defer_state_bad_var_err = Some(err_msg);
                } else {
                    return Err(err_msg);
                }
            }
        }
        if matches!(kind, DeclKind::My | DeclKind::State)
            && !defer_state_no_declrefs
            && defer_state_bad_var_err.is_none()
        {
            record_lexical_scalars(&target, &mut self.lexical_scalars);
            record_lexical_hashes(&target, &mut self.lexical_hashes);
            record_lexical_arrays(&target, &mut self.lexical_arrays);
        }
        if is_decl_ref && !defer_state_no_declrefs {
            if !self.feature_declared_refs && typed_decl_cls.is_none() {
                return Err(self.err_at_line("The experimental declared_refs feature is not enabled", line));
            }
            if !self.no_warn_declared_refs && !defer_state_declref_dual {
                self.push_experimental_warning("Declaring references is experimental", line);
            }
            if ref_count > 0 && self.at(&TokenKind::StarStar) {
                return Err(self.err_at_line_parts("Can't declare exponentiation (**) in \"", word, "\"", line));
            }
        }
        if let Some(ref cls) = typed_decl_cls {
            match &target.kind {
                ExprKind::Var { sigil: VarSigil::Scalar, name } => {
                    self.typed_var_types.insert(name.clone(), (cls.clone(), self.begin_count));
                }
                ExprKind::List(items) => {
                    for it in items {
                        if let ExprKind::Var { sigil: VarSigil::Scalar, name } = &it.kind {
                            self.typed_var_types.insert(name.clone(), (cls.clone(), self.begin_count));
                        }
                    }
                }
                _ => {}
            }
        }
        // Parse and validate optional variable attributes like `my $x :shared` / `my $y :Attr(foo)`.
        // Do not swallow a ternary `:` (e.g. `1 ? state \$x : "no"` or `1 ? state $_ : "no"`).
        let can_have_var_attrs = !defer_state_no_declrefs
            && !defer_state_declref_dual
            && defer_state_bad_var_err.is_none()
            && (kind != DeclKind::State
                || matches!(target.kind, ExprKind::Var { .. } | ExprKind::List(_)))
            && (self.at(&TokenKind::ColonEq)
                || (self.at(&TokenKind::Colon)
                    && matches!(self.peek_at(1).kind, TokenKind::Ident(_) | TokenKind::Colon)));
        let var_attrs = if can_have_var_attrs {
            let mut _dummy_proto = None;
            let (_, attrs) = self.parse_attrs(&mut _dummy_proto, false, None, false)?;
            attrs
        } else {
            Vec::new()
        };
        // Handle subscripting right after `local $h{k}`, `local $a[0]`, `local @a[1,2]`, or `local %a[1,2]`
        let mut t = target;
        let mut chain_depth = 0usize;
        loop {
            if self.at(&TokenKind::LBracket) {
                chain_depth += 1;
                if self.expr_depth + chain_depth > 200 {
                    return Err(self.expr_depth_overflow_err());
                }
                self.bump();
                let idx = self.parse_expr(0)?;
                self.expect_token(&TokenKind::RBracket, "']'")?;
                let is_kv = matches!(
                    t.kind,
                    ExprKind::Var { sigil: VarSigil::Hash, .. }
                        | ExprKind::Deref { sigil: VarSigil::Hash, .. }
                );
                let is_slice = is_kv
                    || matches!(
                        t.kind,
                        ExprKind::Var { sigil: VarSigil::Array, .. }
                            | ExprKind::Deref { sigil: VarSigil::Array, .. }
                    );
                t = if is_slice {
                    Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(t),
                            indices: Box::new(idx),
                            is_hash: false,
                            is_kv,
                        },
                        line,
                    }
                } else {
                    Expr {
                        kind: ExprKind::Index {
                            target: Box::new(t),
                            index: Box::new(idx),
                            is_hash: false,
                            is_arrow: false,
                        },
                        line,
                    }
                };
            } else if self.at(&TokenKind::LBrace) {
                chain_depth += 1;
                if self.expr_depth + chain_depth > 200 {
                    return Err(self.expr_depth_overflow_err());
                }
                self.bump();
                let is_slice = matches!(
                    t.kind,
                    ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Array, .. }
                        | ExprKind::Deref { sigil: VarSigil::Hash | VarSigil::Array, .. }
                );
                let key = if is_slice {
                    self.parse_hash_slice_key_expr()?
                } else {
                    self.parse_hash_key_expr()?
                };
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                let is_kv = matches!(
                    t.kind,
                    ExprKind::Var { sigil: VarSigil::Hash, .. }
                        | ExprKind::Deref { sigil: VarSigil::Hash, .. }
                );
                t = if is_slice {
                    Expr {
                        kind: ExprKind::Slice {
                            target: Box::new(t),
                            indices: Box::new(key),
                            is_hash: true,
                            is_kv,
                        },
                        line,
                    }
                } else {
                    Expr {
                        kind: ExprKind::Index {
                            target: Box::new(t),
                            index: Box::new(key),
                            is_hash: true,
                            is_arrow: false,
                        },
                        line,
                    }
                };
            } else if self.at(&TokenKind::Arrow)
                && matches!(self.peek_at(1).kind, TokenKind::LBracket | TokenKind::LBrace)
            {
                chain_depth += 1;
                if self.expr_depth + chain_depth > 200 {
                    return Err(self.expr_depth_overflow_err());
                }
                self.bump();
                if self.at(&TokenKind::LBracket) {
                    self.bump();
                    let idx = self.parse_expr(0)?;
                    self.expect_token(&TokenKind::RBracket, "']'")?;
                    if matches!(kind, DeclKind::My | DeclKind::Our | DeclKind::State)
                        && matches!(t.kind, ExprKind::Var { sigil: VarSigil::Hash, .. })
                    {
                        return Ok(build_decl_invalid_arrow_deref_cold(
                            kind,
                            t,
                            "Can't use an undefined value as an ARRAY reference",
                            line,
                        ));
                    }
                    t = Expr {
                        kind: ExprKind::Index {
                            target: Box::new(t),
                            index: Box::new(idx),
                            is_hash: false,
                            is_arrow: true,
                        },
                        line,
                    };
                } else {
                    self.bump();
                    let key = self.parse_hash_key_expr()?;
                    self.expect_token(&TokenKind::RBrace, "'}'")?;
                    if matches!(kind, DeclKind::My | DeclKind::Our | DeclKind::State)
                        && matches!(t.kind, ExprKind::Var { sigil: VarSigil::Array, .. })
                    {
                        return Ok(build_decl_invalid_arrow_deref_cold(
                            kind,
                            t,
                            "Can't use an undefined value as a HASH reference",
                            line,
                        ));
                    }
                    t = Expr {
                        kind: ExprKind::Index {
                            target: Box::new(t),
                            index: Box::new(key),
                            is_hash: true,
                            is_arrow: true,
                        },
                        line,
                    };
                }
            } else {
                break;
            }
        }
        if !var_attrs.is_empty() && matches!(kind, DeclKind::My | DeclKind::Our | DeclKind::State) {
            if kind == DeclKind::My && !is_decl_ref && self.at(&TokenKind::Eq) && self.expr_depth <= 1 {
                self.pending_begin_stmts.push(Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Decl {
                            kind,
                            target: Box::new(t.clone()),
                            typed_pkg: None,
                        },
                        line,
                    }),
                    line,
                });
                self.queue_var_attr_calls_into(
                    &t,
                    &var_attrs,
                    typed_decl_cls.as_deref(),
                    kind,
                    line,
                    true,
                );
                return Ok(t);
            }
            self.queue_var_attr_calls(
                &t,
                &var_attrs,
                typed_decl_cls.as_deref(),
                kind,
                line,
            );
        }
        if defer_state_no_declrefs {
            let mut ref_expr = t;
            for _ in 0..ref_count {
                ref_expr = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(ref_expr),
                    },
                    line,
                };
            }
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(ref_expr),
                    typed_pkg: Some("\x00state_no_declrefs".into()),
                },
                line,
            });
        }
        if defer_state_declref_dual {
            let mut budget = self.declared_ref_nodes.get();
            if ref_count > 1 {
                let extra = ref_count - 1;
                let item_n = match &t.kind {
                    ExprKind::List(items) => items.len().max(1),
                    _ => 1,
                };
                let added = extra.saturating_mul(item_n);
                budget = budget.saturating_add(added);
                if added > 2048 || budget > 4096 {
                    return Err(self.expr_depth_overflow_err());
                }
                self.declared_ref_nodes.set(budget);
            }
            let mut ref_expr = t;
            for _ in 0..ref_count {
                ref_expr = Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(ref_expr),
                    },
                    line,
                };
            }
            let warn_declref =
                self.feature_declared_refs && !self.no_warn_declared_refs && typed_decl_cls.is_none();
            let sentinel = format!(
                "{}{}",
                if warn_declref {
                    "\x00state_declref_w:"
                } else {
                    "\x00state_declref:"
                },
                typed_decl_cls.as_deref().unwrap_or("")
            );
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(ref_expr),
                    typed_pkg: Some(sentinel.into_boxed_str()),
                },
                line,
            });
        }
        if let Some(err_msg) = defer_state_bad_var_err {
            return Ok(Expr {
                kind: ExprKind::Decl {
                    kind: DeclKind::State,
                    target: Box::new(t),
                    typed_pkg: Some(format!("\x00state_bad_var:{err_msg}").into_boxed_str()),
                },
                line,
            });
        }
        if is_decl_ref {
            let mut budget = self.declared_ref_nodes.get();
            let res = build_declared_ref_expr(
                kind,
                t,
                ref_count,
                self.at(&TokenKind::Eq),
                line,
                &mut budget,
            );
            self.declared_ref_nodes.set(budget);
            return res.map_err(|_| self.expr_depth_overflow_err());
        }
        let typed_pkg = if kind == DeclKind::State && ref_count == 0 {
            typed_decl_cls
                .as_ref()
                .filter(|cls| {
                    *cls == "\x00indirect_block" || self.declared_packages.contains(*cls)
                })
                .map(|cls| cls.clone().into_boxed_str())
        } else {
            None
        };
        Ok(Expr {
            kind: ExprKind::Decl {
                kind,
                target: Box::new(t),
                typed_pkg,
            },
            line,
        })
    }

    #[inline(never)]
    fn parse_word_anon_sub_cold(&mut self, line: u32) -> Result<Expr, String> {
        let mut proto: Option<String> = None;
        let mut sig_opt: Option<Vec<SigParam>> = None;
        let has_const_attr;
        let anon_cattrs: Vec<String>;
        if self.feature_signatures {
            let (hc, cattrs) = if self.at(&TokenKind::Colon) {
                self.parse_attrs(&mut proto, true, None, true)?
            } else {
                (false, Vec::new())
            };
            has_const_attr = hc;
            anon_cattrs = cattrs;
            if self.at(&TokenKind::LParen) {
                sig_opt = Some(self.parse_signature()?);
                if self.at(&TokenKind::Colon) {
                    return Err(self.err_at_line("Subroutine attributes must come before the signature", self.line()
                    ));
                }
            }
        } else {
            proto = if self.at(&TokenKind::LParen) {
                self.maybe_parse_proto()?
            } else {
                None
            };
            // Parse optional subroutine attributes like `:lvalue`, `:prototype($)`, `:const`
            let (hc, cattrs) = if self.at(&TokenKind::Colon) {
                self.parse_attrs(&mut proto, true, None, false)?
            } else {
                (false, Vec::new())
            };
            has_const_attr = hc;
            anon_cattrs = cattrs;
            if self.at(&TokenKind::LParen) {
                return Err(self.err_at_near("syntax error", self.line(), "("));
            }
        }
        if !self.at(&TokenKind::LBrace) {
            if self.at(&TokenKind::Eof) && self.brace_deref_depth > 0 {
                return Err(format!(
                    "Missing right curly or square bracket at {} line {}, at end of line\nsyntax error at {} line {}, at EOF\nExecution of {} aborted due to compilation errors.\n",
                    self.current_file, line, self.current_file, line, self.current_file
                ));
            }
            return Err(self.err_at_line("Illegal declaration of anonymous subroutine", line));
        }
        self.anon_sub_depth = self.anon_sub_depth.saturating_add(1);
        let user_body_res = self.parse_block();
        self.anon_sub_depth = self.anon_sub_depth.saturating_sub(1);
        let user_body = user_body_res?;
        let mut body = if let Some(sig) = sig_opt {
            let fq_name = format!("{}::__ANON__", self.current_package);
            self.desugar_signature_body(&fq_name, sig, user_body, line)
        } else {
            user_body
        };
        if matches!(body.last().map(|s| &s.kind), Some(StmtKind::Labeled { .. })) {
            patch_trailing_empty_label_sub_body_cold(&mut body);
        }
        if has_const_attr {
            let inner = proto.unwrap_or_default();
            proto = Some(format!("\x01const:{}", inner));
        }
        if !anon_cattrs.is_empty() {
            let is_closure = self.anon_sub_captures_lexical_cold(&body);
            let anon_expr = Expr {
                kind: ExprKind::AnonSub { proto, body },
                line,
            };
            if is_closure {
                let (method_attrs, custom_attrs): (Vec<String>, Vec<String>) =
                    anon_cattrs.into_iter().partition(|a| a == "method");
                if !custom_attrs.is_empty() {
                    self.queue_anon_closure_proto_attrs_cold(&custom_attrs, line);
                }
                if !method_attrs.is_empty() {
                    return Ok(self.wrap_anon_sub_attrs(anon_expr, &method_attrs, line));
                }
                return Ok(anon_expr);
            }
            return Ok(self.wrap_anon_sub_attrs(anon_expr, &anon_cattrs, line));
        }
        Ok(Expr {
            kind: ExprKind::AnonSub { proto, body },
            line,
        })
    }

    #[inline(never)]
    fn parse_word_goto_cold(&mut self, line: u32) -> Result<Expr, String> {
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
                    } | ExprKind::AnonSub { .. }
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
            let args = if let TokenKind::Ident(lbl) = self.peek().kind.clone() {
                if matches!(
                    self.peek_at(1).kind,
                    TokenKind::Semi | TokenKind::RBrace | TokenKind::RParen | TokenKind::Eof
                ) || matches!(
                    self.peek_at(1).kind,
                    TokenKind::Ident(ref w) if matches!(w.as_str(), "if" | "unless" | "while" | "until" | "for" | "foreach")
                ) {
                    self.bump();
                    vec![Expr {
                        kind: ExprKind::Bareword(lbl),
                        line,
                    }]
                } else if self.starts_term() {
                    vec![self.parse_expr(45)?]
                } else {
                    Vec::new()
                }
            } else if self.starts_term() {
                vec![self.parse_expr(45)?]
            } else {
                Vec::new()
            };
            if args.len() == 1 && matches!(args[0].kind, ExprKind::AnonSub { .. }) {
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
        }
    }

    #[inline(never)]
    fn parse_word_map_grep_cold(&mut self, is_map: bool, line: u32) -> Result<Expr, String> {
        let is_hashref_followed_by_comma = if self.at(&TokenKind::LBrace) {
            let mut d = 0usize;
            let mut k = self.pos;
            let mut close = None;
            while k < self.tokens.len() {
                match self.tokens[k].kind {
                    TokenKind::LBrace => d += 1,
                    TokenKind::RBrace => {
                        d = d.saturating_sub(1);
                        if d == 0 {
                            close = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            close
                .and_then(|ci| self.tokens.get(ci + 1))
                .map(|t| {
                    matches!(
                        t.kind,
                        TokenKind::Comma
                            | TokenKind::FatArrow
                            | TokenKind::Arrow
                            | TokenKind::LBracket
                            | TokenKind::LBrace
                            | TokenKind::Dot
                            | TokenKind::Plus
                            | TokenKind::Minus
                            | TokenKind::Star
                            | TokenKind::Slash
                            | TokenKind::EqEq
                            | TokenKind::BangEq
                            | TokenKind::MatchOp
                            | TokenKind::NotMatch
                    )
                })
                .unwrap_or(false)
        } else {
            false
        };
        let (block_or_expr, list) = if self.at(&TokenKind::LBrace) && !is_hashref_followed_by_comma {
            let block = self.parse_block()?;
            let list_expr = self.parse_expr(11)?;
            (BlockOrExpr::Block(block), flatten_comma(list_expr))
        } else if self.at(&TokenKind::LParen) {
            self.bump();
            let inner_hashref = if self.at(&TokenKind::LBrace) {
                let mut d = 0usize;
                let mut k = self.pos;
                let mut close = None;
                while k < self.tokens.len() {
                    match self.tokens[k].kind {
                        TokenKind::LBrace => d += 1,
                        TokenKind::RBrace => {
                            d = d.saturating_sub(1);
                            if d == 0 {
                                close = Some(k);
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                close
                    .and_then(|ci| self.tokens.get(ci + 1))
                    .map(|t| {
                        matches!(
                            t.kind,
                            TokenKind::Comma
                                | TokenKind::FatArrow
                                | TokenKind::Arrow
                                | TokenKind::LBracket
                                | TokenKind::LBrace
                                | TokenKind::Dot
                                | TokenKind::Plus
                                | TokenKind::Minus
                                | TokenKind::Star
                                | TokenKind::Slash
                                | TokenKind::EqEq
                                | TokenKind::BangEq
                                | TokenKind::MatchOp
                                | TokenKind::NotMatch
                        )
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            if self.at(&TokenKind::LBrace) && !inner_hashref {
                let block = self.parse_block()?;
                let rest = if self.at(&TokenKind::RParen) {
                    Vec::new()
                } else {
                    flatten_comma(self.parse_expr(0)?)
                };
                self.expect_token(&TokenKind::RParen, "')'")?;
                (BlockOrExpr::Block(block), rest)
            } else {
                let first = self.parse_expr(16)?;
                self.eat(&TokenKind::Comma);
                let rest = if self.at(&TokenKind::RParen) {
                    Vec::new()
                } else {
                    flatten_comma(self.parse_expr(0)?)
                };
                self.expect_token(&TokenKind::RParen, "')'")?;
                (BlockOrExpr::Expr(Box::new(first)), rest)
            }
        } else {
            let first = self.parse_expr(16)?;
            if !self.eat(&TokenKind::Comma) {
                return Err(format!(
                    "Missing comma after first argument to {} function at line {}",
                    if is_map { "map" } else { "grep" },
                    line
                ));
            }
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

    #[inline(never)]
    fn parse_word_sort_cold(&mut self, line: u32) -> Result<Expr, String> {
        let had_paren = self.eat(&TokenKind::LParen);
        let cmp = if self.at(&TokenKind::LBrace) {
            Some(SortCmp::Block(self.parse_block()?))
        } else if self.at(&TokenKind::DoubleColon) {
            if let TokenKind::Ident(name) = self.peek_at(1).kind.clone() {
                if !matches!(
                    self.peek_at(2).kind,
                    TokenKind::Comma
                        | TokenKind::Semi
                        | TokenKind::RParen
                        | TokenKind::RBrace
                        | TokenKind::Eof
                        | TokenKind::LParen
                        | TokenKind::Arrow
                ) {
                    self.bump(); // ::
                    self.bump(); // name
                    Some(SortCmp::Name(format!("main::{}", name)))
                } else {
                    None
                }
            } else {
                None
            }
        } else if let TokenKind::VarScalar(v) = self.peek().kind.clone() {
            if !matches!(
                self.peek_at(1).kind,
                TokenKind::Comma
                    | TokenKind::Semi
                    | TokenKind::RParen
                    | TokenKind::RBrace
                    | TokenKind::Eof
                    | TokenKind::Arrow
            ) {
                self.bump();
                Some(SortCmp::Var(v))
            } else {
                None
            }
        } else if let TokenKind::Ident(name) = self.peek().kind.clone() {
            // `sort by_num @list` (avoid treating `sort keys %h`, `sort CORE::reverse @list`,
            // or `sort(routine(1))` as cmp sub)
            let base_name = name.strip_prefix("CORE::").unwrap_or(&name);
            if !is_builtin_list_head(base_name)
                && !(had_paren && self.peek_at(1).kind == TokenKind::LParen)
                && !matches!(
                    self.peek_at(1).kind,
                    TokenKind::Comma
                        | TokenKind::Semi
                        | TokenKind::RParen
                        | TokenKind::RBrace
                        | TokenKind::Eof
                        | TokenKind::Arrow
                )
            {
                self.bump();
                let resolved = if !self.lex_subs.is_empty() && !name.contains("::") {
                    self.lex_subs
                        .get(&name)
                        .map(|e| e.fq_name.clone())
                        .unwrap_or(name)
                } else {
                    name
                };
                Some(SortCmp::Name(resolved))
            } else {
                None
            }
        } else {
            None
        };
        let list = if had_paren {
            if self.eat(&TokenKind::RParen) {
                Vec::new()
            } else {
                let inner = self.parse_expr(0)?;
                self.expect_token(&TokenKind::RParen, "')'")?;
                flatten_comma(inner)
            }
        } else if self.at(&TokenKind::LParen) {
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

    fn parse_word_primary(&mut self, mut word: String, line: u32) -> Result<Expr, String> {
        if self.at(&TokenKind::FatArrow)
            && (!word.contains("::") || !self.declared_subs.contains(&word))
        {
            return Ok(Expr {
                kind: ExprKind::Str(word),
                line,
            });
        }
        if self.in_use_constant_args {
            if matches!(
                word.as_str(),
                "if" | "unless"
                    | "elsif"
                    | "else"
                    | "while"
                    | "until"
                    | "for"
                    | "foreach"
                    | "given"
                    | "when"
                    | "default"
                    | "continue"
                    | "use"
                    | "no"
                    | "package"
                    | "and"
                    | "or"
                    | "xor"
                    | "eq"
                    | "ne"
                    | "lt"
                    | "gt"
                    | "le"
                    | "ge"
                    | "cmp"
            ) {
                return Err(format!(
                    "syntax error at {} line {}, near \"{word}\"\n",
                    self.current_file, line
                ));
            }
            if self.at(&TokenKind::Comma)
                && matches!(word.as_str(), "fc" | "state" | "say")
                && !self.is_declared_sub(&word)
            {
                let feat_on = match word.as_str() {
                    "fc" => self.feature_fc,
                    "state" => self.feature_state,
                    "say" => self.feature_say,
                    _ => false,
                };
                if feat_on {
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("\x00const_feat_key".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str(word),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    });
                }
                return Ok(Expr {
                    kind: ExprKind::Str(word),
                    line,
                });
            }
        }
        let mut lex_indirect_on_pkg = false;
        if !self.lex_subs.is_empty() && !word.contains("::") {
            if let Some(entry) = self.lex_subs.get(&word) {
                let is_indirect = self.sub_protos.get(&entry.fq_name).is_none()
                    && matches!(
                        &self.peek().kind,
                        TokenKind::Ident(cls)
                            if self.declared_packages.contains(cls.trim_end_matches("::"))
                                && !self.is_declared_sub(cls)
                                && !matches!(
                                    self.peek_at(1).kind,
                                    TokenKind::FatArrow | TokenKind::LParen | TokenKind::Arrow
                                )
                    );
                if is_indirect {
                    lex_indirect_on_pkg = true;
                } else {
                    word = entry.fq_name.clone();
                }
            }
        }
        match word.as_str() {
            "undef" => self.parse_word_undef_cold(line),
            "__LINE__" => {
                if self.at(&TokenKind::LParen) && matches!(self.peek_at(1).kind, TokenKind::RParen) {
                    self.bump();
                    self.bump();
                }
                Ok(Expr {
                    kind: ExprKind::SpecialConst(SpecialConst::Line),
                    line,
                })
            }
            "__FILE__" => {
                if self.at(&TokenKind::LParen) && matches!(self.peek_at(1).kind, TokenKind::RParen) {
                    self.bump();
                    self.bump();
                }
                Ok(Expr {
                    kind: ExprKind::SpecialConst(SpecialConst::File),
                    line,
                })
            }
            "__PACKAGE__" => {
                if self.at(&TokenKind::LParen) && matches!(self.peek_at(1).kind, TokenKind::RParen) {
                    self.bump();
                    self.bump();
                }
                Ok(Expr {
                    kind: ExprKind::SpecialConst(SpecialConst::Package),
                    line,
                })
            }
            "__SUB__" => Ok(Expr {
                kind: ExprKind::SpecialConst(SpecialConst::Sub),
                line,
            }),
            "my" | "our" | "state" | "local" => self.parse_word_decl(&word, line),
            "sub" => self.parse_word_anon_sub_cold(line),
            "do"
            | "eval"
            | "CORE::not"
            | "CORE::fc"
            | "CORE::evalbytes"
            | "CORE::require"
            | "require"
            | "return"
            | "last"
            | "next"
            | "redo" => self.parse_word_kw_cold(&word, line),
            "evalbytes" if self.feature_evalbytes => self.parse_word_kw_cold(&word, line),
            "evalbytes" if !self.declared_subs.contains("evalbytes") && !self.at(&TokenKind::LParen) && !self.at(&TokenKind::FatArrow) && self.starts_term() => {
                Err(format!("syntax error at line {} near \"evalbytes ...\"", line))
            }
            "readline" => self.parse_word_readline_io(line),
            "goto" => self.parse_word_goto_cold(line),
            "map" | "grep" => self.parse_word_map_grep_cold(word == "map", line),
            "continue"
                if !self.at(&TokenKind::LParen)
                    && !self.at(&TokenKind::FatArrow)
                    && !self.at(&TokenKind::LBrace)
                    && !self.is_declared_sub("continue") =>
            {
                self.parse_word_kw_cold("continue", line)
            }
            "break"
                if !self.at(&TokenKind::LParen)
                    && !self.at(&TokenKind::FatArrow)
                    && !self.at(&TokenKind::LBrace)
                    && !self.is_declared_sub("break") =>
            {
                self.parse_word_kw_cold("break", line)
            }
            "sort" => self.parse_word_sort_cold(line),
            "print" | "say" | "CORE::say" | "printf" => {
                let has_paren = self.at(&TokenKind::LParen);
                let mut filehandle = None;
                let args = if has_paren {
                    self.bump();
                    if self.eat(&TokenKind::RParen) {
                        Vec::new()
                    } else {
                        // Check `print($fh @args)` or `print(STDERR "hi")`
                        if matches!(
                            self.peek().kind,
                            TokenKind::VarScalar(_) | TokenKind::Ident(_) | TokenKind::LBrace
                        ) {
                            if let Some(fh) = self.try_parse_print_fh() {
                                filehandle = Some(Box::new(fh));
                            }
                        }
                        let args = if self.at(&TokenKind::RParen) {
                            Vec::new()
                        } else {
                            flatten_comma(self.parse_expr(0)?)
                        };
                        self.expect_token(&TokenKind::RParen, "')'")?;
                        args
                    }
                } else if self.starts_list_arg() {
                    if matches!(
                        self.peek().kind,
                        TokenKind::VarScalar(_) | TokenKind::Ident(_) | TokenKind::LBrace
                    ) {
                        if let Some(fh) = self.try_parse_print_fh() {
                            filehandle = Some(Box::new(fh));
                        }
                    }
                    if word == "say"
                        && filehandle.is_none()
                        && !self.is_declared_sub("say")
                        && self.at(&TokenKind::LBrace)
                    {
                        if let Some((block_expr, hash_expr)) = self.try_parse_indirect_block_expr(line)
                        {
                            if self.starts_list_arg() {
                                filehandle = Some(Box::new(block_expr));
                            } else if let Some(hr) = hash_expr {
                                return Ok(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword(
                                                "\x00unparen_say_blk".to_owned(),
                                            ),
                                            line,
                                        }),
                                        args: vec![hr],
                                        filehandle: Some(Box::new(block_expr)),
                                    },
                                    line,
                                });
                            } else {
                                return Ok(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword(
                                                "\x00indirect_say_blk".to_owned(),
                                            ),
                                            line,
                                        }),
                                        args: Vec::new(),
                                        filehandle: Some(Box::new(block_expr)),
                                    },
                                    line,
                                });
                            }
                        }
                    }
                    if self.starts_list_arg() {
                        flatten_comma(self.parse_expr(11)?)
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                let callee_word = if word == "say" && !self.is_declared_sub("say") {
                    if !has_paren && args.is_empty() && filehandle.is_none() {
                        "\x00bare_say".to_owned()
                    } else if !has_paren && filehandle.is_none() && args.len() == 1 {
                        match &args[0].kind {
                            ExprKind::Var { sigil: VarSigil::Scalar, .. } => {
                                "\x00unparen_say_inv".to_owned()
                            }
                            ExprKind::Bareword(bname) => {
                                if self.declared_packages.contains(bname.trim_end_matches("::")) {
                                    "\x00unparen_say_pkg".to_owned()
                                } else {
                                    "\x00unparen_say_fh".to_owned()
                                }
                            }
                            ExprKind::Binary { .. }
                            | ExprKind::Match { target: Some(_), .. }
                            | ExprKind::Subst { target: Some(_), .. }
                            | ExprKind::Translit { target: Some(_), .. }
                            | ExprKind::Ternary { .. }
                                if leftmost_bareword(&args[0]).is_some_and(|b| {
                                    self.declared_packages.contains(b.trim_end_matches("::"))
                                }) =>
                            {
                                "\x00unparen_say_pkg_expr".to_owned()
                            }
                            _ => "\x00unparen_say".to_owned(),
                        }
                    } else if !has_paren && !args.is_empty() && filehandle.is_none() {
                        if leftmost_bareword(&args[0]).is_some_and(|bname| {
                            self.declared_packages.contains(bname.trim_end_matches("::"))
                        }) {
                            "\x00unparen_say_pkg_list".to_owned()
                        } else {
                            "\x00unparen_say".to_owned()
                        }
                    } else if !has_paren
                        && filehandle.as_ref().is_some_and(|fh| !matches!(fh.kind, ExprKind::Bareword(_)))
                    {
                        "\x00fh_say_nonbare".to_owned()
                    } else if has_paren && filehandle.is_some() {
                        "\x00paren_fh_say".to_owned()
                    } else {
                        word
                    }
                } else {
                    word
                };
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword(callee_word),
                            line,
                        }),
                        args,
                        filehandle,
                    },
                    line,
                })
            }
            _ => {
                // Block-first syntax (`any`, `all`, `none`, `first`, `reduce`, `async`, `(&@)`-proto),
                // unparenthesized `system {$prog}` / `exec {$prog}`, or `new Class(@args)`
                if matches!(
                    word.as_str(),
                    "any" | "all" | "none" | "first" | "reduce" | "async" | "system" | "exec" | "new"
                ) || (!self.sub_protos.is_empty() && self.lookup_sub_proto(&word).is_some())
                {
                    if let Some(res) = self.try_parse_word_special_call_cold(&word, line) {
                        return res;
                    }
                }
                // Check `foo(args)`
                if self.at(&TokenKind::LParen) {
                    if matches!(word.as_str(), "system" | "exec")
                        && matches!(self.peek_at(1).kind, TokenKind::LBrace)
                    {
                        self.bump(); // (
                        self.bump(); // {
                        let fh = self.parse_expr(0)?;
                        self.expect_token(&TokenKind::RBrace, "'}'")?;
                        let args = if self.eat(&TokenKind::RParen) {
                            Vec::new()
                        } else {
                            let inner = self.parse_expr(0)?;
                            self.expect_token(&TokenKind::RParen, "')'")?;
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
                    let mut args = self.parse_paren_args()?;
                    if word == "eof" && args.is_empty() {
                        args.push(Expr {
                            kind: ExprKind::Str("\x00ARGV".to_owned()),
                            line,
                        });
                    } else if word == "prototype" && args.is_empty() {
                        args.push(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: "_".to_owned(),
                            },
                            line,
                        });
                    }
                    if needs_builtin_arg_check(&word, &args) && !self.is_declared_sub(&word) {
                        if let Some(err) =
                            self.check_builtin_call_args_cold(&word, &args, line)
                        {
                            return Err(err);
                        }
                    }
                    if !self.sub_protos.is_empty()
                        && !(word == "fc" && self.feature_fc)
                        && self.lookup_sub_proto(&word).is_some()
                    {
                        self.apply_known_proto_arg_checks(&word, &mut args, line)?;
                    }
                    if matches!(word.as_str(), "tie" | "CORE::tie" | "untie" | "CORE::untie" | "tied" | "CORE::tied") {
                        unwrap_tie_first_arg_unary_plus_cold(&mut args);
                    }
                    let callee_name = if word == "fc" && !self.feature_fc {
                        format!("{}::fc", self.current_package)
                    } else if word == "CORE::dump" {
                        "dump".to_owned()
                    } else {
                        word
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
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
                if word == "fc" && self.feature_fc && self.lookup_sub_proto(&word) == Some("") {
                    if let Some(dual) = self.try_parse_fc_proto0_dual(line)? {
                        return Ok(dual);
                    }
                }
                if is_zero_arg_builtin(&word)
                    || (self.lookup_sub_proto(&word) == Some("")
                        && !(word == "fc" && self.feature_fc))
                {
                    if word == "fc" && matches!(self.peek().kind, TokenKind::Regex(_)) {
                        return Err(format!(
                            "syntax error at {} line {}, near \"/\"\n",
                            self.current_file, line
                        ));
                    }
                    let callee_name =
                        if word == "fc" && !self.feature_fc && self.is_declared_sub("fc") {
                            format!("{}::fc", self.current_package)
                        } else {
                            word
                        };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    });
                }
                // Unary-prototyped user subs (`$`, `_`, `*`, `+`, `\sigil`, `\[...]`, with optional leading `;`s)
                let is_unary_proto = self
                    .lookup_sub_proto(&word)
                    .is_some_and(is_unary_proto_str);
                if is_unary_proto && !(word == "fc" && self.feature_fc) && self.starts_term() {
                    let arg = self.parse_expr(45)?;
                    let mut args = vec![arg];
                    if !self.sub_protos.is_empty()
                        && !(word == "fc" && self.feature_fc)
                        && self.lookup_sub_proto(&word).is_some()
                    {
                        self.apply_known_proto_arg_checks(&word, &mut args, line)?;
                    }
                    let callee_name = if word == "fc" && !self.is_declared_sub("fc") {
                        if matches!(
                            args[0].kind,
                            ExprKind::Binary { .. }
                                | ExprKind::Match { target: Some(_), .. }
                                | ExprKind::Subst { target: Some(_), .. }
                                | ExprKind::Translit { target: Some(_), .. }
                                | ExprKind::Ternary { .. }
                        ) && leftmost_bareword(&args[0]).is_some_and(|b| {
                            self.declared_packages.contains(b.trim_end_matches("::"))
                        }) {
                            "\x00unparen_fc_pkg_expr".to_owned()
                        } else {
                            "\x00unparen_fc".to_owned()
                        }
                    } else if word == "fc" && !self.feature_fc && self.is_declared_sub("fc") {
                        format!("{}::fc", self.current_package)
                    } else {
                        word
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                if word == "join"
                    && !self.is_declared_sub("join")
                    && self.at(&TokenKind::Comma)
                {
                    return Err(format_not_enough_args_join_cold(&self.current_file, line));
                }
                if word == "dump"
                    && !self.is_declared_sub("dump")
                    && !self.at(&TokenKind::FatArrow)
                {
                    return Err(format!(
                        "dump() must be written as CORE::dump() as of Perl 5.30 at {} line {}.",
                        self.current_file, line
                    ));
                }
                if word == "CORE::dump" {
                    word = "dump".to_owned();
                }
                // Check known builtins or declared user subs called without parens: `push @a, 1`, `_print "ok\n"`
                if !lex_indirect_on_pkg
                    && !(word == "fc" && self.feature_fc)
                    && (is_unparen_list_op(&word) || self.is_declared_sub(&word))
                    && self.starts_list_arg()
                {
                    let mut args = flatten_comma(self.parse_expr(11)?);
                    if needs_builtin_arg_check(&word, &args) && !self.is_declared_sub(&word) {
                        if let Some(err) =
                            self.check_builtin_call_args_cold(&word, &args, line)
                        {
                            return Err(err);
                        }
                    }
                    if !self.sub_protos.is_empty()
                        && !(word == "fc" && self.feature_fc)
                        && self.lookup_sub_proto(&word).is_some()
                    {
                        self.apply_known_proto_arg_checks(&word, &mut args, line)?;
                    }
                    if matches!(word.as_str(), "tie" | "CORE::tie" | "untie" | "CORE::untie" | "tied" | "CORE::tied") {
                        unwrap_tie_first_arg_unary_plus_cold(&mut args);
                    }
                    let callee_name = if word == "fc" && !self.feature_fc {
                        format!("{}::fc", self.current_package)
                    } else if word == "CORE::dump" {
                        "dump".to_owned()
                    } else {
                        word
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                if is_unparen_unary_op(&word)
                    && !(word == "fc" && !self.feature_fc)
                    && !(word == "fc"
                        && self.lookup_sub_proto("fc") == Some("")
                        && matches!(self.peek().kind, TokenKind::PlusPlus | TokenKind::MinusMinus))
                    && self.starts_term()
                {
                    if word == "fc" && self.at(&TokenKind::LBrace) {
                        if let Some((block_expr, hash_expr)) = self.try_parse_indirect_block_expr(line)
                        {
                            if self.starts_list_arg() {
                                if self.is_declared_sub("fc") {
                                    return Err(format!(
                                        "syntax error at {} line {}, near \"}} \"\n",
                                        self.current_file, line
                                    ));
                                }
                                let extra_args = flatten_comma(self.parse_expr(11)?);
                                return Ok(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword(
                                                "\x00indirect_fc_args".to_owned(),
                                            ),
                                            line,
                                        }),
                                        args: extra_args,
                                        filehandle: Some(Box::new(block_expr)),
                                    },
                                    line,
                                });
                            }
                            if let Some(hr) = hash_expr {
                                return Ok(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword(
                                                "\x00unparen_fc_blk".to_owned(),
                                            ),
                                            line,
                                        }),
                                        args: vec![hr],
                                        filehandle: Some(Box::new(block_expr)),
                                    },
                                    line,
                                });
                            }
                            return Ok(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(
                                            "\x00indirect_fc_args".to_owned(),
                                        ),
                                        line,
                                    }),
                                    args: Vec::new(),
                                    filehandle: Some(Box::new(block_expr)),
                                },
                                line,
                            });
                        }
                    }
                    if word == "fc"
                        && matches!(
                            &self.peek().kind,
                            TokenKind::Ident(bname) if bname.len() > 2 && bname.ends_with("::")
                        )
                    {
                        let TokenKind::Ident(bname) = self.bump().kind else { unreachable!() };
                        let cls = bname[..bname.len() - 2].to_owned();
                        if self.at(&TokenKind::LParen)
                            && matches!(self.peek_at(1).kind, TokenKind::RParen)
                            && (matches!(
                                &self.peek_at(2).kind,
                                TokenKind::Comma
                                    | TokenKind::RParen
                                    | TokenKind::RBracket
                                    | TokenKind::RBrace
                                    | TokenKind::Semi
                                    | TokenKind::Eof
                                    | TokenKind::FatArrow
                            ) || matches!(
                                &self.peek_at(2).kind,
                                TokenKind::Ident(w)
                                    if matches!(
                                        w.as_str(),
                                        "if" | "unless"
                                            | "while"
                                            | "until"
                                            | "for"
                                            | "foreach"
                                            | "when"
                                            | "and"
                                            | "or"
                                            | "xor"
                                    )
                            ))
                        {
                            self.bump();
                            self.bump();
                            let mut extra_args = Vec::new();
                            if self.eat(&TokenKind::Comma)
                                && !matches!(
                                    self.peek().kind,
                                    TokenKind::RParen
                                        | TokenKind::Semi
                                        | TokenKind::RBrace
                                        | TokenKind::Eof
                                )
                            {
                                extra_args.extend(flatten_comma(self.parse_expr(11)?));
                            }
                            return Ok(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(
                                            "\x00indirect_fc_pkg_args".to_owned(),
                                        ),
                                        line,
                                    }),
                                    args: extra_args,
                                    filehandle: Some(Box::new(Expr {
                                        kind: ExprKind::Str(cls),
                                        line,
                                    })),
                                },
                                line,
                            });
                        }
                        if self.starts_list_arg() && !self.at(&TokenKind::DotDotDot) {
                            let extra_args = flatten_comma(self.parse_expr(11)?);
                            return Ok(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(
                                            "\x00indirect_fc_pkg_args".to_owned(),
                                        ),
                                        line,
                                    }),
                                    args: extra_args,
                                    filehandle: Some(Box::new(Expr {
                                        kind: ExprKind::Str(cls),
                                        line,
                                    })),
                                },
                                line,
                            });
                        }
                        return Ok(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("\x00unparen_fc_pkg".to_owned()),
                                    line,
                                }),
                                args: vec![Expr {
                                    kind: ExprKind::Str(cls),
                                    line,
                                }],
                                filehandle: None,
                            },
                            line,
                        });
                    }
                    if word == "fc"
                        && matches!(
                            &self.peek().kind,
                            TokenKind::Ident(bname)
                                if self.declared_packages.contains(bname.trim_end_matches("::"))
                                    && !self.is_declared_sub(bname)
                        )
                        && matches!(self.peek_at(1).kind, TokenKind::LParen)
                    {
                        let TokenKind::Ident(bname) = self.bump().kind else { unreachable!() };
                        self.bump(); // consume '('
                        let extra_args = if self.eat(&TokenKind::RParen) {
                            Vec::new()
                        } else {
                            let inner = self.parse_expr(0)?;
                            self.expect_token(&TokenKind::RParen, "')'")?;
                            flatten_comma(inner)
                        };
                        return Ok(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword(
                                        "\x00indirect_fc_pkg_paren".to_owned(),
                                    ),
                                    line,
                                }),
                                args: extra_args,
                                filehandle: Some(Box::new(Expr {
                                    kind: ExprKind::Bareword(bname),
                                    line,
                                })),
                            },
                            line,
                        });
                    }
                    if word == "fc"
                        && matches!(
                            &self.peek().kind,
                            TokenKind::Ident(bname)
                                if self.declared_packages.contains(bname.trim_end_matches("::"))
                                    && !self.is_declared_sub(bname)
                        )
                        && matches!(
                            self.peek_at(1).kind,
                            TokenKind::VarScalar(_) | TokenKind::VarArray(_)
                        )
                    {
                        let TokenKind::Ident(bname) = self.bump().kind else { unreachable!() };
                        let inv = Expr { kind: ExprKind::Bareword(bname), line };
                        let extra_args = flatten_comma(self.parse_expr(11)?);
                        return Ok(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("\x00indirect_fc_pkg_args".to_owned()),
                                    line,
                                }),
                                args: extra_args,
                                filehandle: Some(Box::new(inv)),
                            },
                            line,
                        });
                    }
                    let arg = self.parse_expr(45)?;
                    if word == "fc"
                        && matches!(
                            &arg.kind,
                            ExprKind::Var { sigil: VarSigil::Scalar, .. } | ExprKind::Bareword(_)
                        )
                    {
                        let is_decl_pkg = matches!(
                            &arg.kind,
                            ExprKind::Bareword(bname)
                                if self.declared_packages.contains(bname.trim_end_matches("::"))
                        );
                        if !is_decl_pkg
                            && self.is_declared_sub("fc")
                            && self.starts_list_arg()
                            && !self.at(&TokenKind::DotDotDot)
                        {
                            return Err(format!(
                                "syntax error at {} line {}, near \"fc\"\n",
                                self.current_file, line
                            ));
                        }
                        if is_decl_pkg || !self.is_declared_sub("fc") {
                            if is_decl_pkg {
                                if let TokenKind::VarGlob(gname) = self.peek().kind.clone() {
                                    self.bump();
                                    let mul_expr = Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Mul,
                                            lhs: Box::new(arg),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Bareword(gname),
                                                line,
                                            }),
                                        },
                                        line,
                                    };
                                    let mul_full = self.parse_expr_rest(mul_expr, 45)?;
                                    return Ok(Expr {
                                        kind: ExprKind::Call {
                                            callee: Box::new(Expr {
                                                kind: ExprKind::Bareword(
                                                    "\x00unparen_fc_pkg_expr".to_owned(),
                                                ),
                                                line,
                                            }),
                                            args: vec![mul_full],
                                            filehandle: None,
                                        },
                                        line,
                                    });
                                }
                            }
                            if self.starts_list_arg() && !self.at(&TokenKind::DotDotDot) {
                                let extra_args = flatten_comma(self.parse_expr(11)?);
                                let marker = if is_decl_pkg {
                                    "\x00indirect_fc_pkg_args"
                                } else {
                                    "\x00indirect_fc_args"
                                };
                                return Ok(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword(marker.to_owned()),
                                            line,
                                        }),
                                        args: extra_args,
                                        filehandle: Some(Box::new(arg)),
                                    },
                                    line,
                                });
                            }
                            let marker = if is_decl_pkg {
                                "\x00unparen_fc_pkg"
                            } else {
                                "\x00unparen_fc_inv"
                            };
                            return Ok(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword(marker.to_owned()),
                                        line,
                                    }),
                                    args: vec![arg],
                                    filehandle: None,
                                },
                                line,
                            });
                        }
                    }
                    let args = vec![arg];
                    if needs_builtin_arg_check(&word, &args) && !self.is_declared_sub(&word) {
                        if let Some(err) =
                            self.check_builtin_call_args_cold(&word, &args, line)
                        {
                            return Err(err);
                        }
                    }
                    let callee_name = if word == "fc" {
                        if matches!(
                            args[0].kind,
                            ExprKind::Binary { .. }
                                | ExprKind::Match { target: Some(_), .. }
                                | ExprKind::Subst { target: Some(_), .. }
                                | ExprKind::Translit { target: Some(_), .. }
                                | ExprKind::Ternary { .. }
                        ) && leftmost_bareword(&args[0]).is_some_and(|b| {
                            self.declared_packages.contains(b.trim_end_matches("::"))
                        }) {
                            "\x00unparen_fc_pkg_expr".to_owned()
                        } else {
                            "\x00unparen_fc".to_owned()
                        }
                    } else {
                        word
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
                                line,
                            }),
                            args,
                            filehandle: None,
                        },
                        line,
                    });
                }
                if word == "lock"
                    && !self.is_declared_sub("lock")
                    && !self.at(&TokenKind::FatArrow)
                {
                    return Err(format_not_enough_args_lock_cold(
                        &self.current_file,
                        line,
                        self.at(&TokenKind::Eof),
                    ));
                }
                if word == "fc"
                    && self.lookup_sub_proto("fc") != Some("")
                    && matches!(self.peek().kind, TokenKind::PlusEq | TokenKind::MinusEq)
                {
                    let op_s = if matches!(self.peek().kind, TokenKind::PlusEq) {
                        "+="
                    } else {
                        "-="
                    };
                    return Err(format!(
                        "syntax error at {} line {}, near \"{}\"\n",
                        self.current_file, line, op_s
                    ));
                }
                if !lex_indirect_on_pkg
                    && ((is_bare_zero_arg_builtin(&word) && !(word == "fc" && !self.feature_fc))
                        || self.is_declared_sub(&word))
                    && (!self.at(&TokenKind::FatArrow) || word.contains("::"))
                {
                    let callee_name = if word == "fc" && !self.feature_fc {
                        format!("{}::fc", self.current_package)
                    } else if word == "fc" && self.feature_fc && !self.is_declared_sub("fc") {
                        "\x00bare_fc".to_owned()
                    } else if word == "CORE::dump" {
                        "dump".to_owned()
                    } else {
                        word
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword(callee_name),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    });
                }
                // Generalized indirect object syntax: `method { block } args` or `method Class (args)` / `method $obj (args)`
                if let Some(res) = self.try_parse_indirect_obj_cold(&word, line) {
                    return res;
                }
                if word.len() > 2 && word.ends_with("::") {
                    return Ok(Expr {
                        kind: ExprKind::Str(word[..word.len() - 2].to_owned()),
                        line,
                    });
                }
                Ok(Expr {
                    kind: ExprKind::Bareword(word),
                    line,
                })
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn try_parse_word_special_call_cold(&mut self, word: &str, line: u32) -> Option<Result<Expr, String>> {
        let is_block_proto = matches!(
            word,
            "any" | "all" | "none" | "first" | "reduce" | "async"
        ) || self
            .lookup_sub_proto(word)
            .map(|p| p.trim_start_matches([' ', '\t', ';']).starts_with('&'))
            .unwrap_or(false);
        if is_block_proto && self.at(&TokenKind::LBrace) {
            return Some((|| {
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
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword(word.to_owned()),
                            line,
                        }),
                        args,
                        filehandle: None,
                    },
                    line,
                })
            })());
        }
        if matches!(word, "system" | "exec") && self.at(&TokenKind::LBrace) {
            return Some((|| {
                self.bump();
                let fh = self.parse_expr(0)?;
                self.expect_token(&TokenKind::RBrace, "'}'")?;
                let args = if self.at(&TokenKind::LParen) {
                    self.parse_paren_args()?
                } else if self.starts_list_arg() {
                    flatten_comma(self.parse_expr(11)?)
                } else {
                    Vec::new()
                };
                Ok(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword(word.to_owned()),
                            line,
                        }),
                        args,
                        filehandle: Some(Box::new(fh)),
                    },
                    line,
                })
            })());
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn try_parse_indirect_obj_cold(&mut self, word: &str, line: u32) -> Option<Result<Expr, String>> {
        if matches!(
            word,
            "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                | "and" | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge"
                | "cmp" | "x" | "isa" | "else" | "elsif" | "continue" | "default"
                | "not"
        ) {
            return None;
        }
        // `method { block } args` (e.g. `new {}`, `SUPER::m{@a}`)
        if (!word.contains("::") || word.starts_with("SUPER::")) && self.at(&TokenKind::LBrace) {
            return Some((|| {
                let block = self.parse_block()?;
                let trailing_args = if self.at(&TokenKind::LParen) {
                    self.parse_paren_args()?
                } else if self.starts_list_arg() {
                    flatten_comma(self.parse_expr(11)?)
                } else {
                    Vec::new()
                };
                let (method_name, super_call) = if let Some(rest) = word.strip_prefix("SUPER::") {
                    (rest.to_owned(), true)
                } else {
                    (word.to_owned(), false)
                };
                if block.is_empty() && trailing_args.is_empty() {
                    return Ok(Expr {
                        kind: ExprKind::MethodCall {
                            invocant: Box::new(Expr {
                                kind: ExprKind::Str(String::new()),
                                line,
                            }),
                            method: MethodName::Static(method_name),
                            args: Vec::new(),
                            super_call,
                        },
                        line,
                    });
                }
                if trailing_args.is_empty()
                    && matches!(
                        block.last().map(|s| &s.kind),
                        Some(StmtKind::Labeled { .. } | StmtKind::Empty)
                    )
                {
                    return Ok(Expr {
                        kind: ExprKind::MethodCall {
                            invocant: Box::new(Expr {
                                kind: ExprKind::DoBlock(block),
                                line,
                            }),
                            method: MethodName::Static(method_name),
                            args: Vec::new(),
                            super_call,
                        },
                        line,
                    });
                }
                let id = self.tmp_counter;
                self.tmp_counter += 1;
                let inv_name = format!("__perlrs_ind_inv_{}", id);
                let args_name = format!("__perlrs_ind_args_{}", id);
                let mut rhs_items = Vec::with_capacity(1 + trailing_args.len());
                if block.is_empty() && !trailing_args.is_empty() {
                    rhs_items.push(Expr {
                        kind: ExprKind::List(Vec::new()),
                        line,
                    });
                } else {
                    rhs_items.push(Expr {
                        kind: ExprKind::DoBlock(block),
                        line,
                    });
                }
                rhs_items.extend(trailing_args);
                let assign_stmt = Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Decl {
                                    kind: DeclKind::My,
                                    target: Box::new(Expr {
                                        kind: ExprKind::Var {
                                            sigil: VarSigil::Array,
                                            name: args_name.clone(),
                                        },
                                        line,
                                    }),
                                    typed_pkg: None,
                                },
                                line,
                            }),
                            rhs: Box::new(Expr {
                                kind: ExprKind::List(rhs_items),
                                line,
                            }),
                        },
                        line,
                    }),
                    line,
                };
                let inv_stmt = Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Decl {
                                    kind: DeclKind::My,
                                    target: Box::new(Expr {
                                        kind: ExprKind::Var {
                                            sigil: VarSigil::Scalar,
                                            name: inv_name.clone(),
                                        },
                                        line,
                                    }),
                                    typed_pkg: None,
                                },
                                line,
                            }),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Ternary {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Var {
                                            sigil: VarSigil::Array,
                                            name: args_name.clone(),
                                        },
                                        line,
                                    }),
                                    then_expr: Box::new(Expr {
                                        kind: ExprKind::Call {
                                            callee: Box::new(Expr {
                                                kind: ExprKind::Bareword("shift".to_owned()),
                                                line,
                                            }),
                                            args: vec![Expr {
                                                kind: ExprKind::Var {
                                                    sigil: VarSigil::Array,
                                                    name: args_name.clone(),
                                                },
                                                line,
                                            }],
                                            filehandle: None,
                                        },
                                        line,
                                    }),
                                    else_expr: Box::new(Expr {
                                        kind: ExprKind::Str(String::new()),
                                        line,
                                    }),
                                },
                                line,
                            }),
                        },
                        line,
                    }),
                    line,
                };
                let call_stmt = Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::MethodCall {
                            invocant: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name: inv_name,
                                },
                                line,
                            }),
                            method: MethodName::Static(method_name),
                            args: vec![Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Array,
                                    name: args_name,
                                },
                                line,
                            }],
                            super_call,
                        },
                        line,
                    }),
                    line,
                };
                Ok(Expr {
                    kind: ExprKind::DoBlock(vec![assign_stmt, inv_stmt, call_stmt]),
                    line,
                })
            })());
        }
        // `method Class (args)` / `method $obj (args)`
        if !word.contains("::") {
            let indirect_inv = match self.peek().kind.clone() {
                TokenKind::Ident(cls)
                    if !matches!(
                        cls.as_str(),
                        "if" | "unless" | "while" | "until" | "for" | "foreach" | "when"
                            | "and" | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt"
                            | "ge" | "cmp" | "x" | "isa" | "else" | "elsif" | "continue"
                            | "default" | "not" | "ref"
                    ) && !matches!(self.peek_at(1).kind, TokenKind::FatArrow) =>
                {
                    self.bump();
                    let cls_clean = if cls.len() > 2 {
                        cls.strip_suffix("::").unwrap_or(&cls).to_owned()
                    } else {
                        cls
                    };
                    Some(Expr {
                        kind: ExprKind::Bareword(cls_clean),
                        line,
                    })
                }
                TokenKind::VarScalar(vn)
                    if !matches!(self.peek_at(1).kind, TokenKind::FatArrow) =>
                {
                    self.bump();
                    Some(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: vn,
                        },
                        line,
                    })
                }
                _ => None,
            };
            if let Some(invocant) = indirect_inv {
                return Some((|| {
                    let args = if self.at(&TokenKind::LParen) {
                        self.parse_paren_args()?
                    } else if self.starts_list_arg() {
                        flatten_comma(self.parse_expr(11)?)
                    } else {
                        Vec::new()
                    };
                    Ok(Expr {
                        kind: ExprKind::MethodCall {
                            invocant: Box::new(invocant),
                            method: MethodName::Static(word.to_owned()),
                            args,
                            super_call: false,
                        },
                        line,
                    })
                })());
            }
        }
        None
    }

    /// Detect `print $fh "hello"` or `print STDERR "err"` (where there is NO comma/operator after the handle).
    fn try_parse_print_fh(&mut self) -> Option<Expr> {
        let line = self.line();
        match &self.peek().kind {
            TokenKind::VarScalar(_) => {
                if self.peek_at_starts_print_arg(1) {
                    if let TokenKind::VarScalar(name) = self.bump().kind {
                        return Some(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name,
                            },
                            line,
                        });
                    }
                }
                None
            }
            TokenKind::Ident(_) | TokenKind::LBrace => self.try_parse_print_fh_cold(line),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    fn try_parse_print_fh_cold(&mut self, line: u32) -> Option<Expr> {
        match self.peek().kind.clone() {
            TokenKind::Ident(name) => {
                let is_std_fh = name == "STDOUT" || name == "STDERR" || name == "STDIN";
                let at_end = matches!(
                    self.peek_at(1).kind,
                    TokenKind::Semi | TokenKind::RParen | TokenKind::RBrace | TokenKind::Eof
                );
                let is_non_fh_word = matches!(
                    name.as_str(),
                    "not" | "and" | "or" | "xor" | "if" | "unless" | "while" | "until" | "for"
                        | "foreach" | "when" | "given" | "default" | "do" | "eval" | "sub" | "my"
                        | "our" | "local" | "state" | "undef" | "return" | "last" | "next"
                        | "redo" | "goto" | "map" | "grep" | "sort" | "scalar" | "ref" | "defined"
                        | "exists" | "delete" | "keys" | "values" | "each" | "q" | "qq" | "qw"
                        | "qx" | "qr" | "m" | "s" | "tr" | "y" | "package" | "use" | "no"
                        | "require" | "print" | "say" | "printf"
                ) || self.declared_subs.contains(&name)
                    || self.lex_subs.contains_key(&name)
                    || is_unparen_list_op(&name)
                    || is_unparen_unary_op(&name)
                    || is_zero_arg_builtin(&name)
                    || is_bare_zero_arg_builtin(&name);
                let next_is_indirect_invocant = !is_std_fh
                    && matches!(&self.peek_at(1).kind, TokenKind::Ident(next_w)
                        if !matches!(
                            self.peek_at(2).kind,
                            TokenKind::LParen | TokenKind::Arrow | TokenKind::FatArrow
                        )
                        && !self.is_declared_sub(next_w)
                        && !self.lex_subs.contains_key(next_w)
                        && !is_unparen_list_op(next_w)
                        && !is_unparen_unary_op(next_w)
                        && !is_zero_arg_builtin(next_w)
                        && !is_bare_zero_arg_builtin(next_w)
                        && !matches!(
                            next_w.as_str(),
                            "do" | "eval" | "evalbytes" | "require" | "sub" | "my" | "our"
                                | "local" | "state" | "undef" | "not" | "map" | "grep" | "sort"
                                | "scalar" | "ref" | "defined" | "exists" | "delete" | "keys"
                                | "values" | "each" | "q" | "qq" | "qw" | "qx" | "qr"
                                | "__LINE__" | "__FILE__" | "__PACKAGE__" | "__SUB__"
                        )
                    );
                if (is_std_fh && (self.peek_at_starts_print_arg(1) || at_end))
                    || (!is_non_fh_word
                        && !next_is_indirect_invocant
                        && !name.contains("::")
                        && !matches!(self.peek_at(1).kind, TokenKind::LParen)
                        && self.peek_at_starts_print_arg(1))
                {
                    self.bump();
                    return Some(Expr {
                        kind: ExprKind::Bareword(name),
                        line,
                    });
                }
            }
            TokenKind::LBrace => {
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
                        if let Ok(stmts) = self.parse_block() {
                            if self.starts_list_arg() {
                                let expr = if stmts.len() == 1 {
                                    if let StmtKind::Expr(e) = &stmts[0].kind {
                                        e.clone()
                                    } else {
                                        Expr { kind: ExprKind::DoBlock(stmts), line }
                                    }
                                } else {
                                    Expr { kind: ExprKind::DoBlock(stmts), line }
                                };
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

    fn try_parse_indirect_block_expr(&mut self, line: u32) -> Option<(Expr, Option<Expr>)> {
        if !self.at(&TokenKind::LBrace) {
            return None;
        }
        let mut depth = 0usize;
        let mut off = 0usize;
        let mut has_comma_or_fat = false;
        let mut has_semi = false;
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
                TokenKind::Comma | TokenKind::FatArrow if depth == 1 => {
                    has_comma_or_fat = true;
                }
                TokenKind::Semi if depth == 1 => {
                    has_semi = true;
                }
                TokenKind::Eof => break,
                _ => {}
            }
            off += 1;
        }
        let co = close_off?;
        if has_comma_or_fat || co <= 1 {
            return None;
        }
        let saved_pos = self.pos;
        let Ok(stmts) = self.parse_block() else {
            self.pos = saved_pos;
            return None;
        };
        let end_pos = self.pos;
        let block_expr = if stmts.len() == 1 {
            if let StmtKind::Expr(e) = &stmts[0].kind {
                e.clone()
            } else {
                Expr { kind: ExprKind::DoBlock(stmts), line }
            }
        } else {
            Expr { kind: ExprKind::DoBlock(stmts), line }
        };
        let hash_expr = if !has_semi {
            self.pos = saved_pos;
            let hr = self.parse_primary().ok().filter(|_| self.pos == end_pos);
            self.pos = end_pos;
            hr
        } else {
            None
        };
        Some((block_expr, hash_expr))
    }

    fn peek_at_starts_print_arg(&self, off: usize) -> bool {
        matches!(
            self.peek_at(off).kind,
            TokenKind::Str(_)
                | TokenKind::VStr(_)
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
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and"
                        | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x"
                        | "isa"
                )
        )
    }

    fn starts_term(&self) -> bool {
        match &self.peek().kind {
            TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_)
            | TokenKind::VStr(_)
            | TokenKind::InterpStr(_)
            | TokenKind::Qw(_)
            | TokenKind::Qx(_)
            | TokenKind::Regex(_)
            | TokenKind::Qr(_)
            | TokenKind::Subst(_)
            | TokenKind::Translit(_)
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
            | TokenKind::TildeDot
            | TokenKind::DotDotDot
            | TokenKind::DoubleColon => true,
            TokenKind::Star => matches!(
                self.peek_at(1).kind,
                TokenKind::Ident(_)
                    | TokenKind::Int(_)
                    | TokenKind::LBrace
                    | TokenKind::VarScalar(_)
                    | TokenKind::Dollar
                    | TokenKind::Star
            ),
            TokenKind::Amp => matches!(
                self.peek_at(1).kind,
                TokenKind::Ident(_) | TokenKind::VarScalar(_) | TokenKind::LBrace | TokenKind::Dollar
            ),
            TokenKind::Ident(w) => {
                self.declared_subs.contains(w)
                    || self.lex_subs.contains_key(w)
                    || !matches!(
                        w.as_str(),
                        "if" | "unless" | "while" | "until" | "for" | "foreach" | "when" | "and"
                            | "or" | "xor" | "eq" | "ne" | "lt" | "le" | "gt" | "ge" | "cmp" | "x"
                            | "isa" | "elsif" | "else"
                    )
            }
            _ => false,
        }
    }

    fn is_declared_sub(&self, word: &str) -> bool {
        if !self.lex_subs.is_empty() && !word.contains("::") {
            if let Some(entry) = self.lex_subs.get(word) {
                return self.declared_subs.contains(&entry.fq_name);
            }
        }
        if word.contains("::") {
            self.declared_subs.contains(word)
        } else if self.current_package == "main" {
            self.declared_subs.contains(word)
        } else {
            let fq = format!("{}::{}", self.current_package, word);
            self.declared_subs.contains(&fq)
        }
    }

    fn lookup_sub_proto(&self, word: &str) -> Option<&str> {
        if !self.lex_subs.is_empty() && !word.contains("::") {
            if let Some(entry) = self.lex_subs.get(word) {
                return self.sub_protos.get(&entry.fq_name).map(|s| s.as_str());
            }
        }
        if word.contains("::") {
            self.sub_protos.get(word).map(|s| s.as_str())
        } else if self.current_package == "main" {
            self.sub_protos.get(word).map(|s| s.as_str())
        } else {
            let fq = format!("{}::{}", self.current_package, word);
            self.sub_protos.get(&fq).map(|s| s.as_str())
        }
    }

    fn starts_list_arg(&self) -> bool {
        self.starts_term()
    }

    #[cold]
    #[inline(never)]
    fn push_experimental_warning(&mut self, msg: &str, line: u32) {
        let warn_stmt = Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("warn".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str(msg.to_owned()),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
            },
            line,
        };
        self.pending_begin_stmts.push(warn_stmt);
    }

    #[cold]
    #[inline(never)]
    fn push_after_warning(&mut self, msg: &str, line: u32) {
        let warn_stmt = Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("warn".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str(msg.to_owned()),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
            },
            line,
        };
        self.pending_after_stmts.push(warn_stmt);
    }

    #[cold]
    #[inline(never)]
    fn wrap_eval_with_features(&mut self, expr: Expr, line: u32) -> Expr {
        if !self.feature_signatures
            && !self.feature_declared_refs
            && !self.feature_refaliasing
            && !self.feature_try
            && !self.feature_postderef_qq
            && !self.feature_fc
            && !self.no_warn_illegalproto
            && self.lex_subs.is_empty()
        {
            return expr;
        }
        let mut feats: Vec<&str> = Vec::new();
        if self.feature_signatures {
            feats.push("'signatures'");
        }
        if self.feature_declared_refs {
            feats.push("'declared_refs'");
        }
        if self.feature_refaliasing {
            feats.push("'refaliasing'");
        }
        if self.feature_try {
            feats.push("'try'");
        }
        if self.feature_postderef_qq {
            feats.push("'postderef_qq'");
        }
        if self.feature_fc {
            feats.push("'fc'");
        }
        let mut prefix = if feats.is_empty() {
            String::new()
        } else {
            format!("use feature {}; ", feats.join(", "))
        };
        if self.feature_declared_refs && self.no_warn_declared_refs {
            prefix.push_str("no warnings 'experimental::declared_refs'; ");
        }
        if self.feature_refaliasing && self.no_warn_refaliasing {
            prefix.push_str("no warnings 'experimental::refaliasing'; ");
        }
        if self.no_warn_illegalproto {
            prefix.push_str("no warnings 'illegalproto'; ");
        }
        if self.no_warn_smartmatch {
            prefix.push_str("no warnings 'experimental::smartmatch'; ");
        }
        if !self.lex_subs.is_empty() {
            let eval_lit = match &expr.kind {
                ExprKind::Str(s) => Some(s.as_str()),
                _ => None,
            };
            let mut entries: Vec<(&String, &LexSubEntry)> = self
                .lex_subs
                .iter()
                .filter(|(k, _)| k.is_ascii())
                .collect();
            if !entries.is_empty() {
                entries.sort_by(|a, b| a.0.cmp(b.0));
                let mut unavail_warns: Vec<&str> = Vec::new();
                for (short, entry) in entries {
                    if let Some(pos) = entry.fq_name.rfind("::") {
                        let pkg = &entry.fq_name[..pos];
                        prefix.push_str("package ");
                        prefix.push_str(pkg);
                        prefix.push_str("; our sub ");
                        prefix.push_str(short);
                        prefix.push_str("; ");
                        if self.warn_closure_on
                            && entry.is_my
                            && entry.decl_anon_depth > 0
                            && self.anon_sub_depth > entry.decl_anon_depth
                        {
                            if let Some(code_s) = eval_lit {
                                let amp = format!("&{}", short);
                                if code_s.contains(&amp) {
                                    unavail_warns.push(short.as_str());
                                }
                            }
                        }
                    }
                }
                prefix.push_str("package ");
                prefix.push_str(&self.current_package);
                prefix.push_str("; ");
                for short in unavail_warns {
                    prefix.push_str("BEGIN { warn \"Subroutine \\\"&");
                    prefix.push_str(short);
                    prefix.push_str("\\\" is not available at \" . __FILE__ . \" line \" . __LINE__ . \".\\n\"; } ");
                }
            }
        }
        if let ExprKind::Str(s) = expr.kind {
            if s.is_empty() {
                return Expr {
                    kind: ExprKind::Str(s),
                    line,
                };
            }
            let out = if s.starts_with("#line ") {
                if let Some(nl) = s.find('\n') {
                    let mut r = String::with_capacity(s.len() + prefix.len());
                    r.push_str(&s[..=nl]);
                    r.push_str(&prefix);
                    r.push_str(&s[nl + 1..]);
                    r
                } else {
                    s
                }
            } else {
                let mut r = String::with_capacity(s.len() + prefix.len());
                r.push_str(&prefix);
                r.push_str(&s);
                r
            };
            return Expr {
                kind: ExprKind::Str(out),
                line,
            };
        }
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        let ev_var = format!("__perlrs_ev_{}", id);
        let nl_var = format!("__perlrs_nl_{}", id);
        let ev_ref = || Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: ev_var.clone(),
            },
            line,
        };
        let nl_ref = || Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: nl_var.clone(),
            },
            line,
        };
        let s1 = Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Assign,
                    lhs: Box::new(Expr {
                        kind: ExprKind::Decl {
                            kind: DeclKind::My,
                            target: Box::new(ev_ref()),
                            typed_pkg: None,
                        },
                        line,
                    }),
                    rhs: Box::new(expr),
                },
                line,
            }),
            line,
        };
        let is_empty_or_undef = Expr {
            kind: ExprKind::Binary {
                op: BinOp::Or,
                lhs: Box::new(Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Not,
                        operand: Box::new(Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("defined".to_owned()),
                                    line,
                                }),
                                args: vec![ev_ref()],
                                filehandle: None,
                            },
                            line,
                        }),
                    },
                    line,
                }),
                rhs: Box::new(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::StrEq,
                        lhs: Box::new(ev_ref()),
                        rhs: Box::new(Expr {
                            kind: ExprKind::Str(String::new()),
                            line,
                        }),
                    },
                    line,
                }),
            },
            line,
        };
        let starts_line_dir = Expr {
            kind: ExprKind::Binary {
                op: BinOp::StrEq,
                lhs: Box::new(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("substr".to_owned()),
                            line,
                        }),
                        args: vec![
                            ev_ref(),
                            Expr { kind: ExprKind::Int(0), line },
                            Expr { kind: ExprKind::Int(6), line },
                        ],
                        filehandle: None,
                    },
                    line,
                }),
                rhs: Box::new(Expr {
                    kind: ExprKind::Str("#line ".to_owned()),
                    line,
                }),
            },
            line,
        };
        let nl_plus_1 = Expr {
            kind: ExprKind::Binary {
                op: BinOp::Add,
                lhs: Box::new(nl_ref()),
                rhs: Box::new(Expr { kind: ExprKind::Int(1), line }),
            },
            line,
        };
        let insert_after_line = Expr {
            kind: ExprKind::DoBlock(vec![
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Decl {
                                    kind: DeclKind::My,
                                    target: Box::new(nl_ref()),
                                    typed_pkg: None,
                                },
                                line,
                            }),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Call {
                                    callee: Box::new(Expr {
                                        kind: ExprKind::Bareword("index".to_owned()),
                                        line,
                                    }),
                                    args: vec![
                                        ev_ref(),
                                        Expr {
                                            kind: ExprKind::Str("\n".to_owned()),
                                            line,
                                        },
                                    ],
                                    filehandle: None,
                                },
                                line,
                            }),
                        },
                        line,
                    }),
                    line,
                },
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::NumGe,
                                    lhs: Box::new(nl_ref()),
                                    rhs: Box::new(Expr { kind: ExprKind::Int(0), line }),
                                },
                                line,
                            }),
                            then_expr: Box::new(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::Concat,
                                    lhs: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Concat,
                                            lhs: Box::new(Expr {
                                                kind: ExprKind::Call {
                                                    callee: Box::new(Expr {
                                                        kind: ExprKind::Bareword("substr".to_owned()),
                                                        line,
                                                    }),
                                                    args: vec![
                                                        ev_ref(),
                                                        Expr { kind: ExprKind::Int(0), line },
                                                        nl_plus_1.clone(),
                                                    ],
                                                    filehandle: None,
                                                },
                                                line,
                                            }),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Str(prefix.clone()),
                                                line,
                                            }),
                                        },
                                        line,
                                    }),
                                    rhs: Box::new(Expr {
                                        kind: ExprKind::Call {
                                            callee: Box::new(Expr {
                                                kind: ExprKind::Bareword("substr".to_owned()),
                                                line,
                                            }),
                                            args: vec![ev_ref(), nl_plus_1],
                                            filehandle: None,
                                        },
                                        line,
                                    }),
                                },
                                line,
                            }),
                            else_expr: Box::new(ev_ref()),
                        },
                        line,
                    }),
                    line,
                },
            ]),
            line,
        };
        let prepend_prefix = Expr {
            kind: ExprKind::Binary {
                op: BinOp::Concat,
                lhs: Box::new(Expr {
                    kind: ExprKind::Str(prefix),
                    line,
                }),
                rhs: Box::new(ev_ref()),
            },
            line,
        };
        let s2 = Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Ternary {
                    cond: Box::new(is_empty_or_undef),
                    then_expr: Box::new(ev_ref()),
                    else_expr: Box::new(Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(starts_line_dir),
                            then_expr: Box::new(insert_after_line),
                            else_expr: Box::new(prepend_prefix),
                        },
                        line,
                    }),
                },
                line,
            }),
            line,
        };
        Expr {
            kind: ExprKind::DoBlock(vec![s1, s2]),
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_signature(&mut self) -> Result<Vec<SigParam>, String> {
        self.expect_token(&TokenKind::LParen, "'('")?;
        if self.eat(&TokenKind::RParen) {
            return Ok(Vec::new());
        }
        if self.at(&TokenKind::Comma) {
            return Err(format!(
                "syntax error at {} line {}, near \"(,\"",
                self.current_file,
                self.line()
            ));
        }
        let mut params: Vec<SigParam> = Vec::new();
        let mut seen_names: Vec<(VarSigil, String)> = Vec::new();
        let mut saw_optional = false;
        let mut saw_slurpy = false;
        let mut errors: Vec<String> = Vec::new();

        let mut closed_by_fused_tok = false;
        while !self.at(&TokenKind::RParen) && !self.at(&TokenKind::Eof) {
            let param_line = self.line();
            // Lexer fuses punctuation vars like `$)`, `$,`, `$=`, `$;`, `$$` into `VarScalar(")")` etc.
            let mut fused_eq = false;
            let mut fused_comma = false;
            let mut fused_rparen = false;
            let (sigil, name_opt, param_label): (VarSigil, Option<String>, String) = match self.peek().kind.clone() {
                TokenKind::VarScalar(n) => {
                    self.bump();
                    match n.as_str() {
                        ")" => {
                            fused_rparen = true;
                            (VarSigil::Scalar, None, "$".to_owned())
                        }
                        "," => {
                            fused_comma = true;
                            (VarSigil::Scalar, None, "$".to_owned())
                        }
                        "=" => {
                            fused_eq = true;
                            (VarSigil::Scalar, None, "$".to_owned())
                        }
                        ";" => {
                            self.skip_broken_signature_tail();
                            return Err(format!(
                                "Illegal operator following parameter in a subroutine signature at {} line {}, near \"($; \"\nsyntax error at {} line {}, near \"($; \"",
                                self.current_file, param_line, self.current_file, param_line
                            ));
                        }
                        "_" => {
                            return Err(format!(
                                "Can't use global $_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        "$" => {
                            return Err(format!(
                                "Illegal character following sigil in a subroutine signature at {} line {}, near \"($\"\nsyntax error at {} line {}, near \"$$) \"",
                                self.current_file, param_line, self.current_file, param_line
                            ));
                        }
                        _ if n.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) => {
                            return Err(format!(
                                "Illegal operator following parameter in a subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        _ => {
                            let lbl = format!("${}", n);
                            (VarSigil::Scalar, Some(n), lbl)
                        }
                    }
                }
                TokenKind::VarArray(n) => {
                    self.bump();
                    match n.as_str() {
                        ")" => {
                            fused_rparen = true;
                            (VarSigil::Array, None, "@".to_owned())
                        }
                        "," => {
                            fused_comma = true;
                            (VarSigil::Array, None, "@".to_owned())
                        }
                        "=" => {
                            fused_eq = true;
                            (VarSigil::Array, None, "@".to_owned())
                        }
                        "#" => {
                            return Err(format!(
                                "'#' not allowed immediately following a sigil in a subroutine signature at {} line {}, near \"(@\"",
                                self.current_file, param_line
                            ));
                        }
                        "_" => {
                            return Err(format!(
                                "Can't use global @_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        _ => {
                            let lbl = format!("@{}", n);
                            (VarSigil::Array, Some(n), lbl)
                        }
                    }
                }
                TokenKind::VarHash(n) => {
                    self.bump();
                    match n.as_str() {
                        ")" => {
                            fused_rparen = true;
                            (VarSigil::Hash, None, "%".to_owned())
                        }
                        "," => {
                            fused_comma = true;
                            (VarSigil::Hash, None, "%".to_owned())
                        }
                        "=" => {
                            fused_eq = true;
                            (VarSigil::Hash, None, "%".to_owned())
                        }
                        "#" => {
                            return Err(format!(
                                "'#' not allowed immediately following a sigil in a subroutine signature at {} line {}, near \"(%\"",
                                self.current_file, param_line
                            ));
                        }
                        "_" => {
                            return Err(format!(
                                "Can't use global %_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        _ => {
                            let lbl = format!("%{}", n);
                            (VarSigil::Hash, Some(n), lbl)
                        }
                    }
                }
                TokenKind::ArrayLastIdx(_) => {
                    return Err(format!(
                        "'#' not allowed immediately following a sigil in a subroutine signature at {} line {}, near \"($\"",
                        self.current_file, param_line
                    ));
                }
                TokenKind::Dollar => {
                    self.bump();
                    if let TokenKind::Ident(n) = self.peek().kind.clone() {
                        self.bump();
                        if n == "_" {
                            return Err(format!(
                                "Can't use global $_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        let lbl = format!("${}", n);
                        (VarSigil::Scalar, Some(n), lbl)
                    } else if matches!(self.peek().kind, TokenKind::Dollar | TokenKind::VarScalar(_)) {
                        return Err(format!(
                            "Illegal character following sigil in a subroutine signature at {} line {}, near \"($\"\nsyntax error at {} line {}, near \"$$) \"",
                            self.current_file, param_line, self.current_file, param_line
                        ));
                    } else {
                        (VarSigil::Scalar, None, "$".to_owned())
                    }
                }
                TokenKind::At => {
                    self.bump();
                    if let TokenKind::Ident(n) = self.peek().kind.clone() {
                        self.bump();
                        if n == "_" {
                            return Err(format!(
                                "Can't use global @_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        let lbl = format!("@{}", n);
                        (VarSigil::Array, Some(n), lbl)
                    } else {
                        (VarSigil::Array, None, "@".to_owned())
                    }
                }
                TokenKind::Percent => {
                    self.bump();
                    if self.peek().line > param_line
                        && self.percent_hash_lines.contains(&param_line)
                    {
                        let near = if params.is_empty() { "(%" } else { ", %" };
                        return Err(format!(
                            "'#' not allowed immediately following a sigil in a subroutine signature at {} line {}, near \"{}\"",
                            self.current_file, param_line, near
                        ));
                    }
                    if let TokenKind::Ident(n) = self.peek().kind.clone() {
                        self.bump();
                        if n == "_" {
                            return Err(format!(
                                "Can't use global %_ in subroutine signature at {} line {}",
                                self.current_file, param_line
                            ));
                        }
                        let lbl = format!("%{}", n);
                        (VarSigil::Hash, Some(n), lbl)
                    } else {
                        (VarSigil::Hash, None, "%".to_owned())
                    }
                }
                other => {
                    let tok_str = match &other {
                        TokenKind::Int(i) => i.to_string(),
                        TokenKind::Float(f) => f.to_string(),
                        TokenKind::Ident(s) => s.clone(),
                        _ => format!("{:?}", other),
                    };
                    let first_ch = tok_str.chars().next().unwrap_or('?');
                    if params.is_empty() {
                        return Err(format!(
                            "A signature parameter must start with '$', '@' or '%' at {} line {}, near \"({}\"",
                            self.current_file, param_line, first_ch
                        ));
                    } else {
                        return Err(format!(
                            "A signature parameter must start with '$', '@' or '%' at {} line {}, near \", {}\"\nsyntax error at {} line {}, near \", {}\"",
                            self.current_file, param_line, first_ch, self.current_file, param_line, tok_str
                        ));
                    }
                }
            };

            let mut default: Option<Option<Expr>> = None;
            let mut near_token = param_label.clone();

            if !fused_rparen && !fused_comma && (fused_eq || self.eat(&TokenKind::Eq)) {
                let is_empty_def = self.at(&TokenKind::Comma) || self.at(&TokenKind::RParen);
                if matches!(sigil, VarSigil::Array | VarSigil::Hash) {
                    if is_empty_def {
                        let sep = if self.at(&TokenKind::Comma) { "," } else { ") " };
                        errors.push(format!(
                            "A slurpy parameter may not have a default value at {} line {}, near \"={}\"\n",
                            self.current_file, param_line, sep
                        ));
                    } else {
                        let def_str = sig_tok_display(&self.peek().kind);
                        let _ = self.parse_expr(16)?;
                        let sep = if self.at(&TokenKind::Comma) { "," } else { ") " };
                        errors.push(format!(
                            "A slurpy parameter may not have a default value at {} line {}, near \"{}{}\"\n",
                            self.current_file, param_line, def_str, sep
                        ));
                    }
                } else if is_empty_def {
                    if name_opt.is_some() {
                        let sep = if self.at(&TokenKind::Comma) { "," } else { ") " };
                        errors.push(format!(
                            "Optional parameter lacks default expression at {} line {}, near \"={}\"\n",
                            self.current_file, param_line, sep
                        ));
                    } else {
                        default = Some(None);
                    }
                } else {
                    let def_str = sig_tok_display(&self.peek().kind);
                    let def_expr = self.parse_expr(16)?;
                    near_token = def_str;
                    default = Some(Some(def_expr));
                }
            }

            let sep = if fused_comma || self.at(&TokenKind::Comma) {
                ","
            } else {
                ") "
            };
            let is_slurpy = matches!(sigil, VarSigil::Array | VarSigil::Hash);
            if saw_slurpy {
                if is_slurpy {
                    errors.push(self.err_at_near2_joined(
                        "Multiple slurpy parameters not allowed",
                        param_line,
                        &param_label,
                        sep,
                    ));
                } else {
                    errors.push(self.err_at_near2_joined(
                        "Slurpy parameter not last",
                        param_line,
                        &near_token,
                        sep,
                    ));
                }
            } else if is_slurpy {
                saw_slurpy = true;
            } else if default.is_some() {
                saw_optional = true;
            } else if saw_optional {
                errors.push(self.err_at_near2_joined(
                    "Mandatory parameter follows optional parameter",
                    param_line,
                    &param_label,
                    sep,
                ));
            }

            if let Some(ref vname) = name_opt {
                if seen_names.iter().any(|(s, n)| *s == sigil && n == vname) {
                    let sch = match sigil {
                        VarSigil::Scalar => '$',
                        VarSigil::Array => '@',
                        VarSigil::Hash => '%',
                        _ => '$',
                    };
                    self.lex_warnings.push((
                        param_line,
                        format!(
                            "\"my\" variable {}{} masks earlier declaration in same scope",
                            sch, vname
                        ),
                    ));
                } else {
                    seen_names.push((sigil, vname.clone()));
                }
            }
            let kind = match sigil {
                VarSigil::Scalar => SigParamKind::Scalar {
                    name: name_opt,
                    default,
                },
                VarSigil::Array => SigParamKind::SlurpyArray { name: name_opt },
                VarSigil::Hash => SigParamKind::SlurpyHash { name: name_opt },
                _ => unreachable!(),
            };
            params.push(SigParam {
                kind,
                line: param_line,
            });

            if fused_rparen {
                closed_by_fused_tok = true;
                break;
            }
            if fused_comma {
                while self.eat(&TokenKind::Comma) {}
                continue;
            }
            if self.at(&TokenKind::RParen) {
                break;
            }
            if self.eat(&TokenKind::Comma) {
                while self.eat(&TokenKind::Comma) {}
                continue;
            }
            let bad_next = match &self.peek().kind {
                TokenKind::Int(i) => i.to_string(),
                TokenKind::Float(f) => f.to_string(),
                TokenKind::LBrace => "{ }".to_owned(),
                TokenKind::Semi => "; ".to_owned(),
                TokenKind::Ident(s) => s.clone(),
                TokenKind::PlusEq => "+=".to_owned(),
                TokenKind::MinusEq => "-=".to_owned(),
                TokenKind::StarEq => "*=".to_owned(),
                TokenKind::SlashEq => "/=".to_owned(),
                TokenKind::PercentEq => "%=".to_owned(),
                TokenKind::DotEq => ".=".to_owned(),
                TokenKind::XEq => "x=".to_owned(),
                TokenKind::AndAndEq => "&&=".to_owned(),
                TokenKind::OrOrEq => "||=".to_owned(),
                TokenKind::SlashSlashEq => "//=".to_owned(),
                other => format!("{:?}", other),
            };
            let near_frag = if bad_next == "; " {
                format!("({}; ", param_label)
            } else if matches!(
                self.peek().kind,
                TokenKind::PlusEq
                    | TokenKind::MinusEq
                    | TokenKind::StarEq
                    | TokenKind::SlashEq
                    | TokenKind::PercentEq
                    | TokenKind::DotEq
                    | TokenKind::XEq
                    | TokenKind::AndAndEq
                    | TokenKind::OrOrEq
                    | TokenKind::SlashSlashEq
            ) {
                let tail = match &self.peek_at(1).kind {
                    TokenKind::Int(i) => format!(" {}", i),
                    TokenKind::Float(f) => format!(" {}", f),
                    TokenKind::Ident(s) => format!(" {}", s),
                    _ => String::new(),
                };
                format!("({} {}{}", param_label, bad_next, tail)
            } else {
                format!("({} {}", param_label, bad_next)
            };
            let suffix = if self.in_eval || self.current_file.starts_with("(eval ") {
                String::new()
            } else {
                format!(
                    "\nExecution of {} aborted due to compilation errors.",
                    self.current_file
                )
            };
            self.skip_broken_signature_tail();
            return Err(format!(
                "Illegal operator following parameter in a subroutine signature at {} line {}, near \"{}\"\nsyntax error at {} line {}, near \"{}\"{}",
                self.current_file, param_line, near_frag, self.current_file, param_line, near_frag, suffix
            ));
        }

        if !closed_by_fused_tok {
            self.expect_token(&TokenKind::RParen, "')'")?;
        }
        if !errors.is_empty() {
            let mut joined = errors.join("");
            if joined.ends_with('\n') {
                joined.pop();
            }
            return Err(joined);
        }
        Ok(params)
    }

    #[cold]
    #[inline(never)]
    fn skip_broken_signature_tail(&mut self) {
        let mut pdepth = 1usize;
        while !self.at(&TokenKind::Eof) && pdepth > 0 {
            match self.peek().kind {
                TokenKind::LParen => pdepth += 1,
                TokenKind::RParen => pdepth -= 1,
                _ => {}
            }
            self.bump();
        }
        if self.at(&TokenKind::LBrace) {
            let mut bdepth = 0usize;
            while !self.at(&TokenKind::Eof) {
                match self.peek().kind {
                    TokenKind::LBrace => bdepth += 1,
                    TokenKind::RBrace => {
                        bdepth = bdepth.saturating_sub(1);
                        self.bump();
                        if bdepth == 0 {
                            break;
                        }
                        continue;
                    }
                    _ => {}
                }
                self.bump();
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn desugar_signature_body(
        &mut self,
        fq_name: &str,
        params: Vec<SigParam>,
        user_body: Vec<Stmt>,
        sub_line: u32,
    ) -> Vec<Stmt> {
        let mut min_args = 0usize;
        let mut scalar_count = 0usize;
        let mut has_slurpy = false;
        for p in &params {
            match &p.kind {
                SigParamKind::Scalar { default, .. } => {
                    scalar_count += 1;
                    if default.is_none() {
                        min_args += 1;
                    }
                }
                SigParamKind::SlurpyArray { .. } | SigParamKind::SlurpyHash { .. } => {
                    has_slurpy = true;
                }
            }
        }
        let max_args = if has_slurpy { None } else { Some(scalar_count) };
        let is_exact = max_args == Some(min_args);

        let make_caller_slice = |idx: i64, line: u32| Expr {
            kind: ExprKind::Slice {
                target: Box::new(Expr {
                    kind: ExprKind::List(vec![Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("caller".to_owned()),
                                line,
                            }),
                            args: Vec::new(),
                            filehandle: None,
                        },
                        line,
                    }]),
                    line,
                }),
                indices: Box::new(Expr {
                    kind: ExprKind::Int(idx),
                    line,
                }),
                is_hash: false,
                is_kv: false,
            },
            line,
        };

        let make_arity_die = |prefix: String, suffix: String, line: u32| -> Stmt {
            let scalar_args = Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("scalar".to_owned()),
                        line,
                    }),
                    args: vec![Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Array,
                            name: "_".to_owned(),
                        },
                        line,
                    }],
                    filehandle: None,
                },
                line,
            };
            let cat = |a: Expr, b: Expr| Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Concat,
                    lhs: Box::new(a),
                    rhs: Box::new(b),
                },
                line,
            };
            let msg = cat(
                cat(
                    cat(
                        cat(
                            cat(
                                Expr { kind: ExprKind::Str(prefix), line },
                                scalar_args,
                            ),
                            Expr { kind: ExprKind::Str(suffix), line },
                        ),
                        make_caller_slice(1, line),
                    ),
                    Expr { kind: ExprKind::Str(" line ".to_owned()), line },
                ),
                cat(
                    make_caller_slice(2, line),
                    Expr { kind: ExprKind::Str(".\n".to_owned()), line },
                ),
            );
            Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("die".to_owned()),
                            line,
                        }),
                        args: vec![msg],
                        filehandle: None,
                    },
                    line,
                }),
                line,
            }
        };

        let mut prologue: Vec<Stmt> = Vec::new();
        let arg_arr = |line: u32| Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Array,
                name: "_".to_owned(),
            },
            line,
        };

        // 1. Minimum argument count check
        if min_args > 0 {
            let expected_str = if is_exact {
                format!("; expected {}) at ", min_args)
            } else {
                format!("; expected at least {}) at ", min_args)
            };
            let die_stmt = make_arity_die(
                format!("Too few arguments for subroutine '{}' (got ", fq_name),
                expected_str,
                sub_line,
            );
            prologue.push(Stmt {
                kind: StmtKind::If {
                    cond: Box::new(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::NumLt,
                            lhs: Box::new(arg_arr(sub_line)),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Int(min_args as i64),
                                line: sub_line,
                            }),
                        },
                        line: sub_line,
                    }),
                    then_block: vec![die_stmt],
                    elsifs: Vec::new(),
                    else_block: None,
                },
                line: sub_line,
            });
        }

        // 2. Maximum argument count check
        if let Some(max_n) = max_args {
            let expected_str = if is_exact {
                format!("; expected {}) at ", max_n)
            } else {
                format!("; expected at most {}) at ", max_n)
            };
            let die_stmt = make_arity_die(
                format!("Too many arguments for subroutine '{}' (got ", fq_name),
                expected_str,
                sub_line,
            );
            prologue.push(Stmt {
                kind: StmtKind::If {
                    cond: Box::new(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::NumGt,
                            lhs: Box::new(arg_arr(sub_line)),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Int(max_n as i64),
                                line: sub_line,
                            }),
                        },
                        line: sub_line,
                    }),
                    then_block: vec![die_stmt],
                    elsifs: Vec::new(),
                    else_block: None,
                },
                line: sub_line,
            });
        }

        // If `user_body` contains nested named `sub` definitions (e.g. `sub t146 ($a = t146x()) { sub t146x { ... } }`),
        // hoist the `my` declarations AND the nested `SubDef`s before default evaluation so those nested subs
        // are already defined and capture the parameter lexicals when defaults run.
        // Do NOT clone `st` into a duplicate `BEGIN` block: `compile_stmt_sub_def` already registers
        // nested named subs at compile time (via `emit_named_closure_default_pad_begin_cold`), so cloning
        // would cause exponential 2^N AST duplication on nested signature subs (G55).
        let has_nested_subdef = user_body
            .iter()
            .any(|s| matches!(s.kind, StmtKind::SubDef { .. }));
        let mut remaining_body = Vec::new();
        if has_nested_subdef {
            for p in &params {
                let pline = p.line;
                let decl_var = match &p.kind {
                    SigParamKind::Scalar { name: Some(n), .. } => Some((VarSigil::Scalar, n.clone())),
                    SigParamKind::SlurpyArray { name: Some(n) } => Some((VarSigil::Array, n.clone())),
                    SigParamKind::SlurpyHash { name: Some(n) } => Some((VarSigil::Hash, n.clone())),
                    _ => None,
                };
                if let Some((sigil, vname)) = decl_var {
                    prologue.push(Stmt {
                        kind: StmtKind::Expr(Expr {
                            kind: ExprKind::Decl {
                                kind: DeclKind::My,
                                target: Box::new(Expr {
                                    kind: ExprKind::Var { sigil, name: vname },
                                    line: pline,
                                }),
                                typed_pkg: None,
                            },
                            line: pline,
                        }),
                        line: pline,
                    });
                }
            }
            for st in user_body {
                if matches!(st.kind, StmtKind::SubDef { .. }) {
                    prologue.push(st);
                } else {
                    remaining_body.push(st);
                }
            }
        } else {
            remaining_body = user_body;
        }

        let make_param_lhs = |sigil: VarSigil, vname: String, pline: u32| -> Expr {
            let var_expr = Expr {
                kind: ExprKind::Var { sigil, name: vname },
                line: pline,
            };
            if has_nested_subdef {
                var_expr
            } else {
                Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::My,
                        target: Box::new(var_expr),
                        typed_pkg: None,
                    },
                    line: pline,
                }
            }
        };

        // 3. Bind each parameter in order
        let mut idx = 0usize;
        for param in params {
            let pline = param.line;
            match param.kind {
                SigParamKind::Scalar { name, default } => {
                    let arg_i = Expr {
                        kind: ExprKind::Index {
                            target: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name: "_".to_owned(),
                                },
                                line: pline,
                            }),
                            index: Box::new(Expr {
                                kind: ExprKind::Int(idx as i64),
                                line: pline,
                            }),
                            is_hash: false,
                            is_arrow: false,
                        },
                        line: pline,
                    };
                    match (name, default) {
                        (Some(vname), None) => {
                            // Mandatory named scalar: `my $x = $_[idx];`
                            prologue.push(Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Binary {
                                        op: BinOp::Assign,
                                        lhs: Box::new(make_param_lhs(VarSigil::Scalar, vname, pline)),
                                        rhs: Box::new(arg_i),
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            });
                        }
                        (Some(vname), Some(def_opt)) => {
                            // Optional named scalar: `my $x = (@_ > idx ? $_[idx] : (def_expr));`
                            // When idx > 0, use `(@_[idx])[0]` so tied `@_` modified by an earlier
                            // default expression invokes FETCH properly (e.g. op/signatures.t t151).
                            let def_expr = def_opt.unwrap_or(Expr {
                                kind: ExprKind::Undef,
                                line: pline,
                            });
                            let fetched_arg = if idx > 0 {
                                Expr {
                                    kind: ExprKind::Index {
                                        target: Box::new(Expr {
                                            kind: ExprKind::List(vec![Expr {
                                                kind: ExprKind::Slice {
                                                    target: Box::new(arg_arr(pline)),
                                                    indices: Box::new(Expr {
                                                        kind: ExprKind::Int(idx as i64),
                                                        line: pline,
                                                    }),
                                                    is_hash: false,
                                                    is_kv: false,
                                                },
                                                line: pline,
                                            }]),
                                            line: pline,
                                        }),
                                        index: Box::new(Expr {
                                            kind: ExprKind::Int(0),
                                            line: pline,
                                        }),
                                        is_hash: false,
                                        is_arrow: false,
                                    },
                                    line: pline,
                                }
                            } else {
                                arg_i
                            };
                            let rhs = Expr {
                                kind: ExprKind::Ternary {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::NumGt,
                                            lhs: Box::new(arg_arr(pline)),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    then_expr: Box::new(fetched_arg),
                                    else_expr: Box::new(def_expr),
                                },
                                line: pline,
                            };
                            prologue.push(Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Binary {
                                        op: BinOp::Assign,
                                        lhs: Box::new(make_param_lhs(VarSigil::Scalar, vname, pline)),
                                        rhs: Box::new(rhs),
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            });
                        }
                        (None, Some(Some(def_expr))) => {
                            // Nameless optional with default expr: `if (@_ <= idx) { scalar(def_expr); }`
                            prologue.push(Stmt {
                                kind: StmtKind::If {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::NumLe,
                                            lhs: Box::new(arg_arr(pline)),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    then_block: vec![Stmt {
                                        kind: StmtKind::Expr(Expr {
                                            kind: ExprKind::Call {
                                                callee: Box::new(Expr {
                                                    kind: ExprKind::Bareword("scalar".to_owned()),
                                                    line: pline,
                                                }),
                                                args: vec![def_expr],
                                                filehandle: None,
                                            },
                                            line: pline,
                                        }),
                                        line: pline,
                                    }],
                                    elsifs: Vec::new(),
                                    else_block: None,
                                },
                                line: pline,
                            });
                        }
                        (None, None) | (None, Some(None)) => {}
                    }
                    idx += 1;
                }
                SigParamKind::SlurpyArray { name } => {
                    if let Some(vname) = name {
                        let rhs = if idx == 0 {
                            arg_arr(pline)
                        } else {
                            let slice_expr = Expr {
                                kind: ExprKind::Slice {
                                    target: Box::new(arg_arr(pline)),
                                    indices: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Range,
                                            lhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::ArrayLastIdx("_".to_owned()),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    is_hash: false,
                                    is_kv: false,
                                },
                                line: pline,
                            };
                            Expr {
                                kind: ExprKind::Ternary {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::NumGt,
                                            lhs: Box::new(arg_arr(pline)),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    then_expr: Box::new(slice_expr),
                                    else_expr: Box::new(Expr {
                                        kind: ExprKind::List(Vec::new()),
                                        line: pline,
                                    }),
                                },
                                line: pline,
                            }
                        };
                        prologue.push(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::Assign,
                                    lhs: Box::new(make_param_lhs(VarSigil::Array, vname, pline)),
                                    rhs: Box::new(rhs),
                                },
                                line: pline,
                            }),
                            line: pline,
                        });
                    }
                }
                SigParamKind::SlurpyHash { name } => {
                    // Check odd count: `if (@_ > idx && (@_ - idx) % 2 != 0) { die "Odd name/value argument for subroutine '...' at ..." }`
                    let rem_expr = if idx == 0 {
                        arg_arr(pline)
                    } else {
                        Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Sub,
                                lhs: Box::new(arg_arr(pline)),
                                rhs: Box::new(Expr {
                                    kind: ExprKind::Int(idx as i64),
                                    line: pline,
                                }),
                            },
                            line: pline,
                        }
                    };
                    let odd_cond = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::And,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::NumGt,
                                    lhs: Box::new(arg_arr(pline)),
                                    rhs: Box::new(Expr {
                                        kind: ExprKind::Int(idx as i64),
                                        line: pline,
                                    }),
                                },
                                line: pline,
                            }),
                            rhs: Box::new(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::NumNe,
                                    lhs: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Mod,
                                            lhs: Box::new(rem_expr),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Int(2),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    rhs: Box::new(Expr {
                                        kind: ExprKind::Int(0),
                                        line: pline,
                                    }),
                                },
                                line: pline,
                            }),
                        },
                        line: pline,
                    };
                    let cat = |a: Expr, b: Expr| Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Concat,
                            lhs: Box::new(a),
                            rhs: Box::new(b),
                        },
                        line: pline,
                    };
                    let odd_msg = cat(
                        cat(
                            cat(
                                Expr {
                                    kind: ExprKind::Str(format!(
                                        "Odd name/value argument for subroutine '{}' at ",
                                        fq_name
                                    )),
                                    line: pline,
                                },
                                make_caller_slice(1, pline),
                            ),
                            Expr {
                                kind: ExprKind::Str(" line ".to_owned()),
                                line: pline,
                            },
                        ),
                        cat(
                            make_caller_slice(2, pline),
                            Expr {
                                kind: ExprKind::Str(".\n".to_owned()),
                                line: pline,
                            },
                        ),
                    );
                    prologue.push(Stmt {
                        kind: StmtKind::If {
                            cond: Box::new(odd_cond),
                            then_block: vec![Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword("die".to_owned()),
                                            line: pline,
                                        }),
                                        args: vec![odd_msg],
                                        filehandle: None,
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            }],
                            elsifs: Vec::new(),
                            else_block: None,
                        },
                        line: pline,
                    });
                    if let Some(vname) = name {
                        let rhs = if idx == 0 {
                            arg_arr(pline)
                        } else {
                            let slice_expr = Expr {
                                kind: ExprKind::Slice {
                                    target: Box::new(arg_arr(pline)),
                                    indices: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Range,
                                            lhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::ArrayLastIdx("_".to_owned()),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    is_hash: false,
                                    is_kv: false,
                                },
                                line: pline,
                            };
                            Expr {
                                kind: ExprKind::Ternary {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::NumGt,
                                            lhs: Box::new(arg_arr(pline)),
                                            rhs: Box::new(Expr {
                                                kind: ExprKind::Int(idx as i64),
                                                line: pline,
                                            }),
                                        },
                                        line: pline,
                                    }),
                                    then_expr: Box::new(slice_expr),
                                    else_expr: Box::new(Expr {
                                        kind: ExprKind::List(Vec::new()),
                                        line: pline,
                                    }),
                                },
                                line: pline,
                            }
                        };
                        if has_nested_subdef {
                            // Snapshot `@_` slice into a temporary array first so commonality
                            // like `t161(1, k1 => $h{k2}, k2 => $h{k1})` reads values before `%h` is cleared.
                            let tmp_id = self.tmp_counter;
                            self.tmp_counter += 1;
                            let tmp_name = format!("__perlrs_sig_h_{}", tmp_id);
                            prologue.push(Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Binary {
                                        op: BinOp::Assign,
                                        lhs: Box::new(Expr {
                                            kind: ExprKind::Decl {
                                                kind: DeclKind::My,
                                                target: Box::new(Expr {
                                                    kind: ExprKind::Var {
                                                        sigil: VarSigil::Array,
                                                        name: tmp_name.clone(),
                                                    },
                                                    line: pline,
                                                }),
                                                typed_pkg: None,
                                            },
                                            line: pline,
                                        }),
                                        rhs: Box::new(rhs),
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            });
                            prologue.push(Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Binary {
                                        op: BinOp::Assign,
                                        lhs: Box::new(make_param_lhs(VarSigil::Hash, vname, pline)),
                                        rhs: Box::new(Expr {
                                            kind: ExprKind::Var {
                                                sigil: VarSigil::Array,
                                                name: tmp_name,
                                            },
                                            line: pline,
                                        }),
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            });
                        } else {
                            prologue.push(Stmt {
                                kind: StmtKind::Expr(Expr {
                                    kind: ExprKind::Binary {
                                        op: BinOp::Assign,
                                        lhs: Box::new(make_param_lhs(VarSigil::Hash, vname, pline)),
                                        rhs: Box::new(rhs),
                                    },
                                    line: pline,
                                }),
                                line: pline,
                            });
                        }
                    }
                }
            }
        }

        let has_rt_stmt = remaining_body.iter().any(|s| {
            !matches!(
                s.kind,
                StmtKind::PhaseBlock { .. }
                    | StmtKind::SubDef { .. }
                    | StmtKind::SubDecl { .. }
                    | StmtKind::Empty
            )
        });
        prologue.extend(remaining_body);
        if !has_rt_stmt {
            prologue.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Return(None),
                    line: sub_line,
                }),
                line: sub_line,
            });
        }
        prologue
    }

    #[inline(never)]
    fn parse_sub_source_with_context(&self, code: &str, base_line: u32) -> Result<Vec<Stmt>, String> {
        // Propagate parent nesting depth and cap recursive sub-parses (`s///e`, `(?{...})`,
        // interpolated expressions) to prevent native Rust stack overflow (G60).
        let next_sub_depth = self.sub_parse_depth.saturating_add(1);
        let next_expr_depth = self.expr_depth.saturating_add(1);
        let next_stmt_depth = self.stmt_depth.saturating_add(1);
        let next_block_depth = self.block_depth.saturating_add(1);
        if next_sub_depth > 32
            || next_expr_depth > 200
            || next_stmt_depth > 200
            || next_block_depth > 200
        {
            return Err(self.expr_depth_overflow_err());
        }
        let (mut tokens, data_section, _lex_warnings) =
            Lexer::new_with_utf8(code, self.utf8_mode).tokenize_all_with_warnings()?;
        let delta = base_line.saturating_sub(1);
        if delta > 0 {
            for t in &mut tokens {
                t.line = t.line.saturating_add(delta);
            }
        }
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::clone(&self.declared_subs),
            sub_protos: Rc::clone(&self.sub_protos),
            lex_subs: Rc::clone(&self.lex_subs),
            current_package: self.current_package.clone(),
            current_file: self.current_file.clone(),
            expr_depth: next_expr_depth,
            stmt_depth: next_stmt_depth,
            block_depth: next_block_depth,
            sub_parse_depth: next_sub_depth,
            declared_ref_nodes: Rc::clone(&self.declared_ref_nodes),
            brace_deref_depth: self.brace_deref_depth,
            tmp_counter: self.tmp_counter,
            feature_evalbytes: self.feature_evalbytes,
            feature_fc: self.feature_fc,
            feature_state: self.feature_state,
            feature_say: self.feature_say,
            feature_try: self.feature_try,
            feature_signatures: self.feature_signatures,
            feature_declared_refs: self.feature_declared_refs,
            feature_refaliasing: self.feature_refaliasing,
            feature_postderef_qq: self.feature_postderef_qq,
            feature_bitwise: self.feature_bitwise,
            feature_unicode_strings: self.feature_unicode_strings,
            no_warn_declared_refs: self.no_warn_declared_refs,
            no_warn_refaliasing: self.no_warn_refaliasing,
            no_warn_illegalproto: self.no_warn_illegalproto,
            no_warn_smartmatch: self.no_warn_smartmatch,
            warn_redefine_on: self.warn_redefine_on,
            no_warn_redefine: self.no_warn_redefine,
            warn_closure_on: self.warn_closure_on,
            in_locale: self.in_locale,
            re_default_charset: self.re_default_charset,
            re_debug_parse: self.re_debug_parse,
            utf8_mode: self.utf8_mode,
            anon_sub_depth: self.anon_sub_depth,
            has_line_file_directive: self.has_line_file_directive,
            defined_formats: HashSet::new(),
            declared_packages: Rc::clone(&self.declared_packages),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: self.begin_count,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: HashSet::new(),
            lexical_hashes: HashSet::new(),
            lexical_arrays: HashSet::new(),
            has_non_pragma_import: false,
            in_eval: false,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: self.has_use_overload,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: self.begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let mut stmts = Vec::new();
        while !parser.at(&TokenKind::Eof) {
            if parser.eat(&TokenKind::Semi) {
                continue;
            }
            let stmt = parser.parse_stmt()?;
            if !parser.pending_begin_stmts.is_empty() {
                stmts.append(&mut parser.pending_begin_stmts);
            }
            stmts.push(stmt);
            if !parser.pending_after_stmts.is_empty() {
                stmts.append(&mut parser.pending_after_stmts);
            }
        }
        if !parser.deferred_errors.is_empty() {
            return Err(parser.format_deferred_errors_cold());
        }
        Ok(stmts)
    }

    #[inline(never)]
    fn parse_sub_expr_with_context(&self, code: &str, base_line: u32) -> Result<Expr, String> {
        let next_sub_depth = self.sub_parse_depth.saturating_add(1);
        let next_expr_depth = self.expr_depth.saturating_add(1);
        let next_stmt_depth = self.stmt_depth.saturating_add(1);
        let next_block_depth = self.block_depth.saturating_add(1);
        if next_sub_depth > 32
            || next_expr_depth > 200
            || next_stmt_depth > 200
            || next_block_depth > 200
        {
            return Err(self.expr_depth_overflow_err());
        }
        let (mut tokens, data_section) =
            Lexer::new_with_utf8(code, self.utf8_mode).tokenize_all()?;
        let delta = base_line.saturating_sub(1);
        if delta > 0 {
            for t in &mut tokens {
                t.line = t.line.saturating_add(delta);
            }
        }
        let mut parser = Self {
            tokens,
            pos: 0,
            data_section,
            declared_subs: Rc::clone(&self.declared_subs),
            sub_protos: Rc::clone(&self.sub_protos),
            lex_subs: Rc::clone(&self.lex_subs),
            current_package: self.current_package.clone(),
            current_file: self.current_file.clone(),
            expr_depth: next_expr_depth,
            stmt_depth: next_stmt_depth,
            block_depth: next_block_depth,
            sub_parse_depth: next_sub_depth,
            declared_ref_nodes: Rc::clone(&self.declared_ref_nodes),
            brace_deref_depth: self.brace_deref_depth,
            tmp_counter: self.tmp_counter,
            feature_evalbytes: self.feature_evalbytes,
            feature_fc: self.feature_fc,
            feature_state: self.feature_state,
            feature_say: self.feature_say,
            feature_try: self.feature_try,
            feature_signatures: self.feature_signatures,
            feature_declared_refs: self.feature_declared_refs,
            feature_refaliasing: self.feature_refaliasing,
            feature_postderef_qq: self.feature_postderef_qq,
            feature_bitwise: self.feature_bitwise,
            feature_unicode_strings: self.feature_unicode_strings,
            no_warn_declared_refs: self.no_warn_declared_refs,
            no_warn_refaliasing: self.no_warn_refaliasing,
            no_warn_illegalproto: self.no_warn_illegalproto,
            no_warn_smartmatch: self.no_warn_smartmatch,
            warn_redefine_on: self.warn_redefine_on,
            no_warn_redefine: self.no_warn_redefine,
            warn_closure_on: self.warn_closure_on,
            in_locale: self.in_locale,
            re_default_charset: self.re_default_charset,
            re_debug_parse: self.re_debug_parse,
            utf8_mode: self.utf8_mode,
            anon_sub_depth: self.anon_sub_depth,
            has_line_file_directive: self.has_line_file_directive,
            defined_formats: HashSet::new(),
            declared_packages: Rc::clone(&self.declared_packages),
            typed_my_classes: Vec::new(),
            typed_var_types: HashMap::new(),
            begin_count: self.begin_count,
            pending_begin_stmts: Vec::new(),
            pending_after_stmts: Vec::new(),
            lex_warnings: Vec::new(),
            deferred_errors: Vec::new(),
            lexical_scalars: HashSet::new(),
            lexical_hashes: HashSet::new(),
            lexical_arrays: HashSet::new(),
            has_non_pragma_import: false,
            in_eval: false,
            pending_use_modules: Vec::new(),
            percent_hash_lines: Vec::new(),
            raw_sub_protos: HashMap::new(),
            has_use_overload: false,
            source_chars: Vec::new(),
            token_spans: Vec::new(),
            begin_require_resolver: self.begin_require_resolver,
            in_use_constant_args: false,
            suppress_fc_slash_dual: false,
            current_min_bp: 0,
        };
        let expr = parser.parse_expr(0)?;
        if !parser.deferred_errors.is_empty() {
            return Err(parser.format_deferred_errors_cold());
        }
        if !parser.at(&TokenKind::Eof) {
            return Err(format!(
                "Syntax error near {:?} at line {}",
                parser.peek().kind,
                parser.peek().line
            ));
        }
        Ok(expr)
    }

    #[cold]
    #[inline(never)]
    fn build_interp_str_with_charnames_cold(
        &mut self,
        raw_parts: Vec<RawInterpPart>,
        base_line: u32,
    ) -> Result<Expr, String> {
        let mk_var = |name: String, line: u32| Expr {
            kind: ExprKind::Var { sigil: VarSigil::Scalar, name },
            line,
        };
        let mk_str = |s: String, line: u32| Expr { kind: ExprKind::Str(s), line };
        let mk_call = |callee: Expr, args: Vec<Expr>, line: u32| Expr {
            kind: ExprKind::Call { callee: Box::new(callee), args, filehandle: None },
            line,
        };
        let mk_assign = |lhs: Expr, rhs: Expr, line: u32| Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Binary { op: BinOp::Assign, lhs: Box::new(lhs), rhs: Box::new(rhs) },
                line,
            }),
            line,
        };
        let mk_my = |target: Expr, line: u32| Expr {
            kind: ExprKind::Decl { kind: DeclKind::My, target: Box::new(target), typed_pkg: None },
            line,
        };
        let mk_upgrade = |v: Expr, line: u32| Stmt {
            kind: StmtKind::Expr(mk_call(
                Expr { kind: ExprKind::Bareword("utf8::upgrade".to_owned()), line },
                vec![v],
                line,
            )),
            line,
        };

        Rc::make_mut(&mut self.declared_subs).insert("utf8::upgrade".to_owned());
        let mut out = Vec::with_capacity(raw_parts.len());
        let mut cur_line = base_line;
        for part in raw_parts {
            match part {
                RawInterpPart::Lit(s) => {
                    cur_line = cur_line
                        .saturating_add(s.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Lit(s));
                }
                RawInterpPart::VarScalar(name) => out.push(InterpPart::Expr(mk_var(name, cur_line))),
                RawInterpPart::VarArray(name) => out.push(InterpPart::Expr(Expr {
                    kind: ExprKind::Var { sigil: VarSigil::Array, name },
                    line: cur_line,
                })),
                RawInterpPart::ExprCode(code) => {
                    let expr = self.parse_sub_expr_with_context(&code, cur_line)?;
                    cur_line = cur_line
                        .saturating_add(code.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Expr(expr));
                }
                RawInterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
                RawInterpPart::Utf8Mark => {}
                RawInterpPart::CustomCharName(name) => {
                    let id = self.tmp_counter;
                    self.tmp_counter += 1;
                    let gname = format!("main::__perlrs_cname_v_{}", id);
                    let cb_var = mk_var(format!("__perlrs_cname_cb_{}", id), cur_line);
                    let gvar = mk_var(gname.clone(), cur_line);
                    let hh_charnames = Expr {
                        kind: ExprKind::Index {
                            target: Box::new(Expr {
                                kind: ExprKind::Var { sigil: VarSigil::Hash, name: "^H".to_owned() },
                                line: cur_line,
                            }),
                            index: Box::new(mk_str("charnames".to_owned(), cur_line)),
                            is_hash: true,
                            is_arrow: false,
                        },
                        line: cur_line,
                    };
                    let ref_check = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::StrEq,
                            lhs: Box::new(mk_call(
                                Expr { kind: ExprKind::Bareword("ref".to_owned()), line: cur_line },
                                vec![cb_var.clone()],
                                cur_line,
                            )),
                            rhs: Box::new(mk_str("CODE".to_owned(), cur_line)),
                        },
                        line: cur_line,
                    };
                    let resolved = Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(ref_check),
                            then_expr: Box::new(mk_call(
                                cb_var.clone(),
                                vec![mk_str(name.clone(), cur_line)],
                                cur_line,
                            )),
                            else_expr: Box::new(mk_str(format!("N{{{}}}", name), cur_line)),
                        },
                        line: cur_line,
                    };
                    self.pending_begin_stmts.push(Stmt {
                        kind: StmtKind::PhaseBlock {
                            phase: "BEGIN".to_owned(),
                            body: vec![
                                mk_assign(mk_my(cb_var, cur_line), hh_charnames, cur_line),
                                mk_assign(gvar.clone(), resolved, cur_line),
                                mk_upgrade(gvar, cur_line),
                            ],
                        },
                        line: cur_line,
                    });
                    out.push(InterpPart::Expr(mk_var(gname, cur_line)));
                }
            }
        }
        if self.in_locale {
            self.strip_locale_fc_sentinel_cold(&mut out);
        }
        let inner = if out.len() == 1 {
            match out.into_iter().next().unwrap() {
                InterpPart::Lit(s) => mk_str(s, base_line),
                other => Expr { kind: ExprKind::InterpStr(vec![other]), line: base_line },
            }
        } else {
            Expr { kind: ExprKind::InterpStr(out), line: base_line }
        };
        let uid = self.tmp_counter;
        self.tmp_counter += 1;
        let uvar = mk_var(format!("__perlrs_u8_{}", uid), base_line);
        Ok(Expr {
            kind: ExprKind::DoBlock(vec![
                mk_assign(mk_my(uvar.clone(), base_line), inner, base_line),
                mk_upgrade(uvar.clone(), base_line),
                Stmt { kind: StmtKind::Expr(uvar), line: base_line },
            ]),
            line: base_line,
        })
    }

    fn convert_raw_interp(&self, raw_parts: Vec<RawInterpPart>, base_line: u32) -> Result<Vec<InterpPart>, String> {
        if self.feature_postderef_qq {
            return self.convert_raw_interp_postderef_qq(raw_parts, base_line);
        }
        let mut out = Vec::with_capacity(raw_parts.len());
        let mut cur_line = base_line;
        for part in raw_parts {
            match part {
                RawInterpPart::Lit(s) => {
                    cur_line = cur_line.saturating_add(s.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Lit(s));
                }
                RawInterpPart::VarScalar(name) => out.push(InterpPart::Expr(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    },
                    line: cur_line,
                })),
                RawInterpPart::VarArray(name) => out.push(InterpPart::Expr(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Array,
                        name,
                    },
                    line: cur_line,
                })),
                RawInterpPart::ExprCode(code) => {
                    let expr = self.parse_sub_expr_with_context(&code, cur_line)?;
                    cur_line = cur_line.saturating_add(code.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Expr(expr));
                }
                RawInterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
                RawInterpPart::CustomCharName(name) => {
                    out.push(InterpPart::Lit(format!("N{{{}}}", name)));
                }
                RawInterpPart::Utf8Mark => {}
            }
        }
        if self.in_locale {
            self.strip_locale_fc_sentinel_cold(&mut out);
        }
        Ok(out)
    }

    #[cold]
    #[inline(never)]
    fn strip_locale_fc_sentinel_cold(&self, parts: &mut Vec<InterpPart>) {
        // Under `use locale`, `\F$x` produces `[CaseMode(LowerAll), Lit("\u{FDD0}\u{FDD1}FC\u{FDD0}"), Expr(e), ...]`.
        // Drop the internal foldcase sentinel so compiler.rs routes the single-expr `\F$x` through `BuiltinId::Fc`
        // (preserving locale taint semantics).
        let mut fc_idx: Option<usize> = None;
        let mut non_empty_count = 0usize;
        let mut saw_lower = false;
        let mut saw_expr = false;
        for (idx, p) in parts.iter().enumerate() {
            match p {
                InterpPart::Lit(s) if s.is_empty() => {}
                InterpPart::Lit(s) if s == "\u{FDD0}\u{FDD1}FC\u{FDD0}" && saw_lower && fc_idx.is_none() => {
                    fc_idx = Some(idx);
                }
                InterpPart::CaseMode(CaseMode::LowerAll) if non_empty_count == 0 => {
                    saw_lower = true;
                    non_empty_count += 1;
                }
                InterpPart::Expr(_) if saw_lower && fc_idx.is_some() && !saw_expr => {
                    saw_expr = true;
                    non_empty_count += 1;
                }
                InterpPart::CaseMode(CaseMode::End) if saw_expr => {}
                _ => return,
            }
        }
        if saw_expr {
            if let Some(idx) = fc_idx {
                parts.remove(idx);
            }
        }
    }

    #[inline(never)]
    fn update_use_pragma_flags_cold(&mut self, module: &str, negated: bool, args: Option<&Expr>) {
        if module == "locale" {
            self.in_locale = !negated;
            return;
        }
        if module == "re" {
            self.update_use_re_charset_cold(negated, args);
            return;
        }
        if let Some(expr) = args {
            let items = flatten_comma(expr.clone());
            for it in items {
                let mut names_vec = Vec::new();
                match it.kind {
                    ExprKind::Str(n) | ExprKind::Bareword(n) => names_vec.push(n),
                    ExprKind::Qw(ns) => names_vec.extend(ns),
                    _ => {}
                }
                for n in names_vec {
                    match n.as_str() {
                        "all" | "experimental" => {
                            self.no_warn_declared_refs = negated;
                            self.no_warn_refaliasing = negated;
                            self.no_warn_smartmatch = negated;
                            if n == "all" {
                                self.no_warn_illegalproto = negated;
                                self.warn_redefine_on = !negated;
                                self.no_warn_redefine = negated;
                                self.warn_closure_on = !negated;
                            }
                        }
                        "redefine" => {
                            self.warn_redefine_on = !negated;
                            self.no_warn_redefine = negated;
                        }
                        "closure" => {
                            self.warn_closure_on = !negated;
                        }
                        "experimental::declared_refs" => {
                            self.no_warn_declared_refs = negated;
                        }
                        "experimental::refaliasing" => {
                            self.no_warn_refaliasing = negated;
                        }
                        "experimental::smartmatch" => {
                            self.no_warn_smartmatch = negated;
                        }
                        "illegalproto" | "syntax" => {
                            self.no_warn_illegalproto = negated;
                        }
                        _ => {}
                    }
                }
            }
        } else if negated {
            self.no_warn_declared_refs = true;
            self.no_warn_refaliasing = true;
            self.no_warn_illegalproto = true;
            self.no_warn_smartmatch = true;
            self.warn_redefine_on = false;
            self.no_warn_redefine = true;
            self.warn_closure_on = false;
        } else {
            self.warn_redefine_on = true;
            self.no_warn_redefine = false;
            self.warn_closure_on = true;
        }
    }

    #[cold]
    #[inline(never)]
    fn finish_hashref_primary_cold(&mut self, inner: Expr, line: u32) -> Result<Expr, String> {
        if self.eat(&TokenKind::Semi) {
            let file = self.current_file.clone();
            if self.eat(&TokenKind::RBrace) {
                let err_line = self.line();
                self.deferred_errors.push((
                    err_line,
                    format!("syntax error at {} line {}, near \"; }}\"", file, err_line),
                ));
                return Ok(Expr {
                    kind: ExprKind::HashRef(flatten_comma(inner)),
                    line,
                });
            }
            if let TokenKind::Ident(tok) = self.peek().kind.clone() {
                let tok_line = self.line();
                self.deferred_errors.push((
                    tok_line,
                    format!("syntax error at {} line {}, near \"{}\"", file, tok_line, tok),
                ));
                let mut brace_depth = 0usize;
                let mut paren_depth = 0usize;
                let mut prev_ident: Option<String> = None;
                while !self.at(&TokenKind::Eof) {
                    match self.peek().kind.clone() {
                        TokenKind::LBrace => {
                            brace_depth += 1;
                            prev_ident = None;
                            self.bump();
                        }
                        TokenKind::LParen => {
                            paren_depth += 1;
                            prev_ident = None;
                            self.bump();
                        }
                        TokenKind::RParen => {
                            paren_depth = paren_depth.saturating_sub(1);
                            prev_ident = None;
                            self.bump();
                        }
                        TokenKind::Ident(w) => {
                            prev_ident = Some(w);
                            self.bump();
                        }
                        TokenKind::RBrace => {
                            if brace_depth > 0 {
                                brace_depth -= 1;
                                prev_ident = None;
                                self.bump();
                            } else {
                                let rb_line = self.line();
                                if paren_depth > 0 {
                                    if let Some(ref pi) = prev_ident {
                                        self.deferred_errors.push((
                                            rb_line,
                                            format!(
                                                "syntax error at {} line {}, near \"{}}}\"",
                                                file, rb_line, pi
                                            ),
                                        ));
                                    }
                                }
                                self.bump();
                                break;
                            }
                        }
                        _ => {
                            prev_ident = None;
                            self.bump();
                        }
                    }
                }
                return Ok(Expr {
                    kind: ExprKind::HashRef(flatten_comma(inner)),
                    line,
                });
            }
            let err_line = self.line();
            self.deferred_errors.push((
                err_line,
                format!("syntax error at {} line {}, near \";\"", file, err_line),
            ));
            while !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
                self.bump();
            }
            self.eat(&TokenKind::RBrace);
            return Ok(Expr {
                kind: ExprKind::HashRef(flatten_comma(inner)),
                line,
            });
        }
        self.expect_token(&TokenKind::RBrace, "'}'")?;
        Ok(Expr {
            kind: ExprKind::HashRef(flatten_comma(inner)),
            line,
        })
    }

    #[cold]
    #[inline(never)]
    fn handle_unmatched_rbrace_cold(&mut self) {
        let rb_line = self.line();
        self.bump();
        self.deferred_errors.push((
            rb_line,
            format!(
                "Unmatched right curly bracket at {} line {}, at end of line",
                self.current_file, rb_line
            ),
        ));
    }

    #[inline(never)]
    fn convert_raw_interp_regex_ctx(
        &self,
        raw_parts: Vec<RawInterpPart>,
        base_line: u32,
    ) -> Result<Vec<InterpPart>, String> {
        let mut out = Vec::with_capacity(raw_parts.len());
        let mut cur_line = base_line;
        for part in raw_parts {
            match part {
                RawInterpPart::Lit(s) => {
                    cur_line = cur_line.saturating_add(s.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Lit(s));
                }
                RawInterpPart::VarScalar(name) => out.push(InterpPart::Expr(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name,
                    },
                    line: cur_line,
                })),
                RawInterpPart::VarArray(name) => out.push(InterpPart::Expr(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Array,
                        name,
                    },
                    line: cur_line,
                })),
                RawInterpPart::ExprCode(code) => {
                    let expr = self.parse_sub_expr_with_context(&code, cur_line)?;
                    cur_line = cur_line.saturating_add(code.bytes().filter(|&b| b == b'\n').count() as u32);
                    out.push(InterpPart::Expr(expr));
                }
                RawInterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
                RawInterpPart::CustomCharName(name) => {
                    out.push(InterpPart::Lit(format!("N{{{}}}", name)));
                }
                RawInterpPart::Utf8Mark => {}
            }
        }
        Ok(out)
    }

    #[inline(never)]
    fn tokenize_and_convert_regex_interp(&self, pat: &str, base_line: u32) -> Result<Vec<InterpPart>, String> {
        // Literal `(?{...})` / `(??{...})` / `(?(?{...})...)` blocks have already been
        // replaced with inert `\x01REEVAL:<idx>\x01` / `\x01REPOST:<idx>\x01` /
        // `\x01RECOND:<idx>\x01` placeholders before interpolation tokenization.
        crate::lexer::check_unclosed_dollar_brace_cold(pat, base_line)?;
        let raw = crate::lexer::tokenize_interp_regex(pat);
        self.convert_raw_interp_regex_ctx(raw, base_line)
    }

    #[cold]
    #[inline(never)]
    fn diagnose_unclosed_re_code_block(&self, pattern: &str, base_line: u32) -> Option<String> {
        let code_start = pattern
            .rfind("(??{")
            .map(|i| i + 4)
            .into_iter()
            .chain(pattern.rfind("(?{").map(|i| i + 3))
            .max()?;
        let trailing = &pattern[code_start..];
        let line_off = pattern[..code_start].bytes().filter(|&b| b == b'\n').count() as u32;
        if let Err(sub_err) =
            self.parse_sub_source_with_context(trailing, base_line.saturating_add(line_off))
        {
            if !sub_err.contains("at EOF")
                && !sub_err.contains("at end of line")
                && !sub_err.contains("Unexpected token Eof")
            {
                return Some(sub_err);
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn escape_re_sentinel_bytes(s: &str) -> std::borrow::Cow<'_, str> {
        if !s.as_bytes().contains(&0x01) {
            return std::borrow::Cow::Borrowed(s);
        }
        let mut out = String::with_capacity(s.len() + 4);
        for ch in s.chars() {
            if ch == '\x01' {
                out.push_str("\x01\x01");
            } else {
                out.push(ch);
            }
        }
        std::borrow::Cow::Owned(out)
    }

    #[cold]
    #[inline(never)]
    fn extract_and_parse_re_code_blocks(
        &self,
        pattern: &str,
        interpolate: bool,
        flags: &str,
        base_line: u32,
        display_pattern: Option<&str>,
    ) -> Result<(String, Vec<ReCodeBlock>), String> {
        if !pattern.contains("(?{") && !pattern.contains("(??{") {
            return Ok((pattern.to_owned(), Vec::new()));
        }
        let spans = match crate::lexer::find_re_code_blocks(pattern, flags, interpolate, base_line) {
            Ok(s) => s,
            Err(err) => {
                if err.starts_with("Missing right curly or square bracket") {
                    if let Some(sub_err) =
                        self.diagnose_unclosed_re_code_block(pattern, base_line)
                    {
                        return Err(sub_err);
                    }
                }
                return Err(err);
            }
        };
        if spans.is_empty() {
            return Ok((pattern.to_owned(), Vec::new()));
        }
        let display_spans = display_pattern.and_then(|dp| {
            crate::lexer::find_re_code_blocks(dp, flags, interpolate, base_line)
                .ok()
                .filter(|ds| ds.len() == spans.len())
        });
        let mut new_pattern = String::with_capacity(pattern.len());
        let mut code_blocks = Vec::with_capacity(spans.len());
        let mut cursor = 0usize;
        for (sp_idx, sp) in spans.into_iter().enumerate() {
            let raw_code = &pattern[sp.code_start..sp.code_end];
            let block_line = base_line.saturating_add(sp.line_offset);
            let stmts = match self.parse_sub_source_with_context(raw_code, block_line) {
                Ok(s) => s,
                Err(err) => {
                    return Err(adjust_re_code_unrec_err_cold(
                        err,
                        pattern,
                        sp.start,
                        sp.code_start,
                        block_line,
                    ));
                }
            };
            let idx = code_blocks.len();
            if sp.kind == crate::lexer::ReCodeBlockKind::CondPost {
                // Perl 5.34.1 rejects (?(??{...})) as "Unknown switch condition (?(...))".
                // Leave it verbatim so regex_engine emits the exact diagnostic.
                new_pattern.push_str(&Self::escape_re_sentinel_bytes(&pattern[cursor..sp.end]));
                cursor = sp.end;
                continue;
            }
            let (is_postponed, is_cond, tag) = match sp.kind {
                crate::lexer::ReCodeBlockKind::Eval => (false, false, "REEVAL"),
                crate::lexer::ReCodeBlockKind::Post => (true, false, "REPOST"),
                crate::lexer::ReCodeBlockKind::CondEval => (false, true, "RECOND"),
                crate::lexer::ReCodeBlockKind::CondPost => unreachable!(),
            };
            let display_code = match (&display_spans, display_pattern) {
                (Some(ds), Some(dp)) => dp[ds[sp_idx].code_start..ds[sp_idx].code_end].to_owned(),
                _ => raw_code.to_owned(),
            };
            code_blocks.push(ReCodeBlock {
                stmts,
                is_postponed,
                is_cond,
                line: block_line,
                raw_code: display_code,
                from_literal: true,
            });
            new_pattern.push_str(&Self::escape_re_sentinel_bytes(&pattern[cursor..sp.start]));
            if is_cond {
                new_pattern.push('(');
            }
            new_pattern.push('\x01');
            new_pattern.push_str(tag);
            new_pattern.push(':');
            new_pattern.push_str(&idx.to_string());
            new_pattern.push('\x01');
            if is_cond {
                new_pattern.push(')');
            }
            cursor = sp.end;
        }
        new_pattern.push_str(&Self::escape_re_sentinel_bytes(&pattern[cursor..]));
        Ok((new_pattern, code_blocks))
    }

    #[cold]
    #[inline(never)]
    fn update_use_re_charset_cold(&mut self, negated: bool, args: Option<&Expr>) {
        let Some(expr) = args else {
            if negated {
                self.re_default_charset = None;
                self.re_debug_parse = false;
            }
            return;
        };
        let mut specs: Vec<String> = Vec::new();
        for it in flatten_comma(expr.clone()) {
            match it.kind {
                ExprKind::Str(n) | ExprKind::Bareword(n) => specs.push(n),
                ExprKind::Qw(ns) => specs.extend(ns),
                _ => {}
            }
        }
        let mut idx = 0usize;
        while idx < specs.len() {
            let s = &specs[idx];
            if s == "Debug" {
                if let Some(mode) = specs.get(idx + 1) {
                    let up = mode.to_ascii_uppercase();
                    if up == "OFF" {
                        self.re_debug_parse = false;
                    } else if up.contains("ALL") || up.contains("PARSE") || up.contains("COMPILE") {
                        self.re_debug_parse = !negated;
                    }
                    idx += 2;
                    continue;
                }
            } else if s == "debug" || s == "debugcolor" {
                self.re_debug_parse = !negated;
                idx += 1;
                continue;
            }
            if let Some(rest) = s.strip_prefix('/') {
                let (mut a_count, mut cs) = (0usize, None);
                for b in rest.bytes() {
                    match b {
                        b'a' => { a_count += 1; cs = Some(if a_count >= 2 { "aa" } else { "a" }); }
                        b'u' => { a_count = 0; cs = Some("u"); }
                        b'd' => { a_count = 0; cs = Some("d"); }
                        b'l' => { a_count = 0; cs = Some("l"); }
                        _ => {}
                    }
                }
                if let Some(cs) = cs {
                    if negated {
                        if self.re_default_charset == Some(cs) { self.re_default_charset = None; }
                    } else {
                        self.re_default_charset = Some(cs);
                    }
                }
            }
            idx += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn restore_re_code_placeholders_cold(s: &str, code_blocks: &[ReCodeBlock]) -> String {
        if !s.contains('\x01') {
            return s.to_owned();
        }
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(start) = rest.find('\x01') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(after_esc) = after.strip_prefix('\x01') {
                out.push('\x01');
                rest = after_esc;
                continue;
            }
            let Some(end) = after.find('\x01') else { out.push('\x01'); rest = after; break; };
            let tag = &after[..end];
            if let Some(cb) = tag
                .strip_prefix("REEVAL:")
                .or_else(|| tag.strip_prefix("REPOST:"))
                .or_else(|| tag.strip_prefix("RECOND:"))
                .and_then(|n| n.parse::<usize>().ok())
                .and_then(|i| code_blocks.get(i))
            {
                out.push_str(if cb.is_postponed { "(??{" } else { "(?{" });
                out.push_str(&cb.raw_code);
                out.push_str("})");
            } else {
                out.push('\x01');
                out.push_str(tag);
                out.push('\x01');
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }

    #[cold]
    #[inline(never)]
    fn check_unmatched_open_paren_cold(
        &self,
        pattern: &str,
        code_blocks: &[ReCodeBlock],
        flags: &str,
        interpolate: bool,
        base_line: u32,
    ) -> Result<(), String> {
        let bytes = pattern.as_bytes();
        let mut x_mode = flags.contains('x');
        let mut paren_stack: Vec<(usize, bool)> = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if interpolate && bytes.get(i + 1) == Some(&b'Q') => {
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'E') { i += 2; break; }
                        i += 1;
                    }
                }
                b'\\' => i = (i + 2).min(bytes.len()),
                b'#' if x_mode => {
                    while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
                }
                b'[' => {
                    i += 1;
                    let (mut at_start, mut after_caret) = (true, false);
                    while i < bytes.len() {
                        let cb = bytes[i];
                        if cb == b'\\' { i = (i + 2).min(bytes.len()); at_start = false; after_caret = false; continue; }
                        if cb == b'[' && bytes.get(i + 1).is_some_and(|c| matches!(c, b':' | b'=' | b'.')) {
                            let kind = bytes[i + 1];
                            let mut j = i + 2;
                            while j < bytes.len() && bytes[j] != b'\n' {
                                if bytes[j] == b'\\' { j += 2; continue; }
                                if bytes[j] == kind && bytes.get(j + 1) == Some(&b']') {
                                    i = j + 2;
                                    at_start = false;
                                    after_caret = false;
                                    break;
                                }
                                j += 1;
                            }
                            if i == j + 2 { continue; }
                        }
                        if cb == b'^' && at_start { at_start = false; after_caret = true; }
                        else if cb == b']' && !(at_start || after_caret) { i += 1; break; }
                        else { at_start = false; after_caret = false; }
                        i += 1;
                    }
                }
                b'(' if bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'#') => {
                    i += 3;
                    while i < bytes.len() && bytes[i] != b')' { i += 1; }
                    if i < bytes.len() { i += 1; }
                }
                b'(' if bytes.get(i + 1) == Some(&b'?') => {
                    if i + 2 == bytes.len() {
                        return Ok(());
                    }
                    let (mut j, mut neg, mut set_x, mut is_mod) = (i + 2, false, None, false);
                    while j < bytes.len() {
                        match bytes[j] {
                            b'-' if !neg => { neg = true; is_mod = true; }
                            b'^' if j == i + 2 => { is_mod = true; set_x = Some(false); }
                            b'x' => { is_mod = true; set_x = Some(!neg); }
                            b'a' | b'd' | b'l' | b'u' | b'i' | b'm' | b's' | b'n' | b'p' => is_mod = true,
                            _ => break,
                        }
                        j += 1;
                    }
                    if is_mod && j == bytes.len() {
                        return Ok(());
                    }
                    if is_mod && bytes.get(j) == Some(&b')') {
                        if let Some(nx) = set_x { x_mode = nx; }
                        i = j + 1;
                    } else if is_mod && bytes.get(j) == Some(&b':') {
                        paren_stack.push((i, x_mode));
                        if let Some(nx) = set_x { x_mode = nx; }
                        i = j + 1;
                    } else {
                        paren_stack.push((i, x_mode));
                        i += 1;
                    }
                }
                b'(' => { paren_stack.push((i, x_mode)); i += 1; }
                b')' => {
                    let Some((_, prev_x)) = paren_stack.pop() else {
                        return Ok(());
                    };
                    x_mode = prev_x;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        if let Some((open_pos, _)) = paren_stack.into_iter().next() {
            let before = Self::restore_re_code_placeholders_cold(&pattern[..open_pos + 1], code_blocks);
            let after = Self::restore_re_code_placeholders_cold(&pattern[open_pos + 1..], code_blocks);
            let err = format!(
                "Unmatched ( in regex; marked by <-- HERE in m/{} <-- HERE {}/ at {} line {}.",
                before, after, self.current_file, base_line
            );
            if self.re_debug_parse {
                let full = format!("{}{}", before, after);
                if let Some(trace) = Self::format_re_debug_parse_trace_unmatched_cold(&full) {
                    return Err(format!("{}{}\nFreeing REx: \"{}\"", trace, err, full));
                }
            }
            return Err(err);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn format_re_debug_parse_trace_unmatched_cold(pat: &str) -> Option<String> {
        use std::fmt::Write;
        enum Node { Code(usize), NamedGroup { name: String, ref_lens: Vec<usize> } }
        #[cold]
        fn is_name(s: &str) -> bool {
            !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        }
        #[cold]
        fn parse_seq(s: &str, pos: &mut usize, code_count: &mut usize, out: &mut Vec<Node>) -> Option<bool> {
            let b = s.as_bytes();
            while *pos < b.len() {
                if s[*pos..].starts_with("(?{") {
                    let start = *pos;
                    *pos += 3;
                    let mut depth = 1usize;
                    while *pos < b.len() && depth > 0 {
                        match b[*pos] { b'{' => depth += 1, b'}' => depth -= 1, _ => {} }
                        *pos += 1;
                    }
                    if depth != 0 || b.get(*pos) != Some(&b')') { return None; }
                    *pos += 1;
                    *code_count += 1;
                    out.push(Node::Code(*pos - start));
                } else if s[*pos..].starts_with("(?<") {
                    let ns = *pos + 3;
                    let rel = s[ns..].find('>')?;
                    let name = &s[ns..ns + rel];
                    if !is_name(name) { return None; }
                    *pos = ns + rel + 1;
                    let mut ref_lens = Vec::new();
                    while *pos < b.len() {
                        if !s[*pos..].starts_with("\\g{") { return None; }
                        let gs = *pos + 3;
                        let gr = s[gs..].find('}')?;
                        if !is_name(&s[gs..gs + gr]) { return None; }
                        *pos = gs + gr + 1;
                        ref_lens.push(gr + 4);
                    }
                    out.push(Node::NamedGroup { name: name.to_owned(), ref_lens });
                    return Some(true);
                } else {
                    return None;
                }
            }
            Some(false)
        }
        #[cold]
        fn push_ln(out: &mut String, slice: Option<&str>, node: Option<usize>, indent: usize, msg: &str) {
            let col = match slice {
                Some(rest) if rest.len() > 14 => {
                    let mut take = 11.min(rest.len());
                    while take > 0 && !rest.is_char_boundary(take) { take -= 1; }
                    format!("<{}>...", &rest[..take])
                }
                Some(rest) => format!("{:<16}", format!("<{}>", rest)),
                None => "                ".to_owned(),
            };
            let n = node.map_or_else(|| "    ".to_owned(), |k| format!("{:>4}", k));
            let _ = writeln!(out, "{}|{}|  {}{}", col, n, " ".repeat(indent), msg);
        }

        let (mut pos, mut code_count, mut ast) = (0usize, 0usize, Vec::new());
        if !parse_seq(pat, &mut pos, &mut code_count, &mut ast)? || ast.is_empty() { return None; }
        let has_code = code_count > 0;
        let mut out = String::new();
        let _ = writeln!(out, "Assembling pattern from {} elements\nCompiling REx \"{}\"\nStarting parse and generation", 1 + code_count, pat);
        let (mut cur_node, mut next_gid, mut rest_idx) = (1usize, 1usize, 0usize);
        push_ln(&mut out, Some(&pat[rest_idx..]), Some(cur_node), 0, "reg    ");
        push_ln(&mut out, None, None, 2, "brnc   ");
        for (idx, item) in ast.iter().enumerate() {
            match item {
                Node::Code(clen) => {
                    if idx == 0 {
                        push_ln(&mut out, None, None, 4, "piec   ");
                        push_ln(&mut out, None, None, 6, "atom   ");
                        push_ln(&mut out, Some(&pat[rest_idx + 1..]), None, 8, "reg    ");
                    }
                    cur_node += 3;
                    rest_idx += *clen;
                }
                Node::NamedGroup { name, ref_lens } => {
                    let (open_node, gid) = (cur_node, next_gid);
                    next_gid += 1;
                    push_ln(&mut out, (idx > 0).then(|| &pat[rest_idx..]), (idx > 0).then_some(open_node), 4, "piec   ");
                    push_ln(&mut out, None, None, 6, "atom   ");
                    push_ln(&mut out, Some(&pat[rest_idx + 1..]), None, 8, "reg    ");
                    if has_code { push_ln(&mut out, None, None, 10, &format!("Setting open paren #{} to {}", gid, open_node)); }
                    let open_lbl = format!("OPEN{} '{}' ({})", gid, name, open_node);
                    let mut child_idx = rest_idx + 3 + name.len() + 1;
                    cur_node += 2;
                    let (mut last_br_lbl, mut last_br_pos) = (String::new(), cur_node);
                    for (ci, &clen) in ref_lens.iter().enumerate() {
                        push_ln(&mut out, Some(&pat[child_idx..]), Some(cur_node), 10, "brnc   ");
                        push_ln(&mut out, None, None, 12, "piec   ");
                        push_ln(&mut out, None, None, 14, "atom   ");
                        last_br_lbl = format!("REFN0 ({})", cur_node);
                        last_br_pos = cur_node;
                        cur_node += 2;
                        if ci == 0 {
                            push_ln(&mut out, Some(&pat[child_idx + clen..]), Some(cur_node), 10, &format!("tail~ {} -> REFN", open_lbl));
                        }
                        child_idx += clen;
                    }
                    let close_node = cur_node;
                    if has_code { push_ln(&mut out, None, None, 10, &format!("Setting close paren #{} to {}", gid, close_node)); }
                    let close_lbl = format!("CLOSE{} '{}' ({})", gid, name, close_node);
                    let tie_node = close_node + 2;
                    push_ln(&mut out, None, Some(tie_node), 8, &format!("lsbr~ tying lastbr {} to ender {} offset {}", last_br_lbl, close_lbl, close_node - last_br_pos));
                    push_ln(&mut out, None, None, 10, &format!("tail~ {} -> CLOSE", last_br_lbl));
                    cur_node = tie_node;
                    rest_idx = pat.len();
                }
            }
        }
        Some(out)
    }

    #[cold]
    #[inline(never)]
    fn is_n_quantifier_brace_content(inner: &[u8]) -> bool {
        let mut i = 0usize;
        while i < inner.len() && inner[i].is_ascii_whitespace() {
            i += 1;
        }
        let d_start = i;
        while i < inner.len() && inner[i].is_ascii_digit() {
            i += 1;
        }
        if i == d_start {
            return false;
        }
        while i < inner.len() && inner[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == inner.len() {
            return true;
        }
        if inner[i] != b',' {
            return false;
        }
        i += 1;
        while i < inner.len() && inner[i].is_ascii_whitespace() {
            i += 1;
        }
        while i < inner.len() && inner[i].is_ascii_digit() {
            i += 1;
        }
        while i < inner.len() && inner[i].is_ascii_whitespace() {
            i += 1;
        }
        i == inner.len()
    }

    #[cold]
    #[inline(never)]
    fn pattern_forces_unicode_charset(pattern: &str, flags: &str, interpolate: bool) -> bool {
        if !pattern.contains("\\N{") && !pattern.contains("\\p") && !pattern.contains("\\P") {
            return false;
        }
        let bytes = pattern.as_bytes();
        let mut x_mode = flags.contains('x');
        let mut paren_x: Vec<bool> = Vec::new();
        let mut in_class = false;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let Some(&next) = bytes.get(i + 1) else { break };
                    if interpolate && next == b'Q' && !in_class {
                        i += 2;
                        while i < bytes.len() {
                            if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                        continue;
                    }
                    if next == b'N' && bytes.get(i + 2) == Some(&b'{') {
                        let start = i + 3;
                        let mut end = start;
                        while end < bytes.len() && bytes[end] != b'}' {
                            end += 1;
                        }
                        if end < bytes.len()
                            && !Self::is_n_quantifier_brace_content(&bytes[start..end])
                        {
                            return true;
                        }
                        i = if end < bytes.len() { end + 1 } else { end };
                        continue;
                    }
                    if (next == b'p' || next == b'P')
                        && bytes
                            .get(i + 2)
                            .is_some_and(|&c| c == b'{' || c.is_ascii_alphabetic())
                    {
                        return true;
                    }
                    i += 2;
                }
                b'#' if x_mode && !in_class => {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'[' if !in_class => {
                    in_class = true;
                    i += 1;
                    if bytes.get(i) == Some(&b'^') {
                        i += 1;
                    }
                    if bytes.get(i) == Some(&b']') {
                        i += 1;
                    }
                }
                b'[' if in_class && bytes.get(i + 1).is_some_and(|c| matches!(c, b':' | b'=' | b'.')) => {
                    let kind = bytes[i + 1];
                    let mut j = i + 2;
                    let mut matched = false;
                    while j < bytes.len() && bytes[j] != b'\n' {
                        if bytes[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if bytes[j] == kind && bytes.get(j + 1) == Some(&b']') {
                            i = j + 2;
                            matched = true;
                            break;
                        }
                        j += 1;
                    }
                    if !matched {
                        i += 1;
                    }
                }
                b']' if in_class => {
                    in_class = false;
                    i += 1;
                }
                b'(' if !in_class
                    && bytes.get(i + 1) == Some(&b'?')
                    && bytes.get(i + 2) == Some(&b'#') =>
                {
                    i += 3;
                    while i < bytes.len() && bytes[i] != b')' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b'(' if !in_class && bytes.get(i + 1) == Some(&b'?') => {
                    let (mut j, mut neg, mut set_x, mut is_mod) = (i + 2, false, None, false);
                    while j < bytes.len() {
                        match bytes[j] {
                            b'-' if !neg => { neg = true; is_mod = true; }
                            b'^' if j == i + 2 => { is_mod = true; set_x = Some(false); }
                            b'x' => { is_mod = true; set_x = Some(!neg); }
                            b'a' | b'd' | b'l' | b'u' | b'i' | b'm' | b's' | b'n' | b'p' => is_mod = true,
                            _ => break,
                        }
                        j += 1;
                    }
                    if is_mod && bytes.get(j) == Some(&b')') {
                        if let Some(nx) = set_x { x_mode = nx; }
                        i = j + 1;
                    } else if is_mod && bytes.get(j) == Some(&b':') {
                        paren_x.push(x_mode);
                        if let Some(nx) = set_x { x_mode = nx; }
                        i = j + 1;
                    } else {
                        paren_x.push(x_mode);
                        i += 1;
                    }
                }
                b'(' if !in_class => {
                    paren_x.push(x_mode);
                    i += 1;
                }
                b')' if !in_class => {
                    if let Some(prev_x) = paren_x.pop() {
                        x_mode = prev_x;
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        false
    }

    #[inline(never)]
    fn promote_unicode_charset_flag(
        &self,
        had_explicit_charset: bool,
        mut flags: String,
        pattern: &str,
        interpolate: bool,
    ) -> String {
        if !had_explicit_charset
            && !flags.bytes().any(|b| matches!(b, b'a' | b'l' | b'u'))
            && (pattern.contains("\\N{") || pattern.contains("\\p") || pattern.contains("\\P"))
            && Self::pattern_forces_unicode_charset(pattern, &flags, interpolate)
        {
            if let Some(pos) = flags.find('d') {
                flags.remove(pos);
            }
            flags.push('u');
        }
        flags
    }

    #[inline(never)]
    fn apply_locale_regex_flag(&self, mut flags: String) -> String {
        if !flags.bytes().any(|b| matches!(b, b'a' | b'd' | b'u' | b'l')) {
            if let Some(cs) = self.re_default_charset {
                flags.push_str(cs);
            } else if self.in_locale {
                flags.push('l');
            } else if self.feature_unicode_strings {
                flags.push('u');
            }
        }
        flags
    }

    #[inline(never)]
    fn make_regex_lit(
        &self,
        pattern: String,
        interpolate: bool,
        flags: String,
        base_line: u32,
        followed_by_rparen: bool,
        display_pattern: Option<&str>,
    ) -> Result<RegexLit, String> {
        let had_explicit_charset = flags.bytes().any(|b| matches!(b, b'a' | b'd' | b'u' | b'l'));
        let flags = self.apply_locale_regex_flag(flags);
        let (pattern, code_blocks) = if pattern.contains("(?{") || pattern.contains("(??{") {
            self.extract_and_parse_re_code_blocks(
                &pattern,
                interpolate,
                &flags,
                base_line,
                display_pattern,
            )?
        } else {
            (pattern, Vec::new())
        };
        let flags =
            self.promote_unicode_charset_flag(had_explicit_charset, flags, &pattern, interpolate);
        let interp_parts = if interpolate && has_var_interp(&pattern) {
            Some(self.tokenize_and_convert_regex_interp(&pattern, base_line)?)
        } else {
            None
        };
        if followed_by_rparen && interp_parts.is_none() && !pattern.contains('\x00') {
            self.check_unmatched_open_paren_cold(
                &pattern,
                &code_blocks,
                &flags,
                interpolate,
                base_line,
            )?;
        }
        Ok(RegexLit {
            pattern,
            interp_parts,
            flags,
            code_blocks,
        })
    }

    #[cold]
    #[inline(never)]
    fn map_bad_evalled_subst_err(&self, err: String, base_line: u32) -> String {
        if err.contains("near unexpected token RBrace") || err.ends_with(", got RBrace") {
            let line = err
                .rsplit_once(" line ")
                .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(base_line);
            format!(
                "Bad evalled substitution pattern at {} line {}.",
                self.current_file, line
            )
        } else {
            err
        }
    }

    #[inline(never)]
    fn make_subst_lit(
        &self,
        pattern: String,
        pattern_interp: bool,
        replace: String,
        replace_interp: bool,
        flags: String,
        base_line: u32,
    ) -> Result<SubstLit, String> {
        let had_explicit_charset = flags.bytes().any(|b| matches!(b, b'a' | b'd' | b'u' | b'l'));
        let flags = self.apply_locale_regex_flag(flags);
        let (pattern, code_blocks) = if pattern.contains("(?{") || pattern.contains("(??{") {
            self.extract_and_parse_re_code_blocks(
                &pattern,
                pattern_interp,
                &flags,
                base_line,
                None,
            )?
        } else {
            (pattern, Vec::new())
        };
        let flags = self.promote_unicode_charset_flag(
            had_explicit_charset,
            flags,
            &pattern,
            pattern_interp,
        );
        let p_interp = if pattern_interp && has_var_interp(&pattern) {
            Some(self.tokenize_and_convert_regex_interp(&pattern, base_line)?)
        } else {
            None
        };
        let eval_depth = flags.bytes().filter(|&b| b == b'e').count().min(255) as u8;
        let is_eval = eval_depth > 0;
        let (r_interp, replace_eval) = if is_eval {
            let expr = if replace.trim().is_empty() {
                Expr {
                    kind: ExprKind::Str(String::new()),
                    line: base_line,
                }
            } else {
                let mut stmts = self
                    .parse_sub_source_with_context(&replace, base_line)
                    .map_err(|err| self.map_bad_evalled_subst_err(err, base_line))?;
                if stmts.len() == 1 {
                    if let StmtKind::Expr(e) = stmts.remove(0).kind {
                        e
                    } else {
                        let stmts2 = self.parse_sub_source_with_context(&replace, base_line)?;
                        Expr {
                            kind: ExprKind::DoBlock(stmts2),
                            line: base_line,
                        }
                    }
                } else {
                    Expr {
                        kind: ExprKind::DoBlock(stmts),
                        line: base_line,
                    }
                }
            };
            (None, Some(expr))
        } else if replace_interp && (has_var_interp_str(&replace) || replace.contains('\\')) {
            let raw = crate::lexer::tokenize_interp_str(&replace);
            (Some(self.convert_raw_interp(raw, base_line)?), None)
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
            code_blocks,
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_format_body(&self, body: &str, base_line: u32) -> Result<Vec<(String, Vec<Expr>)>, String> {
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
                let expr_start_idx = idx;
                let mut expr_line = raw_lines[idx].trim().to_owned();
                idx += 1;
                let exprs = loop {
                    let mut arg_line = base_line
                        .saturating_add(1)
                        .saturating_add(expr_start_idx as u32);
                    let mut trimmed = expr_line.trim().trim_end_matches(';').trim();
                    if trimmed.is_empty() {
                        break Vec::new();
                    }
                    if trimmed.starts_with('{') && trimmed.ends_with('}') {
                        let mut depth = 0i32;
                        let mut wraps_all = true;
                        let bytes = trimmed.as_bytes();
                        for (bi, &b) in bytes.iter().enumerate() {
                            if b == b'{' {
                                depth += 1;
                            } else if b == b'}' {
                                depth -= 1;
                                if depth == 0 && bi + 1 < bytes.len() {
                                    wraps_all = false;
                                    break;
                                }
                            }
                        }
                        if wraps_all && depth == 0 {
                            let inner_raw = &trimmed[1..trimmed.len() - 1];
                            let lead_ws_end = inner_raw.len() - inner_raw.trim_start().len();
                            let lead_nl = inner_raw[..lead_ws_end]
                                .bytes()
                                .filter(|&b| b == b'\n')
                                .count() as u32;
                            arg_line = arg_line.saturating_add(lead_nl);
                            trimmed = inner_raw.trim().trim_end_matches(';').trim();
                        }
                    }
                    match self.parse_sub_expr_with_context(trimmed, arg_line) {
                        Ok(e) => break flatten_comma_exprs(e),
                        Err(err) => {
                            if let Ok(stmts) = self.parse_sub_source_with_context(trimmed, arg_line) {
                                break vec![Expr {
                                    kind: ExprKind::DoBlock(stmts),
                                    line: arg_line,
                                }];
                            }
                            if idx < raw_lines.len() {
                                expr_line.push('\n');
                                expr_line.push_str(raw_lines[idx]);
                                idx += 1;
                            } else {
                                return Err(err);
                            }
                        }
                    }
                };
                if format_line_is_infinite_repeat_cold(pic) {
                    out.push((
                        pic_nl,
                        vec![Expr {
                            kind: ExprKind::Call {
                                callee: Box::new(Expr {
                                    kind: ExprKind::Bareword("die".to_owned()),
                                    line: base_line,
                                }),
                                args: vec![Expr {
                                    kind: ExprKind::Str(
                                        "Repeated format line will never terminate (~~ and @#)"
                                            .to_owned(),
                                    ),
                                    line: base_line,
                                }],
                                filehandle: None,
                            },
                            line: base_line,
                        }],
                    ));
                } else {
                    out.push((pic_nl, exprs));
                }
            } else {
                out.push((pic_nl, Vec::new()));
            }
        }
        Ok(out)
    }

    #[inline(never)]
    fn try_parse_require_version(&mut self, line: u32) -> Result<Option<Expr>, String> {
        let saved_pos = self.pos;
        let has_paren = self.eat(&TokenKind::LParen);
        let ver_opt: Option<(u32, u32, u32)> = match self.peek().kind.clone() {
            TokenKind::Ident(s)
                if s.starts_with('v')
                    && s.len() >= 2
                    && s.as_bytes()[1].is_ascii_digit()
                    && s[1..].bytes().all(|b| b.is_ascii_digit() || b == b'_') =>
            {
                self.bump();
                let mut segs: Vec<u32> = Vec::with_capacity(3);
                let first: String = s[1..].chars().filter(|&c| c != '_').collect();
                segs.push(first.parse::<u32>().unwrap_or(0));
                while self.eat(&TokenKind::Dot) {
                    match self.peek().kind.clone() {
                        TokenKind::Int(n) => {
                            self.bump();
                            segs.push(n.max(0) as u32);
                        }
                        TokenKind::Float(f) => {
                            self.bump();
                            let fs = f.to_string();
                            for part in fs.split('.') {
                                segs.push(part.parse::<u32>().unwrap_or(0));
                            }
                        }
                        _ => break,
                    }
                }
                let maj = segs.first().copied().unwrap_or(0);
                let min = segs.get(1).copied().unwrap_or(0);
                let pat = segs.get(2).copied().unwrap_or(0);
                Some((maj, min, pat))
            }
            TokenKind::Int(n) if n >= 0 => {
                self.bump();
                Some((n as u32, 0, 0))
            }
            TokenKind::Float(f) if f >= 0.0 => {
                self.bump();
                let maj = f.trunc() as u32;
                let rem = (f - f.trunc()) * 1000.0;
                let min = (rem + 1e-9).floor() as u32;
                let pat = ((rem - min as f64) * 1000.0 + 1e-6).round() as u32;
                Some((maj, min, pat))
            }
            TokenKind::Str(s)
                if !s.is_empty() && (s.chars().next().unwrap() as u32) < 0x20 =>
            {
                self.bump();
                let mut it = s.chars().map(|c| c as u32);
                let maj = it.next().unwrap_or(0);
                let min = it.next().unwrap_or(0);
                let pat = it.next().unwrap_or(0);
                Some((maj, min, pat))
            }
            TokenKind::VStr(s) if !s.is_empty() => {
                self.bump();
                let mut it = s.chars().map(|c| c as u32);
                let maj = it.next().unwrap_or(0);
                let min = it.next().unwrap_or(0);
                let pat = it.next().unwrap_or(0);
                Some((maj, min, pat))
            }
            _ => None,
        };
        let Some((maj, min, pat)) = ver_opt else {
            self.pos = saved_pos;
            return Ok(None);
        };
        if has_paren {
            if !self.eat(&TokenKind::RParen) {
                self.pos = saved_pos;
                return Ok(None);
            }
        } else {
            let valid_after = matches!(
                self.peek().kind,
                TokenKind::Semi
                    | TokenKind::RBrace
                    | TokenKind::RParen
                    | TokenKind::RBracket
                    | TokenKind::Comma
                    | TokenKind::FatArrow
                    | TokenKind::Eof
                    | TokenKind::AndAnd
                    | TokenKind::OrOr
                    | TokenKind::SlashSlash
                    | TokenKind::Question
                    | TokenKind::Colon
            ) || matches!(
                &self.peek().kind,
                TokenKind::Ident(w) if matches!(
                    w.as_str(),
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or" | "xor"
                )
            );
            if !valid_after {
                self.pos = saved_pos;
                return Ok(None);
            }
        }
        // Perl 5.34.1 runtime version target
        if (maj, min, pat) <= (5, 34, 1) {
            let first_tok = self.tokens.get(saved_pos + usize::from(has_paren)).map(|t| &t.kind);
            let is_vstring_tok = matches!(
                first_tok,
                Some(TokenKind::Ident(s)) if s.starts_with('v')
            ) || matches!(
                first_tok,
                Some(TokenKind::VStr(s)) if !s.is_empty()
            ) || matches!(
                first_tok,
                Some(TokenKind::Str(s)) if !s.is_empty() && (s.chars().next().unwrap() as u32) < 0x20
            );
            let v_expr = if is_vstring_tok {
                let mut e = Expr {
                    kind: ExprKind::Bareword(format!("v{}", maj)),
                    line,
                };
                e = Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Concat,
                        lhs: Box::new(e),
                        rhs: Box::new(Expr { kind: ExprKind::Int(min as i64), line }),
                    },
                    line,
                };
                if pat > 0 {
                    e = Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Concat,
                            lhs: Box::new(e),
                            rhs: Box::new(Expr { kind: ExprKind::Int(pat as i64), line }),
                        },
                        line,
                    };
                }
                e
            } else if min == 0 && pat == 0 {
                Expr { kind: ExprKind::Int(maj as i64), line }
            } else {
                let num = maj as f64 + (min as f64) / 1000.0 + (pat as f64) / 1_000_000.0;
                Expr { kind: ExprKind::Float(num), line }
            };
            Ok(Some(Expr {
                kind: ExprKind::Require(Box::new(v_expr)),
                line,
            }))
        } else {
            Ok(Some(Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("die".to_owned()),
                        line,
                    }),
                    args: vec![Expr {
                        kind: ExprKind::Str(format!(
                            "Perl v{}.{}.{} required--this is only v5.34.1, stopped",
                            maj, min, pat
                        )),
                        line,
                    }],
                    filehandle: None,
                },
                line,
            }))
        }
    }

    #[cold]
    #[inline(never)]
    fn convert_raw_interp_postderef_qq(
        &self,
        raw_parts: Vec<RawInterpPart>,
        base_line: u32,
    ) -> Result<Vec<InterpPart>, String> {
        let mut out = Vec::with_capacity(raw_parts.len());
        let mut i = 0usize;
        while i < raw_parts.len() {
            match &raw_parts[i] {
                RawInterpPart::Lit(s) => {
                    out.push(InterpPart::Lit(s.clone()));
                    i += 1;
                }
                RawInterpPart::VarArray(name) => {
                    out.push(InterpPart::Expr(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Array,
                            name: name.clone(),
                        },
                        line: base_line,
                    }));
                    i += 1;
                }
                RawInterpPart::CaseMode(m) => {
                    out.push(InterpPart::CaseMode(*m));
                    i += 1;
                }
                RawInterpPart::CustomCharName(name) => {
                    out.push(InterpPart::Lit(format!("N{{{}}}", name)));
                    i += 1;
                }
                RawInterpPart::Utf8Mark => {
                    i += 1;
                }
                RawInterpPart::VarScalar(_) | RawInterpPart::ExprCode(_) => {
                    let mut expr = match &raw_parts[i] {
                        RawInterpPart::VarScalar(name) => Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: name.clone(),
                            },
                            line: base_line,
                        },
                        RawInterpPart::ExprCode(code) => {
                            self.parse_sub_expr_with_context(code, base_line)?
                        }
                        _ => unreachable!(),
                    };
                    i += 1;
                    // Check for postfix deref chains directly after `$var` / `$a[0]` / etc.:
                    // `->$*`, `->$#*`, `->@*`, `->@[...]`, `->@{...}`
                    let mut trailing_lit: Option<String> = None;
                    loop {
                        if let Some(RawInterpPart::Lit(next_lit)) = raw_parts.get(i) {
                            if let Some(rest) = next_lit.strip_prefix("->$#*") {
                                expr = Expr {
                                    kind: ExprKind::RefLastIdx(Box::new(expr)),
                                    line: base_line,
                                };
                                i += 1;
                                if !rest.is_empty() {
                                    trailing_lit = Some(rest.to_owned());
                                }
                                break;
                            } else if let Some(rest) = next_lit.strip_prefix("->$*") {
                                expr = Expr {
                                    kind: ExprKind::Deref {
                                        sigil: VarSigil::Scalar,
                                        operand: Box::new(expr),
                                    },
                                    line: base_line,
                                };
                                i += 1;
                                if !rest.is_empty() {
                                    trailing_lit = Some(rest.to_owned());
                                }
                                break;
                            } else if let Some(rest) = next_lit.strip_prefix("->@*") {
                                expr = Expr {
                                    kind: ExprKind::Call {
                                        callee: Box::new(Expr {
                                            kind: ExprKind::Bareword("join".to_owned()),
                                            line: base_line,
                                        }),
                                        args: vec![
                                            Expr {
                                                kind: ExprKind::Var {
                                                    sigil: VarSigil::Scalar,
                                                    name: "\"".to_owned(),
                                                },
                                                line: base_line,
                                            },
                                            Expr {
                                                kind: ExprKind::Deref {
                                                    sigil: VarSigil::Array,
                                                    operand: Box::new(expr),
                                                },
                                                line: base_line,
                                            },
                                        ],
                                        filehandle: None,
                                    },
                                    line: base_line,
                                };
                                i += 1;
                                if !rest.is_empty() {
                                    trailing_lit = Some(rest.to_owned());
                                }
                                break;
                            } else if let Some(after_open) = next_lit.strip_prefix("->@[") {
                                if let Some(close_idx) = find_balanced_delim(after_open, b'[', b']') {
                                    let idx_src = &after_open[..close_idx];
                                    let idx_expr =
                                        self.parse_sub_expr_with_context(idx_src, base_line)?;
                                    expr = Expr {
                                        kind: ExprKind::Slice {
                                            target: Box::new(Expr {
                                                kind: ExprKind::Deref {
                                                    sigil: VarSigil::Array,
                                                    operand: Box::new(expr),
                                                },
                                                line: base_line,
                                            }),
                                            indices: Box::new(idx_expr),
                                            is_hash: false,
                                            is_kv: false,
                                        },
                                        line: base_line,
                                    };
                                    let rest = &after_open[close_idx + 1..];
                                    i += 1;
                                    if !rest.is_empty() {
                                        trailing_lit = Some(rest.to_owned());
                                    }
                                    break;
                                }
                            } else if let Some(after_open) = next_lit.strip_prefix("->@{") {
                                if let Some(close_idx) = find_balanced_delim(after_open, b'{', b'}') {
                                    let key_src = after_open[..close_idx].trim();
                                    let key_expr = if is_bare_ident_key(key_src) {
                                        Expr {
                                            kind: ExprKind::Str(key_src.to_owned()),
                                            line: base_line,
                                        }
                                    } else {
                                        self.parse_sub_expr_with_context(key_src, base_line)?
                                    };
                                    expr = Expr {
                                        kind: ExprKind::Slice {
                                            target: Box::new(Expr {
                                                kind: ExprKind::Deref {
                                                    sigil: VarSigil::Hash,
                                                    operand: Box::new(expr),
                                                },
                                                line: base_line,
                                            }),
                                            indices: Box::new(key_expr),
                                            is_hash: true,
                                            is_kv: false,
                                        },
                                        line: base_line,
                                    };
                                    let rest = &after_open[close_idx + 1..];
                                    i += 1;
                                    if !rest.is_empty() {
                                        trailing_lit = Some(rest.to_owned());
                                    }
                                    break;
                                }
                            } else if next_lit == "->" {
                                match raw_parts.get(i + 1) {
                                    Some(RawInterpPart::VarScalar(s)) if s == "*" => {
                                        expr = Expr {
                                            kind: ExprKind::Deref {
                                                sigil: VarSigil::Scalar,
                                                operand: Box::new(expr),
                                            },
                                            line: base_line,
                                        };
                                        i += 2;
                                        continue;
                                    }
                                    Some(RawInterpPart::VarArray(s)) if s == "*" => {
                                        expr = Expr {
                                            kind: ExprKind::Call {
                                                callee: Box::new(Expr {
                                                    kind: ExprKind::Bareword("join".to_owned()),
                                                    line: base_line,
                                                }),
                                                args: vec![
                                                    Expr {
                                                        kind: ExprKind::Var {
                                                            sigil: VarSigil::Scalar,
                                                            name: "\"".to_owned(),
                                                        },
                                                        line: base_line,
                                                    },
                                                    Expr {
                                                        kind: ExprKind::Deref {
                                                            sigil: VarSigil::Array,
                                                            operand: Box::new(expr),
                                                        },
                                                        line: base_line,
                                                    },
                                                ],
                                                filehandle: None,
                                            },
                                            line: base_line,
                                        };
                                        i += 2;
                                        continue;
                                    }
                                    Some(RawInterpPart::VarArray(kname)) => {
                                        expr = Expr {
                                            kind: ExprKind::Slice {
                                                target: Box::new(Expr {
                                                    kind: ExprKind::Deref {
                                                        sigil: VarSigil::Hash,
                                                        operand: Box::new(expr),
                                                    },
                                                    line: base_line,
                                                }),
                                                indices: Box::new(Expr {
                                                    kind: ExprKind::Str(kname.clone()),
                                                    line: base_line,
                                                }),
                                                is_hash: true,
                                                is_kv: false,
                                            },
                                            line: base_line,
                                        };
                                        i += 2;
                                        continue;
                                    }
                                    Some(RawInterpPart::ExprCode(code))
                                        if code.starts_with("@{") && code.ends_with('}') =>
                                    {
                                        let key_src = code[2..code.len() - 1].trim();
                                        let key_expr = if is_bare_ident_key(key_src) {
                                            Expr {
                                                kind: ExprKind::Str(key_src.to_owned()),
                                                line: base_line,
                                            }
                                        } else {
                                            self.parse_sub_expr_with_context(key_src, base_line)?
                                        };
                                        expr = Expr {
                                            kind: ExprKind::Slice {
                                                target: Box::new(Expr {
                                                    kind: ExprKind::Deref {
                                                        sigil: VarSigil::Hash,
                                                        operand: Box::new(expr),
                                                    },
                                                    line: base_line,
                                                }),
                                                indices: Box::new(key_expr),
                                                is_hash: true,
                                                is_kv: false,
                                            },
                                            line: base_line,
                                        };
                                        i += 2;
                                        continue;
                                    }
                                    Some(RawInterpPart::ExprCode(code)) if code == "$#*" => {
                                        expr = Expr {
                                            kind: ExprKind::RefLastIdx(Box::new(expr)),
                                            line: base_line,
                                        };
                                        i += 2;
                                        continue;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        break;
                    }
                    out.push(InterpPart::Expr(expr));
                    if let Some(rem) = trailing_lit {
                        out.push(InterpPart::Lit(rem));
                    }
                }
            }
        }
        Ok(out)
    }

    #[inline(never)]
    fn register_declared_sub(&mut self, name: &str, proto: Option<&str>) {
        if let Some(pos) = name.rfind("::") {
            let p = name[..pos].trim_end_matches("::");
            if !p.is_empty() {
                Rc::make_mut(&mut self.declared_packages).insert(p.to_owned());
            }
        }
        let dsubs = Rc::make_mut(&mut self.declared_subs);
        if name.contains("::") {
            dsubs.insert(name.to_owned());
            if let Some(short) = name.strip_prefix("main::") {
                dsubs.insert(short.to_owned());
            } else if let Some(short) = name.strip_prefix("::") {
                dsubs.insert(short.to_owned());
                dsubs.insert(format!("main::{}", short));
            }
        } else if self.current_package == "main" {
            dsubs.insert(name.to_owned());
            dsubs.insert(format!("main::{}", name));
        } else {
            dsubs.insert(format!("{}::{}", self.current_package, name));
        }
        if let Some(p) = proto {
            if p != "\x01lvalue" {
                let clean_p = p.strip_prefix("\x01lvalue:").unwrap_or(p);
                if !is_parser_signature_not_proto(clean_p) {
                    let sprotos = Rc::make_mut(&mut self.sub_protos);
                    if name.contains("::") {
                        sprotos.insert(name.to_owned(), clean_p.to_owned());
                        if let Some(short) = name.strip_prefix("main::") {
                            sprotos.insert(short.to_owned(), clean_p.to_owned());
                        } else if let Some(short) = name.strip_prefix("::") {
                            sprotos.insert(short.to_owned(), clean_p.to_owned());
                            sprotos.insert(format!("main::{}", short), clean_p.to_owned());
                        }
                    } else if self.current_package == "main" {
                        sprotos.insert(name.to_owned(), clean_p.to_owned());
                        sprotos.insert(format!("main::{}", name), clean_p.to_owned());
                    } else {
                        sprotos.insert(format!("{}::{}", self.current_package, name), clean_p.to_owned());
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn err_at_line(&self, msg: &str, line: u32) -> String {
        format!("{} at {} line {}.\n", msg, self.current_file, line)
    }

    #[cold]
    #[inline(never)]
    fn err_at_line_parts(&self, prefix: &str, arg: &str, suffix: &str, line: u32) -> String {
        format!("{}{}{} at {} line {}.\n", prefix, arg, suffix, self.current_file, line)
    }

    #[cold]
    #[inline(never)]
    fn err_at_near(&self, msg: &str, line: u32, near: &str) -> String {
        format!("{} at {} line {}, near \"{}\"\n", msg, self.current_file, line, near)
    }

    #[cold]
    #[inline(never)]
    fn err_at_near2(&self, msg: &str, line: u32, a: &str, b: &str) -> String {
        format!("{} at {} line {}, near \"{} {}\"\n", msg, self.current_file, line, a, b)
    }

    #[cold]
    #[inline(never)]
    fn err_at_near2_joined(&self, msg: &str, line: u32, a: &str, b: &str) -> String {
        format!("{} at {} line {}, near \"{}{}\"\n", msg, self.current_file, line, a, b)
    }

    #[cold]
    #[inline(never)]
    fn has_unclosed_bracket_to_eof(&self) -> bool {
        let mut depth: isize = 0;
        let mut idx = self.pos;
        while idx < self.tokens.len() {
            match self.tokens[idx].kind {
                TokenKind::LBrace | TokenKind::LBracket => depth += 1,
                TokenKind::RBrace | TokenKind::RBracket => depth -= 1,
                TokenKind::Eof => break,
                _ => {}
            }
            idx += 1;
        }
        depth > 0
    }

    #[inline]
    fn check_vcs_conflict_marker(&self) -> Option<String> {
        match self.peek().kind {
            TokenKind::Shl | TokenKind::EqEq | TokenKind::Shr => self.check_vcs_conflict_marker_cold(),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    fn format_deferred_errors_cold(&mut self) -> String {
        self.deferred_errors.sort_by_key(|(l, _)| *l);
        let too_many = self.deferred_errors.len() >= 10;
        let limit = self.deferred_errors.len().min(10);
        let mut out = String::new();
        for (idx, (_, msg)) in self.deferred_errors.iter().take(limit).enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(msg);
        }
        if too_many {
            out.push_str(&format!("\n{} has too many errors.", self.current_file));
        } else if !self.in_eval && !self.current_file.starts_with("(eval ") {
            out.push_str(&format!(
                "\nExecution of {} aborted due to compilation errors.",
                self.current_file
            ));
        }
        out
    }

    #[cold]
    #[inline(never)]
    fn missing_operator_or_semi_err_cold(&mut self, stmt: &Stmt) -> Option<String> {
        let tok_line = self.line();
        let file = self.current_file.clone();
        let suffix = if self.in_eval || file.starts_with("(eval ") {
            String::new()
        } else {
            format!("\nExecution of {} aborted due to compilation errors.", file)
        };
        let expr_opt = match &stmt.kind {
            StmtKind::Expr(e) => Some(e),
            _ => None,
        };
        let prev_repr = expr_opt.map(expr_short_repr_cold).unwrap_or_default();
        if let Some(Expr { kind: ExprKind::Bareword(w), .. }) = expr_opt {
            if matches!(&self.peek().kind, TokenKind::Ident(nw) if nw == "ref")
                && matches!(self.peek_at(1).kind, TokenKind::RBrace | TokenKind::Semi | TokenKind::Eof)
            {
                return Some(format!(
                    "syntax error at {} line {}, near \"{} ref\"{}",
                    file, tok_line, w, suffix
                ));
            }
            if !self.has_non_pragma_import && !w.contains("::") && !self.is_declared_sub(w) {
                match &self.peek().kind {
                    TokenKind::Int(n) => {
                        let n_s = n.to_string();
                        let strict_prefix = self.collect_prior_strict_scalar_errors_cold(&file);
                        return Some(format!(
                            "{}Number found where operator expected at {} line {}, near \"{} {}\"\n\t(Do you need to predeclare {}?)\nsyntax error at {} line {}, near \"{} {}\"{}",
                            strict_prefix, file, tok_line, w, n_s, w, file, tok_line, w, n_s, suffix
                        ));
                    }
                    TokenKind::Float(f) => {
                        let f_s = f.to_string();
                        let strict_prefix = self.collect_prior_strict_scalar_errors_cold(&file);
                        return Some(format!(
                            "{}Number found where operator expected at {} line {}, near \"{} {}\"\n\t(Do you need to predeclare {}?)\nsyntax error at {} line {}, near \"{} {}\"{}",
                            strict_prefix, file, tok_line, w, f_s, w, file, tok_line, w, f_s, suffix
                        ));
                    }
                    _ => {}
                }
            }
        }
        if let Some(Expr { kind: ExprKind::Int(n), .. }) = expr_opt {
            if let TokenKind::Ident(w) = &self.peek().kind {
                if matches!(self.peek_at(1).kind, TokenKind::MinusMinus | TokenKind::PlusPlus) {
                    if let TokenKind::Int(m) = self.peek_at(2).kind {
                        let op = if matches!(self.peek_at(1).kind, TokenKind::MinusMinus) {
                            "--"
                        } else {
                            "++"
                        };
                        return Some(format!(
                            "Bareword found where operator expected at {} line {}, near \"{}{}\"\n\t(Missing operator before {}?)\nNumber found where operator expected at {} line {}, near \"{}{}\"\n\t(Missing operator before {}?)\nsyntax error at {} line {}, near \"{}{}\"{}",
                            file, tok_line, n, w, w, file, tok_line, op, m, m, file, tok_line, n, w, suffix
                        ));
                    }
                }
            }
        }
        if matches!(expr_opt.map(|e| &e.kind), Some(ExprKind::Int(_) | ExprKind::Float(_))) {
            match self.peek().kind.clone() {
                TokenKind::Dollar if matches!(self.peek_at(1).kind, TokenKind::LBrace) => {
                    let unclosed = self.has_unclosed_brace_from(self.pos + 1);
                    let missing = if unclosed {
                        format!(
                            "\nMissing right curly or square bracket at {} line {}, at end of line",
                            file, tok_line
                        )
                    } else {
                        String::new()
                    };
                    return Some(
                        format!(
                            "Scalar found where operator expected at {} line {}, near \"{}${{}}\"\n\t(Missing operator before ${{}}?)\nsyntax error at {} line {}, near \"{}$\"{}{}",
                            file, tok_line, prev_repr, file, tok_line, prev_repr, missing, suffix
                        )
                        .replace("${}", "${"),
                    );
                }
                TokenKind::ArrayLastIdx(ref s)
                    if s == "\x00DEREF" && matches!(self.peek_at(1).kind, TokenKind::LBrace) =>
                {
                    let unclosed = self.has_unclosed_brace_from(self.pos + 1);
                    let missing = if unclosed {
                        format!(
                            "\nMissing right curly or square bracket at {} line {}, at end of line",
                            file, tok_line
                        )
                    } else {
                        String::new()
                    };
                    return Some(
                        format!(
                            "Array length found where operator expected at {} line {}, near \"{}$#{{}}\"\n\t(Missing operator before $#{{}}?)\nsyntax error at {} line {}, near \"{}$#\"{}{}",
                            file, tok_line, prev_repr, file, tok_line, prev_repr, missing, suffix
                        )
                        .replace("$#{}", "$#{"),
                    );
                }
                TokenKind::VarArray(name) => {
                    let syn_near = if matches!(self.peek_at(1).kind, TokenKind::Eof) {
                        format!("{}@{}\n", prev_repr, name)
                    } else {
                        format!("{}@{}", prev_repr, name)
                    };
                    return Some(format!(
                        "Array found where operator expected at {} line {}, near \"{}@{}\"\n\t(Missing operator before @{}?)\nsyntax error at {} line {}, near \"{}\"{}",
                        file, tok_line, prev_repr, name, name, file, tok_line, syn_near, suffix
                    ));
                }
                TokenKind::At if matches!(self.peek_at(1).kind, TokenKind::LBrace) => {
                    let unclosed = self.has_unclosed_brace_from(self.pos + 1);
                    let missing = if unclosed {
                        format!(
                            "\nMissing right curly or square bracket at {} line {}, at end of line",
                            file, tok_line
                        )
                    } else {
                        String::new()
                    };
                    return Some(
                        format!(
                            "Array found where operator expected at {} line {}, near \"{}@{{}}\"\n\t(Missing operator before @{{}}?)\nsyntax error at {} line {}, near \"{}@\"{}{}",
                            file, tok_line, prev_repr, file, tok_line, prev_repr, missing, suffix
                        )
                        .replace("@{}", "@{"),
                    );
                }
                _ => {}
            }
        }
        if matches!(
            self.peek().kind,
            TokenKind::Int(_) | TokenKind::Float(_) | TokenKind::Backslash
        ) {
            fn ends_with_match(e: &Expr) -> bool {
                match &e.kind {
                    ExprKind::Match { .. } => true,
                    ExprKind::Binary { rhs, .. } => ends_with_match(rhs),
                    ExprKind::Unary { operand, .. } => ends_with_match(operand),
                    ExprKind::Call { args, .. } => args.last().is_some_and(ends_with_match),
                    ExprKind::Ternary { else_expr, .. } => ends_with_match(else_expr),
                    _ => false,
                }
            }
            if expr_opt.is_some_and(ends_with_match) {
                let num_s = match &self.peek().kind {
                    TokenKind::Int(n) => n.to_string(),
                    TokenKind::Float(f) => f.to_string(),
                    TokenKind::Backslash => "\\".to_owned(),
                    _ => String::new(),
                };
                return Some(format!(
                    "Number found where operator expected at {} line {}, near \"/ {}\"\n\t(Missing operator before {}?)\nsyntax error at {} line {}, near \"/ {}\"{}",
                    file, tok_line, num_s, num_s, file, tok_line, num_s, suffix
                ));
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn collect_prior_strict_scalar_errors_cold(&self, file: &str) -> String {
        let mut strict_on = false;
        let mut declared: HashSet<&str> = HashSet::new();
        let mut out = String::new();
        let end = self.pos.min(self.tokens.len());
        let mut i = 0usize;
        while i < end {
            match &self.tokens[i].kind {
                TokenKind::Ident(w) if w == "use" => {
                    if matches!(self.tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Ident(m)) if m == "strict")
                    {
                        strict_on = true;
                        i += 2;
                        continue;
                    }
                }
                TokenKind::Ident(w) if w == "no" => {
                    if matches!(self.tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Ident(m)) if m == "strict")
                    {
                        strict_on = false;
                        i += 2;
                        continue;
                    }
                }
                TokenKind::Ident(w) if matches!(w.as_str(), "my" | "our" | "state") => {
                    if let Some(TokenKind::VarScalar(v)) = self.tokens.get(i + 1).map(|t| &t.kind) {
                        declared.insert(v.as_str());
                        i += 2;
                        continue;
                    }
                }
                TokenKind::VarScalar(v) if strict_on => {
                    let is_special = v.contains("::")
                        || v.starts_with('^')
                        || v == "_"
                        || v == "a"
                        || v == "b"
                        || v.bytes().all(|b| b.is_ascii_digit())
                        || (v.len() == 1 && !v.as_bytes()[0].is_ascii_alphabetic());
                    if !is_special && !declared.contains(v.as_str()) {
                        out.push_str(&format!(
                            "Global symbol \"${}\" requires explicit package name (did you forget to declare \"my ${}\"?) at {} line {}.\n",
                            v, v, file, self.tokens[i].line
                        ));
                    }
                }
                _ => {}
            }
            i += 1;
        }
        out
    }

    #[cold]
    #[inline(never)]
    fn has_unclosed_brace_from(&self, start_pos: usize) -> bool {
        let mut depth = 0isize;
        let mut idx = start_pos;
        while idx < self.tokens.len() {
            match self.tokens[idx].kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace => {
                    depth -= 1;
                    if depth <= 0 {
                        return false;
                    }
                }
                TokenKind::Eof => break,
                _ => {}
            }
            idx += 1;
        }
        depth > 0
    }

    #[cold]
    #[inline(never)]
    fn register_file_spec_functions_subs_cold(&mut self, qualified_only: bool) {
        const FNS: &[&str] = &[
            "canonpath",
            "catdir",
            "catfile",
            "curdir",
            "rootdir",
            "updir",
            "no_upwards",
            "file_name_is_absolute",
            "path",
            "devnull",
            "tmpdir",
            "splitpath",
            "splitdir",
            "catpath",
            "abs2rel",
            "rel2abs",
            "case_tolerant",
        ];
        for &fn_name in FNS {
            if !qualified_only {
                self.register_declared_sub(fn_name, None);
            }
            let fq = format!("File::Spec::Functions::{}", fn_name);
            self.register_declared_sub(&fq, None);
        }
    }

    #[inline(never)]
    fn try_parse_require_bareword_cold(&mut self, line: u32) -> Option<Expr> {
        let w = match &self.peek().kind {
            TokenKind::Ident(s) => s.clone(),
            _ => return None,
        };
        if self.is_declared_sub(&w)
            || self.lex_subs.contains_key(&w)
            || is_zero_arg_builtin(&w)
            || is_bare_zero_arg_builtin(&w)
            || is_unparen_unary_op(&w)
            || is_unparen_list_op(&w)
            || matches!(
                w.as_str(),
                "do" | "eval" | "evalbytes" | "sub" | "my" | "our" | "local" | "state"
                    | "undef" | "not" | "scalar" | "ref" | "defined" | "exists" | "delete"
                    | "keys" | "values" | "each" | "q" | "qq" | "qw" | "qx" | "qr"
                    | "__LINE__" | "__FILE__" | "__PACKAGE__" | "__SUB__"
            )
        {
            return None;
        }
        let next_is_term_boundary = match &self.peek_at(1).kind {
            TokenKind::Semi
            | TokenKind::RBrace
            | TokenKind::RParen
            | TokenKind::Comma
            | TokenKind::Eof
            | TokenKind::OrOr
            | TokenKind::AndAnd
            | TokenKind::SlashSlash => true,
            TokenKind::Ident(nw)
                if matches!(
                    nw.as_str(),
                    "if" | "unless" | "while" | "until" | "for" | "foreach" | "and" | "or" | "xor"
                ) =>
            {
                true
            }
            _ => false,
        };
        if !next_is_term_boundary {
            return None;
        }
        self.bump();
        if w == "File::Spec::Functions" {
            self.register_file_spec_functions_subs_cold(true);
        }
        let pm_path = format!("{}.pm", w.replace("::", "/").replace('\'', "/"));
        Some(Expr {
            kind: ExprKind::Require(Box::new(Expr {
                kind: ExprKind::Str(pm_path),
                line,
            })),
            line,
        })
    }

    #[inline(never)]
    fn check_builtin_call_args_cold(&mut self, word: &str, args: &[Expr], line: u32) -> Option<String> {
        if word == "tie" {
            if let Some(first) = args.first() {
                if matches!(first.kind, ExprKind::Bareword(_)) {
                    if let Some(Expr { kind: ExprKind::Str(s), .. }) = args.last() {
                        if self.at(&TokenKind::Semi) {
                            let suffix = if self.in_eval || self.current_file.starts_with("(eval ") {
                                String::new()
                            } else {
                                format!(
                                    "\nExecution of {} aborted due to compilation errors.",
                                    self.current_file
                                )
                            };
                            return Some(format!(
                                "Can't modify constant item in tie at {} line {}, near \"'{}';\"{}\n",
                                self.current_file, line, s, suffix
                            ));
                        }
                    }
                }
            }
        }
        if matches!(word, "push" | "pop" | "shift" | "unshift") {
            if let Some(first) = args.first() {
                let bad_kind = match &first.kind {
                    ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name,
                    } => Some(if self.lexical_hashes.contains(name) {
                        "private hash"
                    } else {
                        "hash dereference"
                    }),
                    ExprKind::Var {
                        sigil: VarSigil::Glob,
                        ..
                    } => Some("ref-to-glob cast"),
                    _ => None,
                };
                if let Some(kind_str) = bad_kind {
                    let near = if args.len() > 1 {
                        format!("{};", expr_short_repr_cold(args.last().unwrap()))
                    } else {
                        format!("{};", expr_short_repr_cold(first))
                    };
                    self.deferred_errors.push((
                        line,
                        format!(
                            "Type of arg 1 to {} must be array (not {}) at {} line {}, near \"{}\"",
                            word, kind_str, self.current_file, line, near
                        ),
                    ));
                    return None;
                }
            }
        }
        check_builtin_call_args(word, args, &self.current_file, line)
    }

    #[inline(never)]
    fn check_vcs_conflict_marker_cold(&self) -> Option<String> {
        let t0 = self.peek();
        let line = t0.line;
        let t1 = self.peek_at(1);
        let t2 = self.peek_at(2);
        let t3 = self.peek_at(3);
        if t1.line != line || t2.line != line || t3.line != line {
            return None;
        }
        let marker = match (&t0.kind, &t1.kind, &t2.kind, &t3.kind) {
            (TokenKind::Shl, TokenKind::Shl, TokenKind::Shl, TokenKind::Lt) => "<<<<<<<",
            (TokenKind::EqEq, TokenKind::EqEq, TokenKind::EqEq, TokenKind::Eq) => "=======",
            (TokenKind::Shr, TokenKind::Shr, TokenKind::Shr, TokenKind::Gt) => ">>>>>>>",
            _ => return None,
        };
        Some(self.err_at_near("Version control conflict marker", line, marker))
    }

    #[cold]
    #[inline(never)]
    fn push_line_file_misc_warning_cold(&mut self, msg: &str, line: u32) {
        let full_msg = format!("{} at {} line {}.\n", msg, self.current_file, line);
        let cond = Expr {
            kind: ExprKind::Binary {
                op: BinOp::And,
                lhs: Box::new(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("exists".to_owned()),
                            line,
                        }),
                        args: vec![Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Code,
                                name: "warnings::enabled".to_owned(),
                            },
                            line,
                        }],
                        filehandle: None,
                    },
                    line,
                }),
                rhs: Box::new(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("warnings::enabled".to_owned()),
                            line,
                        }),
                        args: vec![Expr {
                            kind: ExprKind::Str("misc".to_owned()),
                            line,
                        }],
                        filehandle: None,
                    },
                    line,
                }),
            },
            line,
        };
        let warn_stmt = Stmt {
            kind: StmtKind::If {
                cond: Box::new(cond),
                then_block: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("warn".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str(full_msg),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
                elsifs: Vec::new(),
                else_block: None,
            },
            line,
        };
        self.pending_begin_stmts.push(Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![warn_stmt],
            },
            line,
        });
    }

    #[cold]
    #[inline(never)]
    fn push_format_redefine_if_w_cold(&mut self, name: &str, line: u32) {
        let warn_stmt = Stmt {
            kind: StmtKind::If {
                cond: Box::new(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Scalar,
                        name: "\x17".to_owned(),
                    },
                    line,
                }),
                then_block: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("warn".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str(format!("Format {} redefined", name)),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
                elsifs: Vec::new(),
                else_block: None,
            },
            line,
        };
        self.pending_begin_stmts.push(Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![warn_stmt],
            },
            line,
        });
    }

    #[cold]
    #[inline(never)]
    fn build_core_sub_call_with_args_cold(&mut self, args: Vec<Expr>, line: u32) -> Expr {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        let args_name = format!("__perlrs_csub_args_{}", id);
        let assign_stmt = Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Assign,
                    lhs: Box::new(Expr {
                        kind: ExprKind::Decl {
                            kind: DeclKind::My,
                            target: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Array,
                                    name: args_name.clone(),
                                },
                                line,
                            }),
                            typed_pkg: None,
                        },
                        line,
                    }),
                    rhs: Box::new(Expr {
                        kind: ExprKind::List(args),
                        line,
                    }),
                },
                line,
            }),
            line,
        };
        let check_stmt = Stmt {
            kind: StmtKind::If {
                cond: Box::new(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Array,
                        name: args_name,
                    },
                    line,
                }),
                then_block: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("die".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str("Too many arguments for __SUB__".to_owned()),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
                elsifs: Vec::new(),
                else_block: None,
            },
            line,
        };
        let ret_stmt = Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Bareword("CORE::__SUB__".to_owned()),
                line,
            }),
            line,
        };
        Expr {
            kind: ExprKind::DoBlock(vec![assign_stmt, check_stmt, ret_stmt]),
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn anon_sub_captures_lexical_cold(&self, body: &[Stmt]) -> bool {
        if self.lexical_scalars.is_empty()
            && self.lexical_arrays.is_empty()
            && self.lexical_hashes.is_empty()
        {
            return false;
        }
        let mut used: HashSet<(VarSigil, String)> = HashSet::new();
        for s in body {
            collect_stmt_vars(s, &mut used);
        }
        let mut local_decls: HashSet<(VarSigil, String)> = HashSet::new();
        collect_stmt_local_decls_cold(body, &mut local_decls);
        for (sigil, name) in used {
            if local_decls.contains(&(sigil, name.clone())) {
                continue;
            }
            let is_outer = match sigil {
                VarSigil::Scalar => self.lexical_scalars.contains(&name),
                VarSigil::Array => self.lexical_arrays.contains(&name),
                VarSigil::Hash => self.lexical_hashes.contains(&name),
                _ => false,
            };
            if is_outer {
                return true;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn queue_anon_closure_proto_attrs_cold(&mut self, attrs: &[String], line: u32) {
        if attrs.is_empty() {
            return;
        }
        let proto_sub = Expr {
            kind: ExprKind::AnonSub {
                proto: None,
                body: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("die".to_owned()),
                                line,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Str("Closure prototype called".to_owned()),
                                line,
                            }],
                            filehandle: None,
                        },
                        line,
                    }),
                    line,
                }],
            },
            line,
        };
        let mut call_args = Vec::with_capacity(2 + attrs.len());
        call_args.push(Expr {
            kind: ExprKind::SpecialConst(SpecialConst::Package),
            line,
        });
        call_args.push(proto_sub);
        for a in attrs {
            call_args.push(Expr {
                kind: ExprKind::Str(a.clone()),
                line,
            });
        }
        let body = vec![
            Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Require(Box::new(Expr {
                        kind: ExprKind::Str("attributes.pm".to_owned()),
                        line,
                    })),
                    line,
                }),
                line,
            },
            Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::MethodCall {
                        invocant: Box::new(Expr {
                            kind: ExprKind::Bareword("attributes".to_owned()),
                            line,
                        }),
                        method: MethodName::Static("import".to_owned()),
                        args: call_args,
                        super_call: false,
                    },
                    line,
                }),
                line,
            },
        ];
        self.pending_begin_stmts.push(Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body,
            },
            line,
        });
    }

    #[cold]
    #[inline(never)]
    fn queue_var_attr_calls(
        &mut self,
        target: &Expr,
        attrs: &[String],
        typed_cls: Option<&str>,
        kind: DeclKind,
        line: u32,
    ) {
        self.queue_var_attr_calls_into(target, attrs, typed_cls, kind, line, false);
    }

    #[cold]
    #[inline(never)]
    fn queue_var_attr_calls_into(
        &mut self,
        target: &Expr,
        attrs: &[String],
        typed_cls: Option<&str>,
        kind: DeclKind,
        line: u32,
        before_stmt: bool,
    ) {
        let mut vars: Vec<(VarSigil, String)> = Vec::new();
        collect_decl_target_vars(target, &mut vars);
        if vars.is_empty() {
            return;
        }
        let mut body: Vec<Stmt> = Vec::with_capacity(2 + vars.len());
        body.push(Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Require(Box::new(Expr {
                    kind: ExprKind::Str("attributes.pm".to_owned()),
                    line,
                })),
                line,
            }),
            line,
        });
        // Avoid Cartesian O(|vars| * |attrs|) AST cloning when multiple variables share attributes
        // (G59): bind the attribute strings ONCE into a scoped lexical array and pass it by variable.
        let shared_attrs_var = if vars.len() > 1 && !attrs.is_empty() {
            let tmp_id = self.tmp_counter;
            self.tmp_counter += 1;
            let arr_name = format!("__perlrs_vattrs_{}", tmp_id);
            let attr_exprs: Vec<Expr> = attrs
                .iter()
                .map(|a| Expr {
                    kind: ExprKind::Str(a.clone()),
                    line,
                })
                .collect();
            body.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Assign,
                        lhs: Box::new(Expr {
                            kind: ExprKind::Decl {
                                kind: DeclKind::My,
                                target: Box::new(Expr {
                                    kind: ExprKind::Var {
                                        sigil: VarSigil::Array,
                                        name: arr_name.clone(),
                                    },
                                    line,
                                }),
                                typed_pkg: None,
                            },
                            line,
                        }),
                        rhs: Box::new(Expr {
                            kind: ExprKind::List(attr_exprs),
                            line,
                        }),
                    },
                    line,
                }),
                line,
            });
            Some(arr_name)
        } else {
            None
        };
        for (sigil, name) in vars {
            let mut call_args = Vec::with_capacity(if shared_attrs_var.is_some() { 3 } else { 2 + attrs.len() });
            let pkg_expr = match typed_cls {
                Some(cls) if cls != "__PACKAGE__" => Expr {
                    kind: ExprKind::Str(cls.to_owned()),
                    line,
                },
                _ => Expr {
                    kind: ExprKind::SpecialConst(SpecialConst::Package),
                    line,
                },
            };
            call_args.push(pkg_expr);
            call_args.push(Expr {
                kind: ExprKind::Unary {
                    op: UnOp::Ref,
                    operand: Box::new(Expr {
                        kind: ExprKind::Var { sigil, name },
                        line,
                    }),
                },
                line,
            });
            if let Some(ref arr_name) = shared_attrs_var {
                call_args.push(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Array,
                        name: arr_name.clone(),
                    },
                    line,
                });
            } else {
                for a in attrs {
                    call_args.push(Expr {
                        kind: ExprKind::Str(a.clone()),
                        line,
                    });
                }
            }
            body.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::MethodCall {
                        invocant: Box::new(Expr {
                            kind: ExprKind::Bareword("attributes".to_owned()),
                            line,
                        }),
                        method: MethodName::Static("import".to_owned()),
                        args: call_args,
                        super_call: false,
                    },
                    line,
                }),
                line,
            });
        }
        let wrap_block = shared_attrs_var.is_some() && !matches!(kind, DeclKind::Our | DeclKind::State);
        if kind == DeclKind::Our {
            self.pending_after_stmts.push(Stmt {
                kind: StmtKind::PhaseBlock {
                    phase: "BEGIN".to_owned(),
                    body,
                },
                line,
            });
        } else if kind == DeclKind::State {
            let guard_name = format!(
                "__perlrs_sattr_{}_{}",
                line,
                self.pending_after_stmts.len()
            );
            self.pending_after_stmts.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Decl {
                        kind: DeclKind::State,
                        target: Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: guard_name.clone(),
                            },
                            line,
                        }),
                        typed_pkg: None,
                    },
                    line,
                }),
                line,
            });
            let mut guarded = Vec::with_capacity(1 + body.len());
            guarded.push(Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Assign,
                        lhs: Box::new(Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: guard_name.clone(),
                            },
                            line,
                        }),
                        rhs: Box::new(Expr {
                            kind: ExprKind::Int(1),
                            line,
                        }),
                    },
                    line,
                }),
                line,
            });
            guarded.extend(body);
            self.pending_after_stmts.push(Stmt {
                kind: StmtKind::If {
                    cond: Box::new(Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::Not,
                            operand: Box::new(Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Scalar,
                                    name: guard_name,
                                },
                                line,
                            }),
                        },
                        line,
                    }),
                    then_block: guarded,
                    elsifs: Vec::new(),
                    else_block: None,
                },
                line,
            });
        } else if before_stmt {
            if wrap_block {
                self.pending_begin_stmts.push(Stmt {
                    kind: StmtKind::Block(body),
                    line,
                });
            } else {
                self.pending_begin_stmts.extend(body);
            }
        } else if wrap_block {
            self.pending_after_stmts.push(Stmt {
                kind: StmtKind::Block(body),
                line,
            });
        } else {
            self.pending_after_stmts.extend(body);
        }
    }

    #[cold]
    #[inline(never)]
    fn queue_sub_attr_calls(&mut self, sub_name: &str, attrs: &[String], line: u32) {
        if attrs.is_empty() {
            return;
        }
        let pkg_expr = if let Some(pos) = sub_name.rfind("::") {
            let p = sub_name[..pos].trim_start_matches("::");
            Expr {
                kind: ExprKind::Str(if p.is_empty() { "main".to_owned() } else { p.to_owned() }),
                line,
            }
        } else {
            Expr {
                kind: ExprKind::SpecialConst(SpecialConst::Package),
                line,
            }
        };
        let mut call_args = Vec::with_capacity(2 + attrs.len());
        call_args.push(pkg_expr);
        call_args.push(Expr {
            kind: ExprKind::Unary {
                op: UnOp::Ref,
                operand: Box::new(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Code,
                        name: sub_name.to_owned(),
                    },
                    line,
                }),
            },
            line,
        });
        for a in attrs {
            call_args.push(Expr {
                kind: ExprKind::Str(a.clone()),
                line,
            });
        }
        let body = vec![
            Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::Require(Box::new(Expr {
                        kind: ExprKind::Str("attributes.pm".to_owned()),
                        line,
                    })),
                    line,
                }),
                line,
            },
            Stmt {
                kind: StmtKind::Expr(Expr {
                    kind: ExprKind::MethodCall {
                        invocant: Box::new(Expr {
                            kind: ExprKind::Bareword("attributes".to_owned()),
                            line,
                        }),
                        method: MethodName::Static("import".to_owned()),
                        args: call_args,
                        super_call: false,
                    },
                    line,
                }),
                line,
            },
        ];
        self.pending_after_stmts.push(Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body,
            },
            line,
        });
    }

    #[cold]
    #[inline(never)]
    fn wrap_anon_sub_attrs(&mut self, anon_expr: Expr, attrs: &[String], line: u32) -> Expr {
        let tmp_id = self.tmp_counter;
        self.tmp_counter += 1;
        let tmp_name = format!("__attr_sub_{}", tmp_id);
        let mut call_args = Vec::with_capacity(2 + attrs.len());
        call_args.push(Expr {
            kind: ExprKind::SpecialConst(SpecialConst::Package),
            line,
        });
        call_args.push(Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: tmp_name.clone(),
            },
            line,
        });
        for a in attrs {
            call_args.push(Expr {
                kind: ExprKind::Str(a.clone()),
                line,
            });
        }
        Expr {
            kind: ExprKind::DoBlock(vec![
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(Expr {
                                kind: ExprKind::Decl {
                                    kind: DeclKind::My,
                                    target: Box::new(Expr {
                                        kind: ExprKind::Var {
                                            sigil: VarSigil::Scalar,
                                            name: tmp_name.clone(),
                                        },
                                        line,
                                    }),
                                    typed_pkg: None,
                                },
                                line,
                            }),
                            rhs: Box::new(anon_expr),
                        },
                        line,
                    }),
                    line,
                },
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Require(Box::new(Expr {
                            kind: ExprKind::Str("attributes.pm".to_owned()),
                            line,
                        })),
                        line,
                    }),
                    line,
                },
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::MethodCall {
                            invocant: Box::new(Expr {
                                kind: ExprKind::Bareword("attributes".to_owned()),
                                line,
                            }),
                            method: MethodName::Static("import".to_owned()),
                            args: call_args,
                            super_call: false,
                        },
                        line,
                    }),
                    line,
                },
                Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: tmp_name,
                        },
                        line,
                    }),
                    line,
                },
            ]),
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn check_do_removed_sub_syntax_cold(&self, line: u32) -> Result<(), String> {
        if matches!(self.peek().kind, TokenKind::VarScalar(_))
            && matches!(self.peek_at(1).kind, TokenKind::LParen)
        {
            return Err(self.err_at_near("syntax error", line, "("));
        }
        if let TokenKind::Ident(ref name) = self.peek().kind {
            if matches!(self.peek_at(1).kind, TokenKind::LParen)
                && name != "CORE"
                && !name.starts_with("CORE::")
                && !is_unparen_list_op(name)
                && !is_unparen_unary_op(name)
                && !is_zero_arg_builtin(name)
                && !is_bare_zero_arg_builtin(name)
                && !matches!(
                    name.as_str(),
                    "do" | "eval" | "evalbytes" | "require" | "undef" | "my" | "our"
                        | "local" | "state" | "sub" | "not" | "print" | "printf" | "say"
                        | "map" | "grep" | "sort" | "readline" | "scalar" | "ref"
                        | "defined" | "exists" | "delete" | "keys" | "values" | "each"
                        | "__LINE__" | "__FILE__" | "__PACKAGE__" | "__SUB__"
                )
            {
                let near = format!("do {}(", name);
                return Err(self.err_at_near("syntax error", line, &near));
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn emit_lex_sub_proto_warning_cold(&mut self, short_name: &str, proto: &str, line: u32) -> bool {
        if is_parser_signature_not_proto(proto) {
            return false;
        }
        let bytes = proto.as_bytes();
        let mut i = 0usize;
        let mut saw_slurpy: Option<char> = None;
        let mut saw_underscore = false;
        let mut msg: Option<String> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if let Some(sl) = saw_slurpy {
                msg = Some(format!("Prototype after '{}' for {} : {}", sl, short_name, proto));
                break;
            }
            if saw_underscore && !matches!(b, b';' | b'@' | b'%') {
                msg = Some(format!(
                    "Illegal character after '_' in prototype for {} : {}",
                    short_name, proto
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
                                    "Illegal character in prototype for {} : {}",
                                    short_name, proto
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
                            "Illegal character in prototype for {} : {}",
                            short_name, proto
                        ));
                        break;
                    }
                }
                _ => {
                    msg = Some(format!(
                        "Illegal character in prototype for {} : {}",
                        short_name, proto
                    ));
                    break;
                }
            }
        }
        if let Some(m) = msg {
            self.lex_warnings.push((line, m));
            true
        } else {
            false
        }
    }

    #[inline(never)]
    fn maybe_push_extra_proto_warnings(&mut self, fq_name: &str, proto: &str, line: u32) {
        let bytes = proto.as_bytes();
        if is_parser_signature_not_proto(proto) {
            let mut i = 0usize;
            let mut saw_slurpy: Option<char> = None;
            let mut saw_underscore = false;
            let mut warned_illegal = false;
            let mut warned_after_slurpy = false;
            let mut warned_after_underscore = false;
            let mut warned_missing_bracket = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_whitespace() {
                    i += 1;
                    continue;
                }
                let is_valid_char = matches!(b, b'$' | b'@' | b'%' | b'*' | b'&' | b';' | b'+' | b'_' | b'\\');
                if let Some(sl) = saw_slurpy {
                    if !is_valid_char {
                        if !warned_illegal {
                            warned_illegal = true;
                            self.lex_warnings.push((
                                line,
                                format!("Illegal character in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                        i += 1;
                        continue;
                    }
                    if !warned_after_slurpy {
                        warned_after_slurpy = true;
                        self.lex_warnings.push((
                            line,
                            format!("Prototype after '{}' for {} : {}", sl, fq_name, proto),
                        ));
                    }
                    i += 1;
                    continue;
                }
                if saw_underscore && !matches!(b, b';' | b'@' | b'%') {
                    if !warned_after_underscore {
                        warned_after_underscore = true;
                        self.lex_warnings.push((
                            line,
                            format!("Illegal character after '_' in prototype for {} : {}", fq_name, proto),
                        ));
                    }
                    if !is_valid_char && !warned_illegal {
                        warned_illegal = true;
                        self.lex_warnings.push((
                            line,
                            format!("Illegal character in prototype for {} : {}", fq_name, proto),
                        ));
                    }
                    saw_underscore = false;
                    i += 1;
                    continue;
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
                            let mut closed = false;
                            while i < bytes.len() {
                                if bytes[i] == b']' {
                                    closed = true;
                                    i += 1;
                                    break;
                                }
                                if !matches!(bytes[i], b'$' | b'@' | b'%' | b'*' | b'&') && !warned_illegal {
                                    warned_illegal = true;
                                    self.lex_warnings.push((
                                        line,
                                        format!("Illegal character in prototype for {} : {}", fq_name, proto),
                                    ));
                                }
                                i += 1;
                            }
                            if !closed && !warned_missing_bracket {
                                warned_missing_bracket = true;
                                self.lex_warnings.push((
                                    line,
                                    format!("Missing ']' in prototype for {} : {}", fq_name, proto),
                                ));
                            }
                        } else if i < bytes.len() && matches!(bytes[i], b'$' | b'@' | b'%' | b'*' | b'&') {
                            i += 1;
                        } else if !warned_illegal {
                            warned_illegal = true;
                            self.lex_warnings.push((
                                line,
                                format!("Illegal character in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                    }
                    b'[' => {
                        saw_underscore = false;
                        if !bytes[i + 1..].contains(&b']') {
                            if !warned_missing_bracket {
                                warned_missing_bracket = true;
                                self.lex_warnings.push((
                                    line,
                                    format!("Missing ']' in prototype for {} : {}", fq_name, proto),
                                ));
                            }
                        } else if !warned_illegal {
                            warned_illegal = true;
                            self.lex_warnings.push((
                                line,
                                format!("Illegal character in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                        i += 1;
                    }
                    _ => {
                        saw_underscore = false;
                        if !warned_illegal {
                            warned_illegal = true;
                            self.lex_warnings.push((
                                line,
                                format!("Illegal character in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                        i += 1;
                    }
                }
            }
            return;
        }
        let mut i = 0usize;
        let mut saw_underscore = false;
        let mut warned_illegal = false;
        let mut warned_missing_bracket = false;
        let mut warned_after_underscore = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if saw_underscore {
                if !matches!(b, b';' | b'@' | b'%' | b'$' | b'*' | b'&' | b'+' | b'_' | b'\\') {
                    if b == b']' {
                        if !warned_after_underscore {
                            warned_after_underscore = true;
                            self.lex_warnings.push((
                                line,
                                format!("Illegal character after '_' in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                    } else if !warned_illegal {
                        warned_illegal = true;
                        self.lex_warnings.push((
                            line,
                            format!("Illegal character in prototype for {} : {}", fq_name, proto),
                        ));
                    }
                }
                saw_underscore = false;
            }
            match b {
                b'_' => {
                    saw_underscore = true;
                    i += 1;
                }
                b'\\' => {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                        let mut closed = false;
                        while i < bytes.len() {
                            if bytes[i] == b']' {
                                closed = true;
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        if !closed && !warned_missing_bracket {
                            warned_missing_bracket = true;
                            self.lex_warnings.push((
                                line,
                                format!("Missing ']' in prototype for {} : {}", fq_name, proto),
                            ));
                        }
                    } else if i < bytes.len() {
                        i += 1;
                    }
                }
                b'[' => {
                    if !bytes[i + 1..].contains(&b']') && !warned_missing_bracket {
                        warned_missing_bracket = true;
                        self.lex_warnings.push((
                            line,
                            format!("Missing ']' in prototype for {} : {}", fq_name, proto),
                        ));
                    }
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }

    #[inline(never)]
    fn apply_known_proto_arg_checks(
        &self,
        word: &str,
        args: &mut [Expr],
        line: u32,
    ) -> Result<(), String> {
        let Some(proto) = self.lookup_sub_proto(word) else {
            return Ok(());
        };
        if !proto.contains('*') && !proto.contains("\\[") {
            return Ok(());
        }
        enum Slot {
            Glob,
            RefClass(String),
            Other,
            Slurpy,
        }
        let mut slots: Vec<Slot> = Vec::new();
        let mut min_required = 0usize;
        let mut optional = false;
        let bytes = proto.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            match b {
                b';' => {
                    optional = true;
                    i += 1;
                }
                b'@' | b'%' => {
                    slots.push(Slot::Slurpy);
                    break;
                }
                b'*' => {
                    if !optional {
                        min_required += 1;
                    }
                    slots.push(Slot::Glob);
                    i += 1;
                }
                b'\\' => {
                    if !optional {
                        min_required += 1;
                    }
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                        let start = i;
                        while i < bytes.len() && bytes[i] != b']' {
                            i += 1;
                        }
                        let cls = proto[start..i].to_owned();
                        if i < bytes.len() && bytes[i] == b']' {
                            i += 1;
                        }
                        slots.push(Slot::RefClass(cls));
                    } else {
                        if i < bytes.len() {
                            i += 1;
                        }
                        slots.push(Slot::Other);
                    }
                }
                b'$' | b'&' | b'+' | b'_' => {
                    if !optional && b != b'_' {
                        min_required += 1;
                    }
                    slots.push(Slot::Other);
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
        let mut idx = 0usize;
        for slot in &slots {
            if idx >= args.len() {
                break;
            }
            match slot {
                Slot::Slurpy => break,
                Slot::Other => {
                    idx += 1;
                }
                Slot::Glob => {
                    if matches!(args[idx].kind, ExprKind::Var { sigil: VarSigil::Glob, .. }) {
                        let placeholder = Expr {
                            kind: ExprKind::Undef,
                            line,
                        };
                        let orig = std::mem::replace(&mut args[idx], placeholder);
                        args[idx] = Expr {
                            kind: ExprKind::Unary {
                                op: UnOp::Ref,
                                operand: Box::new(orig),
                            },
                            line,
                        };
                    }
                    idx += 1;
                }
                Slot::RefClass(cls) => {
                    let mut inner = &args[idx];
                    loop {
                        match &inner.kind {
                            ExprKind::Unary { op: UnOp::Pos, operand } => inner = operand,
                            ExprKind::List(xs) if xs.len() == 1 => inner = &xs[0],
                            _ => break,
                        }
                    }
                    let ok = cls.bytes().any(|c| match c {
                        b'$' => matches!(
                            &inner.kind,
                            ExprKind::Var { sigil: VarSigil::Scalar, .. }
                                | ExprKind::Deref { sigil: VarSigil::Scalar, .. }
                                | ExprKind::Index { .. }
                                | ExprKind::Decl { .. }
                                | ExprKind::ArrayLastIdx(_)
                                | ExprKind::Binary { op: BinOp::Assign, .. }
                        ),
                        b'@' => matches!(
                            &inner.kind,
                            ExprKind::Var { sigil: VarSigil::Array, .. }
                                | ExprKind::Deref { sigil: VarSigil::Array, .. }
                                | ExprKind::Decl { .. }
                        ),
                        b'%' => matches!(
                            &inner.kind,
                            ExprKind::Var { sigil: VarSigil::Hash, .. }
                                | ExprKind::Deref { sigil: VarSigil::Hash, .. }
                                | ExprKind::Decl { .. }
                        ),
                        b'&' => matches!(
                            &inner.kind,
                            ExprKind::Var { sigil: VarSigil::Code, .. }
                                | ExprKind::Deref { sigil: VarSigil::Code, .. }
                                | ExprKind::AnonSub { .. }
                        ),
                        b'*' => matches!(
                            &inner.kind,
                            ExprKind::Var { sigil: VarSigil::Glob, .. }
                                | ExprKind::Deref { sigil: VarSigil::Glob, .. }
                        ),
                        _ => false,
                    });
                    if !ok {
                        let fq = if word.contains("::") {
                            word.to_owned()
                        } else {
                            format!("{}::{}", self.current_package, word)
                        };
                        let got = match &inner.kind {
                            ExprKind::Var { sigil: VarSigil::Scalar, .. } => "scalar",
                            ExprKind::Var { sigil: VarSigil::Array, .. } => "array",
                            ExprKind::Var { sigil: VarSigil::Hash, .. } => "hash",
                            ExprKind::Var { sigil: VarSigil::Code, .. } => "subroutine",
                            ExprKind::Var { sigil: VarSigil::Glob, .. } => "glob",
                            _ => "constant item",
                        };
                        let mut msg = format!(
                            "Type of arg {} to {} must be one of [{}] (not {}) at {} line {}.\n",
                            idx + 1,
                            fq,
                            cls,
                            got,
                            self.current_file,
                            line
                        );
                        if args.len() < min_required {
                            msg.push_str(&format!(
                                "Not enough arguments for {} at {} line {}.\n",
                                fq, self.current_file, line
                            ));
                        }
                        return Err(msg);
                    }
                    idx += 1;
                }
            }
        }
        Ok(())
    }
}

enum SigParamKind {
    Scalar {
        name: Option<String>,
        default: Option<Option<Expr>>,
    },
    SlurpyArray {
        name: Option<String>,
    },
    SlurpyHash {
        name: Option<String>,
    },
}

struct SigParam {
    kind: SigParamKind,
    line: u32,
}

#[cold]
#[inline(never)]
fn sig_tok_display(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Int(i) => i.to_string(),
        TokenKind::Float(f) => f.to_string(),
        TokenKind::Ident(s) => s.clone(),
        TokenKind::VarScalar(n) => format!("${}", n),
        TokenKind::VarArray(n) => format!("@{}", n),
        TokenKind::VarHash(n) => format!("%{}", n),
        _ => "expr".to_owned(),
    }
}

#[cold]
#[inline(never)]
fn wrap_no_illegalproto_stmt_cold(stmt: Stmt, line: u32) -> Stmt {
    Stmt {
        kind: StmtKind::Block(vec![
            Stmt {
                kind: StmtKind::Use {
                    negated: true,
                    module: "warnings".to_owned(),
                    version: None,
                    args: Some(Box::new(Expr {
                        kind: ExprKind::Str("illegalproto".to_owned()),
                        line,
                    })),
                },
                line,
            },
            stmt,
        ]),
        line,
    }
}

#[inline(never)]
fn validate_decl_var_names(
    kind: DeclKind,
    target: &Expr,
    file: &str,
    line: u32,
    in_eval: bool,
) -> Result<(), String> {
    match &target.kind {
        ExprKind::Var { sigil, name } if name.contains("::") => {
            let sig_ch = match sigil {
                VarSigil::Scalar => '$',
                VarSigil::Array => '@',
                VarSigil::Hash => '%',
                VarSigil::Code => '&',
                VarSigil::Glob => '*',
            };
            match kind {
                DeclKind::Our => Err(parser_err_at_line_parts("No package name allowed for variable ", sig_ch, name, " in \"our\"", file, line)),
                DeclKind::My => Err(parser_err_at_line_parts("\"my\" variable ", sig_ch, name, " can't be in a package", file, line)),
                DeclKind::State => Err(parser_err_at_line_parts("\"state\" variable ", sig_ch, name, " can't be in a package", file, line)),
                DeclKind::Local => Ok(()),
            }
        }
        ExprKind::Var { sigil, name }
            if matches!(kind, DeclKind::My | DeclKind::State)
                && (name == "_"
                    || !name
                        .chars()
                        .next()
                        .map(|c| c.is_alphabetic() || (c == '_' && name.len() > 1))
                        .unwrap_or(false)) =>
        {
            let sig_ch = match sigil {
                VarSigil::Scalar => '$',
                VarSigil::Array => '@',
                VarSigil::Hash => '%',
                VarSigil::Code => '&',
                VarSigil::Glob => '*',
            };
            let decl_kw = match kind {
                DeclKind::My => "my",
                DeclKind::State => "state",
                _ => unreachable!(),
            };
            let suffix = if in_eval || file.starts_with("(eval ") {
                String::new()
            } else {
                format!("\nExecution of {} aborted due to compilation errors.", file)
            };
            Err(format!(
                "Can't use global {}{} in \"{}\" at {} line {}, near \"{} {}{}\"{}",
                sig_ch, name, decl_kw, file, line, decl_kw, sig_ch, name, suffix
            ))
        }
        ExprKind::Decl { kind: inner_kind, .. } => {
            Err(format_redeclare_err_cold(kind, *inner_kind, file, line, false))
        }
        ExprKind::Ternary { .. } if kind != DeclKind::State => {
            Err(format_cant_declare_expr_err_cold("conditional expression", kind, file, line))
        }
        ExprKind::DoBlock(_) if kind != DeclKind::State => {
            Err(format_cant_declare_expr_err_cold("do block", kind, file, line))
        }
        ExprKind::Deref { sigil, .. } if kind != DeclKind::State => {
            let deref_kind = match sigil {
                VarSigil::Scalar => "scalar dereference",
                VarSigil::Array => "array dereference",
                VarSigil::Hash => "hash dereference",
                VarSigil::Code => "subroutine dereference",
                VarSigil::Glob => "glob dereference",
            };
            let decl_kw = match kind {
                DeclKind::My => "my",
                DeclKind::Our => "our",
                DeclKind::State => "state",
                DeclKind::Local => return Ok(()),
            };
            Err(format!(
                "Can't declare {} in \"{}\" at {} line {}.\n",
                deref_kind, decl_kw, file, line
            ))
        }
        ExprKind::Unary { op: UnOp::Ref, operand } => {
            validate_decl_var_names(kind, operand, file, line, in_eval)
        }
        ExprKind::List(items) => {
            for (idx, it) in items.iter().enumerate() {
                if let ExprKind::Decl { kind: inner_kind, .. } = &it.kind {
                    return Err(format_redeclare_err_cold(kind, *inner_kind, file, line, idx > 0));
                }
                validate_decl_var_names(kind, it, file, line, in_eval)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_refalias_lhs(lhs: &Expr) -> bool {
    match &lhs.kind {
        ExprKind::Unary { op: UnOp::Ref, .. } => true,
        ExprKind::List(items) => items.iter().any(is_refalias_lhs),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn build_single_declared_ref(
    kind: DeclKind,
    var_expr: Expr,
    extra_refs: usize,
    is_assign_lhs: bool,
    line: u32,
) -> Expr {
    let base = if is_assign_lhs {
        Expr {
            kind: ExprKind::Unary {
                op: UnOp::Ref,
                operand: Box::new(Expr {
                    kind: ExprKind::Decl {
                        kind,
                        target: Box::new(var_expr),
                        typed_pkg: None,
                    },
                    line,
                }),
            },
            line,
        }
    } else if matches!(
        var_expr.kind,
        ExprKind::Var {
            sigil: VarSigil::Array | VarSigil::Hash,
            ..
        }
    ) {
        // `((my @a ? () : ()), \@a)` declares in enclosing lexical scope and yields `\@a`
        // cleanly in BOTH scalar and list contexts.
        let var_ref = var_expr.clone();
        let decl_cond = Expr {
            kind: ExprKind::Ternary {
                cond: Box::new(Expr {
                    kind: ExprKind::Decl {
                        kind,
                        target: Box::new(var_expr),
                        typed_pkg: None,
                    },
                    line,
                }),
                then_expr: Box::new(Expr {
                    kind: ExprKind::List(Vec::new()),
                    line,
                }),
                else_expr: Box::new(Expr {
                    kind: ExprKind::List(Vec::new()),
                    line,
                }),
            },
            line,
        };
        Expr {
            kind: ExprKind::List(vec![
                decl_cond,
                Expr {
                    kind: ExprKind::Unary {
                        op: UnOp::Ref,
                        operand: Box::new(var_ref),
                    },
                    line,
                },
            ]),
            line,
        }
    } else {
        Expr {
            kind: ExprKind::Unary {
                op: UnOp::Ref,
                operand: Box::new(Expr {
                    kind: ExprKind::Decl {
                        kind,
                        target: Box::new(var_expr),
                        typed_pkg: None,
                    },
                    line,
                }),
            },
            line,
        }
    };
    let mut acc = base;
    for _ in 0..extra_refs {
        acc = Expr {
            kind: ExprKind::Unary {
                op: UnOp::Ref,
                operand: Box::new(acc),
            },
            line,
        };
    }
    acc
}

#[cold]
#[inline(never)]
fn build_declared_ref_expr(
    kind: DeclKind,
    target: Expr,
    ref_count: usize,
    is_assign_lhs: bool,
    line: u32,
    declared_ref_nodes: &mut usize,
) -> Result<Expr, ()> {
    if ref_count > 0 {
        let extra = ref_count - 1;
        match target.kind {
            ExprKind::List(items) => {
                if is_assign_lhs && extra == 0 {
                    return Ok(Expr {
                        kind: ExprKind::Unary {
                            op: UnOp::Ref,
                            operand: Box::new(Expr {
                                kind: ExprKind::Decl {
                                    kind,
                                    target: Box::new(Expr {
                                        kind: ExprKind::List(items),
                                        line,
                                    }),
                                    typed_pkg: None,
                                },
                                line,
                            }),
                        },
                        line,
                    });
                }
                if extra > 0 {
                    let added = extra.saturating_mul(items.len());
                    *declared_ref_nodes = declared_ref_nodes.saturating_add(added);
                    if added > 2048 || *declared_ref_nodes > 4096 {
                        return Err(());
                    }
                }
                let built: Vec<Expr> = items
                    .into_iter()
                    .map(|it| build_single_declared_ref(kind, it, extra, is_assign_lhs, line))
                    .collect();
                Ok(Expr {
                    kind: ExprKind::List(built),
                    line,
                })
            }
            _ => {
                if extra > 0 {
                    *declared_ref_nodes = declared_ref_nodes.saturating_add(extra);
                    if *declared_ref_nodes > 4096 {
                        return Err(());
                    }
                }
                Ok(build_single_declared_ref(kind, target, extra, is_assign_lhs, line))
            }
        }
    } else {
        // `my (\$a)`, `my (\$f, $g)`, `my (\($d, $e))`, `my (\\$i)`
        match target.kind {
            ExprKind::List(items) => {
                let mut built = Vec::with_capacity(items.len());
                for it in items {
                    built.push(expand_decl_list_item(
                        kind,
                        it,
                        is_assign_lhs,
                        line,
                        declared_ref_nodes,
                    )?);
                }
                Ok(Expr {
                    kind: ExprKind::List(built),
                    line,
                })
            }
            _ => expand_decl_list_item(kind, target, is_assign_lhs, line, declared_ref_nodes),
        }
    }
}

#[cold]
#[inline(never)]
fn expand_decl_list_item(
    kind: DeclKind,
    mut item: Expr,
    is_assign_lhs: bool,
    line: u32,
    declared_ref_nodes: &mut usize,
) -> Result<Expr, ()> {
    let mut depth = 0usize;
    while let ExprKind::Unary { op: UnOp::Ref, operand } = item.kind {
        depth += 1;
        item = *operand;
    }
    if depth == 0 {
        Ok(Expr {
            kind: ExprKind::Decl {
                kind,
                target: Box::new(item),
                typed_pkg: None,
            },
            line,
        })
    } else {
        build_declared_ref_expr(kind, item, depth, is_assign_lhs, line, declared_ref_nodes)
    }
}

#[inline(never)]
fn is_parser_signature_not_proto(p: &str) -> bool {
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
        ExprKind::List(items)
            if (items.len() == 1 && is_paren_pragma_guard(&items[0]))
                || (items.len() >= 2
                    && items[..items.len() - 1].iter().any(is_paren_pragma_guard)) =>
        {
            out.push(Expr {
                kind: ExprKind::List(items),
                line: expr.line,
            });
        }
        ExprKind::List(items) => {
            for it in items {
                flatten_comma_into(it, out);
            }
        }
        _ => out.push(expr),
    }
}

#[cold]
#[inline(never)]
pub fn convert_raw_interp_regex(raw_parts: Vec<RawInterpPart>) -> Result<Vec<InterpPart>, String> {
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
            RawInterpPart::CustomCharName(name) => {
                out.push(InterpPart::Lit(format!("N{{{}}}", name)));
            }
            RawInterpPart::Utf8Mark => {}
        }
    }
    Ok(out)
}

/// Returns `Some(inner_code)` ONLY when `pattern.trim()` is a single balanced
/// `(?{ ... })` wrapper with zero text, `$var`, or second `(?{` outside it.
#[cold]
#[inline(never)]
pub fn extract_pure_code_eval(pattern: &str) -> Option<&str> {
    let trimmed = pattern.trim();
    let trimmed = trimmed.strip_suffix(".*").unwrap_or(trimmed);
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

#[cold]
#[inline(never)]
pub fn extract_prefix_code_eval(pattern: &str) -> Option<(&str, &str)> {
    let trimmed = pattern.trim();
    if !trimmed.ends_with("})") {
        return None;
    }
    let start = trimmed.find("(?{")?;
    if start == 0 {
        return None;
    }
    let prefix = &trimmed[..start];
    let code = extract_pure_code_eval(&trimmed[start..])?;
    if prefix.contains("(?{") || prefix.contains("(??{") {
        return None;
    }
    // Reject if prefix contains top-level unparenthesized alternation `|`
    // (e.g. `/a|b(?{ ... })/` where `a` must NOT trigger the code block).
    let bytes = prefix.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => depth = depth.saturating_sub(1),
            b'|' if !in_class && depth == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    if depth != 0 || in_class {
        return None;
    }
    Some((prefix, code))
}

/// Split a static regex containing trailing `(?{...})` along top-level `|` branches when
/// every branch is either plain, pure `(?{...})`, or `<prefix>(?{...})` (so e.g.
/// `/a|b(?{ $hit = 1 })/` tries `a` first and only runs `$hit = 1` if branch `b` matches,
/// while mid-pattern `a(?{...})b` remains rejected per security invariants).
#[cold]
#[inline(never)]
pub fn extract_alt_code_eval(pattern: &str) -> Option<Vec<(String, Option<String>)>> {
    if !pattern.contains("(?{") || pattern.contains("(??{") {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut parts: Vec<&str> = Vec::new();
    let mut seg_start = 0usize;
    let mut pdepth = 0usize;
    let mut in_class = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => pdepth += 1,
            b')' if !in_class => pdepth = pdepth.saturating_sub(1),
            b'|' if !in_class && pdepth == 0 => {
                parts.push(&pattern[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if pdepth != 0 || in_class || parts.is_empty() {
        return None;
    }
    parts.push(&pattern[seg_start..]);
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        if !p.contains("(?{") {
            out.push((p.to_owned(), None));
        } else if let Some(code) = extract_pure_code_eval(p) {
            out.push((String::new(), Some(code.to_owned())));
        } else if let Some((prefix, code)) = extract_prefix_code_eval(p) {
            out.push((prefix.to_owned(), Some(code.to_owned())));
        } else {
            return None;
        }
    }
    Some(out)
}

#[inline(never)]
pub fn has_var_interp(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() && matches!(bytes[i + 1], b'Q' | b'U' | b'L' | b'F' | b'u' | b'l' | b'N') {
                return true;
            }
            i += 2;
            continue;
        }
        // Skip balanced `(?{...})` and `(??{...})` code blocks inside regexes
        if bytes[i] == b'(' && i + 2 < bytes.len() && bytes[i + 1] == b'?' {
            let brace_pos = if bytes[i + 2] == b'{' {
                Some(i + 2)
            } else if bytes[i + 2] == b'?' && i + 3 < bytes.len() && bytes[i + 3] == b'{' {
                Some(i + 3)
            } else {
                None
            };
            if let Some(mut j) = brace_pos {
                let mut depth = 0usize;
                let mut in_sq = false;
                let mut in_dq = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b == b'\\' && j + 1 < bytes.len() {
                        j += 2;
                        continue;
                    }
                    if in_sq {
                        if b == b'\'' {
                            in_sq = false;
                        }
                    } else if in_dq {
                        if b == b'"' {
                            in_dq = false;
                        }
                    } else if b == b'\'' {
                        in_sq = true;
                    } else if b == b'"' {
                        in_dq = true;
                    } else if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            j += 1;
                            if j < bytes.len() && bytes[j] == b')' {
                                j += 1;
                            }
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if (bytes[i] == b'$' || bytes[i] == b'@') && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            // Don't treat regex end anchor `$` followed by `)`, `|`, `/`, etc. as interpolation
            if next.is_ascii_alphabetic()
                || next == b'_'
                || next == b'{'
                || (next == b':' && i + 2 < bytes.len() && bytes[i + 2] == b':')
                || (bytes[i] == b'$'
                    && matches!(
                        next,
                        b'^' | b'$' | b'#' | b'"' | b'!' | b'@' | b',' | b';' | b'=' | b'%'
                            | b'~' | b'-' | b'&' | b'`' | b'\'' | b'<' | b'>' | b']'
                            | b'0'..=b'9'
                    ))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline(never)]
fn has_var_interp_str(s: &str) -> bool {
    if has_var_interp(s) {
        return true;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if matches!(
                next,
                b'?' | b'.' | b'/' | b'\\' | b'+' | b'|' | b':' | b'(' | b')'
            ) {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod re_code_block_parser_tests {
    use super::*;

    fn first_match_regex(src: &str) -> RegexLit {
        let prog = Parser::parse_source(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
        for stmt in prog.stmts {
            if let StmtKind::Expr(e) = stmt.kind {
                if let ExprKind::Match { regex, .. } = e.kind {
                    return *regex;
                }
                if let ExprKind::Qr(regex) = e.kind {
                    return *regex;
                }
            }
        }
        panic!("no match/qr regex in {src}");
    }

    #[test]
    fn pure_literal_and_mixed_interp_placeholders() {
        let r1 = first_match_regex(r#""A" =~ /(?{"{"})/"#);
        assert_eq!(r1.pattern, "\x01REEVAL:0\x01");
        assert!(r1.interp_parts.is_none());
        assert_eq!(r1.code_blocks.len(), 1);
        assert_eq!(r1.code_blocks[0].raw_code, r#""{""#);
        assert!(r1.code_blocks[0].from_literal);
        assert!(!r1.code_blocks[0].is_postponed);
        assert!(!r1.code_blocks[0].is_cond);

        let r2 = first_match_regex(r#""ab" =~ /(?{ $c++ }) $var (??{ 'x' })/"#);
        assert_eq!(r2.pattern, "\x01REEVAL:0\x01 $var \x01REPOST:1\x01");
        assert_eq!(r2.code_blocks.len(), 2);
        assert!(r2.code_blocks[1].is_postponed);
        let parts = r2.interp_parts.expect("expected interp_parts for $var");
        assert!(parts.iter().any(|p| matches!(p, InterpPart::Lit(s) if s.contains("\x01REEVAL:0\x01"))));
        assert!(parts.iter().any(|p| matches!(p, InterpPart::Lit(s) if s.contains("\x01REPOST:1\x01"))));
        assert!(parts.iter().any(|p| matches!(p, InterpPart::Expr(_))));

        let r3 = first_match_regex(r#""ab" =~ /(?(?{ $x > 0 })a|b)/"#);
        assert_eq!(r3.pattern, "(?(\x01RECOND:0\x01)a|b)");
        assert!(r3.interp_parts.is_none());
        assert_eq!(r3.code_blocks.len(), 1);
        assert!(r3.code_blocks[0].is_cond);
        assert!(!r3.code_blocks[0].is_postponed);

        let r4 = first_match_regex(r#""ab" =~ /(?(??{ 'a' })a|b)/"#);
        assert_eq!(r4.pattern, "(?(??{ 'a' })a|b)");
        assert!(r4.code_blocks.is_empty());
    }

    #[test]
    fn dynamic_only_and_single_quoted_and_subst() {
        let dyn_r = first_match_regex(r#""x" =~ /$pat/"#);
        assert_eq!(dyn_r.pattern, "$pat");
        assert!(dyn_r.code_blocks.is_empty());
        assert!(dyn_r.interp_parts.is_some());

        let sq_r = first_match_regex(r#""x" =~ m'(?{ $c++ }) $p'"#);
        assert_eq!(sq_r.pattern, "\x01REEVAL:0\x01 $p");
        assert!(sq_r.interp_parts.is_none());
        assert_eq!(sq_r.code_blocks.len(), 1);

        let prog = Parser::parse_source(r#"$t =~ s/a(?{ $c++ })b/X/"#).unwrap();
        let StmtKind::Expr(e) = &prog.stmts[0].kind else { panic!("expected expr") };
        let ExprKind::Subst { subst, .. } = &e.kind else { panic!("expected subst") };
        assert_eq!(subst.pattern, "a\x01REEVAL:0\x01b");
        assert_eq!(subst.code_blocks.len(), 1);
        assert!(subst.code_blocks[0].from_literal);
    }

    #[test]
    fn propagates_compile_time_syntax_errors_and_line_numbers() {
        assert!(Parser::parse_source(r#""a" =~ /(?{ my = ; })/"#).is_err());
        assert!(Parser::parse_source(r#""a" =~ /(?{ 1 }/"#).is_err());

        let e_f = Parser::parse_source(r#"m'a(?{f()+'"#).unwrap_err();
        assert!(e_f.contains("Missing right curly or square bracket"), "got {e_f}");
        let e_b = Parser::parse_source(r#"m'a(?{{1}+'"#).unwrap_err();
        assert!(e_b.contains("Missing right curly or square bracket"), "got {e_b}");
        let e_s = Parser::parse_source(r#"m' (?{(^{})'"#).unwrap_err();
        assert!(e_s.contains("syntax error"), "got {e_s}");

        let r = first_match_regex("\n\n\"a\" =~ /a\n(?{ 1 })/");
        assert_eq!(r.code_blocks.len(), 1);
        assert_eq!(r.code_blocks[0].line, 4);
    }

    #[test]
    fn unmatched_open_paren_and_unicode_charset_promotion() {
        for ok_src in [
            r#"qr/)(/"#,
            r#"qr')('i"#,
            r#"qr/(?/"#,
            r#"qr/(?i/"#,
            r#"qr/(?a-x/"#,
            r#"qr/\p{upper:]}|\337(?|ss)|)(?0/"#,
            r#"qr/(?(1)/"#,
            r#"qr/(?(?[]))/"#,
            r#"qr/(?;x/"#,
            r#"qr/(?[ \t ]/"#,
            r#"qr/(*script_run/"#,
        ] {
            assert!(Parser::parse_source(ok_src).is_ok(), "should defer: {ok_src}");
        }
        let err = Parser::parse_source(r#"qr{(?{a})(?<b>\g{c}})}"#).unwrap_err();
        assert!(
            err.contains(r"Unmatched ( in regex; marked by <-- HERE in m/(?{a})( <-- HERE ?<b>\g{c}/"),
            "got: {err}"
        );
        let dbg_err = Parser::parse_source(r#"use re Debug=>"ALL";qr{(?{a})(?<b>\g{c}})}"#).unwrap_err();
        assert!(
            dbg_err.contains("Assembling pattern from 2 elements\n")
                && dbg_err.contains("Compiling REx \"(?{a})(?<b>\\g{c}\"\n")
                && dbg_err.contains("<(?<b>\\g{c}>    |   4|      piec   \n")
                && dbg_err.contains("lsbr~ tying lastbr REFN0 (6) to ender CLOSE1 'b' (8) offset 2\n")
                && dbg_err.contains("Freeing REx: \"(?{a})(?<b>\\g{c}\""),
            "got: {dbg_err}"
        );

        for promoted in [
            r#"qr/\N{U+41}\x{c1}/i"#,
            r#"qr'\N{U+41}\x{c1}'i"#,
            r#"qr/[\N{U+41}\x{c1}]/i"#,
            r#"qr/\xe0\pL/i"#,
            r#"qr/\N{EMPTY-STR}\xdc/i"#,
            r#"qr/\N{EMPTY-STR}$s/i"#,
            r#"use re "/d"; qr/\N{U+41}\x{c1}/i"#,
        ] {
            let r = first_match_regex(promoted);
            assert!(r.flags.contains('u'), "expected /u for {promoted}, got flags={:?}", r.flags);
        }

        for unchanged in [
            r#"qr/\N{1}\xdc/i"#,
            r#"qr/\\N{U+41}\xdc/i"#,
            r#"qr/\Q\N{U+41}\E/i"#,
            r#"qr/(?#\N{U+41})/i"#,
            r#"qr/\N{U+41}/a"#,
            r#"qr/\N{U+41}/l"#,
            r#"qr/\N{U+41}/d"#,
        ] {
            let r = first_match_regex(unchanged);
            assert!(!r.flags.contains('u'), "unexpected /u for {unchanged}, got flags={:?}", r.flags);
        }
    }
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
            | "reset" | "study" | "dump" | "readpipe" | "umask" | "readlink"
            | "mkdir" | "rmdir" | "chdir" | "unlink"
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
            | "tie" | "binmode" | "select"
            | "waitpid" | "pipe" | "kill" | "sysopen" | "sysread" | "syswrite" | "sysseek"
            | "socket" | "bind" | "listen" | "accept" | "connect" | "setsockopt"
            | "getsockopt" | "getsockname" | "getpeername" | "shutdown" | "send" | "recv"
            | "socketpair" | "flock"
            | "seekdir" | "setpgrp" | "getpriority" | "setpriority" | "crypt" | "ioctl" | "syscall"
            | "gethostbyaddr" | "getnetbyaddr" | "getservbyname" | "getservbyport"
            | "shmget" | "shmctl" | "shmread" | "shmwrite"
            | "semget" | "semctl" | "semop"
            | "msgget" | "msgctl" | "msgsnd" | "msgrcv"
            | "formline" | "dbmopen" | "opendir"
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
            | "readdir" | "closedir" | "glob" | "localtime" | "gmtime"
            | "caller" | "getc" | "alarm" | "fileno" | "prototype" | "pos"
            | "rewinddir" | "telldir" | "getpgrp" | "chroot" | "write" | "dbmclose"
            | "readpipe" | "reset" | "study" | "lock" | "dump"
            | "getpwnam" | "getpwuid" | "getgrnam" | "getgrgid"
            | "gethostbyname" | "sethostent" | "getnetbyname" | "setnetent"
            | "getprotobyname" | "getprotobynumber" | "setprotoent" | "setservent"
            | "readlink" | "umask" | "tied" | "untie"
    )
}

#[cold]
#[inline(never)]
fn format_line_has_fields(line: &str) -> bool {
    line.bytes().any(|b| b == b'@' || b == b'^')
}

#[cold]
#[inline(never)]
fn format_line_is_infinite_repeat_cold(line: &str) -> bool {
    if !line.contains("~~") {
        return false;
    }
    let bytes = line.as_bytes();
    let mut has_at_num = false;
    for i in 0..bytes.len() {
        if bytes[i] == b'^' {
            return false;
        }
        if bytes[i] == b'@' {
            let next = bytes.get(i + 1).copied();
            if next == Some(b'#')
                || (next == Some(b'0')
                    && (bytes.get(i + 2) == Some(&b'#')
                        || (bytes.get(i + 2) == Some(&b'.') && bytes.get(i + 3) == Some(&b'#'))))
                || (next == Some(b'.') && bytes.get(i + 2) == Some(&b'#'))
            {
                has_at_num = true;
            }
        }
    }
    has_at_num
}

#[cold]
#[inline(never)]
fn format_redeclare_err_cold(
    outer: DeclKind,
    inner: DeclKind,
    file: &str,
    line: u32,
    after_comma: bool,
) -> String {
    let kw = |k: DeclKind| match k {
        DeclKind::My => "my",
        DeclKind::Our => "our",
        DeclKind::State => "state",
        DeclKind::Local => "local",
    };
    let near = if after_comma {
        format!(", {}", kw(inner))
    } else {
        format!("({}", kw(inner))
    };
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    format!(
        "Can't redeclare \"{}\" in \"{}\" at {} line {}, near \"{}\"{}",
        kw(inner),
        kw(outer),
        file,
        line,
        near,
        suffix
    )
}

#[cold]
#[inline(never)]
fn format_cant_declare_expr_err_cold(
    what: &str,
    outer: DeclKind,
    file: &str,
    line: u32,
) -> String {
    let kw = match outer {
        DeclKind::My => "my",
        DeclKind::Our => "our",
        DeclKind::State => "state",
        DeclKind::Local => "local",
    };
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    format!(
        "Can't declare {} in \"{}\" at {} line {}, at EOF{}",
        what, kw, file, line, suffix
    )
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

#[cold]
#[inline(never)]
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

#[cold]
#[inline(never)]
fn collect_typed_field_checks(
    stmts: &[Stmt],
    typed_vars: &HashMap<String, (String, usize)>,
) -> Vec<(String, String, String, u32, usize)> {
    #[cold]
    #[inline(never)]
    fn extract_const_keys(e: &Expr, out: &mut Vec<String>) {
        match &e.kind {
            ExprKind::Str(s) | ExprKind::Bareword(s) => out.push(s.clone()),
            ExprKind::Qw(ws) => out.extend(ws.iter().cloned()),
            ExprKind::List(items) => {
                for it in items {
                    extract_const_keys(it, out);
                }
            }
            ExprKind::Binary { op: BinOp::Comma, lhs, rhs } => {
                extract_const_keys(lhs, out);
                extract_const_keys(rhs, out);
            }
            _ => {}
        }
    }
    #[cold]
    #[inline(never)]
    fn walk_expr(
        e: &Expr,
        typed_vars: &HashMap<String, (String, usize)>,
        out: &mut Vec<(String, String, String, u32, usize)>,
    ) {
        match &e.kind {
            ExprKind::Index { target, index, is_hash: true, is_arrow } => {
                let var_name = if *is_arrow {
                    match &target.kind {
                        ExprKind::Var { sigil: VarSigil::Scalar, name } => Some(name.as_str()),
                        _ => None,
                    }
                } else {
                    match &target.kind {
                        ExprKind::Deref {
                            sigil: VarSigil::Scalar | VarSigil::Hash,
                            operand,
                        } => match &operand.kind {
                            ExprKind::Var { sigil: VarSigil::Scalar, name } => Some(name.as_str()),
                            _ => None,
                        },
                        _ => None,
                    }
                };
                if let Some(name) = var_name {
                    if let Some((cls, bidx)) = typed_vars.get(name) {
                        let mut keys = Vec::new();
                        extract_const_keys(index, &mut keys);
                        for k in keys {
                            out.push((cls.clone(), name.to_owned(), k, e.line, *bidx));
                        }
                    }
                }
                walk_expr(target, typed_vars, out);
                walk_expr(index, typed_vars, out);
            }
            ExprKind::Slice { target, indices, is_hash: true, .. } => {
                let var_name = match &target.kind {
                    ExprKind::Deref { sigil: VarSigil::Hash, operand } => match &operand.kind {
                        ExprKind::Var { sigil: VarSigil::Scalar, name } => Some(name.as_str()),
                        _ => None,
                    },
                    ExprKind::Var { sigil: VarSigil::Scalar, name } => Some(name.as_str()),
                    _ => None,
                };
                if let Some(vname) = var_name {
                    if let Some((cls, bidx)) = typed_vars.get(vname) {
                        let mut keys = Vec::new();
                        extract_const_keys(indices, &mut keys);
                        for k in keys {
                            out.push((cls.clone(), vname.to_owned(), k, e.line, *bidx));
                        }
                    }
                }
                walk_expr(target, typed_vars, out);
                walk_expr(indices, typed_vars, out);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, typed_vars, out);
                walk_expr(rhs, typed_vars, out);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::Decl { target: operand, .. }
            | ExprKind::UndefTarget(operand) => walk_expr(operand, typed_vars, out),
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                walk_expr(cond, typed_vars, out);
                walk_expr(then_expr, typed_vars, out);
                walk_expr(else_expr, typed_vars, out);
            }
            ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
                for it in items {
                    walk_expr(it, typed_vars, out);
                }
            }
            ExprKind::Call { callee, args, filehandle } => {
                walk_expr(callee, typed_vars, out);
                if let Some(fh) = filehandle {
                    walk_expr(fh, typed_vars, out);
                }
                for a in args {
                    walk_expr(a, typed_vars, out);
                }
            }
            ExprKind::MethodCall { invocant, args, .. } => {
                walk_expr(invocant, typed_vars, out);
                for a in args {
                    walk_expr(a, typed_vars, out);
                }
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) | ExprKind::AnonSub { body: bs, .. } => {
                walk_stmts(bs, typed_vars, out);
            }
            ExprKind::Return(Some(v)) => walk_expr(v, typed_vars, out),
            _ => {}
        }
    }
    #[cold]
    #[inline(never)]
    fn walk_stmts(
        stmts: &[Stmt],
        typed_vars: &HashMap<String, (String, usize)>,
        out: &mut Vec<(String, String, String, u32, usize)>,
    ) {
        for s in stmts {
            match &s.kind {
                StmtKind::Expr(e) => walk_expr(e, typed_vars, out),
                StmtKind::Block(bs) | StmtKind::SubDef { body: bs, .. } | StmtKind::PhaseBlock { body: bs, .. } => {
                    walk_stmts(bs, typed_vars, out);
                }
                StmtKind::Package { block: Some(bs), .. } => walk_stmts(bs, typed_vars, out),
                StmtKind::If { cond, then_block, elsifs, else_block }
                | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                    walk_expr(cond, typed_vars, out);
                    walk_stmts(then_block, typed_vars, out);
                    for (ec, eb) in elsifs {
                        walk_expr(ec, typed_vars, out);
                        walk_stmts(eb, typed_vars, out);
                    }
                    if let Some(eb) = else_block {
                        walk_stmts(eb, typed_vars, out);
                    }
                }
                StmtKind::While { cond, body, continue_block, .. } => {
                    walk_expr(cond, typed_vars, out);
                    walk_stmts(body, typed_vars, out);
                    if let Some(cb) = continue_block {
                        walk_stmts(cb, typed_vars, out);
                    }
                }
                StmtKind::Foreach { list, body, continue_block, .. } => {
                    walk_expr(list, typed_vars, out);
                    walk_stmts(body, typed_vars, out);
                    if let Some(cb) = continue_block {
                        walk_stmts(cb, typed_vars, out);
                    }
                }
                StmtKind::Modifier { stmt, expr, .. } => {
                    walk_stmts(std::slice::from_ref(stmt.as_ref()), typed_vars, out);
                    walk_expr(expr, typed_vars, out);
                }
                StmtKind::Labeled { stmt, .. } => {
                    walk_stmts(std::slice::from_ref(stmt.as_ref()), typed_vars, out);
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk_stmts(stmts, typed_vars, &mut out);
    out
}

#[cold]
#[inline(never)]
fn validate_strict_package_version(raw: &str, line: u32) -> Result<String, String> {
    let err = |reason: &str| {
        Err(format!(
            "Invalid version format ({}) at - line {}.\n",
            reason, line
        ))
    };
    if raw.is_empty() {
        return err("non-numeric data");
    }
    if let Some(rest) = raw.strip_prefix('v') {
        if rest.is_empty() || rest.starts_with('.') {
            return err("dotted-decimal versions require at least three parts");
        }
        if rest.contains('_') {
            return err("no underscores");
        }
        let parts: Vec<&str> = rest.split('.').collect();
        for p in &parts {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return err("non-numeric data");
            }
        }
        if parts[0].len() > 1 && parts[0].starts_with('0') {
            return err("no leading zeros");
        }
        if parts.len() < 3 {
            return err("dotted-decimal versions require at least three parts");
        }
        for p in &parts[1..] {
            if p.len() > 3 {
                return err("maximum 3 digits between decimals");
            }
        }
        let mut vstr = String::with_capacity(parts.len());
        for p in &parts {
            let n: u32 = p.parse().map_err(|_| {
                format!("Invalid version format (non-numeric data) at - line {}.\n", line)
            })?;
            if let Some(ch) = char::from_u32(n) {
                vstr.push(ch);
            }
        }
        return Ok(vstr);
    }
    if raw.starts_with('.') {
        return err("0 before decimal required");
    }
    if !raw.as_bytes()[0].is_ascii_digit() {
        return err("non-numeric data");
    }
    if let Some(dot_pos) = raw.find('.') {
        let int_part = &raw[..dot_pos];
        let after_dot = &raw[dot_pos + 1..];
        if int_part.contains('_') {
            return err("no underscores");
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit()) {
            return err("non-numeric data");
        }
        if after_dot.is_empty() || (!after_dot.as_bytes()[0].is_ascii_digit() && !after_dot.contains('.')) {
            return err("fractional part required");
        }
        if after_dot.contains('.') {
            return err("dotted-decimal versions must begin with 'v'");
        }
        if after_dot.contains('_') {
            return err("no underscores");
        }
        if !after_dot.bytes().all(|b| b.is_ascii_digit()) {
            return err("non-numeric data");
        }
        if int_part.len() > 1 && int_part.starts_with('0') {
            return err("no leading zeros");
        }
        let f: f64 = raw.parse().map_err(|_| {
            format!("Invalid version format (non-numeric data) at - line {}.\n", line)
        })?;
        return Ok(f.to_string());
    }
    if raw.contains('_') {
        return err("no underscores");
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return err("non-numeric data");
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return err("no leading zeros");
    }
    Ok(raw.to_owned())
}

#[inline(never)]
fn braced_punct_var_name(tok: &TokenKind) -> Option<String> {
    Some(match tok {
        TokenKind::At => "@".to_owned(),
        TokenKind::Dollar => "$".to_owned(),
        TokenKind::Percent => "%".to_owned(),
        TokenKind::Star => "*".to_owned(),
        TokenKind::Bang => "!".to_owned(),
        TokenKind::Question => "?".to_owned(),
        TokenKind::Plus => "+".to_owned(),
        TokenKind::Minus => "-".to_owned(),
        TokenKind::Slash => "/".to_owned(),
        TokenKind::Semi => ";".to_owned(),
        TokenKind::Colon => ":".to_owned(),
        TokenKind::Comma => ",".to_owned(),
        TokenKind::Dot => ".".to_owned(),
        TokenKind::BitOr => "|".to_owned(),
        TokenKind::Amp => "&".to_owned(),
        TokenKind::Eq => "=".to_owned(),
        TokenKind::Lt => "<".to_owned(),
        TokenKind::Gt => ">".to_owned(),
        TokenKind::Tilde => "~".to_owned(),
        TokenKind::BitXor => "^".to_owned(),
        TokenKind::Backslash => "\\".to_owned(),
        TokenKind::Int(n) if *n >= 0 => n.to_string(),
        _ => return None,
    })
}

#[cold]
#[inline(never)]
fn proto_has_illegal_chars(proto: &str) -> bool {
    let mut chars = proto.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' | '$' | '@' | '%' | '*' | '&' | ';' | '+' | '_' => {}
            '\\' => {
                if let Some(&nc) = chars.peek() {
                    if nc == '[' {
                        chars.next();
                        while let Some(ic) = chars.next() {
                            if ic == ']' {
                                break;
                            }
                            if !matches!(ic, '$' | '@' | '%' | '*' | '&') {
                                return true;
                            }
                        }
                    } else if matches!(nc, '$' | '@' | '%' | '*' | '&') {
                        chars.next();
                    } else {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

#[cold]
#[inline(never)]
fn find_balanced_delim(s: &str, open: u8, close: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn is_bare_ident_key(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cold]
#[inline(never)]
fn hoist_block_subdefs(stmts: Vec<Stmt>) -> Vec<Stmt> {
    // Identify named `sub` definitions at index > 0 that are referenced/called earlier in the block.
    let mut hoist_indices: Vec<usize> = Vec::new();
    for (i, st) in stmts.iter().enumerate().skip(1) {
        if let StmtKind::SubDef { name, .. } = &st.kind {
            let short = name.rsplit("::").next().unwrap_or(name);
            if stmts[..i].iter().any(|prev| stmt_mentions_sub(prev, name, short)) {
                hoist_indices.push(i);
            }
        }
    }
    if hoist_indices.is_empty() {
        return stmts;
    }
    let max_hoist_idx = *hoist_indices.last().unwrap();
    let mut sub_vars: HashSet<(VarSigil, String)> = HashSet::new();
    for &hi in &hoist_indices {
        if let StmtKind::SubDef { body, .. } = &stmts[hi].kind {
            for bs in body {
                collect_stmt_vars(bs, &mut sub_vars);
            }
        }
    }
    let mut leading_uses: Vec<Stmt> = Vec::new();
    let mut hoisted_decls: Vec<Stmt> = Vec::new();
    let mut hoisted_subs: Vec<Stmt> = Vec::new();
    let mut body_stmts: Vec<Stmt> = Vec::with_capacity(stmts.len());
    let mut in_leading_uses = true;
    for (idx, st) in stmts.into_iter().enumerate() {
        if hoist_indices.contains(&idx) {
            in_leading_uses = false;
            hoisted_subs.push(st);
            continue;
        }
        if in_leading_uses && matches!(st.kind, StmtKind::Use { .. }) {
            leading_uses.push(st);
            continue;
        }
        in_leading_uses = false;
        if idx < max_hoist_idx && !sub_vars.is_empty() {
            let line = st.line;
            if let StmtKind::Expr(Expr {
                kind:
                    ExprKind::Binary {
                        op: BinOp::Assign,
                        lhs,
                        rhs,
                    },
                line: eline,
            }) = st.kind
            {
                if let ExprKind::Decl {
                    kind: decl_kind @ (DeclKind::My | DeclKind::Our | DeclKind::State),
                    target,
                    typed_pkg,
                } = lhs.kind
                {
                    let mut decl_vars = HashSet::new();
                    collect_expr_vars(&target, &mut decl_vars);
                    let overlaps_sub = decl_vars.iter().any(|v| sub_vars.contains(v));
                    let mut rhs_vars = HashSet::new();
                    if overlaps_sub {
                        collect_expr_vars(&rhs, &mut rhs_vars);
                    }
                    let overlaps_rhs = decl_vars.iter().any(|v| rhs_vars.contains(v));
                    if overlaps_sub && !overlaps_rhs {
                        hoisted_decls.push(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Decl {
                                    kind: decl_kind,
                                    target: target.clone(),
                                    typed_pkg,
                                },
                                line: eline,
                            }),
                            line,
                        });
                        body_stmts.push(Stmt {
                            kind: StmtKind::Expr(Expr {
                                kind: ExprKind::Binary {
                                    op: BinOp::Assign,
                                    lhs: target,
                                    rhs,
                                },
                                line: eline,
                            }),
                            line,
                        });
                        continue;
                    }
                    body_stmts.push(Stmt {
                        kind: StmtKind::Expr(Expr {
                            kind: ExprKind::Binary {
                                op: BinOp::Assign,
                                lhs: Box::new(Expr {
                                    kind: ExprKind::Decl {
                                        kind: decl_kind,
                                        target,
                                        typed_pkg,
                                    },
                                    line: eline,
                                }),
                                rhs,
                            },
                            line: eline,
                        }),
                        line,
                    });
                    continue;
                }
                body_stmts.push(Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs,
                            rhs,
                        },
                        line: eline,
                    }),
                    line,
                });
                continue;
            } else if let StmtKind::Expr(Expr {
                kind:
                    ExprKind::Decl {
                        kind: DeclKind::My | DeclKind::Our | DeclKind::State,
                        ref target,
                        ..
                    },
                ..
            }) = st.kind
            {
                let mut decl_vars = HashSet::new();
                collect_expr_vars(target, &mut decl_vars);
                if decl_vars.iter().any(|v| sub_vars.contains(v)) {
                    hoisted_decls.push(st);
                    continue;
                }
            }
        }
        body_stmts.push(st);
    }
    let mut out = Vec::with_capacity(
        leading_uses.len() + hoisted_decls.len() + hoisted_subs.len() + body_stmts.len(),
    );
    out.extend(leading_uses);
    out.extend(hoisted_decls);
    out.extend(hoisted_subs);
    out.extend(body_stmts);
    out
}

#[cold]
#[inline(never)]
fn stmt_mentions_sub(stmt: &Stmt, name: &str, short: &str) -> bool {
    match &stmt.kind {
        StmtKind::Expr(e) => expr_mentions_sub(e, name, short),
        StmtKind::Block(bs) | StmtKind::PhaseBlock { body: bs, .. } | StmtKind::SubDef { body: bs, .. } => {
            bs.iter().any(|s| stmt_mentions_sub(s, name, short))
        }
        StmtKind::BlockContinue { body, continue_block } => {
            body.iter().any(|s| stmt_mentions_sub(s, name, short))
                || continue_block.iter().any(|s| stmt_mentions_sub(s, name, short))
        }
        StmtKind::If { cond, then_block, elsifs, else_block, .. } => {
            expr_mentions_sub(cond, name, short)
                || then_block.iter().any(|s| stmt_mentions_sub(s, name, short))
                || elsifs.iter().any(|(c, b)| {
                    expr_mentions_sub(c, name, short)
                        || b.iter().any(|s| stmt_mentions_sub(s, name, short))
                })
                || else_block
                    .as_ref()
                    .is_some_and(|b| b.iter().any(|s| stmt_mentions_sub(s, name, short)))
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            expr_mentions_sub(cond, name, short)
                || body.iter().any(|s| stmt_mentions_sub(s, name, short))
                || continue_block
                    .as_ref()
                    .is_some_and(|b| b.iter().any(|s| stmt_mentions_sub(s, name, short)))
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            expr_mentions_sub(list, name, short)
                || body.iter().any(|s| stmt_mentions_sub(s, name, short))
                || continue_block
                    .as_ref()
                    .is_some_and(|b| b.iter().any(|s| stmt_mentions_sub(s, name, short)))
        }
        StmtKind::CFor { init, cond, step, body, .. } => {
            init.as_ref().is_some_and(|e| expr_mentions_sub(e, name, short))
                || cond.as_ref().is_some_and(|e| expr_mentions_sub(e, name, short))
                || step.as_ref().is_some_and(|e| expr_mentions_sub(e, name, short))
                || body.iter().any(|s| stmt_mentions_sub(s, name, short))
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            stmt_mentions_sub(stmt, name, short) || expr_mentions_sub(expr, name, short)
        }
        StmtKind::Labeled { stmt, .. } => stmt_mentions_sub(stmt, name, short),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn expr_mentions_sub(expr: &Expr, name: &str, short: &str) -> bool {
    match &expr.kind {
        ExprKind::Bareword(w) => w == name || w == short,
        ExprKind::Var { sigil: VarSigil::Code, name: n } => n == name || n == short,
        ExprKind::Call { callee, args, filehandle } => {
            expr_mentions_sub(callee, name, short)
                || args.iter().any(|a| expr_mentions_sub(a, name, short))
                || filehandle.as_ref().is_some_and(|f| expr_mentions_sub(f, name, short))
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            expr_mentions_sub(invocant, name, short)
                || args.iter().any(|a| expr_mentions_sub(a, name, short))
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_mentions_sub(lhs, name, short) || expr_mentions_sub(rhs, name, short)
        }
        ExprKind::Unary { operand, .. } | ExprKind::Deref { operand, .. } => {
            expr_mentions_sub(operand, name, short)
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            expr_mentions_sub(cond, name, short)
                || expr_mentions_sub(then_expr, name, short)
                || expr_mentions_sub(else_expr, name, short)
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            items.iter().any(|e| expr_mentions_sub(e, name, short))
        }
        ExprKind::Index { target, index, .. } => {
            expr_mentions_sub(target, name, short) || expr_mentions_sub(index, name, short)
        }
        ExprKind::Slice { target, indices, .. } => {
            expr_mentions_sub(target, name, short) || expr_mentions_sub(indices, name, short)
        }
        ExprKind::Decl { target, .. } => expr_mentions_sub(target, name, short),
        ExprKind::Return(Some(e)) | ExprKind::EvalStr(e) | ExprKind::EvalBytes(e) | ExprKind::Require(e) => {
            expr_mentions_sub(e, name, short)
        }
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) | ExprKind::AnonSub { body: bs, .. } => {
            bs.iter().any(|s| stmt_mentions_sub(s, name, short))
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            let in_be = match block_or_expr {
                BlockOrExpr::Block(bs) => bs.iter().any(|s| stmt_mentions_sub(s, name, short)),
                BlockOrExpr::Expr(e) => expr_mentions_sub(e, name, short),
            };
            in_be || list.iter().any(|e| expr_mentions_sub(e, name, short))
        }
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn collect_stmt_vars(stmt: &Stmt, out: &mut HashSet<(VarSigil, String)>) {
    match &stmt.kind {
        StmtKind::Expr(e) => collect_expr_vars(e, out),
        StmtKind::Block(bs) | StmtKind::PhaseBlock { body: bs, .. } | StmtKind::SubDef { body: bs, .. } => {
            for s in bs {
                collect_stmt_vars(s, out);
            }
        }
        StmtKind::BlockContinue { body, continue_block } => {
            for s in body {
                collect_stmt_vars(s, out);
            }
            for s in continue_block {
                collect_stmt_vars(s, out);
            }
        }
        StmtKind::If { cond, then_block, elsifs, else_block, .. } => {
            collect_expr_vars(cond, out);
            for s in then_block {
                collect_stmt_vars(s, out);
            }
            for (c, b) in elsifs {
                collect_expr_vars(c, out);
                for s in b {
                    collect_stmt_vars(s, out);
                }
            }
            if let Some(b) = else_block {
                for s in b {
                    collect_stmt_vars(s, out);
                }
            }
        }
        StmtKind::While { cond, body, continue_block, .. } => {
            collect_expr_vars(cond, out);
            for s in body {
                collect_stmt_vars(s, out);
            }
            if let Some(b) = continue_block {
                for s in b {
                    collect_stmt_vars(s, out);
                }
            }
        }
        StmtKind::Foreach { list, body, continue_block, .. } => {
            collect_expr_vars(list, out);
            for s in body {
                collect_stmt_vars(s, out);
            }
            if let Some(b) = continue_block {
                for s in b {
                    collect_stmt_vars(s, out);
                }
            }
        }
        StmtKind::CFor { init, cond, step, body, .. } => {
            if let Some(e) = init { collect_expr_vars(e, out); }
            if let Some(e) = cond { collect_expr_vars(e, out); }
            if let Some(e) = step { collect_expr_vars(e, out); }
            for s in body {
                collect_stmt_vars(s, out);
            }
        }
        StmtKind::Modifier { stmt, expr, .. } => {
            collect_stmt_vars(stmt, out);
            collect_expr_vars(expr, out);
        }
        StmtKind::Labeled { stmt, .. } => collect_stmt_vars(stmt, out),
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn collect_expr_vars(expr: &Expr, out: &mut HashSet<(VarSigil, String)>) {
    match &expr.kind {
        ExprKind::Var { sigil, name } => {
            out.insert((*sigil, name.clone()));
        }
        ExprKind::ArrayLastIdx(name) => {
            out.insert((VarSigil::Array, name.clone()));
        }
        ExprKind::Index { target, index, is_hash, is_arrow } => {
            if !is_arrow {
                if let ExprKind::Var { name, .. } = &target.kind {
                    out.insert((
                        if *is_hash { VarSigil::Hash } else { VarSigil::Array },
                        name.clone(),
                    ));
                }
            }
            collect_expr_vars(target, out);
            collect_expr_vars(index, out);
        }
        ExprKind::Slice { target, indices, is_hash, .. } => {
            if let ExprKind::Var { name, .. } = &target.kind {
                out.insert((
                    if *is_hash { VarSigil::Hash } else { VarSigil::Array },
                    name.clone(),
                ));
            }
            collect_expr_vars(target, out);
            collect_expr_vars(indices, out);
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        ExprKind::Unary { operand, .. }
        | ExprKind::Deref { operand, .. }
        | ExprKind::RefLastIdx(operand) => {
            collect_expr_vars(operand, out);
        }
        ExprKind::Ternary { cond, then_expr, else_expr } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(then_expr, out);
            collect_expr_vars(else_expr, out);
        }
        ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
            for e in items {
                collect_expr_vars(e, out);
            }
        }
        ExprKind::Call { callee, args, filehandle } => {
            collect_expr_vars(callee, out);
            for a in args {
                collect_expr_vars(a, out);
            }
            if let Some(f) = filehandle {
                collect_expr_vars(f, out);
            }
        }
        ExprKind::MethodCall { invocant, args, .. } => {
            collect_expr_vars(invocant, out);
            for a in args {
                collect_expr_vars(a, out);
            }
        }
        ExprKind::Decl { target, .. } => collect_expr_vars(target, out),
        ExprKind::Return(Some(e)) | ExprKind::EvalStr(e) | ExprKind::EvalBytes(e) | ExprKind::Require(e) => {
            collect_expr_vars(e, out);
        }
        ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) | ExprKind::AnonSub { body: bs, .. } => {
            for s in bs {
                collect_stmt_vars(s, out);
            }
        }
        ExprKind::InterpStr(parts) => {
            for p in parts {
                if let InterpPart::Expr(e) = p {
                    collect_expr_vars(e, out);
                }
            }
        }
        ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
            match block_or_expr {
                BlockOrExpr::Block(bs) => {
                    for s in bs {
                        collect_stmt_vars(s, out);
                    }
                }
                BlockOrExpr::Expr(e) => collect_expr_vars(e, out),
            }
            for e in list {
                collect_expr_vars(e, out);
            }
        }
        _ => {}
    }
}

#[inline(never)]
fn normalize_legacy_format_names(source: &str) -> std::borrow::Cow<'_, str> {
    let mut changed = false;
    let mut out = String::new();
    let mut format_depth: usize = 0;
    let bytes = source.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let line_start = i;
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
        let has_nl = i < bytes.len() && bytes[i] == b'\n';
        let line = &source[line_start..i];
        if has_nl {
            i += 1;
        }
        let line_no_cr = line.strip_suffix('\r').unwrap_or(line);
        if format_depth > 0 {
            if line_no_cr == "." {
                format_depth -= 1;
            } else {
                let tr = line_no_cr.trim();
                if tr.starts_with("format")
                    && tr
                        .as_bytes()
                        .get(6)
                        .map(|&b| b.is_ascii_whitespace() || b == b'=')
                        .unwrap_or(false)
                {
                    let no_comment = tr.split('#').next().unwrap_or("").trim_end();
                    if no_comment.ends_with('=')
                        && !no_comment.ends_with("==")
                        && !no_comment.ends_with("!=")
                    {
                        format_depth += 1;
                    }
                }
            }
            if changed {
                out.push_str(line);
                if has_nl {
                    out.push('\n');
                }
            }
            continue;
        }

        let trimmed = line_no_cr.trim_start_matches([' ', '\t']);
        let leading_ws = &line_no_cr[..line_no_cr.len() - trimmed.len()];
        let mut rewritten: Option<String> = None;
        if let Some(after_kw) = trimmed.strip_prefix("format") {
            let after_ws = after_kw.trim_start_matches([' ', '\t']);
            if after_ws.len() < after_kw.len() {
                let name_end = after_ws
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '\'' && c != ':')
                    .unwrap_or(after_ws.len());
                let raw_name = &after_ws[..name_end];
                let rest = &after_ws[name_end..];
                let rest_trimmed = rest.trim_start_matches([' ', '\t']);
                let is_eq_eol = rest_trimmed.starts_with('=')
                    && !rest_trimmed.starts_with("==")
                    && !rest_trimmed.starts_with("=>")
                    && {
                        let after_eq = rest_trimmed[1..].trim_start_matches([' ', '\t']);
                        after_eq.is_empty() || after_eq.starts_with('#')
                    };
                if is_eq_eol
                    && !raw_name.is_empty()
                    && (raw_name.starts_with('\'')
                        || raw_name.starts_with("::")
                        || raw_name.contains('\''))
                {
                    let mut norm = raw_name.replace('\'', "::");
                    if norm.starts_with("::") {
                        norm = format!("main{}", norm);
                    }
                    let cr = if line.ends_with('\r') { "\r" } else { "" };
                    let ws_between = &after_kw[..after_kw.len() - after_ws.len()];
                    rewritten = Some(format!(
                        "{}format{}{}{}{}",
                        leading_ws, ws_between, norm, rest, cr
                    ));
                    format_depth += 1;
                } else if is_eq_eol {
                    format_depth += 1;
                }
            } else if after_ws.starts_with('=')
                && !after_ws.starts_with("==")
                && !after_ws.starts_with("=>")
            {
                let after_eq = after_ws[1..].trim_start_matches([' ', '\t']);
                if after_eq.is_empty() || after_eq.starts_with('#') {
                    format_depth += 1;
                }
            }
        }

        if let Some(new_line) = rewritten {
            if !changed {
                out.reserve(source.len() + 32);
                out.push_str(&source[..line_start]);
                changed = true;
            }
            out.push_str(&new_line);
            if has_nl {
                out.push('\n');
            }
        } else if changed {
            out.push_str(line);
            if has_nl {
                out.push('\n');
            }
        }
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(source)
    }
}

#[cold]
#[inline(never)]
fn collect_percent_hash_lines(source: &str) -> Vec<u32> {
    let mut lines = Vec::new();
    let mut logical_line: u32 = 1;
    for raw_line in source.split('\n') {
        let l = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let tr = l.trim_start();
        if let Some(rest) = tr.strip_prefix("#line") {
            if rest.starts_with([' ', '\t']) {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(num) = parts.first().and_then(|s| s.parse::<u32>().ok()) {
                    logical_line = num;
                    continue;
                }
            }
        }
        if l.contains("%#") {
            lines.push(logical_line);
        }
        logical_line = logical_line.saturating_add(1);
    }
    lines
}

#[cold]
#[inline(never)]
fn maybe_translate_sig_lex_error(source: &str, err: String) -> String {
    if err.starts_with("Unrecognized character ")
        && (source.contains("signatures")
            || source.contains("5.036")
            || source.contains("v5.36")
            || source.contains("5.038")
            || source.contains("v5.38"))
    {
        if let Some(here_idx) = err.rfind("<-- HERE") {
            let before_here = err[..here_idx].trim_end();
            if before_here.ends_with('(') {
                let before_paren = before_here[..before_here.len() - 1].trim_end();
                let is_sub_sig = before_paren.ends_with("sub")
                    || before_paren
                        .rsplit_once("sub ")
                        .is_some_and(|(_, name)| {
                            let n = name.trim();
                            !n.is_empty()
                                && n.chars()
                                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                        });
                if is_sub_sig {
                    let loc = err
                        .rfind(" at ")
                        .map(|idx| &err[idx..])
                        .unwrap_or(" at - line 1.\n");
                    return format!(
                        "A signature parameter must start with '$', '@' or '%'{}",
                        loc
                    );
                }
            }
        }
    }
    err
}

#[inline]
fn ident_segment_too_long(name: &str, max_len: usize) -> bool {
    if name.len() <= max_len {
        return false;
    }
    ident_segment_too_long_cold(name, max_len)
}

#[cold]
#[inline(never)]
fn ident_segment_too_long_cold(name: &str, max_len: usize) -> bool {
    if name.starts_with('^') || name.starts_with('{') {
        return false;
    }
    name.split("::").any(|seg| seg.len() > max_len)
}

#[inline(never)]
fn expr_is_list_assign_target(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::List(items) if items.len() == 1 && matches!(items[0].kind, ExprKind::Ternary { .. }) => {
            expr_is_list_assign_target(&items[0])
        }
        ExprKind::Ternary { then_expr, else_expr, .. } => {
            expr_is_list_assign_target(then_expr) || expr_is_list_assign_target(else_expr)
        }
        ExprKind::List(_)
        | ExprKind::Var { sigil: VarSigil::Array | VarSigil::Hash, .. }
        | ExprKind::Slice { .. }
        | ExprKind::Deref { sigil: VarSigil::Array | VarSigil::Hash, .. } => true,
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn parser_err_at_line(msg: &str, file: &str, line: u32) -> String {
    format!("{} at {} line {}.\n", msg, file, line)
}

#[cold]
#[inline(never)]
fn parser_err_at_line_parts(prefix: &str, sig: char, name: &str, suffix: &str, file: &str, line: u32) -> String {
    format!("{}{}{}{} at {} line {}.\n", prefix, sig, name, suffix, file, line)
}

#[inline(never)]
fn check_assign_lhs_errors(lhs: &Expr, file: &str, line: u32) -> Option<String> {
    if let Some(err) = check_refalias_or_translit_lhs_cold(lhs, false, file, line) {
        return Some(err);
    }
    match &lhs.kind {
        ExprKind::List(items) => {
            if items.len() == 1 {
                if let ExprKind::Ternary { then_expr, else_expr, .. } = &items[0].kind {
                    if expr_is_list_assign_target(then_expr) != expr_is_list_assign_target(else_expr) {
                        return Some(parser_err_at_line("Assignment to both a list and a scalar", file, line));
                    }
                }
            }
            for item in items {
                if let ExprKind::Bareword(w) = &item.kind {
                    if w != "undef" {
                        return Some(parser_err_at_line("Can't modify constant item in list assignment", file, line));
                    }
                }
            }
            None
        }
        ExprKind::Ternary { then_expr, else_expr, .. } => {
            if expr_is_list_assign_target(then_expr) != expr_is_list_assign_target(else_expr) {
                return Some(parser_err_at_line("Assignment to both a list and a scalar", file, line));
            }
            None
        }
        _ => None,
    }
}

#[inline(never)]
fn check_refalias_or_translit_lhs_cold(
    expr: &Expr,
    in_list: bool,
    file: &str,
    line: u32,
) -> Option<String> {
    let assign_kind = if in_list { "list assignment" } else { "scalar assignment" };
    match &expr.kind {
        ExprKind::Translit { .. } => Some(parser_err_at_line(
            &format!("Can't modify transliteration (tr///) in {}", assign_kind),
            file,
            line,
        )),
        ExprKind::Ternary { then_expr, else_expr, .. } => {
            check_refalias_or_translit_lhs_cold(then_expr, in_list, file, line)
                .or_else(|| check_refalias_or_translit_lhs_cold(else_expr, in_list, file, line))
        }
        ExprKind::List(items) => {
            for it in items {
                if let Some(err) = check_refalias_or_translit_lhs_cold(it, true, file, line) {
                    return Some(err);
                }
            }
            None
        }
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Bareword(w) = &callee.kind {
                if matches!(w.as_str(), "substr" | "vec") {
                    if let Some(first) = args.first() {
                        if matches!(
                            first.kind,
                            ExprKind::Var { sigil: VarSigil::Hash, .. }
                                | ExprKind::Deref { sigil: VarSigil::Hash, .. }
                        ) {
                            let suffix = if file.starts_with("(eval ") {
                                String::new()
                            } else {
                                format!("\nExecution of {} aborted due to compilation errors.", file)
                            };
                            return Some(format!(
                                "Can't modify hash dereference in {} at {} line {}, near \"3;\"{}",
                                w, file, line, suffix
                            ));
                        }
                    }
                }
            }
            None
        }
        ExprKind::Unary { op: UnOp::Ref, operand } => match &operand.kind {
            ExprKind::List(items) => {
                for it in items {
                    if let ExprKind::List(sub) = &it.kind {
                        if sub.len() == 1 {
                            let sub_inner = match &sub[0].kind {
                                ExprKind::Decl { target, .. } => target.as_ref(),
                                _ => &sub[0],
                            };
                            if matches!(sub_inner.kind, ExprKind::Var { sigil: VarSigil::Hash, .. }) {
                                return Some(parser_err_at_line(
                                    "Can't modify reference to parenthesized hash in list assignment",
                                    file,
                                    line,
                                ));
                            }
                        }
                    }
                    let inner = match &it.kind {
                        ExprKind::Decl { target, .. } => target.as_ref(),
                        _ => it,
                    };
                    if matches!(inner.kind, ExprKind::Deref { sigil: VarSigil::Array, .. }) {
                        return Some(parser_err_at_line(
                            "Can't modify reference to array dereference in list assignment",
                            file,
                            line,
                        ));
                    }
                    if matches!(inner.kind, ExprKind::Deref { sigil: VarSigil::Hash, .. }) {
                        return Some(parser_err_at_line(
                            "Can't modify reference to hash dereference in list assignment",
                            file,
                            line,
                        ));
                    }
                    if items.len() == 1 {
                        if let ExprKind::Decl { kind: DeclKind::Local, target, .. } = &it.kind {
                            if matches!(target.kind, ExprKind::Var { sigil: VarSigil::Array, .. }) {
                                return Some(parser_err_at_line(
                                    "Can't modify reference to localized parenthesized array in list assignment",
                                    file,
                                    line,
                                ));
                            }
                        }
                        if matches!(inner.kind, ExprKind::Var { sigil: VarSigil::Hash, .. }) {
                            return Some(parser_err_at_line(
                                "Can't modify reference to parenthesized hash in list assignment",
                                file,
                                line,
                            ));
                        }
                    }
                }
                None
            }
            ExprKind::DoBlock(_) => Some(parser_err_at_line(
                &format!("Can't modify reference to do block in {}", assign_kind),
                file,
                line,
            )),
            ExprKind::Bareword(w) if w == "pos" => Some(parser_err_at_line(
                &format!("Can't modify reference to match position in {}", assign_kind),
                file,
                line,
            )),
            ExprKind::Call { callee, .. }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "pos") =>
            {
                Some(parser_err_at_line(
                    &format!("Can't modify reference to match position in {}", assign_kind),
                    file,
                    line,
                ))
            }
            ExprKind::Bareword(w) if w == "glob" => Some(parser_err_at_line(
                &format!("Can't modify reference to glob in {}", assign_kind),
                file,
                line,
            )),
            ExprKind::Call { callee, .. }
                if matches!(&callee.kind, ExprKind::Bareword(w) if w == "glob") =>
            {
                Some(parser_err_at_line(
                    &format!("Can't modify reference to glob in {}", assign_kind),
                    file,
                    line,
                ))
            }
            ExprKind::Deref { sigil: VarSigil::Hash, .. } => Some(parser_err_at_line(
                &format!("Can't modify reference to hash dereference in {}", assign_kind),
                file,
                line,
            )),
            ExprKind::Deref { sigil: VarSigil::Array, .. } => Some(parser_err_at_line(
                &format!("Can't modify reference to array dereference in {}", assign_kind),
                file,
                line,
            )),
            _ => None,
        },
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn collect_decl_target_vars(expr: &Expr, out: &mut Vec<(VarSigil, String)>) {
    match &expr.kind {
        ExprKind::Var { sigil, name } => out.push((*sigil, name.clone())),
        ExprKind::Unary { op: UnOp::Ref, operand } => collect_decl_target_vars(operand, out),
        ExprKind::List(items) => {
            for it in items {
                collect_decl_target_vars(it, out);
            }
        }
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn is_unary_proto_str(proto: &str) -> bool {
    let cleaned: String = proto.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let rest = cleaned.trim_start_matches(';');
    if matches!(rest, "$" | "_" | "*" | "+" | "\\$" | "\\@" | "\\%" | "\\&" | "\\*") {
        return true;
    }
    if let Some(inner) = rest.strip_prefix("\\[").and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty() && inner.bytes().all(|b| matches!(b, b'$' | b'@' | b'%' | b'&' | b'*'));
    }
    false
}

#[inline(never)]
fn collect_raw_sub_protos(src: &str) -> HashMap<(u32, String), std::collections::VecDeque<String>> {
    let mut out: HashMap<(u32, String), std::collections::VecDeque<String>> = HashMap::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut in_comment = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line = line.saturating_add(1);
            in_comment = false;
            i += 1;
            continue;
        }
        if in_comment {
            i += 1;
            continue;
        }
        if b == b'#' {
            in_comment = true;
            i += 1;
            continue;
        }
        if b == b's'
            && i + 3 < bytes.len()
            && &bytes[i..i + 3] == b"sub"
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && bytes[i + 3].is_ascii_whitespace()
        {
            let sub_line = line;
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                if bytes[j] == b'\n' {
                    line = line.saturating_add(1);
                }
                j += 1;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'_'
                    || bytes[j] == b':'
                    || bytes[j] == b'\'')
            {
                j += 1;
            }
            if j > name_start {
                let raw_name = &src[name_start..j];
                let norm_name = if raw_name.contains('\'') {
                    raw_name.trim_start_matches('\'').replace('\'', "::")
                } else {
                    raw_name.to_owned()
                };
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    if bytes[j] == b'\n' {
                        line = line.saturating_add(1);
                    }
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    j += 1;
                    let pstart = j;
                    let mut depth = 1usize;
                    while j < bytes.len() && depth > 0 {
                        match bytes[j] {
                            b'\n' => line = line.saturating_add(1),
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 {
                                    out.entry((sub_line, norm_name))
                                        .or_default()
                                        .push_back(src[pstart..j].to_owned());
                                    j += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

#[inline(never)]
fn check_binding_lhs_modifiable(
    lhs: &Expr,
    op_desc: &str,
    file: &str,
    line: u32,
    in_eval: bool,
    lexical_arrays: &HashSet<String>,
    lexical_hashes: &HashSet<String>,
) -> Option<String> {
    let mut warn_prefix = String::new();
    let what = match &lhs.kind {
        ExprKind::Var { sigil: VarSigil::Array, name } => {
            if in_eval && op_desc == "transliteration (tr///)" {
                warn_prefix = format!(
                    "\x01LEXWARN:{}:Applying transliteration (tr///) to @{} will act on scalar(@{})\x01",
                    line, name, name
                );
            }
            if lexical_arrays.contains(name)
                || (in_eval && op_desc == "transliteration (tr///)" && !name.contains("::"))
            {
                "private array"
            } else {
                "array dereference"
            }
        }
        ExprKind::Deref { sigil: VarSigil::Array, .. } => "array dereference",
        ExprKind::Var { sigil: VarSigil::Hash, name } => {
            if lexical_hashes.contains(name) {
                "private hash"
            } else {
                "hash dereference"
            }
        }
        ExprKind::Deref { sigil: VarSigil::Hash, .. } => "hash dereference",
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Str(_)
        | ExprKind::VStr(_)
        | ExprKind::InterpStr(_)
        | ExprKind::Qw(_)
        | ExprKind::Undef => "constant item",
        _ => return None,
    };
    Some(format!(
        "{}Can't modify {} in {} at {} line {}.\n",
        warn_prefix, what, op_desc, file, line
    ))
}

#[cold]
#[inline(never)]
fn expr_short_repr_cold(e: &Expr) -> String {
    match &e.kind {
        ExprKind::Int(n) => n.to_string(),
        ExprKind::Float(f) => f.to_string(),
        ExprKind::Str(s) | ExprKind::VStr(s) => format!("\"{}\"", s),
        ExprKind::Bareword(w) => w.clone(),
        ExprKind::Var { sigil, name } => {
            let s = match sigil {
                VarSigil::Scalar => "$",
                VarSigil::Array => "@",
                VarSigil::Hash => "%",
                VarSigil::Code => "&",
                VarSigil::Glob => "*",
            };
            format!("{}{}", s, name)
        }
        _ => String::new(),
    }
}

#[inline(never)]
fn record_lexical_hashes(e: &Expr, out: &mut HashSet<String>) {
    match &e.kind {
        ExprKind::Var {
            sigil: VarSigil::Hash,
            name,
        } => {
            out.insert(name.clone());
        }
        ExprKind::List(items) => {
            for it in items {
                record_lexical_hashes(it, out);
            }
        }
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn patch_trailing_empty_label_sub_body_cold(body: &mut [Stmt]) {
    if let Some(last) = body.last_mut() {
        let lbl_line = last.line;
        if let StmtKind::Labeled { stmt, .. } = &mut last.kind {
            if matches!(stmt.kind, StmtKind::Empty) {
                stmt.kind = StmtKind::Expr(Expr {
                    kind: ExprKind::Return(None),
                    line: lbl_line,
                });
            }
        }
    }
}

#[inline(never)]
fn record_lexical_scalars(e: &Expr, out: &mut HashSet<String>) {
    match &e.kind {
        ExprKind::Var {
            sigil: VarSigil::Scalar,
            name,
        } => {
            out.insert(name.clone());
        }
        ExprKind::List(items) => {
            for it in items {
                record_lexical_scalars(it, out);
            }
        }
        _ => {}
    }
}

#[cold]
#[inline(never)]
fn collect_stmt_local_decls_cold(stmts: &[Stmt], out: &mut HashSet<(VarSigil, String)>) {
    #[cold]
    #[inline(never)]
    fn walk_expr(expr: &Expr, out: &mut HashSet<(VarSigil, String)>) {
        match &expr.kind {
            ExprKind::Decl {
                kind: DeclKind::My | DeclKind::State,
                target,
                ..
            } => {
                let mut vars = Vec::new();
                collect_decl_target_vars(target, &mut vars);
                for v in vars {
                    out.insert(v);
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, out);
                walk_expr(rhs, out);
            }
            ExprKind::Unary { operand, .. } => walk_expr(operand, out),
            ExprKind::List(items) => {
                for it in items {
                    walk_expr(it, out);
                }
            }
            ExprKind::DoBlock(bs) | ExprKind::EvalBlock(bs) => {
                collect_stmt_local_decls_cold(bs, out);
            }
            _ => {}
        }
    }
    for s in stmts {
        match &s.kind {
            StmtKind::Expr(e) => walk_expr(e, out),
            StmtKind::Block(bs) => collect_stmt_local_decls_cold(bs, out),
            StmtKind::If {
                cond,
                then_block,
                elsifs,
                else_block,
            } => {
                walk_expr(cond, out);
                collect_stmt_local_decls_cold(then_block, out);
                for (c, b) in elsifs {
                    walk_expr(c, out);
                    collect_stmt_local_decls_cold(b, out);
                }
                if let Some(eb) = else_block {
                    collect_stmt_local_decls_cold(eb, out);
                }
            }
            StmtKind::Modifier { stmt, expr, .. } => {
                walk_expr(expr, out);
                collect_stmt_local_decls_cold(std::slice::from_ref(stmt), out);
            }
            _ => {}
        }
    }
}

#[cold]
#[inline(never)]
fn build_decl_invalid_arrow_deref_cold(
    kind: DeclKind,
    target: Expr,
    msg: &str,
    line: u32,
) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op: BinOp::Comma,
            lhs: Box::new(Expr {
                kind: ExprKind::Decl {
                    kind,
                    target: Box::new(target),
                    typed_pkg: None,
                },
                line,
            }),
            rhs: Box::new(Expr {
                kind: ExprKind::Call {
                    callee: Box::new(Expr {
                        kind: ExprKind::Bareword("die".to_owned()),
                        line,
                    }),
                    args: vec![Expr {
                        kind: ExprKind::Str(msg.to_owned()),
                        line,
                    }],
                    filehandle: None,
                },
                line,
            }),
        },
        line,
    }
}

#[cold]
#[inline(never)]
fn format_not_enough_args_lock_cold(file: &str, line: u32, at_eof: bool) -> String {
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    let loc = if at_eof { ", at EOF" } else { "" };
    format!(
        "Not enough arguments for lock at {} line {}{}{}",
        file, line, loc, suffix
    )
}

#[inline(never)]
fn record_lexical_arrays(e: &Expr, out: &mut HashSet<String>) {
    match &e.kind {
        ExprKind::Var {
            sigil: VarSigil::Array,
            name,
        } => {
            out.insert(name.clone());
        }
        ExprKind::List(items) => {
            for it in items {
                record_lexical_arrays(it, out);
            }
        }
        _ => {}
    }
}

fn needs_builtin_arg_check(word: &str, args: &[Expr]) -> bool {
    match word {
        "chop" | "chomp" => args.iter().any(|a| matches!(a.kind, ExprKind::Translit { .. })),
        "keys" | "values" | "each" => matches!(args.first().map(|a| &a.kind), Some(ExprKind::Bareword(_))),
        "exists" => !matches!(args.first().map(|a| &a.kind), None | Some(ExprKind::Index { .. })),
        "push" | "pop" | "shift" | "unshift" => matches!(
            args.first().map(|a| &a.kind),
            Some(ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Glob, .. } | ExprKind::Bareword(_))
        ),
        "tie" | "read" | "sysread" | "open" | "delete" => true,
        _ => false,
    }
}

#[inline(never)]
fn check_builtin_call_args(word: &str, args: &[Expr], file: &str, line: u32) -> Option<String> {
    match word {
        "chop" | "chomp" => {
            for arg in args {
                if let ExprKind::Translit { target, .. } = &arg.kind {
                    let msg = format!(
                        "Can't modify transliteration (tr///) in {} at {} line {}.\n",
                        word, file, line
                    );
                    if let Some(t) = target {
                        if let ExprKind::Var { sigil: VarSigil::Array, name } = &t.kind {
                            return Some(format!(
                                "\x01LEXWARN:{}:Applying transliteration (tr///) to @{} will act on scalar(@{})\x01{}",
                                line, name, name, msg
                            ));
                        }
                    }
                    return Some(msg);
                }
            }
            None
        }
        "tie" => {
            if let Some(first) = args.first() {
                if matches!(first.kind, ExprKind::Bareword(_)) {
                    return Some(parser_err_at_line("Can't modify constant item in tie", file, line));
                }
            }
            None
        }
        "read" | "sysread" => {
            if let Some(second) = args.get(1) {
                if matches!(second.kind, ExprKind::Bareword(_)) {
                    return Some(format!(
                        "Can't modify constant item in {} at {} line {}.\n",
                        word, file, line
                    ));
                }
            }
            None
        }
        "open" => {
            if let Some(first) = args.first() {
                if matches!(&first.kind, ExprKind::Bareword(w) if w == "m") {
                    return Some(parser_err_at_line("Search pattern not terminated", file, line));
                }
            }
            None
        }
        "delete" => {
            if let Some(first) = args.first() {
                let mut inner = first;
                loop {
                    inner = match &inner.kind {
                        ExprKind::Decl { kind: DeclKind::Local, target, .. } => target.as_ref(),
                        ExprKind::Unary { op: UnOp::Pos, operand } => operand.as_ref(),
                        ExprKind::List(items) if items.len() == 1 => &items[0],
                        _ => break,
                    };
                }
                if !matches!(
                    inner.kind,
                    ExprKind::Index { .. } | ExprKind::Slice { .. }
                ) {
                    return Some(format!(
                        "delete argument is not a HASH or ARRAY element or slice at {} line {}.",
                        file, line
                    ));
                }
            }
            None
        }
        "exists" => {
            if let Some(first) = args.first() {
                let mut inner = first;
                loop {
                    inner = match &inner.kind {
                        ExprKind::Unary { op: UnOp::Pos, operand } => operand.as_ref(),
                        ExprKind::List(items) if items.len() == 1 => &items[0],
                        _ => break,
                    };
                }
                let is_valid = matches!(
                    inner.kind,
                    ExprKind::Index { .. }
                        | ExprKind::Var { sigil: VarSigil::Code, .. }
                        | ExprKind::Deref { sigil: VarSigil::Code, .. }
                ) || matches!(
                    &inner.kind,
                    ExprKind::Call { callee, .. }
                        if matches!(
                            callee.kind,
                            ExprKind::Var { sigil: VarSigil::Code, .. }
                                | ExprKind::Deref { sigil: VarSigil::Code, .. }
                        )
                );
                if !is_valid {
                    return Some(format!(
                        "exists argument is not a HASH or ARRAY element or a subroutine at {} line {}.",
                        file, line
                    ));
                }
            }
            None
        }
        "push" | "pop" | "shift" | "unshift" => {
            if let Some(first) = args.first() {
                if let ExprKind::Bareword(w) = &first.kind {
                    let suffix = if file.starts_with("(eval ") {
                        String::new()
                    } else {
                        format!("\nExecution of {} aborted due to compilation errors.", file)
                    };
                    return Some(format!(
                        "Type of arg 1 to {} must be array (not constant item) at {} line {}, near \"{};\"{}",
                        word, file, line, w, suffix
                    ));
                }
            }
            None
        }
        "keys" | "values" | "each" => {
            if let Some(first) = args.first() {
                if let ExprKind::Bareword(w) = &first.kind {
                    let suffix = if file.starts_with("(eval ") {
                        String::new()
                    } else {
                        format!("\nExecution of {} aborted due to compilation errors.", file)
                    };
                    return Some(format!(
                        "Type of arg 1 to {} must be hash or array (not constant item) at {} line {}, near \"{} ;\"{}",
                        word, file, line, w, suffix
                    ));
                }
            }
            None
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn format_lex_sub_pkg_err_cold(kind: DeclKind, name: &str, file: &str, line: u32) -> String {
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    match kind {
        DeclKind::Our => format!(
            "No package name allowed for subroutine &{} in \"our\" at {} line {}, near \"our sub {}\"{}",
            name, file, line, name, suffix
        ),
        DeclKind::My => format!(
            "\"my\" subroutine &{} can't be in a package at {} line {}, near \"my sub {}\"{}",
            name, file, line, name, suffix
        ),
        DeclKind::State => format!(
            "\"state\" subroutine &{} can't be in a package at {} line {}, near \"state sub {}\"{}",
            name, file, line, name, suffix
        ),
        DeclKind::Local => String::new(),
    }
}

#[cold]
#[inline(never)]
fn format_not_enough_args_join_cold(file: &str, line: u32) -> String {
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    format!(
        "Not enough arguments for join or string at {} line {}, near \"join,\"{}",
        file, line, suffix
    )
}

#[cold]
#[inline(never)]
fn err_bitwise_assign_on_array_cold(
    op: BinOp,
    feature_bitwise: bool,
    rhs: &Expr,
    file: &str,
    line: u32,
) -> String {
    let op_desc = match (op, feature_bitwise) {
        (BinOp::BitAndAssign, true) => "numeric bitwise and (&)",
        (BinOp::BitOrAssign, true) => "numeric bitwise or (|)",
        (BinOp::BitXorAssign, true) => "numeric bitwise xor (^)",
        (BinOp::BitAndAssign, false) => "bitwise and (&)",
        (BinOp::BitOrAssign, false) => "bitwise or (|)",
        (BinOp::BitXorAssign, false) => "bitwise xor (^)",
        (BinOp::StrBitAndAssign, _) => "string bitwise and (&.)",
        (BinOp::StrBitOrAssign, _) => "string bitwise or (|.)",
        (BinOp::StrBitXorAssign, _) => "string bitwise xor (^.)",
        _ => "bitwise assignment",
    };
    let near = match &rhs.kind {
        ExprKind::Int(n) => format!("{};", n),
        _ => ";".to_owned(),
    };
    let suffix = if file.starts_with("(eval ") {
        String::new()
    } else {
        format!("\nExecution of {} aborted due to compilation errors.", file)
    };
    format!(
        "Can't modify array dereference in {} at {} line {}, near \"{}\"{}",
        op_desc, file, line, near, suffix
    )
}

#[inline(never)]
fn unwrap_tie_first_arg_unary_plus_cold(args: &mut [Expr]) {
    if let Some(first) = args.first_mut() {
        while let ExprKind::Unary { op: UnOp::Pos, .. } = first.kind {
            let is_lval = matches!(
                first.kind,
                ExprKind::Unary {
                    op: UnOp::Pos,
                    ref operand
                } if matches!(
                    operand.kind,
                    ExprKind::Decl { .. }
                        | ExprKind::Var { .. }
                        | ExprKind::Deref { .. }
                        | ExprKind::Index { .. }
                        | ExprKind::Unary { op: UnOp::Pos, .. }
                )
            );
            if !is_lval {
                break;
            }
            let old = std::mem::replace(
                first,
                Expr {
                    kind: ExprKind::Undef,
                    line: first.line,
                },
            );
            if let ExprKind::Unary { operand, .. } = old.kind {
                *first = *operand;
            }
        }
    }
}

#[cold]
#[inline(never)]
fn prepend_fields_vivify_begins_cold(stmts: &mut Vec<Stmt>) {
    #[cold]
    #[inline(never)]
    fn walk_expr(e: &Expr, cur_pkg: &str, pkgs: &mut Vec<String>) {
        match &e.kind {
            ExprKind::Var { sigil: VarSigil::Hash, name } => {
                if name == "FIELDS" {
                    if !pkgs.iter().any(|p| p == cur_pkg) {
                        pkgs.push(cur_pkg.to_owned());
                    }
                } else if let Some(prefix) = name.strip_suffix("::FIELDS") {
                    let p = if prefix.is_empty() { "main" } else { prefix };
                    if !pkgs.iter().any(|x| x == p) {
                        pkgs.push(p.to_owned());
                    }
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                walk_expr(lhs, cur_pkg, pkgs);
                walk_expr(rhs, cur_pkg, pkgs);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::Decl { target: operand, .. }
            | ExprKind::UndefTarget(operand) => walk_expr(operand, cur_pkg, pkgs),
            ExprKind::List(items) | ExprKind::ArrayRef(items) | ExprKind::HashRef(items) => {
                for it in items {
                    walk_expr(it, cur_pkg, pkgs);
                }
            }
            ExprKind::Call { callee, args, filehandle } => {
                walk_expr(callee, cur_pkg, pkgs);
                if let Some(fh) = filehandle {
                    walk_expr(fh, cur_pkg, pkgs);
                }
                for a in args {
                    walk_expr(a, cur_pkg, pkgs);
                }
            }
            ExprKind::DoBlock(ss) | ExprKind::EvalBlock(ss) => {
                let mut p = cur_pkg.to_owned();
                walk_stmts(ss, &mut p, pkgs);
            }
            _ => {}
        }
    }
    #[cold]
    #[inline(never)]
    fn walk_stmts(stmts: &[Stmt], cur_pkg: &mut String, pkgs: &mut Vec<String>) {
        for s in stmts {
            match &s.kind {
                StmtKind::Package { name, block, .. } => {
                    if let Some(b) = block {
                        let mut inner_pkg = name.clone();
                        walk_stmts(b, &mut inner_pkg, pkgs);
                    } else {
                        *cur_pkg = name.clone();
                    }
                }
                StmtKind::Expr(e) => walk_expr(e, cur_pkg, pkgs),
                StmtKind::Block(b) => {
                    let mut p = cur_pkg.clone();
                    walk_stmts(b, &mut p, pkgs);
                }
                StmtKind::PhaseBlock { phase, .. } if phase == "BEGIN" => {}
                _ => {}
            }
        }
    }
    let mut cur_pkg = "main".to_owned();
    let mut pkgs = Vec::new();
    walk_stmts(stmts, &mut cur_pkg, &mut pkgs);
    for (idx, pkg) in pkgs.into_iter().enumerate() {
        let fq = format!("{}::FIELDS", pkg);
        let vivify = Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(Expr {
                                kind: ExprKind::Bareword("keys".to_owned()),
                                line: 1,
                            }),
                            args: vec![Expr {
                                kind: ExprKind::Var {
                                    sigil: VarSigil::Hash,
                                    name: fq,
                                },
                                line: 1,
                            }],
                            filehandle: None,
                        },
                        line: 1,
                    }),
                    line: 1,
                }],
            },
            line: 1,
        };
        stmts.insert(idx, vivify);
    }
}

#[cold]
#[inline(never)]
fn adjust_re_code_unrec_err_cold(
    err: String,
    pattern: &str,
    sp_start: usize,
    code_start: usize,
    block_line: u32,
) -> String {
    if !err.starts_with("Unrecognized character ") {
        return err;
    }
    let Some(after_idx) = err.find("; marked by <-- HERE after ") else {
        return err;
    };
    let after_start = after_idx + "; marked by <-- HERE after ".len();
    let Some(here_rel) = err[after_start..].find("<-- HERE near column ") else {
        return err;
    };
    let col_start = after_start + here_rel + "<-- HERE near column ".len();
    let Some(at_rel) = err[col_start..].find(" at - line ") else {
        return err;
    };
    let line_start = col_start + at_rel + " at - line ".len();
    let Some(dot_rel) = err[line_start..].find('.') else {
        return err;
    };
    let Ok(err_line) = err[line_start..line_start + dot_rel].parse::<u32>() else {
        return err;
    };
    if err_line != block_line {
        return err;
    }
    let Ok(col) = err[col_start..col_start + at_rel].parse::<usize>() else {
        return err;
    };
    let pat_line_start = pattern[..code_start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let col_offset = pattern[pat_line_start..code_start].chars().count();
    let opener = &pattern[sp_start..code_start];
    let old_before = &err[after_start..after_start + here_rel];
    let combined = format!("{}{}", opener, old_before);
    let total_chars = combined.chars().count();
    let new_before: String = if total_chars > 10 {
        combined.chars().skip(total_chars - 10).collect()
    } else {
        combined
    };
    let mut out = String::with_capacity(err.len() + opener.len() + 4);
    out.push_str(&err[..after_start]);
    out.push_str(&new_before);
    out.push_str("<-- HERE near column ");
    out.push_str(&(col + col_offset).to_string());
    out.push_str(&err[col_start + at_rel..]);
    out
}

#[cold]
#[inline(never)]
fn apply_overload_constants_cold(stmts: &mut Vec<Stmt>) {
    #[cold]
    #[inline(never)]
    fn expr_mentions_ov_const(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Glob, name } if name == "^H" => true,
            ExprKind::Bareword(w) if w == "overload::constant" => true,
            ExprKind::Index { target, index, .. } => {
                matches!(&target.kind, ExprKind::Var { sigil: VarSigil::Hash | VarSigil::Scalar, name } if name == "^H")
                    || expr_mentions_ov_const(target)
                    || expr_mentions_ov_const(index)
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                expr_mentions_ov_const(lhs) || expr_mentions_ov_const(rhs)
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::Decl { target: operand, .. }
            | ExprKind::UndefTarget(operand)
            | ExprKind::RefLastIdx(operand)
            | ExprKind::Qx(operand)
            | ExprKind::DoFile(operand)
            | ExprKind::EvalStr(operand)
            | ExprKind::EvalBytes(operand)
            | ExprKind::GotoSub(operand)
            | ExprKind::Require(operand)
            | ExprKind::Readline(Some(operand))
            | ExprKind::Return(Some(operand)) => expr_mentions_ov_const(operand),
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                expr_mentions_ov_const(cond)
                    || expr_mentions_ov_const(then_expr)
                    || expr_mentions_ov_const(else_expr)
            }
            ExprKind::TernaryChain { branches, else_expr } => {
                branches
                    .iter()
                    .any(|(c, t, _)| expr_mentions_ov_const(c) || expr_mentions_ov_const(t))
                    || expr_mentions_ov_const(else_expr)
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                xs.iter().any(expr_mentions_ov_const)
            }
            ExprKind::Call { callee, args, filehandle } => {
                expr_mentions_ov_const(callee)
                    || args.iter().any(expr_mentions_ov_const)
                    || filehandle.as_deref().is_some_and(expr_mentions_ov_const)
            }
            ExprKind::MethodCall { invocant, method, args, .. } => {
                matches!(method, MethodName::Static(m) if m == "constant")
                    || expr_mentions_ov_const(invocant)
                    || args.iter().any(expr_mentions_ov_const)
            }
            ExprKind::Slice { target, indices, .. } => {
                expr_mentions_ov_const(target) || expr_mentions_ov_const(indices)
            }
            ExprKind::DoBlock(ss) | ExprKind::EvalBlock(ss) | ExprKind::AnonSub { body: ss, .. } => {
                stmts_mention_ov_const(ss)
            }
            _ => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn stmts_mention_ov_const(stmts: &[Stmt]) -> bool {
        for s in stmts {
            let hit = match &s.kind {
                StmtKind::Expr(e) => expr_mentions_ov_const(e),
                StmtKind::Block(b) => stmts_mention_ov_const(b),
                StmtKind::BlockContinue { body, continue_block } => {
                    stmts_mention_ov_const(body) || stmts_mention_ov_const(continue_block)
                }
                StmtKind::Labeled { stmt, .. } => stmts_mention_ov_const(std::slice::from_ref(stmt.as_ref())),
                StmtKind::If { cond, then_block, elsifs, else_block }
                | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                    expr_mentions_ov_const(cond)
                        || stmts_mention_ov_const(then_block)
                        || elsifs
                            .iter()
                            .any(|(c, b)| expr_mentions_ov_const(c) || stmts_mention_ov_const(b))
                        || else_block.as_deref().is_some_and(stmts_mention_ov_const)
                }
                StmtKind::While { cond, body, continue_block, .. } => {
                    expr_mentions_ov_const(cond)
                        || stmts_mention_ov_const(body)
                        || continue_block.as_deref().is_some_and(stmts_mention_ov_const)
                }
                StmtKind::Foreach { list, body, continue_block, .. } => {
                    expr_mentions_ov_const(list)
                        || stmts_mention_ov_const(body)
                        || continue_block.as_deref().is_some_and(stmts_mention_ov_const)
                }
                StmtKind::Modifier { stmt, expr, .. } => {
                    stmts_mention_ov_const(std::slice::from_ref(stmt.as_ref()))
                        || expr_mentions_ov_const(expr)
                }
                StmtKind::SubDef { body, .. }
                | StmtKind::PhaseBlock { body, .. }
                | StmtKind::Default { body } => stmts_mention_ov_const(body),
                _ => false,
            };
            if hit {
                return true;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn make_snapshot_begin(snap_id: usize, line: u32) -> Stmt {
        let mk_assign = |gname: String, rhs: Expr| Stmt {
            kind: StmtKind::Expr(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Assign,
                    lhs: Box::new(Expr {
                        kind: ExprKind::Var {
                            sigil: VarSigil::Scalar,
                            name: gname,
                        },
                        line,
                    }),
                    rhs: Box::new(rhs),
                },
                line,
            }),
            line,
        };
        let mk_hh = |key: &str| Expr {
            kind: ExprKind::Index {
                target: Box::new(Expr {
                    kind: ExprKind::Var {
                        sigil: VarSigil::Hash,
                        name: "^H".to_owned(),
                    },
                    line,
                }),
                index: Box::new(Expr {
                    kind: ExprKind::Str(key.to_owned()),
                    line,
                }),
                is_hash: true,
                is_arrow: false,
            },
            line,
        };
        Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![
                    mk_assign(
                        format!("main::__perlrs_ovh_{}", snap_id),
                        Expr {
                            kind: ExprKind::Var {
                                sigil: VarSigil::Scalar,
                                name: "^H".to_owned(),
                            },
                            line,
                        },
                    ),
                    mk_assign(format!("main::__perlrs_ovq_{}", snap_id), mk_hh("q")),
                    mk_assign(format!("main::__perlrs_ovi_{}", snap_id), mk_hh("integer")),
                    mk_assign(format!("main::__perlrs_ovf_{}", snap_id), mk_hh("float")),
                    mk_assign(format!("main::__perlrs_ovb_{}", snap_id), mk_hh("binary")),
                    mk_assign(format!("main::__perlrs_ovqr_{}", snap_id), mk_hh("qr")),
                ],
            },
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn ov_var(name: String, line: u32) -> Expr {
        Expr { kind: ExprKind::Var { sigil: VarSigil::Scalar, name }, line }
    }

    #[cold]
    #[inline(never)]
    fn ov_str(s: String, line: u32) -> Expr {
        Expr { kind: ExprKind::Str(s), line }
    }

    #[cold]
    #[inline(never)]
    fn ov_bin(op: BinOp, lhs: Expr, rhs: Expr, line: u32) -> Expr {
        Expr { kind: ExprKind::Binary { op, lhs: Box::new(lhs), rhs: Box::new(rhs) }, line }
    }

    #[cold]
    #[inline(never)]
    fn ov_call(name: &str, args: Vec<Expr>, line: u32) -> Expr {
        Expr {
            kind: ExprKind::Call {
                callee: Box::new(Expr { kind: ExprKind::Bareword(name.to_owned()), line }),
                args,
                filehandle: None,
            },
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn make_ov_active_cond(snap_id: usize, bit: i64, slot_suffix: &str, line: u32) -> Expr {
        let h_var = ov_var(format!("main::__perlrs_ovh_{}", snap_id), line);
        let cb_var = ov_var(format!("main::__perlrs_ov{}_{}", slot_suffix, snap_id), line);
        let bit_check = ov_bin(BinOp::BitAnd, h_var, Expr { kind: ExprKind::Int(bit), line }, line);
        let ref_check = ov_bin(BinOp::StrEq, ov_call("ref", vec![cb_var], line), ov_str("CODE".to_owned(), line), line);
        ov_bin(BinOp::And, bit_check, ref_check, line)
    }

    #[cold]
    #[inline(never)]
    fn split_re_placeholders(s: &str) -> Vec<(&str, bool)> {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut cursor = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x01 {
                if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == 0x01) {
                    let end = i + 1 + rel_end;
                    let tag = &s[i + 1..end];
                    let num_part = tag
                        .strip_prefix("REEVAL:")
                        .or_else(|| tag.strip_prefix("REPOST:"))
                        .or_else(|| tag.strip_prefix("RECOND:"));
                    if num_part.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    {
                        let is_cond = tag.starts_with("RECOND:");
                        let ph_start = if is_cond && i > cursor && bytes[i - 1] == b'(' {
                            i - 1
                        } else {
                            i
                        };
                        let ph_end = if is_cond && bytes.get(end + 1) == Some(&b')') {
                            end + 2
                        } else {
                            end + 1
                        };
                        if ph_start > cursor {
                            out.push((&s[cursor..ph_start], false));
                        }
                        out.push((&s[ph_start..ph_end], true));
                        cursor = ph_end;
                        i = ph_end;
                        continue;
                    }
                }
            }
            i += 1;
        }
        if cursor < s.len() {
            out.push((&s[cursor..], false));
        }
        out
    }

    #[cold]
    #[inline(never)]
    fn emit_qr_const_begin(
        snap_id: usize,
        next_site: &mut usize,
        raw: &str,
        line: u32,
        pending: &mut Vec<Stmt>,
    ) -> Expr {
        let site = *next_site;
        *next_site += 1;
        let mut h: u64 = 0xcbf29ce484222325;
        for b in raw.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= line as u64;
        h = h.wrapping_mul(0x100000001b3);
        let gname = format!("main::__perlrs_ovc_{}_{}_{:x}", snap_id, site, h);
        let cooked = Expr {
            kind: ExprKind::Str(raw.to_owned()),
            line,
        };
        let val_expr = wrap_const_expr(snap_id, 0x10000, "qr", raw.to_owned(), cooked, "qq", line);
        let gvar = Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: gname,
            },
            line,
        };
        pending.push(Stmt {
            kind: StmtKind::PhaseBlock {
                phase: "BEGIN".to_owned(),
                body: vec![Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Binary {
                            op: BinOp::Assign,
                            lhs: Box::new(gvar.clone()),
                            rhs: Box::new(val_expr),
                        },
                        line,
                    }),
                    line,
                }],
            },
            line,
        });
        gvar
    }

    #[cold]
    #[inline(never)]
    fn expand_re_placeholder_raw(seg: &str, code_blocks: &[ReCodeBlock]) -> Option<String> {
        let inner = seg
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(seg);
        let tag = inner.strip_prefix('\x01')?.strip_suffix('\x01')?;
        let num_part = tag
            .strip_prefix("REEVAL:")
            .or_else(|| tag.strip_prefix("REPOST:"))
            .or_else(|| tag.strip_prefix("RECOND:"))?;
        let idx: usize = num_part.parse().ok()?;
        let cb = code_blocks.get(idx)?;
        let prefix = if cb.is_postponed { "(??{" } else { "(?{" };
        Some(format!("{}{}}})", prefix, cb.raw_code))
    }

    #[cold]
    #[inline(never)]
    fn use_re_eval_change(negated: bool, args: Option<&Expr>) -> Option<bool> {
        if let Some(expr) = args {
            let items = flatten_comma(expr.clone());
            for it in items {
                match it.kind {
                    ExprKind::Str(n) | ExprKind::Bareword(n) if n == "eval" => {
                        return Some(!negated);
                    }
                    ExprKind::Qw(ns) if ns.iter().any(|n| n == "eval") => {
                        return Some(!negated);
                    }
                    _ => {}
                }
            }
            None
        } else if negated {
            Some(false)
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn rewrite_re_lit_segments(
        pattern: &str,
        interp_parts: &mut Option<Vec<InterpPart>>,
        code_blocks: &mut Vec<ReCodeBlock>,
        re_eval_active: bool,
        snap_id: usize,
        next_snap: &mut usize,
        next_site: &mut usize,
        pending: &mut Vec<Stmt>,
        line: u32,
    ) -> bool {
        let mut changed = false;
        let mut expanded_code = false;
        let mut push_wrapped_lit = |dst: &mut Vec<InterpPart>,
                                    s: &str,
                                    next_site: &mut usize,
                                    pending: &mut Vec<Stmt>| {
            for (seg, is_ph) in split_re_placeholders(s) {
                if seg.is_empty() {
                    continue;
                }
                if is_ph {
                    if re_eval_active && !code_blocks.is_empty() {
                        if let Some(raw) = expand_re_placeholder_raw(seg, code_blocks) {
                            changed = true;
                            expanded_code = true;
                            dst.push(InterpPart::Lit(raw));
                            continue;
                        }
                    }
                    dst.push(InterpPart::Lit(seg.to_owned()));
                } else {
                    changed = true;
                    dst.push(InterpPart::Expr(emit_qr_const_begin(
                        snap_id,
                        next_site,
                        seg,
                        line,
                        pending,
                    )));
                }
            }
        };
        if let Some(parts) = interp_parts.take() {
            let mut out = Vec::with_capacity(parts.len());
            for p in parts {
                match p {
                    InterpPart::Lit(s) => push_wrapped_lit(&mut out, &s, next_site, pending),
                    InterpPart::Expr(mut ex) => {
                        rewrite_expr(&mut ex, snap_id, next_snap, next_site, pending, re_eval_active);
                        out.push(InterpPart::Expr(ex));
                    }
                    InterpPart::CaseMode(m) => out.push(InterpPart::CaseMode(m)),
                }
            }
            *interp_parts = Some(out);
        } else if !pattern.is_empty() {
            let mut out = Vec::new();
            push_wrapped_lit(&mut out, pattern, next_site, pending);
            if changed {
                *interp_parts = Some(out);
            }
        }
        if expanded_code {
            code_blocks.clear();
            if let Some(parts) = interp_parts.take() {
                let resolved = ov_call(
                    "overload::_resolve_qr",
                    vec![Expr { kind: ExprKind::InterpStr(parts), line }],
                    line,
                );
                *interp_parts = Some(vec![InterpPart::Expr(resolved)]);
            }
        }
        changed
    }

    #[cold]
    #[inline(never)]
    fn wrap_const_expr(
        snap_id: usize,
        bit: i64,
        slot_suffix: &str,
        raw_str: String,
        cooked: Expr,
        ctx_str: &str,
        line: u32,
    ) -> Expr {
        let h_var = Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: format!("main::__perlrs_ovh_{}", snap_id),
            },
            line,
        };
        let cb_var = Expr {
            kind: ExprKind::Var {
                sigil: VarSigil::Scalar,
                name: format!("main::__perlrs_ov{}_{}", slot_suffix, snap_id),
            },
            line,
        };
        let bit_check = Expr {
            kind: ExprKind::Binary {
                op: BinOp::BitAnd,
                lhs: Box::new(h_var),
                rhs: Box::new(Expr {
                    kind: ExprKind::Int(bit),
                    line,
                }),
            },
            line,
        };
        let ref_check = Expr {
            kind: ExprKind::Binary {
                op: BinOp::StrEq,
                lhs: Box::new(Expr {
                    kind: ExprKind::Call {
                        callee: Box::new(Expr {
                            kind: ExprKind::Bareword("ref".to_owned()),
                            line,
                        }),
                        args: vec![cb_var.clone()],
                        filehandle: None,
                    },
                    line,
                }),
                rhs: Box::new(Expr {
                    kind: ExprKind::Str("CODE".to_owned()),
                    line,
                }),
            },
            line,
        };
        let cond = Expr {
            kind: ExprKind::Binary {
                op: BinOp::And,
                lhs: Box::new(bit_check),
                rhs: Box::new(ref_check),
            },
            line,
        };
        let call_expr = Expr {
            kind: ExprKind::Call {
                callee: Box::new(cb_var),
                args: vec![
                    Expr {
                        kind: ExprKind::Str(raw_str),
                        line,
                    },
                    cooked.clone(),
                    Expr {
                        kind: ExprKind::Str(ctx_str.to_owned()),
                        line,
                    },
                ],
                filehandle: None,
            },
            line,
        };
        Expr {
            kind: ExprKind::Ternary {
                cond: Box::new(cond),
                then_expr: Box::new(call_expr),
                else_expr: Box::new(cooked),
            },
            line,
        }
    }

    #[cold]
    #[inline(never)]
    fn rewrite_expr(
        e: &mut Expr,
        snap_id: usize,
        next_snap: &mut usize,
        next_site: &mut usize,
        pending: &mut Vec<Stmt>,
        re_eval_active: bool,
    ) {
        let line = e.line;
        match &mut e.kind {
            ExprKind::Str(s) => {
                let raw = s.clone();
                let cooked = Expr {
                    kind: ExprKind::Str(s.clone()),
                    line,
                };
                *e = wrap_const_expr(snap_id, 0x8000, "q", raw, cooked, "q", line);
            }
            ExprKind::Int(n) => {
                let val = *n;
                let raw = val.to_string();
                let cooked = Expr {
                    kind: ExprKind::Int(val),
                    line,
                };
                *e = wrap_const_expr(snap_id, 0x1000, "i", raw, cooked, "", line);
            }
            ExprKind::Float(f) => {
                let val = *f;
                let raw = val.to_string();
                let cooked = Expr {
                    kind: ExprKind::Float(val),
                    line,
                };
                *e = wrap_const_expr(snap_id, 0x2000, "f", raw, cooked, "", line);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                rewrite_expr(lhs, snap_id, next_snap, next_site, pending, re_eval_active);
                rewrite_expr(rhs, snap_id, next_snap, next_site, pending, re_eval_active);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::Deref { operand, .. }
            | ExprKind::Decl { target: operand, .. }
            | ExprKind::UndefTarget(operand)
            | ExprKind::RefLastIdx(operand)
            | ExprKind::Qx(operand)
            | ExprKind::DoFile(operand)
            | ExprKind::EvalBytes(operand)
            | ExprKind::GotoSub(operand)
            | ExprKind::Require(operand)
            | ExprKind::Readline(Some(operand))
            | ExprKind::Return(Some(operand)) => {
                rewrite_expr(operand, snap_id, next_snap, next_site, pending, re_eval_active)
            }
            ExprKind::EvalStr(operand) => {
                rewrite_expr(operand, snap_id, next_snap, next_site, pending, re_eval_active);
                let inner = std::mem::replace(operand.as_mut(), Expr { kind: ExprKind::Undef, line });
                let tmp = ov_var("__perlrs_ove".to_owned(), line);
                let decl = Stmt {
                    kind: StmtKind::Expr(ov_bin(
                        BinOp::Assign,
                        Expr { kind: ExprKind::Decl { kind: DeclKind::My, target: Box::new(tmp.clone()), typed_pkg: None }, line },
                        inner,
                        line,
                    )),
                    line,
                };
                let prefix = format!(
                    "BEGIN {{ $^H |= $main::__perlrs_ovh_{0}; $^H{{qr}} = $main::__perlrs_ovqr_{0}; }} ",
                    snap_id
                );
                let cond = ov_bin(
                    BinOp::And,
                    ov_call("defined", vec![tmp.clone()], line),
                    make_ov_active_cond(snap_id, 0x10000, "qr", line),
                    line,
                );
                let sel = Stmt {
                    kind: StmtKind::Expr(Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(cond),
                            then_expr: Box::new(ov_bin(BinOp::Concat, ov_str(prefix, line), tmp.clone(), line)),
                            else_expr: Box::new(tmp),
                        },
                        line,
                    }),
                    line,
                };
                *operand.as_mut() = Expr { kind: ExprKind::DoBlock(vec![decl, sel]), line };
            }
            ExprKind::Ternary { cond, then_expr, else_expr } => {
                rewrite_expr(cond, snap_id, next_snap, next_site, pending, re_eval_active);
                rewrite_expr(then_expr, snap_id, next_snap, next_site, pending, re_eval_active);
                rewrite_expr(else_expr, snap_id, next_snap, next_site, pending, re_eval_active);
            }
            ExprKind::TernaryChain { branches, else_expr } => {
                for (c, t, _) in branches {
                    rewrite_expr(c, snap_id, next_snap, next_site, pending, re_eval_active);
                    rewrite_expr(t, snap_id, next_snap, next_site, pending, re_eval_active);
                }
                rewrite_expr(else_expr, snap_id, next_snap, next_site, pending, re_eval_active);
            }
            ExprKind::List(xs) | ExprKind::ArrayRef(xs) | ExprKind::HashRef(xs) => {
                for x in xs {
                    rewrite_expr(x, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::Index { target, index, .. } => {
                rewrite_expr(target, snap_id, next_snap, next_site, pending, re_eval_active);
                rewrite_expr(index, snap_id, next_snap, next_site, pending, re_eval_active);
            }
            ExprKind::Slice { target, indices, .. } => {
                rewrite_expr(target, snap_id, next_snap, next_site, pending, re_eval_active);
                rewrite_expr(indices, snap_id, next_snap, next_site, pending, re_eval_active);
            }
            ExprKind::Call { callee, args, filehandle } => {
                rewrite_expr(callee, snap_id, next_snap, next_site, pending, re_eval_active);
                if let Some(fh) = filehandle {
                    rewrite_expr(fh, snap_id, next_snap, next_site, pending, re_eval_active);
                }
                for a in args {
                    rewrite_expr(a, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::MethodCall { invocant, method, args, .. } => {
                rewrite_expr(invocant, snap_id, next_snap, next_site, pending, re_eval_active);
                if let MethodName::Dynamic(m) = method {
                    rewrite_expr(m, snap_id, next_snap, next_site, pending, re_eval_active);
                }
                for a in args {
                    rewrite_expr(a, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::DoBlock(ss) | ExprKind::EvalBlock(ss) | ExprKind::AnonSub { body: ss, .. } => {
                rewrite_stmts(ss, Some(snap_id), next_snap, next_site, re_eval_active);
            }
            ExprKind::Map { block_or_expr, list } | ExprKind::Grep { block_or_expr, list } => {
                match block_or_expr {
                    BlockOrExpr::Block(ss) => rewrite_stmts(ss, Some(snap_id), next_snap, next_site, re_eval_active),
                    BlockOrExpr::Expr(ex) => rewrite_expr(ex, snap_id, next_snap, next_site, pending, re_eval_active),
                }
                for x in list {
                    rewrite_expr(x, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::Sort { cmp, list } => {
                if let Some(SortCmp::Block(ss)) = cmp {
                    rewrite_stmts(ss, Some(snap_id), next_snap, next_site, re_eval_active);
                }
                for x in list {
                    rewrite_expr(x, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::Qr(regex) => {
                let single_const = regex.code_blocks.is_empty()
                    && regex.interp_parts.is_none()
                    && !regex.pattern.is_empty()
                    && !regex.pattern.contains('\x01');
                if single_const {
                    let (raw, flags) = (regex.pattern.clone(), regex.flags.clone());
                    let orig_qr = std::mem::replace(e, Expr { kind: ExprKind::Undef, line });
                    let ov_val = emit_qr_const_begin(snap_id, next_site, &raw, line, pending);
                    let tmp = ov_var("__perlrs_ovq".to_owned(), line);
                    let decl = Stmt {
                        kind: StmtKind::Expr(ov_bin(
                            BinOp::Assign,
                            Expr { kind: ExprKind::Decl { kind: DeclKind::My, target: Box::new(tmp.clone()), typed_pkg: None }, line },
                            ov_call("overload::_resolve_qr", vec![ov_val], line),
                            line,
                        )),
                        line,
                    };
                    let qr_dyn = Expr {
                        kind: ExprKind::Qr(Box::new(RegexLit {
                            pattern: String::new(),
                            interp_parts: Some(vec![InterpPart::Expr(tmp.clone())]),
                            flags: flags.clone(),
                            code_blocks: Vec::new(),
                        })),
                        line,
                    };
                    let then_body = if flags.is_empty() {
                        Expr {
                            kind: ExprKind::Ternary {
                                cond: Box::new(ov_bin(
                                    BinOp::StrEq,
                                    ov_call("ref", vec![tmp.clone()], line),
                                    ov_str("Regexp".to_owned(), line),
                                    line,
                                )),
                                then_expr: Box::new(tmp),
                                else_expr: Box::new(qr_dyn),
                            },
                            line,
                        }
                    } else {
                        qr_dyn
                    };
                    *e = Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(make_ov_active_cond(snap_id, 0x10000, "qr", line)),
                            then_expr: Box::new(Expr { kind: ExprKind::DoBlock(vec![decl, Stmt { kind: StmtKind::Expr(then_body), line }]), line }),
                            else_expr: Box::new(orig_qr),
                        },
                        line,
                    };
                } else {
                    rewrite_re_lit_segments(
                        &regex.pattern,
                        &mut regex.interp_parts,
                        &mut regex.code_blocks,
                        re_eval_active,
                        snap_id,
                        next_snap,
                        next_site,
                        pending,
                        line,
                    );
                }
            }
            ExprKind::Match { target, regex, negated } => {
                if let Some(t) = target {
                    rewrite_expr(t, snap_id, next_snap, next_site, pending, re_eval_active);
                }
                let single_const = regex.code_blocks.is_empty()
                    && regex.interp_parts.is_none()
                    && !regex.pattern.is_empty()
                    && !regex.pattern.contains('\x01');
                if single_const {
                    let (is_neg, raw, flags, dyn_target) = (*negated, regex.pattern.clone(), regex.flags.clone(), target.clone());
                    let orig_expr = std::mem::replace(e, Expr { kind: ExprKind::Undef, line });
                    let ov_val = emit_qr_const_begin(snap_id, next_site, &raw, line, pending);
                    let resolved = ov_call("overload::_resolve_qr", vec![ov_val], line);
                    let dyn_expr = Expr {
                        kind: ExprKind::Match {
                            target: dyn_target,
                            regex: Box::new(RegexLit {
                                pattern: String::new(),
                                interp_parts: Some(vec![InterpPart::Expr(resolved)]),
                                flags,
                                code_blocks: Vec::new(),
                            }),
                            negated: is_neg,
                        },
                        line,
                    };
                    *e = Expr {
                        kind: ExprKind::Ternary {
                            cond: Box::new(make_ov_active_cond(snap_id, 0x10000, "qr", line)),
                            then_expr: Box::new(dyn_expr),
                            else_expr: Box::new(orig_expr),
                        },
                        line,
                    };
                } else {
                    rewrite_re_lit_segments(
                        &regex.pattern,
                        &mut regex.interp_parts,
                        &mut regex.code_blocks,
                        re_eval_active,
                        snap_id,
                        next_snap,
                        next_site,
                        pending,
                        line,
                    );
                }
            }
            ExprKind::Subst { target, subst, .. } => {
                if let Some(t) = target {
                    rewrite_expr(t, snap_id, next_snap, next_site, pending, re_eval_active);
                }
                rewrite_re_lit_segments(
                    &subst.pattern,
                    &mut subst.pattern_interp,
                    &mut subst.code_blocks,
                    re_eval_active,
                    snap_id,
                    next_snap,
                    next_site,
                    pending,
                    line,
                );
                if let Some(rparts) = &mut subst.replace_interp {
                    for p in rparts {
                        if let InterpPart::Expr(ex) = p {
                            rewrite_expr(ex, snap_id, next_snap, next_site, pending, re_eval_active);
                        }
                    }
                }
                if let Some(reval) = &mut subst.replace_eval {
                    rewrite_expr(reval, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::Translit { target, .. } => {
                if let Some(t) = target {
                    rewrite_expr(t, snap_id, next_snap, next_site, pending, re_eval_active);
                }
            }
            ExprKind::InterpStr(parts) => {
                for p in parts {
                    if let InterpPart::Expr(ex) = p {
                        rewrite_expr(ex, snap_id, next_snap, next_site, pending, re_eval_active);
                    }
                }
            }
            _ => {}
        }
    }

    #[cold]
    #[inline(never)]
    fn rewrite_stmts(
        stmts: &mut Vec<Stmt>,
        initial_snap: Option<usize>,
        next_snap: &mut usize,
        next_site: &mut usize,
        initial_re_eval: bool,
    ) {
        let mut cur_snap = initial_snap;
        let mut re_eval_active = initial_re_eval;
        let mut i = 0;
        while i < stmts.len() {
            let is_ov_begin = matches!(
                &stmts[i].kind,
                StmtKind::PhaseBlock { phase, body }
                    if phase == "BEGIN" && stmts_mention_ov_const(body)
            );
            if is_ov_begin {
                let sid = *next_snap;
                *next_snap += 1;
                let bline = stmts[i].line;
                stmts.insert(i + 1, make_snapshot_begin(sid, bline));
                cur_snap = Some(sid);
                i += 2;
                continue;
            }
            if matches!(&stmts[i].kind, StmtKind::PhaseBlock { phase, .. } if phase == "BEGIN") {
                i += 1;
                continue;
            }
            let mut pending: Vec<Stmt> = Vec::new();
            match &mut stmts[i].kind {
                StmtKind::Use { module, negated, args, .. } => {
                    if module == "re" {
                        if let Some(next_state) = use_re_eval_change(*negated, args.as_deref()) {
                            re_eval_active = next_state;
                        }
                    }
                }
                StmtKind::Package { block: None, .. }
                | StmtKind::SubDecl { .. }
                | StmtKind::FormatDef { .. }
                | StmtKind::Empty
                | StmtKind::SetFile(_)
                | StmtKind::Break
                | StmtKind::ContinueWhen => {}
                StmtKind::Package { block: Some(b), .. } | StmtKind::Block(b) => {
                    rewrite_stmts(b, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::BlockContinue { body, continue_block } => {
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                    rewrite_stmts(continue_block, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::Expr(e) => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(e, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                }
                StmtKind::Labeled { stmt, .. } => {
                    let mut tmp = vec![std::mem::replace(
                        stmt.as_mut(),
                        Stmt { kind: StmtKind::Empty, line: 0 },
                    )];
                    rewrite_stmts(&mut tmp, cur_snap, next_snap, next_site, re_eval_active);
                    *stmt.as_mut() = tmp.pop().unwrap_or(Stmt { kind: StmtKind::Empty, line: 0 });
                    pending.extend(tmp);
                }
                StmtKind::If { cond, then_block, elsifs, else_block }
                | StmtKind::Unless { cond, then_block, elsifs, else_block } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(cond, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    rewrite_stmts(then_block, cur_snap, next_snap, next_site, re_eval_active);
                    for (c, b) in elsifs {
                        if let Some(sid) = cur_snap {
                            rewrite_expr(c, sid, next_snap, next_site, &mut pending, re_eval_active);
                        }
                        rewrite_stmts(b, cur_snap, next_snap, next_site, re_eval_active);
                    }
                    if let Some(eb) = else_block {
                        rewrite_stmts(eb, cur_snap, next_snap, next_site, re_eval_active);
                    }
                }
                StmtKind::While { cond, body, continue_block, .. } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(cond, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                    if let Some(cb) = continue_block {
                        rewrite_stmts(cb, cur_snap, next_snap, next_site, re_eval_active);
                    }
                }
                StmtKind::CFor { init, cond, step, body, continue_block, .. } => {
                    if let Some(sid) = cur_snap {
                        if let Some(x) = init {
                            rewrite_expr(x, sid, next_snap, next_site, &mut pending, re_eval_active);
                        }
                        if let Some(x) = cond {
                            rewrite_expr(x, sid, next_snap, next_site, &mut pending, re_eval_active);
                        }
                        if let Some(x) = step {
                            rewrite_expr(x, sid, next_snap, next_site, &mut pending, re_eval_active);
                        }
                    }
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                    if let Some(cb) = continue_block {
                        rewrite_stmts(cb, cur_snap, next_snap, next_site, re_eval_active);
                    }
                }
                StmtKind::Foreach { list, body, continue_block, .. } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(list, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                    if let Some(cb) = continue_block {
                        rewrite_stmts(cb, cur_snap, next_snap, next_site, re_eval_active);
                    }
                }
                StmtKind::SubDef { body, .. }
                | StmtKind::PhaseBlock { body, .. }
                | StmtKind::Default { body } => {
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::Given { topic, body } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(topic, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::When { cond, body } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(cond, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    rewrite_stmts(body, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::TryCatch { try_body, catch_body, .. } => {
                    rewrite_stmts(try_body, cur_snap, next_snap, next_site, re_eval_active);
                    rewrite_stmts(catch_body, cur_snap, next_snap, next_site, re_eval_active);
                }
                StmtKind::Modifier { stmt, expr, .. } => {
                    if let Some(sid) = cur_snap {
                        rewrite_expr(expr, sid, next_snap, next_site, &mut pending, re_eval_active);
                    }
                    let mut tmp = vec![std::mem::replace(
                        stmt.as_mut(),
                        Stmt { kind: StmtKind::Empty, line: 0 },
                    )];
                    rewrite_stmts(&mut tmp, cur_snap, next_snap, next_site, re_eval_active);
                    *stmt.as_mut() = tmp.pop().unwrap_or(Stmt { kind: StmtKind::Empty, line: 0 });
                    pending.extend(tmp);
                }
            }
            if !pending.is_empty() {
                let n = pending.len();
                stmts.splice(i..i, pending);
                i += n;
            }
            i += 1;
        }
    }

    let mut next_snap = 0usize;
    let mut next_site = 0usize;
    rewrite_stmts(stmts, None, &mut next_snap, &mut next_site, false);
}

fn is_paren_pragma_guard(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Decl { kind: DeclKind::State, .. } => true,
        ExprKind::Call { callee, .. } => {
            matches!(
                &callee.kind,
                ExprKind::Bareword(w)
                    if w.starts_with("\x00unparen_fc") || w == "\x00indirect_fc_pkg_paren"
            ) || is_paren_pragma_guard(callee)
        }
        ExprKind::Index { target, .. } | ExprKind::Slice { target, .. } => {
            is_paren_pragma_guard(target)
        }
        ExprKind::MethodCall { invocant, .. } => is_paren_pragma_guard(invocant),
        ExprKind::Deref { operand, .. } => is_paren_pragma_guard(operand),
        ExprKind::Unary { op: UnOp::Ref | UnOp::PostInc | UnOp::PostDec, operand } => {
            is_paren_pragma_guard(operand)
        }
        ExprKind::Binary { op, lhs, rhs } => {
            is_paren_pragma_guard(lhs)
                || (matches!(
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
                ) && is_paren_pragma_guard(rhs))
        }
        ExprKind::Match { target: Some(t), .. }
        | ExprKind::Subst { target: Some(t), .. }
        | ExprKind::Translit { target: Some(t), .. } => is_paren_pragma_guard(t),
        ExprKind::Ternary { cond, .. } => is_paren_pragma_guard(cond),
        ExprKind::TernaryChain { branches, .. } => branches
            .first()
            .is_some_and(|(cond, _, _)| is_paren_pragma_guard(cond)),
        _ => false,
    }
}

fn leftmost_bareword(e: &Expr) -> Option<&str> {
    let mut cur = e;
    loop {
        match &cur.kind {
            ExprKind::Binary { lhs, .. } => cur = lhs,
            ExprKind::Index { target, .. } | ExprKind::Slice { target, .. } => cur = target,
            ExprKind::MethodCall { invocant, .. } => cur = invocant,
            ExprKind::Deref { operand, .. } => cur = operand,
            ExprKind::Call { callee, filehandle: None, .. }
                if !matches!(&callee.kind, ExprKind::Bareword(_)) =>
            {
                cur = callee;
            }
            ExprKind::Match { target: Some(t), .. }
            | ExprKind::Subst { target: Some(t), .. }
            | ExprKind::Translit { target: Some(t), .. } => cur = t,
            ExprKind::Ternary { cond, .. } => cur = cond,
            ExprKind::TernaryChain { branches, .. } => {
                if let Some((cond, _, _)) = branches.first() {
                    cur = cond;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    if let ExprKind::Bareword(b) = &cur.kind {
        Some(b.as_str())
    } else {
        None
    }
}
