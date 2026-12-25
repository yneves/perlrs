use perlrs_regex_vm::{
    expand_ascii_shorthands, is_perl_space_char, is_perl_word_char, is_unicode_ll, is_unicode_lu,
    is_unicode_nd, match_shorthand_char, normalize_perl_regex, try_compile_mini, MiniProg,
};
use std::collections::VecDeque;
use std::rc::Rc;

use rustc_hash::FxHashMap;

pub const MAX_REGEX_CACHE: usize = 1024;

pub use perlrs_regex_vm::RegexFlags;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnicodePropKind {
    Lu,
    Ll,
    Nd,
    Alphabetic,
    Word,
    Space,
}

pub struct AnchoredTokenSpec {
    pub skip_ws: bool,
    pub kind: AnchoredTokenKind,
}

#[derive(Clone, Debug)]
pub enum LexerQuant {
    One,
    ZeroOrMore,
    OneOrMore,
}

#[derive(Clone, Debug)]
pub enum LexerAtom {
    Lit(Box<[u8]>),
    Class {
        table: Box<[bool; 256]>,
        quant: LexerQuant,
    },
    WordBoundary,
    Alt(Vec<Vec<LexerAtom>>),
}

#[derive(Clone, Debug)]
pub struct LexerBranch {
    pub prefix: Vec<LexerAtom>,
    pub body: Vec<LexerAtom>,
    pub suffix: Vec<LexerAtom>,
    pub cap_idx: Option<usize>,
}

pub enum AnchoredTokenKind {
    /// `\G\s*` — pure whitespace skip (used heavily by recursive-descent parsers like JSON/C/SQL)
    SkipWs,
    /// `\G\s+` — one-or-more whitespace skip without DFA allocation
    SkipWsOne,
    /// `\G(?:\s*)#.*$` (multiline or singleline)
    CommentLine { multiline: bool },
    /// `\G(?:\s*)([a-zA-Z_]\w*)`
    Ident { capture: bool },
    /// `\G(?:\s*)(-?\d+(?:\.\d+)?)`
    NumberDec { capture: bool, signed: bool },
    /// `\G(?:\s*)("(?:\\.|[^"\\])*")`
    QuotedString { capture: bool },
    /// `\G(?:\s*)<lit>(?:\s*|\b)`
    Literal {
        lit: Box<[u8]>,
        capture: bool,
        trailing_ws: bool,
        trailing_wb: bool,
    },
    /// `\G(?:([^"\\]+)|\\(["\\\/bfnrt]))`
    JsonStrChunk,
    /// `\G(?:\s*)<class>+?`
    SingleClass {
        class: Box<[bool; 256]>,
        plus: bool,
        capture: bool,
        shorthand: Option<u8>,
        neg_bracket: bool,
    },
    /// `\G(?:\s*)(?:alt1|alt2|...)`
    LiteralAlt { alts: Vec<Box<[u8]>>, capture: bool },
    /// `\G(?:\s*)(<class1>+)(<class2>+)`
    TwoClass {
        class1: Box<[bool; 256]>,
        class2: Box<[bool; 256]>,
        sh1: Option<u8>,
        sh2: Option<u8>,
    },
    /// `\G(?:\s+|(<c1>+)|(<c2>))`
    WhitespaceOrCap1OrCap2 {
        class1: Box<[bool; 256]>,
        sh1: Option<u8>,
        class2: Box<[bool; 256]>,
        sh2: Option<u8>,
    },
    /// General `\G(?:\s*)(?:b1|b2|...)` first-byte-dispatched multi-branch ASCII lexer.
    MultiBranchLexer {
        branches: Vec<LexerBranch>,
        num_caps: usize,
        dispatch: Box<[u32; 256]>,
        fallback_pat: Box<str>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
    },
}

/// Non-panicking lazy UTF-8 fallback engine for ASCII-first regex backends (`AnchoredGBytes`,
/// `BytesFast`, `AsciiFast`). Tries a 10 MiB linear-time `regex::Regex`, then `fancy_regex`,
/// never calling `.expect(...)` at match time.
#[derive(Debug)]
pub enum Utf8Fallback {
    Fast(Box<regex::Regex>),
    Fancy(Box<fancy_regex::Regex>),
    Failed,
}

impl Utf8Fallback {
    #[cold]
    #[inline(never)]
    fn build(pat: &str) -> Self {
        let fast_res = match regex::RegexBuilder::new(pat)
            .dfa_size_limit(8 * 1024)
            .size_limit(10 * 1024 * 1024)
            .build()
        {
            Err(regex::Error::CompiledTooBig(_)) => regex::RegexBuilder::new(pat)
                .dfa_size_limit(32 * 1024)
                .size_limit(10 * 1024 * 1024)
                .build(),
            other => other,
        };
        if let Ok(re) = fast_res {
            return Utf8Fallback::Fast(Box::new(re));
        }
        if let Ok(re) = fancy_regex::RegexBuilder::new(pat)
            .backtrack_limit(1_000_000)
            .delegate_size_limit(10 * 1024 * 1024)
            .delegate_dfa_size_limit(0)
            .build()
        {
            return Utf8Fallback::Fancy(Box::new(re));
        }
        Utf8Fallback::Failed
    }

    fn find_at(
        &self,
        text: &str,
        start_byte: usize,
        anchored_slice: bool,
        capture_names: &[Option<String>],
    ) -> Option<MatchResult> {
        let shift = if anchored_slice { start_byte } else { 0 };
        match self {
            Utf8Fallback::Fast(fb) => {
                if anchored_slice {
                    let slice = &text[start_byte..];
                    if fb.captures_len() == 1 {
                        let m = fb.find(slice)?;
                        return Some(MatchResult {
                            full_span: (shift + m.start(), shift + m.end()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    let caps = fb.captures(slice)?;
                    let m0 = caps.get(0)?;
                    let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                    let mut named = Vec::new();
                    for i in 1..caps.len() {
                        let span = caps.get(i).map(|m| (shift + m.start(), shift + m.end()));
                        if let Some(Some(name)) = capture_names.get(i - 1) {
                            named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                        }
                        captures.push(span);
                    }
                    Some(MatchResult {
                        full_span: (shift + m0.start(), shift + m0.end()),
                        captures,
                        named,
                    })
                } else {
                    if fb.captures_len() == 1 {
                        let m = fb.find_at(text, start_byte)?;
                        return Some(MatchResult {
                            full_span: (m.start(), m.end()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    let caps = fb.captures_at(text, start_byte)?;
                    let m0 = caps.get(0)?;
                    let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                    let mut named = Vec::new();
                    for i in 1..caps.len() {
                        let span = caps.get(i).map(|m| (m.start(), m.end()));
                        if let Some(Some(name)) = capture_names.get(i - 1) {
                            named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                        }
                        captures.push(span);
                    }
                    Some(MatchResult {
                        full_span: (m0.start(), m0.end()),
                        captures,
                        named,
                    })
                }
            }
            Utf8Fallback::Fancy(fb) => {
                let caps = if anchored_slice {
                    fb.captures(&text[start_byte..]).ok()??
                } else {
                    fb.captures_from_pos(text, start_byte).ok()??
                };
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (shift + m.start(), shift + m.end()));
                    if let Some(Some(name)) = capture_names.get(i - 1) {
                        named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (shift + m0.start(), shift + m0.end()),
                    captures,
                    named,
                })
            }
            Utf8Fallback::Failed => None,
        }
    }
}

pub enum RegexBackend {
    /// Tier 0: Pure case-sensitive literal substring (`memchr::memmem::Finder`, zero DFA compile).
    Literal(memchr::memmem::Finder<'static>),
    /// Tier 0: Pure case-insensitive literal substring (Unicode full casefolding, zero `regex` compile).
    LiteralCaseFold(Box<str>),
    /// Tier 0: Pure case-sensitive exact anchored literal `^lit$` (zero DFA compile).
    ExactLiteral(Box<[u8]>),
    /// Tier 0: Pure anchored integer check `^-?\d+$` / `^\d+$` / `\A-?\d+\z` / `\A\d+\z`.
    SignedInt {
        allow_minus: bool,
        allow_trailing_nl: bool,
        fallback: std::cell::RefCell<Option<Box<regex::Regex>>>,
    },
    /// Tier 0: Pure case-sensitive anchored prefix `^lit` (zero DFA compile).
    LiteralPrefix(Box<[u8]>),
    /// Tier 0: Pure case-sensitive `\Glit` anchored at `start_byte` (zero DFA compile).
    LiteralG(Box<[u8]>),
    /// Tier 0: Pure case-sensitive anchored suffix `lit$` (zero DFA compile).
    LiteralSuffix(Box<[u8]>),
    /// Tier 0.5: Pure-Rust Unicode property matcher `\p{Lu|Ll|Nd|Alphabetic}+?` (zero `regex` compile).
    UnicodeProp {
        kind: UnicodePropKind,
        plus: bool,
        capture: bool,
    },
    /// Tier 0.5: Pure-Rust non-greedy delimited match `<prefix>(<cap_lit>.*?)<suffix>` (zero `regex` compile).
    NonGreedyDelimited {
        prefix: Box<[u8]>,
        cap_lit: Box<[u8]>,
        suffix: Box<[u8]>,
        plus: bool,
        dotall: bool,
        capture: bool,
    },
    /// Tier 0.5: Pure-Rust repetition of prefix-free literal alternation `(?:alt1|alt2|...){m,n}` (zero `regex` compile).
    AltRepeat {
        alts: Vec<Box<[u8]>>,
        first_bytes: [bool; 256],
        fb_bytes: [u8; 3],
        fb_len: u8,
        min_rep: usize,
        max_rep: Option<usize>,
    },
    /// Tier 0.5: Pure-Rust `\G`-anchored lexer/token patterns (zero `regex` compile).
    AnchoredToken(AnchoredTokenSpec),
    /// Tier 0.5: Single-class match `(?:\G|\^)?<class>+?[suffix][$]?` (pure Rust on both ASCII and UTF-8).
    SingleClass {
        class: Box<[bool; 256]>,
        plus: bool,
        anchor_start: bool,
        anchor_end: bool,
        anchor_g: bool,
        suffix: Box<[u8]>,
        shorthand: Option<u8>,
        neg_bracket: bool,
        ci: bool,
        fallback: std::cell::RefCell<Option<Box<regex::Regex>>>,
    },
    /// Tier 0.5: Single-capture `(?:\G)?(<class>+?)` (pure Rust on both ASCII and UTF-8).
    SingleClassCapture {
        class: Box<[bool; 256]>,
        plus: bool,
        anchor_g: bool,
        shorthand: Option<u8>,
        neg_bracket: bool,
    },
    /// Tier 0.5: Pure ASCII single-capture `[prefix]?(<class>+)[suffix]?` with SIMD `memmem::Finder`
    /// anchor and disjoint-boundary greedy proof (`!class[suffix[0]]` when suffix is non-empty).
    AnchoredClassCapture {
        prefix: Box<[u8]>,
        suffix: Box<[u8]>,
        finder: memchr::memmem::Finder<'static>,
        anchor_is_prefix: bool,
        class: Box<[bool; 256]>,
    },
    /// Tier 0.5: Pure ASCII two-capture `(<class1>[+?])[sep](<class2>[+?])` (non-`+` variant, zero `regex` compile).
    ClassSepClassCapture {
        class1: Box<[bool; 256]>,
        plus1: bool,
        sep: Box<[u8]>,
        class2: Box<[bool; 256]>,
        plus2: bool,
        sh1: Option<u8>,
        sh2: Option<u8>,
    },
    /// Tier 0.5: Pure-Rust non-greedy `(c??)(lit)` (zero `regex` compile).
    OptionalLitPair {
        opt_byte: u8,
        lit: Box<[u8]>,
    },
    /// Tier 0.5: Pure-Rust non-greedy `(c{min,max}?)` (zero `regex` compile).
    MinRepClass {
        class: Box<[bool; 256]>,
        min_rep: usize,
        capture: bool,
    },
    /// Tier 0.5: Pure-Rust `[anchor_start] .*[?] <lit>` (zero `regex` compile).
    DotStarLit {
        lit: Box<[u8]>,
        finder: memchr::memmem::Finder<'static>,
        anchor_start: bool,
        lazy: bool,
        dotall: bool,
    },
    /// Tier 0.5: Pure-Rust `^<class1>+|<class2>+$` trim ends (zero `regex` compile).
    TrimEnds {
        class1: Box<[bool; 256]>,
        sh1: Option<u8>,
        neg1: bool,
        class2: Box<[bool; 256]>,
        sh2: Option<u8>,
        neg2: bool,
    },
    /// Tier 0.5: Pure-Rust sequence of `[lit + class+]` segments with optional captures & `$`.
    LitClassSeq {
        anchor_start: bool,
        anchor_end: bool,
        segments: Vec<LitClassSeg>,
        trailing: Box<[u8]>,
        finder: Option<memchr::memmem::Finder<'static>>,
        num_caps: usize,
    },
    /// Tier 0.5: Pure-Rust `[\b](?:alt1|alt2|...)<class>+[\b]` word-anchored alternation (zero `regex` compile).
    WordAltClass {
        alts: Vec<Box<[u8]>>,
        fb_ranges: [(u16, u16); 256],
        first_bytes: [bool; 256],
        min_alt_len: usize,
        all_alts_start_word: bool,
        leading_wb: bool,
        trailing_wb: bool,
        class: Box<[bool; 256]>,
        shorthand: Option<u8>,
        neg_bracket: bool,
    },
    /// Tier 0.5: Pure ASCII two-capture `(<class1>+)[sep](<class2>+)` with disjoint-boundary
    /// greedy proof (`!class1[sep[0]]` if `sep` is non-empty, or `class1 ∩ class2 = ∅` if empty).
    /// Falls back lazily to `regex::Regex` only if non-ASCII input is encountered.
    TwoClassCapture {
        class1: Box<[bool; 256]>,
        sep: Box<[u8]>,
        class2: Box<[bool; 256]>,
        anchored_g: bool,
        fallback: std::cell::RefCell<Option<Box<regex::Regex>>>,
    },
    /// Tier 1 (ASCII fast path): Linear-time byte DFA/NFA (`unicode(false)`) for `\G`-anchored
    /// patterns (`\A(?:<rest>)` matched against `&text[start_byte..]`), with an optional sound
    /// 256-bit first-byte pre-filter (`first_bytes`), per-regex reusable capture locations,
    /// and lazy UTF-8 `regex::Regex` fallback on non-ASCII inputs.
    AnchoredGMini(Box<MiniProg>),
    AnchoredGBytes {
        re: regex::bytes::Regex,
        first_bytes: Option<[u64; 4]>,
        has_end_anchor: bool,
        locs: std::cell::RefCell<Option<regex::bytes::CaptureLocations>>,
        unicode_norm: Box<str>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
    },
    /// Tier 1 (ASCII fast path): Linear-time byte DFA/NFA (`unicode(false)`), zero Unicode tables paged in on ASCII;
    /// lazily upgrades to `regex::Regex` only if non-ASCII input is encountered.
    BytesFast {
        re: regex::bytes::Regex,
        normalized: Box<str>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
    },
    /// Tier 1 (ASCII fast path): Linear-time `regex::Regex` with ASCII-expanded shorthands;
    /// lazily tiers up from compact `MiniProg` (~5us compile) to `regex::Regex` after 4 KiB
    /// scanned so short CLI scripts pay zero DFA build cost, and lazily upgrades on UTF-8.
    AsciiFast {
        re: std::cell::OnceCell<Option<regex::Regex>>,
        mini: Option<Box<MiniProg>>,
        scanned_bytes: std::cell::Cell<usize>,
        unicode_norm: Box<str>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
    },
    /// Tier 0.5/1.5: Pure-Rust compact bytecode VM for lookarounds, backreferences,
    /// atomic/possessive groups, and short `(?...)` patterns without `regex`/`fancy_regex` allocation.
    Mini(Box<MiniProg>),
    /// Tier 1: Linear-time DFA / SIMD engine (immune to catastrophic backtracking).
    Fast(regex::Regex),
    /// Tier 2: Full backtracking engine for backreferences, lookarounds, possessive/atomic groups.
    Fancy {
        re: fancy_regex::Regex,
        unicode_norm: Option<Box<str>>,
        unicode_fallback: std::cell::RefCell<Option<Box<fancy_regex::Regex>>>,
    },
    /// Compile-time-only Perl regex code block `(?{ ... })`.
    /// NEVER created by `CompiledRegex::compile` (used by dynamic runtime regexes).
    CodeEval { code: String },
}

pub struct CompiledRegex {
    pub pattern: String,
    pub flags: RegexFlags,
    pub backend: RegexBackend,
    pub capture_names: Vec<Option<String>>,
    pub literal_needle: Option<Box<[u8]>>,
    pub capture_locs: std::cell::RefCell<Option<regex::CaptureLocations>>,
}

fn is_regex_meta(b: u8) -> bool {
    matches!(
        b,
        b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|'
    )
}


#[inline]
fn match_unicode_prop(ch: char, kind: UnicodePropKind) -> bool {
    match kind {
        UnicodePropKind::Lu => is_unicode_lu(ch),
        UnicodePropKind::Ll => is_unicode_ll(ch),
        UnicodePropKind::Nd => is_unicode_nd(ch),
        UnicodePropKind::Alphabetic => ch.is_alphabetic(),
        UnicodePropKind::Word => is_perl_word_char(ch),
        UnicodePropKind::Space => is_perl_space_char(ch),
    }
}

#[cold]
#[inline(never)]
fn build_ascii_class_meta(inner: &[u8]) -> Option<(Box<[bool; 256]>, Option<u8>, bool)> {
    if inner.is_empty() {
        return None;
    }
    let mut cls = Box::new([false; 256]);
    if inner.len() == 2 && inner[0] == b'\\' {
        match inner[1] {
            b'd' => {
                for b in b'0'..=b'9' {
                    cls[b as usize] = true;
                }
            }
            b'D' => {
                for b in 0..=255u8 {
                    cls[b as usize] = !b.is_ascii_digit();
                }
            }
            b'w' => {
                for b in 0..=255u8 {
                    cls[b as usize] = b.is_ascii_alphanumeric() || b == b'_';
                }
            }
            b'W' => {
                for b in 0..=255u8 {
                    cls[b as usize] = !(b.is_ascii_alphanumeric() || b == b'_');
                }
            }
            b's' => {
                for &b in b" \t\n\r\x0b\x0c" {
                    cls[b as usize] = true;
                }
            }
            b'S' => {
                for b in 0..=255u8 {
                    cls[b as usize] = !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c');
                }
            }
            _ => return None,
        }
        return Some((cls, Some(inner[1]), false));
    }
    if inner.len() >= 3 && inner[0] == b'[' && inner[inner.len() - 1] == b']' {
        let mut body = &inner[1..inner.len() - 1];
        if body.is_empty() || body.windows(2).any(|w| w == b"[:") {
            return None;
        }
        let neg = body[0] == b'^';
        if neg {
            body = &body[1..];
            if body.is_empty() {
                return None;
            }
        }
        enum BracketTok {
            Char(bool, u8),
            Shorthand(u8),
        }
        let mut tokens: Vec<BracketTok> = Vec::with_capacity(body.len());
        let mut bracket_sh: Option<u8> = None;
        let mut i = 0usize;
        while i < body.len() {
            if body[i] == b'\\' {
                if i + 1 >= body.len() {
                    return None;
                }
                let next = body[i + 1];
                if matches!(next, b'd' | b'w' | b's') {
                    if neg {
                        return None;
                    }
                    if let Some(prev_sh) = bracket_sh {
                        if prev_sh != next {
                            return None;
                        }
                    } else {
                        bracket_sh = Some(next);
                    }
                    tokens.push(BracketTok::Shorthand(next));
                    i += 2;
                    continue;
                }
                let ch = match next {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'f' => b'\x0c',
                    b'a' => b'\x07',
                    b'e' => b'\x1b',
                    b'\\' | b'-' | b'/' | b'^' | b']' | b'[' | b'(' | b')' | b'*' | b'+'
                    | b'?' | b'{' | b'}' | b'|' | b'.' | b'$' | b':' | b';' | b',' | b'#'
                    | b'\'' | b'"' | b' ' => next,
                    _ => return None,
                };
                tokens.push(BracketTok::Char(true, ch));
                i += 2;
            } else if body[i] == b']' && i > 0 {
                // An unescaped `]` after position 0 closes the bracket expression early,
                // meaning `inner` contains multiple atoms (e.g. `[A-Z][a-z]`), not one class.
                return None;
            } else {
                tokens.push(BracketTok::Char(false, body[i]));
                i += 1;
            }
        }
        let mut ti = 0usize;
        while ti < tokens.len() {
            if let (
                Some(BracketTok::Char(_, lo)),
                Some(BracketTok::Char(false, b'-')),
                Some(BracketTok::Char(_, hi)),
            ) = (tokens.get(ti), tokens.get(ti + 1), tokens.get(ti + 2))
            {
                if *lo > *hi {
                    return None;
                }
                for b in *lo..=*hi {
                    cls[b as usize] = true;
                }
                ti += 3;
            } else {
                match &tokens[ti] {
                    BracketTok::Char(_, b) => cls[*b as usize] = true,
                    BracketTok::Shorthand(b'd') => {
                        for b in b'0'..=b'9' {
                            cls[b as usize] = true;
                        }
                    }
                    BracketTok::Shorthand(b'w') => {
                        for b in 0..=255u8 {
                            if b.is_ascii_alphanumeric() || b == b'_' {
                                cls[b as usize] = true;
                            }
                        }
                    }
                    BracketTok::Shorthand(b's') => {
                        for &b in b" \t\n\r\x0b\x0c" {
                            cls[b as usize] = true;
                        }
                    }
                    BracketTok::Shorthand(_) => return None,
                }
                ti += 1;
            }
        }
        if neg {
            for b in 0..=255usize {
                cls[b] = !cls[b];
            }
        }
        return Some((cls, bracket_sh, neg));
    }
    if inner.starts_with(b"(?:") && inner.ends_with(b")") && inner.len() > 4 {
        let body = std::str::from_utf8(&inner[3..inner.len() - 1]).ok()?;
        let mut any = false;
        for part in body.split('|') {
            let lit = unescape_literal_bytes(part)?;
            if lit.len() != 1 {
                return None;
            }
            cls[lit[0] as usize] = true;
            any = true;
        }
        if any {
            return Some((cls, None, false));
        }
    }
    None
}

fn build_ascii_class(inner: &[u8]) -> Option<Box<[bool; 256]>> {
    build_ascii_class_meta(inner).map(|(cls, _, _)| cls)
}

fn extract_anchored_class_capture(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || flags.global
        || !pattern.is_ascii()
    {
        return None;
    }
    let bytes = pattern.as_bytes();
    let open = bytes.iter().position(|&b| b == b'(')?;
    let close = bytes[open + 1..].iter().position(|&b| b == b')')? + open + 1;
    let prefix = &bytes[..open];
    let group = &bytes[open + 1..close];
    let suffix = &bytes[close + 1..];
    if prefix.is_empty() && suffix.is_empty() {
        return None;
    }
    if prefix.iter().any(|&b| is_regex_meta(b)) || suffix.iter().any(|&b| is_regex_meta(b)) {
        return None;
    }
    if group.len() < 3 || group[0] == b'?' || group[group.len() - 1] != b'+' {
        return None;
    }
    let inner = &group[..group.len() - 1];
    if inner.contains(&b'(') || inner.contains(&b'|') {
        return None;
    }
    let class = build_ascii_class(inner)?;
    // Soundness invariant: greedy `class+` can never consume into `suffix[0]`.
    if !suffix.is_empty() && class[suffix[0] as usize] {
        return None;
    }
    let anchor_is_prefix = !prefix.is_empty();
    let anchor = if anchor_is_prefix { prefix } else { suffix };
    let finder = memchr::memmem::Finder::new(anchor).into_owned();
    Some(RegexBackend::AnchoredClassCapture {
        prefix: prefix.to_vec().into_boxed_slice(),
        suffix: suffix.to_vec().into_boxed_slice(),
        finder,
        anchor_is_prefix,
        class,
    })
}

fn extract_class_sep_class_capture(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let bytes = pattern.as_bytes();
    if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
        return None;
    }
    let close1 = bytes[1..].iter().position(|&b| b == b')')? + 1;
    let open2_rel = bytes[close1 + 1..].iter().position(|&b| b == b'(')?;
    let open2 = close1 + 1 + open2_rel;
    let close2 = bytes.len() - 1;
    if open2 >= close2 {
        return None;
    }
    let group1 = &bytes[1..close1];
    let sep = &bytes[close1 + 1..open2];
    let group2 = &bytes[open2 + 1..close2];
    if group2.contains(&b')') || sep.iter().any(|&b| is_regex_meta(b)) {
        return None;
    }
    if group1.len() < 2 || group1[0] == b'?' || group2.len() < 2 || group2[0] == b'?' {
        return None;
    }
    let (inner1, plus1) = if let Some(s) = group1.strip_suffix(b"+") {
        (s, true)
    } else {
        (group1, false)
    };
    let (inner2, plus2) = if let Some(s) = group2.strip_suffix(b"+") {
        (s, true)
    } else {
        (group2, false)
    };
    let (class1, sh1, false) = build_ascii_class_meta(inner1)? else {
        return None;
    };
    let (class2, sh2, false) = build_ascii_class_meta(inner2)? else {
        return None;
    };
    if sep.is_empty() {
        if plus1 && (0..256).any(|b| class1[b] && class2[b]) {
            return None;
        }
    } else if plus1 && class1[sep[0] as usize] {
        return None;
    }
    Some(RegexBackend::ClassSepClassCapture {
        class1,
        plus1,
        sep: sep.to_vec().into_boxed_slice(),
        class2,
        plus2,
        sh1,
        sh2,
    })
}

fn extract_simple_non_greedy(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let b = pattern.as_bytes();
    // `(a??)(lit)`
    if b.len() >= 8 && b[0] == b'(' && b[2..6] == *b"??)(" && b[b.len() - 1] == b')' {
        let opt_byte = b[1];
        if !is_regex_meta(opt_byte) {
            let lit_str = std::str::from_utf8(&b[6..b.len() - 1]).ok()?;
            if let Some(lit) = unescape_literal_bytes(lit_str) {
                if !lit.is_empty() {
                    return Some((
                        RegexBackend::OptionalLitPair { opt_byte, lit },
                        vec![None, None],
                    ));
                }
            }
        }
    }
    // `(c{m,n}?)` or `c{m,n}?`
    let (inner, capture) = if b.len() >= 7 && b[0] == b'(' && b[b.len() - 1] == b')' {
        let s = &pattern[1..pattern.len() - 1];
        if s.starts_with('?') || s.contains('(') || s.contains('|') {
            return None;
        }
        (s, true)
    } else {
        (pattern, false)
    };
    if let Some(prefix) = inner.strip_suffix("?}") {
        let _ = prefix;
    }
    if let Some(brace) = inner.rfind('{') {
        let q = &inner[brace..];
        if let Some(body) = q.strip_prefix('{').and_then(|s| s.strip_suffix("}?")) {
            if let Some((min_s, max_s)) = body.split_once(',') {
                let min_rep = min_s.parse::<usize>().ok()?;
                let max_ok = max_s.is_empty()
                    || max_s
                        .parse::<usize>()
                        .map(|mx| mx >= min_rep)
                        .unwrap_or(false);
                if min_rep >= 1 && max_ok {
                    let atom = &inner.as_bytes()[..brace];
                    if atom.len() == 1 && !is_regex_meta(atom[0]) {
                        let mut class = Box::new([false; 256]);
                        class[atom[0] as usize] = true;
                        return Some((
                            RegexBackend::MinRepClass {
                                class,
                                min_rep,
                                capture,
                            },
                            if capture { vec![None] } else { Vec::new() },
                        ));
                    }
                    if let Some((class, None, false)) = build_ascii_class_meta(atom) {
                        return Some((
                            RegexBackend::MinRepClass {
                                class,
                                min_rep,
                                capture,
                            },
                            if capture { vec![None] } else { Vec::new() },
                        ));
                    }
                }
            }
        }
    }
    None
}

fn extract_two_class_capture(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let (anchored_g, pat) = if let Some(rest) = pattern.strip_prefix(r"\G") {
        (true, rest)
    } else {
        (false, pattern)
    };
    let bytes = pat.as_bytes();
    if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
        return None;
    }
    let close1 = bytes[1..].iter().position(|&b| b == b')')? + 1;
    let open2_rel = bytes[close1 + 1..].iter().position(|&b| b == b'(')?;
    let open2 = close1 + 1 + open2_rel;
    let close2 = bytes.len() - 1;
    if open2 >= close2 {
        return None;
    }
    let group1 = &bytes[1..close1];
    let sep = &bytes[close1 + 1..open2];
    let group2 = &bytes[open2 + 1..close2];
    if bytes[open2 + 1..close2].contains(&b')') || sep.iter().any(|&b| is_regex_meta(b)) {
        return None;
    }
    if group1.len() < 3 || group1[0] == b'?' || group1[group1.len() - 1] != b'+' {
        return None;
    }
    if group2.len() < 3 || group2[0] == b'?' || group2[group2.len() - 1] != b'+' {
        return None;
    }
    let inner1 = &group1[..group1.len() - 1];
    let inner2 = &group2[..group2.len() - 1];
    if inner1.contains(&b'(') || inner1.contains(&b'|') || inner2.contains(&b'(') || inner2.contains(&b'|') {
        return None;
    }
    let class1 = build_ascii_class(inner1)?;
    let class2 = build_ascii_class(inner2)?;
    // Soundness proof: greedy `class1+` cannot swallow `sep[0]` (or `class2` when `sep` is empty),
    // so after a failed `sep`/`class2` check at `c1_end`, no suffix of `c1_start..c1_end` can match.
    if sep.is_empty() {
        if (0..256).any(|b| class1[b] && class2[b]) {
            return None;
        }
    } else if class1[sep[0] as usize] {
        return None;
    }
    Some(RegexBackend::TwoClassCapture {
        class1,
        sep: sep.to_vec().into_boxed_slice(),
        class2,
        anchored_g,
        fallback: std::cell::RefCell::new(None),
    })
}

/// Fast ASCII byte-table matcher for `RegexBackend::TwoClassCapture`.
/// Returns `(full_span, cap1_span, cap2_span)` matching Perl 5's leftmost-greedy semantics.
#[inline]
pub fn match_two_class_at(
    hay: &[u8],
    start: usize,
    class1: &[bool; 256],
    sep: &[u8],
    class2: &[bool; 256],
) -> Option<((usize, usize), (usize, usize), (usize, usize))> {
    let len = hay.len();
    let slen = sep.len();
    let mut i = start;
    while i < len {
        // SAFETY: `i < len` and `hay[i]` is a `u8` in `0..=255`.
        if !unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
            continue;
        }
        let c1_start = i;
        i += 1;
        while i < len && unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
        }
        let c1_end = i;
        let sep_end = c1_end + slen;
        if sep_end >= len {
            return None;
        }
        if slen > 0 && &hay[c1_end..sep_end] != sep {
            continue;
        }
        if !unsafe { *class2.get_unchecked(*hay.get_unchecked(sep_end) as usize) } {
            continue;
        }
        let mut c2_end = sep_end + 1;
        while c2_end < len && unsafe { *class2.get_unchecked(*hay.get_unchecked(c2_end) as usize) } {
            c2_end += 1;
        }
        return Some(((c1_start, c2_end), (c1_start, c1_end), (sep_end, c2_end)));
    }
    None
}

/// Fast SIMD-anchored matcher for `RegexBackend::AnchoredClassCapture`.
/// Returns `(full_span, cap1_span)` matching Perl 5's leftmost-greedy semantics.
#[inline]
pub fn match_anchored_class(
    hay: &[u8],
    prefix: &[u8],
    suffix: &[u8],
    finder: &memchr::memmem::Finder<'static>,
    anchor_is_prefix: bool,
    class: &[bool; 256],
) -> Option<((usize, usize), (usize, usize))> {
    if anchor_is_prefix {
        let plen = prefix.len();
        let slen = suffix.len();
        for pos in finder.find_iter(hay) {
            let cap_start = pos + plen;
            let mut end = cap_start;
            while end < hay.len() && class[hay[end] as usize] {
                end += 1;
            }
            if end > cap_start && (slen == 0 || hay[end..].starts_with(suffix)) {
                return Some(((pos, end + slen), (cap_start, end)));
            }
        }
        None
    } else {
        let slen = suffix.len();
        for pos in finder.find_iter(hay) {
            let mut start = pos;
            while start > 0 && class[hay[start - 1] as usize] {
                start -= 1;
            }
            if start < pos {
                return Some(((start, pos + slen), (start, pos)));
            }
        }
        None
    }
}

fn unescape_literal_bytes(pattern: &str) -> Option<Box<[u8]>> {
    if pattern.is_empty() {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1];
            match next {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'f' => out.push(b'\x0c'),
                b'a' => out.push(b'\x07'),
                b'e' => out.push(b'\x1b'),
                b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']'
                | b'{' | b'}' | b'|' | b'/' | b'-' | b':' | b';' | b',' | b'#' | b'\'' | b'"'
                | b' ' => out.push(next),
                _ => return None,
            }
            i += 2;
        } else if is_regex_meta(b) {
            return None;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out.into_boxed_slice())
}

fn unescape_literal_str(pattern: &str) -> Option<String> {
    if pattern.is_empty() {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1];
            match next {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'f' => out.push('\x0c'),
                b'a' => out.push('\x07'),
                b'e' => out.push('\x1b'),
                b'x' => {
                    if i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                        let rel = pattern[i + 3..].find('}')?;
                        let hex = &pattern[i + 3..i + 3 + rel];
                        let cp = u32::from_str_radix(hex, 16).ok()?;
                        let ch = char::from_u32(cp)?;
                        out.push(ch);
                        i = i + 3 + rel + 1;
                        continue;
                    } else if i + 3 < bytes.len()
                        && bytes[i + 2].is_ascii_hexdigit()
                        && bytes[i + 3].is_ascii_hexdigit()
                    {
                        let hex = &pattern[i + 2..i + 4];
                        let cp = u32::from_str_radix(hex, 16).ok()?;
                        let ch = char::from_u32(cp)?;
                        out.push(ch);
                        i += 4;
                        continue;
                    } else {
                        return None;
                    }
                }
                b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']'
                | b'{' | b'}' | b'|' | b'/' | b'-' | b':' | b';' | b',' | b'#' | b'\'' | b'"'
                | b' ' => out.push(next as char),
                _ => return None,
            }
            i += 2;
        } else if is_regex_meta(b) {
            return None;
        } else {
            let ch = pattern[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(out)
}

fn extract_literal_casefold(pattern: &str, flags: RegexFlags) -> Option<Box<str>> {
    if !flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || flags.is_ascii_aa()
    {
        return None;
    }
    let lit = unescape_literal_str(pattern)?;
    let folded = crate::value::perl_fc(&lit);
    if folded.is_empty() {
        return None;
    }
    Some(folded.into_boxed_str())
}

fn extract_unicode_prop(pattern: &str, flags: RegexFlags) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive || flags.multiline || flags.singleline || flags.extended || flags.ascii_aa || flags.no_capture {
        return None;
    }
    let (inner, capture) = if let Some(s) = pattern.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        if s.starts_with('?') || s.contains('(') || s.contains('|') {
            return None;
        }
        (s, true)
    } else {
        (pattern, false)
    };
    let (prop_s, plus) = if let Some(s) = inner.strip_suffix('+') {
        (s, true)
    } else {
        (inner, false)
    };
    let kind = match prop_s {
        r"\p{Lu}" => UnicodePropKind::Lu,
        r"\p{Ll}" => UnicodePropKind::Ll,
        r"\p{Nd}" | r"\d" => UnicodePropKind::Nd,
        r"\p{Alphabetic}" => UnicodePropKind::Alphabetic,
        r"\w" => UnicodePropKind::Word,
        r"\s" => UnicodePropKind::Space,
        _ => return None,
    };
    let caps = if capture { vec![None] } else { Vec::new() };
    Some((
        RegexBackend::UnicodeProp {
            kind,
            plus,
            capture,
        },
        caps,
    ))
}

#[cold]
#[inline(never)]
fn extract_non_greedy_delimited(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive || flags.multiline || flags.extended {
        return None;
    }
    for (pat_mid, plus, capture) in [
        ("(.*?)", false, true),
        ("(.+?)", true, true),
        (".*?", false, false),
        (".+?", true, false),
    ] {
        if let Some(pos) = pattern.find(pat_mid) {
            let p_str = &pattern[..pos];
            let s_str = &pattern[pos + pat_mid.len()..];
            if s_str.is_empty() {
                continue;
            }
            // Allow optional literal char prefix inside capture like `<(t.+?)>`
            let (prefix, cap_lit) = if p_str.is_empty() {
                (Vec::new(), Vec::new())
            } else if let Some(p) = unescape_literal_bytes(p_str) {
                (p.into_vec(), Vec::new())
            } else {
                continue;
            };
            let Some(suffix) = unescape_literal_bytes(s_str) else {
                continue;
            };
            if suffix.contains(&b'\n') && !flags.singleline {
                continue;
            }
            return Some((
                RegexBackend::NonGreedyDelimited {
                    prefix: prefix.into_boxed_slice(),
                    cap_lit: cap_lit.into_boxed_slice(),
                    suffix,
                    plus,
                    dotall: flags.singleline,
                    capture,
                },
                if capture { vec![None] } else { Vec::new() },
            ));
        }
    }
    // Also handle `<(t.+?)>` style: `<lit1>(<lit2>.+?)<lit3>`
    if let Some(mid) = pattern.find(".+?)") {
        let before = &pattern[..mid];
        let after = &pattern[mid + 4..];
        if let Some(open) = before.rfind('(') {
            let p_str = &before[..open];
            let c_str = &before[open + 1..];
            if !c_str.is_empty() && !c_str.starts_with('?') && !after.is_empty() {
                if let (Some(prefix), Some(cap_lit), Some(suffix)) = (
                    if p_str.is_empty() {
                        Some(Box::new([]) as Box<[u8]>)
                    } else {
                        unescape_literal_bytes(p_str)
                    },
                    unescape_literal_bytes(c_str),
                    unescape_literal_bytes(after),
                ) {
                    if !suffix.contains(&b'\n') || flags.singleline {
                        return Some((
                            RegexBackend::NonGreedyDelimited {
                                prefix,
                                cap_lit,
                                suffix,
                                plus: true,
                                dotall: flags.singleline,
                                capture: true,
                            },
                            vec![None],
                        ));
                    }
                }
            }
        }
    }
    None
}

fn parse_literal_alts(s: &str) -> Option<Vec<Box<[u8]>>> {
    if s.is_empty() || s.contains('(') {
        return None;
    }
    let mut alts = Vec::new();
    for branch in s.split('|') {
        if branch.is_empty() {
            return None;
        }
        // Check `[chars]opt?` (e.g. `[<>]=?`)
        let b = branch.as_bytes();
        if b.first() == Some(&b'[') {
            if let Some(close) = b[1..].iter().position(|&c| c == b']').map(|p| p + 1) {
                let tail = &branch[close + 1..];
                if let Some(opt_str) = tail.strip_suffix('?') {
                    if opt_str.len() == 1 || (opt_str.starts_with('\\') && opt_str.len() == 2) {
                        let opt_b = unescape_literal_bytes(opt_str)?;
                        let (cls, _, neg) = build_ascii_class_meta(&b[..=close])?;
                        if neg {
                            return None;
                        }
                        for ch in 0u8..=127u8 {
                            if cls[ch as usize] {
                                let mut with_opt = Vec::with_capacity(1 + opt_b.len());
                                with_opt.push(ch);
                                with_opt.extend_from_slice(&opt_b);
                                alts.push(with_opt.into_boxed_slice());
                                alts.push(vec![ch].into_boxed_slice());
                            }
                        }
                        if alts.len() > 32 {
                            return None;
                        }
                        continue;
                    }
                } else if tail.is_empty() {
                    let (cls, _, neg) = build_ascii_class_meta(b)?;
                    if neg {
                        return None;
                    }
                    for ch in 0u8..=127u8 {
                        if cls[ch as usize] {
                            alts.push(vec![ch].into_boxed_slice());
                        }
                    }
                    if alts.len() > 32 {
                        return None;
                    }
                    continue;
                }
            }
            return None;
        }
        let lit = unescape_literal_bytes(branch)?;
        if lit.is_empty() {
            return None;
        }
        alts.push(lit);
        if alts.len() > 32 {
            return None;
        }
    }
    if alts.is_empty() {
        None
    } else {
        Some(alts)
    }
}

#[cold]
#[inline(never)]
fn extract_alt_repeat(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    if !pattern.starts_with("(?:") {
        return None;
    }
    let close = pattern.find(')')?;
    let body = &pattern[3..close];
    let quant = &pattern[close + 1..];
    if body.contains('(') || body.contains('[') || quant.is_empty() {
        return None;
    }
    let (min_rep, max_rep) = if quant == "+" {
        (1usize, None)
    } else if let Some(inner) = quant.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        if let Some((a, b)) = inner.split_once(',') {
            let min = a.parse::<usize>().ok()?;
            let max = if b.is_empty() {
                None
            } else {
                Some(b.parse::<usize>().ok()?)
            };
            if min == 0 || max.map(|m| m < min).unwrap_or(false) {
                return None;
            }
            (min, max)
        } else {
            let n = inner.parse::<usize>().ok()?;
            if n == 0 {
                return None;
            }
            (n, Some(n))
        }
    } else {
        return None;
    };

    let mut alts = Vec::new();
    for part in body.split('|') {
        let lit = unescape_literal_bytes(part)?;
        if lit.is_empty() {
            return None;
        }
        alts.push(lit);
        if alts.len() > 32 {
            return None;
        }
    }
    if alts.is_empty() {
        return None;
    }
    // Soundness invariant: prefix-free alternatives guarantee deterministic greedy matching.
    for i in 0..alts.len() {
        for j in 0..alts.len() {
            if i != j && alts[j].starts_with(&alts[i]) {
                return None;
            }
        }
    }
    let mut first_bytes = [false; 256];
    let mut fb_bytes = [0u8; 3];
    let mut fb_count = 0usize;
    for a in &alts {
        let fb = a[0];
        if !first_bytes[fb as usize] {
            first_bytes[fb as usize] = true;
            if fb_count < 3 {
                fb_bytes[fb_count] = fb;
            }
            fb_count += 1;
        }
    }
    let fb_len = if fb_count <= 3 { fb_count as u8 } else { 4 };
    Some(RegexBackend::AltRepeat {
        alts,
        first_bytes,
        fb_bytes,
        fb_len,
        min_rep,
        max_rep,
    })
}

#[inline]
pub fn match_signed_int_bytes(
    hay: &[u8],
    allow_minus: bool,
    allow_trailing_nl: bool,
) -> Option<usize> {
    let mut len = hay.len();
    if allow_trailing_nl && len > 0 && hay[len - 1] == b'\n' {
        len -= 1;
    }
    if len == 0 {
        return None;
    }
    let mut i = 0usize;
    if allow_minus && hay[0] == b'-' {
        i = 1;
        if len == 1 {
            return None;
        }
    }
    while i < len {
        if !hay[i].is_ascii_digit() {
            return None;
        }
        i += 1;
    }
    Some(len)
}

/// Compile `\G<rest>` into a Tier-1 `\A(?:<rest>)` byte DFA (`unicode(false)`) when `<rest>`
/// has no context-before-`start_byte` assertions (`^`, `\A`, `\b`, `\B`, `\G`, `\K`, lookarounds,
/// backrefs) and no top-level unparenthesized `|`.
#[cold]
#[inline(never)]
fn try_compile_anchored_g_bytes(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.extended || !pattern.is_ascii() {
        return None;
    }
    let rest = pattern.strip_prefix(r"\G")?;
    if rest.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    let mut paren_depth = 0usize;
    let mut has_end_anchor = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let nb = bytes[i + 1];
            if !in_bracket {
                if matches!(nb, b'z' | b'Z') {
                    has_end_anchor = true;
                } else if matches!(
                    nb,
                    b'G' | b'A' | b'b' | b'B' | b'K' | b'p' | b'P' | b'X' | b'g' | b'k' | b'1'..=b'9'
                ) {
                    return None;
                }
            } else if matches!(nb, b'p' | b'P') {
                return None;
            }
            i += 2;
            continue;
        }
        if in_bracket {
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_bracket = true;
                bracket_start = i + 1;
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                    bracket_start = i + 2;
                }
            }
            b'(' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b'?' {
                    let c2 = bytes[i + 2];
                    if matches!(c2, b'=' | b'!' | b'<' | b'>' | b'{' | b'?' | b'(' | b'R') {
                        return None;
                    }
                }
                paren_depth += 1;
            }
            b')' => {
                paren_depth = paren_depth.checked_sub(1)?;
            }
            b'|' if paren_depth == 0 => {
                // Top-level alternation like `\Gfoo|bar`: only the first arm is anchored.
                return None;
            }
            b'^' => {
                // Unbracketed `^` depends on bytes before `start_byte`.
                return None;
            }
            b'$' => {
                has_end_anchor = true;
            }
            _ => {}
        }
        i += 1;
    }
    if in_bracket || paren_depth != 0 {
        return None;
    }

    // Pure literal `\Gfoo` (no metacharacters): let lightweight MiniProg handle it with 0 KB DFA RSS.
    if rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let (norm_rest, perl_capture_names, rest_needs_fancy, rest_needs_vm, _) =
        normalize_perl_regex(rest, flags);
    if rest_needs_fancy || rest_needs_vm {
        return None;
    }
    let unicode_norm = format!(r"\A(?:{})", norm_rest);
    if rest.len() <= 32 && !has_end_anchor && !rest.contains('|') {
        if let Some(mini) = try_compile_mini(
            &unicode_norm,
            (
                flags.case_insensitive,
                flags.multiline,
                flags.singleline,
                flags.extended,
                flags.is_ascii_aa(),
            ),
            true,
        ) {
            let capture_names = if perl_capture_names.len() == mini.num_caps {
                perl_capture_names
            } else {
                vec![None; mini.num_caps]
            };
            return Some((RegexBackend::AnchoredGMini(Box::new(mini)), capture_names));
        }
    }
    let re = regex::bytes::RegexBuilder::new(&unicode_norm)
        .unicode(false)
        .dfa_size_limit(8 * 1024)
        .size_limit(64 * 1024)
        .build()
        .ok()?;
    let capture_names = if perl_capture_names.len() == re.captures_len().saturating_sub(1) {
        perl_capture_names
    } else {
        re.capture_names()
            .skip(1)
            .map(|n| n.map(|s| s.to_owned()))
            .collect()
    };
    let first_bytes = compute_anchored_first_bytes(rest, flags.case_insensitive);
    Some((
        RegexBackend::AnchoredGBytes {
            re,
            first_bytes,
            has_end_anchor,
            locs: std::cell::RefCell::new(None),
            unicode_norm: unicode_norm.into_boxed_str(),
            fallback: std::cell::RefCell::new(None),
        },
        capture_names,
    ))
}

/// Sound conservative over-approximation of the set of ASCII bytes that can start a match of
/// `expr` (for `unicode(false)` byte patterns). Returns `None` if `expr` may match empty or
/// starts with an unanalyzable atom (`.` / unknown escape / nullable group), never causing
/// false negatives.
fn compute_anchored_first_bytes(expr: &str, ci: bool) -> Option<[u64; 4]> {
    compute_first_bytes_rec(expr.as_bytes(), ci, 0)
}

fn set_fb_byte(mask: &mut [u64; 4], b: u8, ci: bool) {
    let idx = b as usize;
    mask[idx >> 6] |= 1u64 << (idx & 63);
    if ci && b.is_ascii_alphabetic() {
        let other = (b ^ 0x20) as usize;
        mask[other >> 6] |= 1u64 << (other & 63);
    }
}

fn is_nullable_quantifier(bytes: &[u8], pos: usize) -> bool {
    if pos >= bytes.len() {
        return false;
    }
    match bytes[pos] {
        b'?' | b'*' => true,
        b'{' => {
            // `{0,...}` or `{0}` is nullable
            let mut j = pos + 1;
            let mut saw_digit = false;
            let mut all_zero = true;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                saw_digit = true;
                if bytes[j] != b'0' {
                    all_zero = false;
                }
                j += 1;
            }
            saw_digit && all_zero
        }
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn compute_first_bytes_rec(bytes: &[u8], ci: bool, depth: u8) -> Option<[u64; 4]> {
    if bytes.is_empty() || depth > 8 {
        return None;
    }
    // Split top-level `|` alternatives
    let mut alts: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_br = false;
    let mut br_st = 0usize;
    let mut pdepth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_br {
            if b == b']' && i > br_st {
                in_br = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_br = true;
                br_st = i + 1;
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                    br_st = i + 2;
                }
            }
            b'(' => pdepth += 1,
            b')' => pdepth = pdepth.checked_sub(1)?,
            b'|' if pdepth == 0 => {
                alts.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    alts.push((start, bytes.len()));

    let mut total = [0u64; 4];
    for (a_st, a_en) in alts {
        let alt = &bytes[a_st..a_en];
        if alt.is_empty() {
            return None;
        }
        match alt[0] {
            b'(' => {
                // Find matching `)`
                let mut j = 1usize;
                let mut d = 1usize;
                let mut ib = false;
                let mut bs = 0usize;
                while j < alt.len() && d > 0 {
                    let c = alt[j];
                    if c == b'\\' {
                        j += 2;
                        continue;
                    }
                    if ib {
                        if c == b']' && j > bs {
                            ib = false;
                        }
                        j += 1;
                        continue;
                    }
                    match c {
                        b'[' => {
                            ib = true;
                            bs = j + 1;
                            if j + 1 < alt.len() && alt[j + 1] == b'^' {
                                bs = j + 2;
                            }
                        }
                        b'(' => d += 1,
                        b')' => d -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                if d != 0 || is_nullable_quantifier(alt, j) {
                    return None;
                }
                let inner_start = if alt.len() >= 3 && alt[1] == b'?' {
                    if alt[2] == b':' {
                        3
                    } else {
                        return None;
                    }
                } else {
                    1
                };
                let sub = compute_first_bytes_rec(&alt[inner_start..j - 1], ci, depth + 1)?;
                for k in 0..4 {
                    total[k] |= sub[k];
                }
            }
            b'[' => {
                let mut j = 1usize;
                let mut bs = 1usize;
                if j < alt.len() && alt[j] == b'^' {
                    bs = 2;
                    j = 2;
                }
                while j < alt.len() {
                    if alt[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if alt[j] == b']' && j > bs {
                        break;
                    }
                    j += 1;
                }
                if j >= alt.len() || is_nullable_quantifier(alt, j + 1) {
                    return None;
                }
                let (cls, sh, neg) = build_ascii_class_meta(&alt[..=j])?;
                if sh.is_some() || neg {
                    return None;
                }
                for b in 0u8..=127u8 {
                    if cls[b as usize] {
                        set_fb_byte(&mut total, b, ci);
                    }
                }
            }
            b'\\' => {
                if alt.len() < 2 || is_nullable_quantifier(alt, 2) {
                    return None;
                }
                match alt[1] {
                    b'd' => {
                        for b in b'0'..=b'9' {
                            set_fb_byte(&mut total, b, false);
                        }
                    }
                    b's' => {
                        for &b in &[b' ', b'\t', b'\n', b'\r', b'\x0b', b'\x0c'] {
                            set_fb_byte(&mut total, b, false);
                        }
                    }
                    b'w' => {
                        for b in b'0'..=b'9' {
                            set_fb_byte(&mut total, b, false);
                        }
                        for b in b'A'..=b'Z' {
                            set_fb_byte(&mut total, b, false);
                        }
                        for b in b'a'..=b'z' {
                            set_fb_byte(&mut total, b, false);
                        }
                        set_fb_byte(&mut total, b'_', false);
                    }
                    b't' => set_fb_byte(&mut total, b'\t', false),
                    b'n' => set_fb_byte(&mut total, b'\n', false),
                    b'r' => set_fb_byte(&mut total, b'\r', false),
                    b'f' => set_fb_byte(&mut total, b'\x0c', false),
                    b if !b.is_ascii_alphanumeric() => set_fb_byte(&mut total, b, false),
                    _ => return None,
                }
            }
            b'.' | b'$' | b'^' | b'*' | b'+' | b'?' | b'{' | b')' => return None,
            b => {
                if is_nullable_quantifier(alt, 1) {
                    return None;
                }
                set_fb_byte(&mut total, b, ci);
            }
        }
    }
    Some(total)
}

#[cold]
#[inline(never)]
fn extract_anchored_token(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive || flags.singleline || flags.extended || !pattern.is_ascii() {
        return None;
    }
    let after_g = pattern.strip_prefix(r"\G")?;

    // Check `\G(?:\s+|(<c1>+)|(<c2>))` (e.g. `10_recursive_eval_parser.pl`)
    if let Some(inner) = after_g.strip_prefix(r"(?:\s+|").and_then(|s| s.strip_suffix(')')) {
        if let Some((g1, g2)) = inner.split_once('|') {
            if g1.starts_with('(')
                && g1.ends_with(')')
                && g2.starts_with('(')
                && g2.ends_with(')')
            {
                let i1 = &g1[1..g1.len() - 1];
                let i2 = &g2[1..g2.len() - 1];
                if !i1.starts_with('?') && !i2.starts_with('?') && i1.ends_with('+') {
                    if let (Some((c1, sh1, false)), Some((c2, sh2, false))) = (
                        build_ascii_class_meta(&i1[..i1.len() - 1].as_bytes()),
                        build_ascii_class_meta(i2.as_bytes()),
                    ) {
                        return Some((
                            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                                skip_ws: false,
                                kind: AnchoredTokenKind::WhitespaceOrCap1OrCap2 {
                                    class1: c1,
                                    sh1,
                                    class2: c2,
                                    sh2,
                                },
                            }),
                            vec![None, None],
                        ));
                    }
                }
            }
        }
    }

    if after_g == r"\s+" {
        return Some((
            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                skip_ws: true,
                kind: AnchoredTokenKind::SkipWsOne,
            }),
            Vec::new(),
        ));
    }
    let (skip_ws, rest) = if let Some(r) = after_g.strip_prefix(r"\s*") {
        if r.is_empty() {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws: true,
                    kind: AnchoredTokenKind::SkipWs,
                }),
                Vec::new(),
            ));
        }
        (true, r)
    } else {
        (false, after_g)
    };

    if rest == "#.*$" {
        return Some((
            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                skip_ws,
                kind: AnchoredTokenKind::CommentLine {
                    multiline: flags.multiline,
                },
            }),
            Vec::new(),
        ));
    }
    if flags.multiline {
        return None;
    }
    match rest {
        r"([a-zA-Z_]\w*)" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::Ident { capture: true },
                }),
                vec![None],
            ));
        }
        r"[a-zA-Z_]\w*" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::Ident { capture: false },
                }),
                Vec::new(),
            ));
        }
        r"(\d+(?:\.\d+)?)" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::NumberDec {
                        capture: true,
                        signed: false,
                    },
                }),
                vec![None],
            ));
        }
        r"\d+(?:\.\d+)?" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::NumberDec {
                        capture: false,
                        signed: false,
                    },
                }),
                Vec::new(),
            ));
        }
        r"(-?\d+(?:\.\d+)?)" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::NumberDec {
                        capture: true,
                        signed: true,
                    },
                }),
                vec![None],
            ));
        }
        r"-?\d+(?:\.\d+)?" => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::NumberDec {
                        capture: false,
                        signed: true,
                    },
                }),
                Vec::new(),
            ));
        }
        r#"("(?:\\.|[^"\\])*")"# => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::QuotedString { capture: true },
                }),
                vec![None],
            ));
        }
        r#""(?:\\.|[^"\\])*""# => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::QuotedString { capture: false },
                }),
                Vec::new(),
            ));
        }
        r#"(?:([^"\\]+)|\\(["\\\/bfnrt]))"# => {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::JsonStrChunk,
                }),
                vec![None, None],
            ));
        }
        _ => {}
    }

    // `\G(?:\s*)lit(?:\s*|\b)`
    if let Some(lit_part) = rest.strip_suffix(r"\s*") {
        if !lit_part.is_empty() {
            if let Some(lit) = unescape_literal_bytes(lit_part) {
                return Some((
                    RegexBackend::AnchoredToken(AnchoredTokenSpec {
                        skip_ws,
                        kind: AnchoredTokenKind::Literal {
                            lit,
                            capture: false,
                            trailing_ws: true,
                            trailing_wb: false,
                        },
                    }),
                    Vec::new(),
                ));
            }
        }
    }
    if let Some(lit_part) = rest.strip_suffix(r"\b") {
        if !lit_part.is_empty() {
            if let Some(lit) = unescape_literal_bytes(lit_part) {
                if lit.last().map(|&b| b.is_ascii_alphanumeric() || b == b'_').unwrap_or(false) {
                    return Some((
                        RegexBackend::AnchoredToken(AnchoredTokenSpec {
                            skip_ws,
                            kind: AnchoredTokenKind::Literal {
                                lit,
                                capture: false,
                                trailing_ws: false,
                                trailing_wb: true,
                            },
                        }),
                        Vec::new(),
                    ));
                }
            }
        }
    }
    if let Some(lit) = unescape_literal_bytes(rest) {
        return Some((
            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                skip_ws,
                kind: AnchoredTokenKind::Literal {
                    lit,
                    capture: false,
                    trailing_ws: false,
                    trailing_wb: false,
                },
            }),
            Vec::new(),
        ));
    }

    // `\G(?:\s*)(...)` single capture: literal, class, or literal alternation
    if rest.starts_with('(') && rest.ends_with(')') {
        let inner = &rest[1..rest.len() - 1];
        if !inner.starts_with('?') && !inner.contains('(') {
            if let Some(lit) = unescape_literal_bytes(inner) {
                return Some((
                    RegexBackend::AnchoredToken(AnchoredTokenSpec {
                        skip_ws,
                        kind: AnchoredTokenKind::Literal {
                            lit,
                            capture: true,
                            trailing_ws: false,
                            trailing_wb: false,
                        },
                    }),
                    vec![None],
                ));
            }
            if inner.contains('|') {
                if let Some(alts) = parse_literal_alts(inner) {
                    return Some((
                        RegexBackend::AnchoredToken(AnchoredTokenSpec {
                            skip_ws,
                            kind: AnchoredTokenKind::LiteralAlt {
                                alts,
                                capture: true,
                            },
                        }),
                        vec![None],
                    ));
                }
            }
            let (cls_slice, plus) = if let Some(s) = inner.strip_suffix('+') {
                (s, true)
            } else {
                (inner, false)
            };
            if let Some((class, shorthand, neg_bracket)) = build_ascii_class_meta(cls_slice.as_bytes()) {
                return Some((
                    RegexBackend::AnchoredToken(AnchoredTokenSpec {
                        skip_ws,
                        kind: AnchoredTokenKind::SingleClass {
                            class,
                            plus,
                            capture: true,
                            shorthand,
                            neg_bracket,
                        },
                    }),
                    vec![None],
                ));
            }
        }
    }

    // `\G\s*(?:...)` non-capturing literal alt or `\G\s*<class>+?`
    if let Some(inner) = rest.strip_prefix("(?:").and_then(|s| s.strip_suffix(')')) {
        if let Some(alts) = parse_literal_alts(inner) {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::LiteralAlt {
                        alts,
                        capture: false,
                    },
                }),
                Vec::new(),
            ));
        }
    }
    if skip_ws {
        let (cls_slice, plus) = if let Some(s) = rest.strip_suffix('+') {
            (s, true)
        } else {
            (rest, false)
        };
        if let Some((class, shorthand, neg_bracket)) = build_ascii_class_meta(cls_slice.as_bytes()) {
            return Some((
                RegexBackend::AnchoredToken(AnchoredTokenSpec {
                    skip_ws,
                    kind: AnchoredTokenKind::SingleClass {
                        class,
                        plus,
                        capture: false,
                        shorthand,
                        neg_bracket,
                    },
                }),
                Vec::new(),
            ));
        }
    }
    if !skip_ws {
        if let Some(lit) = unescape_literal_bytes(rest) {
            if !lit.is_empty() {
                return Some((
                    RegexBackend::AnchoredToken(AnchoredTokenSpec {
                        skip_ws: false,
                        kind: AnchoredTokenKind::LiteralAlt {
                            alts: vec![lit],
                            capture: false,
                        },
                    }),
                    Vec::new(),
                ));
            }
        }
    }

    // Check `\G(?:\s*)(<c1>+)(<c2>+)` (e.g. `\G([a-z]+)(\d+)`)
    let bytes = rest.as_bytes();
    if bytes.first() == Some(&b'(') && bytes.last() == Some(&b')') {
        if let Some(close1) = bytes[1..].iter().position(|&b| b == b')').map(|p| p + 1) {
            if bytes.get(close1 + 1) == Some(&b'(') {
                let g1 = &bytes[1..close1];
                let g2 = &bytes[close1 + 2..bytes.len() - 1];
                if !g2.contains(&b')')
                    && g1.len() >= 3
                    && g2.len() >= 3
                    && g1[0] != b'?'
                    && g2[0] != b'?'
                    && g1.ends_with(b"+")
                    && g2.ends_with(b"+")
                {
                    if let (Some((c1, sh1, false)), Some((c2, sh2, false))) = (
                        build_ascii_class_meta(&g1[..g1.len() - 1]),
                        build_ascii_class_meta(&g2[..g2.len() - 1]),
                    ) {
                        return Some((
                            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                                skip_ws,
                                kind: AnchoredTokenKind::TwoClass {
                                    class1: c1,
                                    class2: c2,
                                    sh1,
                                    sh2,
                                },
                            }),
                            vec![None, None],
                        ));
                    }
                }
            }
        }
    }

    if let Some(res) = try_compile_multi_branch_lexer(pattern, skip_ws, rest, flags) {
        return Some(res);
    }
    None
}

fn split_top_level_alts(s: &[u8]) -> Option<Vec<&[u8]>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    while i < s.len() {
        let b = s[i];
        if b == b'\\' {
            if i + 1 >= s.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if in_bracket {
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_bracket = true;
                bracket_start = i + 1;
                if i + 1 < s.len() && s[i + 1] == b'^' {
                    bracket_start = i + 2;
                }
            }
            b'(' => paren += 1,
            b')' => paren = paren.checked_sub(1)?,
            b'|' if paren == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if in_bracket || paren != 0 {
        return None;
    }
    parts.push(&s[start..]);
    Some(parts)
}

fn find_matching_paren(s: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    let mut depth = 1usize;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    while i < s.len() {
        let b = s[i];
        if b == b'\\' {
            if i + 1 >= s.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if in_bracket {
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                in_bracket = true;
                bracket_start = i + 1;
                if i + 1 < s.len() && s[i + 1] == b'^' {
                    bracket_start = i + 2;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn parse_lexer_atoms(s: &[u8], consumed_prior: bool) -> Option<(Vec<LexerAtom>, bool)> {
    let mut atoms: Vec<LexerAtom> = Vec::new();
    let mut lit_buf: Vec<u8> = Vec::new();
    let mut consumed = consumed_prior;
    let mut i = 0usize;

    let flush_lit = |atoms: &mut Vec<LexerAtom>, lit_buf: &mut Vec<u8>| {
        if !lit_buf.is_empty() {
            atoms.push(LexerAtom::Lit(lit_buf.clone().into_boxed_slice()));
            lit_buf.clear();
        }
    };

    while i < s.len() {
        let b = s[i];
        if matches!(b, b'.' | b'^' | b'$' | b'?' | b'*' | b'+' | b'{' | b'}' | b')' | b'|') {
            return None;
        }
        if b == b'(' {
            // Only non-capturing `(?:...)` allowed inside an atom sequence
            if i + 2 >= s.len() || s[i + 1] != b'?' || s[i + 2] != b':' {
                return None;
            }
            let close = find_matching_paren(s, i)?;
            // Disallow quantifiers on groups
            if matches!(s.get(close + 1), Some(b'*' | b'+' | b'?' | b'{')) {
                return None;
            }
            let inner = &s[i + 3..close];
            let alts = split_top_level_alts(inner)?;
            flush_lit(&mut atoms, &mut lit_buf);
            let mut parsed_alts = Vec::with_capacity(alts.len());
            let mut all_consume = true;
            for alt in alts {
                if alt.is_empty() {
                    return None;
                }
                let (sub_atoms, sub_c) = parse_lexer_atoms(alt, consumed)?;
                if !sub_c {
                    all_consume = false;
                }
                parsed_alts.push(sub_atoms);
            }
            if all_consume {
                consumed = true;
            }
            atoms.push(LexerAtom::Alt(parsed_alts));
            i = close + 1;
            continue;
        }
        if b == b'[' {
            let mut j = i + 1;
            if j < s.len() && s[j] == b'^' {
                j += 1;
            }
            if j < s.len() && s[j] == b']' {
                j += 1;
            }
            while j < s.len() && s[j] != b']' {
                if s[j] == b'\\' {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j >= s.len() {
                return None;
            }
            let cls_slice = &s[i..=j];
            let (table, _, neg_bracket) = build_ascii_class_meta(cls_slice)?;
            if neg_bracket {
                return None;
            }
            let mut next_i = j + 1;
            let quant = match s.get(next_i) {
                Some(b'*') => {
                    next_i += 1;
                    LexerQuant::ZeroOrMore
                }
                Some(b'+') => {
                    next_i += 1;
                    consumed = true;
                    LexerQuant::OneOrMore
                }
                Some(b'?' | b'{') => return None,
                _ => {
                    consumed = true;
                    LexerQuant::One
                }
            };
            if matches!(s.get(next_i), Some(b'?' | b'+')) {
                return None;
            }
            flush_lit(&mut atoms, &mut lit_buf);
            atoms.push(LexerAtom::Class { table, quant });
            i = next_i;
            continue;
        }
        if b == b'\\' {
            if i + 1 >= s.len() {
                return None;
            }
            let nb = s[i + 1];
            if nb == b'b' {
                if s.get(i + 2) == Some(&b'{') || !consumed {
                    return None;
                }
                flush_lit(&mut atoms, &mut lit_buf);
                atoms.push(LexerAtom::WordBoundary);
                i += 2;
                continue;
            }
            if matches!(nb, b'w' | b'd' | b's' | b'W' | b'D' | b'S') {
                let (table, _, neg_bracket) = build_ascii_class_meta(&s[i..i + 2])?;
                if neg_bracket {
                    return None;
                }
                let mut next_i = i + 2;
                let quant = match s.get(next_i) {
                    Some(b'*') => {
                        next_i += 1;
                        LexerQuant::ZeroOrMore
                    }
                    Some(b'+') => {
                        next_i += 1;
                        consumed = true;
                        LexerQuant::OneOrMore
                    }
                    Some(b'?' | b'{') => return None,
                    _ => {
                        consumed = true;
                        LexerQuant::One
                    }
                };
                if matches!(s.get(next_i), Some(b'?' | b'+')) {
                    return None;
                }
                flush_lit(&mut atoms, &mut lit_buf);
                atoms.push(LexerAtom::Class { table, quant });
                i = next_i;
                continue;
            }
            // Escaped literal punctuation/control char
            let lit_byte = match nb {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'f' => b'\x0c',
                b'$' | b'+' | b'-' | b'*' | b'/' | b'.' | b'(' | b')' | b'[' | b']' | b'{'
                | b'}' | b'|' | b'?' | b'^' | b'\\' | b'!' | b'@' | b'#' | b'%' | b'&'
                | b'=' | b'<' | b'>' | b':' | b';' | b',' | b'~' | b'\'' | b'"' => nb,
                _ => return None,
            };
            if matches!(s.get(i + 2), Some(b'*' | b'+' | b'?' | b'{')) {
                return None;
            }
            lit_buf.push(lit_byte);
            consumed = true;
            i += 2;
            continue;
        }
        // Plain ASCII literal byte
        if b >= 0x80 || matches!(s.get(i + 1), Some(b'*' | b'+' | b'?' | b'{')) {
            return None;
        }
        lit_buf.push(b);
        consumed = true;
        i += 1;
    }
    flush_lit(&mut atoms, &mut lit_buf);

    // Soundness check: greedy ZeroOrMore/OneOrMore requires no subsequent overlapping atoms
    // (only allowed as final atom or immediately before WordBoundary).
    for idx in 0..atoms.len() {
        if let LexerAtom::Class { quant: LexerQuant::ZeroOrMore | LexerQuant::OneOrMore, .. } = &atoms[idx] {
            if idx + 1 < atoms.len() {
                if !(idx + 2 == atoms.len() && matches!(atoms[idx + 1], LexerAtom::WordBoundary)) {
                    return None;
                }
            }
        }
    }
    Some((atoms, consumed))
}

fn atoms_first_bytes(atoms: &[LexerAtom], out: &mut [bool; 256]) -> bool {
    for atom in atoms {
        match atom {
            LexerAtom::Lit(b) => {
                if let Some(&b0) = b.first() {
                    out[b0 as usize] = true;
                    return false; // non-nullable
                }
            }
            LexerAtom::Class { table, quant } => {
                for i in 0..128 {
                    if table[i] {
                        out[i] = true;
                    }
                }
                if !matches!(quant, LexerQuant::ZeroOrMore) {
                    return false; // non-nullable
                }
            }
            LexerAtom::WordBoundary => {}
            LexerAtom::Alt(alts) => {
                let mut any_null = false;
                for alt in alts {
                    if atoms_first_bytes(alt, out) {
                        any_null = true;
                    }
                }
                if !any_null {
                    return false;
                }
            }
        }
    }
    true // nullable
}

#[cold]
#[inline(never)]
fn parse_lexer_branch(branch: &[u8], cap_counter: &mut usize) -> Option<LexerBranch> {
    if branch.is_empty() {
        return None;
    }
    // Locate at most one top-level capturing `(...)` group in this branch.
    let mut cap_open: Option<usize> = None;
    let mut cap_close: Option<usize> = None;
    let mut i = 0usize;
    let mut in_bracket = false;
    let mut bracket_start = 0usize;
    while i < branch.len() {
        let b = branch[i];
        if b == b'\\' {
            if i + 1 >= branch.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if in_bracket {
            if b == b']' && i > bracket_start {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_bracket = true;
            bracket_start = i + 1;
            if i + 1 < branch.len() && branch[i + 1] == b'^' {
                bracket_start = i + 2;
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            let is_noncap = i + 2 < branch.len() && branch[i + 1] == b'?' && branch[i + 2] == b':';
            if !is_noncap {
                if branch.get(i + 1) == Some(&b'?') || cap_open.is_some() {
                    return None;
                }
                let close = find_matching_paren(branch, i)?;
                if matches!(branch.get(close + 1), Some(b'*' | b'+' | b'?' | b'{')) {
                    return None;
                }
                cap_open = Some(i);
                cap_close = Some(close);
                i = close + 1;
                continue;
            } else {
                let close = find_matching_paren(branch, i)?;
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }

    if let (Some(co), Some(cc)) = (cap_open, cap_close) {
        let (prefix, c1) = parse_lexer_atoms(&branch[..co], false)?;
        let cap_inner = &branch[co + 1..cc];
        let body_alts = split_top_level_alts(cap_inner)?;
        let (body, c2) = if body_alts.len() == 1 {
            parse_lexer_atoms(body_alts[0], c1)?
        } else {
            let mut parsed = Vec::with_capacity(body_alts.len());
            let mut all_c = true;
            for a in body_alts {
                if a.is_empty() {
                    return None;
                }
                let (sa, sc) = parse_lexer_atoms(a, c1)?;
                if !sc {
                    all_c = false;
                }
                parsed.push(sa);
            }
            (vec![LexerAtom::Alt(parsed)], c1 || all_c)
        };
        let (suffix, c3) = parse_lexer_atoms(&branch[cc + 1..], c2)?;
        if !c3 {
            return None;
        }
        // Check greedy-followed-by-non-wb across prefix/body/suffix boundaries
        if !body.is_empty() {
            if let Some(LexerAtom::Class { quant: LexerQuant::ZeroOrMore | LexerQuant::OneOrMore, .. }) = prefix.last() {
                return None;
            }
        }
        if !suffix.is_empty() {
            if let Some(LexerAtom::Class { quant: LexerQuant::ZeroOrMore | LexerQuant::OneOrMore, .. }) = body.last() {
                if !(suffix.len() == 1 && matches!(suffix[0], LexerAtom::WordBoundary)) {
                    return None;
                }
            }
        }
        let ci = *cap_counter;
        *cap_counter += 1;
        Some(LexerBranch {
            prefix,
            body,
            suffix,
            cap_idx: Some(ci),
        })
    } else {
        let (body, c) = parse_lexer_atoms(branch, false)?;
        if !c {
            return None;
        }
        Some(LexerBranch {
            prefix: Vec::new(),
            body,
            suffix: Vec::new(),
            cap_idx: None,
        })
    }
}

#[cold]
#[inline(never)]
fn try_compile_multi_branch_lexer(
    pattern: &str,
    skip_ws: bool,
    rest: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.extended || flags.case_insensitive || flags.multiline || flags.singleline || !pattern.is_ascii() {
        return None;
    }
    let rb = rest.as_bytes();
    if !rb.starts_with(b"(?:") || !rb.ends_with(b")") {
        return None;
    }
    if find_matching_paren(rb, 0)? != rb.len() - 1 {
        return None;
    }
    let inner = &rb[3..rb.len() - 1];
    let raw_branches = split_top_level_alts(inner)?;
    if raw_branches.len() < 2 || raw_branches.len() > 32 {
        return None;
    }
    let mut branches = Vec::with_capacity(raw_branches.len());
    let mut num_caps = 0usize;
    let mut dispatch = Box::new([0u32; 256]);
    for (bidx, raw) in raw_branches.iter().enumerate() {
        let br = parse_lexer_branch(raw, &mut num_caps)?;
        let mut fb = [false; 256];
        let mut nullable = atoms_first_bytes(&br.prefix, &mut fb);
        if nullable {
            nullable = atoms_first_bytes(&br.body, &mut fb);
        }
        if nullable {
            nullable = atoms_first_bytes(&br.suffix, &mut fb);
        }
        if nullable {
            return None;
        }
        let bit = 1u32 << bidx;
        for b in 0..128 {
            if fb[b] {
                dispatch[b] |= bit;
            }
        }
        branches.push(br);
    }
    let (norm, _, _, _, _) = normalize_perl_regex(pattern, flags);
    Some((
        RegexBackend::AnchoredToken(AnchoredTokenSpec {
            skip_ws,
            kind: AnchoredTokenKind::MultiBranchLexer {
                branches,
                num_caps,
                dispatch,
                fallback_pat: norm.into_boxed_str(),
                fallback: std::cell::RefCell::new(None),
            },
        }),
        vec![None; num_caps],
    ))
}

#[inline]
fn match_lexer_atoms(hay: &[u8], mut pos: usize, atoms: &[LexerAtom]) -> Result<Option<usize>, ()> {
    for atom in atoms {
        match atom {
            LexerAtom::Lit(lit) => {
                if !hay[pos..].starts_with(lit) {
                    return Ok(None);
                }
                pos += lit.len();
            }
            LexerAtom::Class { table, quant } => match quant {
                LexerQuant::One => {
                    if pos >= hay.len() {
                        return Ok(None);
                    }
                    let b = hay[pos];
                    if b >= 0x80 {
                        return Err(());
                    }
                    if !table[b as usize] {
                        return Ok(None);
                    }
                    pos += 1;
                }
                LexerQuant::OneOrMore => {
                    if pos >= hay.len() {
                        return Ok(None);
                    }
                    let b0 = hay[pos];
                    if b0 >= 0x80 {
                        return Err(());
                    }
                    if !table[b0 as usize] {
                        return Ok(None);
                    }
                    pos += 1;
                    while pos < hay.len() {
                        let b = hay[pos];
                        if b >= 0x80 {
                            return Err(());
                        }
                        if table[b as usize] {
                            pos += 1;
                        } else {
                            break;
                        }
                    }
                }
                LexerQuant::ZeroOrMore => {
                    while pos < hay.len() {
                        let b = hay[pos];
                        if b >= 0x80 {
                            return Err(());
                        }
                        if table[b as usize] {
                            pos += 1;
                        } else {
                            break;
                        }
                    }
                }
            },
            LexerAtom::WordBoundary => {
                if pos == 0 {
                    return Ok(None);
                }
                let prev = hay[pos - 1];
                if prev >= 0x80 {
                    return Err(());
                }
                let prev_w = prev.is_ascii_alphanumeric() || prev == b'_';
                let next_w = if pos < hay.len() {
                    let nb = hay[pos];
                    if nb >= 0x80 {
                        return Err(());
                    }
                    nb.is_ascii_alphanumeric() || nb == b'_'
                } else {
                    false
                };
                if prev_w == next_w {
                    return Ok(None);
                }
            }
            LexerAtom::Alt(alts) => {
                let mut matched = None;
                for alt in alts {
                    if let Some(end) = match_lexer_atoms(hay, pos, alt)? {
                        matched = Some(end);
                        break;
                    }
                }
                let Some(end) = matched else {
                    return Ok(None);
                };
                pos = end;
            }
        }
    }
    Ok(Some(pos))
}

#[inline]
pub fn match_multi_branch_lexer(
    hay: &[u8],
    pos: usize,
    branches: &[LexerBranch],
    dispatch: &[u32; 256],
) -> Result<Option<(usize, Option<(usize, usize, usize)>)>, ()> {
    if pos >= hay.len() {
        return Ok(None);
    }
    let b0 = hay[pos];
    if b0 >= 0x80 {
        return Err(());
    }
    let mut bits = dispatch[b0 as usize];
    while bits != 0 {
        let idx = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        let br = &branches[idx];
        let Some(cap_start) = match_lexer_atoms(hay, pos, &br.prefix)? else {
            continue;
        };
        let Some(cap_end) = match_lexer_atoms(hay, cap_start, &br.body)? else {
            continue;
        };
        let Some(end) = match_lexer_atoms(hay, cap_end, &br.suffix)? else {
            continue;
        };
        return Ok(Some((
            end,
            br.cap_idx.map(|ci| (ci, cap_start, cap_end)),
        )));
    }
    Ok(None)
}

#[cold]
#[inline(never)]
fn extract_single_class(pattern: &str, flags: RegexFlags) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.multiline
        || flags.singleline
        || flags.extended
        || flags.is_ascii_aa()
        || !pattern.is_ascii()
    {
        return None;
    }
    let bytes = pattern.as_bytes();
    let (anchor_g, after_g) = if let Some(r) = bytes.strip_prefix(br"\G") {
        (true, r)
    } else {
        (false, bytes)
    };
    let (anchor_start, after_start) = if !anchor_g {
        if let Some(r) = after_g.strip_prefix(b"^") {
            (true, r)
        } else {
            (false, after_g)
        }
    } else {
        (false, after_g)
    };
    let (anchor_end, rest) = if !anchor_g {
        if let Some(r) = after_start.strip_suffix(b"$") {
            let mut bs = 0usize;
            for &b in r.iter().rev() {
                if b == b'\\' {
                    bs += 1;
                } else {
                    break;
                }
            }
            if bs % 2 == 0 {
                (true, r)
            } else {
                (false, after_start)
            }
        } else {
            (false, after_start)
        }
    } else {
        (false, after_start)
    };

    let apply_ci = |cls: &mut [bool; 256], neg: bool| -> bool {
        if !flags.case_insensitive {
            return true;
        }
        if neg {
            return false;
        }
        for b in b'a'..=b'z' {
            let u = b.to_ascii_uppercase();
            if cls[b as usize] || cls[u as usize] {
                cls[b as usize] = true;
                cls[u as usize] = true;
            }
        }
        true
    };

    if !anchor_start
        && !anchor_end
        && rest.len() >= 4
        && rest[0] == b'('
        && rest[rest.len() - 1] == b')'
    {
        let inner = &rest[1..rest.len() - 1];
        let is_bracket = inner.starts_with(b"[") && (inner.ends_with(b"]") || inner.ends_with(b"]+"));
        if inner.first() != Some(&b'?') && (is_bracket || (!inner.contains(&b'(') && !inner.contains(&b'|'))) {
            let (cls_slice, plus) = if let Some(s) = inner.strip_suffix(b"+") {
                (s, true)
            } else {
                (inner, false)
            };
            if let Some((class, shorthand, neg_bracket)) = build_ascii_class_meta(cls_slice) {
                if !flags.case_insensitive {
                    return Some((
                        RegexBackend::SingleClassCapture {
                            class,
                            plus,
                            anchor_g,
                            shorthand,
                            neg_bracket,
                        },
                        vec![None],
                    ));
                }
            }
        }
    }

    // Check `^<class>+<suffix>$` (e.g. `^(?:a|b)+c$`)
    if anchor_start && anchor_end && !flags.case_insensitive {
        if let Some(plus_pos) = rest.iter().rposition(|&b| b == b'+') {
            if plus_pos + 1 < rest.len() {
                let cls_slice = &rest[..plus_pos];
                let suffix_str = std::str::from_utf8(&rest[plus_pos + 1..]).ok()?;
                if let (Some((class, shorthand, neg_bracket)), Some(suffix)) = (
                    build_ascii_class_meta(cls_slice),
                    unescape_literal_bytes(suffix_str),
                ) {
                    if !suffix.is_empty() && !class[suffix[0] as usize] {
                        return Some((
                            RegexBackend::SingleClass {
                                class,
                                plus: true,
                                anchor_start: true,
                                anchor_end: true,
                                anchor_g: false,
                                suffix,
                                shorthand,
                                neg_bracket,
                                ci: false,
                                fallback: std::cell::RefCell::new(None),
                            },
                            Vec::new(),
                        ));
                    }
                }
            }
        }
    }

    let (cls_slice, plus) = if let Some(s) = rest.strip_suffix(b"+") {
        (s, true)
    } else {
        (rest, false)
    };
    let (mut class, shorthand, neg_bracket) = build_ascii_class_meta(cls_slice)?;
    if flags.case_insensitive && shorthand.is_some() {
        return None;
    }
    if !apply_ci(&mut class, neg_bracket) {
        return None;
    }
    Some((
        RegexBackend::SingleClass {
            class,
            plus,
            anchor_start,
            anchor_end,
            anchor_g,
            suffix: Box::new([]),
            shorthand,
            neg_bracket,
            ci: flags.case_insensitive,
            fallback: std::cell::RefCell::new(None),
        },
        Vec::new(),
    ))
}

fn extract_literal_needle(pattern: &str, flags: RegexFlags) -> Option<Box<[u8]>> {
    if flags.case_insensitive || flags.multiline || flags.singleline || flags.extended {
        return None;
    }
    unescape_literal_bytes(pattern)
}

fn build_ascii_fast_re(unicode_norm: &str) -> Option<regex::Regex> {
    let ascii_cow: std::borrow::Cow<'_, str> = if unicode_norm.contains(r"\u{200C}") {
        std::borrow::Cow::Owned(unicode_norm.replace(r"[\w\u{200C}\u{200D}]", r"\w"))
    } else {
        std::borrow::Cow::Borrowed(unicode_norm)
    };
    if let Ok(r) = regex::RegexBuilder::new(&ascii_cow)
        .unicode(false)
        .dfa_size_limit(8 * 1024)
        .size_limit(64 * 1024)
        .build()
    {
        return Some(r);
    }
    if let Ok(r) = regex::RegexBuilder::new(&ascii_cow)
        .unicode(false)
        .dfa_size_limit(32 * 1024)
        .size_limit(256 * 1024)
        .build()
    {
        return Some(r);
    }
    regex::RegexBuilder::new(unicode_norm)
        .dfa_size_limit(32 * 1024)
        .size_limit(256 * 1024)
        .build()
        .ok()
}

/// Returns `(kind, literal)` where `kind`: 0 = suffix (`lit$`), 1 = prefix (`^lit`), 2 = exact (`^lit$`).
fn extract_anchored_literal(pattern: &str, flags: RegexFlags) -> Option<(u8, Box<[u8]>)> {
    if flags.case_insensitive || flags.multiline || flags.extended {
        return None;
    }
    // Strip standard Perl `qr//` wrapper `(?^:...)` / `(?^s:...)` / `(?^u:...)` / `(?^su:...)`
    let pattern = if let Some(rest) = pattern.strip_prefix("(?^") {
        if let Some(colon) = rest.find(':') {
            let fl = &rest[..colon];
            if rest.ends_with(')') && fl.chars().all(|c| matches!(c, 's' | 'u' | 'd' | 'a')) {
                &rest[colon + 1..rest.len() - 1]
            } else {
                pattern
            }
        } else {
            pattern
        }
    } else {
        pattern
    };
    if pattern.len() < 2 {
        return None;
    }
    let has_unescaped_dollar = |s: &str| -> bool {
        if let Some(before) = s.strip_suffix('$') {
            let mut bs = 0usize;
            for &b in before.as_bytes().iter().rev() {
                if b == b'\\' {
                    bs += 1;
                } else {
                    break;
                }
            }
            bs % 2 == 0
        } else {
            false
        }
    };
    if let Some(rest) = pattern.strip_prefix(r"\G") {
        if let Some(lit) = unescape_literal_bytes(rest) {
            return Some((3, lit));
        }
    }
    if let Some(rest) = pattern.strip_prefix('^') {
        if has_unescaped_dollar(rest) {
            let inner = &rest[..rest.len() - 1];
            if let Some(lit) = unescape_literal_bytes(inner) {
                return Some((2, lit));
            }
        }
        if let Some(lit) = unescape_literal_bytes(rest) {
            return Some((1, lit));
        }
    }
    if has_unescaped_dollar(pattern) {
        let body = &pattern[..pattern.len() - 1];
        if let Some(lit) = unescape_literal_bytes(body) {
            return Some((0, lit));
        }
    }
    None
}

#[derive(Clone)]
pub struct LitClassSeg {
    lit: Box<[u8]>,
    class: Box<[bool; 256]>,
    shorthand: Option<u8>,
    neg_bracket: bool,
    capture: bool,
}

#[inline(always)]
fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline(always)]
fn match_class_at(
    text: &str,
    hay: &[u8],
    pos: usize,
    class: &[bool; 256],
    shorthand: Option<u8>,
    neg_bracket: bool,
) -> Option<usize> {
    if pos >= hay.len() {
        return None;
    }
    let b = hay[pos];
    if b < 0x80 {
        if class[b as usize] {
            Some(pos + 1)
        } else {
            None
        }
    } else if shorthand.is_none() && !neg_bracket {
        None
    } else {
        let ch = text[pos..].chars().next()?;
        let ok = if let Some(sh) = shorthand {
            match_shorthand_char(ch, sh)
        } else {
            true
        };
        if ok {
            Some(pos + ch.len_utf8())
        } else {
            None
        }
    }
}

#[inline(always)]
fn scan_class_plus(
    text: &str,
    hay: &[u8],
    start: usize,
    class: &[bool; 256],
    shorthand: Option<u8>,
    neg_bracket: bool,
) -> Option<usize> {
    let mut cur = match_class_at(text, hay, start, class, shorthand, neg_bracket)?;
    while cur < hay.len() {
        let b = hay[cur];
        if b < 0x80 {
            if class[b as usize] {
                cur += 1;
            } else {
                break;
            }
        } else if shorthand.is_none() && !neg_bracket {
            break;
        } else if let Some(next) = match_class_at(text, hay, cur, class, shorthand, neg_bracket) {
            cur = next;
        } else {
            break;
        }
    }
    Some(cur)
}

#[inline]
fn rfind_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    if needle.len() == 1 {
        return memchr::memrchr(needle[0], hay);
    }
    let first = needle[0];
    let mut end = hay.len() - needle.len() + 1;
    while let Some(pos) = memchr::memrchr(first, &hay[..end]) {
        if &hay[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        end = pos;
    }
    None
}

#[cold]
#[inline(never)]
fn extract_lit_class_seq(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let mut s = pattern;
    let anchor_start = if let Some(rest) = s.strip_prefix('^') {
        s = rest;
        true
    } else {
        false
    };
    let anchor_end = if let Some(before) = s.strip_suffix('$') {
        let backslashes = before.bytes().rev().take_while(|&b| b == b'\\').count();
        if backslashes % 2 == 0 {
            s = before;
            true
        } else {
            false
        }
    } else {
        false
    };
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut segments: Vec<LitClassSeg> = Vec::new();
    let mut num_caps = 0usize;
    let mut trailing = Vec::new();

    while i < bytes.len() {
        let mut lit = Vec::new();
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                let next = bytes[i + 1];
                if matches!(next, b'd' | b'D' | b'w' | b'W' | b's' | b'S') {
                    break;
                }
                match next {
                    b'n' => lit.push(b'\n'),
                    b'r' => lit.push(b'\r'),
                    b't' => lit.push(b'\t'),
                    b'f' => lit.push(b'\x0c'),
                    b'a' => lit.push(b'\x07'),
                    b'e' => lit.push(b'\x1b'),
                    b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']'
                    | b'{' | b'}' | b'|' | b'/' | b'-' | b':' | b';' | b',' | b'#' | b'\''
                    | b'"' | b' ' => lit.push(next),
                    _ => return None,
                }
                i += 2;
            } else if b == b'(' || b == b'[' {
                break;
            } else if is_regex_meta(b) {
                return None;
            } else {
                lit.push(b);
                i += 1;
            }
        }
        if i >= bytes.len() {
            trailing = lit;
            break;
        }
        let (class, shorthand, neg_bracket, capture) = if bytes[i] == b'(' {
            let close = bytes[i + 1..].iter().position(|&c| c == b')')? + i + 1;
            let group = &bytes[i + 1..close];
            if group.len() < 2 || group[0] == b'?' || group[group.len() - 1] != b'+' {
                return None;
            }
            let inner = &group[..group.len() - 1];
            if inner.contains(&b'(') || inner.contains(&b'|') {
                return None;
            }
            let (cls, sh, neg) = build_ascii_class_meta(inner)?;
            i = close + 1;
            num_caps += 1;
            (cls, sh, neg, true)
        } else if bytes[i] == b'[' {
            let mut j = i + 1;
            if bytes.get(j) == Some(&b'^') {
                j += 1;
            }
            if bytes.get(j) == Some(&b']') {
                j += 1;
            }
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b']' {
                    break;
                }
                j += 1;
            }
            if j >= bytes.len() || bytes.get(j + 1) != Some(&b'+') {
                return None;
            }
            let (cls, sh, neg) = build_ascii_class_meta(&bytes[i..=j])?;
            i = j + 2;
            (cls, sh, neg, false)
        } else {
            if bytes.get(i + 2) != Some(&b'+') {
                return None;
            }
            let (cls, sh, neg) = build_ascii_class_meta(&bytes[i..i + 2])?;
            i += 3;
            (cls, sh, neg, false)
        };
        segments.push(LitClassSeg {
            lit: lit.into_boxed_slice(),
            class,
            shorthand,
            neg_bracket,
            capture,
        });
    }

    if segments.is_empty() || (!anchor_start && segments[0].lit.is_empty()) {
        return None;
    }
    for k in 0..segments.len() {
        let next_lit = if k + 1 < segments.len() {
            &*segments[k + 1].lit
        } else {
            &trailing
        };
        if next_lit.is_empty() {
            if k + 1 < segments.len() {
                return None;
            }
        } else if segments[k].class[next_lit[0] as usize] {
            return None;
        }
    }
    let finder = if !anchor_start {
        Some(memchr::memmem::Finder::new(&segments[0].lit).into_owned())
    } else {
        None
    };
    Some((
        RegexBackend::LitClassSeq {
            anchor_start,
            anchor_end,
            segments,
            trailing: trailing.into_boxed_slice(),
            finder,
            num_caps,
        },
        vec![None; num_caps],
    ))
}

fn extract_dot_star_lit(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive || flags.extended || !pattern.is_ascii() {
        return None;
    }
    let mut s = pattern;
    let anchor_start = if let Some(rest) = s.strip_prefix('^') {
        if flags.multiline {
            return None;
        }
        s = rest;
        true
    } else {
        false
    };
    let (lazy, lit_str) = if let Some(rest) = s.strip_prefix(".*?") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(".*") {
        (false, rest)
    } else {
        return None;
    };
    let lit = unescape_literal_bytes(lit_str)?;
    if lit.is_empty() || (!flags.singleline && lit.contains(&b'\n')) {
        return None;
    }
    let finder = memchr::memmem::Finder::new(&lit).into_owned();
    Some(RegexBackend::DotStarLit {
        lit,
        finder,
        anchor_start,
        lazy,
        dotall: flags.singleline,
    })
}

fn extract_trim_ends(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let (b1, b2) = pattern.split_once('|')?;
    if b2.contains('|') {
        return None;
    }
    let c1_str = b1.strip_prefix('^')?.strip_suffix('+')?;
    let c2_str = b2.strip_suffix("+$")?;
    if c1_str.is_empty()
        || c2_str.is_empty()
        || c1_str.contains('(')
        || c2_str.contains('(')
    {
        return None;
    }
    let (class1, sh1, neg1) = build_ascii_class_meta(c1_str.as_bytes())?;
    let (class2, sh2, neg2) = build_ascii_class_meta(c2_str.as_bytes())?;
    Some(RegexBackend::TrimEnds {
        class1,
        sh1,
        neg1,
        class2,
        sh2,
        neg2,
    })
}

fn extract_word_alt_class(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
    {
        return None;
    }
    let mut s = pattern;
    let leading_wb = if let Some(rest) = s.strip_prefix(r"\b") {
        s = rest;
        true
    } else {
        false
    };
    let trailing_wb = if let Some(rest) = s.strip_suffix(r"\b") {
        s = rest;
        true
    } else {
        false
    };
    let rest = s.strip_prefix("(?:")?;
    let close = rest.find(')')?;
    let body = &rest[..close];
    let after = rest[close + 1..].strip_suffix('+')?;
    if body.is_empty()
        || body.contains('(')
        || body.contains('[')
        || after.is_empty()
        || after.contains('(')
    {
        return None;
    }
    let (class, shorthand, neg_bracket) = build_ascii_class_meta(after.as_bytes())?;
    let mut alts = Vec::new();
    for part in body.split('|') {
        let lit = unescape_literal_bytes(part)?;
        if lit.is_empty() {
            return None;
        }
        alts.push(lit);
        if alts.len() > 64 {
            return None;
        }
    }
    if alts.is_empty() {
        return None;
    }
    for i in 0..alts.len() {
        for j in 0..alts.len() {
            if i != j && alts[j].starts_with(&alts[i]) {
                return None;
            }
        }
    }
    alts.sort_by(|a, b| a[0].cmp(&b[0]).then_with(|| b.len().cmp(&a.len())));
    let mut fb_ranges = [(0u16, 0u16); 256];
    let mut first_bytes = [false; 256];
    let mut min_alt_len = usize::MAX;
    let mut all_alts_start_word = true;
    let mut idx = 0usize;
    while idx < alts.len() {
        let fb = alts[idx][0];
        first_bytes[fb as usize] = true;
        if !(fb.is_ascii_alphanumeric() || fb == b'_') {
            all_alts_start_word = false;
        }
        let start = idx;
        while idx < alts.len() && alts[idx][0] == fb {
            min_alt_len = min_alt_len.min(alts[idx].len());
            idx += 1;
        }
        fb_ranges[fb as usize] = (start as u16, idx as u16);
    }
    Some(RegexBackend::WordAltClass {
        alts,
        fb_ranges,
        first_bytes,
        min_alt_len,
        all_alts_start_word,
        leading_wb,
        trailing_wb,
        class,
        shorthand,
        neg_bracket,
    })
}

#[derive(Clone, Debug)]
pub struct MatchResult {
    pub full_span: (usize, usize),
    /// 1-indexed capture group spans (`captures[0]` is `$1`).
    pub captures: Vec<Option<(usize, usize)>>,
    pub named: Vec<(String, Option<String>)>,
}

/// Detect and strip Perl 5 inline `/p` modifier (`(?p)` or `(?p:...)` or `(?ip:...)`)
/// while preserving any surrounding inline flags.
#[cold]
#[inline(never)]
fn strip_inline_preserve_flag(pattern: &str) -> (std::borrow::Cow<'_, str>, bool) {
    if !pattern.contains("(?") || !pattern.contains('p') {
        return (std::borrow::Cow::Borrowed(pattern), false);
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut found_p = false;
    let mut out = String::with_capacity(len);
    let mut last_copied = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(len);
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
        if b == b'(' && i + 1 < len && bytes[i + 1] == b'?' {
            let mut j = i + 2;
            let mut in_off = false;
            let mut saw_p = false;
            let mut valid = true;
            let mut kept_flags = Vec::new();
            while j < len {
                let c = bytes[j];
                if c == b'-' && !in_off {
                    in_off = true;
                    kept_flags.push(c);
                    j += 1;
                } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'u' | b'd' | b'l' | b'n' | b'p' | b'^') {
                    if c == b'p' {
                        if !in_off {
                            saw_p = true;
                        }
                    } else {
                        kept_flags.push(c);
                    }
                    j += 1;
                } else if c == b':' || c == b')' {
                    break;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && saw_p && j < len && (bytes[j] == b':' || bytes[j] == b')') {
                found_p = true;
                out.push_str(&pattern[last_copied..i]);
                // Trim trailing '-' if no negated flags follow
                while kept_flags.last() == Some(&b'-') {
                    kept_flags.pop();
                }
                if bytes[j] == b':' {
                    out.push_str("(?");
                    for &f in &kept_flags {
                        out.push(f as char);
                    }
                    out.push(':');
                } else if !kept_flags.is_empty() {
                    out.push_str("(?");
                    for &f in &kept_flags {
                        out.push(f as char);
                    }
                    out.push(')');
                }
                i = j + 1;
                last_copied = i;
                continue;
            }
        }
        i += 1;
    }
    if !found_p {
        return (std::borrow::Cow::Borrowed(pattern), false);
    }
    out.push_str(&pattern[last_copied..]);
    (std::borrow::Cow::Owned(out), true)
}

impl CompiledRegex {
    /// Compile a static (compile-time literal) regex, permitting `(?{ ... })` code blocks
    /// only when the entire pattern is a pure single balanced `(?{ ... })` wrapper.
    #[cold]
    #[inline(never)]
    pub fn compile_static(pattern: &str, flags: RegexFlags) -> Result<Self, String> {
        if let Some(code) = crate::parser::extract_pure_code_eval(pattern) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::CodeEval {
                    code: code.to_owned(),
                },
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }
        if pattern.contains("(?{") {
            let mut stripped = String::with_capacity(pattern.len());
            let bytes = pattern.as_bytes();
            let mut i = 0;
            let mut changed = false;
            while i < bytes.len() {
                if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"(?{" {
                    let mut j = i + 3;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j + 2 <= bytes.len() && &bytes[j..j + 2] == b"})" {
                        i = j + 2;
                        changed = true;
                        continue;
                    }
                }
                let ch = pattern[i..].chars().next().unwrap();
                stripped.push(ch);
                i += ch.len_utf8();
            }
            if changed {
                return Self::compile(&stripped, flags);
            }
        }
        Self::compile(pattern, flags)
    }

    #[cold]
    #[inline(never)]
    pub fn compile(pattern: &str, mut flags: RegexFlags) -> Result<Self, String> {
        if pattern.contains("(?{") || pattern.contains("(??{") {
            return Err("Dynamic regex code execution (?{...}) is disabled".to_owned());
        }

        let (stripped_pat, has_inline_p) = if pattern.contains("(?") && pattern.contains('p') {
            strip_inline_preserve_flag(pattern)
        } else {
            (std::borrow::Cow::Borrowed(pattern), false)
        };
        if has_inline_p {
            flags.preserve_match = true;
        }
        let pattern: &str = stripped_pat.as_ref();

        let literal_needle = extract_literal_needle(pattern, flags);
        if let Some(needle) = literal_needle {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::Literal(memchr::memmem::Finder::new(&needle).into_owned()),
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((kind, lit)) = extract_anchored_literal(pattern, flags) {
            let backend = match kind {
                3 => RegexBackend::LiteralG(lit),
                2 => RegexBackend::ExactLiteral(lit),
                1 => RegexBackend::LiteralPrefix(lit),
                _ => RegexBackend::LiteralSuffix(lit),
            };
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if !flags.extended {
            let signed_int_spec = match pattern {
                r"^-?\d+$" if !flags.multiline => Some((true, true)),
                r"^\d+$" if !flags.multiline => Some((false, true)),
                r"\A-?\d+\z" => Some((true, false)),
                r"\A\d+\z" => Some((false, false)),
                r"\A-?\d+\Z" => Some((true, true)),
                r"\A\d+\Z" => Some((false, true)),
                _ => None,
            };
            if let Some((allow_minus, allow_trailing_nl)) = signed_int_spec {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::SignedInt {
                        allow_minus,
                        allow_trailing_nl,
                        fallback: std::cell::RefCell::new(None),
                    },
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                });
            }
        }

        if let Some(backend) = extract_anchored_class_capture(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: vec![None],
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_two_class_capture(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: vec![None, None],
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_class_sep_class_capture(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: vec![None, None],
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_lit_class_seq(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_dot_star_lit(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_trim_ends(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_word_alt_class(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_simple_non_greedy(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_unicode_prop(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(folded) = extract_literal_casefold(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::LiteralCaseFold(folded),
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some(backend) = extract_alt_repeat(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_anchored_token(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_non_greedy_delimited(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = extract_single_class(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        if let Some((backend, cap_names)) = try_compile_anchored_g_bytes(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        let (normalized, perl_capture_names, needs_fancy, mut needs_perl_vm, has_huge_quant) =
            normalize_perl_regex(pattern, flags);

        // fancy_regex lacks case-insensitive backreferences (`(?i)...\1`) and leaks scoped inline
        // flags like `((?s).)c(?!.)` out of capturing groups into following lookarounds.
        // Route those exact cases to our bounded MiniProg Perl VM so t/re/re_tests stays 100.0%.
        if needs_fancy && !needs_perl_vm {
            let has_ci_backref = (flags.case_insensitive || pattern.contains("(?i") || pattern.contains("(?-") && pattern.contains('i'))
                && (normalized.contains("\\1")
                    || normalized.contains("\\2")
                    || normalized.contains("\\3")
                    || normalized.contains("\\4")
                    || normalized.contains("\\5")
                    || normalized.contains("\\6")
                    || normalized.contains("\\7")
                    || normalized.contains("\\8")
                    || normalized.contains("\\9"));
            let has_scoped_inline_flag = pattern.contains("(?s)")
                || pattern.contains("(?m)")
                || pattern.contains("(?i)")
                || pattern.contains("(?-");
            if has_ci_backref || has_scoped_inline_flag {
                needs_perl_vm = true;
            }
        }

        if has_huge_quant {
            return Err(format!(
                "Regex exceeds size limit (quantifier too big): /{}/",
                pattern
            ));
        }

        // Tier 0.5/1.5: Pure-Rust compact bytecode VM for Perl-specific features
        // (recursion, conditionals, backtracking verbs, variable-length lookbehind,
        // forward/loop-updated backrefs, \K, \b{...}, /m ^, /aa, nested optional captures),
        // short `(?...)`/non-greedy patterns, and loop-free/alternation-free short patterns.
        let is_short_loop_free = pattern.len() <= 32
            && !pattern.contains('*')
            && !pattern.contains('+')
            && !pattern.contains('{')
            && !pattern.contains('|');
        let has_ascii_backref = pattern
            .as_bytes()
            .windows(2)
            .any(|w| w[0] == b'\\' && (b'1'..=b'9').contains(&w[1]));
        let prefer_fancy_ascii_backref = needs_fancy
            && !needs_perl_vm
            && has_ascii_backref
            && pattern.is_ascii()
            && !pattern.contains("(?")
            && !pattern.contains("++")
            && !pattern.contains("*+")
            && !pattern.contains("?+")
            && !pattern.contains("}+")
            && !pattern.contains(r"\p{")
            && !pattern.contains(r"\P{")
            && !pattern.contains(r"\w")
            && !pattern.contains(r"\W")
            && !pattern.contains(r"\d")
            && !pattern.contains(r"\D")
            && !pattern.contains(r"\s")
            && !pattern.contains(r"\S")
            && !pattern.contains(r"\b");
        let is_short_lazy = pattern.len() <= 24
            && (pattern.contains("*?") || pattern.contains("+?"));
        let is_simple_unicode_prop = pattern.len() <= 32
            && !pattern.contains('*')
            && !pattern.contains('|')
            && (pattern.contains(r"\p{Lu}")
                || pattern.contains(r"\p{Ll}")
                || pattern.contains(r"\p{Nd}")
                || pattern.contains(r"\p{Alphabetic}"));
        if (needs_perl_vm && normalized.len() <= 8192)
            || (pattern.len() <= 256
                && !prefer_fancy_ascii_backref
                && !pattern.starts_with(r"\G")
                && (needs_fancy
                    || is_short_loop_free
                    || is_short_lazy
                    || is_simple_unicode_prop
                    || (pattern.contains("(?") && !pattern.starts_with("(?^"))
                    || pattern.contains("??")
                    || pattern.contains("}?")))
        {
            if let Some(mini) = try_compile_mini(&normalized, (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()), !needs_fancy && !needs_perl_vm) {
                let capture_names = if perl_capture_names.len() == mini.num_caps {
                    perl_capture_names
                } else {
                    vec![None; mini.num_caps]
                };
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Mini(Box::new(mini)),
                    capture_names,
                    literal_needle,
                    capture_locs: std::cell::RefCell::new(None),
                });
            }
        }

        // Tier 1: Try linear-time `regex::Regex` first unless the pattern requires backtracking (`needs_fancy`) or Perl VM semantics (`needs_perl_vm`).
        if !needs_fancy && !needs_perl_vm {
            // ASCII-first fast path: compile compact `unicode(false)` regex (~0.04ms, zero Unicode tables)
            // for ASCII patterns with `/i` or shorthands (`\w`/`\d`/`\s`/`\b`), lazily upgrading on non-ASCII input.
            let can_ascii_first = pattern.is_ascii()
                && !normalized.contains(r"\p{")
                && !normalized.contains(r"\P{")
                && (flags.case_insensitive
                    || normalized.contains(r"\w")
                    || normalized.contains(r"\d")
                    || normalized.contains(r"\s")
                    || normalized.contains(r"\b"));
            if can_ascii_first {
                // Lazy tier-up: for short ASCII patterns (<=160B normalized), compile a ~5us MiniProg first
                // and only build `regex::Regex` if cumulative scanned bytes exceed 4 KiB.
                if normalized.len() <= 160 && !pattern.starts_with(r"\G") {
                    if let Some(mini) = try_compile_mini(
                        &normalized,
                        (
                            flags.case_insensitive,
                            flags.multiline,
                            flags.singleline,
                            flags.extended,
                            flags.is_ascii_aa(),
                        ),
                        true,
                    ) {
                        let capture_names = if perl_capture_names.len() == mini.num_caps {
                            perl_capture_names
                        } else {
                            vec![None; mini.num_caps]
                        };
                        return Ok(Self {
                            pattern: pattern.to_owned(),
                            flags,
                            backend: RegexBackend::AsciiFast {
                                re: std::cell::OnceCell::new(),
                                mini: Some(Box::new(mini)),
                                scanned_bytes: std::cell::Cell::new(0),
                                unicode_norm: normalized.into_boxed_str(),
                                fallback: std::cell::RefCell::new(None),
                            },
                            capture_names,
                            literal_needle,
                            capture_locs: std::cell::RefCell::new(None),
                        });
                    }
                }
                if let Ok(ascii_re) = regex::RegexBuilder::new(&normalized)
                    .unicode(false)
                    .dfa_size_limit(8 * 1024)
                    .size_limit(64 * 1024)
                    .build()
                {
                    let capture_names = if perl_capture_names.len() == ascii_re.captures_len().saturating_sub(1) {
                        perl_capture_names
                    } else {
                        ascii_re
                            .capture_names()
                            .skip(1)
                            .map(|n| n.map(|s| s.to_owned()))
                            .collect()
                    };
                    let cell = std::cell::OnceCell::new();
                    let _ = cell.set(Some(ascii_re));
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend: RegexBackend::AsciiFast {
                            re: cell,
                            mini: None,
                            scanned_bytes: std::cell::Cell::new(usize::MAX),
                            unicode_norm: normalized.into_boxed_str(),
                            fallback: std::cell::RefCell::new(None),
                        },
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                    });
                }
            }
            let tier1_res = match regex::RegexBuilder::new(&normalized)
                .dfa_size_limit(8 * 1024)
                .size_limit(64 * 1024)
                .build()
            {
                Err(regex::Error::CompiledTooBig(_)) => regex::RegexBuilder::new(&normalized)
                    .dfa_size_limit(32 * 1024)
                    .size_limit(256 * 1024)
                    .build(),
                other => other,
            };
            match tier1_res {
                Ok(fast) => {
                    let capture_names = if perl_capture_names.len() == fast.captures_len().saturating_sub(1) {
                        perl_capture_names
                    } else {
                        fast.capture_names()
                            .skip(1)
                            .map(|n| n.map(|s| s.to_owned()))
                            .collect()
                    };
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend: RegexBackend::Fast(fast),
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                    });
                }
                Err(regex::Error::CompiledTooBig(limit)) => {
                    // For compact patterns whose Unicode table expansion alone exceeds the DFA
                    // byte budget (e.g. `^\W{11}`), fall back to bounded MiniProg VM.
                    if pattern.len() <= 256 {
                        if let Some(mini) = try_compile_mini(&normalized, (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()), false) {
                            let capture_names = if perl_capture_names.len() == mini.num_caps {
                                perl_capture_names
                            } else {
                                vec![None; mini.num_caps]
                            };
                            return Ok(Self {
                                pattern: pattern.to_owned(),
                                flags,
                                backend: RegexBackend::Mini(Box::new(mini)),
                                capture_names,
                                literal_needle,
                                capture_locs: std::cell::RefCell::new(None),
                            });
                        }
                    }
                    return Err(format!(
                        "Regex exceeds size limit ({} bytes): /{}/",
                        limit, pattern
                    ));
                }
                Err(_) => {}
            }
        }

        // Tier 2: Bounded `fancy_regex::Regex` for backreferences, lookarounds, possessive/atomic groups.
        // For ASCII-only patterns without `\p{}`/`\P{}`/`\x{}`/`\u{}`, try ASCII-expanded shorthands first
        // so `regex_syntax` Unicode tables are not paged in on ASCII-only inputs.
        let ascii_fancy = if pattern.is_ascii()
            && !normalized.contains("\\p{")
            && !normalized.contains("\\P{")
            && !normalized.contains("\\x{")
            && !normalized.contains("\\u{")
        {
            expand_ascii_shorthands(&normalized)
        } else {
            None
        };
        if !needs_perl_vm {
            if let Some(ref ascii_pat) = ascii_fancy {
                if let Ok(re) = fancy_regex::RegexBuilder::new(ascii_pat)
                    .backtrack_limit(1_000_000)
                    .delegate_size_limit(32 * 1024)
                    .delegate_dfa_size_limit(0)
                    .build()
                {
                    let capture_names = if perl_capture_names.len() == re.captures_len().saturating_sub(1) {
                        perl_capture_names
                    } else {
                        re.capture_names()
                            .skip(1)
                            .map(|n| n.map(|s| s.to_owned()))
                            .collect()
                    };
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend: RegexBackend::Fancy {
                            re,
                            unicode_norm: Some(normalized.into_boxed_str()),
                            unicode_fallback: std::cell::RefCell::new(None),
                        },
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                    });
                }
            }

            if let Ok(fancy) = fancy_regex::RegexBuilder::new(&normalized)
                .backtrack_limit(1_000_000)
                .delegate_size_limit(32 * 1024)
                .delegate_dfa_size_limit(0)
                .build()
            {
                let capture_names = if perl_capture_names.len() == fancy.captures_len().saturating_sub(1) {
                    perl_capture_names
                } else {
                    fancy
                        .capture_names()
                        .skip(1)
                        .map(|n| n.map(|s| s.to_owned()))
                        .collect()
                };
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Fancy {
                        re: fancy,
                        unicode_norm: None,
                        unicode_fallback: std::cell::RefCell::new(None),
                    },
                    capture_names,
                    literal_needle,
                    capture_locs: std::cell::RefCell::new(None),
                });
            }
        }

        // Tier 3: Bounded Perl-5 backtracking VM fallback (`MiniProg`).
        if normalized.len() <= 8192 {
            if let Some(mini) = try_compile_mini(&normalized, (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()), false) {
                let capture_names = if perl_capture_names.len() == mini.num_caps {
                    perl_capture_names
                } else {
                    vec![None; mini.num_caps]
                };
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Mini(Box::new(mini)),
                    capture_names,
                    literal_needle,
                    capture_locs: std::cell::RefCell::new(None),
                });
            }
        }

        match fancy_regex::RegexBuilder::new(&normalized)
            .backtrack_limit(1_000_000)
            .delegate_size_limit(32 * 1024)
            .delegate_dfa_size_limit(0)
            .build()
        {
            Ok(fancy) => {
                let capture_names = if perl_capture_names.len() == fancy.captures_len().saturating_sub(1) {
                    perl_capture_names
                } else {
                    fancy
                        .capture_names()
                        .skip(1)
                        .map(|n| n.map(|s| s.to_owned()))
                        .collect()
                };
                Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Fancy {
                        re: fancy,
                        unicode_norm: None,
                        unicode_fallback: std::cell::RefCell::new(None),
                    },
                    capture_names,
                    literal_needle,
                    capture_locs: std::cell::RefCell::new(None),
                })
            }
            Err(e) => Err(format!("Invalid regex /{}/: {}", pattern, e)),
        }
    }

    pub fn is_fast(&self) -> bool {
        matches!(
            self.backend,
            RegexBackend::Literal(_)
                | RegexBackend::LiteralCaseFold(_)
                | RegexBackend::ExactLiteral(_)
                | RegexBackend::SignedInt { .. }
                | RegexBackend::LiteralPrefix(_)
                | RegexBackend::LiteralG(_)
                | RegexBackend::LiteralSuffix(_)
                | RegexBackend::UnicodeProp { .. }
                | RegexBackend::NonGreedyDelimited { .. }
                | RegexBackend::AltRepeat { .. }
                | RegexBackend::AnchoredToken(_)
                | RegexBackend::SingleClass { .. }
                | RegexBackend::SingleClassCapture { .. }
                | RegexBackend::AnchoredClassCapture { .. }
                | RegexBackend::TwoClassCapture { .. }
                | RegexBackend::ClassSepClassCapture { .. }
                | RegexBackend::OptionalLitPair { .. }
                | RegexBackend::MinRepClass { .. }
                | RegexBackend::DotStarLit { .. }
                | RegexBackend::TrimEnds { .. }
                | RegexBackend::LitClassSeq { .. }
                | RegexBackend::WordAltClass { .. }
                | RegexBackend::AnchoredGBytes { .. }
                | RegexBackend::BytesFast { .. }
                | RegexBackend::AsciiFast { .. }
                | RegexBackend::Fast(_)
        ) || matches!(&self.backend, RegexBackend::Mini(m) | RegexBackend::AnchoredGMini(m) if m.is_linear)
    }

    pub fn to_perl_string(&self) -> String {
        let pos = self.flags.perl_flag_string();
        if self.flags.extended && !self.pattern.ends_with('\n') {
            format!("(?^{}:{}\n)", pos, self.pattern)
        } else {
            format!("(?^{}:{})", pos, self.pattern)
        }
    }

    pub fn find_from(&self, text: &str, start_byte: usize) -> Option<MatchResult> {
        self.find_from_ascii(text, start_byte, None)
    }

    pub fn find_from_ascii(
        &self,
        text: &str,
        start_byte: usize,
        text_is_ascii: Option<bool>,
    ) -> Option<MatchResult> {
        if start_byte > text.len() {
            return None;
        }
        let check_ascii = || text_is_ascii.unwrap_or_else(|| text.is_ascii());
        match &self.backend {
            RegexBackend::Literal(finder) => {
                let rel = finder.find(&text.as_bytes()[start_byte..])?;
                let st = start_byte + rel;
                Some(MatchResult {
                    full_span: (st, st + finder.needle().len()),
                    captures: Vec::new(),
                    named: Vec::new(),
                })
            }
            RegexBackend::ExactLiteral(lit) => {
                if start_byte == 0 {
                    let hay = text.as_bytes();
                    if hay == lit.as_ref()
                        || (hay.len() == lit.len() + 1 && hay[lit.len()] == b'\n' && &hay[..lit.len()] == lit.as_ref())
                    {
                        return Some(MatchResult {
                            full_span: (0, lit.len()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                }
                None
            }
            RegexBackend::SignedInt {
                allow_minus,
                allow_trailing_nl,
                fallback,
            } => {
                if start_byte != 0 {
                    return None;
                }
                if check_ascii() || self.flags.is_ascii_aa() {
                    return match_signed_int_bytes(
                        text.as_bytes(),
                        *allow_minus,
                        *allow_trailing_nl,
                    )
                    .map(|len| MatchResult {
                        full_span: (0, len),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                let mut fb = fallback.borrow_mut();
                let re = fb.get_or_insert_with(|| {
                    let pat = match (*allow_minus, *allow_trailing_nl) {
                        (true, true) => r"\A-?\d+\n?\z",
                        (false, true) => r"\A\d+\n?\z",
                        (true, false) => r"\A-?\d+\z",
                        (false, false) => r"\A\d+\z",
                    };
                    Box::new(
                        regex::RegexBuilder::new(pat)
                            .dfa_size_limit(4 * 1024)
                            .build()
                            .expect("valid signed int regex"),
                    )
                });
                let m = re.find(text)?;
                let mut end = m.end();
                if *allow_trailing_nl && end > 0 && text.as_bytes()[end - 1] == b'\n' {
                    end -= 1;
                }
                Some(MatchResult {
                    full_span: (0, end),
                    captures: Vec::new(),
                    named: Vec::new(),
                })
            }
            RegexBackend::LiteralG(lit) => {
                if text.as_bytes().get(start_byte..).is_some_and(|s| s.starts_with(lit)) {
                    Some(MatchResult {
                        full_span: (start_byte, start_byte + lit.len()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    })
                } else {
                    None
                }
            }
            RegexBackend::LiteralPrefix(lit) => {
                if start_byte == 0 && text.as_bytes().starts_with(lit) {
                    Some(MatchResult {
                        full_span: (0, lit.len()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    })
                } else {
                    None
                }
            }
            RegexBackend::LiteralSuffix(lit) => {
                let hay = text.as_bytes();
                let end = if hay.ends_with(lit) {
                    Some(hay.len())
                } else if hay.ends_with(b"\n") && hay[..hay.len() - 1].ends_with(lit) {
                    Some(hay.len() - 1)
                } else {
                    None
                };
                if let Some(e) = end {
                    let st = e - lit.len();
                    if st >= start_byte {
                        return Some(MatchResult {
                            full_span: (st, e),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                }
                None
            }
            RegexBackend::LiteralCaseFold(folded) => {
                let fstr: &str = folded;
                if check_ascii() && fstr.is_ascii() {
                    let hay = &text.as_bytes()[start_byte..];
                    let needle = fstr.as_bytes();
                    if hay.len() >= needle.len() {
                        let limit = hay.len() - needle.len();
                        for i in 0..=limit {
                            if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                                let st = start_byte + i;
                                return Some(MatchResult {
                                    full_span: (st, st + needle.len()),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                        }
                    }
                    None
                } else {
                    let fbytes = fstr.as_bytes();
                    for (off, _) in text[start_byte..].char_indices() {
                        let pos = start_byte + off;
                        let mut matched = 0usize;
                        let mut end_rel = 0usize;
                        let mut ok = false;
                        for (co, ch) in text[pos..].char_indices() {
                            if ch.is_ascii() {
                                let lc = ch.to_ascii_lowercase() as u8;
                                if fbytes.get(matched) != Some(&lc) {
                                    break;
                                }
                                matched += 1;
                            } else {
                                let mut tmp = [0u8; 4];
                                let fc = crate::value::perl_fc(ch.encode_utf8(&mut tmp));
                                if !fbytes[matched..].starts_with(fc.as_bytes()) {
                                    break;
                                }
                                matched += fc.len();
                            }
                            end_rel = co + ch.len_utf8();
                            if matched == fbytes.len() {
                                ok = true;
                                break;
                            }
                        }
                        if ok {
                            return Some(MatchResult {
                                full_span: (pos, pos + end_rel),
                                captures: Vec::new(),
                                named: Vec::new(),
                            });
                        }
                    }
                    None
                }
            }
            RegexBackend::UnicodeProp {
                kind,
                plus,
                capture,
            } => {
                let mut iter = text[start_byte..].char_indices();
                let mut hit_start = None;
                let mut hit_end = 0usize;
                while let Some((off, ch)) = iter.next() {
                    if match_unicode_prop(ch, *kind) {
                        hit_start = Some(start_byte + off);
                        hit_end = start_byte + off + ch.len_utf8();
                        if *plus {
                            for (off2, ch2) in iter {
                                if match_unicode_prop(ch2, *kind) {
                                    hit_end = start_byte + off2 + ch2.len_utf8();
                                } else {
                                    break;
                                }
                            }
                        }
                        break;
                    }
                }
                let st = hit_start?;
                Some(MatchResult {
                    full_span: (st, hit_end),
                    captures: if *capture {
                        vec![Some((st, hit_end))]
                    } else {
                        Vec::new()
                    },
                    named: Vec::new(),
                })
            }
            RegexBackend::NonGreedyDelimited {
                prefix,
                cap_lit,
                suffix,
                plus,
                dotall,
                capture,
            } => {
                let hay = text.as_bytes();
                let mut scan = start_byte;
                while scan <= hay.len() {
                    let p_abs = if prefix.is_empty() {
                        scan
                    } else {
                        let Some(rel) = memchr::memmem::find(&hay[scan..], prefix) else {
                            return None;
                        };
                        scan + rel
                    };
                    let cap_start = p_abs + prefix.len();
                    if cap_start + cap_lit.len() <= hay.len()
                        && hay[cap_start..].starts_with(cap_lit)
                    {
                        let inner_start = cap_start + cap_lit.len();
                        let min_end = if *plus {
                            if inner_start >= hay.len() {
                                return None;
                            }
                            if check_ascii() {
                                inner_start + 1
                            } else {
                                inner_start
                                    + text[inner_start..]
                                        .chars()
                                        .next()
                                        .map(|c| c.len_utf8())
                                        .unwrap_or(1)
                            }
                        } else {
                            inner_start
                        };
                        if min_end <= hay.len() {
                            if let Some(s_rel) = memchr::memmem::find(&hay[min_end..], suffix) {
                                let s_abs = min_end + s_rel;
                                if *dotall || !hay[inner_start..s_abs].contains(&b'\n') {
                                    let end = s_abs + suffix.len();
                                    return Some(MatchResult {
                                        full_span: (p_abs, end),
                                        captures: if *capture {
                                            vec![Some((cap_start, s_abs))]
                                        } else {
                                            Vec::new()
                                        },
                                        named: Vec::new(),
                                    });
                                }
                            }
                        }
                    }
                    if p_abs >= hay.len() {
                        break;
                    }
                    let step = if check_ascii() {
                        1
                    } else {
                        text[p_abs..]
                            .chars()
                            .next()
                            .map(|c| c.len_utf8())
                            .unwrap_or(1)
                    };
                    scan = p_abs + step;
                }
                None
            }
            RegexBackend::AltRepeat {
                alts,
                first_bytes,
                fb_bytes,
                fb_len,
                min_rep,
                max_rep,
            } => {
                let hay = text.as_bytes();
                let mut pos = start_byte;
                while pos < hay.len() {
                    let cand = match *fb_len {
                        1 => memchr::memchr(fb_bytes[0], &hay[pos..]).map(|r| pos + r),
                        2 => memchr::memchr2(fb_bytes[0], fb_bytes[1], &hay[pos..]).map(|r| pos + r),
                        3 => memchr::memchr3(fb_bytes[0], fb_bytes[1], fb_bytes[2], &hay[pos..])
                            .map(|r| pos + r),
                        _ => {
                            let mut p = pos;
                            while p < hay.len() && !first_bytes[hay[p] as usize] {
                                p += 1;
                            }
                            if p < hay.len() { Some(p) } else { None }
                        }
                    };
                    let Some(st) = cand else {
                        return None;
                    };
                    let mut cur = st;
                    let mut reps = 0usize;
                    let max_r = max_rep.unwrap_or(usize::MAX);
                    while reps < max_r && cur < hay.len() && first_bytes[hay[cur] as usize] {
                        let tail = &hay[cur..];
                        let mut matched_len = 0usize;
                        for alt in alts {
                            if tail.starts_with(alt) {
                                matched_len = alt.len();
                                break;
                            }
                        }
                        if matched_len == 0 {
                            break;
                        }
                        cur += matched_len;
                        reps += 1;
                    }
                    if reps >= *min_rep {
                        return Some(MatchResult {
                            full_span: (st, cur),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    pos = st + 1;
                }
                None
            }
            RegexBackend::AnchoredToken(spec) => {
                let hay = text.as_bytes();
                let pos = if spec.skip_ws {
                    let mut p = start_byte;
                    while p < hay.len() {
                        let b = hay[p];
                        if b < 0x80 {
                            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                p += 1;
                            } else {
                                break;
                            }
                        } else if let Some(ch) = text[p..].chars().next() {
                            if is_perl_space_char(ch) {
                                p += ch.len_utf8();
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    p
                } else {
                    start_byte
                };
                match &spec.kind {
                    AnchoredTokenKind::CommentLine { multiline } => {
                        if pos >= hay.len() || hay[pos] != b'#' {
                            return None;
                        }
                        let mut end = pos + 1;
                        if *multiline {
                            if let Some(nl) = memchr::memchr(b'\n', &hay[end..]) {
                                end += nl;
                            } else {
                                end = hay.len();
                            }
                        } else if let Some(nl) = memchr::memchr(b'\n', &hay[end..]) {
                            if end + nl + 1 == hay.len() {
                                end += nl;
                            } else {
                                return None;
                            }
                        } else {
                            end = hay.len();
                        }
                        Some(MatchResult {
                            full_span: (start_byte, end),
                            captures: Vec::new(),
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::Ident { capture } => {
                        if pos >= hay.len() {
                            return None;
                        }
                        let b0 = hay[pos];
                        if !(b0.is_ascii_alphabetic() || b0 == b'_') {
                            return None;
                        }
                        let mut end = pos + 1;
                        while end < hay.len() {
                            let b = hay[end];
                            if b < 0x80 {
                                if b.is_ascii_alphanumeric() || b == b'_' {
                                    end += 1;
                                } else {
                                    break;
                                }
                            } else if let Some(ch) = text[end..].chars().next() {
                                if is_perl_word_char(ch) {
                                    end += ch.len_utf8();
                                } else {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        Some(MatchResult {
                            full_span: (start_byte, end),
                            captures: if *capture {
                                vec![Some((pos, end))]
                            } else {
                                Vec::new()
                            },
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::SkipWs => Some(MatchResult {
                        full_span: (start_byte, pos),
                        captures: Vec::new(),
                        named: Vec::new(),
                    }),
                    AnchoredTokenKind::SkipWsOne => {
                        if pos > start_byte {
                            Some(MatchResult {
                                full_span: (start_byte, pos),
                                captures: Vec::new(),
                                named: Vec::new(),
                            })
                        } else {
                            None
                        }
                    }
                    AnchoredTokenKind::NumberDec { capture, signed } => {
                        let num_start = pos;
                        let mut p = pos;
                        if *signed && p < hay.len() && hay[p] == b'-' {
                            p += 1;
                        }
                        if p >= hay.len() {
                            return None;
                        }
                        if hay[p] < 0x80 {
                            if !hay[p].is_ascii_digit() {
                                return None;
                            }
                            let mut end = p + 1;
                            while end < hay.len() && hay[end].is_ascii_digit() {
                                end += 1;
                            }
                            if end < hay.len() && hay[end] >= 0x80 {
                                for (off, ch) in text[end..].char_indices() {
                                    if is_unicode_nd(ch) {
                                        end = end + off + ch.len_utf8();
                                    } else {
                                        break;
                                    }
                                }
                            }
                            if end + 1 < hay.len() && hay[end] == b'.' {
                                if hay[end + 1] < 0x80 {
                                    if hay[end + 1].is_ascii_digit() {
                                        end += 2;
                                        while end < hay.len() && hay[end].is_ascii_digit() {
                                            end += 1;
                                        }
                                    }
                                } else if let Some(ch) = text[end + 1..].chars().next() {
                                    if is_unicode_nd(ch) {
                                        end += 1 + ch.len_utf8();
                                        while end < hay.len() {
                                            if hay[end] < 0x80 {
                                                if hay[end].is_ascii_digit() {
                                                    end += 1;
                                                } else {
                                                    break;
                                                }
                                            } else if let Some(c2) = text[end..].chars().next() {
                                                if is_unicode_nd(c2) {
                                                    end += c2.len_utf8();
                                                } else {
                                                    break;
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(MatchResult {
                                full_span: (start_byte, end),
                                captures: if *capture {
                                    vec![Some((num_start, end))]
                                } else {
                                    Vec::new()
                                },
                                named: Vec::new(),
                            })
                        } else {
                            let mut end = p;
                            let mut got = false;
                            for (off, ch) in text[p..].char_indices() {
                                if is_unicode_nd(ch) {
                                    got = true;
                                    end = p + off + ch.len_utf8();
                                } else {
                                    break;
                                }
                            }
                            if !got {
                                return None;
                            }
                            if hay.get(end) == Some(&b'.') {
                                let after_dot = end + 1;
                                if let Some(ch) = text[after_dot..].chars().next() {
                                    if is_unicode_nd(ch) {
                                        end = after_dot + ch.len_utf8();
                                        for (off, ch2) in text[end..].char_indices() {
                                            if is_unicode_nd(ch2) {
                                                end = end + off + ch2.len_utf8();
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(MatchResult {
                                full_span: (start_byte, end),
                                captures: if *capture {
                                    vec![Some((num_start, end))]
                                } else {
                                    Vec::new()
                                },
                                named: Vec::new(),
                            })
                        }
                    }
                    AnchoredTokenKind::QuotedString { capture } => {
                        if pos >= hay.len() || hay[pos] != b'"' {
                            return None;
                        }
                        let mut j = pos + 1;
                        while j < hay.len() {
                            let b = hay[j];
                            if b == b'"' {
                                let end = j + 1;
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: if *capture {
                                        vec![Some((pos, end))]
                                    } else {
                                        Vec::new()
                                    },
                                    named: Vec::new(),
                                });
                            }
                            if b == b'\\' {
                                if j + 1 >= hay.len() || hay[j + 1] == b'\n' {
                                    return None;
                                }
                                if hay[j + 1] < 0x80 {
                                    j += 2;
                                } else {
                                    let ch = text[j + 1..].chars().next()?;
                                    j += 1 + ch.len_utf8();
                                }
                            } else if b < 0x80 {
                                j += 1;
                            } else {
                                let ch = text[j..].chars().next()?;
                                j += ch.len_utf8();
                            }
                        }
                        None
                    }
                    AnchoredTokenKind::Literal {
                        lit,
                        capture,
                        trailing_ws,
                        trailing_wb,
                    } => {
                        if !hay[pos..].starts_with(lit) {
                            return None;
                        }
                        let mut end = pos + lit.len();
                        if *trailing_wb && end < hay.len() {
                            let nb = hay[end];
                            if nb < 0x80 {
                                if nb.is_ascii_alphanumeric() || nb == b'_' {
                                    return None;
                                }
                            } else if let Some(ch) = text[end..].chars().next() {
                                if is_perl_word_char(ch) {
                                    return None;
                                }
                            }
                        }
                        if *trailing_ws {
                            while end < hay.len() {
                                let b = hay[end];
                                if b < 0x80 {
                                    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                        end += 1;
                                    } else {
                                        break;
                                    }
                                } else if let Some(ch) = text[end..].chars().next() {
                                    if is_perl_space_char(ch) {
                                        end += ch.len_utf8();
                                    } else {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        Some(MatchResult {
                            full_span: (start_byte, end),
                            captures: if *capture {
                                vec![Some((pos, pos + lit.len()))]
                            } else {
                                Vec::new()
                            },
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::JsonStrChunk => {
                        if pos >= hay.len() {
                            return None;
                        }
                        let b = hay[pos];
                        if b == b'"' {
                            return None;
                        }
                        if b == b'\\' {
                            if pos + 1 >= hay.len() {
                                return None;
                            }
                            let esc = hay[pos + 1];
                            if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                                return Some(MatchResult {
                                    full_span: (start_byte, pos + 2),
                                    captures: vec![None, Some((pos + 1, pos + 2))],
                                    named: Vec::new(),
                                });
                            }
                            return None;
                        }
                        let end = match memchr::memchr2(b'"', b'\\', &hay[pos..]) {
                            Some(off) => pos + off,
                            None => hay.len(),
                        };
                        Some(MatchResult {
                            full_span: (start_byte, end),
                            captures: vec![Some((pos, end)), None],
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::SingleClass {
                        class,
                        plus,
                        capture,
                        shorthand,
                        neg_bracket,
                    } => {
                        let end = if *plus {
                            scan_class_plus(text, hay, pos, class, *shorthand, *neg_bracket)?
                        } else {
                            match_class_at(text, hay, pos, class, *shorthand, *neg_bracket)?
                        };
                        Some(MatchResult {
                            full_span: (start_byte, end),
                            captures: if *capture {
                                vec![Some((pos, end))]
                            } else {
                                Vec::new()
                            },
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::LiteralAlt { alts, capture } => {
                        let tail = &hay[pos..];
                        for alt in alts {
                            if tail.starts_with(alt) {
                                let end = pos + alt.len();
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: if *capture {
                                        vec![Some((pos, end))]
                                    } else {
                                        Vec::new()
                                    },
                                    named: Vec::new(),
                                });
                            }
                        }
                        None
                    }
                    AnchoredTokenKind::TwoClass {
                        class1,
                        class2,
                        sh1,
                        sh2,
                    } => {
                        let c1_end = scan_class_plus(text, hay, pos, class1, *sh1, false)?;
                        let c2_end = scan_class_plus(text, hay, c1_end, class2, *sh2, false)?;
                        Some(MatchResult {
                            full_span: (start_byte, c2_end),
                            captures: vec![Some((pos, c1_end)), Some((c1_end, c2_end))],
                            named: Vec::new(),
                        })
                    }
                    AnchoredTokenKind::WhitespaceOrCap1OrCap2 {
                        class1,
                        sh1,
                        class2,
                        sh2,
                    } => {
                        if pos >= hay.len() {
                            return None;
                        }
                        let b0 = hay[pos];
                        if b0 < 0x80 {
                            if matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                let mut end = pos + 1;
                                while end < hay.len() {
                                    let b = hay[end];
                                    if b < 0x80 {
                                        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                            end += 1;
                                        } else {
                                            break;
                                        }
                                    } else if let Some(ch) = text[end..].chars().next() {
                                        if is_perl_space_char(ch) {
                                            end += ch.len_utf8();
                                        } else {
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![None, None],
                                    named: Vec::new(),
                                });
                            }
                            if class1[b0 as usize] {
                                let end = scan_class_plus(text, hay, pos, class1, *sh1, false)
                                    .unwrap_or(pos + 1);
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![Some((pos, end)), None],
                                    named: Vec::new(),
                                });
                            }
                            if class2[b0 as usize] {
                                let end = pos + 1;
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![None, Some((pos, end))],
                                    named: Vec::new(),
                                });
                            }
                            None
                        } else {
                            let ch0 = text[pos..].chars().next()?;
                            if is_perl_space_char(ch0) {
                                let mut end = pos + ch0.len_utf8();
                                while end < hay.len() {
                                    let b = hay[end];
                                    if b < 0x80 {
                                        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                            end += 1;
                                        } else {
                                            break;
                                        }
                                    } else if let Some(ch) = text[end..].chars().next() {
                                        if is_perl_space_char(ch) {
                                            end += ch.len_utf8();
                                        } else {
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![None, None],
                                    named: Vec::new(),
                                });
                            }
                            if let Some(end) = scan_class_plus(text, hay, pos, class1, *sh1, false) {
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![Some((pos, end)), None],
                                    named: Vec::new(),
                                });
                            }
                            if let Some(end) = match_class_at(text, hay, pos, class2, *sh2, false) {
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![None, Some((pos, end))],
                                    named: Vec::new(),
                                });
                            }
                            None
                        }
                    }
                    AnchoredTokenKind::MultiBranchLexer {
                        branches,
                        num_caps,
                        dispatch,
                        fallback_pat,
                        fallback,
                    } => {
                        if let Ok(res) = match_multi_branch_lexer(hay, pos, branches, dispatch) {
                            res.map(|(end, cap_opt)| {
                                let mut captures = vec![None; *num_caps];
                                if let Some((ci, cs, ce)) = cap_opt {
                                    captures[ci] = Some((cs, ce));
                                }
                                MatchResult {
                                    full_span: (start_byte, end),
                                    captures,
                                    named: Vec::new(),
                                }
                            })
                        } else {
                            let mut fb_ref = fallback.borrow_mut();
                            let fb = fb_ref.get_or_insert_with(|| Utf8Fallback::build(fallback_pat));
                            fb.find_at(text, start_byte, false, &self.capture_names)
                        }
                    }
                }
            }
            RegexBackend::SingleClass {
                class,
                plus,
                anchor_start,
                anchor_end,
                anchor_g,
                suffix,
                shorthand,
                neg_bracket,
                ci,
                fallback,
            } => {
                let hay = text.as_bytes();
                let check_end = |end: usize| -> Option<usize> {
                    if !suffix.is_empty() {
                        if !hay[end..].starts_with(suffix) {
                            return None;
                        }
                        let after = end + suffix.len();
                        if !*anchor_end
                            || after == hay.len()
                            || (hay[after] == b'\n' && after + 1 == hay.len())
                        {
                            Some(after)
                        } else {
                            None
                        }
                    } else if !*anchor_end
                        || end == hay.len()
                        || (hay[end] == b'\n' && end + 1 == hay.len())
                    {
                        Some(end)
                    } else {
                        None
                    }
                };
                if *anchor_start || *anchor_g {
                    if *anchor_start && start_byte != 0 {
                        return None;
                    }
                    let hit = if *plus {
                        scan_class_plus(text, hay, start_byte, class, *shorthand, *neg_bracket)
                    } else {
                        match_class_at(text, hay, start_byte, class, *shorthand, *neg_bracket)
                    };
                    if let Some(end) = hit {
                        if let Some(final_end) = check_end(end) {
                            return Some(MatchResult {
                                full_span: (start_byte, final_end),
                                captures: Vec::new(),
                                named: Vec::new(),
                            });
                        }
                    }
                    if (*ci || *anchor_end) && !text[start_byte..].is_ascii() {
                        let mut fb_ref = fallback.borrow_mut();
                        let re = fb_ref.get_or_insert_with(|| {
                            let (norm, _, _, _, _) = normalize_perl_regex(&self.pattern, self.flags);
                            Box::new(
                                regex::RegexBuilder::new(&norm)
                                    .dfa_size_limit(4 * 1024)
                                    .build()
                                    .expect("SingleClass fallback regex"),
                            )
                        });
                        let m = re.find_at(text, start_byte)?;
                        return Some(MatchResult {
                            full_span: (m.start(), m.end()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    None
                } else {
                    let mut i = start_byte;
                    while i < hay.len() {
                        let b = hay[i];
                        if b < 0x80 {
                            if !class[b as usize] {
                                i += 1;
                                continue;
                            }
                            let end = if *plus {
                                scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket)
                                    .unwrap_or(i + 1)
                            } else {
                                i + 1
                            };
                            if let Some(final_end) = check_end(end) {
                                return Some(MatchResult {
                                    full_span: (i, final_end),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                            i = end;
                        } else if (*ci || *anchor_end) && !text[i..].is_ascii() {
                            let mut fb_ref = fallback.borrow_mut();
                            let re = fb_ref.get_or_insert_with(|| {
                                let (norm, _, _, _, _) =
                                    normalize_perl_regex(&self.pattern, self.flags);
                                Box::new(
                                    regex::RegexBuilder::new(&norm)
                                        .dfa_size_limit(4 * 1024)
                                        .build()
                                        .expect("SingleClass fallback regex"),
                                )
                            });
                            let m = re.find_at(text, start_byte)?;
                            return Some(MatchResult {
                                full_span: (m.start(), m.end()),
                                captures: Vec::new(),
                                named: Vec::new(),
                            });
                        } else if let Some(end) = if *plus {
                            scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket)
                        } else {
                            match_class_at(text, hay, i, class, *shorthand, *neg_bracket)
                        } {
                            if let Some(final_end) = check_end(end) {
                                return Some(MatchResult {
                                    full_span: (i, final_end),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                            i = end;
                        } else {
                            i += text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                    None
                }
            }
            RegexBackend::SingleClassCapture {
                class,
                plus,
                anchor_g,
                shorthand,
                neg_bracket,
            } => {
                let hay = text.as_bytes();
                if *anchor_g {
                    let end = if *plus {
                        scan_class_plus(text, hay, start_byte, class, *shorthand, *neg_bracket)?
                    } else {
                        match_class_at(text, hay, start_byte, class, *shorthand, *neg_bracket)?
                    };
                    Some(MatchResult {
                        full_span: (start_byte, end),
                        captures: vec![Some((start_byte, end))],
                        named: Vec::new(),
                    })
                } else {
                    let mut i = start_byte;
                    while i < hay.len() {
                        let b = hay[i];
                        if b < 0x80 {
                            if class[b as usize] {
                                let end = if *plus {
                                    scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket)
                                        .unwrap_or(i + 1)
                                } else {
                                    i + 1
                                };
                                return Some(MatchResult {
                                    full_span: (i, end),
                                    captures: vec![Some((i, end))],
                                    named: Vec::new(),
                                });
                            }
                            i += 1;
                        } else if let Some(end) = if *plus {
                            scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket)
                        } else {
                            match_class_at(text, hay, i, class, *shorthand, *neg_bracket)
                        } {
                            return Some(MatchResult {
                                full_span: (i, end),
                                captures: vec![Some((i, end))],
                                named: Vec::new(),
                            });
                        } else {
                            i += text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                    None
                }
            }
            RegexBackend::AnchoredClassCapture {
                prefix,
                suffix,
                finder,
                anchor_is_prefix,
                class,
            } => {
                let ((fs, fe), (cs, ce)) = match_anchored_class(
                    &text.as_bytes()[start_byte..],
                    prefix,
                    suffix,
                    finder,
                    *anchor_is_prefix,
                    class,
                )?;
                Some(MatchResult {
                    full_span: (start_byte + fs, start_byte + fe),
                    captures: vec![Some((start_byte + cs, start_byte + ce))],
                    named: Vec::new(),
                })
            }
            RegexBackend::ClassSepClassCapture {
                class1,
                plus1,
                sep,
                class2,
                plus2,
                sh1,
                sh2,
            } => {
                let hay = text.as_bytes();
                let len = hay.len();
                let slen = sep.len();
                let mut i = start_byte;
                while i < len {
                    let c1_hit = if *plus1 {
                        scan_class_plus(text, hay, i, class1, *sh1, false)
                    } else {
                        match_class_at(text, hay, i, class1, *sh1, false)
                    };
                    let Some(c1_end) = c1_hit else {
                        i += if hay[i] < 0x80 {
                            1
                        } else {
                            text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                        };
                        continue;
                    };
                    let sep_end = c1_end + slen;
                    if sep_end >= len || (slen > 0 && &hay[c1_end..sep_end] != &**sep) {
                        i = if *plus1 {
                            c1_end
                        } else if hay[i] < 0x80 {
                            i + 1
                        } else {
                            text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                        };
                        continue;
                    }
                    let c2_hit = if *plus2 {
                        scan_class_plus(text, hay, sep_end, class2, *sh2, false)
                    } else {
                        match_class_at(text, hay, sep_end, class2, *sh2, false)
                    };
                    let Some(c2_end) = c2_hit else {
                        i = if *plus1 {
                            c1_end
                        } else if hay[i] < 0x80 {
                            i + 1
                        } else {
                            text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                        };
                        continue;
                    };
                    return Some(MatchResult {
                        full_span: (i, c2_end),
                        captures: vec![Some((i, c1_end)), Some((sep_end, c2_end))],
                        named: Vec::new(),
                    });
                }
                None
            }
            RegexBackend::DotStarLit {
                lit,
                finder,
                anchor_start,
                lazy,
                dotall,
            } => {
                let hay = text.as_bytes();
                if *anchor_start && start_byte != 0 {
                    return None;
                }
                if *dotall {
                    if *lazy {
                        let rel = finder.find(&hay[start_byte..])?;
                        return Some(MatchResult {
                            full_span: (start_byte, start_byte + rel + lit.len()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    } else {
                        let rel = rfind_bytes(&hay[start_byte..], lit)?;
                        return Some(MatchResult {
                            full_span: (start_byte, start_byte + rel + lit.len()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                } else {
                    let mut line_start = start_byte;
                    loop {
                        let line_end = memchr::memchr(b'\n', &hay[line_start..])
                            .map(|p| line_start + p)
                            .unwrap_or(hay.len());
                        let line = &hay[line_start..line_end];
                        let hit = if *lazy {
                            finder.find(line)
                        } else {
                            rfind_bytes(line, lit)
                        };
                        if let Some(rel) = hit {
                            return Some(MatchResult {
                                full_span: (line_start, line_start + rel + lit.len()),
                                captures: Vec::new(),
                                named: Vec::new(),
                            });
                        }
                        if *anchor_start || line_end == hay.len() {
                            return None;
                        }
                        line_start = line_end + 1;
                    }
                }
            }
            RegexBackend::TrimEnds {
                class1,
                sh1,
                neg1,
                class2,
                sh2,
                neg2,
            } => {
                let hay = text.as_bytes();
                if start_byte == 0 {
                    if let Some(end) = scan_class_plus(text, hay, 0, class1, *sh1, *neg1) {
                        return Some(MatchResult {
                            full_span: (0, end),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                }
                let walk_back = |min_pos: usize, end_limit: usize| -> usize {
                    let mut cur = end_limit;
                    while cur > min_pos {
                        let prev = hay[cur - 1];
                        if prev < 0x80 {
                            if class2[prev as usize] {
                                cur -= 1;
                            } else {
                                break;
                            }
                        } else if sh2.is_none() && !*neg2 {
                            break;
                        } else if let Some(ch) = text[min_pos..cur].chars().next_back() {
                            let ok = if let Some(sh) = *sh2 {
                                match_shorthand_char(ch, sh)
                            } else {
                                true
                            };
                            if ok {
                                cur -= ch.len_utf8();
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    cur
                };
                let st = walk_back(start_byte, hay.len());
                if st < hay.len() {
                    return Some(MatchResult {
                        full_span: (st, hay.len()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                let c2_matches_nl = class2[b'\n' as usize];
                if !c2_matches_nl && hay.last() == Some(&b'\n') && hay.len() > start_byte + 1 {
                    let end_limit = hay.len() - 1;
                    let st2 = walk_back(start_byte, end_limit);
                    if st2 < end_limit {
                        return Some(MatchResult {
                            full_span: (st2, end_limit),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                }
                None
            }
            RegexBackend::LitClassSeq {
                anchor_start,
                anchor_end,
                segments,
                trailing,
                finder,
                num_caps,
            } => {
                let hay = text.as_bytes();
                let try_at = |start: usize| -> Option<MatchResult> {
                    let mut cur = start;
                    let mut captures = Vec::with_capacity(*num_caps);
                    for seg in segments {
                        if !seg.lit.is_empty() {
                            if !hay[cur..].starts_with(&seg.lit) {
                                return None;
                            }
                            cur += seg.lit.len();
                        }
                        let cap_st = cur;
                        cur = scan_class_plus(
                            text,
                            hay,
                            cur,
                            &seg.class,
                            seg.shorthand,
                            seg.neg_bracket,
                        )?;
                        if seg.capture {
                            captures.push(Some((cap_st, cur)));
                        }
                    }
                    if !trailing.is_empty() {
                        if !hay[cur..].starts_with(trailing) {
                            return None;
                        }
                        cur += trailing.len();
                    }
                    if *anchor_end
                        && !(cur == hay.len() || (cur + 1 == hay.len() && hay[cur] == b'\n'))
                    {
                        return None;
                    }
                    Some(MatchResult {
                        full_span: (start, cur),
                        captures,
                        named: Vec::new(),
                    })
                };
                if *anchor_start {
                    if start_byte != 0 {
                        return None;
                    }
                    return try_at(0);
                }
                let f = finder.as_ref()?;
                let mut scan = start_byte;
                while let Some(rel) = f.find(&hay[scan..]) {
                    let st = scan + rel;
                    if let Some(m) = try_at(st) {
                        return Some(m);
                    }
                    scan = st + 1;
                }
                None
            }
            RegexBackend::WordAltClass {
                alts,
                fb_ranges,
                first_bytes,
                min_alt_len,
                all_alts_start_word,
                leading_wb,
                trailing_wb,
                class,
                shorthand,
                neg_bracket,
            } => {
                let hay = text.as_bytes();
                let min_need = min_alt_len + 1;
                if hay.len() < start_byte + min_need {
                    return None;
                }
                let limit = hay.len() - min_need;
                let mut pos = start_byte;
                while pos <= limit {
                    while pos <= limit && !first_bytes[hay[pos] as usize] {
                        pos += 1;
                    }
                    if pos > limit {
                        return None;
                    }
                    let b0 = hay[pos];
                    if *leading_wb {
                        let prev_word = if pos == 0 {
                            false
                        } else if hay[pos - 1] < 0x80 {
                            is_ascii_word(hay[pos - 1])
                        } else {
                            text[..pos]
                                .chars()
                                .next_back()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        let cur_word = *all_alts_start_word || is_ascii_word(b0);
                        if prev_word == cur_word {
                            pos += 1;
                            continue;
                        }
                    }
                    let (lo, hi) = fb_ranges[b0 as usize];
                    let tail = &hay[pos..];
                    let mut matched_len = 0usize;
                    for alt in &alts[lo as usize..hi as usize] {
                        if tail.starts_with(alt) {
                            matched_len = alt.len();
                            break;
                        }
                    }
                    if matched_len == 0 {
                        pos += 1;
                        continue;
                    }
                    let Some(end) =
                        scan_class_plus(text, hay, pos + matched_len, class, *shorthand, *neg_bracket)
                    else {
                        pos += 1;
                        continue;
                    };
                    if *trailing_wb {
                        let prev_word = if hay[end - 1] < 0x80 {
                            is_ascii_word(hay[end - 1])
                        } else {
                            text[..end]
                                .chars()
                                .next_back()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        let next_word = if end == hay.len() {
                            false
                        } else if hay[end] < 0x80 {
                            is_ascii_word(hay[end])
                        } else {
                            text[end..]
                                .chars()
                                .next()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        if prev_word == next_word {
                            pos += 1;
                            continue;
                        }
                    }
                    return Some(MatchResult {
                        full_span: (pos, end),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                None
            }
            RegexBackend::OptionalLitPair { opt_byte, lit } => {
                let hay = text.as_bytes();
                let mut i = start_byte;
                while i + lit.len() <= hay.len() {
                    if hay[i..].starts_with(lit) {
                        let end = i + lit.len();
                        return Some(MatchResult {
                            full_span: (i, end),
                            captures: vec![Some((i, i)), Some((i, end))],
                            named: Vec::new(),
                        });
                    }
                    if hay[i] == *opt_byte
                        && i + 1 + lit.len() <= hay.len()
                        && hay[i + 1..].starts_with(lit)
                    {
                        let end = i + 1 + lit.len();
                        return Some(MatchResult {
                            full_span: (i, end),
                            captures: vec![Some((i, i + 1)), Some((i + 1, end))],
                            named: Vec::new(),
                        });
                    }
                    i += 1;
                }
                None
            }
            RegexBackend::MinRepClass {
                class,
                min_rep,
                capture,
            } => {
                let hay = text.as_bytes();
                let mut i = start_byte;
                let mut run = 0usize;
                while i < hay.len() {
                    if class[hay[i] as usize] {
                        run += 1;
                        if run == *min_rep {
                            let end = i + 1;
                            let st = end - *min_rep;
                            return Some(MatchResult {
                                full_span: (st, end),
                                captures: if *capture {
                                    vec![Some((st, end))]
                                } else {
                                    Vec::new()
                                },
                                named: Vec::new(),
                            });
                        }
                    } else {
                        run = 0;
                    }
                    i += 1;
                }
                None
            }
            RegexBackend::TwoClassCapture {
                class1,
                sep,
                class2,
                anchored_g,
                fallback,
            } => {
                if check_ascii() {
                    let (full, c1, c2) =
                        match_two_class_at(text.as_bytes(), start_byte, class1, sep, class2)?;
                    if *anchored_g && full.0 != start_byte {
                        return None;
                    }
                    Some(MatchResult {
                        full_span: full,
                        captures: vec![Some(c1), Some(c2)],
                        named: Vec::new(),
                    })
                } else {
                    let mut fb_ref = fallback.borrow_mut();
                    let re = fb_ref.get_or_insert_with(|| {
                        let raw = self.pattern.strip_prefix(r"\G").unwrap_or(&self.pattern);
                        let (norm, _, _, _, _) = normalize_perl_regex(raw, self.flags);
                        Box::new(
                            regex::RegexBuilder::new(&norm)
                                .dfa_size_limit(4 * 1024)
                                .build()
                                .expect("TwoClassCapture fallback regex"),
                        )
                    });
                    let caps = re.captures_at(text, start_byte)?;
                    let m0 = caps.get(0)?;
                    if *anchored_g && m0.start() != start_byte {
                        return None;
                    }
                    let captures = (1..caps.len())
                        .map(|i| caps.get(i).map(|m| (m.start(), m.end())))
                        .collect();
                    Some(MatchResult {
                        full_span: (m0.start(), m0.end()),
                        captures,
                        named: Vec::new(),
                    })
                }
            }
            RegexBackend::AnchoredGMini(prog) => {
                let mut m = prog.find_from(&text[start_byte..], 0, &self.capture_names)?;
                m.full_span.0 += start_byte;
                m.full_span.1 += start_byte;
                for c in &mut m.captures {
                    if let Some((s, e)) = c {
                        *s += start_byte;
                        *e += start_byte;
                    }
                }
                Some(MatchResult {
                    full_span: m.full_span,
                    captures: m.captures,
                    named: m.named,
                })
            }
            RegexBackend::AnchoredGBytes {
                re,
                first_bytes,
                has_end_anchor,
                locs,
                unicode_norm,
                fallback,
            } => {
                if check_ascii() {
                    let slice = &text.as_bytes()[start_byte..];
                    if let Some(fb) = first_bytes {
                        let b0 = *slice.first()? as usize;
                        if (fb[b0 >> 6] & (1u64 << (b0 & 63))) == 0 {
                            return None;
                        }
                    }
                    if re.captures_len() == 1 {
                        let m = re.find(slice)?;
                        return Some(MatchResult {
                            full_span: (start_byte + m.start(), start_byte + m.end()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    let mut locs_ref = locs.borrow_mut();
                    let loc = locs_ref.get_or_insert_with(|| re.capture_locations());
                    let m0 = if !*has_end_anchor && slice.len() > 256 {
                        let mf = re.find(slice)?;
                        let cap_end = (mf.end() + 1).min(slice.len());
                        re.captures_read(loc, &slice[..cap_end])?
                    } else {
                        re.captures_read(loc, slice)?
                    };
                    let ncaps = re.captures_len();
                    let mut captures = Vec::with_capacity(ncaps.saturating_sub(1));
                    let mut named = Vec::new();
                    for i in 1..ncaps {
                        let span = loc.get(i).map(|(cs, ce)| (start_byte + cs, start_byte + ce));
                        if let Some(Some(name)) = self.capture_names.get(i - 1) {
                            named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                        }
                        captures.push(span);
                    }
                    Some(MatchResult {
                        full_span: (start_byte + m0.start(), start_byte + m0.end()),
                        captures,
                        named,
                    })
                } else {
                    let mut fb_ref = fallback.borrow_mut();
                    let fb = fb_ref.get_or_insert_with(|| Utf8Fallback::build(unicode_norm));
                    fb.find_at(text, start_byte, true, &self.capture_names)
                }
            }
            RegexBackend::BytesFast {
                re,
                normalized,
                fallback,
            } => {
                if check_ascii() {
                    if re.captures_len() == 1 {
                        let m = re.find_at(text.as_bytes(), start_byte)?;
                        return Some(MatchResult {
                            full_span: (m.start(), m.end()),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    let caps = re.captures_at(text.as_bytes(), start_byte)?;
                    let m0 = caps.get(0)?;
                    let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                    let mut named = Vec::new();
                    for i in 1..caps.len() {
                        let span = caps.get(i).map(|m| (m.start(), m.end()));
                        if let Some(Some(name)) = self.capture_names.get(i - 1) {
                            named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                        }
                        captures.push(span);
                    }
                    Some(MatchResult {
                        full_span: (m0.start(), m0.end()),
                        captures,
                        named,
                    })
                } else {
                    let mut fb_ref = fallback.borrow_mut();
                    let fb = fb_ref.get_or_insert_with(|| Utf8Fallback::build(normalized));
                    fb.find_at(text, start_byte, false, &self.capture_names)
                }
            }
            RegexBackend::AsciiFast {
                re,
                mini,
                scanned_bytes,
                unicode_norm,
                fallback,
            } => {
                if !check_ascii() {
                    if !self.flags.case_insensitive {
                        if let Some(prog) = mini.as_deref() {
                            let cur = scanned_bytes.get();
                            if cur < 4096 && fallback.borrow().is_none() {
                                let next = cur.saturating_add(text.len().saturating_sub(start_byte));
                                if next <= 4096 {
                                    scanned_bytes.set(next);
                                    return prog.find_from(text, start_byte, &self.capture_names).map(|m| MatchResult {
                                        full_span: m.full_span,
                                        captures: m.captures,
                                        named: m.named,
                                    });
                                }
                                scanned_bytes.set(usize::MAX);
                            }
                        }
                    }
                    let mut fb_ref = fallback.borrow_mut();
                    let fb = fb_ref.get_or_insert_with(|| Utf8Fallback::build(unicode_norm));
                    return fb.find_at(text, start_byte, false, &self.capture_names);
                }
                if let Some(prog) = mini.as_deref() {
                    let cur = scanned_bytes.get();
                    if cur < 4096 && re.get().is_none() {
                        let next = cur.saturating_add(text.len().saturating_sub(start_byte));
                        if next <= 4096 {
                            scanned_bytes.set(next);
                            return prog.find_from(text, start_byte, &self.capture_names).map(|m| MatchResult {
                                full_span: m.full_span,
                                captures: m.captures,
                                named: m.named,
                            });
                        }
                        scanned_bytes.set(usize::MAX);
                    }
                }
                let built_opt = re.get_or_init(|| build_ascii_fast_re(unicode_norm));
                let Some(active_re) = built_opt.as_ref() else {
                    if let Some(prog) = mini.as_deref() {
                        return prog.find_from(text, start_byte, &self.capture_names).map(|m| MatchResult {
                            full_span: m.full_span,
                            captures: m.captures,
                            named: m.named,
                        });
                    }
                    return None;
                };
                if active_re.captures_len() == 1 {
                    let m = active_re.find_at(text, start_byte)?;
                    return Some(MatchResult {
                        full_span: (m.start(), m.end()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                let caps = active_re.captures_at(text, start_byte)?;
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let Some(Some(name)) = self.capture_names.get(i - 1) {
                        named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::Mini(prog) => prog.find_from(text, start_byte, &self.capture_names).map(|m| MatchResult { full_span: m.full_span, captures: m.captures, named: m.named }),
            RegexBackend::Fast(re) => {
                if re.captures_len() == 1 {
                    let m = re.find_at(text, start_byte)?;
                    return Some(MatchResult {
                        full_span: (m.start(), m.end()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                let caps = re.captures_at(text, start_byte)?;
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let Some(Some(name)) = self.capture_names.get(i - 1) {
                        named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::Fancy {
                re,
                unicode_norm,
                unicode_fallback,
            } => {
                let caps = if unicode_norm.is_none() || check_ascii() {
                    re.captures_from_pos(text, start_byte).ok()??
                } else {
                    let mut fb_ref = unicode_fallback.borrow_mut();
                    let fb = fb_ref.get_or_insert_with(|| {
                        let norm = unicode_norm.as_deref().unwrap();
                        Box::new(
                            fancy_regex::RegexBuilder::new(norm)
                                .backtrack_limit(1_000_000)
                                .delegate_size_limit(32 * 1024)
                                .delegate_dfa_size_limit(0)
                                .build()
                                .expect("Fancy UTF-8 fallback regex"),
                        )
                    });
                    fb.captures_from_pos(text, start_byte).ok()??
                };
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let Some(Some(name)) = self.capture_names.get(i - 1) {
                        named.push((name.clone(), span.map(|sp| text[sp.0..sp.1].to_owned())));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::CodeEval { .. } => None,
        }
    }

    /// Find all non-overlapping matches (for list-context `m//g`).
    #[inline]
    pub fn get_or_upgrade_ascii_re(&self, text_len: usize) -> Option<&regex::Regex> {
        match &self.backend {
            RegexBackend::Fast(re) => Some(re),
            RegexBackend::AsciiFast {
                re,
                mini,
                scanned_bytes,
                unicode_norm,
                ..
            } => {
                if let Some(opt) = re.get() {
                    return opt.as_ref();
                }
                if mini.is_some() {
                    let cur = scanned_bytes.get();
                    if cur < 4096 {
                        let next = cur.saturating_add(text_len);
                        if next <= 4096 {
                            scanned_bytes.set(next);
                            return None;
                        }
                    }
                }
                scanned_bytes.set(usize::MAX);
                re.get_or_init(|| build_ascii_fast_re(unicode_norm)).as_ref()
            }
            _ => None,
        }
    }

    pub fn find_all(&self, text: &str) -> Vec<MatchResult> {
        match &self.backend {
            RegexBackend::AltRepeat {
                alts,
                first_bytes,
                fb_bytes,
                fb_len,
                min_rep,
                max_rep,
            } => {
                let hay = text.as_bytes();
                let mut results = Vec::new();
                let mut pos = 0usize;
                let max_r = max_rep.unwrap_or(usize::MAX);
                while pos < hay.len() {
                    let cand = match *fb_len {
                        1 => memchr::memchr(fb_bytes[0], &hay[pos..]).map(|r| pos + r),
                        2 => memchr::memchr2(fb_bytes[0], fb_bytes[1], &hay[pos..]).map(|r| pos + r),
                        3 => memchr::memchr3(fb_bytes[0], fb_bytes[1], fb_bytes[2], &hay[pos..])
                            .map(|r| pos + r),
                        _ => {
                            let mut p = pos;
                            while p < hay.len() && !first_bytes[hay[p] as usize] {
                                p += 1;
                            }
                            if p < hay.len() { Some(p) } else { None }
                        }
                    };
                    let Some(st) = cand else {
                        break;
                    };
                    let mut cur = st;
                    let mut reps = 0usize;
                    while reps < max_r && cur < hay.len() && first_bytes[hay[cur] as usize] {
                        let tail = &hay[cur..];
                        let mut matched_len = 0usize;
                        for alt in alts {
                            if tail.starts_with(alt) {
                                matched_len = alt.len();
                                break;
                            }
                        }
                        if matched_len == 0 {
                            break;
                        }
                        cur += matched_len;
                        reps += 1;
                    }
                    if reps >= *min_rep {
                        results.push(MatchResult {
                            full_span: (st, cur),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                        pos = if cur == st { st + 1 } else { cur };
                    } else {
                        pos = st + 1;
                    }
                }
                return results;
            }
            RegexBackend::WordAltClass {
                alts,
                fb_ranges,
                first_bytes,
                min_alt_len,
                all_alts_start_word,
                leading_wb,
                trailing_wb,
                class,
                shorthand,
                neg_bracket,
            } => {
                let hay = text.as_bytes();
                let mut results = Vec::new();
                let min_need = min_alt_len + 1;
                if hay.len() < min_need {
                    return results;
                }
                let limit = hay.len() - min_need;
                let mut pos = 0usize;
                while pos <= limit {
                    while pos <= limit && !first_bytes[hay[pos] as usize] {
                        pos += 1;
                    }
                    if pos > limit {
                        break;
                    }
                    let b0 = hay[pos];
                    if *leading_wb {
                        let prev_word = if pos == 0 {
                            false
                        } else if hay[pos - 1] < 0x80 {
                            is_ascii_word(hay[pos - 1])
                        } else {
                            text[..pos]
                                .chars()
                                .next_back()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        let cur_word = *all_alts_start_word || is_ascii_word(b0);
                        if prev_word == cur_word {
                            pos += 1;
                            continue;
                        }
                    }
                    let (lo, hi) = fb_ranges[b0 as usize];
                    let tail = &hay[pos..];
                    let mut matched_len = 0usize;
                    for alt in &alts[lo as usize..hi as usize] {
                        if tail.starts_with(alt) {
                            matched_len = alt.len();
                            break;
                        }
                    }
                    if matched_len == 0 {
                        pos += 1;
                        continue;
                    }
                    let Some(end) =
                        scan_class_plus(text, hay, pos + matched_len, class, *shorthand, *neg_bracket)
                    else {
                        pos += 1;
                        continue;
                    };
                    if *trailing_wb {
                        let prev_word = if hay[end - 1] < 0x80 {
                            is_ascii_word(hay[end - 1])
                        } else {
                            text[..end]
                                .chars()
                                .next_back()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        let next_word = if end == hay.len() {
                            false
                        } else if hay[end] < 0x80 {
                            is_ascii_word(hay[end])
                        } else {
                            text[end..]
                                .chars()
                                .next()
                                .map(is_perl_word_char)
                                .unwrap_or(false)
                        };
                        if prev_word == next_word {
                            pos += 1;
                            continue;
                        }
                    }
                    results.push(MatchResult {
                        full_span: (pos, end),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                    pos = end;
                }
                return results;
            }
            RegexBackend::BytesFast { re, .. } if text.is_ascii() && re.captures_len() == 1 => {
                return re
                    .find_iter(text.as_bytes())
                    .map(|m| MatchResult {
                        full_span: (m.start(), m.end()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    })
                    .collect();
            }
            RegexBackend::AsciiFast { .. } if text.is_ascii() => {
                if let Some(active_re) = self.get_or_upgrade_ascii_re(text.len()) {
                    if active_re.captures_len() == 1 {
                        return active_re
                            .find_iter(text)
                            .map(|m| MatchResult {
                                full_span: (m.start(), m.end()),
                                captures: Vec::new(),
                                named: Vec::new(),
                            })
                            .collect();
                    }
                }
            }
            RegexBackend::Fast(re) if re.captures_len() == 1 => {
                return re
                    .find_iter(text)
                    .map(|m| MatchResult {
                        full_span: (m.start(), m.end()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    })
                    .collect();
            }
            _ => {}
        }
        let mut results = Vec::new();
        let mut pos = 0;
        let text_is_ascii = Some(text.is_ascii());
        while let Some(m) = self.find_from_ascii(text, pos, text_is_ascii) {
            let next = if m.full_span.1 == m.full_span.0 {
                // Advance one char on zero-width match to avoid infinite loop
                if m.full_span.1 >= text.len() {
                    results.push(m);
                    break;
                }
                text[m.full_span.1..]
                    .chars()
                    .next()
                    .map(|c| m.full_span.1 + c.len_utf8())
                    .unwrap_or(text.len() + 1)
            } else {
                m.full_span.1
            };
            results.push(m);
            pos = next;
        }
        results
    }

    /// Split `text` with Perl `split` semantics (preserving leading empty fields,
    /// stripping trailing empty fields when `limit == 0`).
    pub fn split_perl(&self, text: &str, limit: i64) -> Vec<String> {
        if text.is_empty() && limit <= 0 {
            return Vec::new();
        }
        if self.pattern.is_empty() {
            let max_parts = if limit > 0 { limit as usize } else { usize::MAX };
            let mut parts = Vec::new();
            let mut pos = 0usize;
            while parts.len() + 1 < max_parts && pos < text.len() {
                let ch = text[pos..].chars().next().unwrap();
                parts.push(ch.to_string());
                pos += ch.len_utf8();
            }
            if pos < text.len() {
                parts.push(text[pos..].to_owned());
            } else if limit < 0 {
                parts.push(String::new());
            }
            return parts;
        }
        let mut parts = Vec::new();
        let mut field_start = 0usize;
        let mut search_pos = 0usize;
        let max_parts = if limit > 0 { limit as usize } else { usize::MAX };

        while parts.len() + 1 < max_parts && search_pos <= text.len() {
            let Some(m) = self.find_from(text, search_pos) else {
                break;
            };
            if m.full_span.0 == m.full_span.1 && m.full_span.0 == field_start && field_start == 0 && search_pos == 0 {
                // Zero-width match at start of string (e.g. split(/^/, $s)): skip without consuming char 0.
                if search_pos >= text.len() {
                    break;
                }
                search_pos += text[search_pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                continue;
            }
            parts.push(text[field_start..m.full_span.0].to_owned());
            for cap in &m.captures {
                if let Some((cs, ce)) = cap {
                    parts.push(text[*cs..*ce].to_owned());
                } else {
                    parts.push(String::new());
                }
            }
            field_start = m.full_span.1;
            if m.full_span.1 == m.full_span.0 {
                if m.full_span.1 >= text.len() {
                    break;
                }
                search_pos = m.full_span.1
                    + text[m.full_span.1..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(1);
            } else {
                search_pos = m.full_span.1;
            }
        }

        if field_start <= text.len() {
            parts.push(text[field_start..].to_owned());
        }

        if limit == 0 {
            while parts.last().map(|s| s.is_empty()).unwrap_or(false) {
                parts.pop();
            }
        }
        parts
    }
}

/// Bounded LRU-ish FIFO regex cache so dynamic `/$var/` loops never leak memory.
pub struct RegexCache {
    map: FxHashMap<(String, u16), Rc<CompiledRegex>>,
    order: VecDeque<(String, u16)>,
    max_entries: usize,
}

impl Default for RegexCache {
    fn default() -> Self {
        Self::new(MAX_REGEX_CACHE)
    }
}

impl RegexCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: FxHashMap::default(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    pub fn get_or_compile(
        &mut self,
        pattern: &str,
        flags: RegexFlags,
    ) -> Result<Rc<CompiledRegex>, String> {
        let key = (pattern.to_owned(), flags.cache_key());
        if let Some(rx) = self.map.get(&key) {
            return Ok(Rc::clone(rx));
        }
        let compiled = Rc::new(CompiledRegex::compile(pattern, flags)?);
        if self.order.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, Rc::clone(&compiled));
        Ok(compiled)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

/// Decode one escaped unit in a `tr///` spec (`\n`, `\xHH`, `\\`, etc.).
fn decode_tr_escape_chars(chars: &[char], i: &mut usize) -> char {
    *i += 1;
    match chars[*i] {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'f' => '\x0c',
        'b' => '\x08',
        'a' => '\x07',
        'e' => '\x1b',
        'x' => {
            if *i + 2 < chars.len() {
                if let (Some(h1), Some(h2)) = (chars[*i + 1].to_digit(16), chars[*i + 2].to_digit(16)) {
                    *i += 2;
                    return char::from_u32((h1 << 4) | h2).unwrap_or('\0');
                }
            }
            '\0'
        }
        other => other,
    }
}

/// Expand a classic Perl transliteration spec (`a-z`, `\n`, `\x00-\x1f`, `\-`, etc.) into a `Vec<char>`.
pub fn expand_tr_spec(spec: &str) -> Vec<char> {
    let mut out = Vec::new();
    let chars: Vec<char> = spec.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = if chars[i] == '\\' && i + 1 < chars.len() {
            decode_tr_escape_chars(&chars, &mut i)
        } else {
            chars[i]
        };

        if i + 2 < chars.len() && chars[i + 1] == '-' {
            let end_c = if chars[i + 2] == '\\' && i + 3 < chars.len() {
                i += 2;
                decode_tr_escape_chars(&chars, &mut i)
            } else {
                i += 2;
                chars[i]
            };
            let start_u = c as u32;
            let end_u = end_c as u32;
            if start_u <= end_u {
                for code in start_u..=end_u {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

#[inline]
fn decode_tr_escape_ascii(bytes: &[u8], i: &mut usize) -> Option<u8> {
    *i += 1;
    let b = match bytes[*i] {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'f' => 0x0c,
        b'b' => 0x08,
        b'a' => 0x07,
        b'e' => 0x1b,
        b'x' => {
            if *i + 2 < bytes.len() {
                let h1 = (bytes[*i + 1] as char).to_digit(16);
                let h2 = (bytes[*i + 2] as char).to_digit(16);
                if let (Some(d1), Some(d2)) = (h1, h2) {
                    let v = ((d1 << 4) | d2) as u8;
                    if v >= 128 {
                        return None;
                    }
                    *i += 2;
                    v
                } else {
                    0
                }
            } else {
                0
            }
        }
        other => other,
    };
    Some(b)
}

#[inline]
fn expand_tr_ascii_stack(spec: &str, out: &mut [u8; 256]) -> Option<usize> {
    let bytes = spec.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut len = 0usize;
    while i < n {
        let c = if bytes[i] == b'\\' && i + 1 < n {
            decode_tr_escape_ascii(bytes, &mut i)?
        } else {
            bytes[i]
        };
        if i + 2 < n && bytes[i + 1] == b'-' {
            let end_c = if bytes[i + 2] == b'\\' && i + 3 < n {
                i += 2;
                decode_tr_escape_ascii(bytes, &mut i)?
            } else {
                i += 2;
                bytes[i]
            };
            if c <= end_c {
                for code in c..=end_c {
                    if len >= 256 {
                        return None;
                    }
                    out[len] = code;
                    len += 1;
                }
            }
        } else {
            if len >= 256 {
                return None;
            }
            out[len] = c;
            len += 1;
        }
        i += 1;
    }
    Some(len)
}

/// Fast zero-allocation count-only `tr/SEARCH//` (no replacement, no `/d`, no `/s`).
pub fn count_tr_only(input: &str, search: &str, flags: RegexFlags) -> usize {
    if input.is_ascii() && search.is_ascii() {
        let mut s_buf = [0u8; 256];
        if let Some(s_len) = expand_tr_ascii_stack(search, &mut s_buf) {
            let mut table = [false; 128];
            for &c in &s_buf[..s_len] {
                table[c as usize] = true;
            }
            let mut count = 0usize;
            if flags.translit_comp {
                for &b in input.as_bytes() {
                    if !table[b as usize] {
                        count += 1;
                    }
                }
            } else {
                for &b in input.as_bytes() {
                    if table[b as usize] {
                        count += 1;
                    }
                }
            }
            return count;
        }
    }
    let (_, count) = apply_tr(input, search, "", flags);
    count
}

pub fn apply_tr(input: &str, search: &str, replace: &str, flags: RegexFlags) -> (String, usize) {
    // Fast ASCII stack-table path: zero FxHashMap / Vec<char> allocation.
    if input.is_ascii() && search.is_ascii() && replace.is_ascii() {
        let mut s_buf = [0u8; 256];
        let mut r_buf = [0u8; 256];
        if let (Some(s_len), Some(r_len)) = (
            expand_tr_ascii_stack(search, &mut s_buf),
            expand_tr_ascii_stack(replace, &mut r_buf),
        ) {
            // 0xFF = not in search, 0xFE = delete (/d), 0..127 = mapped byte
            let mut map = [0xFFu8; 128];
            let last_r = if r_len > 0 { Some(r_buf[r_len - 1]) } else { None };
            for idx in 0..s_len {
                let sc = s_buf[idx] as usize;
                if map[sc] == 0xFF {
                    map[sc] = if idx < r_len {
                        r_buf[idx]
                    } else if flags.translit_del {
                        0xFE
                    } else {
                        last_r.unwrap_or(s_buf[idx])
                    };
                }
            }
            let mut out = Vec::with_capacity(input.len());
            let mut count = 0usize;
            let mut last_emitted: u8 = 0xFF;
            for &b in input.as_bytes() {
                let m = map[b as usize];
                if flags.translit_comp {
                    if m == 0xFF {
                        count += 1;
                        if flags.translit_del {
                            continue;
                        }
                        let rep = last_r.unwrap_or(b);
                        if flags.translit_squash && last_emitted == rep {
                            continue;
                        }
                        out.push(rep);
                        last_emitted = rep;
                    } else {
                        out.push(b);
                        last_emitted = b;
                    }
                } else if m != 0xFF {
                    count += 1;
                    if m == 0xFE {
                        continue;
                    }
                    if flags.translit_squash && last_emitted == m {
                        continue;
                    }
                    out.push(m);
                    last_emitted = m;
                } else {
                    out.push(b);
                    last_emitted = b;
                }
            }
            return (unsafe { String::from_utf8_unchecked(out) }, count);
        }
    }

    let s_chars = expand_tr_spec(search);
    let r_chars = expand_tr_spec(replace);
    let mut map: FxHashMap<char, Option<char>> = FxHashMap::default();

    for (idx, &sc) in s_chars.iter().enumerate() {
        let rc = if idx < r_chars.len() {
            Some(r_chars[idx])
        } else if flags.translit_del {
            None
        } else {
            r_chars.last().copied().or(Some(sc))
        };
        map.entry(sc).or_insert(rc);
    }

    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut last_emitted: Option<char> = None;

    for ch in input.chars() {
        let in_search = map.contains_key(&ch);
        if flags.translit_comp {
            if !in_search {
                count += 1;
                if flags.translit_del {
                    continue;
                }
                let replacement = r_chars.last().copied().unwrap_or(ch);
                if flags.translit_squash && last_emitted == Some(replacement) {
                    continue;
                }
                out.push(replacement);
                last_emitted = Some(replacement);
            } else {
                out.push(ch);
                last_emitted = Some(ch);
            }
        } else if let Some(&replacement_opt) = map.get(&ch) {
            count += 1;
            match replacement_opt {
                None => continue, // /d delete
                Some(replacement) => {
                    if flags.translit_squash && last_emitted == Some(replacement) {
                        continue;
                    }
                    out.push(replacement);
                    last_emitted = Some(replacement);
                }
            }
        } else {
            out.push(ch);
            last_emitted = Some(ch);
        }
    }

    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m_str<'a>(pat: &str, flags: &str, subj: &'a str) -> Option<&'a str> {
        let rx = CompiledRegex::compile(pat, RegexFlags::from_str(flags)).expect("compile");
        rx.find_from(subj, 0).map(|m| &subj[m.full_span.0..m.full_span.1])
    }

    fn m_cap<'a>(pat: &str, flags: &str, subj: &'a str, g: usize) -> Option<&'a str> {
        let rx = CompiledRegex::compile(pat, RegexFlags::from_str(flags)).expect("compile");
        let m = rx.find_from(subj, 0)?;
        m.captures.get(g - 1).copied().flatten().map(|(s, e)| &subj[s..e])
    }

    #[test]
    fn perl_escapes_and_classes() {
        // \N (even under /s)
        assert_eq!(m_str(r"a\Nc", "", "abc"), Some("abc"));
        assert_eq!(m_str(r"a\Nc", "s", "a\nc"), None);
        assert_eq!(m_str(r"((?s)b.)c(?!\N)", "", "a\nb\nc\n"), Some("b\nc"));
        // \R, \v, \V, \h, \H, \X
        assert_eq!(m_cap(r"foo(\R)bar", "", "foo\r\nbar", 1), Some("\r\n"));
        assert_eq!(m_str(r"^\R\x0A$", "", "\r\n"), None);
        assert_eq!(m_cap(r"(\V+)(\v)", "", "foo\r\n\u{85}bar", 1), Some("foo"));
        assert_eq!(m_cap(r"(\H+)(\h)", "", "foo\t\u{A0}bar", 2), Some("\t"));
        assert_eq!(m_str(r"a?\X", "", "a\u{100}"), Some("a\u{100}"));
        // \cX control chars
        assert_eq!(m_str(r"\c@", "", "\0"), Some("\0"));
        assert_eq!(m_str(r"\c[", "", "\x1b"), Some("\x1b"));
        assert_eq!(m_str(r"\c\X", "", "\x1cX"), Some("\x1cX"));
        // \Z zero-width & \K keep
        assert_eq!(m_str(r".*\Z", "", "foo\n"), Some("foo"));
        assert_eq!(m_str(r"foo\Kbar", "", "foobar"), Some("bar"));
        // \b{gcb|lb|sb|wb} and \B{...}
        assert_eq!(m_str(r"\b{gcb}", "", ""), None);
        assert_eq!(m_str(r"\B{gcb}", "", ""), Some(""));
        assert_eq!(m_str(r"\b{ wb }", "", ""), None);
        assert_eq!(m_str(r"\B{ wb }", "", ""), Some(""));
        // Octal escapes inside & outside [...]
        assert_eq!(m_str(r"\400", "", "\u{100}"), Some("\u{100}"));
        assert_eq!(m_str(r"[a\400]", "", "\u{100}"), Some("\u{100}"));
        assert_eq!(m_str(r"[\006]", "", "6\0"), None);
        assert_eq!(m_str(r"[\0005]", "", "\05"), Some("\0"));
        // Bracket class edge cases & /xx & /aa
        assert_eq!(m_cap(r"([[:]+)", "", "a:[b]:", 1), Some(":["));
        assert_eq!(m_str(r"[a[:]b[:c]", "", "abc"), Some("abc"));
        assert_eq!(m_str(r"[ ^ a b ]", "xx", "a"), None);
        assert_eq!(m_str(r"[ ^ a b ]", "xx", "A"), Some("A"));
        assert_eq!(m_str(r"s", "aia", "\u{17F}"), None);
        assert_eq!(m_str(r"(?aia:s)", "", "\u{17F}"), None);
        // Unicode POSIX & /m ^
        assert_eq!(m_str(r"[[:^cntrl:]]+", "u", "a\u{80}"), Some("a"));
        assert_eq!(m_str(r"[[:graph:]]", "", "\u{377}"), Some("\u{377}"));
        assert_eq!(m_str(r"[[:graph:]]", "", "\u{378}"), None);
        assert_eq!(m_str(r"[[:print:]]", "", "\u{378}"), None);
        assert_eq!(m_str(r"[[:ascii:]]", "i", "\u{212A}"), None);
        assert_eq!(m_str(r"b\s^", "m", "a\nb\n"), None);
        // Quantifiers `{, 2 }` and `{37,17}` literal
        assert_eq!(m_str(r".{, 2 }", "", "a"), Some("a"));
        assert_eq!(m_str(r"((def){37,17})?ABC", "", "ABC"), Some("ABC"));
    }

    #[test]
    fn perl_vm_recursion_conditionals_lookbehind_verbs_and_backrefs() {
        // Variable-length lookbehind
        assert_eq!(m_str(r"(?<=af?)b", "", "ab"), Some("b"));
        assert_eq!(m_str(r"(?<![cd]e{0,254})b", "", "dbcb"), None);
        assert_eq!(m_str(r"(?iu)(?<=\xdf)hbase", "", "sshbase"), Some("hbase"));
        assert_eq!(m_cap(r"(?=xy(?<=(aaxyz?)))", "", "..aaxy..", 1), Some("aaxy"));
        // Conditionals
        assert_eq!(m_str(r"(?(1)a|b)", "", "a"), None);
        assert_eq!(m_str(r"(?(1)b|a)", "", "a"), Some("a"));
        assert_eq!(m_str(r"(?(?!a)b|a)", "", "a"), Some("a"));
        assert_eq!(m_str(r"(?<A>foo)?(?(1)bar|nada)", "", "foo-barnada"), Some("nada"));
        assert_eq!(m_cap(r"(?<A>foo(?(R)bar))?(?1)", "", "foofoobar", 1), Some("foo"));
        assert_eq!(m_str(r"(?1)(?(DEFINE)(blah))", "", "blah"), Some("blah"));
        // Subpattern calls & recursion
        assert_eq!(m_cap(r"^(<(?:[^<>]+|(?1))*>)$", "", "<<><<<><>>>>", 1), Some("<<><<<><>>>>"));
        assert_eq!(m_str(r"aa$|a(?R)a|a", "", "aaa"), Some("aaa"));
        assert_eq!(m_str(r"(?:\1|a)([bcd])\1(?:(?R)|e)\1", "", "abbaccaddedcb"), Some("abbaccaddedcb"));
        assert_eq!(m_str(r"(a)(?:(?-1)|(?+1))(b)", "", "aab"), Some("aab"));
        // Loop-updated & forward backrefs + nested optional capture clearing + empty-loop guard
        assert_eq!(m_cap(r"^(a\1?){4}$", "", "aaaaaaaaaa", 1), Some("aaaa"));
        assert_eq!(m_cap(r"^(a\1?){4}$", "", "aaaaaa", 1), Some("aa"));
        assert_eq!(m_str(r"((\3|b)\2(a)){2,}", "", "bbaababbabaaaaabbaaaabba"), Some("bbaaaabba"));
        assert_eq!(m_cap(r"^(a(b)?)+$", "", "aba", 2), None);
        assert_eq!(m_cap(r"(?:r?)*?r|(.{2,4})", "", "abcde", 1), Some("abcd"));
        // Backtracking verbs
        assert_eq!(m_str(r"a*(*FAIL)", "", "aaaab"), None);
        assert_eq!(m_cap(r"(A(A|B(*ACCEPT)|C)D)(E)", "", "AB", 1), Some("AB"));
        assert_eq!(m_str(r"(A(*PRUNE)B|A(*PRUNE)C)", "", "AC"), None);
        assert_eq!(m_str(r"A+?(*THEN)BC", "", "AAABC"), Some("ABC"));
        // Security: huge quantifier still rejected, compact `\W{11}` allowed
        assert!(CompiledRegex::compile("(a|b){1,50000}", RegexFlags::default()).is_err());
        assert_eq!(m_str(r"^\W{11}", "a", "\u{10FFFF}".repeat(10).as_str()), None);
    }
}
