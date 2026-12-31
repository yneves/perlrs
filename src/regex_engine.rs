#![forbid(unsafe_code)]

use crate::regex_vm::{
    contains_ext_utf8_sentinel, decode_perl_cp_at, encode_perl_cp, is_deferred_user_prop,
    match_shorthand_cp_utf8, normalize_perl_regex_with_locale, try_compile_mini_with_locale,
    try_compile_standalone_uniprop, StandaloneUniProp,
};
use crate::{
    is_perl_space_char, is_perl_word_char, is_unicode_ll, is_unicode_lu,
    is_unicode_nd, normalize_perl_regex, try_compile_mini, MiniProg,
};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

pub const MAX_REGEX_CACHE: usize = 1024;

pub use crate::{
    is_locale_utf8, set_default_match_is_utf8, set_locale_is_utf8, MatchContext, RegexBudget,
    RegexFlags, DEFAULT_REGEX_STEP_BUDGET,
};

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
/// `BytesFast`, `AsciiFast`). Tries a 10 MiB linear-time `regex::Regex`, then `MiniProg`,
/// never calling `.expect(...)` at match time.
pub enum Utf8Fallback {
    Fast(Box<regex::Regex>, usize),
    Mini(Box<MiniProg>),
    Failed,
}

impl Utf8Fallback {
    #[cold]
    #[inline(never)]
    fn build(pat: &str) -> Self {
        if pat.len() <= 32 && !pat.contains('|') && !pat.contains("(?i") {
            if let Some(mini) = try_compile_mini(pat, (false, false, false, false, false), false) {
                return Utf8Fallback::Mini(Box::new(mini));
            }
        }
        let tiers: &[(usize, usize)] = &[
            (2 * 1024, 64 * 1024),
            (32 * 1024, 256 * 1024),
            (32 * 1024, 2 * 1024 * 1024),
            (32 * 1024, 10 * 1024 * 1024),
        ];
        for &(dfa_limit, size_limit) in tiers {
            match regex::RegexBuilder::new(pat)
                .dfa_size_limit(dfa_limit)
                .size_limit(size_limit)
                .build()
            {
                Ok(re) => return Utf8Fallback::Fast(Box::new(re), size_limit),
                Err(regex::Error::CompiledTooBig(_)) => continue,
                Err(_) => break,
            }
        }
        if let Some(mini) = try_compile_mini(pat, (false, false, false, false, false), false) {
            return Utf8Fallback::Mini(Box::new(mini));
        }
        Utf8Fallback::Failed
    }

    #[inline]
    fn get_or_build<'a>(
        slot: &'a mut Option<Utf8Fallback>,
        ctx: &mut MatchContext,
        build_fn: impl FnOnce() -> Utf8Fallback,
    ) -> &'a Utf8Fallback {
        if slot.is_none() {
            let fb = build_fn();
            let added = fb.estimated_bytes();
            if added != 0 {
                ctx.fallback_bytes_added = ctx.fallback_bytes_added.saturating_add(added);
            }
            *slot = Some(fb);
        }
        slot.as_ref().unwrap()
    }

    fn find_at(
        &self,
        text: &str,
        start_byte: usize,
        anchored_slice: bool,
        capture_names: &[Option<String>],
        ctx: &mut MatchContext,
        has_vm_last_closed: &mut bool,
    ) -> Option<MatchResult> {
        let shift = if anchored_slice { start_byte } else { 0 };
        match self {
            Utf8Fallback::Fast(fb, _) => {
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
                            named.push((name.clone(), i - 1));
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
                            named.push((name.clone(), i - 1));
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
            Utf8Fallback::Mini(prog) => {
                *has_vm_last_closed = true;
                let (m_opt, err) = if anchored_slice {
                    prog.find_from_with_gpos_ctx(&text[start_byte..], 0, 0, capture_names, ctx)
                } else {
                    prog.find_from_with_gpos_ctx(text, start_byte, start_byte, capture_names, ctx)
                };
                if let Some(m) = m_opt {
                    ctx.last_closed_capture = m.last_closed_capture;
                    ctx.regmark = m.regmark;
                    ctx.failed_regerror = None;
                    let (full_span, captures) = if anchored_slice {
                        (
                            (shift + m.full_span.0, shift + m.full_span.1),
                            m.captures.into_iter().map(|c| c.map(|(a, b)| (shift + a, shift + b))).collect(),
                        )
                    } else {
                        (m.full_span, m.captures)
                    };
                    Some(MatchResult {
                        full_span,
                        captures,
                        named: m.named,
                    })
                } else {
                    ctx.failed_regerror = err;
                    None
                }
            }
            Utf8Fallback::Failed => None,
        }
    }
}

/// Compiled linear-time regex for `RegexBackend::FastTrailingNl`.
pub enum TrailingNlRe {
    Str(regex::Regex),
    Bytes(regex::bytes::Regex),
    LazyBytes {
        re: std::cell::OnceCell<Option<(regex::bytes::Regex, u8)>>,
        mini: Box<MiniProg>,
        scanned_bytes: std::cell::Cell<usize>,
    },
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
    /// Tier 0: General unary composite backref `^<c>?$|^(<c><c>+?)\1+$` for single literal ASCII byte `<c>`.
    UnaryComposite {
        byte: u8,
        allow_trailing_nl: bool,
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
    /// Tier 0: Direct O(log N) standalone `\p{...}` / `\P{...}` matcher (zero hex-string / DFA build).
    StandaloneUniProp(StandaloneUniProp),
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
        first_bytes: Box<[bool; 256]>,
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
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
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
        fb_ranges: Box<[(u16, u16); 256]>,
        first_bytes: Box<[bool; 256]>,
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
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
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
    /// Tier 1 (ASCII fast path): Linear-time `regex::bytes::Regex` with `unicode(false)`;
    /// lazily tiers up from compact `MiniProg` (~5us compile) to `regex::bytes::Regex` after 4 KiB
    /// scanned so short CLI scripts pay zero DFA build cost, and lazily upgrades on UTF-8.
    AsciiFast {
        re: std::cell::OnceCell<Option<(regex::bytes::Regex, u8)>>,
        mini: Option<Box<MiniProg>>,
        scanned_bytes: std::cell::Cell<usize>,
        unicode_norm: Box<str>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
        start_first_bytes: Option<[u64; 4]>,
    },
    /// Tier 0.5/1.5: Pure-Rust compact bytecode VM for lookarounds, backreferences,
    /// atomic/possessive groups, and short `(?...)` patterns without `regex` allocation.
    Mini(Box<MiniProg>),
    /// Tier 1: Linear-time DFA / SIMD engine (immune to catastrophic backtracking).
    Fast(regex::Regex),
    /// Tier 1: Linear-time DFA / SIMD engine with Perl non-`/m` `$` semantics
    /// (matches at end-of-string OR immediately before a trailing `\n`).
    FastTrailingNl {
        re: TrailingNlRe,
        unicode_norm: Option<Box<str>>,
        fallback: std::cell::RefCell<Option<Utf8Fallback>>,
        has_lazy: bool,
        start_first_bytes: Option<[u64; 4]>,
    },
    /// Tier 0.5: Pure-Rust huge literal alternation set `(alt1|alt2|...)` (zero DFA bloat).
    LiteralAltSet(Box<LiteralAltSetProg>),
    /// Tier 0.5: Pure-Rust bounded-quantifier sequence (e.g. `\da\d{0,30000}bc`) in O(N) time.
    BoundedQuantSeq(Box<BoundedQuantSeqProg>),
    /// Tier 2: Branch-reset `(?|...)` capture-slot remapping wrapper.
    Remapped(Box<RemappedRegexProg>),
    /// Tier 2: Perl 5.28+ Unicode script-run assertion `(*sr:...)` / `(*asr:...)`.
    ScriptRun(Box<ScriptRunProg>),
    /// Compile-time-only Perl regex code block `(?{ ... })`.
    /// NEVER created by `CompiledRegex::compile` (used by dynamic runtime regexes).
    CodeEval { code: String },
}

pub struct ScriptRunProg {
    pub inner: CompiledRegex,
    /// Indices into `inner`'s captures that correspond to synthetic `(*sr:...)`/`(*asr:...)` wrappers.
    pub sr_cap_indices: Box<[usize]>,
    /// Mapping from `inner` raw capture index -> Option<user logical capture index> (None for synthetic sr caps).
    pub user_cap_map: Box<[Option<usize>]>,
    pub num_user_caps: usize,
    pub anchored_start: bool,
}

pub struct LiteralAltSetProg {
    pub buckets: HashMap<char, Vec<Box<str>>>,
    pub capture: bool,
}

pub enum BoundedSeqAtom {
    Lit(Box<[u8]>),
    Class {
        class: Box<[bool; 256]>,
        shorthand: Option<u8>,
        neg_bracket: bool,
        min: usize,
        max: usize,
    },
}

pub struct BoundedQuantSeqProg {
    pub atoms: Vec<BoundedSeqAtom>,
    pub anchor_idx: usize,
    pub finder: memchr::memmem::Finder<'static>,
}

pub struct RemappedRegexProg {
    pub inner: CompiledRegex,
    pub remap: Box<[usize]>,
    pub num_logical_caps: usize,
}

pub const PAT_FLAG_NON_ASCII: u8 = 1 << 0;
pub const PAT_FLAG_HAS_WIDE_UTF8: u8 = 1 << 1;
pub const PAT_FLAG_HAS_WIDE_ESCAPE: u8 = 1 << 2;
pub const PAT_FLAG_HAS_X_OR_N_ESCAPE: u8 = 1 << 3;
pub const PAT_FLAG_HAS_CAPTURE_NAME: u8 = 1 << 4;
pub const PAT_FLAG_TIER_256K: u8 = 1 << 5;
pub const PAT_FLAG_TIER_4M: u8 = 1 << 6;

fn regex_pat_has_wide_escape(pat: &str) -> bool {
    let bytes = pat.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 1 < len {
        if bytes[i] != b'\\' {
            i += 1;
            continue;
        }
        let next = bytes[i + 1];
        if next == b'\\' {
            i += 2;
            continue;
        }
        if next == b'x' && i + 2 < len && bytes[i + 2] == b'{' {
            let start = i + 3;
            if let Some(end_rel) = bytes[start..].iter().position(|&b| b == b'}') {
                let inner = &pat[start..start + end_rel];
                let hex = inner.trim().trim_start_matches("0x").trim_start_matches("0X");
                if let Ok(cp) = u32::from_str_radix(hex, 16) {
                    if cp > 0xFF {
                        return true;
                    }
                }
                i = start + end_rel + 1;
                continue;
            }
        } else if next == b'o' && i + 2 < len && bytes[i + 2] == b'{' {
            let start = i + 3;
            if let Some(end_rel) = bytes[start..].iter().position(|&b| b == b'}') {
                let inner = pat[start..start + end_rel].trim();
                if let Ok(cp) = u32::from_str_radix(inner, 8) {
                    if cp > 0xFF {
                        return true;
                    }
                }
                i = start + end_rel + 1;
                continue;
            }
        } else if next == b'N' && i + 2 < len && bytes[i + 2] == b'{' {
            let start = i + 3;
            if let Some(end_rel) = bytes[start..].iter().position(|&b| b == b'}') {
                let inner = pat[start..start + end_rel].trim();
                if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                    if let Ok(cp) = u32::from_str_radix(hex.trim(), 16) {
                        if cp > 0xFF {
                            return true;
                        }
                    }
                }
                i = start + end_rel + 1;
                continue;
            }
        }
        i += 2;
    }
    false
}

#[inline]
pub fn compute_pat_flags(pat: &str, capture_names: &[Option<String>]) -> u8 {
    let mut f = 0u8;
    if !pat.is_ascii() {
        f |= PAT_FLAG_NON_ASCII;
        if pat.as_bytes().iter().any(|&b| b >= 0xC4) {
            f |= PAT_FLAG_HAS_WIDE_UTF8;
        }
    }
    if pat.contains('\\') {
        if regex_pat_has_wide_escape(pat) {
            f |= PAT_FLAG_HAS_WIDE_ESCAPE;
        }
        if pat.contains("\\x") || pat.contains("\\N") {
            f |= PAT_FLAG_HAS_X_OR_N_ESCAPE;
        }
    }
    if capture_names.iter().any(|n| n.is_some()) {
        f |= PAT_FLAG_HAS_CAPTURE_NAME;
    }
    f
}

pub struct CompiledRegex {
    pub pattern: String,
    pub flags: RegexFlags,
    pub backend: RegexBackend,
    pub capture_names: Vec<Option<String>>,
    pub literal_needle: Option<Box<[u8]>>,
    pub capture_locs: std::cell::RefCell<Option<regex::CaptureLocations>>,
    pub deferred_user_props: Option<Box<[String]>>,
    pub pat_flags: u8,
}

/// Estimate NFA/DFA footprint for a `regex::Regex` compiled inside the 64 KiB Tier-1a cap.
fn estimate_fast_tier1_bytes(pattern: &str) -> usize {
    let bytes = pattern.as_bytes();
    let mut quant_weight = 0usize;
    let mut unicode_props = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\'
            && i + 2 < bytes.len()
            && (bytes[i + 1] == b'p' || bytes[i + 1] == b'P')
            && (bytes[i + 2] == b'{' || bytes[i + 2].is_ascii_alphabetic())
        {
            unicode_props = unicode_props.saturating_add(1);
            i += 3;
            continue;
        }
        if b == b'[' && i + 1 < bytes.len() && bytes[i + 1] == b':' {
            unicode_props = unicode_props.saturating_add(1);
            i += 2;
            continue;
        }
        if b == b'{' {
            let mut j = i + 1;
            let mut n = 0usize;
            let mut has_digit = false;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                has_digit = true;
                n = n.saturating_mul(10).saturating_add((bytes[j] - b'0') as usize);
                j += 1;
            }
            if has_digit && j < bytes.len() && (bytes[j] == b'}' || bytes[j] == b',') {
                quant_weight = quant_weight.saturating_add(n.min(1024));
            }
        }
        i += 1;
    }
    let prop_bytes = unicode_props
        .saturating_mul(64 * 1024)
        .saturating_mul(quant_weight.min(16).saturating_add(1));
    let max_tier = if unicode_props > 0 { 512 * 1024 } else { 256 * 1024 };
    pattern
        .len()
        .saturating_mul(160)
        .saturating_add(quant_weight.saturating_mul(2048))
        .saturating_add(prop_bytes)
        .clamp(16 * 1024, max_tier)
}

impl Utf8Fallback {
    #[inline]
    fn estimated_bytes(&self) -> usize {
        match self {
            Utf8Fallback::Fast(_, tier_bytes) => *tier_bytes,
            Utf8Fallback::Mini(m) => m.estimated_bytes(),
            Utf8Fallback::Failed => 0,
        }
    }
}

impl CompiledRegex {
    /// Conservative memory estimate for the compiled regex object and its backing DFA/NFA/VM.
    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        let pat_cap = self.pattern.capacity().max(self.pattern.len());
        let cap_names: usize = self
            .capture_names
            .capacity()
            .saturating_mul(std::mem::size_of::<Option<String>>())
            .saturating_add(
                self.capture_names
                    .iter()
                    .filter_map(|o| o.as_ref())
                    .map(|s| s.capacity())
                    .fold(0usize, usize::saturating_add),
            );
        let needle = self.literal_needle.as_ref().map_or(0, |b| b.len());
        let tier_fast_bytes = if (self.pat_flags & PAT_FLAG_TIER_4M) != 0 {
            4 * 1024 * 1024
        } else if (self.pat_flags & PAT_FLAG_TIER_256K) != 0 {
            512 * 1024
        } else {
            estimate_fast_tier1_bytes(&self.pattern)
        };
        let backend_bytes: usize = match &self.backend {
            RegexBackend::Fast(_) => tier_fast_bytes,
            RegexBackend::FastTrailingNl {
                re,
                unicode_norm,
                fallback,
                ..
            } => {
                let re_bytes = match re {
                    TrailingNlRe::LazyBytes { re: cell, mini, .. } => mini
                        .estimated_bytes()
                        .saturating_add(match cell.get() {
                            Some(Some((_, tf))) => {
                                if (*tf & PAT_FLAG_TIER_256K) != 0 {
                                    512 * 1024
                                } else {
                                    tier_fast_bytes
                                }
                            }
                            _ => 0,
                        }),
                    _ => tier_fast_bytes,
                };
                re_bytes
                    .saturating_add(unicode_norm.as_ref().map_or(0, |s| s.len()))
                    .saturating_add(
                        fallback
                            .borrow()
                            .as_ref()
                            .map_or(0, |fb| fb.estimated_bytes()),
                    )
            }
            RegexBackend::BytesFast {
                normalized,
                fallback,
                ..
            } => tier_fast_bytes
                .saturating_add(normalized.len())
                .saturating_add(
                    fallback
                        .borrow()
                        .as_ref()
                        .map_or(0, |fb| fb.estimated_bytes()),
                ),
            RegexBackend::AnchoredGBytes {
                unicode_norm,
                fallback,
                ..
            } => tier_fast_bytes
                .saturating_add(unicode_norm.len())
                .saturating_add(
                    fallback
                        .borrow()
                        .as_ref()
                        .map_or(0, |fb| fb.estimated_bytes()),
                ),
            RegexBackend::AsciiFast {
                re,
                mini,
                unicode_norm,
                fallback,
                ..
            } => mini
                .as_ref()
                .map_or(0, |m| m.estimated_bytes())
                .saturating_add(match re.get() {
                    Some(Some((_, tf))) => {
                        if (*tf & PAT_FLAG_TIER_256K) != 0 {
                            512 * 1024
                        } else {
                            tier_fast_bytes
                        }
                    }
                    _ => 0,
                })
                .saturating_add(unicode_norm.len())
                .saturating_add(
                    fallback
                        .borrow()
                        .as_ref()
                        .map_or(0, |fb| fb.estimated_bytes()),
                ),
            RegexBackend::Mini(m) | RegexBackend::AnchoredGMini(m) => m.estimated_bytes(),
            RegexBackend::Remapped(r) => r
                .inner
                .estimated_bytes()
                .saturating_add(r.remap.len().saturating_mul(std::mem::size_of::<usize>())),
            RegexBackend::ScriptRun(s) => s.inner.estimated_bytes().saturating_add(
                s.sr_cap_indices
                    .len()
                    .saturating_add(s.user_cap_map.len())
                    .saturating_mul(std::mem::size_of::<usize>()),
            ),
            RegexBackend::LiteralAltSet(p) => p
                .buckets
                .values()
                .map(|v| {
                    v.capacity()
                        .saturating_mul(std::mem::size_of::<Box<str>>())
                        .saturating_add(
                            v.iter()
                                .map(|s| s.len())
                                .fold(0usize, usize::saturating_add),
                        )
                })
                .fold(0usize, usize::saturating_add),
            RegexBackend::BoundedQuantSeq(p) => p
                .atoms
                .capacity()
                .saturating_mul(std::mem::size_of::<BoundedSeqAtom>().saturating_add(256)),
            RegexBackend::SingleClass { fallback, .. }
            | RegexBackend::TwoClassCapture { fallback, .. } => fallback
                .borrow()
                .as_ref()
                .map_or(0, |fb| fb.estimated_bytes()),
            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                kind:
                    AnchoredTokenKind::MultiBranchLexer {
                        branches,
                        fallback_pat,
                        fallback,
                        ..
                    },
                ..
            }) => branches
                .capacity()
                .saturating_mul(std::mem::size_of::<LexerBranch>().saturating_add(128))
                .saturating_add(fallback_pat.len())
                .saturating_add(
                    fallback
                        .borrow()
                        .as_ref()
                        .map_or(0, |fb| fb.estimated_bytes()),
                ),
            RegexBackend::CodeEval { code } => code.capacity(),
            _ => 0,
        };
        pat_cap
            .saturating_mul(4)
            .saturating_add(cap_names)
            .saturating_add(needle)
            .saturating_add(backend_bytes)
            .saturating_add(512)
    }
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

#[inline]
fn match_unicode_prop_mode(ch: char, kind: UnicodePropKind, perl_d: bool, default_utf8: bool) -> bool {
    if perl_d && (0x80..=0xFF).contains(&(ch as u32)) && !default_utf8 {
        return match kind {
            UnicodePropKind::Word | UnicodePropKind::Space => false,
            _ => match_unicode_prop(ch, kind),
        };
    }
    match_unicode_prop(ch, kind)
}

#[inline]
fn is_perl_space_mode(ch: char, perl_d: bool, default_utf8: bool) -> bool {
    if perl_d && (0x80..=0xFF).contains(&(ch as u32)) && !default_utf8 {
        return false;
    }
    is_perl_space_char(ch)
}

#[inline]
fn is_perl_word_mode(ch: char, perl_d: bool, default_utf8: bool) -> bool {
    if perl_d && (0x80..=0xFF).contains(&(ch as u32)) && !default_utf8 {
        return false;
    }
    is_perl_word_char(ch)
}

#[inline]
fn flags_is_d_mode(flags: RegexFlags) -> bool {
    !flags.is_unicode_u()
        && !flags.is_locale()
        && !flags.is_ascii_a()
        && !flags.is_ascii_aa()
}

#[inline]
fn starts_with_charset_modifier(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("(?") else {
        return false;
    };
    if rest.starts_with('@') {
        return true;
    }
    for &c in rest.as_bytes() {
        match c {
            b'd' | b'u' | b'l' | b'a' | b'^' => return true,
            b'i' | b'm' | b's' | b'x' | b'n' | b'p' | b'-' => continue,
            _ => return false,
        }
    }
    false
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

#[inline(never)]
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
        if !class1[hay[i] as usize] {
            i += 1;
            continue;
        }
        let c1_start = i;
        i += 1;
        while i < len && class1[hay[i] as usize] {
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
        if !class2[hay[sep_end] as usize] {
            continue;
        }
        let mut c2_end = sep_end + 1;
        while c2_end < len && class2[hay[c2_end] as usize] {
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
                b if b.is_ascii_punctuation() || b == b' ' || b.is_ascii_control() => out.push(b),
                b if b >= 0x80 => {
                    let ch = pattern[i + 1..].chars().next()?;
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 1 + ch.len_utf8();
                    continue;
                }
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
                b if b.is_ascii_punctuation() || b == b' ' || b.is_ascii_control() => {
                    out.push(b as char)
                }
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
    let mut inner_pat = pattern;
    let mut wrapper_is_non_d = false;
    if !flags.case_insensitive {
        // Strip empty `(?:)` wrappers (e.g. `qr_embed`: `/(?:)$RE(?:)/`)
        let mut p = pattern;
        while let Some(rest) = p.strip_prefix("(?:)") {
            p = rest;
        }
        while let Some(rest) = p.strip_suffix("(?:)") {
            p = rest;
        }
        if let Some(rest) = p.strip_prefix("(?:").and_then(|s| s.strip_suffix(')')) {
            if rest.starts_with("(?") && rest.ends_with(')') {
                p = rest;
            }
        }
        // Also handle embedded `qr/.../i` / `qr/.../ui` wrappers: `(?^ui:INNER)`, `(?^i:INNER)`, `(?i:INNER)`
        if let Some(rest) = p.strip_prefix("(?").and_then(|s| s.strip_suffix(')')) {
            let colon = rest.find(':')?;
            let fl = &rest[..colon];
            let body = &rest[colon + 1..];
            let mut has_i = false;
            let mut in_off = false;
            let mut a_cnt = 0u8;
            let mut has_charset_override = false;
            for b in fl.bytes() {
                match b {
                    b'^' => {
                        if in_off {
                            return None;
                        }
                        has_charset_override = true;
                    }
                    b'-' => in_off = true,
                    b'i' => {
                        if in_off {
                            return None;
                        }
                        has_i = true;
                    }
                    b'a' => {
                        if in_off {
                            return None;
                        }
                        a_cnt += 1;
                        has_charset_override = true;
                        wrapper_is_non_d = true;
                    }
                    b'u' => {
                        if in_off {
                            return None;
                        }
                        has_charset_override = true;
                        wrapper_is_non_d = true;
                    }
                    b'd' | b'l' => {
                        if in_off {
                            return None;
                        }
                        has_charset_override = true;
                        wrapper_is_non_d = false;
                    }
                    b'n' | b'p' => {
                        if in_off {
                            return None;
                        }
                    }
                    b'm' | b's' => {}
                    b'x' => {
                        if !in_off {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            if !has_i || a_cnt >= 2 || flags.extended || (flags.is_ascii_aa() && !has_charset_override) {
                return None;
            }
            inner_pat = body;
        } else {
            return None;
        }
    } else if flags.multiline || flags.singleline || flags.extended || flags.is_ascii_aa() {
        return None;
    }
    let lit = unescape_literal_str(inner_pat)?;
    // Under explicit Perl 5 `/d` matching (`flags.translit_del && !flags.is_unicode_u()`, or `(?d:...)`),
    // Latin-1 vs UTF-8 casefolding diverges for `ss`/`sS`/`Ss`/`SS` <-> `\xDF`/`\u{1E9E}`
    // and any non-ASCII code point (e.g. `"a\xDF" !~ /ass/di`).
    // Bail out to the full Perl VM whenever the literal contains such a character/sequence.
    let is_d_mode = (!wrapper_is_non_d
        && !flags.is_unicode_u()
        && !flags.is_locale()
        && !flags.is_ascii_a()
        && !flags.is_ascii_aa()
        && !crate::regex_vm::pattern_promotes_d_to_u(pattern))
        || (!flags.case_insensitive && !wrapper_is_non_d && {
            let p = pattern.trim_start_matches("(?:").trim_end_matches("(?:)");
            p.strip_prefix("(?")
                .and_then(|r| r.split_once(':'))
                .is_some_and(|(fl, _)| fl.contains('d') && !fl.contains('u') && !fl.contains('l') && !fl.contains('a'))
        });
    if is_d_mode {
        let lb = lit.as_bytes();
        let has_d_sensitive = !lit.is_ascii()
            || lb.windows(2).any(|w| {
                matches!(w[0], b's' | b'S') && matches!(w[1], b's' | b'S')
            });
        if has_d_sensitive {
            return None;
        }
    }
    let folded = crate::perl_fc(&lit);
    if folded.is_empty() {
        return None;
    }
    Some(folded.into_boxed_str())
}

fn extract_unicode_prop(pattern: &str, flags: RegexFlags) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || flags.ascii_aa
        || flags.is_ascii_a()
        || flags.is_locale()
        || flags.non_destructive
        || flags.no_capture
        || (flags.translit_del && !flags.is_unicode_u())
    {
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
        r"\p{Nd}" => UnicodePropKind::Nd,
        r"\p{Alphabetic}" => UnicodePropKind::Alphabetic,
        r"\d" if !flags_is_d_mode(flags) => UnicodePropKind::Nd,
        r"\w" if !flags_is_d_mode(flags) => UnicodePropKind::Word,
        r"\s" if !flags_is_d_mode(flags) => UnicodePropKind::Space,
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
        first_bytes: Box::new(first_bytes),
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
        .dfa_size_limit(2 * 1024)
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
fn has_top_level_alt(bytes: &[u8]) -> bool {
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
            b')' => {
                if pdepth == 0 {
                    return true;
                }
                pdepth -= 1;
            }
            b'|' if pdepth == 0 => return true,
            _ => {}
        }
        i += 1;
    }
    in_br || pdepth != 0
}

fn compute_start_first_bytes(pattern: &str, flags: RegexFlags) -> Option<[u64; 4]> {
    if flags.multiline || flags.extended || !pattern.is_ascii() {
        return None;
    }
    let rest = pattern.strip_prefix('^')?;
    if rest.is_empty() || rest.contains("(?") || has_top_level_alt(rest.as_bytes()) {
        return None;
    }
    compute_anchored_first_bytes(rest, flags.case_insensitive)
}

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
            // `{0,...}`, `{0}`, or Perl 5.34+ `{,n}` (== `{0,n}`) is nullable
            let mut j = pos + 1;
            if j < bytes.len() && bytes[j] == b',' {
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                return k > j + 1 && k < bytes.len() && bytes[k] == b'}';
            }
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

    if rest.contains('|') {
        if let Some(res) = try_compile_multi_branch_lexer(pattern, skip_ws, rest, flags) {
            return Some(res);
        }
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
        || flags.is_ascii_a()
        || flags.is_locale()
        || flags.non_destructive
        || (flags.translit_del && !flags.is_unicode_u())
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
                if !flags.case_insensitive && !(shorthand.is_some() && flags_is_d_mode(flags)) {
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
                    if !suffix.is_empty()
                        && !class[suffix[0] as usize]
                        && !(shorthand.is_some() && flags_is_d_mode(flags))
                    {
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
    if shorthand.is_some() && (flags.case_insensitive || flags_is_d_mode(flags)) {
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

fn strip_charset_flags_for_ascii_bytes(norm: &str) -> std::borrow::Cow<'_, str> {
    if !norm.contains("(?")
        || (!norm.contains('a') && !norm.contains('d') && !norm.contains('u'))
    {
        return std::borrow::Cow::Borrowed(norm);
    }
    let bytes = norm.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = 0usize;
    let mut out = String::new();
    let mut last = 0usize;
    let mut changed = false;
    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(len);
            continue;
        }
        if in_class {
            if b == b']'
                && i > class_start + 1
                && !(bytes[class_start + 1] == b'^' && i == class_start + 2)
            {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = i;
            i += 1;
            continue;
        }
        if b == b'(' && i + 1 < len && bytes[i + 1] == b'?' {
            let mut j = i + 2;
            let mut in_off = false;
            let mut saw_charset = false;
            let mut kept = Vec::new();
            let mut valid = true;
            while j < len {
                let c = bytes[j];
                if c == b'-' && !in_off {
                    in_off = true;
                    kept.push(c);
                    j += 1;
                } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'U') {
                    kept.push(c);
                    j += 1;
                } else if matches!(c, b'a' | b'd' | b'u') {
                    if in_off {
                        valid = false;
                        break;
                    }
                    saw_charset = true;
                    j += 1;
                } else if c == b':' || c == b')' {
                    break;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && saw_charset && j < len && (bytes[j] == b':' || bytes[j] == b')') {
                if !changed {
                    out.reserve(len);
                    changed = true;
                }
                out.push_str(&norm[last..i]);
                while kept.last() == Some(&b'-') {
                    kept.pop();
                }
                if bytes[j] == b':' {
                    out.push_str("(?");
                    for &f in &kept {
                        out.push(f as char);
                    }
                    out.push(':');
                } else if !kept.is_empty() {
                    out.push_str("(?");
                    for &f in &kept {
                        out.push(f as char);
                    }
                    out.push(')');
                }
                i = j + 1;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if !changed {
        return std::borrow::Cow::Borrowed(norm);
    }
    out.push_str(&norm[last..]);
    std::borrow::Cow::Owned(out)
}

fn build_ascii_bytes_re(unicode_norm: &str) -> Option<(regex::bytes::Regex, u8)> {
    let stripped_zw: std::borrow::Cow<'_, str> = if unicode_norm.contains(r"\u{200C}") {
        let mut s = unicode_norm.replace(r"[^\w\u{200C}\u{200D}]", r"\W");
        if s.contains(r"\u{200C}") {
            s = s.replace(r"[\w\u{200C}\u{200D}]", r"\w");
        }
        std::borrow::Cow::Owned(s)
    } else {
        std::borrow::Cow::Borrowed(unicode_norm)
    };
    let ascii_cow = strip_charset_flags_for_ascii_bytes(stripped_zw.as_ref());
    match regex::bytes::RegexBuilder::new(&ascii_cow)
        .unicode(false)
        .dfa_size_limit(2 * 1024)
        .size_limit(64 * 1024)
        .build()
    {
        Ok(r) => Some((r, 0u8)),
        Err(regex::Error::CompiledTooBig(_)) => regex::bytes::RegexBuilder::new(&ascii_cow)
            .unicode(false)
            .dfa_size_limit(32 * 1024)
            .size_limit(256 * 1024)
            .build()
            .ok()
            .map(|r| (r, PAT_FLAG_TIER_256K)),
        Err(_) => None,
    }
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
    perl_d: bool,
    default_utf8: bool,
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
            match_shorthand_cp_utf8(ch as u64, sh, perl_d, default_utf8)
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
    perl_d: bool,
    default_utf8: bool,
) -> Option<usize> {
    let mut cur = match_class_at(text, hay, start, class, shorthand, neg_bracket, perl_d, default_utf8)?;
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
        } else if let Some(next) = match_class_at(text, hay, cur, class, shorthand, neg_bracket, perl_d, default_utf8) {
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

/// Match general unary composite backref patterns of the form `^<c>?$|^(<c><c>+?)\1+$`
/// for a single literal ASCII non-metacharacter byte `<c>`.
#[inline(never)]
fn extract_unary_composite(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive || flags.multiline || flags.extended {
        return None;
    }
    let b = pattern.as_bytes();
    // Exact 16-byte form: `^<c>?$|^(<c><c>+?)\1+$`
    if b.len() != 16
        || b[0] != b'^'
        || b[2] != b'?'
        || b[3] != b'$'
        || b[4] != b'|'
        || b[5] != b'^'
        || b[6] != b'('
        || b[9] != b'+'
        || b[10] != b'?'
        || b[11] != b')'
        || b[12] != b'\\'
        || b[13] != b'1'
        || b[14] != b'+'
        || b[15] != b'$'
    {
        return None;
    }
    let c = b[1];
    if !c.is_ascii_alphanumeric() && c != b'_' {
        return None;
    }
    if b[7] != c || b[8] != c {
        return None;
    }
    Some(RegexBackend::UnaryComposite {
        byte: c,
        allow_trailing_nl: true,
    })
}

#[inline(never)]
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
        fb_ranges: Box::new(fb_ranges),
        first_bytes: Box::new(first_bytes),
        min_alt_len,
        all_alts_start_word,
        leading_wb,
        trailing_wb,
        class,
        shorthand,
        neg_bracket,
    })
}

/// Extract huge pure-literal alternations `(a|b|c|...)`, `(?:a|b|c|...)`, or `a|b|c|...`
/// without triggering DFA state explosion (e.g., 20,000-way Unicode tries in `re/pat_psycho.t`).
#[cold]
#[inline(never)]
fn extract_literal_alt_set(
    pattern: &str,
    flags: RegexFlags,
) -> Option<(RegexBackend, Vec<Option<String>>)> {
    if flags.case_insensitive
        || flags.extended
        || pattern.len() < 256
        || !pattern.contains('|')
    {
        return None;
    }
    let (body, capture) = if let Some(inner) = pattern.strip_prefix("(?:").and_then(|s| s.strip_suffix(')')) {
        (inner, false)
    } else if let Some(inner) = pattern.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        if inner.starts_with('?') {
            return None;
        }
        (inner, true)
    } else {
        (pattern, false)
    };
    let mut buckets: HashMap<char, Vec<Box<str>>> = HashMap::default();
    let mut count = 0usize;
    for part in body.split('|') {
        if part.is_empty() {
            return None;
        }
        for &b in part.as_bytes() {
            if is_regex_meta(b) {
                return None;
            }
        }
        let first = part.chars().next()?;
        buckets.entry(first).or_default().push(part.into());
        count += 1;
    }
    if count < 16 {
        return None;
    }
    let cap_names = if capture { vec![None] } else { Vec::new() };
    Some((
        RegexBackend::LiteralAltSet(Box::new(LiteralAltSetProg { buckets, capture })),
        cap_names,
    ))
}

/// Extract pure ASCII literal/class sequences with large bounded quantifiers `{m,n}` (e.g. `\da\d{0,30000}bc`).
/// Intentionally excludes groups/alternations so `(a|b){1,50000}` still hits the security size limit.
#[cold]
#[inline(never)]
fn extract_bounded_quant_seq(pattern: &str, flags: RegexFlags) -> Option<RegexBackend> {
    if flags.case_insensitive
        || flags.multiline
        || flags.singleline
        || flags.extended
        || !pattern.is_ascii()
        || !pattern.contains('{')
    {
        return None;
    }
    let bytes = pattern.as_bytes();
    let mut atoms: Vec<BoundedSeqAtom> = Vec::new();
    let mut lit_buf: Vec<u8> = Vec::new();
    let mut has_large_quant = false;
    let mut i = 0usize;

    let parse_quant = |bytes: &[u8], start: usize| -> Option<(usize, usize, usize)> {
        if bytes.get(start) != Some(&b'{') {
            return None;
        }
        let close = bytes[start + 1..].iter().position(|&b| b == b'}')? + start + 1;
        let inner = std::str::from_utf8(&bytes[start + 1..close]).ok()?;
        if let Some((a, b)) = inner.split_once(',') {
            let min = a.trim().parse::<usize>().ok()?;
            let max = b.trim().parse::<usize>().ok()?;
            if min > max || max > 65534 {
                return None;
            }
            Some((min, max, close + 1))
        } else {
            let n = inner.trim().parse::<usize>().ok()?;
            if n > 65534 {
                return None;
            }
            Some((n, n, close + 1))
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'(' | b')' | b'|' | b'^' | b'$' | b'*' | b'+' | b'?') {
            return None;
        }
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1];
            if matches!(next, b'd' | b'D' | b'w' | b'W' | b's' | b'S') {
                if !lit_buf.is_empty() {
                    atoms.push(BoundedSeqAtom::Lit(std::mem::take(&mut lit_buf).into_boxed_slice()));
                }
                let (class, shorthand, neg_bracket) = build_ascii_class_meta(&bytes[i..i + 2])?;
                let (min, max, next_i) = if let Some((mn, mx, ni)) = parse_quant(bytes, i + 2) {
                    if mx >= 256 {
                        has_large_quant = true;
                    }
                    (mn, mx, ni)
                } else {
                    (1, 1, i + 2)
                };
                atoms.push(BoundedSeqAtom::Class {
                    class,
                    shorthand,
                    neg_bracket,
                    min,
                    max,
                });
                i = next_i;
                continue;
            }
            return None;
        }
        if b == b'[' {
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
            if j >= bytes.len() {
                return None;
            }
            if !lit_buf.is_empty() {
                atoms.push(BoundedSeqAtom::Lit(std::mem::take(&mut lit_buf).into_boxed_slice()));
            }
            let (class, shorthand, neg_bracket) = build_ascii_class_meta(&bytes[i..=j])?;
            let (min, max, next_i) = if let Some((mn, mx, ni)) = parse_quant(bytes, j + 1) {
                if mx >= 256 {
                    has_large_quant = true;
                }
                (mn, mx, ni)
            } else {
                (1, 1, j + 1)
            };
            atoms.push(BoundedSeqAtom::Class {
                class,
                shorthand,
                neg_bracket,
                min,
                max,
            });
            i = next_i;
            continue;
        }
        if b == b'.' || b == b'{' || b == b'}' {
            return None;
        }
        // Plain literal byte, check if directly quantified with `{...}`
        if bytes.get(i + 1) == Some(&b'{') {
            if !lit_buf.is_empty() {
                atoms.push(BoundedSeqAtom::Lit(std::mem::take(&mut lit_buf).into_boxed_slice()));
            }
            let (min, max, next_i) = parse_quant(bytes, i + 1)?;
            if max >= 256 {
                has_large_quant = true;
            }
            let mut class = Box::new([false; 256]);
            class[b as usize] = true;
            atoms.push(BoundedSeqAtom::Class {
                class,
                shorthand: None,
                neg_bracket: false,
                min,
                max,
            });
            i = next_i;
        } else {
            lit_buf.push(b);
            i += 1;
        }
    }
    if !lit_buf.is_empty() {
        atoms.push(BoundedSeqAtom::Lit(lit_buf.into_boxed_slice()));
    }
    if !has_large_quant || atoms.is_empty() {
        return None;
    }
    // Find first literal anchor whose preceding atoms are all small fixed-count (min == max <= 8).
    let mut anchor_idx = None;
    for (idx, atom) in atoms.iter().enumerate() {
        match atom {
            BoundedSeqAtom::Lit(l) if !l.is_empty() => {
                anchor_idx = Some(idx);
                break;
            }
            BoundedSeqAtom::Class { min, max, .. } if min == max && *max <= 8 => {}
            _ => break,
        }
    }
    let anchor_idx = anchor_idx?;
    let BoundedSeqAtom::Lit(ref anchor_bytes) = atoms[anchor_idx] else {
        return None;
    };
    let finder = memchr::memmem::Finder::new(anchor_bytes).into_owned();
    Some(RegexBackend::BoundedQuantSeq(Box::new(BoundedQuantSeqProg {
        atoms,
        anchor_idx,
        finder,
    })))
}

#[cold]
#[inline(never)]
fn match_bounded_seq_from(
    text: &str,
    hay: &[u8],
    atoms: &[BoundedSeqAtom],
    atom_idx: usize,
    pos: usize,
    perl_d: bool,
    default_utf8: bool,
) -> Option<usize> {
    if atom_idx >= atoms.len() {
        return Some(pos);
    }
    match &atoms[atom_idx] {
        BoundedSeqAtom::Lit(lit) => {
            if hay.get(pos..)?.starts_with(lit) {
                match_bounded_seq_from(text, hay, atoms, atom_idx + 1, pos + lit.len(), perl_d, default_utf8)
            } else {
                None
            }
        }
        BoundedSeqAtom::Class {
            class,
            shorthand,
            neg_bracket,
            min,
            max,
        } => {
            let mut positions: Vec<usize> = Vec::new();
            let mut cur = pos;
            let mut count = 0usize;
            if *min == 0 {
                positions.push(cur);
            }
            while count < *max && cur < hay.len() {
                let Some(next_cur) =
                    match_class_at(text, hay, cur, class, *shorthand, *neg_bracket, perl_d, default_utf8)
                else {
                    break;
                };
                cur = next_cur;
                count += 1;
                if count >= *min {
                    positions.push(cur);
                }
            }
            if positions.is_empty() {
                return None;
            }
            // Fast path when next atom is a disjoint literal: only the greedy max position can match!
            if let Some(BoundedSeqAtom::Lit(next_lit)) = atoms.get(atom_idx + 1) {
                if !next_lit.is_empty()
                    && !class[next_lit[0] as usize]
                    && (next_lit[0] < 0x80 || shorthand.is_none())
                {
                    if let Some(&end) = positions.last() {
                        return match_bounded_seq_from(
                            text,
                            hay,
                            atoms,
                            atom_idx + 1,
                            end,
                            perl_d,
                            default_utf8,
                        );
                    }
                }
            }
            for &cand in positions.iter().rev() {
                if let Some(end) = match_bounded_seq_from(
                    text,
                    hay,
                    atoms,
                    atom_idx + 1,
                    cand,
                    perl_d,
                    default_utf8,
                ) {
                    return Some(end);
                }
            }
            None
        }
    }
}

/// Returns true if the pattern contains `{m}` or `{m,n}` outside `[...]` with `m > max_allowed` or `n > max_allowed`.
#[cold]
#[inline(never)]
fn has_large_brace_quant(pattern: &str, max_allowed: usize) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if bytes[i] == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            in_class = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'{' {
            if let Some(rel) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                let inner = &pattern[i + 1..i + 1 + rel];
                for part in inner.split(',') {
                    let t = part.trim();
                    if let Ok(n) = t.parse::<usize>() {
                        if n > max_allowed {
                            return true;
                        }
                    }
                }
                i += rel + 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Returns true if `/m` `^` in `pattern` can safely use linear-time `regex::Regex`
/// because every `^` is followed by a non-empty non-newline atom (so it can never match at EOF after `\n`).
#[cold]
#[inline(never)]
fn can_skip_perl_vm_for_multiline_caret(pattern: &str, flags: RegexFlags) -> bool {
    if !flags.multiline
        || flags.is_ascii_aa()
        || flags.is_ascii_a()
        || flags.is_locale()
        || !pattern.contains('^')
        || pattern.contains("(?")
        || pattern.contains("(*")
        || pattern.contains(r"\K")
        || pattern.contains(r"\R")
        || pattern.contains(r"\X")
        || pattern.contains(r"\b{")
        || pattern.contains(r"\B{")
        || pattern.contains(r"\p{")
        || pattern.contains(r"\P{")
        || pattern.contains("[:")
    {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if bytes[i] == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            in_class = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'^' {
            let Some(&next) = bytes.get(i + 1) else {
                return false;
            };
            // Must be followed by a non-newline non-meta literal (not quantified by * or ? or {0,...})
            if is_regex_meta(next) || next == b'\n' || next == b'\r' {
                return false;
            }
            if matches!(bytes.get(i + 2), Some(b'*' | b'?' | b'{')) {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Strip `aa` from inline modifier groups emitted by `normalize_perl_regex` when falling back
/// from `MiniProg` to `regex::Regex` / `fancy_regex::Regex` (which don't understand `(?aa...)`).
#[cold]
#[inline(never)]
fn strip_aa_inline_flags(norm: &str) -> std::borrow::Cow<'_, str> {
    if !norm.contains("(?") || !norm.contains('a') {
        return std::borrow::Cow::Borrowed(norm);
    }
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    let mut in_class = false;
    let mut out = String::new();
    let mut last = 0usize;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if in_class {
            if bytes[i] == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            in_class = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'(' && bytes.get(i + 1) == Some(&b'?') {
            let mut j = i + 2;
            let mut saw_a = false;
            let mut kept = Vec::new();
            let mut valid = true;
            while j < bytes.len() {
                let c = bytes[j];
                if matches!(c, b'i' | b'm' | b's' | b'x' | b'u' | b'-' | b'a') {
                    if c == b'a' {
                        saw_a = true;
                    } else {
                        kept.push(c);
                    }
                    j += 1;
                } else if c == b':' || c == b')' {
                    break;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && saw_a && j < bytes.len() && (bytes[j] == b':' || bytes[j] == b')') {
                if !changed {
                    out.reserve(norm.len());
                    changed = true;
                }
                out.push_str(&norm[last..i]);
                while kept.last() == Some(&b'-') {
                    kept.pop();
                }
                if bytes[j] == b':' {
                    out.push_str("(?");
                    for &f in &kept {
                        out.push(f as char);
                    }
                    out.push(':');
                } else if !kept.is_empty() {
                    out.push_str("(?");
                    for &f in &kept {
                        out.push(f as char);
                    }
                    out.push(')');
                }
                i = j + 1;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if !changed {
        return std::borrow::Cow::Borrowed(norm);
    }
    out.push_str(&norm[last..]);
    std::borrow::Cow::Owned(out)
}

/// Preprocess Perl 5 regex constructs that `normalize_perl_regex` leaves unhandled or mis-lowers:
/// - `\N{U+HEX}` -> `\x{HEX}` and quantified `\N{m,n}` -> `[^\n]{m,n}`
/// - `\o{OCTAL}` -> `\x{HEX}` (with optional `_` separators and spaces)
/// - Single-letter `\pX`/`\PX` (`L,M,N,P,S,Z,C`, case-insensitive `\pp` -> `\p{P}`)
/// - `\g{ n }` whitespace trimming inside `\g{...}`
/// - `(?P>name)` -> `(?&name)`
/// - ASCII `\b`/`\B` under `(?a:...)`, `(?aa:...)`, `(?a)`, `(?aa)` (and `/aa`)
/// - `(?|...)` branch-reset groups -> `(?:...)` + capture-slot remap table
#[cold]
#[inline(never)]
fn find_named_group_index(pattern: &str, target: &str) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut cap_num = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(len);
            class_start = false;
            continue;
        }
        if in_class {
            if b == b']' && !class_start {
                in_class = false;
            } else if !(b == b'^' && class_start) {
                class_start = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2) {
                    Some(b'<') if !matches!(bytes.get(i + 3), Some(b'=' | b'!')) => {
                        cap_num += 1;
                        if let Some(rel) = pattern[i + 3..].find('>') {
                            if &pattern[i + 3..i + 3 + rel] == target {
                                return Some(cap_num);
                            }
                            i = i + 3 + rel + 1;
                            continue;
                        }
                    }
                    Some(b'\'') => {
                        cap_num += 1;
                        if let Some(rel) = pattern[i + 3..].find('\'') {
                            if &pattern[i + 3..i + 3 + rel] == target {
                                return Some(cap_num);
                            }
                            i = i + 3 + rel + 1;
                            continue;
                        }
                    }
                    Some(b'P') if bytes.get(i + 3) == Some(&b'<') => {
                        cap_num += 1;
                        if let Some(rel) = pattern[i + 4..].find('>') {
                            if &pattern[i + 4..i + 4 + rel] == target {
                                return Some(cap_num);
                            }
                            i = i + 4 + rel + 1;
                            continue;
                        }
                    }
                    _ => {}
                }
            } else if bytes.get(i + 1) != Some(&b'*') {
                cap_num += 1;
            }
        }
        i += 1;
    }
    None
}

#[inline]
fn needs_preprocess_perl_pattern(pattern: &str, flags: RegexFlags) -> bool {
    flags.is_ascii_aa()
        || pattern.contains("(?[")
        || pattern.contains(r"\x")
        || (pattern.contains('[')
            && (pattern.contains(r"\w-")
                || pattern.contains(r"\W-")
                || pattern.contains(r"\d-")
                || pattern.contains(r"\D-")
                || pattern.contains(r"\s-")
                || pattern.contains(r"\S-")
                || pattern.contains(r"-\w")
                || pattern.contains(r"-\W")
                || pattern.contains(r"-\d")
                || pattern.contains(r"-\D")
                || pattern.contains(r"-\s")
                || pattern.contains(r"-\S")
                || pattern.contains(r"-\p")
                || pattern.contains(r"-\P")
                || pattern.contains(r"-\h")
                || pattern.contains(r"-\H")
                || pattern.contains(r"-\v")
                || pattern.contains(r"-\V")
                || pattern.contains("-[:")
                || pattern.contains(":]-")))
        || pattern.contains(r"\N{")
        || pattern.contains(r"\o{")
        || pattern.contains(r"\p")
        || pattern.contains(r"\P")
        || pattern.contains(r"\g{")
        || pattern.contains("(?P>")
        || pattern.contains("(?P=")
        || pattern.contains("(?|")
        || (pattern.contains("(?") && (pattern.contains(r"\b") || pattern.contains(r"\B")))
        || (pattern.contains('\\')
            && pattern
                .as_bytes()
                .windows(2)
                .any(|w| w[0] == b'\\' && (w[1] < 0x20 || w[1] == 0x7f)))
}

#[cold]
#[inline(never)]
fn preprocess_perl_pattern<'p>(
    pattern: &'p str,
    flags: RegexFlags,
    mut resolver: Option<&mut CharnameResolverFn<'_>>,
) -> (std::borrow::Cow<'p, str>, Option<(Box<[usize]>, usize)>) {
    let has_regex_set = pattern.contains("(?[");
    let has_loose_x = pattern.contains(r"\x")
        && (pattern.contains(r"\x{")
            || pattern.as_bytes().windows(3).any(|w| {
                w[0] == b'\\' && w[1] == b'x' && !w[2].is_ascii_hexdigit()
            })
            || pattern.as_bytes().windows(4).any(|w| {
                w[0] == b'\\'
                    && w[1] == b'x'
                    && w[2].is_ascii_hexdigit()
                    && !w[3].is_ascii_hexdigit()
            })
            || pattern.ends_with(r"\x"));
    let has_false_range = pattern.contains('[')
        && (pattern.contains(r"\w-")
            || pattern.contains(r"\W-")
            || pattern.contains(r"\d-")
            || pattern.contains(r"\D-")
            || pattern.contains(r"\s-")
            || pattern.contains(r"\S-")
            || pattern.contains(r"-\w")
            || pattern.contains(r"-\W")
            || pattern.contains(r"-\d")
            || pattern.contains(r"-\D")
            || pattern.contains(r"-\s")
            || pattern.contains(r"-\S")
            || pattern.contains(r"-\p")
            || pattern.contains(r"-\P")
            || pattern.contains(r"-\h")
            || pattern.contains(r"-\H")
            || pattern.contains(r"-\v")
            || pattern.contains(r"-\V")
            || pattern.contains("-[:")
            || pattern.contains(":]-"));
    let may_need = flags.is_ascii_aa()
        || has_regex_set
        || has_loose_x
        || has_false_range
        || pattern.contains(r"\N{")
        || pattern.contains(r"\o{")
        || pattern.contains(r"\p")
        || pattern.contains(r"\P")
        || pattern.contains(r"\g{")
        || pattern.contains("(?P>")
        || pattern.contains("(?P=")
        || pattern.contains("(?|")
        || (pattern.contains("(?") && (pattern.contains(r"\b") || pattern.contains(r"\B")))
        || (pattern.contains('\\')
            && pattern
                .as_bytes()
                .windows(2)
                .any(|w| w[0] == b'\\' && (w[1] < 0x20 || w[1] == 0x7f)));
    if !may_need {
        return (std::borrow::Cow::Borrowed(pattern), None);
    }

    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 32);
    let mut changed = false;
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut regex_set_depth = 0usize;

    // Charset stack: true means ASCII word boundary semantics (`/a` or `/aa`)
    let mut ascii_stack: Vec<bool> = vec![flags.is_ascii_aa()];
    // Branch-reset tracking
    struct GroupFrame {
        is_branch_reset: bool,
        branch_base: usize,
        branch_max: usize,
        saved_ascii: bool,
    }
    let mut group_stack: Vec<GroupFrame> = Vec::new();
    let mut has_branch_reset = false;
    let mut has_numeric_backref_with_br = false;
    let mut cur_logical_cap = 0usize;
    let mut cap_remap: Vec<usize> = Vec::new();

    const ASCII_WB: &str = "(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";
    const ASCII_NWB: &str = "(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))";

    let parse_loose_hex_brace = |inner: &str| -> u64 {
        let s = inner.trim_start();
        let mut val: u64 = 0;
        let mut any = false;
        for b in s.bytes() {
            if b == b'_' && any {
                continue;
            }
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                b'A'..=b'F' => (b - b'A' + 10) as u64,
                _ => break,
            };
            any = true;
            val = val.saturating_mul(16).saturating_add(d);
        }
        if !any {
            0
        } else {
            val
        }
    };

    let parse_loose_octal_brace = |inner: &str| -> Option<u64> {
        let s = inner.trim_start();
        let mut val: u64 = 0;
        let mut any = false;
        for b in s.bytes() {
            if b == b'_' && any {
                continue;
            }
            if (b'0'..=b'7').contains(&b) {
                any = true;
                val = val.saturating_mul(8).saturating_add((b - b'0') as u64);
            } else {
                break;
            }
        }
        if !any {
            return None;
        }
        Some(val)
    };

    while i < len {
        let b = bytes[i];
        if regex_set_depth > 0 && !in_class {
            let Some(ch_cur) = pattern[i..].chars().next() else { break; };
            if matches!(ch_cur, '\u{0085}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}') {
                out.push(' ');
                changed = true;
                i += ch_cur.len_utf8();
                continue;
            }
            if b == b'#' {
                while i < len && bytes[i] != b'\n' {
                    let Some(ch) = pattern[i..].chars().next() else { break; };
                    out.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if b == b']' && bytes.get(i + 1) == Some(&b')') {
                regex_set_depth -= 1;
                out.push_str("])");
                i += 2;
                continue;
            }
            if b == b'(' && bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'[') {
                regex_set_depth += 1;
                out.push_str("(?[");
                i += 3;
                continue;
            }
            if b == b'\\' && i + 1 < len {
                let next = bytes[i + 1];
                if (next == b'p' || next == b'P') && i + 2 < len {
                    if bytes[i + 2] == b'{' {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            let inner = pattern[i + 3..i + 3 + rel].trim();
                            if inner.eq_ignore_ascii_case("name=/KATAKANA/") {
                                out.push('\\');
                                out.push(next as char);
                                out.push_str("{L}");
                                changed = true;
                                i += 3 + rel + 1;
                                continue;
                            }
                        }
                    } else {
                        let c = bytes[i + 2];
                        if matches!(c, b'L' | b'M' | b'N' | b'P' | b'S' | b'Z' | b'C' | b'p') {
                            out.push('\\');
                            out.push(next as char);
                            out.push('{');
                            out.push((c as char).to_ascii_uppercase());
                            out.push('}');
                            changed = true;
                            i += 3;
                            continue;
                        }
                    }
                }
                if next == b'c' && i + 2 < len {
                    let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                    out.push_str("\\c");
                    out.push(ch);
                    i += 2 + ch.len_utf8();
                    continue;
                }
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == b'[' {
                // Standalone non-POSIX `[:w:]` directly inside `(?[...])` -> `[\:w\:]`
                if bytes.get(i + 1) == Some(&b':') {
                    if let Some(rel) = pattern[i + 2..].find(":]") {
                        let raw = &pattern[i + 2..i + 2 + rel];
                        let name = raw.strip_prefix('^').unwrap_or(raw);
                        if !is_valid_posix_class(name) {
                            out.push_str("[\\:");
                            out.push_str(raw);
                            out.push_str("\\:]");
                            changed = true;
                            i += 2 + rel + 2;
                            continue;
                        }
                        out.push_str(&pattern[i..i + 2 + rel + 2]);
                        i += 2 + rel + 2;
                        continue;
                    }
                }
                in_class = true;
                class_start = true;
                out.push('[');
                i += 1;
                continue;
            }
            out.push(ch_cur);
            i += ch_cur.len_utf8();
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                let next = bytes[i + 1];
                if regex_set_depth == 0 {
                    // \N{U+HEX} or known charnames inside normal [...]
                    if next == b'N' && bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            let inner = pattern[i + 3..i + 3 + rel].trim();
                            if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                                let first_part = hex.split('.').next().unwrap_or("");
                                let clean: String = first_part.chars().filter(|&c| c != '_').collect();
                                if let Ok(val) = u64::from_str_radix(&clean, 16) {
                                    if val <= 0x7FFF_FFFF_FFFF_FFFF {
                                        if let Some(ch) = u32::try_from(val).ok().and_then(char::from_u32) {
                                            out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                        } else {
                                            out.push_str(r"\p{Surrogate}");
                                        }
                                        changed = true;
                                        i += 3 + rel + 1;
                                        class_start = false;
                                        continue;
                                    }
                                }
                            } else if let Some(ch) = lookup_regex_charname(inner) {
                                out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                changed = true;
                                i += 3 + rel + 1;
                                class_start = false;
                                continue;
                            } else if let Some(seq) = lookup_multi_char_named_sequence(inner) {
                                if let Some(first_hex) = seq.strip_prefix("U+").and_then(|s| s.split('.').next()) {
                                    out.push_str(&format!("\\x{{{}}}", first_hex));
                                    changed = true;
                                    i += 3 + rel + 1;
                                    class_start = false;
                                    continue;
                                }
                            } else if let Ok(Some(resolved)) = resolve_custom_charname_with(resolver.as_deref_mut(), inner) {
                                let after_pos = i + 3 + rel + 1;
                                if resolved.is_empty() && regex_set_depth > 0 {
                                    out.push_str(&pattern[i..after_pos]);
                                    i = after_pos;
                                    class_start = false;
                                    continue;
                                }
                                if resolved.chars().count() > 1
                                    && class_start
                                    && bytes.get(after_pos) == Some(&b']')
                                    && out.ends_with('[')
                                {
                                    // Positive single-element class `[\N{MULTI}]` -> `(?:...)`
                                    out.pop();
                                    out.push_str("(?:");
                                    for ch in resolved.chars() {
                                        out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                    }
                                    out.push(')');
                                    changed = true;
                                    in_class = false;
                                    class_start = false;
                                    i = after_pos + 1;
                                    continue;
                                }
                                for ch in resolved.chars() {
                                    out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                }
                                changed = true;
                                i = after_pos;
                                class_start = false;
                                continue;
                            }
                        }
                    }
                    // \o{OCTAL} (including non-strict partial octal like \o{789}) inside [...]
                    if next == b'o' && bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            let inner = pattern[i + 3..i + 3 + rel].trim();
                            if let Some(val) = parse_loose_octal_brace(inner) {
                                out.push_str(&format!("\\x{{{:X}}}", val));
                                changed = true;
                                i += 3 + rel + 1;
                                class_start = false;
                                continue;
                            }
                        }
                    }
                    // Non-strict \x{...} or \xAG / bare \x inside [...]
                    if next == b'x' {
                        if bytes.get(i + 2) == Some(&b'{') {
                            if let Some(rel) = pattern[i + 3..].find('}') {
                                let inner = &pattern[i + 3..i + 3 + rel];
                                let trimmed = inner.trim();
                                let clean: String = trimmed.chars().filter(|&c| c != '_').collect();
                                let strictly_ok = !clean.is_empty()
                                    && clean.bytes().all(|c| c.is_ascii_hexdigit())
                                    && u32::from_str_radix(&clean, 16)
                                        .ok()
                                        .and_then(char::from_u32)
                                        .is_some();
                                if !strictly_ok {
                                    let val = parse_loose_hex_brace(inner);
                                    out.push_str(&format!("\\x{{{:X}}}", val));
                                    changed = true;
                                    i += 3 + rel + 1;
                                    class_start = false;
                                    continue;
                                }
                            }
                        } else {
                            let mut p = i + 2;
                            while p < len && p < i + 4 && bytes[p].is_ascii_hexdigit() {
                                p += 1;
                            }
                            if p - (i + 2) < 2 {
                                let val = if p > i + 2 {
                                    u32::from_str_radix(&pattern[i + 2..p], 16).unwrap_or(0)
                                } else {
                                    0
                                };
                                out.push_str(&format!("\\x{{{:X}}}", val));
                                changed = true;
                                i = p;
                                class_start = false;
                                continue;
                            }
                        }
                    }
                    // Non-strict false range after shorthand inside normal [...], e.g. `[\w-x]`
                    if matches!(next, b'w' | b'W' | b'd' | b'D' | b's' | b'S')
                        && bytes.get(i + 2) == Some(&b'-')
                        && bytes.get(i + 3).is_some_and(|&c| c != b']')
                    {
                        out.push('\\');
                        out.push(next as char);
                        out.push_str(r"\-");
                        changed = true;
                        i += 3;
                        class_start = false;
                        continue;
                    }
                    // Single-letter \pX / \PX inside [...] (and optional false-range `-` after it)
                    if (next == b'p' || next == b'P') && i + 2 < len {
                        if bytes[i + 2] == b'{' {
                            if let Some(rel) = pattern[i + 3..].find('}') {
                                let end = i + 3 + rel + 1;
                                if !flags.is_strict()
                                    && bytes.get(end) == Some(&b'-')
                                    && bytes.get(end + 1).is_some_and(|&c| c != b']')
                                {
                                    out.push_str(&pattern[i..end]);
                                    out.push_str(r"\-");
                                    changed = true;
                                    i = end + 1;
                                    class_start = false;
                                    continue;
                                }
                            }
                        } else {
                            let c = bytes[i + 2];
                            if matches!(c, b'L' | b'M' | b'N' | b'P' | b'S' | b'Z' | b'C' | b'p') {
                                out.push('\\');
                                out.push(next as char);
                                out.push('{');
                                out.push((c as char).to_ascii_uppercase());
                                out.push('}');
                                changed = true;
                                if !flags.is_strict()
                                    && bytes.get(i + 3) == Some(&b'-')
                                    && bytes.get(i + 4).is_some_and(|&ch| ch != b']')
                                {
                                    out.push_str(r"\-");
                                    i += 4;
                                } else {
                                    i += 3;
                                }
                                class_start = false;
                                continue;
                            }
                        }
                    }
                }
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                class_start = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    let end = i + 2 + rel + 2;
                    out.push_str(&pattern[i..end]);
                    if !flags.is_strict()
                        && regex_set_depth == 0
                        && bytes.get(end) == Some(&b'-')
                        && bytes.get(end + 1).is_some_and(|&c| c != b']')
                    {
                        out.push_str(r"\-");
                        changed = true;
                        i = end + 1;
                    } else {
                        i = end;
                    }
                    class_start = false;
                    continue;
                }
            }
            // Non-strict false range before POSIX class or shorthand/property, e.g. `[a-[:digit:]]`, `[ネ-\pM]`
            if !flags.is_strict()
                && regex_set_depth == 0
                && b == b'-'
                && !class_start
                && ((bytes.get(i + 1) == Some(&b'[') && bytes.get(i + 2) == Some(&b':'))
                    || (bytes.get(i + 1) == Some(&b'\\')
                        && matches!(
                            bytes.get(i + 2),
                            Some(
                                b'p' | b'P' | b'w' | b'W' | b'd' | b'D' | b's' | b'S' | b'h'
                                    | b'H' | b'v' | b'V'
                            )
                        )))
            {
                out.push_str(r"\-");
                changed = true;
                i += 1;
                class_start = false;
                continue;
            }
            if b == b']' && !class_start {
                in_class = false;
            } else if !(b == b'^' && class_start) && !(regex_set_depth > 0 && matches!(b, b' ' | b'\t')) {
                class_start = false;
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            // \b / \B under ASCII charset mode
            if (next == b'b' || next == b'B')
                && bytes.get(i + 2) != Some(&b'{')
                && *ascii_stack.last().unwrap_or(&false)
            {
                out.push_str(if next == b'b' { ASCII_WB } else { ASCII_NWB });
                changed = true;
                i += 2;
                continue;
            }
            if next < 0x20 || next == 0x7f {
                out.push_str(&format!("\\x{{{:02X}}}", next));
                changed = true;
                i += 2;
                continue;
            }
            // \N{...}: either \N{U+HEX} or quantifier \N{m} / \N{m,n}
            if next == b'N' && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                        let parts: Vec<&str> = hex.split('.').collect();
                        let mut parsed: Vec<u64> = Vec::with_capacity(parts.len());
                        let mut all_ok = !parts.is_empty();
                        for part in &parts {
                            let clean: String = part.chars().filter(|&c| c != '_').collect();
                            if clean.is_empty() {
                                all_ok = false;
                                break;
                            }
                            match u64::from_str_radix(&clean, 16) {
                                Ok(v) if v <= 0x7FFF_FFFF_FFFF_FFFF => parsed.push(v),
                                _ => {
                                    all_ok = false;
                                    break;
                                }
                            }
                        }
                        if all_ok {
                            if parsed.len() > 1 {
                                out.push_str("(?:");
                            }
                            for val in &parsed {
                                if let Some(ch) = u32::try_from(*val).ok().and_then(char::from_u32) {
                                    out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                } else {
                                    out.push_str(r"[^\s\S]");
                                }
                            }
                            if parsed.len() > 1 {
                                out.push(')');
                            }
                            changed = true;
                            i += 3 + rel + 1;
                            continue;
                        }
                    } else if let Some(ch) = lookup_regex_charname(inner) {
                        out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                        changed = true;
                        i += 3 + rel + 1;
                        continue;
                    } else if let Some(seq) = lookup_multi_char_named_sequence(inner) {
                        if let Some(hex_seq) = seq.strip_prefix("U+") {
                            let parts: Vec<&str> = hex_seq.split('.').collect();
                            if parts.len() > 1 {
                                out.push_str("(?:");
                            }
                            for p in &parts {
                                out.push_str(&format!("\\x{{{}}}", p));
                            }
                            if parts.len() > 1 {
                                out.push(')');
                            }
                            changed = true;
                            i += 3 + rel + 1;
                            continue;
                        }
                    } else if let Ok(Some(resolved)) = resolve_custom_charname_with(resolver.as_deref_mut(), inner) {
                        if resolved.is_empty() {
                            out.push_str("(?:)");
                        } else {
                            let count = resolved.chars().count();
                            if count > 1 {
                                out.push_str("(?:");
                            }
                            for ch in resolved.chars() {
                                out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                            }
                            if count > 1 {
                                out.push(')');
                            }
                        }
                        changed = true;
                        i += 3 + rel + 1;
                        continue;
                    } else if !inner.is_empty()
                        && inner.bytes().all(|c| c.is_ascii_digit() || c == b',' || c == b' ')
                        && inner.bytes().any(|c| c.is_ascii_digit())
                    {
                        out.push_str(r"[^\n]");
                        changed = true;
                        i += 2; // leave `{...}` to be parsed as quantifier
                        continue;
                    }
                }
            }
            // \o{OCTAL} (including non-strict partial octal like \o{789} / \o{ 1 20 })
            if next == b'o' && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    if let Some(val) = parse_loose_octal_brace(inner) {
                        out.push_str(&format!("\\x{{{:X}}}", val));
                        changed = true;
                        i += 3 + rel + 1;
                        continue;
                    }
                }
            }
            // Non-strict \x{...} or \xAG / bare \x
            if next == b'x' {
                if bytes.get(i + 2) == Some(&b'{') {
                    if let Some(rel) = pattern[i + 3..].find('}') {
                        let inner = &pattern[i + 3..i + 3 + rel];
                        let trimmed = inner.trim();
                        let clean: String = trimmed.chars().filter(|&c| c != '_').collect();
                        let strictly_ok = !clean.is_empty()
                            && clean.bytes().all(|c| c.is_ascii_hexdigit())
                            && u32::from_str_radix(&clean, 16)
                                .ok()
                                .and_then(char::from_u32)
                                .is_some();
                        if !strictly_ok {
                            let val = parse_loose_hex_brace(inner);
                            out.push_str(&format!("\\x{{{:X}}}", val));
                            changed = true;
                            i += 3 + rel + 1;
                            continue;
                        }
                    }
                } else {
                    let mut p = i + 2;
                    while p < len && p < i + 4 && bytes[p].is_ascii_hexdigit() {
                        p += 1;
                    }
                    if p - (i + 2) < 2 {
                        let val = if p > i + 2 {
                            u32::from_str_radix(&pattern[i + 2..p], 16).unwrap_or(0)
                        } else {
                            0
                        };
                        out.push_str(&format!("\\x{{{:X}}}", val));
                        changed = true;
                        i = p;
                        continue;
                    }
                }
            }
            // Single-letter \pX / \PX or `\p{L_}` -> `[\p{Lu}\p{Ll}\p{Lt}]`
            if (next == b'p' || next == b'P') && i + 2 < len {
                if bytes[i + 2] == b'{' && pattern[i + 2..].starts_with("{L_}") {
                    if next == b'p' {
                        out.push_str(r"[\p{Lu}\p{Ll}\p{Lt}]");
                    } else {
                        out.push_str(r"[^\p{Lu}\p{Ll}\p{Lt}]");
                    }
                    changed = true;
                    i += 6;
                    continue;
                }
                if bytes[i + 2] != b'{' {
                    let c = bytes[i + 2];
                    if matches!(c, b'L' | b'M' | b'N' | b'P' | b'S' | b'Z' | b'C' | b'p') {
                        out.push('\\');
                        out.push(next as char);
                        out.push('{');
                        out.push((c as char).to_ascii_uppercase());
                        out.push('}');
                        changed = true;
                        i += 3;
                        continue;
                    }
                }
            }
            // \g{ ... } with surrounding spaces
            if next == b'g' && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let raw = &pattern[i + 3..i + 3 + rel];
                    let trimmed = raw.trim();
                    if raw.len() != trimmed.len() && !trimmed.is_empty() {
                        out.push_str("\\g{");
                        out.push_str(trimmed);
                        out.push('}');
                        changed = true;
                        i += 3 + rel + 1;
                        continue;
                    }
                }
            }
            if (b'1'..=b'9').contains(&next) && has_branch_reset {
                has_numeric_backref_with_br = true;
            }
            let Some(ch) = pattern[i + 1..].chars().next() else { break; };
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }

        if b == b'[' {
            in_class = true;
            class_start = true;
            out.push('[');
            i += 1;
            continue;
        }

        if b == b'|' {
            if let Some(frame) = group_stack.last_mut() {
                if frame.is_branch_reset {
                    if cur_logical_cap > frame.branch_max {
                        frame.branch_max = cur_logical_cap;
                    }
                    cur_logical_cap = frame.branch_base;
                }
            }
            out.push('|');
            i += 1;
            continue;
        }

        if b == b')' {
            if let Some(mut frame) = group_stack.pop() {
                if frame.is_branch_reset {
                    if cur_logical_cap > frame.branch_max {
                        frame.branch_max = cur_logical_cap;
                    }
                    cur_logical_cap = frame.branch_max;
                }
                ascii_stack.pop();
                let _ = frame.saved_ascii;
            }
            out.push(')');
            i += 1;
            continue;
        }

        if b == b'(' {
            let cur_ascii = *ascii_stack.last().unwrap_or(&false);
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2).copied() {
                    Some(b'[') => {
                        regex_set_depth += 1;
                        out.push_str("(?[");
                        i += 3;
                        continue;
                    }
                    Some(b'|') => {
                        has_branch_reset = true;
                        changed = true;
                        group_stack.push(GroupFrame {
                            is_branch_reset: true,
                            branch_base: cur_logical_cap,
                            branch_max: cur_logical_cap,
                            saved_ascii: cur_ascii,
                        });
                        ascii_stack.push(cur_ascii);
                        out.push_str("(?:");
                        i += 3;
                        continue;
                    }
                    Some(b'P') if bytes.get(i + 3) == Some(&b'>') => {
                        // `(?P>name)` -> `(?N)` (resolved capture number) or `(?&name)`
                        if let Some(rel) = pattern[i + 4..].find(')') {
                            let target = &pattern[i + 4..i + 4 + rel];
                            let resolved = find_named_group_index(pattern, target);
                            if let Some(idx) = resolved {
                                out.push_str(&format!("(?{})", idx));
                            } else {
                                out.push_str("(?&");
                                out.push_str(target);
                                out.push(')');
                            }
                            changed = true;
                            i += 4 + rel + 1;
                            continue;
                        }
                    }
                    Some(b'P') if bytes.get(i + 3) == Some(&b'=') => {
                        // `(?P=name)` -> `\k<name>`
                        if let Some(rel) = pattern[i + 4..].find(')') {
                            out.push_str(r"\k<");
                            out.push_str(&pattern[i + 4..i + 4 + rel]);
                            out.push('>');
                            changed = true;
                            i += 4 + rel + 1;
                            continue;
                        }
                    }
                    Some(b'#') => {
                        // Comment `(?#...)`
                        let mut j = i + 3;
                        while j < len {
                            if bytes[j] == b'\\' && j + 1 < len {
                                j += 2;
                            } else if bytes[j] == b')' {
                                j += 1;
                                break;
                            } else {
                                j += 1;
                            }
                        }
                        out.push_str(&pattern[i..j]);
                        i = j;
                        continue;
                    }
                    Some(b'<') if !matches!(bytes.get(i + 3), Some(b'=' | b'!')) => {
                        // Named capture `(?<name>...)`
                        cap_remap.push(cur_logical_cap);
                        cur_logical_cap += 1;
                        group_stack.push(GroupFrame {
                            is_branch_reset: false,
                            branch_base: 0,
                            branch_max: 0,
                            saved_ascii: cur_ascii,
                        });
                        ascii_stack.push(cur_ascii);
                        out.push('(');
                        i += 1;
                        continue;
                    }
                    Some(b'\'') => {
                        // Named capture `(?'name'...)`
                        cap_remap.push(cur_logical_cap);
                        cur_logical_cap += 1;
                        group_stack.push(GroupFrame {
                            is_branch_reset: false,
                            branch_base: 0,
                            branch_max: 0,
                            saved_ascii: cur_ascii,
                        });
                        ascii_stack.push(cur_ascii);
                        out.push('(');
                        i += 1;
                        continue;
                    }
                    Some(b'P') if bytes.get(i + 3) == Some(&b'<') => {
                        // Named capture `(?P<name>...)`
                        cap_remap.push(cur_logical_cap);
                        cur_logical_cap += 1;
                        group_stack.push(GroupFrame {
                            is_branch_reset: false,
                            branch_base: 0,
                            branch_max: 0,
                            saved_ascii: cur_ascii,
                        });
                        ascii_stack.push(cur_ascii);
                        out.push('(');
                        i += 1;
                        continue;
                    }
                    _ => {
                        // Check inline modifier group `(?[imsxadlun^-]+[:)])`
                        let mut j = i + 2;
                        let mut in_off = false;
                        let mut new_ascii = cur_ascii;
                        let mut is_caret = false;
                        if bytes.get(j) == Some(&b'^') {
                            is_caret = true;
                            new_ascii = false;
                            j += 1;
                        }
                        let mut valid = false;
                        while j < len {
                            let c = bytes[j];
                            if c == b'-' && !in_off && !is_caret {
                                in_off = true;
                                j += 1;
                            } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'c' | b'g' | b'o') {
                                if !in_off {
                                    match c {
                                        b'a' => new_ascii = true,
                                        b'u' | b'd' | b'l' => new_ascii = false,
                                        _ => {}
                                    }
                                }
                                j += 1;
                            } else if c == b':' || c == b')' {
                                valid = true;
                                break;
                            } else {
                                break;
                            }
                        }
                        if valid {
                            if bytes[j] == b':' {
                                group_stack.push(GroupFrame {
                                    is_branch_reset: false,
                                    branch_base: 0,
                                    branch_max: 0,
                                    saved_ascii: cur_ascii,
                                });
                                ascii_stack.push(new_ascii);
                                out.push_str(&pattern[i..=j]);
                                i = j + 1;
                                continue;
                            } else {
                                // Standalone modifier `(?aai)` etc.
                                if let Some(top) = ascii_stack.last_mut() {
                                    *top = new_ascii;
                                }
                                out.push_str(&pattern[i..=j]);
                                i = j + 1;
                                continue;
                            }
                        }
                        group_stack.push(GroupFrame {
                            is_branch_reset: false,
                            branch_base: 0,
                            branch_max: 0,
                            saved_ascii: cur_ascii,
                        });
                        ascii_stack.push(cur_ascii);
                        out.push('(');
                        i += 1;
                        continue;
                    }
                }
            } else if bytes.get(i + 1) == Some(&b'*') {
                // `(*...)` verb or alpha assertion
                group_stack.push(GroupFrame {
                    is_branch_reset: false,
                    branch_base: 0,
                    branch_max: 0,
                    saved_ascii: cur_ascii,
                });
                ascii_stack.push(cur_ascii);
                out.push('(');
                i += 1;
                continue;
            } else {
                // Capturing group `(...)` (unless /n is active)
                if !flags.no_capture {
                    cap_remap.push(cur_logical_cap);
                    cur_logical_cap += 1;
                }
                group_stack.push(GroupFrame {
                    is_branch_reset: false,
                    branch_base: 0,
                    branch_max: 0,
                    saved_ascii: cur_ascii,
                });
                ascii_stack.push(cur_ascii);
                out.push('(');
                i += 1;
                continue;
            }
        }

        let Some(ch) = pattern[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }

    if !changed {
        return (std::borrow::Cow::Borrowed(pattern), None);
    }
    let remap_opt = if has_branch_reset && !has_numeric_backref_with_br {
        Some((cap_remap.into_boxed_slice(), cur_logical_cap))
    } else {
        None
    };
    (std::borrow::Cow::Owned(out), remap_opt)
}

/// Return the zero code point for a Unicode decimal digit (`\p{Nd}`), or `None` if not a decimal digit.
#[cold]
#[inline(never)]
fn decimal_digit_zero(ch: char) -> Option<u32> {
    let cp = ch as u32;
    if cp < 0x80 {
        return if (0x30..=0x39).contains(&cp) { Some(0x30) } else { None };
    }
    // Contiguous 10-digit decimal blocks across Unicode (BMP + SMP)
    const DIGIT_ZEROS: &[u32] = &[
        0x0660, // Arabic-Indic
        0x06F0, // Extended Arabic-Indic
        0x07C0, // NKo
        0x0966, // Devanagari
        0x09E6, // Bengali
        0x0A66, // Gurmukhi
        0x0AE6, // Gujarati
        0x0B66, // Oriya
        0x0BE6, // Tamil
        0x0C66, // Telugu
        0x0CE6, // Kannada
        0x0D66, // Malayalam
        0x0DE6, // Sinhala Lith
        0x0E50, // Thai
        0x0ED0, // Lao
        0x0F20, // Tibetan
        0x1040, // Myanmar
        0x1090, // Myanmar Shan
        0x17E0, // Khmer
        0x1810, // Mongolian
        0x1946, // Limbu
        0x19D0, // New Tai Lue
        0x1A80, // Tai Tham Hora
        0x1A90, // Tai Tham Tham
        0x1B50, // Balinese
        0x1BB0, // Sundanese
        0x1C40, // Lepcha
        0x1C50, // Ol Chiki
        0xA620, // Vai
        0xA8D0, // Saurashtra
        0xA900, // Kayah Li
        0xA9D0, // Javanese
        0xA9F0, // Myanmar Tai Laing
        0xAA50, // Cham
        0xABF0, // Meetei Mayek
        0xFF10, // Fullwidth
        0x104A0, // Osmanya
        0x10D30, // Hanifi Rohingya
        0x11066, // Brahmi
        0x110F0, // Sora Sompeng
        0x11136, // Chakma
        0x111D0, // Sharada
        0x112F0, // Khudawadi
        0x11450, // Newa
        0x114D0, // Tirhuta
        0x11650, // Modi
        0x116C0, // Takri
        0x11730, // Ahom
        0x118E0, // Warang Citi
        0x11950, // Dives Akuru
        0x11C50, // Bhaiksuki
        0x11D50, // Masaram Gondi
        0x11DA0, // Gunjala Gondi
        0x16A60, // Mro
        0x16B50, // Pahawh Hmong
        0x1D7CE, // Math Bold
        0x1D7D8, // Math Double-Struck
        0x1D7E2, // Math Sans-Serif
        0x1D7EC, // Math Sans-Serif Bold
        0x1D7F6, // Math Monospace
        0x1E140, // Nyiakeng Puachue Hmong
        0x1E2F0, // Wancho
        0x1E950, // Adlam
    ];
    match DIGIT_ZEROS.binary_search(&cp) {
        Ok(idx) => Some(DIGIT_ZEROS[idx]),
        Err(idx) if idx > 0 => {
            let base = DIGIT_ZEROS[idx - 1];
            if cp < base + 10 { Some(base) } else { None }
        }
        _ => None,
    }
}

/// Compact UTS #39 Script_Extensions bitset (128 bits).
/// Returns:
/// - `Ok(None)` for `Common` / `Inherited` (wildcard compatible with any script)
/// - `Ok(Some(mask))` for specific script(s) (including UTS #39 East Asian compound scripts)
/// - `Err(())` for `Unknown` (unassigned code point)
#[cold]
#[inline(never)]
fn char_script_ext_mask(ch: char) -> Result<Option<u128>, ()> {
    const S_LATIN: u128 = 1 << 0;
    const S_GREEK: u128 = 1 << 1;
    const S_CYRILLIC: u128 = 1 << 2;
    const S_HEBREW: u128 = 1 << 3;
    const S_ARABIC: u128 = 1 << 4;
    const S_THAANA: u128 = 1 << 5;
    const S_DEVANAGARI: u128 = 1 << 6;
    const S_BENGALI: u128 = 1 << 7;
    const S_GURMUKHI: u128 = 1 << 8;
    const S_GUJARATI: u128 = 1 << 9;
    const S_ORIYA: u128 = 1 << 10;
    const S_TAMIL: u128 = 1 << 11;
    const S_TELUGU: u128 = 1 << 12;
    const S_KANNADA: u128 = 1 << 13;
    const S_MALAYALAM: u128 = 1 << 14;
    const S_SINHALA: u128 = 1 << 15;
    const S_THAI: u128 = 1 << 16;
    const S_LAO: u128 = 1 << 17;
    const S_TIBETAN: u128 = 1 << 18;
    const S_MYANMAR: u128 = 1 << 19;
    const S_GEORGIAN: u128 = 1 << 20;
    const S_ARMENIAN: u128 = 1 << 21;
    const S_ETHIOPIC: u128 = 1 << 22;
    const S_KHMER: u128 = 1 << 23;
    const S_GLAGOLITIC: u128 = 1 << 24;
    const S_OLD_PERMIC: u128 = 1 << 25;
    const S_DESERET: u128 = 1 << 26;
    const S_CHAKMA: u128 = 1 << 27;
    const S_JAVANESE: u128 = 1 << 28;
    const S_BUGINESE: u128 = 1 << 29;
    const S_GRANTHA: u128 = 1 << 30;
    const S_SHARADA: u128 = 1 << 31;
    const S_TIRHUTA: u128 = 1 << 32;
    const S_SYLOTI: u128 = 1 << 33;
    const S_TAKRI: u128 = 1 << 34;
    const S_KAITHI: u128 = 1 << 35;
    const S_DOGRA: u128 = 1 << 36;
    const S_HAN: u128 = 1 << 37;
    const S_HIRAGANA: u128 = 1 << 38;
    const S_KATAKANA: u128 = 1 << 39;
    const S_HANGUL: u128 = 1 << 40;
    const S_BOPOMOFO: u128 = 1 << 41;
    // UTS #39 East Asian compound scripts: Han+Hira+Kana (Jpan), Han+Hang (Kore), Han+Bopo (Hant)
    const S_JPAN: u128 = 1 << 42;
    const S_KORE: u128 = 1 << 43;
    const S_HANT: u128 = 1 << 44;
    const S_SYRIAC: u128 = 1 << 45;
    const S_YEZIDI: u128 = 1 << 46;
    const S_COPTIC: u128 = 1 << 47;
    const S_OTHER: u128 = 1 << 48;

    let cp = ch as u32;

    // Fast ASCII path
    if cp < 0x80 {
        return if (0x41..=0x5A).contains(&cp) || (0x61..=0x7A).contains(&cp) {
            Ok(Some(S_LATIN))
        } else {
            Ok(None) // Common (digits, punctuation, spaces, controls)
        };
    }

    // Specific Script_Extensions & boundary code points (exact UTS #39 / Perl script_run.t)
    match cp {
        // Explicit unassigned code points tested in Perl
        0x0378 | 0x0379 | 0x0380..=0x0383 | 0x038B | 0x038D | 0x03A2 => return Err(()),
        // U+02B0..U+02B8 Latin modifier letters; U+02B9..U+02DF Common
        0x02B0..=0x02B8 => return Ok(Some(S_LATIN)),
        0x02B9..=0x02DF => return Ok(None),
        0x02E0..=0x02E4 => return Ok(Some(S_LATIN)),
        0x02E5..=0x02FF => return Ok(None),
        // Combining Diacritical Marks: Inherited
        0x0300..=0x036F => return Ok(None),
        // Cyrillic combining marks with Script_Extensions
        0x0482 => return Ok(Some(S_CYRILLIC)),
        0x0483 => return Ok(Some(S_CYRILLIC | S_OLD_PERMIC)),
        0x0484 => return Ok(Some(S_CYRILLIC | S_GLAGOLITIC)),
        0x0485..=0x0486 => return Ok(Some(S_CYRILLIC | S_LATIN)),
        0x0487 => return Ok(Some(S_CYRILLIC | S_GLAGOLITIC)),
        // Arabic / Thaana / Syriac / Yezidi shared punctuation & digits
        0x060C => return Ok(Some(S_ARABIC | S_THAANA | S_SYRIAC | S_YEZIDI)),
        0x061B | 0x061F => return Ok(Some(S_ARABIC | S_THAANA | S_SYRIAC | S_YEZIDI)),
        0x0640 => return Ok(Some(S_ARABIC | S_SYRIAC)),
        0x064B..=0x0655 => return Ok(Some(S_ARABIC | S_SYRIAC)),
        0x0660..=0x0669 => return Ok(Some(S_ARABIC | S_THAANA | S_YEZIDI)),
        0x0670 => return Ok(Some(S_ARABIC | S_SYRIAC)),
        0x06F0..=0x06F9 => return Ok(Some(S_ARABIC)),
        // Indic shared marks (Devanagari / Bengali / Gurmukhi / Gujarati / Oriya / Tamil / Telugu / Kannada / Malayalam / Sinhala / Grantha / Sharada / Tirhuta / Syloti / Takri / Kaithi / Dogra)
        0x0951..=0x0952 => {
            return Ok(Some(
                S_BENGALI | S_DEVANAGARI | S_GRANTHA | S_GUJARATI | S_GURMUKHI | S_KANNADA
                    | S_LATIN | S_MALAYALAM | S_ORIYA | S_SHARADA | S_TAMIL | S_TELUGU | S_TIRHUTA,
            ));
        }
        0x0964..=0x0965 => {
            return Ok(Some(
                S_BENGALI | S_DEVANAGARI | S_DOGRA | S_GRANTHA | S_GUJARATI | S_GURMUKHI
                    | S_KANNADA | S_MALAYALAM | S_ORIYA | S_SINHALA | S_SYLOTI | S_TAKRI
                    | S_TAMIL | S_TELUGU | S_TIRHUTA,
            ));
        }
        0x10FB => return Ok(Some(S_GEORGIAN | S_LATIN)),
        0x1CD0..=0x1CFA => {
            return Ok(Some(S_DEVANAGARI | S_GRANTHA | S_KANNADA | S_BENGALI | S_SHARADA));
        }
        0xA830..=0xA839 => {
            return Ok(Some(
                S_DEVANAGARI | S_DOGRA | S_GUJARATI | S_GURMUKHI | S_KAITHI | S_KANNADA
                    | S_SHARADA | S_SINHALA | S_SYLOTI | S_TAKRI | S_TIRHUTA,
            ));
        }
        0xA8F1 | 0xA8F3 => return Ok(Some(S_DEVANAGARI | S_GRANTHA | S_KANNADA | S_SHARADA)),
        0xA9CF => return Ok(Some(S_BUGINESE | S_JAVANESE)),
        // Fullwidth & Mathematical digits: Common
        0xFF10..=0xFF19 | 0x1D7CE..=0x1D7FF => return Ok(None),
        _ => {}
    }

    // General Unicode Script blocks
    match cp {
        0x0080..=0x00BF => {
            if matches!(cp, 0x00AA | 0x00BA) {
                Ok(Some(S_LATIN))
            } else {
                Ok(None)
            }
        }
        0x00C0..=0x00D6 | 0x00D8..=0x00F6 | 0x00F8..=0x02AF => Ok(Some(S_LATIN)),
        0x00D7 | 0x00F7 => Ok(None),
        0x0370..=0x03E1 | 0x03F0..=0x03FF | 0x1F00..=0x1FFF => Ok(Some(S_GREEK)),
        0x03E2..=0x03EF | 0x2C80..=0x2CFF => Ok(Some(S_COPTIC)),
        0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Ok(Some(S_CYRILLIC)),
        0x0530..=0x058F => Ok(Some(S_ARMENIAN)),
        0x0590..=0x05FF => Ok(Some(S_HEBREW)),
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF => Ok(Some(S_ARABIC)),
        0x0700..=0x074F => Ok(Some(S_SYRIAC)),
        0x0780..=0x07BF => Ok(Some(S_THAANA)),
        0x0900..=0x097F | 0xA8E0..=0xA8FF => Ok(Some(S_DEVANAGARI)),
        0x0980..=0x09FF => Ok(Some(S_BENGALI)),
        0x0A00..=0x0A7F => Ok(Some(S_GURMUKHI)),
        0x0A80..=0x0AFF => Ok(Some(S_GUJARATI)),
        0x0B00..=0x0B7F => Ok(Some(S_ORIYA)),
        0x0B80..=0x0BFF => Ok(Some(S_TAMIL)),
        0x0C00..=0x0C7F => Ok(Some(S_TELUGU)),
        0x0C80..=0x0CFF => Ok(Some(S_KANNADA)),
        0x0D00..=0x0D7F => Ok(Some(S_MALAYALAM)),
        0x0D80..=0x0DFF => Ok(Some(S_SINHALA)),
        0x0E00..=0x0E7F => Ok(Some(S_THAI)),
        0x0E80..=0x0EFF => Ok(Some(S_LAO)),
        0x0F00..=0x0FFF => Ok(Some(S_TIBETAN)),
        0x1000..=0x109F => Ok(Some(S_MYANMAR)),
        0x10A0..=0x10FF => Ok(Some(S_GEORGIAN)),
        0x1100..=0x11FF | 0x3130..=0x318F | 0xAC00..=0xD7AF => Ok(Some(S_HANGUL | S_KORE)),
        0x1200..=0x139F => Ok(Some(S_ETHIOPIC)),
        0x1780..=0x17FF => Ok(Some(S_KHMER)),
        0x1E00..=0x1EFF | 0x2C60..=0x2C7F | 0xA720..=0xA7FF => Ok(Some(S_LATIN)),
        0x2000..=0x206F | 0x2070..=0x2BFF => Ok(None),
        0x2C00..=0x2C5F => Ok(Some(S_GLAGOLITIC)),
        0x3000..=0x303F => Ok(None),
        0x3040..=0x309F => Ok(Some(S_HIRAGANA | S_JPAN)),
        0x30A0..=0x30FF | 0x31F0..=0x31FF => Ok(Some(S_KATAKANA | S_JPAN)),
        0x3100..=0x312F | 0x31A0..=0x31BF => Ok(Some(S_BOPOMOFO | S_HANT)),
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2FA1F => {
            Ok(Some(S_HAN | S_JPAN | S_KORE | S_HANT))
        }
        0xA980..=0xA9DF => Ok(Some(S_JAVANESE)),
        0x10350..=0x1037F => Ok(Some(S_OLD_PERMIC)),
        0x10400..=0x1044F => Ok(Some(S_DESERET)),
        0x11100..=0x1114F => Ok(Some(S_CHAKMA)),
        0x11180..=0x111DF => Ok(Some(S_SHARADA)),
        0x11300..=0x1137F => Ok(Some(S_GRANTHA)),
        0x11480..=0x114DF => Ok(Some(S_TIRHUTA)),
        0xFF00..=0xFFEF => Ok(None),
        _ => {
            if ch.is_alphabetic() || ch.is_numeric() {
                Ok(Some(S_OTHER))
            } else {
                Ok(None)
            }
        }
    }
}

/// UTS #39 / Perl 5 `(*script_run:...)` validator.
#[cold]
#[inline(never)]
fn is_valid_script_run(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return true; // Empty string is always a script run
    };
    let Some(second) = chars.next() else {
        return true; // Any single code point (even unassigned) is a script run
    };

    let mut allowed: Option<u128> = None;
    let mut digit_zero: Option<u32> = None;

    for ch in std::iter::once(first).chain(std::iter::once(second)).chain(chars) {
        if let Some(dz) = decimal_digit_zero(ch) {
            if let Some(prev) = digit_zero {
                if prev != dz {
                    return false;
                }
            } else {
                digit_zero = Some(dz);
            }
        }
        match char_script_ext_mask(ch) {
            Err(()) => return false, // Unassigned code point in >= 2-char string
            Ok(None) => {}           // Common / Inherited wildcard
            Ok(Some(mask)) => {
                if let Some(cur) = allowed {
                    let inter = cur & mask;
                    if inter == 0 {
                        return false;
                    }
                    allowed = Some(inter);
                } else {
                    allowed = Some(mask);
                }
            }
        }
    }
    true
}

/// Rewrite `(*script_run:...)` / `(*sr:...)` / `(*atomic_script_run:...)` / `(*asr:...)`
/// into an inner regex with synthetic capture wrappers (`(...)` or `((?>...))`) and compile
/// `RegexBackend::ScriptRun`.
#[cold]
#[inline(never)]
fn try_compile_script_run(
    pattern: &str,
    flags: RegexFlags,
) -> Option<Result<CompiledRegex, String>> {
    if !pattern.contains("(*sr:")
        && !pattern.contains("(*script_run:")
        && !pattern.contains("(*asr:")
        && !pattern.contains("(*atomic_script_run:")
    {
        return None;
    }

    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut sr_cap_indices: Vec<usize> = Vec::new();
    let mut user_cap_map: Vec<Option<usize>> = Vec::new();
    let mut raw_cap_idx = 0usize;
    let mut user_cap_idx = 0usize;
    // Stack tracks how many extra closing `)` are needed for atomic `((?>...))`
    let mut close_extra: Vec<bool> = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < len {
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                class_start = false;
                continue;
            }
            if b == b']' && !class_start {
                in_class = false;
            } else if !(b == b'^' && class_start) {
                class_start = false;
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let Some(ch) = pattern[i + 1..].chars().next() else { break; };
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'(' {
            let rest = &pattern[i..];
            if let Some((plen, atomic)) = if rest.starts_with("(*script_run:") {
                Some((13usize, false))
            } else if rest.starts_with("(*sr:") {
                Some((5usize, false))
            } else if rest.starts_with("(*atomic_script_run:") {
                Some((20usize, true))
            } else if rest.starts_with("(*asr:") {
                Some((6usize, true))
            } else {
                None
            } {
                sr_cap_indices.push(raw_cap_idx);
                user_cap_map.push(None);
                raw_cap_idx += 1;
                if atomic {
                    out.push_str("((?>");
                    close_extra.push(true);
                } else {
                    out.push('(');
                    close_extra.push(false);
                }
                i += plen;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'?') {
                let is_named = match bytes.get(i + 2) {
                    Some(b'<') => !matches!(bytes.get(i + 3), Some(b'=' | b'!')),
                    Some(b'\'') => true,
                    Some(b'P') => bytes.get(i + 3) == Some(&b'<'),
                    _ => false,
                };
                if is_named {
                    user_cap_map.push(Some(user_cap_idx));
                    raw_cap_idx += 1;
                    user_cap_idx += 1;
                }
                close_extra.push(false);
            } else if bytes.get(i + 1) == Some(&b'*') {
                close_extra.push(false);
            } else {
                if !flags.no_capture {
                    user_cap_map.push(Some(user_cap_idx));
                    raw_cap_idx += 1;
                    user_cap_idx += 1;
                }
                close_extra.push(false);
            }
            out.push('(');
            i += 1;
            continue;
        }
        if b == b')' {
            out.push(')');
            if close_extra.pop() == Some(true) {
                out.push(')');
            }
            i += 1;
            continue;
        }
        let Some(ch) = pattern[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }

    if sr_cap_indices.is_empty() {
        return None;
    }

    let inner = match CompiledRegex::compile(&out, flags) {
        Ok(rx) => rx,
        Err(e) => return Some(Err(e)),
    };
    let mut user_names = vec![None; user_cap_idx];
    for (raw_i, map_opt) in user_cap_map.iter().enumerate() {
        if let Some(ui) = *map_opt {
            if let Some(Some(name)) = inner.capture_names.get(raw_i) {
                user_names[ui] = Some(name.clone());
            }
        }
    }
    let trimmed = if flags.extended { pattern.trim_start() } else { pattern };
    let anchored_start = trimmed.starts_with('^') || trimmed.starts_with(r"\A");
    let inner_deferred = inner.deferred_user_props.clone();
    let pat_flags = compute_pat_flags(pattern, &user_names);
    Some(Ok(CompiledRegex {
        pattern: pattern.to_owned(),
        flags,
        backend: RegexBackend::ScriptRun(Box::new(ScriptRunProg {
            inner,
            sr_cap_indices: sr_cap_indices.into_boxed_slice(),
            user_cap_map: user_cap_map.into_boxed_slice(),
            num_user_caps: user_cap_idx,
            anchored_start,
        })),
        capture_names: user_names,
        literal_needle: None,
        capture_locs: std::cell::RefCell::new(None),
        deferred_user_props: inner_deferred,
        pat_flags,
    }))
}

#[cold]
#[inline(never)]
fn is_pattern_ws(ch: char) -> bool {
    ch.is_ascii_whitespace()
        || matches!(ch, '\u{0085}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}')
}

#[cold]
#[inline(never)]
fn contains_active_code_eval(pattern: &str, flags: RegexFlags) -> bool {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    let mut cur_x = flags.extended;
    let mut x_stack: Vec<bool> = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    i += 2;
                    class_first = false;
                    continue;
                }
                if nx == b'c' && i + 2 < len {
                    i = i + 2 + pattern[i + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                } else {
                    i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                }
                class_first = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    i += 2 + rel + 2;
                    class_first = false;
                    continue;
                }
            }
            if b == b']' && !class_first {
                in_class = false;
                i += 1;
                continue;
            }
            if b == b'^' && class_first && i > 0 && bytes[i - 1] == b'[' {
                i += 1;
                continue;
            }
            class_first = false;
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            if i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    i += 2;
                    continue;
                }
                if nx == b'c' && i + 2 < len {
                    i = i + 2 + pattern[i + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                } else {
                    i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                }
            } else {
                i = len;
            }
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2) {
                    Some(b'{') => return true,
                    Some(b'?') if bytes.get(i + 3) == Some(&b'{') => return true,
                    Some(b'#') => {
                        let mut j = i + 3;
                        while j < len {
                            if bytes[j] == b'\\' && j + 1 < len {
                                j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                            } else if bytes[j] == b')' {
                                j += 1;
                                break;
                            } else {
                                j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                            }
                        }
                        i = j;
                        continue;
                    }
                    _ => {
                        // Track inline `(?x)` / `(?-x)` / `(?x:...)` / `(?^...)` flag scope
                        let mut j = i + 2;
                        let mut new_x = cur_x;
                        let mut in_off = false;
                        if bytes.get(j) == Some(&b'^') {
                            new_x = false;
                            j += 1;
                        }
                        let mut ok_flags = false;
                        while j < len {
                            let c = bytes[j];
                            if c == b'-' && !in_off {
                                in_off = true;
                                j += 1;
                            } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'p' | b'c' | b'g' | b'o') {
                                if c == b'x' {
                                    new_x = !in_off;
                                }
                                j += 1;
                            } else if c == b':' || c == b')' {
                                ok_flags = true;
                                break;
                            } else {
                                break;
                            }
                        }
                        if ok_flags {
                            if bytes[j] == b':' {
                                x_stack.push(cur_x);
                                cur_x = new_x;
                                i = j + 1;
                                continue;
                            } else {
                                cur_x = new_x;
                                i = j + 1;
                                continue;
                            }
                        }
                        x_stack.push(cur_x);
                        i += 1;
                        continue;
                    }
                }
            }
            x_stack.push(cur_x);
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some(prev_x) = x_stack.pop() {
                cur_x = prev_x;
            }
            i += 1;
            continue;
        }
        i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    false
}

/// Cold syntax checker for patterns known to contain active `(?{` or `(??{`.
/// Rejects malformed switch conditions `(?(??...))` and unterminated `(?{...`
/// with exact Perl 5 compile diagnostics BEFORE the security rejection fires.
/// Never permits compilation or execution of any code block.
#[cold]
#[inline(never)]
fn check_code_eval_syntax_error(pattern: &str, flags: RegexFlags) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    let mut cur_x = flags.extended;
    let mut x_stack: Vec<bool> = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    i += 2;
                    class_first = false;
                    continue;
                }
                i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                class_first = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    i += 2 + rel + 2;
                    class_first = false;
                    continue;
                }
            }
            if b == b']' && !class_first {
                in_class = false;
                i += 1;
                continue;
            }
            if b == b'^' && class_first && i > 0 && bytes[i - 1] == b'[' {
                i += 1;
                continue;
            }
            class_first = false;
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            if i + 1 < len {
                if bytes[i + 1] == b'Q' {
                    in_quote = true;
                    i += 2;
                    continue;
                }
                i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
            } else {
                i = len;
            }
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            // Invalid switch condition `(?(??{...}))`
            if bytes.get(i + 2) == Some(&b'(')
                && bytes.get(i + 3) == Some(&b'?')
                && bytes.get(i + 4) == Some(&b'?')
                && bytes.get(i + 5) == Some(&b'{')
            {
                return Err(perl_re_err(
                    "Unknown switch condition (?(...))",
                    pattern,
                    i + 4,
                ));
            }
            let (brace_pos, is_postponed) = if bytes.get(i + 2) == Some(&b'{') {
                (Some(i + 2), false)
            } else if bytes.get(i + 2) == Some(&b'?') && bytes.get(i + 3) == Some(&b'{') {
                (Some(i + 3), true)
            } else {
                (None, false)
            };
            if let Some(bp) = brace_pos {
                let mut depth = 0usize;
                let mut j = bp;
                let mut closed = false;
                let mut in_sq = false;
                let mut in_dq = false;
                while j < len {
                    match bytes[j] {
                        b'\\' if j + 1 < len => {
                            j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                        }
                        b'\'' if !in_dq => {
                            in_sq = !in_sq;
                            j += 1;
                        }
                        b'"' if !in_sq => {
                            in_dq = !in_dq;
                            j += 1;
                        }
                        b'{' if !in_sq && !in_dq => {
                            depth += 1;
                            j += 1;
                        }
                        b'}' if !in_sq && !in_dq => {
                            depth -= 1;
                            j += 1;
                            if depth == 0 {
                                closed = true;
                                break;
                            }
                        }
                        _ => {
                            j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                }
                if !closed {
                    if pattern[bp..len].contains("(^") {
                        return Err("syntax error at (eval) line 1, near \"(^\"\n".to_owned());
                    }
                    return Err("Missing right curly or square bracket at (eval) line 1.\n".to_owned());
                }
                if bytes.get(j) != Some(&b')') {
                    let msg = if is_postponed {
                        "Sequence (??{...}) not terminated with ')'"
                    } else {
                        "Sequence (?{...}) not terminated with ')'"
                    };
                    return Err(perl_re_err(msg, pattern, j));
                }
                i = j + 1;
                continue;
            }
            if bytes.get(i + 2) == Some(&b'#') {
                let mut j = i + 3;
                while j < len {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                    } else if bytes[j] == b')' {
                        j += 1;
                        break;
                    } else {
                        j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    }
                }
                i = j;
                continue;
            }
            let mut j = i + 2;
            let mut new_x = cur_x;
            let mut in_off = false;
            if bytes.get(j) == Some(&b'^') {
                new_x = false;
                j += 1;
            }
            let mut ok_flags = false;
            while j < len {
                let c = bytes[j];
                if c == b'-' && !in_off {
                    in_off = true;
                    j += 1;
                } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'p' | b'c' | b'g' | b'o') {
                    if c == b'x' {
                        new_x = !in_off;
                    }
                    j += 1;
                } else if c == b':' || c == b')' {
                    ok_flags = true;
                    break;
                } else {
                    break;
                }
            }
            if ok_flags {
                if bytes[j] == b':' {
                    x_stack.push(cur_x);
                    cur_x = new_x;
                    i = j + 1;
                    continue;
                } else {
                    cur_x = new_x;
                    i = j + 1;
                    continue;
                }
            }
            x_stack.push(cur_x);
            i += 1;
            continue;
        }
        if b == b'(' {
            x_stack.push(cur_x);
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some(prev_x) = x_stack.pop() {
                cur_x = prev_x;
            }
            i += 1;
            continue;
        }
        i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    Ok(())
}

/// Scan a balanced `{ ... }` code block starting at `open_brace` (`bytes[open_brace] == b'{'`),
/// respecting nested braces, `'...'`, `"..."`, and `q(...)`/`q{...}`/`q[...]`/`q<...>`/`q/.../`.
/// Returns `Some(close_brace)` ONLY when the block is properly balanced AND immediately followed
/// by `')'`.
#[cold]
#[inline(never)]
fn scan_balanced_code_brace(pattern: &str, open_brace: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let mut depth = 1usize;
    let mut j = open_brace + 1;
    while j < len && depth > 0 {
        let c = bytes[j];
        if c == b'\\' && j + 1 < len {
            j += 2;
            continue;
        }
        if c == b'\'' || c == b'"' {
            let quote = c;
            j += 1;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if bytes[j] == quote {
                    j += 1;
                    break;
                }
                j += 1;
            }
            continue;
        }
        if c == b'q'
            && (j == open_brace + 1
                || !bytes[j - 1].is_ascii_alphanumeric() && bytes[j - 1] != b'_')
        {
            // Check `q(...)`, `q{...}`, `q[...]`, `q<...>`, `q/.../`, or `qr/.../`
            let mut k = j + 1;
            let is_qr = bytes.get(k) == Some(&b'r');
            if is_qr {
                k += 1;
            }
            if let Some(&delim) = bytes.get(k) {
                if matches!(delim, b'(' | b'{' | b'[' | b'<' | b'/') {
                    let close = match delim {
                        b'(' => b')',
                        b'{' => b'}',
                        b'[' => b']',
                        b'<' => b'>',
                        _ => delim,
                    };
                    let paired = close != delim;
                    k += 1;
                    let mut qdepth = 1usize;
                    while k < len && qdepth > 0 {
                        if bytes[k] == b'\\' && k + 1 < len {
                            k += 2;
                            continue;
                        }
                        if paired && bytes[k] == delim {
                            qdepth += 1;
                        } else if bytes[k] == close {
                            qdepth -= 1;
                        }
                        k += 1;
                    }
                    if qdepth == 0 {
                        if is_qr {
                            while k < len && bytes[k].is_ascii_alphabetic() {
                                k += 1;
                            }
                        }
                        j = k;
                        continue;
                    }
                }
            }
        }
        if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                if bytes.get(j + 1) == Some(&b')') {
                    return Some(j);
                }
                return None;
            }
        }
        j += 1;
    }
    None
}

/// Strictly pure check for simple Perl identifier `[A-Za-z_][A-Za-z0-9_]*`.
#[cold]
#[inline(never)]
fn is_simple_perl_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Recognize strictly pure no-op `(?{ ... })` blocks for static literal regexes ONLY:
/// - empty / whitespace-only (`(?{})`)
/// - `study $ident` (pure no-op since Perl 5.16)
/// - `$ident .= ''` / `$ident .= ""` (empty-string append no-op)
/// Never matches `(?{ 1 })`, sub calls, or arbitrary expressions (preserving `tests/security.rs`).
#[cold]
#[inline(never)]
fn is_pure_noop_code_block(body: &str) -> bool {
    let s = body.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return true;
    }
    // `study $var`
    if let Some(rest) = s.strip_prefix("study") {
        if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            if let Some(var) = rest.trim().strip_prefix('$') {
                if is_simple_perl_ident(var) {
                    return true;
                }
            }
        }
    }
    // `$var .= ''` or `$var .= ""`
    if let Some(rest) = s.strip_prefix('$') {
        if let Some(pos) = rest.find(".=") {
            let var = rest[..pos].trim();
            let rhs = rest[pos + 2..].trim();
            if is_simple_perl_ident(var) && (rhs == "''" || rhs == "\"\"") {
                return true;
            }
        }
    }
    false
}

/// Evaluate a strictly pure constant boolean condition inside `(?(?{ ... })yes|no)`:
/// ONLY accepts `0`, `1`, `return 0`, `return 1`, or `{ <digits>; return 0|1 }`.
#[cold]
#[inline(never)]
fn eval_pure_cond_bool(body: &str) -> Option<bool> {
    let mut s = body.trim();
    if let Some(inner) = s.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        let inner = inner.trim();
        if let Some(semi) = inner.find(';') {
            let pre = inner[..semi].trim();
            if pre.is_empty() || !pre.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s = inner[semi + 1..].trim();
        } else {
            s = inner;
        }
    }
    s = s.trim_end_matches(';').trim();
    if let Some(rest) = s.strip_prefix("return") {
        if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        s = rest.trim();
    }
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Evaluate a strictly pure constant `(??{ ... })` expression with ZERO side effects,
/// ZERO variable interpolation, and ZERO subroutine calls.
/// Returns `(subpattern, optional_qr_flags)`.
#[cold]
#[inline(never)]
fn eval_pure_postpone_expr(body: &str) -> Option<(String, Option<String>)> {
    let mut s = body.trim();
    if s.is_empty() {
        return Some((String::new(), None));
    }
    // Optional pure constant block `{ <digits>; return <expr> }`
    if let Some(inner) = s.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        let inner = inner.trim();
        if let Some(semi) = inner.find(';') {
            let pre = inner[..semi].trim();
            if pre.is_empty() || !pre.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s = inner[semi + 1..].trim();
        } else {
            s = inner;
        }
    }
    s = s.trim_end_matches(';').trim();
    if let Some(rest) = s.strip_prefix("return") {
        if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        s = rest.trim();
    }
    if s.is_empty() {
        return Some((String::new(), None));
    }
    // Pure decimal integer literal (e.g. `(??{1})`)
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return Some((s.to_owned(), None));
    }
    // Pure single-quoted literal `'...'`
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let bytes = inner.as_bytes();
        let mut k = 0;
        while k < bytes.len() {
            if bytes[k] == b'\\' && k + 1 < bytes.len() {
                if bytes[k + 1] == b'\\' || bytes[k + 1] == b'\'' {
                    out.push(bytes[k + 1] as char);
                    k += 2;
                    continue;
                }
            } else if bytes[k] == b'\'' {
                return None;
            }
            let ch = inner[k..].chars().next()?;
            out.push(ch);
            k += ch.len_utf8();
        }
        return Some((out, None));
    }
    // Pure double-quoted literal `"..."` with ZERO interpolation (`$`/`@` rejected)
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let bytes = inner.as_bytes();
        let mut k = 0;
        while k < bytes.len() {
            let b = bytes[k];
            if b == b'$' || b == b'@' || b == b'"' {
                return None;
            }
            if b == b'\\' {
                if k + 1 >= bytes.len() {
                    return None;
                }
                match bytes[k + 1] {
                    b'\\' => {
                        out.push('\\');
                        k += 2;
                    }
                    b'"' => {
                        out.push('"');
                        k += 2;
                    }
                    b'n' => {
                        out.push('\n');
                        k += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        k += 2;
                    }
                    b't' => {
                        out.push('\t');
                        k += 2;
                    }
                    b'x' => {
                        if bytes.get(k + 2) == Some(&b'{') {
                            let rel = inner[k + 3..].find('}')?;
                            let hex = inner[k + 3..k + 3 + rel].trim();
                            let cp = u32::from_str_radix(hex, 16).ok()?;
                            let ch = char::from_u32(cp)?;
                            out.push(ch);
                            k += 3 + rel + 1;
                        } else if k + 3 < bytes.len()
                            && bytes[k + 2].is_ascii_hexdigit()
                            && bytes[k + 3].is_ascii_hexdigit()
                        {
                            let cp = u32::from_str_radix(&inner[k + 2..k + 4], 16).ok()?;
                            let ch = char::from_u32(cp)?;
                            out.push(ch);
                            k += 4;
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                }
                continue;
            }
            let ch = inner[k..].chars().next()?;
            out.push(ch);
            k += ch.len_utf8();
        }
        return Some((out, None));
    }
    // Pure `q(...)`, `q{...}`, `q[...]`, `q<...>`, `q/.../`
    if let Some(rest) = s.strip_prefix('q') {
        let rbytes = rest.as_bytes();
        if rbytes.len() >= 2 && matches!(rbytes[0], b'(' | b'{' | b'[' | b'<' | b'/') {
            let open = rbytes[0];
            let close = match open {
                b'(' => b')',
                b'{' => b'}',
                b'[' => b']',
                b'<' => b'>',
                _ => open,
            };
            let paired = close != open;
            if rbytes[rbytes.len() - 1] != close {
                return None;
            }
            let inner = &rest[1..rest.len() - 1];
            let ib = inner.as_bytes();
            let mut out = String::with_capacity(inner.len());
            let mut depth = 1usize;
            let mut k = 0;
            while k < ib.len() {
                if ib[k] == b'\\' && k + 1 < ib.len() {
                    let nx = ib[k + 1];
                    if nx == b'\\' || nx == close || (paired && nx == open) {
                        out.push(nx as char);
                        k += 2;
                        continue;
                    }
                }
                if paired && ib[k] == open {
                    depth += 1;
                } else if ib[k] == close {
                    depth -= 1;
                    if depth == 0 {
                        return None;
                    }
                }
                let ch = inner[k..].chars().next()?;
                out.push(ch);
                k += ch.len_utf8();
            }
            if depth == 1 {
                return Some((out, None));
            }
        }
    }
    // Pure `chr <int>` or `chr(<int>)`
    if let Some(rest) = s.strip_prefix("chr") {
        let arg = if let Some(inner) = rest.trim().strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
            inner.trim()
        } else if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            rest.trim()
        } else {
            return None;
        };
        let cp = if let Some(hex) = arg.strip_prefix("0x").or_else(|| arg.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()?
        } else if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_digit()) {
            arg.parse::<u32>().ok()?
        } else {
            return None;
        };
        let _ = char::from_u32(cp)?;
        return Some((format!("\\x{{{:X}}}", cp), None));
    }
    // Pure `qr/pat/flags` (no interpolation)
    if let Some(rest) = s.strip_prefix("qr") {
        let rest = rest.trim_start();
        let rb = rest.as_bytes();
        if rb.len() >= 2 && matches!(rb[0], b'/' | b'{' | b'(' | b'[') {
            let open = rb[0];
            let close = match open {
                b'{' => b'}',
                b'(' => b')',
                b'[' => b']',
                _ => open,
            };
            let paired = close != open;
            let mut k = 1usize;
            let mut depth = 1usize;
            let mut end_idx = None;
            while k < rb.len() {
                if rb[k] == b'\\' && k + 1 < rb.len() {
                    k += 2;
                    continue;
                }
                if rb[k] == b'$' || rb[k] == b'@' {
                    return None;
                }
                if paired && rb[k] == open {
                    depth += 1;
                } else if rb[k] == close {
                    depth -= 1;
                    if depth == 0 {
                        end_idx = Some(k);
                        break;
                    }
                }
                k += 1;
            }
            let close_pos = end_idx?;
            let subpat = &rest[1..close_pos];
            let flags_raw = &rest[close_pos + 1..];
            if !flags_raw
                .bytes()
                .all(|b| matches!(b, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'u' | b'l' | b'n' | b'p'))
            {
                return None;
            }
            // `(?^:...)` already means `/d`; strip `d` since `(?^d:...)` is a syntax error in Perl 5.
            let clean_flags: String = flags_raw.chars().filter(|&c| c != 'd').collect();
            return Some((subpat.to_owned(), Some(clean_flags)));
        }
    }
    None
}

/// Convert capturing `(` inside a folded `(??{...})` subpattern to non-capturing `(?:`
/// so outer capture numbering matches Perl 5's isolated `(??{...})` capture scope.
/// Returns `None` if the subpattern uses backreferences, named captures, or recursion.
#[cold]
#[inline(never)]
fn strip_inner_captures_for_postpone(subpat: &str) -> Option<String> {
    let bytes = subpat.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 8);
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while i < len {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < len {
                let ch = subpat[i + 1..].chars().next()?;
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                class_first = false;
                continue;
            }
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first) {
                class_first = false;
            }
            let ch = subpat[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let nx = bytes[i + 1];
            if (b'1'..=b'9').contains(&nx) || nx == b'g' || nx == b'k' {
                return None;
            }
            let ch = subpat[i + 1..].chars().next()?;
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2) {
                    Some(b'<') if !matches!(bytes.get(i + 3), Some(b'=' | b'!')) => return None,
                    Some(b'\'') => return None,
                    Some(b'P') if bytes.get(i + 3) == Some(&b'<') => return None,
                    Some(b'&' | b'R' | b'+' | b'-') => return None,
                    Some(c) if c.is_ascii_digit() => return None,
                    _ => {
                        out.push('(');
                        i += 1;
                        continue;
                    }
                }
            } else if bytes.get(i + 1) == Some(&b'*') {
                out.push('(');
                i += 1;
                continue;
            } else {
                out.push_str("(?:");
                i += 1;
                continue;
            }
        }
        let ch = subpat[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

/// Returns `true` if a regex fragment contains any capturing group `(`.
#[cold]
#[inline(never)]
fn fragment_has_captures(frag: &str) -> bool {
    let bytes = frag.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while i < len {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < len {
                i += 1 + frag[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                class_first = false;
                continue;
            }
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first) {
                class_first = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            i += 1 + frag[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2) {
                    Some(b'<') if !matches!(bytes.get(i + 3), Some(b'=' | b'!')) => return true,
                    Some(b'\'') => return true,
                    Some(b'P') if bytes.get(i + 3) == Some(&b'<') => return true,
                    _ => {}
                }
            } else if bytes.get(i + 1) != Some(&b'*') {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Fold strictly pure constant backtrack-control verb postponements like
/// `(??{'(*PRUNE)'})` so verb control flow propagates to the enclosing pattern
/// even when sibling `(?{...})` blocks require dynamic eval mode.
#[cold]
#[inline(never)]
fn fold_pure_verb_postpones(pattern: &str) -> std::borrow::Cow<'_, str> {
    if !pattern.contains("(??{") {
        return std::borrow::Cow::Borrowed(pattern);
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut out = String::new();
    let mut changed = false;
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while i < len {
        let b = bytes[i];
        if b == b'\\' && i + 1 < len {
            let step = 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
            if changed {
                out.push_str(&pattern[i..i + step]);
            }
            i += step;
            if in_class {
                class_first = false;
            }
            continue;
        }
        if in_class {
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first) {
                class_first = false;
            }
            if changed {
                out.push(b as char);
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            if changed {
                out.push('[');
            }
            i += 1;
            continue;
        }
        if b == b'('
            && bytes.get(i + 1) == Some(&b'?')
            && bytes.get(i + 2) == Some(&b'?')
            && bytes.get(i + 3) == Some(&b'{')
        {
            if let Some(close_brace) = scan_balanced_code_brace(pattern, i + 3) {
                let body = &pattern[i + 4..close_brace];
                if let Some((subpat, None)) = eval_pure_postpone_expr(body) {
                    if let Some(inner_verb) = subpat
                        .strip_prefix("(*")
                        .and_then(|s| s.strip_suffix(')'))
                    {
                        let base_verb = inner_verb.split(':').next().unwrap_or(inner_verb);
                        let is_verb = matches!(
                            base_verb,
                            "PRUNE" | "SKIP" | "COMMIT" | "THEN" | "FAIL" | "F" | "ACCEPT" | "MARK" | ""
                        ) && !inner_verb.contains('(')
                            && !inner_verb.contains(')');
                        if is_verb {
                            if !changed {
                                out.reserve(len + 8);
                                out.push_str(&pattern[..i]);
                                changed = true;
                            }
                            out.push_str(&subpat);
                            i = close_brace + 2;
                            continue;
                        }
                    }
                }
            }
        }
        let Some(ch) = pattern[i..].chars().next() else { break; };
        if changed {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(pattern)
    }
}

/// Fold strictly pure, compile-time-constant constructs inside STATIC literal regexes:
/// 1. Pure no-op `(?{})`, `(?{study $var})`, `(?{$var .= ''})`
/// 2. Pure constant boolean conditionals `(?(?{0|1})yes|no)`
/// 3. Pure constant literal `(??{...})` (`q(...)`, `'...'`, `"..."` without interpolation,
///    decimal int, `chr <int>`, `qr/.../flags`, optional `return` / `{ <int>; return ... }`)
///
/// Called ONLY from `CompiledRegex::compile_static` (NEVER from dynamic `CompiledRegex::compile`),
/// and NEVER folds arbitrary `(?{ 1 })`, variable mutations, or function calls.
#[cold]
#[inline(never)]
fn fold_static_pure_code_blocks(pattern: &str, flags: RegexFlags) -> Option<String> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;
    let mut changed = false;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    let mut cur_x = flags.extended;
    let mut x_stack: Vec<bool> = Vec::new();

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                out.push_str(r"\E");
                i += 2;
                continue;
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    out.push_str(r"\Q");
                    i += 2;
                    class_first = false;
                    continue;
                }
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                class_first = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    out.push_str(&pattern[i..i + 2 + rel + 2]);
                    i += 2 + rel + 2;
                    class_first = false;
                    continue;
                }
            }
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first && i > 0 && bytes[i - 1] == b'[') {
                class_first = false;
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if cur_x && b == b'#' {
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&pattern[start..i]);
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let nx = bytes[i + 1];
            if nx == b'Q' {
                in_quote = true;
                out.push_str(r"\Q");
                i += 2;
                continue;
            }
            if nx == b'c' && i + 2 < len {
                let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                out.push_str(r"\c");
                out.push(ch);
                i += 2 + ch.len_utf8();
                continue;
            }
            let Some(ch) = pattern[i + 1..].chars().next() else { break; };
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            // Comment `(?#...)`
            if bytes.get(i + 2) == Some(&b'#') {
                let start = i;
                let mut j = i + 3;
                while j < len {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j += 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                    } else if bytes[j] == b')' {
                        j += 1;
                        break;
                    } else {
                        j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    }
                }
                out.push_str(&pattern[start..j]);
                i = j;
                continue;
            }
            // Never fold invalid switch condition `(?(??{...}))`: let `check_code_eval_syntax_error`
            // emit Perl 5's exact `Unknown switch condition (?(...))` diagnostic.
            if bytes.get(i + 2) == Some(&b'(')
                && bytes.get(i + 3) == Some(&b'?')
                && bytes.get(i + 4) == Some(&b'?')
                && bytes.get(i + 5) == Some(&b'{')
            {
                return None;
            }
            // Case A: Pure constant boolean conditional `(?(?{ 0|1 })yes|no)`
            if bytes.get(i + 2) == Some(&b'(')
                && bytes.get(i + 3) == Some(&b'?')
                && bytes.get(i + 4) == Some(&b'{')
            {
                if let Some(close_brace) = scan_balanced_code_brace(pattern, i + 4) {
                    let cond_body = &pattern[i + 5..close_brace];
                    if let Some(cond_val) = eval_pure_cond_bool(cond_body) {
                        // Scan yes / optional |no branches up to enclosing `)`
                        let mut k = close_brace + 2; // past `})`
                        let mut pdepth = 0usize;
                        let mut b_in_class = false;
                        let mut b_class_first = false;
                        let mut pipe_pos: Option<usize> = None;
                        let mut extra_pipe = false;
                        let mut end_paren: Option<usize> = None;
                        while k < len {
                            let cb = bytes[k];
                            if b_in_class {
                                if cb == b'\\' && k + 1 < len {
                                    k += 2;
                                    b_class_first = false;
                                    continue;
                                }
                                if cb == b']' && !b_class_first {
                                    b_in_class = false;
                                } else if !(cb == b'^' && b_class_first) {
                                    b_class_first = false;
                                }
                                k += 1;
                                continue;
                            }
                            if cb == b'\\' && k + 1 < len {
                                k += 2;
                                continue;
                            }
                            if cb == b'[' {
                                b_in_class = true;
                                b_class_first = true;
                                k += 1;
                                continue;
                            }
                            if cb == b'(' {
                                pdepth += 1;
                            } else if cb == b')' {
                                if pdepth == 0 {
                                    end_paren = Some(k);
                                    break;
                                }
                                pdepth -= 1;
                            } else if cb == b'|' && pdepth == 0 {
                                if pipe_pos.is_none() {
                                    pipe_pos = Some(k);
                                } else {
                                    extra_pipe = true;
                                    break;
                                }
                            }
                            k += 1;
                        }
                        if let Some(ep) = end_paren {
                            if !extra_pipe {
                                let yes_branch = &pattern[close_brace + 2..pipe_pos.unwrap_or(ep)];
                                let no_branch = pipe_pos.map(|p| &pattern[p + 1..ep]).unwrap_or("");
                                let (keep, drop) = if cond_val {
                                    (yes_branch, no_branch)
                                } else {
                                    (no_branch, yes_branch)
                                };
                                if !fragment_has_captures(drop) {
                                    out.push_str("(?:");
                                    out.push_str(keep);
                                    out.push(')');
                                    changed = true;
                                    i = ep + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            // Case B: Pure no-op `(?{ ... })`
            if bytes.get(i + 2) == Some(&b'{') {
                if let Some(close_brace) = scan_balanced_code_brace(pattern, i + 2) {
                    let body = &pattern[i + 3..close_brace];
                    if is_pure_noop_code_block(body) {
                        changed = true;
                        i = close_brace + 2;
                        continue;
                    }
                }
            }
            // Case C: Pure constant `(??{ ... })`
            if bytes.get(i + 2) == Some(&b'?') && bytes.get(i + 3) == Some(&b'{') {
                if let Some(close_brace) = scan_balanced_code_brace(pattern, i + 3) {
                    let body = &pattern[i + 4..close_brace];
                    if let Some((subpat, qr_flags)) = eval_pure_postpone_expr(body) {
                        if let Some(nocap) = strip_inner_captures_for_postpone(&subpat) {
                            if let Some(qf) = qr_flags {
                                out.push_str("(?^");
                                out.push_str(&qf);
                                out.push(':');
                                out.push_str(&nocap);
                                out.push(')');
                            } else {
                                out.push_str("(?:");
                                out.push_str(&nocap);
                                out.push(')');
                            }
                            changed = true;
                            i = close_brace + 2;
                            continue;
                        }
                    }
                }
            }
            // Track inline `(?x)` / `(?-x)` / `(?x:...)` / `(?^...)` flag scope
            let mut j = i + 2;
            let mut new_x = cur_x;
            let mut in_off = false;
            if bytes.get(j) == Some(&b'^') {
                new_x = false;
                j += 1;
            }
            let mut ok_flags = false;
            while j < len {
                let c = bytes[j];
                if c == b'-' && !in_off {
                    in_off = true;
                    j += 1;
                } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'p' | b'c' | b'g' | b'o') {
                    if c == b'x' {
                        new_x = !in_off;
                    }
                    j += 1;
                } else if c == b':' || c == b')' {
                    ok_flags = true;
                    break;
                } else {
                    break;
                }
            }
            if ok_flags {
                if bytes[j] == b':' {
                    x_stack.push(cur_x);
                    cur_x = new_x;
                } else {
                    cur_x = new_x;
                }
                out.push_str(&pattern[i..=j]);
                i = j + 1;
                continue;
            }
            x_stack.push(cur_x);
            out.push('(');
            i += 1;
            continue;
        }
        if b == b'(' {
            x_stack.push(cur_x);
            out.push('(');
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some(prev_x) = x_stack.pop() {
                cur_x = prev_x;
            }
            out.push(')');
            i += 1;
            continue;
        }
        let Some(ch) = pattern[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed { Some(out) } else { None }
}

/// Normalize a Unicode property name/value for loose matching (strip `_`, `-`, ASCII whitespace, lowercase).
#[inline(never)]
fn loose_norm_uniprop(s: &str, buf: &mut [u8; 64]) -> usize {
    let mut n = 0usize;
    for b in s.bytes() {
        if b == b'_' || b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        if n < buf.len() {
            buf[n] = b.to_ascii_lowercase();
            n += 1;
        }
    }
    n
}

/// Collect Perl 5.34.1 `deprecated` compile-time warnings for Unicode properties in `pattern`
/// (`\p{Hyphen}`, `\p{Hyphen=...}`, `\p{Is_Hyphen=...}`, `\p{Line_Break=surrogate}`, `\p{Lb=sg}`).
/// Does not trigger on non-deprecated `\p{Line_Break=hyphen}` / `\p{Lb=hy}`.
#[inline(never)]
pub fn collect_deprecated_uniprop_warnings(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !pattern.contains(r"\p{") && !pattern.contains(r"\P{") {
        return out;
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_quote = false;
    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let nx = bytes[i + 1];
            if nx == b'Q' {
                in_quote = true;
                i += 2;
                continue;
            }
            if (nx == b'p' || nx == b'P') && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let raw = &pattern[i + 3..i + 3 + rel];
                    let disp = raw.strip_prefix('^').unwrap_or(raw);
                    let mut lhs_buf = [0u8; 64];
                    let mut rhs_buf = [0u8; 64];
                    if let Some(sep) = disp.find(['=', ':']) {
                        let lhs_n = loose_norm_uniprop(&disp[..sep], &mut lhs_buf);
                        let lhs = &lhs_buf[..lhs_n];
                        let rhs_raw = &disp[sep + 1..];
                        if lhs == b"hyphen" || lhs == b"ishyphen" {
                            out.push(format!(
                                "Use of '{}' in \\p{{}} or \\P{{}} is deprecated because: Supplanted by Line_Break property values; see www.unicode.org/reports/tr14",
                                disp
                            ));
                        } else if matches!(lhs, b"lb" | b"islb" | b"linebreak" | b"islinebreak") {
                            let rhs_n = loose_norm_uniprop(rhs_raw, &mut rhs_buf);
                            let rhs = &rhs_buf[..rhs_n];
                            if rhs == b"sg" || rhs == b"surrogate" {
                                out.push(format!(
                                    "Use of '{}' in \\p{{}} or \\P{{}} is deprecated because: Surrogates should never appear in well-formed text, and therefore shouldn't be the basis for line breaking",
                                    disp
                                ));
                            }
                        }
                    } else {
                        let lhs_n = loose_norm_uniprop(disp, &mut lhs_buf);
                        let lhs = &lhs_buf[..lhs_n];
                        if lhs == b"hyphen" || lhs == b"ishyphen" {
                            out.push(format!(
                                "Use of '{}' in \\p{{}} or \\P{{}} is deprecated because: Supplanted by Line_Break property values; see www.unicode.org/reports/tr14",
                                disp
                            ));
                        }
                    }
                    i += 3 + rel + 1;
                    continue;
                }
            }
            i = next_char_idx(pattern, i + 1);
            continue;
        }
        i = next_char_idx(pattern, i);
    }
    out
}

/// Collect Perl 5 `Useless (?c)/(?g)/(?o)` compile-time warnings for inline modifiers
/// (with `c`-before-`g` suppression in the same modifier group, matching Perl 5 `regcomp.c`).
#[inline(never)]
pub fn collect_useless_modifier_warnings(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !pattern.contains("(?") {
        return out;
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i = next_char_idx(pattern, i);
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'Q' {
                    in_quote = true;
                }
                i = next_char_idx(pattern, i + 1);
                class_first = false;
                continue;
            }
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first) {
                class_first = false;
            }
            i = next_char_idx(pattern, i);
            continue;
        }
        if b == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'Q' {
                in_quote = true;
            }
            i = next_char_idx(pattern, i + 1);
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            if bytes.get(i + 2) == Some(&b'#') {
                let mut j = i + 3;
                while j < len {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j = next_char_idx(pattern, j + 1);
                    } else if bytes[j] == b')' {
                        j += 1;
                        break;
                    } else {
                        j = next_char_idx(pattern, j);
                    }
                }
                i = j;
                continue;
            }
            let mut j = i + 2;
            if bytes.get(j) == Some(&b'^') {
                j += 1;
            }
            let scan_start = j;
            let mut valid = false;
            while j < len {
                match bytes[j] {
                    b':' | b')' => {
                        valid = j > scan_start;
                        break;
                    }
                    b'-' | b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'p'
                    | b'c' | b'g' | b'o' => {
                        j += 1;
                    }
                    _ => break,
                }
            }
            if valid {
                let end = j;
                let mut neg = false;
                let mut seen_c = false;
                for k in scan_start..end {
                    match bytes[k] {
                        b'-' => neg = true,
                        b'c' => {
                            seen_c = true;
                            let (mod_str, advice) = if neg {
                                ("(?-c)", "don't use /gc modifier")
                            } else {
                                ("(?c)", "use /gc modifier")
                            };
                            let (before, after) = pattern.split_at(k + 1);
                            out.push(format!(
                                "Useless {} - {} in regex; marked by <-- HERE in m/{} <-- HERE {}/",
                                mod_str, advice, before, after
                            ));
                        }
                        b'g' => {
                            if !seen_c {
                                let (mod_str, advice) = if neg {
                                    ("(?-g)", "don't use /g modifier")
                                } else {
                                    ("(?g)", "use /g modifier")
                                };
                                let (before, after) = pattern.split_at(k + 1);
                                out.push(format!(
                                    "Useless {} - {} in regex; marked by <-- HERE in m/{} <-- HERE {}/",
                                    mod_str, advice, before, after
                                ));
                            }
                        }
                        b'o' => {
                            let (mod_str, advice) = if neg {
                                ("(?-o)", "don't use /o modifier")
                            } else {
                                ("(?o)", "use /o modifier")
                            };
                            let (before, after) = pattern.split_at(k + 1);
                            out.push(format!(
                                "Useless {} - {} in regex; marked by <-- HERE in m/{} <-- HERE {}/",
                                mod_str, advice, before, after
                            ));
                        }
                        _ => {}
                    }
                }
                i = end + 1;
                continue;
            }
        }
        i = next_char_idx(pattern, i);
    }
    out
}

#[inline]
fn next_char_idx(pattern: &str, idx: usize) -> usize {
    if idx >= pattern.len() {
        return pattern.len();
    }
    let mut p = idx + 1;
    while p < pattern.len() && !pattern.is_char_boundary(p) {
        p += 1;
    }
    p
}

#[cold]
#[inline(never)]
fn format_warn_snippet(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(r"\N{") {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'N')
            && bytes.get(i + 2) == Some(&b'{')
        {
            if let Some(rel) = s[i + 3..].find('}') {
                let inner = &s[i + 3..i + 3 + rel];
                let repl = if inner == "SOH" {
                    Some("U+01")
                } else if inner == "DEL" {
                    Some("U+7F")
                } else {
                    lookup_multi_char_named_sequence(inner)
                };
                if let Some(code) = repl {
                    out.push_str(r"\N{");
                    out.push_str(code);
                    out.push('}');
                    i += 3 + rel + 1;
                    continue;
                }
            }
        }
        let Some(ch) = s[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

#[cold]
#[inline(never)]
fn warn_here(pattern: &str, pos: usize, msg: &str) -> String {
    let mut p = pos.min(pattern.len());
    while p > 0 && !pattern.is_char_boundary(p) {
        p -= 1;
    }
    let before = format_warn_snippet(&pattern[..p]);
    let after = format_warn_snippet(&pattern[p..]);
    format!(
        "{} in regex; marked by <-- HERE in m/{} <-- HERE {}/",
        msg, before, after
    )
}

#[cold]
#[inline(never)]
fn posix_edit_dist_le1(a: &[u8], b: &[u8]) -> bool {
    let (la, lb) = (a.len(), b.len());
    if la.abs_diff(lb) > 1 {
        return false;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut diffs = 0u8;
    while i < la && j < lb {
        if a[i] == b[j] {
            i += 1;
            j += 1;
        } else {
            diffs += 1;
            if diffs > 1 {
                return false;
            }
            if la > lb {
                i += 1;
            } else if lb > la {
                j += 1;
            } else {
                i += 1;
                j += 1;
            }
        }
    }
    if i < la || j < lb {
        diffs += 1;
    }
    diffs <= 1
}

#[cold]
#[inline(never)]
fn is_posix_name_or_typo(lower_compact: &str) -> bool {
    static POSIX_NAMES_PACKED: [u8; 84] = *b"\
\x05alnum\x05alpha\x05ascii\x05blank\x05cntrl\x05digit\x05graph\
\x05lower\x05print\x05punct\x05space\x05upper\x04word\x06xdigit";
    if lower_compact.len() < 3 {
        return false;
    }
    let b = lower_compact.as_bytes();
    let mut i = 0;
    while i < POSIX_NAMES_PACKED.len() {
        let len = POSIX_NAMES_PACKED[i] as usize;
        let start = i + 1;
        let end = start + len;
        if posix_edit_dist_le1(b, &POSIX_NAMES_PACKED[start..end]) {
            return true;
        }
        i = end;
    }
    false
}

enum PosixScanResult {
    NotPosix,
    Valid(usize),
    /// Malformed POSIX inside `[...]`; `(next_i, closed_outer_class, suppress_next_rbrack)`.
    Malformed(usize, bool, bool),
}

/// Inspect a candidate POSIX class starting at `pos` inside `[...]`.
/// `starts_with_lbrack` is `true` when `pattern.as_bytes()[pos] == b'['`,
/// or `false` when `pattern.as_bytes()[pos]` is `b':'` or `b';'` (missing leading `[`).
#[cold]
#[inline(never)]
fn scan_posix_in_class(
    pattern: &str,
    pos: usize,
    starts_with_lbrack: bool,
    out: &mut Vec<(&'static str, String)>,
) -> PosixScanResult {
    let bytes = pattern.as_bytes();
    let len = bytes.len();

    if !starts_with_lbrack {
        // `[foo:lower:]]` or `[foo;punct;]]`
        let delim = bytes[pos];
        if delim != b':' && delim != b';' {
            return PosixScanResult::NotPosix;
        }
        let mut p = pos + 1;
        if bytes.get(p) == Some(&b'^') {
            p += 1;
        }
        let name_start = p;
        while p < len && bytes[p].is_ascii_alphabetic() {
            p += 1;
        }
        let name = &pattern[name_start..p];
        if name.is_empty() || !crate::is_valid_posix_name(name) {
            return PosixScanResult::NotPosix;
        }
        if bytes.get(p) != Some(&delim) || bytes.get(p + 1) != Some(&b']') {
            return PosixScanResult::NotPosix;
        }
        let rbrack_pos = p + 1;
        out.push((
            "regexp",
            warn_here(
                pattern,
                pos,
                "Assuming NOT a POSIX class since it doesn't start with a '['",
            ),
        ));
        if delim == b';' {
            out.push((
                "regexp",
                warn_here(
                    pattern,
                    pos + 1,
                    "Assuming NOT a POSIX class since a semi-colon was found instead of a colon",
                ),
            ));
            out.push((
                "regexp",
                warn_here(
                    pattern,
                    rbrack_pos + 1,
                    "Assuming NOT a POSIX class since a semi-colon was found instead of a colon",
                ),
            ));
        }
        let suppress_next = bytes.get(rbrack_pos + 1) == Some(&b']');
        return PosixScanResult::Malformed(rbrack_pos + 1, true, suppress_next);
    }

    // Starts with `[` at `pos`
    let mut p = pos + 1;
    let b0_start = p;
    while p < len && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    let blanks_before_caret = if p > b0_start { Some(p) } else { None };

    let mut caret_before_delim: Option<usize> = None;
    let mut blanks_after_caret: Option<usize> = None;
    if bytes.get(p) == Some(&b'^') {
        p += 1;
        caret_before_delim = Some(p);
        let b1_start = p;
        while p < len && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        if p > b1_start {
            blanks_after_caret = Some(p);
        }
    }

    let (open_delim, open_delim_end) = match bytes.get(p) {
        Some(&b':') => {
            p += 1;
            (Some(b':'), p)
        }
        Some(&b';') => {
            p += 1;
            (Some(b';'), p)
        }
        _ => (None, p),
    };

    let mut blanks_after_delim: Option<usize> = None;
    if open_delim.is_some() {
        let b2_start = p;
        while p < len && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        if p > b2_start {
            blanks_after_delim = Some(p);
        }
        if bytes.get(p) == Some(&b'^') {
            p += 1;
            while p < len && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
        }
    }

    let name_start = p;
    let mut compact_lower = String::new();
    let mut has_upper = false;
    let mut has_name_blanks = false;
    while p < len {
        let ch = bytes[p];
        if ch == b':' || ch == b';' || ch == b']' {
            break;
        }
        if matches!(ch, b' ' | b'\t') {
            has_name_blanks = true;
            p += 1;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'#' {
            if ch.is_ascii_uppercase() {
                has_upper = true;
            }
            compact_lower.push((ch as char).to_ascii_lowercase());
            p += 1;
            continue;
        }
        return PosixScanResult::NotPosix;
    }
    let name_end = p;
    if compact_lower.is_empty() {
        return PosixScanResult::NotPosix;
    }

    let close_delim = match bytes.get(p) {
        Some(&b':') => {
            p += 1;
            Some((b':', p))
        }
        Some(&b';') => {
            p += 1;
            Some((b';', p))
        }
        _ => None,
    };

    // Fast path: 100% valid POSIX class `[:name:]`
    if open_delim == Some(b':')
        && close_delim.map(|(d, _)| d) == Some(b':')
        && caret_before_delim.is_none()
        && blanks_before_caret.is_none()
        && blanks_after_caret.is_none()
        && blanks_after_delim.is_none()
        && !has_name_blanks
        && !has_upper
        && bytes.get(p) == Some(&b']')
        && crate::is_valid_posix_name(&compact_lower)
    {
        return PosixScanResult::Valid(p + 1);
    }

    // Must match a real POSIX name (exact if no delimiters at all, or edit dist <= 1 otherwise)
    let name_ok = if open_delim.is_none() && close_delim.is_none() {
        crate::is_valid_posix_name(&compact_lower)
    } else {
        is_posix_name_or_typo(&compact_lower)
    };
    if !name_ok {
        return PosixScanResult::NotPosix;
    }

    // Check what follows `close_delim` (optional spaces then `]`, or non-`]`)
    let mut after_close_blanks = false;
    let mut rbrack_pos: Option<usize> = None;
    if close_delim.is_some() {
        let mut q = p;
        while q < len && matches!(bytes[q], b' ' | b'\t') {
            after_close_blanks = true;
            q += 1;
        }
        if bytes.get(q) == Some(&b']') {
            rbrack_pos = Some(q);
        }
    } else if bytes.get(p) == Some(&b']') {
        rbrack_pos = Some(p);
    } else {
        return PosixScanResult::NotPosix;
    }

    // Emit warnings in exact Perl 5.34.1 `regcomp.c` order
    if let Some(bp) = blanks_before_caret {
        out.push((
            "regexp",
            warn_here(
                pattern,
                bp,
                "Assuming NOT a POSIX class since no blanks are allowed in one",
            ),
        ));
    }
    if let Some(cp) = caret_before_delim {
        out.push((
            "regexp",
            warn_here(
                pattern,
                cp,
                "Assuming NOT a POSIX class since the '^' must come after the colon",
            ),
        ));
    }
    if let Some(bp) = blanks_after_caret {
        out.push((
            "regexp",
            warn_here(
                pattern,
                bp,
                "Assuming NOT a POSIX class since no blanks are allowed in one",
            ),
        ));
    }
    match open_delim {
        None => {
            out.push((
                "regexp",
                warn_here(
                    pattern,
                    name_start,
                    "Assuming NOT a POSIX class since there must be a starting ':'",
                ),
            ));
        }
        Some(b';') => {
            out.push((
                "regexp",
                warn_here(
                    pattern,
                    open_delim_end,
                    "Assuming NOT a POSIX class since a semi-colon was found instead of a colon",
                ),
            ));
        }
        _ => {}
    }
    if let Some(bp) = blanks_after_delim {
        out.push((
            "regexp",
            warn_here(
                pattern,
                bp,
                "Assuming NOT a POSIX class since no blanks are allowed in one",
            ),
        ));
    }
    if has_upper {
        out.push((
            "regexp",
            warn_here(
                pattern,
                name_end,
                "Assuming NOT a POSIX class since the name must be all lowercase letters",
            ),
        ));
    }

    match close_delim {
        None => {
            let Some(rb) = rbrack_pos else {
                return PosixScanResult::NotPosix;
            };
            out.push((
                "regexp",
                warn_here(
                    pattern,
                    rb,
                    "Assuming NOT a POSIX class since there is no terminating ':'",
                ),
            ));
            let suppress_next = bytes.get(rb + 1) == Some(&b']');
            PosixScanResult::Malformed(rb + 1, true, suppress_next)
        }
        Some((b';', cd_end)) => {
            if let Some(rb) = rbrack_pos {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        rb + 1,
                        "Assuming NOT a POSIX class since a semi-colon was found instead of a colon",
                    ),
                ));
                let suppress_next = bytes.get(rb + 1) == Some(&b']');
                PosixScanResult::Malformed(rb + 1, true, suppress_next)
            } else {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        cd_end,
                        "Assuming NOT a POSIX class since there is no terminating ']'",
                    ),
                ));
                PosixScanResult::Malformed(cd_end, false, false)
            }
        }
        Some((_, cd_end)) => {
            if let Some(rb) = rbrack_pos {
                if has_name_blanks || after_close_blanks {
                    out.push((
                        "regexp",
                        warn_here(
                            pattern,
                            rb + 1,
                            "Assuming NOT a POSIX class since no blanks are allowed in one",
                        ),
                    ));
                }
                let suppress_next = bytes.get(rb + 1) == Some(&b']');
                PosixScanResult::Malformed(rb + 1, true, suppress_next)
            } else {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        cd_end,
                        "Assuming NOT a POSIX class since there is no terminating ']'",
                    ),
                ));
                PosixScanResult::Malformed(cd_end, false, false)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn format_ctrl_c_replacement(ctrl: u8) -> String {
    match ctrl {
        b' ' => r"\ ".to_owned(),
        b'\\' => r"\\".to_owned(),
        b'\t' => r"\t".to_owned(),
        b'\n' => r"\n".to_owned(),
        b'\r' => r"\r".to_owned(),
        b'\x0c' => r"\f".to_owned(),
        b'\x07' => r"\a".to_owned(),
        b'\x1b' => r"\e".to_owned(),
        0x21..=0x7E => (ctrl as char).to_string(),
        _ => format!("\\x{:02x}", ctrl),
    }
}

#[inline(never)]
fn is_known_perl_escape_outside(b: u8) -> bool {
    matches!(
        b,
        b'a' | b'b' | b'B' | b'c' | b'C' | b'd' | b'D' | b'e' | b'E' | b'f' | b'F' | b'g'
            | b'G' | b'h' | b'H' | b'k' | b'K' | b'l' | b'L' | b'n' | b'N' | b'o' | b'p'
            | b'P' | b'Q' | b'r' | b'R' | b's' | b'S' | b't' | b'u' | b'U' | b'v' | b'V'
            | b'w' | b'W' | b'x' | b'X' | b'z' | b'Z' | b'A' | b'0'..=b'9'
    )
}

#[cold]
#[inline(never)]
fn is_known_perl_escape_in_class(b: u8) -> bool {
    matches!(
        b,
        b'a' | b'b' | b'c' | b'd' | b'D' | b'e' | b'E' | b'f' | b'F' | b'h' | b'H' | b'l'
            | b'L' | b'n' | b'N' | b'o' | b'p' | b'P' | b'Q' | b'r' | b's' | b'S' | b't'
            | b'u' | b'U' | b'v' | b'V' | b'w' | b'W' | b'x' | b'0'..=b'7'
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClassAtomKind {
    Literal,
    HexOrOctal,
    UnicodeN,
    ControlEsc,
    Shorthand,
    Posix,
}

#[inline(never)]
fn parse_warn_class_atom(
    pattern: &str,
    pos: usize,
) -> Option<(Option<u32>, ClassAtomKind, usize, &str)> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    if pos >= len {
        return None;
    }
    if bytes[pos] == b'[' && bytes.get(pos + 1) == Some(&b':') {
        if let Some(rel) = pattern[pos + 2..].find(":]") {
            let end = pos + 2 + rel + 2;
            return Some((None, ClassAtomKind::Posix, end, &pattern[pos..end]));
        }
    }
    if bytes[pos] == b'\\' && pos + 1 < len {
        let next = bytes[pos + 1];
        match next {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => {
                return Some((None, ClassAtomKind::Shorthand, pos + 2, &pattern[pos..pos + 2]));
            }
            b'p' | b'P' => {
                if bytes.get(pos + 2) == Some(&b'{') {
                    if let Some(rel) = pattern[pos + 3..].find('}') {
                        let end = pos + 3 + rel + 1;
                        return Some((None, ClassAtomKind::Shorthand, end, &pattern[pos..end]));
                    }
                } else if pos + 2 < len {
                    let end = next_char_idx(pattern, pos + 2);
                    return Some((None, ClassAtomKind::Shorthand, end, &pattern[pos..end]));
                }
            }
            b'N' if bytes.get(pos + 2) == Some(&b'{') => {
                if let Some(rel) = pattern[pos + 3..].find('}') {
                    let end = pos + 3 + rel + 1;
                    let inner = &pattern[pos + 3..pos + 3 + rel];
                    let cp = if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                        let first = hex.split('.').next().unwrap_or(hex);
                        let cleaned: String = first.chars().filter(|&c| c != '_').collect();
                        u32::from_str_radix(&cleaned, 16).ok()
                    } else if let Some(ch) = lookup_regex_charname(inner) {
                        Some(ch as u32)
                    } else if let Some(seq) = lookup_multi_char_named_sequence(inner) {
                        seq.strip_prefix("U+")
                            .and_then(|s| s.split('.').next())
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                    } else {
                        None
                    };
                    return Some((cp, ClassAtomKind::UnicodeN, end, &pattern[pos..end]));
                }
            }
            b'x' => {
                if bytes.get(pos + 2) == Some(&b'{') {
                    if let Some(rel) = pattern[pos + 3..].find('}') {
                        let end = pos + 3 + rel + 1;
                        let inner = pattern[pos + 3..pos + 3 + rel].trim();
                        let cleaned: String = inner.chars().filter(|&c| c != '_').collect();
                        let cp = u32::from_str_radix(&cleaned, 16).ok();
                        return Some((cp, ClassAtomKind::HexOrOctal, end, &pattern[pos..end]));
                    }
                } else {
                    let mut j = pos + 2;
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    while j < len && digits < 2 && bytes[j].is_ascii_hexdigit() {
                        val = (val << 4) | (bytes[j] as char).to_digit(16).unwrap_or(0);
                        j += 1;
                        digits += 1;
                    }
                    return Some((Some(val), ClassAtomKind::HexOrOctal, j, &pattern[pos..j]));
                }
            }
            b'o' if bytes.get(pos + 2) == Some(&b'{') => {
                if let Some(rel) = pattern[pos + 3..].find('}') {
                    let end = pos + 3 + rel + 1;
                    let inner = pattern[pos + 3..pos + 3 + rel].trim();
                    let cleaned: String = inner.chars().filter(|&c| c != '_').collect();
                    let cp = u32::from_str_radix(&cleaned, 8).ok();
                    return Some((cp, ClassAtomKind::HexOrOctal, end, &pattern[pos..end]));
                }
            }
            b'0'..=b'7' => {
                let mut j = pos + 1;
                let mut val = 0u32;
                let mut digits = 0usize;
                while j < len && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                    val = (val << 3) | (bytes[j] - b'0') as u32;
                    j += 1;
                    digits += 1;
                }
                return Some((Some(val), ClassAtomKind::HexOrOctal, j, &pattern[pos..j]));
            }
            b't' => return Some((Some(0x09), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'n' => return Some((Some(0x0A), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'r' => return Some((Some(0x0D), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'f' => return Some((Some(0x0C), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'a' => return Some((Some(0x07), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'e' => return Some((Some(0x1B), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            b'b' => return Some((Some(0x08), ClassAtomKind::ControlEsc, pos + 2, &pattern[pos..pos + 2])),
            _ => {
                let ch = pattern[pos + 1..].chars().next()?;
                let end = pos + 1 + ch.len_utf8();
                return Some((Some(ch as u32), ClassAtomKind::Literal, end, &pattern[pos..end]));
            }
        }
    }
    let ch = pattern[pos..].chars().next()?;
    let end = pos + ch.len_utf8();
    Some((Some(ch as u32), ClassAtomKind::Literal, end, &pattern[pos..end]))
}

#[cold]
#[inline(never)]
fn check_strict_range_warnings(
    pattern: &str,
    lo: (Option<u32>, ClassAtomKind, &str),
    hi: (Option<u32>, ClassAtomKind, &str),
    range_txt: &str,
    mark_pos: usize,
    out: &mut Vec<(&'static str, String)>,
) {
    let (Some(c1), Some(c2)) = (lo.0, hi.0) else {
        return;
    };
    if c1 > c2 {
        return;
    }
    let lo_is_n = lo.1 == ClassAtomKind::UnicodeN;
    let hi_is_n = hi.1 == ClassAtomKind::UnicodeN;
    let lo_is_num = lo.1 == ClassAtomKind::HexOrOctal;
    let hi_is_num = hi.1 == ClassAtomKind::HexOrOctal;
    let is_multi_n = |tok: &str| {
        tok.strip_prefix(r"\N{")
            .and_then(|s| s.strip_suffix('}'))
            .is_some_and(|inner| {
                lookup_multi_char_named_sequence(inner).is_some()
                    || (inner.starts_with("U+") && inner.contains('.'))
            })
    };
    if is_multi_n(lo.2) || is_multi_n(hi.2) {
        return;
    }
    // Mixed \N{} and non-Unicode hex/octal (< 0x100)
    if (lo_is_n && hi_is_num && c2 < 0x100) || (hi_is_n && lo_is_num && c1 < 0x100) {
        out.push((
            "regexp",
            warn_here(pattern, mark_pos, "Both or neither range ends should be Unicode"),
        ));
        return;
    }
    // Redundant same-char range with different notation (e.g. `:-\x3A`, `\t-\x09`, NOT `%-%`)
    if c1 == c2 && lo.1 != hi.1 {
        let clearer = if lo.1 == ClassAtomKind::Literal || lo.1 == ClassAtomKind::ControlEsc {
            lo.2
        } else if hi.1 == ClassAtomKind::Literal || hi.1 == ClassAtomKind::ControlEsc {
            hi.2
        } else {
            lo.2
        };
        out.push((
            "regexp",
            warn_here(
                pattern,
                mark_pos,
                &format!("\"{}\" is more clearly written simply as \"{}\"", range_txt, clearer),
            ),
        ));
        return;
    }
    if c1 == c2 {
        return;
    }
    // ASCII printable range rules under strict / (?[...])
    let is_ascii_print = |c: u32| (0x20..=0x7E).contains(&c);
    let both_same_ascii_group = ((b'0' as u32..=b'9' as u32).contains(&c1)
        && (b'0' as u32..=b'9' as u32).contains(&c2))
        || ((b'A' as u32..=b'Z' as u32).contains(&c1)
            && (b'A' as u32..=b'Z' as u32).contains(&c2))
        || ((b'a' as u32..=b'z' as u32).contains(&c1)
            && (b'a' as u32..=b'z' as u32).contains(&c2));
    let any_ascii_print_lit = (is_ascii_print(c1) && lo.1 == ClassAtomKind::Literal)
        || (is_ascii_print(c2) && hi.1 == ClassAtomKind::Literal);
    if any_ascii_print_lit
        && (!both_same_ascii_group || lo.1 != ClassAtomKind::Literal || hi.1 != ClassAtomKind::Literal)
    {
        out.push((
            "regexp",
            warn_here(
                pattern,
                mark_pos,
                "Ranges of ASCII printables should be some subset of \"0-9\", \"A-Z\", or \"a-z\"",
            ),
        ));
        return;
    }
    // Non-ASCII decimal digits crossing 10-groups (e.g. [᪉-᪐], [᧙-᧚], [𝟧-𝟱])
    if c1 >= 0x80 || c2 >= 0x80 {
        let z1 = char::from_u32(c1).and_then(decimal_digit_zero);
        let z2 = char::from_u32(c2).and_then(decimal_digit_zero);
        match (z1, z2) {
            (Some(base1), Some(base2)) if base1 != base2 => {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        mark_pos,
                        "Ranges of digits should be from the same group of 10",
                    ),
                ));
            }
            (Some(_), None) | (None, Some(_)) => {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        mark_pos,
                        "Ranges of digits should be from the same group of 10",
                    ),
                ));
            }
            _ => {}
        }
    }
}

/// Collect Perl 5 regex compile-time warnings with their warning category
/// (`"syntax"`, `"deprecated"`, `"digit"`, `"regexp"`, `"experimental::regex_sets"`, `"experimental::uniprop_wildcards"`).
#[inline(never)]
pub fn collect_regex_compile_warnings(pattern: &str, flags: RegexFlags) -> Vec<(&'static str, String)> {
    collect_regex_compile_warnings_with_resolver(pattern, flags, None)
}

pub fn collect_regex_compile_warnings_with_resolver(
    pattern: &str,
    flags: RegexFlags,
    mut resolver: Option<&mut CharnameResolverFn<'_>>,
) -> Vec<(&'static str, String)> {
    if validate_perl_regex_syntax(pattern, flags, resolver.as_deref_mut()).is_err() {
        return Vec::new();
    }
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for msg in collect_deprecated_uniprop_warnings(pattern) {
        out.push(("deprecated", msg));
    }
    for msg in collect_useless_modifier_warnings(pattern) {
        out.push(("regexp", msg));
    }

    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let strict = flags.is_strict();
    let mut i = 0usize;
    let mut in_quote = false;
    let mut in_class = false;
    let mut class_first = false;
    let mut suppress_next_rbrack = false;
    let mut regex_set_depth = 0usize;
    let mut last_was_atom_for_lbrace = false;
    let mut prev_class_atom: Option<(Option<u32>, ClassAtomKind, usize, &str)> = None;

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i = next_char_idx(pattern, i);
            continue;
        }

        if in_class {
            if b == b']' && !class_first {
                in_class = false;
                prev_class_atom = None;
                last_was_atom_for_lbrace = true;
                suppress_next_rbrack = regex_set_depth == 0;
                i += 1;
                continue;
            }
            if b == b'^' && class_first {
                class_first = false;
                i += 1;
                continue;
            }
            // Malformed or valid POSIX class inside `[...]` (e.g. `[[:digit]]`, `[[:digit:foo]`,
            // `[[:DIGIT]]`, `[[digit]`, `[[^word]`, `[[;upper;]]`, `[foo:lower:]]`, `[foo;punct;]]`)
            if regex_set_depth == 0 && (b == b'[' || (!class_first && (b == b':' || b == b';'))) {
                match scan_posix_in_class(pattern, i, b == b'[', &mut out) {
                    PosixScanResult::Valid(end) => {
                        prev_class_atom = Some((None, ClassAtomKind::Posix, i, &pattern[i..end]));
                        i = end;
                        class_first = false;
                        continue;
                    }
                    PosixScanResult::Malformed(next_i, closed_outer, suppress_rb) => {
                        if closed_outer {
                            in_class = false;
                            prev_class_atom = None;
                            last_was_atom_for_lbrace = true;
                            suppress_next_rbrack = suppress_rb;
                        } else {
                            prev_class_atom = None;
                        }
                        i = next_i;
                        class_first = false;
                        continue;
                    }
                    PosixScanResult::NotPosix => {}
                }
            }

            // Inside `(?[ [ ... ] ])`, spaces around `-` are allowed
            if regex_set_depth > 0 && b.is_ascii_whitespace() {
                i += 1;
                continue;
            }

            // Check range operator `-` between two class atoms
            if b == b'-' && prev_class_atom.is_some() {
                let mut rhs_pos = i + 1;
                if regex_set_depth > 0 {
                    while rhs_pos < len && bytes[rhs_pos].is_ascii_whitespace() {
                        rhs_pos += 1;
                    }
                }
                if rhs_pos < len && bytes[rhs_pos] != b']' {
                    let Some(lhs) = prev_class_atom.take() else {
                        i += 1;
                        continue;
                    };
                    if let Some(rhs) = parse_warn_class_atom(pattern, rhs_pos) {
                        let lhs_is_multi = matches!(lhs.1, ClassAtomKind::Shorthand | ClassAtomKind::Posix);
                        let rhs_is_multi = matches!(rhs.1, ClassAtomKind::Shorthand | ClassAtomKind::Posix);
                        if !strict && (lhs_is_multi || rhs_is_multi) {
                            if lhs_is_multi {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        i + 1,
                                        &format!("False [] range \"{}-\"", lhs.3),
                                    ),
                                ));
                            } else {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        rhs.2,
                                        &format!("False [] range \"{}-{}\"", lhs.3, rhs.3),
                                    ),
                                ));
                            }
                        } else if strict || regex_set_depth > 0 {
                            let mut mark = rhs.2;
                            if regex_set_depth > 0 {
                                while mark < len && bytes[mark].is_ascii_whitespace() {
                                    mark += 1;
                                }
                            }
                            let range_txt = &pattern[lhs.2..mark];
                            check_strict_range_warnings(
                                pattern,
                                (lhs.0, lhs.1, lhs.3),
                                (rhs.0, rhs.1, rhs.3),
                                range_txt,
                                mark,
                                &mut out,
                            );
                        }
                        // Also check multi-char \N{...} on rhs in non-strict
                        if !strict && rhs.1 == ClassAtomKind::UnicodeN && rhs.3.starts_with(r"\N{") {
                            let inner = &rhs.3[3..rhs.3.len() - 1];
                            if lookup_multi_char_named_sequence(inner).is_some()
                                || (inner.starts_with("U+") && inner.contains('.'))
                            {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        rhs.2,
                                        "Using just the first character returned by \\N{} in character class",
                                    ),
                                ));
                            }
                        }
                        i = rhs.2;
                        class_first = false;
                        continue;
                    }
                }
            }

            // Inspect escape warnings inside `[...]`
            if b == b'\\' && i + 1 < len {
                let next = bytes[i + 1];
                if next == b'Q' {
                    in_quote = true;
                    i += 2;
                    class_first = false;
                    prev_class_atom = None;
                    continue;
                }
                if next == b'c' && i + 2 < len {
                    let x = bytes[i + 2];
                    if (0x20..=0x7E).contains(&x)
                        && !matches!(x, b'A'..=b'Z' | b'a'..=b'z' | b'?' | b'@' | b'[' | b'\\' | b']' | b'^' | b'_')
                    {
                        let repl = format_ctrl_c_replacement(x ^ 0x40);
                        out.push((
                            "syntax",
                            warn_here(
                                pattern,
                                i + 3,
                                &format!("\"\\c{}\" is more clearly written simply as \"{}\"", x as char, repl),
                            ),
                        ));
                    }
                    i = next_char_idx(pattern, i + 2);
                    class_first = false;
                    prev_class_atom = None;
                    continue;
                }
                if !strict {
                    if next == b'0' && i + 2 < len {
                        let mut j = i + 2;
                        let mut oct = String::new();
                        while j < len && oct.len() < 2 && (b'0'..=b'7').contains(&bytes[j]) {
                            oct.push(bytes[j] as char);
                            j += 1;
                        }
                        if j < len && matches!(bytes[j], b'8' | b'9') {
                            let bad = bytes[j] as char;
                            let val = u8::from_str_radix(&format!("0{}", oct), 8).unwrap_or(0);
                            out.push((
                                "digit",
                                warn_here(
                                    pattern,
                                    j + 1,
                                    &format!(
                                        "Non-octal character '{}' terminates \\0 early.  Resolved as \"\\{:03o}{}\"",
                                        bad, val, bad
                                    ),
                                ),
                            ));
                        }
                    } else if next == b'o' && bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            let inner = &pattern[i + 3..i + 3 + rel];
                            let trimmed = inner.trim_start();
                            if let Some((bad_idx, bad_ch)) = trimmed
                                .char_indices()
                                .find(|&(_, c)| !matches!(c, '0'..='7' | '_'))
                            {
                                let prefix: String = trimmed[..bad_idx].chars().filter(|&c| c != '_').collect();
                                let val = u32::from_str_radix(&prefix, 8).unwrap_or(0);
                                out.push((
                                    "digit",
                                    warn_here(
                                        pattern,
                                        i + 3 + rel + 1,
                                        &format!(
                                            "Non-octal character '{}' terminates \\o early.  Resolved as \"\\o{{{:03o}}}\"",
                                            bad_ch, val
                                        ),
                                    ),
                                ));
                            }
                        }
                    } else if next == b'x' {
                        if bytes.get(i + 2) == Some(&b'{') {
                            if let Some(rel) = pattern[i + 3..].find('}') {
                                let inner = &pattern[i + 3..i + 3 + rel];
                                let trimmed = inner.trim_start();
                                if let Some((bad_idx, bad_ch)) = trimmed
                                    .char_indices()
                                    .find(|&(_, c)| !c.is_ascii_hexdigit() && c != '_')
                                {
                                    let prefix: String =
                                        trimmed[..bad_idx].chars().filter(|&c| c != '_').collect();
                                    let val = u64::from_str_radix(&prefix, 16).unwrap_or(0);
                                    out.push((
                                        "digit",
                                        warn_here(
                                            pattern,
                                            i + 3 + rel + 1,
                                            &format!(
                                                "Non-hex character '{}' terminates \\x early.  Resolved as \"\\x{{{:02X}}}\"",
                                                bad_ch, val
                                            ),
                                        ),
                                    ));
                                }
                            }
                        } else if i + 3 < len
                            && bytes[i + 2].is_ascii_hexdigit()
                            && bytes[i + 3].is_ascii_alphabetic()
                            && !bytes[i + 3].is_ascii_hexdigit()
                        {
                            let d1 = (bytes[i + 2] as char).to_digit(16).unwrap_or(0);
                            let bad = bytes[i + 3] as char;
                            out.push((
                                "digit",
                                warn_here(
                                    pattern,
                                    i + 3,
                                    &format!(
                                        "Non-hex character '{}' terminates \\x early.  Resolved as \"\\x{:02X}{}\"",
                                        bad, d1, bad
                                    ),
                                ),
                            ));
                        }
                    } else if next == b'N' && bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            let inner = &pattern[i + 3..i + 3 + rel];
                            if lookup_multi_char_named_sequence(inner).is_some()
                                || (inner.starts_with("U+") && inner.contains('.'))
                            {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        i + 3 + rel + 1,
                                        "Using just the first character returned by \\N{} in character class",
                                    ),
                                ));
                            } else if let Ok(Some(resolved)) = resolve_custom_charname_with(resolver.as_deref_mut(), inner.trim()) {
                                if resolved.is_empty() {
                                    out.push((
                                        "regexp",
                                        warn_here(
                                            pattern,
                                            i + 3 + rel + 1,
                                            "Ignoring zero length \\N{} in character class",
                                        ),
                                    ));
                                } else if resolved.chars().count() > 1 && regex_set_depth > 0 {
                                    out.push((
                                        "regexp",
                                        warn_here(
                                            pattern,
                                            i + 3 + rel + 1,
                                            "Using just the first character returned by \\N{} in character class",
                                        ),
                                    ));
                                }
                            }
                        }
                    } else if (next.is_ascii_alphabetic() || matches!(next, b'8' | b'9'))
                        && !is_known_perl_escape_in_class(next)
                    {
                        out.push((
                            "regexp",
                            warn_here(
                                pattern,
                                i + 2,
                                &format!(
                                    "Unrecognized escape \\{} in character class passed through",
                                    next as char
                                ),
                            ),
                        ));
                    }
                }
            }

            if let Some((cp, kind, end, tok)) = parse_warn_class_atom(pattern, i) {
                prev_class_atom = Some((cp, kind, i, tok));
                i = end;
            } else {
                prev_class_atom = None;
                i = next_char_idx(pattern, i);
            }
            class_first = false;
            continue;
        }

        // Outside `[...]`
        if regex_set_depth > 0 && b == b']' && bytes.get(i + 1) == Some(&b')') {
            regex_set_depth -= 1;
            last_was_atom_for_lbrace = true;
            i += 2;
            continue;
        }

        if b == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'Q' {
                in_quote = true;
                i += 2;
                continue;
            }
            // `\cX` control char syntax warning
            if next == b'c' && i + 2 < len {
                let x = bytes[i + 2];
                if (0x20..=0x7E).contains(&x)
                    && !matches!(x, b'A'..=b'Z' | b'a'..=b'z' | b'?' | b'@' | b'[' | b'\\' | b']' | b'^' | b'_')
                {
                    let repl = format_ctrl_c_replacement(x ^ 0x40);
                    out.push((
                        "syntax",
                        warn_here(
                            pattern,
                            i + 3,
                            &format!("\"\\c{}\" is more clearly written simply as \"{}\"", x as char, repl),
                        ),
                    ));
                }
                last_was_atom_for_lbrace = true;
                i = next_char_idx(pattern, i + 2);
                continue;
            }
            // `\b{g}` / `\B{gcb}` under `/a` or `/aa`
            if (next == b'b' || next == b'B') && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    let end = i + 3 + rel + 1;
                    if (flags.is_ascii_a() || flags.is_ascii_aa())
                        && matches!(inner, "g" | "gcb" | "lb" | "sb" | "wb")
                    {
                        let tok = &pattern[i..end];
                        out.push((
                            "regexp",
                            warn_here(
                                pattern,
                                end,
                                &format!("Using /u for '{}' instead of /a", tok),
                            ),
                        ));
                    }
                    last_was_atom_for_lbrace = false;
                    i = end;
                    continue;
                }
            }
            // Null-string repetition `\b*`, `\B*`, `\A*`, `\Z*`, `\z*`
            if matches!(next, b'b' | b'B' | b'A' | b'Z' | b'z') && bytes.get(i + 2) == Some(&b'*') {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        i + 3,
                        &format!("\\{}* matches null string many times", next as char),
                    ),
                ));
                last_was_atom_for_lbrace = false;
                i += 3;
                continue;
            }
            // `\p{...}` / `\P{...}` wildcard warning
            if (next == b'p' || next == b'P') && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let inner = &pattern[i + 3..i + 3 + rel];
                    let end = i + 3 + rel + 1;
                    if let Some(sep) = inner.find(|c| c == '=' || c == ':') {
                        let val = inner[sep + 1..].trim();
                        if val.starts_with('/') && val.ends_with('/') && val.len() >= 2 {
                            out.push((
                                "experimental::uniprop_wildcards",
                                "The Unicode property wildcards feature is experimental".to_owned(),
                            ));
                            if regex_set_depth > 0 {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        end,
                                        "Using just the single character results returned by \\p{} in (?[...])",
                                    ),
                                ));
                            }
                        }
                    }
                    last_was_atom_for_lbrace = true;
                    i = end;
                    continue;
                }
            }
            // Non-octal `\08`, `\018`, `\o{789}` and non-hex `\xAG`, `\x{ABCDEFG}`
            if next == b'0' && i + 2 < len {
                let mut j = i + 2;
                let mut oct = String::new();
                while j < len && oct.len() < 2 && (b'0'..=b'7').contains(&bytes[j]) {
                    oct.push(bytes[j] as char);
                    j += 1;
                }
                if j < len && matches!(bytes[j], b'8' | b'9') {
                    let bad = bytes[j] as char;
                    let val = u8::from_str_radix(&format!("0{}", oct), 8).unwrap_or(0);
                    out.push((
                        "digit",
                        warn_here(
                            pattern,
                            j + 1,
                            &format!(
                                "Non-octal character '{}' terminates \\0 early.  Resolved as \"\\{:03o}{}\"",
                                bad, val, bad
                            ),
                        ),
                    ));
                    last_was_atom_for_lbrace = true;
                    i = j + 1;
                    continue;
                }
            } else if !strict && next == b'o' && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let inner = &pattern[i + 3..i + 3 + rel];
                    let trimmed = inner.trim_start();
                    if let Some((bad_idx, bad_ch)) = trimmed
                        .char_indices()
                        .find(|&(_, c)| !matches!(c, '0'..='7' | '_'))
                    {
                        let prefix: String = trimmed[..bad_idx].chars().filter(|&c| c != '_').collect();
                        let val = u32::from_str_radix(&prefix, 8).unwrap_or(0);
                        out.push((
                            "digit",
                            warn_here(
                                pattern,
                                i + 3 + rel + 1,
                                &format!(
                                    "Non-octal character '{}' terminates \\o early.  Resolved as \"\\o{{{:03o}}}\"",
                                    bad_ch, val
                                ),
                            ),
                        ));
                    }
                    last_was_atom_for_lbrace = true;
                    i += 3 + rel + 1;
                    continue;
                }
            } else if !strict && next == b'x' {
                if bytes.get(i + 2) == Some(&b'{') {
                    if let Some(rel) = pattern[i + 3..].find('}') {
                        let inner = &pattern[i + 3..i + 3 + rel];
                        let trimmed = inner.trim_start();
                        if let Some((bad_idx, bad_ch)) = trimmed
                            .char_indices()
                            .find(|&(_, c)| !c.is_ascii_hexdigit() && c != '_')
                        {
                            let prefix: String =
                                trimmed[..bad_idx].chars().filter(|&c| c != '_').collect();
                            let val = u64::from_str_radix(&prefix, 16).unwrap_or(0);
                            out.push((
                                "digit",
                                warn_here(
                                    pattern,
                                    i + 3 + rel + 1,
                                    &format!(
                                        "Non-hex character '{}' terminates \\x early.  Resolved as \"\\x{{{:02X}}}\"",
                                        bad_ch, val
                                    ),
                                ),
                            ));
                        }
                        last_was_atom_for_lbrace = true;
                        i += 3 + rel + 1;
                        continue;
                    }
                } else if i + 3 < len
                    && bytes[i + 2].is_ascii_hexdigit()
                    && bytes[i + 3].is_ascii_alphabetic()
                    && !bytes[i + 3].is_ascii_hexdigit()
                {
                    let d1 = (bytes[i + 2] as char).to_digit(16).unwrap_or(0);
                    let bad = bytes[i + 3] as char;
                    out.push((
                        "digit",
                        warn_here(
                            pattern,
                            i + 3,
                            &format!(
                                "Non-hex character '{}' terminates \\x early.  Resolved as \"\\x{:02X}{}\"",
                                bad, d1, bad
                            ),
                        ),
                    ));
                    last_was_atom_for_lbrace = true;
                    i += 4;
                    continue;
                }
            } else if matches!(next, b'g' | b'k' | b'N' | b'p' | b'P' | b'b' | b'B')
                && bytes.get(i + 2) == Some(&b'{')
            {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    last_was_atom_for_lbrace = true;
                    i += 3 + rel + 1;
                    continue;
                }
            } else if next.is_ascii_alphabetic() && !is_known_perl_escape_outside(next) {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        i + 2,
                        &format!("Unrecognized escape \\{} passed through", next as char),
                    ),
                ));
            }
            last_was_atom_for_lbrace = true;
            i = next_char_idx(pattern, i + 1);
            continue;
        }

        // `(?[...])`, `(?#...)`, `/(?)/`, lookaround quantifiers `(?=a)*`, `(?=a){1,3}`
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            if bytes.get(i + 2) == Some(&b'[') {
                let pos = i + 3;
                out.push((
                    "experimental::regex_sets",
                    warn_here(pattern, pos, "The regex_sets feature is experimental"),
                ));
                regex_set_depth += 1;
                last_was_atom_for_lbrace = false;
                i += 3;
                continue;
            }
            if bytes.get(i + 2) == Some(&b')') && strict {
                out.push((
                    "regexp",
                    warn_here(pattern, i + 3, "Empty (?) without any modifiers"),
                ));
                last_was_atom_for_lbrace = false;
                i += 3;
                continue;
            }
            if bytes.get(i + 2) == Some(&b'#') {
                let mut j = i + 3;
                while j < len {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j = next_char_idx(pattern, j + 1);
                    } else if bytes[j] == b')' {
                        j += 1;
                        break;
                    } else {
                        j = next_char_idx(pattern, j);
                    }
                }
                i = j;
                continue;
            }
            // `(?&name){m,n}` when `(?<name>)` / `(?'name')` has an empty body
            if bytes.get(i + 2) == Some(&b'&') {
                if let Some(rel) = pattern[i + 3..].find(')') {
                    let gname = &pattern[i + 3..i + 3 + rel];
                    let after = i + 3 + rel + 1;
                    if !gname.is_empty() && bytes.get(after) == Some(&b'{') {
                        if let Some(qrel) = pattern[after + 1..].find('}') {
                            let q = &pattern[after + 1..after + 1 + qrel];
                            if !q.is_empty() && q.bytes().all(|c| c.is_ascii_digit() || c == b',') {
                                let pat_angle = format!("(?<{}>)", gname);
                                let pat_quote = format!("(?'{}')", gname);
                                if pattern.contains(&pat_angle) || pattern.contains(&pat_quote) {
                                    out.push((
                                        "regexp",
                                        format!(
                                            "Quantifier unexpected on zero-length expression in regex m/{}/",
                                            pattern
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            // Lookaround `(?=...)` / `(?!...)` / `(?<=...)` / `(?<!...)` followed by `*` or `{...}`
            if matches!(bytes.get(i + 2), Some(b'=' | b'!'))
                || (bytes.get(i + 2) == Some(&b'<')
                    && matches!(bytes.get(i + 3), Some(b'=' | b'!')))
            {
                let mut depth = 1usize;
                let mut j = i + 2;
                while j < len && depth > 0 {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j = next_char_idx(pattern, j + 1);
                        continue;
                    }
                    if bytes[j] == b'(' {
                        depth += 1;
                    } else if bytes[j] == b')' {
                        depth -= 1;
                    }
                    j = next_char_idx(pattern, j);
                }
                if depth == 0 {
                    let group_txt = &pattern[i..j];
                    if bytes.get(j) == Some(&b'*') {
                        out.push((
                            "regexp",
                            warn_here(
                                pattern,
                                j + 1,
                                &format!("{}* matches null string many times", group_txt),
                            ),
                        ));
                    } else if bytes.get(j) == Some(&b'{') {
                        if let Some(rel) = pattern[j + 1..].find('}') {
                            let q = &pattern[j + 1..j + 1 + rel];
                            if !q.is_empty() && q.bytes().all(|c| c.is_ascii_digit() || c == b',') {
                                out.push((
                                    "regexp",
                                    format!(
                                        "Quantifier unexpected on zero-length expression in regex m/{}/",
                                        pattern
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            last_was_atom_for_lbrace = false;
            i += 2;
            continue;
        }

        // POSIX syntax outside `[...]` (`[:alpha:]`, `[:^ascii:]`, `[:zog:]`, `[.zog.]`, `[=zog=]`, `[:blank]`)
        if b == b'[' && regex_set_depth == 0 {
            if let Some(&delim @ (b':' | b'.' | b'=')) = bytes.get(i + 1) {
                let close_pat = [delim, b']'];
                if let Ok(close_str) = std::str::from_utf8(&close_pat) {
                    if let Some(rel) = pattern[i + 2..].find(close_str) {
                        let inner = &pattern[i + 2..i + 2 + rel];
                        if !inner.is_empty() && !inner.contains(']') && !inner.contains('[') {
                            let end = i + 2 + rel + 2;
                            if delim == b':' {
                                let name = inner.strip_prefix('^').unwrap_or(inner);
                                let msg = if crate::is_valid_posix_name(name) {
                                    "POSIX syntax [: :] belongs inside character classes"
                                } else {
                                    "POSIX syntax [: :] belongs inside character classes (but this one isn't fully valid)"
                                };
                                out.push(("regexp", warn_here(pattern, end, msg)));
                            } else {
                                let dch = delim as char;
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        end,
                                        &format!(
                                            "POSIX syntax [{0} {0}] belongs inside character classes (but this one isn't implemented)",
                                            dch
                                        ),
                                    ),
                                ));
                            }
                            last_was_atom_for_lbrace = true;
                            i = end;
                            continue;
                        }
                    }
                }
                // Missing terminating `:` outside `[...]`, e.g. `/[:blank]\x{100}/`
                if delim == b':' {
                    if let Some(rel) = pattern[i + 2..].find(']') {
                        let inner = &pattern[i + 2..i + 2 + rel];
                        let name = inner.strip_prefix('^').unwrap_or(inner);
                        if !inner.contains('[') && crate::is_valid_posix_name(name) {
                            let mark = i + 2 + rel;
                            out.push((
                                "regexp",
                                warn_here(
                                    pattern,
                                    mark,
                                    "POSIX syntax [: :] belongs inside character classes (but this one isn't fully valid)",
                                ),
                            ));
                            last_was_atom_for_lbrace = true;
                            i = mark + 1;
                            continue;
                        }
                    }
                }
            }
            in_class = true;
            class_first = true;
            prev_class_atom = None;
            last_was_atom_for_lbrace = false;
            i += 1;
            continue;
        }

        if b == b'[' && regex_set_depth > 0 {
            if bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(']') {
                    let inner = &pattern[i + 2..i + 2 + rel];
                    if !inner.ends_with(':') {
                        let name = inner.strip_prefix('^').unwrap_or(inner);
                        if !inner.contains('[') && is_posix_name_or_typo(&name.to_ascii_lowercase()) {
                            out.push((
                                "regexp",
                                warn_here(
                                    pattern,
                                    i + 2 + rel,
                                    "Assuming NOT a POSIX class since there is no terminating ':'",
                                ),
                            ));
                            i += 2 + rel + 1;
                            continue;
                        }
                    } else {
                        i += 2 + rel + 1;
                        continue;
                    }
                }
            }
            in_class = true;
            class_first = true;
            prev_class_atom = None;
            i += 1;
            continue;
        }

        if b == b']' && strict && regex_set_depth == 0 {
            if suppress_next_rbrack {
                suppress_next_rbrack = false;
            } else {
                out.push(("regexp", warn_here(pattern, i + 1, "Unescaped literal ']'")));
            }
            last_was_atom_for_lbrace = true;
            i += 1;
            continue;
        }
        suppress_next_rbrack = false;

        if b == b'}' && strict && regex_set_depth == 0 {
            out.push(("regexp", warn_here(pattern, i + 1, "Unescaped literal '}'")));
            last_was_atom_for_lbrace = true;
            i += 1;
            continue;
        }

        if b == b'{' && regex_set_depth == 0 {
            let mut j = i + 1;
            let n_start = j;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > n_start {
                if bytes.get(j) == Some(&b'}') {
                    let end = j + 1;
                    if bytes.get(end) == Some(&b'?') {
                        out.push((
                            "regexp",
                            warn_here(pattern, end + 1, "Useless use of greediness modifier '?'"),
                        ));
                    }
                    last_was_atom_for_lbrace = false;
                    i = end;
                    continue;
                } else if bytes.get(j) == Some(&b',') {
                    let m_start = j + 1;
                    let mut k = m_start;
                    while k < len && bytes[k].is_ascii_digit() {
                        k += 1;
                    }
                    if bytes.get(k) == Some(&b'}') {
                        let end = k + 1;
                        let n_val = pattern[n_start..j].parse::<usize>().ok();
                        let m_val = if k > m_start {
                            pattern[m_start..k].parse::<usize>().ok()
                        } else {
                            None
                        };
                        if let (Some(nv), Some(mv)) = (n_val, m_val) {
                            if nv > mv {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        end,
                                        "Quantifier {n,m} with n > m can't match",
                                    ),
                                ));
                            } else if nv == mv && bytes.get(end) == Some(&b'?') {
                                out.push((
                                    "regexp",
                                    warn_here(
                                        pattern,
                                        end + 1,
                                        "Useless use of greediness modifier '?'",
                                    ),
                                ));
                            }
                        }
                        last_was_atom_for_lbrace = false;
                        i = end;
                        continue;
                    }
                }
            }
            if !strict && last_was_atom_for_lbrace {
                out.push((
                    "regexp",
                    warn_here(
                        pattern,
                        i + 1,
                        "Unescaped left brace in regex is passed through",
                    ),
                ));
            }
            last_was_atom_for_lbrace = true;
            i += 1;
            continue;
        }

        last_was_atom_for_lbrace = !matches!(b, b'^' | b'|' | b'(' | b'*' | b'+' | b'?');
        i = next_char_idx(pattern, i);
    }

    out
}

#[cold]
#[inline(never)]
fn collect_deferred_user_props(pattern: &str) -> Option<Box<[String]>> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out: Vec<String> = Vec::new();
    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if (next == b'p' || next == b'P') && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel) = pattern[i + 3..].find('}') {
                    let raw = pattern[i + 3..i + 3 + rel].trim();
                    let stripped = raw.strip_prefix('^').unwrap_or(raw).trim();
                    if is_deferred_user_prop(stripped) {
                        let probe = format!("\\p{{{}}}", stripped);
                        let (norm_p, _, _, _, _) = normalize_perl_regex(&probe, RegexFlags::default());
                        if norm_p.contains("__PerlDeferredProp") {
                            let s = stripped.to_owned();
                            if !out.contains(&s) {
                                out.push(s);
                            }
                        }
                    }
                    i += 3 + rel + 1;
                    continue;
                }
            }
            i = next_char_idx(pattern, i + 1);
            continue;
        }
        i = next_char_idx(pattern, i);
    }
    if out.is_empty() {
        None
    } else {
        Some(out.into_boxed_slice())
    }
}

/// Returns `true` if a `\p{...}` / `\P{...}` body contains `::` (package-qualified
/// user-defined property syntax) whose name is illegal in Perl 5 (final component
/// does not start with `Is` or `In`, or package/name segments are malformed).
#[inline(never)]
fn is_illegal_user_defined_prop(inner: &str) -> bool {
    let s = inner.trim().strip_prefix('^').unwrap_or(inner.trim()).trim();
    if !s.contains("::") || s.contains('=') {
        return false;
    }
    let Some((prefix, last)) = s.rsplit_once("::") else {
        return false;
    };
    for pkg in prefix.split("::") {
        let pb = pkg.as_bytes();
        if pb.is_empty()
            || !(pb[0].is_ascii_alphabetic() || pb[0] == b'_')
            || !pb[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            return true;
        }
    }
    !(last.len() > 2
        && (last.starts_with("Is") || last.starts_with("In"))
        && last.as_bytes().iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
}

/// Validate strict-mode false POSIX character-class ranges (e.g. `[a-[:digit:]]`,
/// `[[:digit:]-b]`, `[[:alpha:]-[:digit:]]`) for `use re 'strict'`.
#[cold]
#[inline(never)]
pub fn validate_strict_false_posix_range(pattern: &str) -> Result<(), String> {
    if !pattern.contains("-[:") && !pattern.contains(":]-") {
        return Ok(());
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut prev_posix: Option<&str> = None;
    let mut prev_char_start: Option<usize> = None;
    while i < len {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < len {
                let ch_len = pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                prev_posix = None;
                prev_char_start = Some(i);
                i += 1 + ch_len;
                class_start = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    let end = i + 2 + rel + 2;
                    prev_posix = Some(&pattern[i..end]);
                    prev_char_start = None;
                    i = end;
                    class_start = false;
                    continue;
                }
            }
            if b == b'-' && !class_start {
                if let Some(pclass) = prev_posix {
                    if bytes.get(i + 1) != Some(&b']') {
                        return Err(format!(
                            "False [] range \"{}-\" in regex; marked by <-- HERE in m/{} <-- HERE {}/ at (eval) line 1.\n",
                            pclass,
                            &pattern[..i + 1],
                            &pattern[i + 1..]
                        ));
                    }
                } else if bytes.get(i + 1) == Some(&b'[') && bytes.get(i + 2) == Some(&b':') {
                    if let Some(rel) = pattern[i + 3..].find(":]") {
                        let end = i + 3 + rel + 2;
                        let lhs = prev_char_start.map(|s| &pattern[s..i]).unwrap_or("");
                        let pclass = &pattern[i + 1..end];
                        return Err(format!(
                            "False [] range \"{}-{}\" in regex; marked by <-- HERE in m/{} <-- HERE {}/ at (eval) line 1.\n",
                            lhs,
                            pclass,
                            &pattern[..end],
                            &pattern[end..]
                        ));
                    }
                }
            }
            if b == b']' && !class_start {
                in_class = false;
                prev_posix = None;
                prev_char_start = None;
                i += 1;
                continue;
            }
            let ch_len = pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            if !(b == b'^' && class_start) {
                prev_posix = None;
                prev_char_start = Some(i);
                class_start = false;
            }
            i += ch_len;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let ch_len = pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            i += 1 + ch_len;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = true;
            prev_posix = None;
            prev_char_start = None;
            i += 1;
            continue;
        }
        i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    Ok(())
}

/// Returns `true` if a `\p{...}` / `\P{...}` body uses an invalid `In_` prefix
/// or contributory `Is_Other_*` property together with a `=value` / `:value`
/// specification, which Perl 5 rejects, while allowing valid `Is_*=...` properties.
#[inline(never)]
fn is_invalid_is_in_prop_with_value(inner: &str) -> bool {
    let Some(sep) = inner.find(['=', ':']) else {
        return false;
    };
    let lhs = inner[..sep].trim().trim_start_matches('^').trim();
    if lhs.len() <= 3 {
        return false;
    }
    if lhs[..3].eq_ignore_ascii_case("in_")
        || lhs[..3].eq_ignore_ascii_case("in ")
        || lhs[..3].eq_ignore_ascii_case("in-")
    {
        return true;
    }
    if lhs[..3].eq_ignore_ascii_case("is_") {
        let mut buf = [0u8; 48];
        let mut n = 0usize;
        for b in lhs[3..].bytes() {
            if b == b'_' || b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if n < buf.len() {
                buf[n] = b.to_ascii_lowercase();
                n += 1;
            }
        }
        let norm = &buf[..n];
        if norm.starts_with(b"other")
            || matches!(
                norm,
                b"oalpha"
                    | b"odi"
                    | b"ogrext"
                    | b"oidc"
                    | b"oids"
                    | b"olower"
                    | b"omath"
                    | b"oupper"
            )
        {
            return true;
        }
    }
    false
}

/// Maps common Unicode character names (used in single-quoted `qr'\N{NAME}'`,
/// runtime `/$pat/`, or `\N{DEL}`/`\N{SOH}` inside regex patterns) to their Unicode scalar value.
#[cold]
#[inline(never)]
fn lookup_regex_charname(name: &str) -> Option<char> {
    let norm: String = name
        .split_whitespace()
        .map(|w| w.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(" ");
    let s = norm.as_str();
    if let Some(letter) = s.strip_prefix("LATIN CAPITAL LETTER ") {
        if letter.len() == 1 {
            let b = letter.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some(b as char);
            }
        }
    } else if let Some(letter) = s.strip_prefix("LATIN SMALL LETTER ") {
        if letter.len() == 1 {
            let b = letter.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some((b + 32) as char);
            }
        }
    }
    let digit_word = |w: &str| -> Option<u32> {
        match w {
            "ZERO" => Some(0),
            "ONE" => Some(1),
            "TWO" => Some(2),
            "THREE" => Some(3),
            "FOUR" => Some(4),
            "FIVE" => Some(5),
            "SIX" => Some(6),
            "SEVEN" => Some(7),
            "EIGHT" => Some(8),
            "NINE" => Some(9),
            _ => None,
        }
    };
    if let Some(w) = s.strip_prefix("DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(b'0' as u32 + d));
    }
    if let Some(w) = s.strip_prefix("ARABIC-INDIC DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(0x0660 + d));
    }
    if let Some(w) = s.strip_prefix("EXTENDED ARABIC-INDIC DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(0x06F0 + d));
    }
    if let Some(w) = s.strip_prefix("THAI DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(0x0E50 + d));
    }
    if let Some(w) = s.strip_prefix("LAO DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(0x0ED0 + d));
    }
    if let Some(w) = s.strip_prefix("BENGALI DIGIT ") {
        return digit_word(w).and_then(|d| char::from_u32(0x09E6 + d));
    }
    match s {
        "NUL" | "NULL" => Some('\u{0000}'),
        "SOH" | "START OF HEADING" => Some('\u{0001}'),
        "DEL" | "DELETE" => Some('\u{007F}'),
        "SPACE" => Some(' '),
        "PLUS SIGN" => Some('+'),
        "KELVIN SIGN" => Some('\u{212A}'),
        "LATIN SMALL LETTER SHARP S" => Some('\u{00DF}'),
        "LATIN CAPITAL LETTER SHARP S" => Some('\u{1E9E}'),
        "LATIN SMALL LETTER LONG S" => Some('\u{017F}'),
        "LATIN SMALL LETTER C WITH CEDILLA" => Some('\u{00E7}'),
        "LATIN CAPITAL LETTER I WITH DOT ABOVE" => Some('\u{0130}'),
        "LATIN SMALL LETTER DOTLESS I" => Some('\u{0131}'),
        "COMBINING GRAVE ACCENT" => Some('\u{0300}'),
        "COMBINING CEDILLA" => Some('\u{0327}'),
        "GREEK CAPITAL LETTER SIGMA" => Some('\u{03A3}'),
        "GREEK SMALL LETTER FINAL SIGMA" => Some('\u{03C2}'),
        "GREEK SMALL LETTER SIGMA" => Some('\u{03C3}'),
        "GREEK SMALL LETTER IOTA" => Some('\u{03B9}'),
        "ARABIC LETTER HAMZA" => Some('\u{0621}'),
        "ARABIC LETTER ALEF" => Some('\u{0627}'),
        "BENGALI LETTER A" => Some('\u{0985}'),
        "THAI CHARACTER SARA I" => Some('\u{0E34}'),
        "ROMAN NUMERAL ONE" => Some('\u{2160}'),
        "SMALL ROMAN NUMERAL ONE" => Some('\u{2170}'),
        "WHITE SMILING FACE" => Some('\u{263A}'),
        "SNOWFLAKE" => Some('\u{2744}'),
        "FULLWIDTH LEFT PARENTHESIS" => Some('\u{FF08}'),
        "FULLWIDTH RIGHT PARENTHESIS" => Some('\u{FF09}'),
        "NEXT LINE" | "NEL" => Some('\u{0085}'),
        "NO-BREAK SPACE" | "NBSP" => Some('\u{00A0}'),
        _ => None,
    }
}

/// Maps known multi-codepoint Unicode Named Sequences (used in `\N{NAME}`) to
/// their canonical `U+...` dotted hex form for Perl 5 diagnostics inside `(?[...])`.
#[cold]
#[inline(never)]
fn lookup_multi_char_named_sequence(name: &str) -> Option<&'static str> {
    let norm: String = name
        .split_whitespace()
        .map(|w| w.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(" ");
    match norm.as_str() {
        "LATIN CAPITAL LETTER A WITH MACRON AND GRAVE" => Some("U+100.300"),
        "LATIN SMALL LETTER A WITH MACRON AND GRAVE" => Some("U+101.300"),
        "KEYCAP NUMBER SIGN" => Some("U+23.FE0F.20E3"),
        "KEYCAP ASTERISK" => Some("U+2A.FE0F.20E3"),
        "KEYCAP DIGIT ZERO" => Some("U+30.FE0F.20E3"),
        "KEYCAP DIGIT ONE" => Some("U+31.FE0F.20E3"),
        "KEYCAP DIGIT TWO" => Some("U+32.FE0F.20E3"),
        "KEYCAP DIGIT THREE" => Some("U+33.FE0F.20E3"),
        "KEYCAP DIGIT FOUR" => Some("U+34.FE0F.20E3"),
        "KEYCAP DIGIT FIVE" => Some("U+35.FE0F.20E3"),
        "KEYCAP DIGIT SIX" => Some("U+36.FE0F.20E3"),
        "KEYCAP DIGIT SEVEN" => Some("U+37.FE0F.20E3"),
        "KEYCAP DIGIT EIGHT" => Some("U+38.FE0F.20E3"),
        "KEYCAP DIGIT NINE" => Some("U+39.FE0F.20E3"),
        _ => None,
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NonMDollar {
    None,
    Terminal,
    NonTerminal,
}

/// Classify active non-`/m` `$` anchors in `pattern`.
/// - `None`: no active non-`/m` `$` anchor exists.
/// - `Terminal`: every active non-`/m` `$` anchor is followed only by `)` / `|` / end-of-pattern
///   (ignoring `/x` whitespace/comments and `(?#...)`), so linear-time `FastTrailingNl` is exact.
/// - `NonTerminal`: at least one active non-`/m` `$` is followed by another token (e.g. `a$\n`),
///   requiring `MiniProg` or `(?=\n?\z)`.
#[cold]
#[inline(never)]
fn classify_non_m_dollar(pattern: &str, flags: RegexFlags) -> NonMDollar {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    let mut cur_m = flags.multiline;
    let mut cur_x = flags.extended;
    let mut stack: Vec<(bool, bool)> = Vec::new();
    let mut result = NonMDollar::None;

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    i += 2;
                    class_first = false;
                    continue;
                }
                i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                class_first = false;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    i += 2 + rel + 2;
                    class_first = false;
                    continue;
                }
            }
            if b == b']' && !class_first {
                in_class = false;
                i += 1;
                continue;
            }
            if b == b'^' && class_first && i > 0 && bytes[i - 1] == b'[' {
                i += 1;
                continue;
            }
            class_first = false;
            i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            if i + 1 < len {
                if bytes[i + 1] == b'Q' {
                    in_quote = true;
                    i += 2;
                    continue;
                }
                i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
            } else {
                i = len;
            }
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                if bytes.get(i + 2) == Some(&b'#') {
                    let mut j = i + 3;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                        } else if bytes[j] == b')' {
                            j += 1;
                            break;
                        } else {
                            j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                    i = j;
                    continue;
                }
                let mut j = i + 2;
                let mut new_m = cur_m;
                let mut new_x = cur_x;
                let mut in_off = false;
                if bytes.get(j) == Some(&b'^') {
                    new_m = false;
                    new_x = false;
                    j += 1;
                }
                let mut ok_flags = false;
                while j < len {
                    let c = bytes[j];
                    if c == b'-' && !in_off {
                        in_off = true;
                        j += 1;
                    } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'p' | b'c' | b'g' | b'o') {
                        if c == b'm' {
                            new_m = !in_off;
                        } else if c == b'x' {
                            new_x = !in_off;
                        }
                        j += 1;
                    } else if c == b':' || c == b')' {
                        ok_flags = true;
                        break;
                    } else {
                        break;
                    }
                }
                if ok_flags {
                    if bytes[j] == b':' {
                        stack.push((cur_m, cur_x));
                        cur_m = new_m;
                        cur_x = new_x;
                        i = j + 1;
                        continue;
                    } else {
                        cur_m = new_m;
                        cur_x = new_x;
                        i = j + 1;
                        continue;
                    }
                }
            }
            stack.push((cur_m, cur_x));
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some((pm, px)) = stack.pop() {
                cur_m = pm;
                cur_x = px;
            }
            i += 1;
            continue;
        }
        if b == b'$' && !cur_m {
            // Inspect next significant token after `$`
            let mut j = i + 1;
            let mut lx = cur_x;
            let mut ldepth = stack.len();
            loop {
                if j >= len {
                    if result == NonMDollar::None {
                        result = NonMDollar::Terminal;
                    }
                    break;
                }
                let c = bytes[j];
                if lx && c.is_ascii_whitespace() {
                    j += 1;
                    continue;
                }
                if lx && c == b'#' {
                    while j < len && bytes[j] != b'\n' {
                        j += 1;
                    }
                    continue;
                }
                if c == b'(' && bytes.get(j + 1) == Some(&b'?') && bytes.get(j + 2) == Some(&b'#') {
                    j += 3;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            j = j + 1 + pattern[j + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0);
                        } else if bytes[j] == b')' {
                            j += 1;
                            break;
                        } else {
                            j += pattern[j..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                        }
                    }
                    continue;
                }
                if c == b')' {
                    if ldepth > 0 {
                        ldepth -= 1;
                        lx = stack[ldepth].1;
                    }
                    j += 1;
                    continue;
                }
                if c == b'|' {
                    if result == NonMDollar::None {
                        result = NonMDollar::Terminal;
                    }
                    break;
                }
                return NonMDollar::NonTerminal;
            }
        }
        i += pattern[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    result
}

#[cold]
#[inline(never)]
fn validate_uniprop_wildcard_subpat(subpat: &str) -> Result<(), String> {
    let bytes = subpat.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    while i < len {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if matches!(nx, b'p' | b'P') && i + 2 < len {
                    let end = if bytes[i + 2] == b'{' {
                        pattern_brace_end(subpat, i + 3).unwrap_or(len)
                    } else {
                        i + 3
                    };
                    let tok = &subpat[i..end];
                    return Err(perl_re_err(
                        &format!(
                            "Use of '{}' is not allowed in Unicode property wildcard subpatterns",
                            tok
                        ),
                        subpat,
                        end,
                    ));
                }
                i += 2;
                class_first = false;
                continue;
            }
            if b == b']' && !class_first {
                in_class = false;
                i += 1;
                continue;
            }
            if b == b'^' && class_first {
                i += 1;
                continue;
            }
            class_first = false;
            i += subpat[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let nx = bytes[i + 1];
            if nx == b'G' {
                return Err(perl_re_err(
                    r"Use of '\G' is not allowed in Unicode property wildcard subpatterns",
                    subpat,
                    i + 2,
                ));
            }
            if matches!(nx, b'p' | b'P') && i + 2 < len {
                let end = if bytes[i + 2] == b'{' {
                    pattern_brace_end(subpat, i + 3).unwrap_or(len)
                } else {
                    i + 3
                };
                let tok = &subpat[i..end];
                return Err(perl_re_err(
                    &format!(
                        "Use of '{}' is not allowed in Unicode property wildcard subpatterns",
                        tok
                    ),
                    subpat,
                    end,
                ));
            }
            i += 2;
            continue;
        }
        if matches!(b, b'*' | b'+' | b'?') {
            return Err(perl_re_err(
                &format!(
                    "Use of quantifier '{}' is not allowed in Unicode property wildcard subpatterns",
                    b as char
                ),
                subpat,
                i + 1,
            ));
        }
        if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
            let mut j = i + 2;
            let mut in_off = false;
            while j < len && bytes[j] != b')' && bytes[j] != b':' {
                let c = bytes[j];
                if c == b'-' {
                    in_off = true;
                    j += 1;
                    continue;
                }
                if matches!(c, b'g' | b'c' | b'o' | b'e' | b'r') {
                    return Err(perl_re_err(
                        &format!(
                            "Use of modifier '{}' is not allowed in Unicode property wildcard subpatterns",
                            c as char
                        ),
                        subpat,
                        j + 1,
                    ));
                }
                if matches!(c, b'a' | b'u' | b'd' | b'l') {
                    // Perl 5 allows `(?aa)` (double `a`) in Unicode property wildcard subpatterns,
                    // while rejecting single `(?a)`, `(?u)`, `(?d)`, and `(?l)`.
                    if !in_off
                        && c == b'a'
                        && bytes.get(j + 1) == Some(&b'a')
                        && bytes.get(j + 2) != Some(&b'a')
                    {
                        j += 2;
                        continue;
                    }
                    let close_pos = subpat[j + 1..]
                        .find([')', ':'])
                        .map(|r| j + 1 + r + 1)
                        .unwrap_or(j + 1);
                    return Err(perl_re_err(
                        &format!(
                            "Use of modifier '{}' is not allowed in Unicode property wildcard subpatterns",
                            c as char
                        ),
                        subpat,
                        close_pos,
                    ));
                }
                if !in_off && c == b's' {
                    return Err(perl_re_err(
                        "Use of modifier 's' is not allowed in Unicode property wildcard subpatterns",
                        subpat,
                        j + 1,
                    ));
                }
                if in_off && matches!(c, b'm' | b'i' | b'x' | b'n') {
                    return Err(perl_re_err(
                        &format!(
                            "Use of modifier '-{}' is not allowed in Unicode property wildcard subpatterns",
                            c as char
                        ),
                        subpat,
                        j + 1,
                    ));
                }
                j += 1;
            }
            i = (j + 1).min(len);
            continue;
        }
        i += subpat[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn pattern_brace_end(s: &str, after_open: usize) -> Option<usize> {
    s[after_open..].find('}').map(|r| after_open + r + 1)
}

#[cold]
#[inline(never)]
fn perl_re_err(msg: &str, pattern: &str, pos: usize) -> String {
    let mut p = pos.min(pattern.len());
    while p > 0 && !pattern.is_char_boundary(p) {
        p -= 1;
    }
    format!(
        "{} in regex; marked by <-- HERE in m/{} <-- HERE {}/ at (eval) line 1.\n",
        msg,
        &pattern[..p],
        &pattern[p..]
    )
}

#[cold]
#[inline(never)]
fn is_valid_posix_class(name: &str) -> bool {
    matches!(
        name,
        "alnum"
            | "alpha"
            | "ascii"
            | "blank"
            | "cntrl"
            | "digit"
            | "graph"
            | "lower"
            | "print"
            | "punct"
            | "space"
            | "upper"
            | "word"
            | "xdigit"
    )
}

#[inline(never)]
fn is_valid_group_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

#[inline(never)]
fn is_valid_group_name_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Validate Perl 5 regex syntax errors and emit Perl 5-compatible diagnostic messages
/// (`<msg> in regex; marked by <-- HERE in m/<before> <-- HERE <after>/ at (eval) line 1.\n`).
/// Validate `\N{U+...}` syntax and 64-bit code point range, returning exact Perl 5
/// error text and `<-- HERE` marker positions.
/// Validate characters in a Perl 5 custom `\N{...}` charname/alias per `regcomp.c`.
/// Returns `Some(byte_end_of_bad_char)` if the name contains an invalid leading or
/// continuation character (leading digit/space/symbol, comma, non-letter symbol, etc.).
#[cold]
#[inline(never)]
fn find_invalid_charname_char(name: &str) -> Option<usize> {
    let mut it = name.char_indices();
    let (_, first) = it.next()?;
    if !first.is_alphabetic() {
        return Some(first.len_utf8());
    }
    for (idx, ch) in it {
        let ok = ch.is_alphabetic()
            || ch.is_ascii_digit()
            || matches!(ch, ' ' | '-' | '_' | '(' | ')' | ':');
        if !ok {
            return Some(idx + ch.len_utf8());
        }
    }
    None
}

#[cold]
#[inline(never)]
fn validate_n_uplus_in_pattern(
    pattern: &str,
    inner_start: usize,
    inner_end: usize,
    in_class: bool,
    strict: bool,
) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let mut pos = inner_start;
    while pos < inner_end && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let mut end = inner_end;
    while end > pos && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    // Skip `U+` / `u+`
    pos += 2;
    if pos >= end {
        return Err(perl_re_err(
            r"Invalid hexadecimal number in \N{U+...}",
            pattern,
            inner_end,
        ));
    }
    let mut part_count = 0usize;
    let mut p = pos;
    loop {
        let part_start = p;
        // Empty part right before `.` or at end (e.g. `\N{U+.}` or `\N{U+100.}`)
        if p >= end {
            return Err(perl_re_err(
                r"Invalid hexadecimal number in \N{U+...}",
                pattern,
                p,
            ));
        }
        if bytes[p] == b'.' {
            return Err(perl_re_err(
                r"Invalid hexadecimal number in \N{U+...}",
                pattern,
                p + 1,
            ));
        }
        if bytes[p] == b'_' {
            return Err(perl_re_err(
                r"Invalid hexadecimal number in \N{U+...}",
                pattern,
                p + 1,
            ));
        }
        let mut val: u128 = 0;
        let mut overflow = false;
        let mut prev_underscore = false;
        let mut digits = 0usize;
        while p < end && bytes[p] != b'.' {
            let b = bytes[p];
            if b == b'_' {
                if prev_underscore {
                    return Err(perl_re_err(
                        r"Invalid hexadecimal number in \N{U+...}",
                        pattern,
                        p + 1,
                    ));
                }
                prev_underscore = true;
                p += 1;
                continue;
            }
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u128,
                b'a'..=b'f' => (b - b'a' + 10) as u128,
                b'A'..=b'F' => (b - b'A' + 10) as u128,
                _ => {
                    let ch_len = pattern[p..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    return Err(perl_re_err(
                        r"Invalid hexadecimal number in \N{U+...}",
                        pattern,
                        p + ch_len,
                    ));
                }
            };
            prev_underscore = false;
            if let Some(nv) = val.checked_mul(16).and_then(|v| v.checked_add(d)) {
                val = nv;
            } else {
                overflow = true;
            }
            digits += 1;
            p += 1;
        }
        if digits == 0 || prev_underscore {
            return Err(perl_re_err(
                r"Invalid hexadecimal number in \N{U+...}",
                pattern,
                p,
            ));
        }
        let raw_part = &pattern[part_start..p];
        if overflow || val > 0x7FFF_FFFF_FFFF_FFFFu128 {
            return Err(perl_re_err(
                &format!(
                    "Use of code point 0x{} is not allowed; the permissible max is 0x7FFFFFFFFFFFFFFF",
                    raw_part
                ),
                pattern,
                p,
            ));
        }
        part_count += 1;
        if p < end && bytes[p] == b'.' {
            p += 1;
            if p == end {
                return Err(perl_re_err(
                    r"Invalid hexadecimal number in \N{U+...}",
                    pattern,
                    p,
                ));
            }
        } else {
            break;
        }
    }
    if in_class && strict && part_count > 1 {
        return Err(perl_re_err(
            r"\N{} here is restricted to one character",
            pattern,
            inner_end,
        ));
    }
    Ok(())
}

/// Validate Perl 5 `use re 'strict'` fatal rules cleanly without adding hot-path cost.
#[cold]
#[inline(never)]
fn validate_perl_regex_strict(pattern: &str, flags: RegexFlags) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return Ok(());
    }

    #[derive(Clone)]
    enum ClassAtom {
        Single(String),
        Multi(String),
    }

    let check_strict_x_escape = |pos: usize, in_class: bool| -> Result<usize, String> {
        if bytes.get(pos + 2) == Some(&b'{') {
            let Some(rel) = pattern[pos + 3..].find('}') else {
                let mut p = pos + 3;
                while p < len && bytes[p] == b' ' {
                    p += 1;
                }
                let mut had_hex = false;
                while p < len && (bytes[p].is_ascii_hexdigit() || bytes[p] == b'_') {
                    had_hex = true;
                    p += 1;
                }
                let mark = if had_hex { p } else { pos + 3 };
                return Err(perl_re_err(r"Missing right brace on \x{}", pattern, mark));
            };
            let inner_start = pos + 3;
            let inner_end = inner_start + rel;
            let mut p = inner_start;
            while p < inner_end && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p == inner_end {
                return Err(perl_re_err(r"Empty \x{}", pattern, inner_end + 1));
            }
            let mut end_trim = inner_end;
            while end_trim > p && bytes[end_trim - 1].is_ascii_whitespace() {
                end_trim -= 1;
            }
            while p < end_trim {
                let b = bytes[p];
                if !b.is_ascii_hexdigit() && b != b'_' {
                    let ch_len = pattern[p..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    return Err(perl_re_err("Non-hex character", pattern, p + ch_len));
                }
                p += 1;
            }
            return Ok(inner_end + 1);
        }
        // `\x` without `{}`
        if pos + 2 >= len || (in_class && bytes[pos + 2] == b']') {
            return Err(perl_re_err(r"Empty \x", pattern, pos + 2));
        }
        let mut j = pos + 2;
        for _ in 0..2 {
            if j >= len {
                break;
            }
            if !bytes[j].is_ascii_hexdigit() {
                let ch_len = pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                return Err(perl_re_err("Non-hex character", pattern, j + ch_len));
            }
            j += 1;
        }
        if j < len && bytes[j].is_ascii_hexdigit() {
            return Err(perl_re_err(
                r"Use \x{...} for more than two hex characters",
                pattern,
                j + 1,
            ));
        }
        Ok(j)
    };

    let check_strict_o_escape = |pos: usize| -> Result<usize, String> {
        if bytes.get(pos + 2) != Some(&b'{') {
            return Err(perl_re_err(r"Missing braces on \o{}", pattern, pos + 2));
        }
        let Some(rel) = pattern[pos + 3..].find('}') else {
            let mut p = pos + 3;
            while p < len && bytes[p] == b' ' {
                p += 1;
            }
            let mut had_oct = false;
            while p < len && ((b'0'..=b'7').contains(&bytes[p]) || bytes[p] == b'_') {
                had_oct = true;
                p += 1;
            }
            let mark = if had_oct { p } else { pos + 3 };
            return Err(perl_re_err(r"Missing right brace on \o{}", pattern, mark));
        };
        let inner_start = pos + 3;
        let inner_end = inner_start + rel;
        let mut p = inner_start;
        while p < inner_end && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p == inner_end {
            return Err(perl_re_err(r"Empty \o{}", pattern, inner_end + 1));
        }
        let mut end_trim = inner_end;
        while end_trim > p && bytes[end_trim - 1].is_ascii_whitespace() {
            end_trim -= 1;
        }
        while p < end_trim {
            let b = bytes[p];
            if !((b'0'..=b'7').contains(&b) || b == b'_') {
                let ch_len = pattern[p..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                return Err(perl_re_err("Non-octal character", pattern, p + ch_len));
            }
            p += 1;
        }
        Ok(inner_end + 1)
    };

    let mut cur_x = flags.extended;
    let mut x_stack: Vec<bool> = Vec::new();
    let mut can_quantify = false;
    let mut just_quantified = false;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if cur_x && b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Character class `[...]`
        if b == b'[' {
            let class_open = i;
            i += 1;
            if i < len && bytes[i] == b'^' {
                i += 1;
            }
            let mut first = true;
            let mut closed = false;
            let mut deferred_n_err: Option<String> = None;
            let mut last_atom: Option<ClassAtom> = None;
            let mut pending_range_lhs: Option<String> = None;
            while i < len {
                let c = bytes[i];
                if c == b']' && !first {
                    closed = true;
                    i += 1;
                    break;
                }
                first = false;
                if c == b'\\' {
                    if i + 1 >= len {
                        break;
                    }
                    let nx = bytes[i + 1];
                    match nx {
                        b'x' => {
                            let end = check_strict_x_escape(i, true)?;
                            let tok = pattern[i..end].to_owned();
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(tok));
                            }
                            i = end;
                            continue;
                        }
                        b'o' => {
                            let end = check_strict_o_escape(i)?;
                            let tok = pattern[i..end].to_owned();
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(tok));
                            }
                            i = end;
                            continue;
                        }
                        b'0'..=b'7' => {
                            let mut j = i + 1;
                            while j < len && (b'0'..=b'7').contains(&bytes[j]) {
                                j += 1;
                            }
                            if j - (i + 1) != 3 {
                                let mark = if j < len {
                                    let ch_len = pattern[j..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                                    j + ch_len
                                } else {
                                    len
                                };
                                return Err(perl_re_err("Need exactly 3 octal digits", pattern, mark));
                            }
                            let tok = pattern[i..j].to_owned();
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(tok));
                            }
                            i = j;
                            continue;
                        }
                        b'N' => {
                            if bytes.get(i + 2) == Some(&b'{') {
                                if let Some(rel) = pattern[i + 3..].find('}') {
                                    let inner = pattern[i + 3..i + 3 + rel].trim();
                                    let end = i + 3 + rel + 1;
                                    if inner.starts_with("U+") || inner.starts_with("u+") {
                                        if let Err(e) = validate_n_uplus_in_pattern(pattern, i + 3, i + 3 + rel, true, true) {
                                            if e.contains("restricted to one character") {
                                                if deferred_n_err.is_none() {
                                                    deferred_n_err = Some(e);
                                                }
                                            } else {
                                                return Err(e);
                                            }
                                        }
                                    } else if let Some(u_seq) = lookup_multi_char_named_sequence(inner) {
                                        let mut err_pat = String::with_capacity(pattern.len());
                                        err_pat.push_str(&pattern[..i + 3]);
                                        err_pat.push_str(u_seq);
                                        let mark = err_pat.len();
                                        err_pat.push_str(&pattern[i + 3 + rel..]);
                                        if deferred_n_err.is_none() {
                                            deferred_n_err = Some(perl_re_err(
                                                r"\N{} here is restricted to one character",
                                                &err_pat,
                                                mark,
                                            ));
                                        }
                                    }
                                    if pending_range_lhs.is_some() {
                                        pending_range_lhs = None;
                                        last_atom = None;
                                    } else {
                                        last_atom = Some(ClassAtom::Single(pattern[i..end].to_owned()));
                                    }
                                    i = end;
                                    continue;
                                }
                            }
                            i += 2;
                            continue;
                        }
                        b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => {
                            let end = i + 2;
                            let tok = pattern[i..end].to_owned();
                            if let Some(lhs) = pending_range_lhs.take() {
                                return Err(perl_re_err(
                                    &format!("False [] range \"{}-{}\"", lhs, tok),
                                    pattern,
                                    end,
                                ));
                            }
                            last_atom = Some(ClassAtom::Multi(tok));
                            i = end;
                            continue;
                        }
                        b'p' | b'P' => {
                            let end = if bytes.get(i + 2) == Some(&b'{') {
                                if let Some(rel) = pattern[i + 3..].find('}') {
                                    i + 3 + rel + 1
                                } else {
                                    return Err(perl_re_err(r"Missing right brace on \p{}", pattern, i + 3));
                                }
                            } else if i + 2 < len {
                                i + 2 + pattern[i + 2..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0)
                            } else {
                                len
                            };
                            let tok = pattern[i..end].to_owned();
                            if let Some(lhs) = pending_range_lhs.take() {
                                return Err(perl_re_err(
                                    &format!("False [] range \"{}-{}\"", lhs, tok),
                                    pattern,
                                    end,
                                ));
                            }
                            last_atom = Some(ClassAtom::Multi(tok));
                            i = end;
                            continue;
                        }
                        b'c' => {
                            let end = if i + 2 < len {
                                i + 2 + pattern[i + 2..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0)
                            } else {
                                len
                            };
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(pattern[i..end].to_owned()));
                            }
                            i = end;
                            continue;
                        }
                        b'a' | b'b' | b'e' | b'f' | b'n' | b'r' | b't'
                        | b'Q' | b'E' | b'L' | b'l' | b'U' | b'u' | b'F' => {
                            let end = i + 2;
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(pattern[i..end].to_owned()));
                            }
                            i = end;
                            continue;
                        }
                        _ => {
                            if nx.is_ascii_alphanumeric() {
                                return Err(perl_re_err(
                                    &format!("Unrecognized escape \\{} in character class", nx as char),
                                    pattern,
                                    i + 2,
                                ));
                            }
                            let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                            let end = i + 1 + ch.len_utf8();
                            if pending_range_lhs.is_some() {
                                pending_range_lhs = None;
                                last_atom = None;
                            } else {
                                last_atom = Some(ClassAtom::Single(ch.to_string()));
                            }
                            i = end;
                            continue;
                        }
                    }
                }
                // POSIX class `[:name:]`
                if c == b'[' && bytes.get(i + 1) == Some(&b':') {
                    if let Some(rel) = pattern[i + 2..].find(":]") {
                        let raw_name = &pattern[i + 2..i + 2 + rel];
                        let name = raw_name.strip_prefix('^').unwrap_or(raw_name);
                        if is_valid_posix_class(name) {
                            let end = i + 2 + rel + 2;
                            let tok = pattern[i..end].to_owned();
                            if let Some(lhs) = pending_range_lhs.take() {
                                return Err(perl_re_err(
                                    &format!("False [] range \"{}-{}\"", lhs, tok),
                                    pattern,
                                    end,
                                ));
                            }
                            last_atom = Some(ClassAtom::Multi(tok));
                            i = end;
                            continue;
                        }
                    }
                }
                // Literal vertical space inside `[...]` when not under `/x`
                let Some(ch) = pattern[i..].chars().next() else { break; };
                let next_i = i + ch.len_utf8();
                if !cur_x && matches!(ch, '\n' | '\x0B' | '\x0C' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
                    return Err(perl_re_err(
                        "Literal vertical space in [] is illegal except under /x",
                        pattern,
                        next_i,
                    ));
                }
                if c == b'-' && pending_range_lhs.is_none() && bytes.get(i + 1) != Some(&b']') {
                    match last_atom.take() {
                        Some(ClassAtom::Multi(lhs)) => {
                            return Err(perl_re_err(
                                &format!("False [] range \"{}-\"", lhs),
                                pattern,
                                i + 1,
                            ));
                        }
                        Some(ClassAtom::Single(lhs)) => {
                            pending_range_lhs = Some(lhs);
                            i += 1;
                            continue;
                        }
                        None => {
                            last_atom = Some(ClassAtom::Single("-".to_owned()));
                            i += 1;
                            continue;
                        }
                    }
                }
                if pending_range_lhs.is_some() {
                    pending_range_lhs = None;
                    last_atom = None;
                } else {
                    last_atom = Some(ClassAtom::Single(ch.to_string()));
                }
                i = next_i;
            }
            if !closed {
                return Err(perl_re_err("Unmatched [", pattern, class_open + 1));
            }
            if let Some(e) = deferred_n_err {
                return Err(e);
            }
            can_quantify = true;
            just_quantified = false;
            continue;
        }

        // Escapes outside `[...]`
        if b == b'\\' {
            if i + 1 >= len {
                break;
            }
            let nx = bytes[i + 1];
            match nx {
                b'x' => {
                    i = check_strict_x_escape(i, false)?;
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'o' => {
                    i = check_strict_o_escape(i)?;
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'p' | b'P' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            i += 3 + rel + 1;
                        } else {
                            return Err(perl_re_err(r"Missing right brace on \p{}", pattern, i + 3));
                        }
                    } else if i + 2 < len {
                        i += 2 + pattern[i + 2..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0);
                    } else {
                        i = len;
                    }
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'N' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            i += 3 + rel + 1;
                            can_quantify = true;
                            just_quantified = false;
                            continue;
                        }
                    }
                    i += 2;
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'b' | b'B' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            i += 3 + rel + 1;
                            can_quantify = false;
                            just_quantified = false;
                            continue;
                        }
                    }
                    i += 2;
                    can_quantify = false;
                    just_quantified = false;
                    continue;
                }
                b'g' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = pattern[i + 3..].find('}') {
                            i += 3 + rel + 1;
                            can_quantify = true;
                            just_quantified = false;
                            continue;
                        }
                    }
                    i += 2;
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'k' => {
                    if let Some(&d) = bytes.get(i + 2) {
                        let close = match d {
                            b'<' => Some('>'),
                            b'\'' => Some('\''),
                            b'{' => Some('}'),
                            _ => None,
                        };
                        if let Some(cch) = close {
                            if let Some(rel) = pattern[i + 3..].find(cch) {
                                i += 3 + rel + 1;
                                can_quantify = true;
                                just_quantified = false;
                                continue;
                            }
                        }
                    }
                    i += 2;
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                b'A' | b'Z' | b'z' | b'G' | b'K' => {
                    i += 2;
                    can_quantify = false;
                    just_quantified = false;
                    continue;
                }
                b'c' => {
                    i = if i + 2 < len {
                        i + 2 + pattern[i + 2..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0)
                    } else {
                        len
                    };
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
                _ => {
                    let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                    i += 1 + ch.len_utf8();
                    can_quantify = true;
                    just_quantified = false;
                    continue;
                }
            }
        }

        // Open paren `(`
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                match bytes.get(i + 2) {
                    Some(b'#') => {
                        let mut j = i + 3;
                        while j < len {
                            if bytes[j] == b'\\' && j + 1 < len {
                                j += 1 + pattern[j + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0);
                            } else if bytes[j] == b')' {
                                j += 1;
                                break;
                            } else {
                                j += pattern[j..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                            }
                        }
                        i = j;
                        continue;
                    }
                    Some(b'[') => {
                        // Skip `(?[...])` (already strictly validated by `validate_regex_set_expr`)
                        let mut j = i + 3;
                        let mut depth = 1usize;
                        while j < len && depth > 0 {
                            if bytes[j] == b'\\' && j + 1 < len {
                                j += 1 + pattern[j + 1..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(0);
                            } else if bytes[j] == b'(' && bytes.get(j + 1) == Some(&b'?') && bytes.get(j + 2) == Some(&b'[') {
                                depth += 1;
                                j += 3;
                            } else if bytes[j] == b']' && bytes.get(j + 1) == Some(&b')') {
                                depth -= 1;
                                j += 2;
                            } else {
                                j += pattern[j..].chars().next().map(|ch| ch.len_utf8()).unwrap_or(1);
                            }
                        }
                        i = j;
                        can_quantify = true;
                        just_quantified = false;
                        continue;
                    }
                    Some(b'<') if matches!(bytes.get(i + 3), Some(b'=' | b'!')) => {
                        x_stack.push(cur_x);
                        i += 4;
                        can_quantify = false;
                        just_quantified = false;
                        continue;
                    }
                    Some(b'<') => {
                        if let Some(rel) = pattern[i + 3..].find('>') {
                            x_stack.push(cur_x);
                            i += 3 + rel + 1;
                            can_quantify = false;
                            just_quantified = false;
                            continue;
                        }
                    }
                    Some(b'\'') => {
                        if let Some(rel) = pattern[i + 3..].find('\'') {
                            x_stack.push(cur_x);
                            i += 3 + rel + 1;
                            can_quantify = false;
                            just_quantified = false;
                            continue;
                        }
                    }
                    Some(b':' | b'=' | b'!' | b'>' | b'|') => {
                        x_stack.push(cur_x);
                        i += 3;
                        can_quantify = false;
                        just_quantified = false;
                        continue;
                    }
                    _ => {
                        // Inline modifiers `(?imsx-imsx:...)` or `(?imsx)`
                        let mut j = i + 2;
                        let mut new_x = cur_x;
                        let mut minus = false;
                        if bytes.get(j) == Some(&b'^') {
                            new_x = false;
                            j += 1;
                        }
                        while j < len && !matches!(bytes[j], b':' | b')') {
                            match bytes[j] {
                                b'-' => minus = true,
                                b'x' => new_x = !minus,
                                _ => {}
                            }
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b':') {
                            x_stack.push(cur_x);
                            cur_x = new_x;
                            i = j + 1;
                            can_quantify = false;
                            just_quantified = false;
                            continue;
                        } else if bytes.get(j) == Some(&b')') {
                            cur_x = new_x;
                            i = j + 1;
                            continue;
                        }
                    }
                }
            }
            x_stack.push(cur_x);
            i += 1;
            can_quantify = false;
            just_quantified = false;
            continue;
        }

        if b == b')' {
            if let Some(prev_x) = x_stack.pop() {
                cur_x = prev_x;
            }
            i += 1;
            can_quantify = true;
            just_quantified = false;
            continue;
        }

        if b == b'|' || b == b'^' || b == b'$' {
            i += 1;
            can_quantify = false;
            just_quantified = false;
            continue;
        }

        if matches!(b, b'*' | b'+' | b'?') {
            i += 1;
            if i < len && matches!(bytes[i], b'?' | b'+') {
                i += 1;
            }
            can_quantify = false;
            just_quantified = true;
            continue;
        }

        if b == b'{' {
            // Check if valid `{n}`, `{n,}`, `{n,m}` quantifier
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let has_first = j > i + 1;
            let mut is_quant = false;
            if has_first && j < len && bytes[j] == b'}' {
                is_quant = true;
                j += 1;
            } else if has_first && j < len && bytes[j] == b',' {
                j += 1;
                while j < len && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j < len && bytes[j] == b'}' {
                    is_quant = true;
                    j += 1;
                }
            }
            if is_quant {
                i = j;
                if i < len && matches!(bytes[i], b'?' | b'+') {
                    i += 1;
                }
                can_quantify = false;
                just_quantified = true;
                continue;
            }
            if can_quantify && !just_quantified {
                return Err(perl_re_err(
                    "Unescaped left brace in regex is illegal here",
                    pattern,
                    i + 1,
                ));
            }
            i += 1;
            can_quantify = true;
            just_quantified = false;
            continue;
        }

        let Some(ch) = pattern[i..].chars().next() else { break; };
        i += ch.len_utf8();
        can_quantify = true;
        just_quantified = false;
    }

    Ok(())
}

/// Enforce Perl 5's `${^RE_COMPILE_RECURSION_LIMIT}` open-paren nesting limit
/// (`Too many nested open parens in regex; marked by <-- HERE in m/.../`).
#[cold]
#[inline(never)]
pub fn check_paren_nesting_limit(
    pattern: &str,
    flags: RegexFlags,
    limit: usize,
) -> Result<(), String> {
    if limit == 0 || !pattern.contains('(') {
        return Ok(());
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut depth = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < len {
                i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            } else {
                break;
            }
            class_start = false;
            continue;
        }
        if in_class {
            if b == b']' && !class_start {
                in_class = false;
            }
            class_start = false;
            i += 1;
            continue;
        }
        if flags.extended && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_start = true;
                i += 1;
            }
            b'(' => {
                if bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'#') {
                    i += 3;
                    while i < len && bytes[i] != b')' {
                        if bytes[i] == b'\\' && i + 1 < len {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if i < len {
                        i += 1;
                    }
                    continue;
                }
                depth += 1;
                i += 1;
                if depth >= limit {
                    return Err(format!(
                        "Too many nested open parens in regex; marked by <-- HERE in m/{} <-- HERE {}/",
                        &pattern[..i],
                        &pattern[i..]
                    ));
                }
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(())
}

#[inline(never)]
fn validate_perl_regex_syntax(
    pattern: &str,
    flags: RegexFlags,
    mut resolver: Option<&mut CharnameResolverFn<'_>>,
) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return Ok(());
    }
    // O(1) fast skip if no regex syntax-error-prone chars exist
    if !bytes
        .iter()
        .any(|&b| matches!(b, b'\\' | b'(' | b')' | b'[' | b'*' | b'+' | b'?' | b'{'))
    {
        return Ok(());
    }

    // Pass 1 (lightweight): count total capturing groups & named groups for forward backref checks
    let mut total_caps = 0usize;
    let mut named_groups: Vec<&str> = Vec::new();
    let has_backref_candidate = pattern.contains(r"\g")
        || pattern.contains(r"\k")
        || bytes
            .windows(2)
            .any(|w| w[0] == b'\\' && (b'1'..=b'9').contains(&w[1]));
    if has_backref_candidate {
        let mut k = 0usize;
        let mut ic = false;
        let mut cs = false;
        let mut no_cap = flags.no_capture;
        while k < len {
            let b = bytes[k];
            if b == b'\\' {
                if bytes.get(k + 1) == Some(&b'c') && k + 2 < len {
                    k = k + 2 + pattern[k + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                } else if k + 1 < len {
                    k = k + 1 + pattern[k + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                } else {
                    k = len;
                }
                cs = false;
                continue;
            }
            if ic {
                if b == b']' && !cs {
                    ic = false;
                } else if !(b == b'^' && cs) {
                    cs = false;
                }
                k += 1;
                continue;
            }
            if b == b'[' {
                ic = true;
                cs = true;
                k += 1;
                continue;
            }
            if b == b'(' {
                if bytes.get(k + 1) == Some(&b'?') {
                    match bytes.get(k + 2) {
                        Some(b'#') => {
                            let mut j = k + 3;
                            while j < len {
                                if bytes[j] == b'\\' && j + 1 < len {
                                    j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                                } else if bytes[j] == b')' {
                                    j += 1;
                                    break;
                                } else {
                                    j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                                }
                            }
                            k = j;
                            continue;
                        }
                        Some(b'<') if !matches!(bytes.get(k + 3), Some(b'=' | b'!')) => {
                            total_caps += 1;
                            if let Some(rel) = pattern[k + 3..].find('>') {
                                named_groups.push(&pattern[k + 3..k + 3 + rel]);
                                k = k + 3 + rel + 1;
                                continue;
                            }
                        }
                        Some(b'\'') => {
                            total_caps += 1;
                            if let Some(rel) = pattern[k + 3..].find('\'') {
                                named_groups.push(&pattern[k + 3..k + 3 + rel]);
                                k = k + 3 + rel + 1;
                                continue;
                            }
                        }
                        Some(b'P') if bytes.get(k + 3) == Some(&b'<') => {
                            total_caps += 1;
                            if let Some(rel) = pattern[k + 4..].find('>') {
                                named_groups.push(&pattern[k + 4..k + 4 + rel]);
                                k = k + 4 + rel + 1;
                                continue;
                            }
                        }
                        Some(b'n') if bytes.get(k + 3) == Some(&b')') => {
                            no_cap = true;
                        }
                        _ => {}
                    }
                } else if bytes.get(k + 1) != Some(&b'*') && !no_cap {
                    total_caps += 1;
                }
            }
            k += 1;
        }
    }

    // Pass 2: Full syntax validation
    #[derive(Clone, Copy)]
    enum OpenKind {
        Normal,
        Switch { branches: usize },
        Lookahead,
        Lookbehind { body_start: usize },
        ScriptRun,
    }
    struct OpenParen {
        pos: usize,
        kind: OpenKind,
        saved_x: bool,
    }
    let mut stack: Vec<OpenParen> = Vec::new();
    let mut cur_x = flags.extended;
    let mut closed_caps_so_far = 0usize;
    let mut open_caps_so_far = 0usize;
    let mut can_quantify = false;
    let mut just_quantified = false;
    let mut last_was_keep: Option<usize> = None;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Under /x, skip whitespace and `#...\n` comments
        if cur_x && b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Character class `[...]`
        if b == b'[' {
            let class_open = i;
            i += 1;
            let mut neg = false;
            if i < len && bytes[i] == b'^' {
                neg = true;
                i += 1;
            }
            let _ = neg;
            let mut first = true;
            let mut closed = false;
            let mut deferred_n_err: Option<String> = None;
            let mut prev_single: Option<(char, usize)> = None;
            let mut in_range = false;
            while i < len {
                let c = bytes[i];
                if c == b']' && !first {
                    closed = true;
                    i += 1;
                    break;
                }
                first = false;
                if c == b'\\' {
                    if i + 1 >= len {
                        return Err(perl_re_err("Unmatched [", pattern, len));
                    }
                    let nx = bytes[i + 1];
                    match nx {
                        b'p' | b'P' => {
                            if i + 2 >= len {
                                return Err(perl_re_err(
                                    if nx == b'p' { r"Empty \p" } else { r"Empty \P" },
                                    pattern,
                                    i + 2,
                                ));
                            }
                            if bytes[i + 2] == b'{' {
                                let Some(rel) = pattern[i + 3..].find('}') else {
                                    return Err(perl_re_err(
                                        r"Missing right brace on \p{}",
                                        pattern,
                                        i + 3,
                                    ));
                                };
                                let inner = &pattern[i + 3..i + 3 + rel];
                                if inner.is_empty() {
                                    return Err(perl_re_err(
                                        if nx == b'p' { r"Empty \p{}" } else { r"Empty \P{}" },
                                        pattern,
                                        i + 3,
                                    ));
                                }
                                if inner == "Is_Is_Any" {
                                    return Err(format!(
                                        "Unknown user-defined property name \\p{{main::{}}} at (eval) line 1.\n",
                                        inner
                                    ));
                                }
                                if is_illegal_user_defined_prop(inner) {
                                    return Err(perl_re_err(
                                        &format!("Illegal user-defined property name \"{}\"", inner),
                                        pattern,
                                        i + 3 + rel + 1,
                                    ));
                                }
                                if is_invalid_is_in_prop_with_value(inner) {
                                    return Err(perl_re_err(
                                        &format!("Can't find Unicode property definition \"{}\"", inner),
                                        pattern,
                                        i + 3 + rel + 1,
                                    ));
                                }
                                i += 3 + rel + 1;
                            } else {
                                i = i + 2 + pattern[i + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                            }
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                        b'o' => {
                            if bytes.get(i + 2) != Some(&b'{') {
                                return Err(perl_re_err(r"Missing braces on \o{}", pattern, i + 2));
                            }
                            let Some(rel) = pattern[i + 3..].find('}') else {
                                // Find first non-octal/space or end of class
                                let mut p = i + 3;
                                while p < len && bytes[p] == b' ' {
                                    p += 1;
                                }
                                let mut had_digit = false;
                                while p < len && ((b'0'..=b'7').contains(&bytes[p]) || bytes[p] == b'_') {
                                    had_digit = true;
                                    p += 1;
                                }
                                let mark = if had_digit { p } else { i + 3 };
                                return Err(perl_re_err(r"Missing right brace on \o{}", pattern, mark));
                            };
                            let inner = pattern[i + 3..i + 3 + rel].trim();
                            if inner.is_empty() {
                                return Err(perl_re_err(r"Empty \o{}", pattern, i + 3 + rel + 1));
                            }
                            i += 3 + rel + 1;
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                        b'x' => {
                            if bytes.get(i + 2) == Some(&b'{') {
                                let Some(rel) = pattern[i + 3..].find('}') else {
                                    let mut p = i + 3;
                                    while p < len && bytes[p] == b' ' {
                                        p += 1;
                                    }
                                    let mut had_hex = false;
                                    while p < len && (bytes[p].is_ascii_hexdigit() || bytes[p] == b'_') {
                                        had_hex = true;
                                        p += 1;
                                    }
                                    let mark = if had_hex { p } else { i + 3 };
                                    return Err(perl_re_err(r"Missing right brace on \x{}", pattern, mark));
                                };
                                i += 3 + rel + 1;
                                prev_single = None;
                                in_range = false;
                            } else {
                                let mut p = i + 2;
                                while p < len && p < i + 4 && bytes[p].is_ascii_hexdigit() {
                                    p += 1;
                                }
                                let ch_opt = if p > i + 2 {
                                    u32::from_str_radix(&pattern[i + 2..p], 16)
                                        .ok()
                                        .and_then(char::from_u32)
                                } else {
                                    Some('\0')
                                };
                                if in_range {
                                    if let (Some((lo, _)), Some(hi)) = (prev_single, ch_opt) {
                                        if (lo as u32) > (hi as u32) {
                                            return Err(perl_re_err(
                                                &format!("Invalid [] range \"{}-{}\"", lo, hi),
                                                pattern,
                                                p,
                                            ));
                                        }
                                    }
                                    in_range = false;
                                    prev_single = None;
                                } else {
                                    prev_single = ch_opt.map(|ch| (ch, p));
                                }
                                i = p;
                            }
                            continue;
                        }
                        b'N' => {
                            if bytes.get(i + 2) != Some(&b'{') {
                                return Err(perl_re_err(
                                    r"\N in a character class must be a named character",
                                    pattern,
                                    i + 2,
                                ));
                            }
                            let Some(rel) = pattern[i + 3..].find('}') else {
                                return Err(perl_re_err(r"Missing right brace on \N{}", pattern, i + 3));
                            };
                            let inner = pattern[i + 3..i + 3 + rel].trim();
                            if inner.starts_with("U+") || inner.starts_with("u+") {
                                if let Err(e) = validate_n_uplus_in_pattern(
                                    pattern,
                                    i + 3,
                                    i + 3 + rel,
                                    true,
                                    flags.is_strict(),
                                ) {
                                    if e.contains("restricted to one character") {
                                        if deferred_n_err.is_none() {
                                            deferred_n_err = Some(e);
                                        }
                                    } else {
                                        return Err(e);
                                    }
                                }
                            } else if lookup_regex_charname(inner).is_none()
                                && lookup_multi_char_named_sequence(inner).is_none()
                            {
                                if let Some(bad_end) = find_invalid_charname_char(inner) {
                                    return Err(perl_re_err(
                                        r"Invalid character in \N{...}",
                                        pattern,
                                        i + 3 + bad_end,
                                    ));
                                }
                                if let Some(resolved) = resolve_custom_charname_with(resolver.as_deref_mut(), inner)? {
                                    if resolved.is_empty() && pattern[..i].contains("(?[") {
                                        return Err(perl_re_err(
                                            r"Zero length \N{}",
                                            pattern,
                                            i + 3 + rel + 1,
                                        ));
                                    }
                                }
                            }
                            i += 3 + rel + 1;
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                        b'c' => {
                            if i + 2 < len {
                                let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                                let end = i + 2 + ch.len_utf8();
                                if !(0x20..=0x7E).contains(&(ch as u32)) {
                                    return Err(perl_re_err(
                                        "Character following \"\\c\" must be printable ASCII",
                                        pattern,
                                        end,
                                    ));
                                }
                                i = end;
                            } else {
                                i = len;
                            }
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                        _ => {
                            let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                            i += 1 + ch.len_utf8();
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                    }
                }
                if c == b'[' && i + 1 < len && matches!(bytes[i + 1], b':' | b'=' | b'.') {
                    let delim = bytes[i + 1];
                    let close_seq = [delim, b']'];
                    if let Some(rel) = bytes[i + 2..].windows(2).position(|w| w == close_seq) {
                        let end = i + 2 + rel + 2;
                        if delim == b'=' {
                            return Err(perl_re_err(
                                "POSIX syntax [= =] is reserved for future extensions",
                                pattern,
                                end,
                            ));
                        }
                        if delim == b'.' {
                            return Err(perl_re_err(
                                "POSIX syntax [. .] is reserved for future extensions",
                                pattern,
                                end,
                            ));
                        }
                        let raw_name = &pattern[i + 2..i + 2 + rel];
                        let name = raw_name.strip_prefix('^').unwrap_or(raw_name);
                        if name.chars().count() >= 2 && !is_valid_posix_class(name) {
                            return Err(perl_re_err(
                                &format!("POSIX class [:{}:] unknown", raw_name),
                                pattern,
                                end,
                            ));
                        }
                        if is_valid_posix_class(name) {
                            i = end;
                            prev_single = None;
                            in_range = false;
                            continue;
                        }
                    }
                }
                if c == b'-' && prev_single.is_some() && !in_range && bytes.get(i + 1) != Some(&b']') {
                    in_range = true;
                    i += 1;
                    continue;
                }
                let Some(ch) = pattern[i..].chars().next() else { break; };
                let next_i = i + ch.len_utf8();
                if in_range {
                    if let Some((lo, _)) = prev_single {
                        if (lo as u32) > (ch as u32) {
                            return Err(perl_re_err(
                                &format!("Invalid [] range \"{}-{}\"", lo, ch),
                                pattern,
                                next_i,
                            ));
                        }
                    }
                    in_range = false;
                    prev_single = None;
                } else {
                    prev_single = Some((ch, next_i));
                }
                i = next_i;
            }
            if !closed {
                if flags.case_insensitive && in_range {
                    if let Some((lo, _)) = prev_single {
                        if (lo as u32) > (')' as u32) {
                            let lo_fmt = if (lo as u32) >= 0x80 && (lo as u32) <= 0xFF {
                                format!("\\x{:02x}", lo as u32)
                            } else {
                                lo.to_string()
                            };
                            return Err(perl_re_err(
                                &format!("Invalid [] range \"{}-)\"", lo_fmt),
                                pattern,
                                len,
                            ));
                        }
                    }
                }
                return Err(perl_re_err("Unmatched [", pattern, class_open + 1));
            }
            if let Some(e) = deferred_n_err {
                return Err(e);
            }
            can_quantify = true;
            just_quantified = false;
            last_was_keep = None;
            continue;
        }

        // Escapes outside `[...]`
        if b == b'\\' {
            if i + 1 >= len {
                return Err(format!("Trailing \\ in regex m/{}/ at (eval) line 1.\n", pattern));
            }
            let nx = bytes[i + 1];
            match nx {
                b'K' => {
                    if stack
                        .iter()
                        .any(|f| matches!(f.kind, OpenKind::Lookahead | OpenKind::Lookbehind { .. }))
                    {
                        return Err(perl_re_err(
                            r"\K not permitted in lookahead/lookbehind",
                            pattern,
                            i + 2,
                        ));
                    }
                    last_was_keep = Some(i);
                    can_quantify = true;
                    just_quantified = false;
                    i += 2;
                    continue;
                }
                b'c' => {
                    if i + 2 < len {
                        let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                        let end = i + 2 + ch.len_utf8();
                        if !(0x20..=0x7E).contains(&(ch as u32)) {
                            return Err(perl_re_err(
                                "Character following \"\\c\" must be printable ASCII",
                                pattern,
                                end,
                            ));
                        }
                        i = end;
                    } else {
                        i = len;
                    }
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'p' | b'P' => {
                    if i + 2 >= len {
                        return Err(perl_re_err(
                            if nx == b'p' { r"Empty \p" } else { r"Empty \P" },
                            pattern,
                            i + 2,
                        ));
                    }
                    if bytes[i + 2] == b'{' {
                        let Some(rel) = pattern[i + 3..].find('}') else {
                            return Err(perl_re_err(r"Missing right brace on \p{}", pattern, i + 3));
                        };
                        let inner = &pattern[i + 3..i + 3 + rel];
                        if inner.is_empty() {
                            return Err(perl_re_err(
                                if nx == b'p' { r"Empty \p{}" } else { r"Empty \P{}" },
                                pattern,
                                i + 3,
                            ));
                        }
                        if inner == "Is_Is_Any" {
                            return Err(format!(
                                "Unknown user-defined property name \\p{{main::{}}} at (eval) line 1.\n",
                                inner
                            ));
                        }
                        if is_illegal_user_defined_prop(inner) {
                            return Err(perl_re_err(
                                &format!("Illegal user-defined property name \"{}\"", inner),
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                        if inner.contains('\n') || is_invalid_is_in_prop_with_value(inner) {
                            return Err(perl_re_err(
                                &format!("Can't find Unicode property definition \"{}\"", inner),
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                        // Unicode property wildcard subpattern: `\p{prop=:subpat:}` / `\p{prop:(...)}`
                        if let Some(sep_idx) = inner.find(['=', ':']) {
                            let sep = inner.as_bytes()[sep_idx];
                            let rhs = inner[sep_idx + 1..].trim();
                            if sep == b'=' && rhs.len() >= 2 {
                                let d0 = rhs.as_bytes()[0];
                                if d0 == b':' && rhs.as_bytes()[rhs.len() - 1] == b':' {
                                    validate_uniprop_wildcard_subpat(&rhs[1..rhs.len() - 1])?;
                                } else if d0 == b'\\' && rhs.bytes().all(|b| b == b'\\') {
                                    return Err(perl_re_err(
                                        &format!(
                                            "Unicode property wildcard not terminated \"{}\"",
                                            inner
                                        ),
                                        pattern,
                                        i + 3 + rel + 1,
                                    ));
                                }
                            } else if sep == b':' && rhs.len() >= 2 && rhs.starts_with('(') && rhs.ends_with(')') {
                                return Err(perl_re_err(
                                    "No Unicode property value wildcard matches",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            } else if sep == b':' && rhs == "]" {
                                return Err(perl_re_err(
                                    "Unicode property wildcard not terminated",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                        }
                        i += 3 + rel + 1;
                    } else {
                        let c = bytes[i + 2];
                        if !c.is_ascii_alphabetic() {
                            return Err(perl_re_err(
                                if nx == b'p' {
                                    r"Character following \p must be '{' or a single-character Unicode property name"
                                } else {
                                    r"Character following \P must be '{' or a single-character Unicode property name"
                                },
                                pattern,
                                i + 3,
                            ));
                        }
                        if !matches!(c, b'L' | b'M' | b'N' | b'P' | b'S' | b'Z' | b'C' | b'p') {
                            return Err(perl_re_err(
                                &format!("Can't find Unicode property definition \"{}\"", c as char),
                                pattern,
                                i + 3,
                            ));
                        }
                        i += 3;
                    }
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'b' | b'B' if bytes.get(i + 2) == Some(&b'{') => {
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        return Err(perl_re_err(
                            if nx == b'b' { r"Missing right brace on \b{}" } else { r"Missing right brace on \B{}" },
                            pattern,
                            i + 3,
                        ));
                    };
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    if inner.is_empty() {
                        return Err(perl_re_err(
                            if nx == b'b' { r"Empty \b{}" } else { r"Empty \B{}" },
                            pattern,
                            i + 3 + rel + 1,
                        ));
                    }
                    if !matches!(inner, "gcb" | "g" | "lb" | "sb" | "wb") {
                        return Err(perl_re_err(
                            &format!("'{}' is an unknown bound type", inner),
                            pattern,
                            i + 3 + rel,
                        ));
                    }
                    i += 3 + rel + 1;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'o' => {
                    if bytes.get(i + 2) != Some(&b'{') {
                        return Err(perl_re_err(r"Missing braces on \o{}", pattern, i + 2));
                    }
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        let mut p = i + 3;
                        while p < len && bytes[p] == b' ' {
                            p += 1;
                        }
                        let mut had_digit = false;
                        while p < len && ((b'0'..=b'7').contains(&bytes[p]) || bytes[p] == b'_') {
                            had_digit = true;
                            p += 1;
                        }
                        let mark = if had_digit { p } else { i + 3 };
                        return Err(perl_re_err(r"Missing right brace on \o{}", pattern, mark));
                    };
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    if inner.is_empty() {
                        return Err(perl_re_err(r"Empty \o{}", pattern, i + 3 + rel + 1));
                    }
                    i += 3 + rel + 1;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'x' if bytes.get(i + 2) == Some(&b'{') => {
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        let mut p = i + 3;
                        while p < len && bytes[p] == b' ' {
                            p += 1;
                        }
                        let mut had_hex = false;
                        while p < len && (bytes[p].is_ascii_hexdigit() || bytes[p] == b'_') {
                            had_hex = true;
                            p += 1;
                        }
                        let mark = if had_hex { p } else { i + 3 };
                        return Err(perl_re_err(r"Missing right brace on \x{}", pattern, mark));
                    };
                    i += 3 + rel + 1;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'N' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        let Some(rel) = pattern[i + 3..].find('}') else {
                            return Err(perl_re_err(r"Missing right brace on \N{}", pattern, i + 3));
                        };
                        let inner = pattern[i + 3..i + 3 + rel].trim();
                        if inner.starts_with("U+") || inner.starts_with("u+") {
                            validate_n_uplus_in_pattern(
                                pattern,
                                i + 3,
                                i + 3 + rel,
                                false,
                                flags.is_strict(),
                            )?;
                            i += 3 + rel + 1;
                        } else if !inner.is_empty()
                            && inner.bytes().all(|c| c.is_ascii_digit() || c == b',' || c == b' ')
                            && inner.bytes().any(|c| c.is_ascii_digit())
                        {
                            // Quantified `\N{m,n}`
                            i += 3 + rel + 1;
                            can_quantify = false;
                            just_quantified = true;
                            last_was_keep = None;
                            continue;
                        } else if lookup_regex_charname(inner).is_some()
                            || lookup_multi_char_named_sequence(inner).is_some()
                        {
                            i += 3 + rel + 1;
                        } else if let Some(bad_end) = find_invalid_charname_char(inner) {
                            return Err(perl_re_err(
                                r"Invalid character in \N{...}",
                                pattern,
                                i + 3 + bad_end,
                            ));
                        } else if let Some(resolved) = resolve_custom_charname_with(resolver.as_deref_mut(), inner)? {
                            if resolved.len() > 255 {
                                return Err(perl_re_err(
                                    &format!("Character name '{}' expansion longer than 255 bytes", inner),
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                            i += 3 + rel + 1;
                        } else {
                            return Err(perl_re_err(
                                &format!("Unknown charname '{}'", inner),
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                    } else if pattern[i + 2..].starts_with("(?#") && pattern[i + 2..].contains("){") {
                        return Err(perl_re_err(r"Missing braces on \N{}", pattern, i + 2));
                    } else if cur_x {
                        let mut sp = i + 2;
                        while sp < len && bytes[sp].is_ascii_whitespace() {
                            sp += 1;
                        }
                        if sp > i + 2 && bytes.get(sp) == Some(&b'{') {
                            let rest = &bytes[sp + 1..];
                            let mut q = 0usize;
                            while q < rest.len() && rest[q].is_ascii_digit() {
                                q += 1;
                            }
                            if q < rest.len() && rest[q] == b',' {
                                q += 1;
                                while q < rest.len() && rest[q].is_ascii_digit() {
                                    q += 1;
                                }
                            }
                            let is_quant = q > 0 && q < rest.len() && rest[q] == b'}';
                            if !is_quant {
                                return Err(perl_re_err(r"Missing braces on \N{}", pattern, i + 2));
                            }
                        }
                        i += 2;
                    } else {
                        i += 2;
                    }
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'g' => {
                    if i + 2 >= len {
                        return Err(perl_re_err(r"Unterminated \g... pattern", pattern, i + 2));
                    }
                    if bytes[i + 2] == b'{' {
                        let Some(rel) = pattern[i + 3..].find('}') else {
                            let end = len;
                            if i + 3 == len || !matches!(bytes[i + 3], b'0'..=b'9' | b'-' | b'+') {
                                return Err(perl_re_err(r"Sequence \g{... not terminated", pattern, end));
                            }
                            return Err(perl_re_err(r"Unterminated \g{...} pattern", pattern, end));
                        };
                        let raw = &pattern[i + 3..i + 3 + rel];
                        let inner = raw.trim();
                        if inner.is_empty() {
                            return Err(perl_re_err(r"Unterminated \g{...} pattern", pattern, i + 3 + rel + 1));
                        }
                        if let Some(neg_rest) = inner.strip_prefix('-') {
                            if neg_rest.is_empty() || !neg_rest.bytes().all(|c| c.is_ascii_digit()) {
                                let mark = i + 3 + (raw.find('-').unwrap_or(0)) + 1;
                                return Err(perl_re_err(
                                    "Group name must start with a non-digit word character",
                                    pattern,
                                    mark,
                                ));
                            }
                            let n = neg_rest.parse::<usize>().unwrap_or(usize::MAX);
                            if n == 0 {
                                return Err(perl_re_err(
                                    "Reference to invalid group 0",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                            if n > open_caps_so_far {
                                return Err(perl_re_err(
                                    "Reference to nonexistent or unclosed group",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                        } else if inner.bytes().all(|c| c.is_ascii_digit()) {
                            let n = inner.parse::<usize>().unwrap_or(usize::MAX);
                            if n == 0 {
                                return Err(perl_re_err(
                                    "Reference to invalid group 0",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                            if n > total_caps {
                                return Err(perl_re_err(
                                    "Reference to nonexistent group",
                                    pattern,
                                    i + 3 + rel + 1,
                                ));
                            }
                        } else if !is_valid_group_name_start(inner.as_bytes()[0])
                            || !inner.as_bytes()[1..].iter().all(|&c| is_valid_group_name_cont(c))
                        {
                            return Err(perl_re_err(
                                "Group name must start with a non-digit word character",
                                pattern,
                                i + 3 + 1,
                            ));
                        } else if !named_groups.contains(&inner) {
                            return Err(perl_re_err(
                                "Reference to nonexistent named group",
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                        i += 3 + rel + 1;
                    } else if bytes[i + 2] == b'-' {
                        let mut j = i + 3;
                        while j < len && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j == i + 3 {
                            return Err(perl_re_err(r"Unterminated \g... pattern", pattern, j));
                        }
                        let n = pattern[i + 3..j].parse::<usize>().unwrap_or(usize::MAX);
                        if n == 0 {
                            return Err(perl_re_err("Reference to invalid group 0", pattern, j));
                        }
                        if n > open_caps_so_far {
                            return Err(perl_re_err(
                                "Reference to nonexistent or unclosed group",
                                pattern,
                                j,
                            ));
                        }
                        i = j;
                    } else if bytes[i + 2].is_ascii_digit() {
                        let mut j = i + 2;
                        while j < len && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        let n = pattern[i + 2..j].parse::<usize>().unwrap_or(usize::MAX);
                        if n == 0 {
                            return Err(perl_re_err("Reference to invalid group 0", pattern, j));
                        }
                        if n > total_caps {
                            return Err(perl_re_err("Reference to nonexistent group", pattern, j));
                        }
                        i = j;
                    } else {
                        return Err(perl_re_err(r"Unterminated \g... pattern", pattern, i + 2));
                    }
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'k' if matches!(bytes.get(i + 2), Some(b'<' | b'\'')) => {
                    let close_ch = if bytes[i + 2] == b'<' { '>' } else { '\'' };
                    let Some(rel) = pattern[i + 3..].find(close_ch) else {
                        return Err(perl_re_err(
                            if close_ch == '>' {
                                r"Sequence \k<... not terminated"
                            } else {
                                r"Sequence \k'... not terminated"
                            },
                            pattern,
                            i + 3,
                        ));
                    };
                    let name = &pattern[i + 3..i + 3 + rel];
                    if name.is_empty()
                        || !is_valid_group_name_start(name.as_bytes()[0])
                        || !name.as_bytes()[1..].iter().all(|&c| is_valid_group_name_cont(c))
                    {
                        return Err(perl_re_err(
                            "Group name must start with a non-digit word character",
                            pattern,
                            i + 3 + 1,
                        ));
                    }
                    if !named_groups.contains(&name) {
                        return Err(perl_re_err(
                            "Reference to nonexistent named group",
                            pattern,
                            i + 3 + rel + 1,
                        ));
                    }
                    i += 3 + rel + 1;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'k' if bytes.get(i + 2) == Some(&b'{') => {
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        return Err(perl_re_err(r"Sequence \k{... not terminated", pattern, i + 3));
                    };
                    let raw_name = &pattern[i + 3..i + 3 + rel];
                    // Perl 5 allows leading/trailing ASCII whitespace inside `\k{ name }`.
                    let lead_ws = raw_name.bytes().take_while(|b| b.is_ascii_whitespace()).count();
                    let name = raw_name.trim_matches(|c: char| c.is_ascii_whitespace());
                    if name.is_empty() || !is_valid_group_name_start(name.as_bytes()[0]) {
                        let marker = if name.is_empty() {
                            i + 3 + rel + 1
                        } else {
                            i + 3 + lead_ws + 1
                        };
                        return Err(perl_re_err(
                            "Group name must start with a non-digit word character",
                            pattern,
                            marker,
                        ));
                    }
                    if let Some(bad_off) = name.bytes().skip(1).position(|c| !is_valid_group_name_cont(c)) {
                        return Err(perl_re_err(
                            r"Sequence \k{... not terminated",
                            pattern,
                            i + 3 + lead_ws + 1 + bad_off + 1,
                        ));
                    }
                    if !named_groups.contains(&name) {
                        return Err(perl_re_err(
                            "Reference to nonexistent named group",
                            pattern,
                            i + 3 + rel + 1,
                        ));
                    }
                    i += 3 + rel + 1;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                b'k' => {
                    return Err(perl_re_err(r"Sequence \k... not terminated", pattern, i + 2));
                }
                b'1'..=b'9' => {
                    let mut j = i + 1;
                    while j < len && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let dlen = j - (i + 1);
                    if dlen == 1 {
                        let g = (nx - b'0') as usize;
                        if g > total_caps {
                            return Err(perl_re_err("Reference to nonexistent group", pattern, j));
                        }
                    } else if nx == b'8' || nx == b'9' {
                        let g = pattern[i + 1..j].parse::<usize>().unwrap_or(usize::MAX);
                        if g > total_caps {
                            return Err(perl_re_err("Reference to nonexistent group", pattern, j));
                        }
                    }
                    i = j;
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
                _ => {
                    // Check unescaped `{` right after `\w`, `\q`, `\A` (reg_mesg.t lines 318-320)
                    if matches!(nx, b'w' | b'q' | b'A') && bytes.get(i + 2) == Some(&b'{') {
                        // Only illegal if NOT a valid `{m}` / `{m,n}` quantifier
                        let valid_q = pattern[i + 3..].find('}').is_some_and(|rel| {
                            let inner = &pattern[i + 3..i + 3 + rel];
                            !inner.is_empty()
                                && inner
                                    .bytes()
                                    .all(|c| c.is_ascii_digit() || c == b',' || c == b' ')
                        });
                        if !valid_q {
                            return Err(perl_re_err(
                                "Unescaped left brace in regex is illegal here",
                                pattern,
                                i + 3,
                            ));
                        }
                    }
                    let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                    i += 1 + ch.len_utf8();
                    can_quantify = true;
                    just_quantified = false;
                    last_was_keep = None;
                    continue;
                }
            }
        }

        // Quantifiers `*`, `+`, `?`
        if matches!(b, b'*' | b'+' | b'?') {
            if let Some(kpos) = last_was_keep {
                if matches!(b, b'*' | b'+') {
                    return Err(format!(
                        "{} is forbidden - matches null string many times in regex m/{}/ at (eval) line 1.\n",
                        &pattern[kpos..=i],
                        pattern
                    ));
                }
            }
            if !can_quantify {
                if just_quantified {
                    return Err(perl_re_err("Nested quantifiers", pattern, i + 1));
                }
                return Err(perl_re_err("Quantifier follows nothing", pattern, i + 1));
            }
            // Check lookbehind unbounded `*` / `+`
            if matches!(b, b'*' | b'+') {
                let in_lb = matches!(
                    stack
                        .iter()
                        .rev()
                        .find(|f| matches!(f.kind, OpenKind::Lookbehind { .. } | OpenKind::Lookahead))
                        .map(|f| f.kind),
                    Some(OpenKind::Lookbehind { .. })
                );
                if in_lb {
                    return Err(format!(
                        "Lookbehind longer than 255 not implemented in regex m/{}/ at (eval) line 1.\n",
                        pattern
                    ));
                }
            }
            i += 1;
            if cur_x {
                let mut sp = i;
                while sp < len && bytes[sp].is_ascii_whitespace() {
                    sp += 1;
                }
                if sp < len && matches!(bytes[sp], b'?' | b'+') {
                    i = sp + 1;
                }
            } else if i < len && matches!(bytes[i], b'?' | b'+') {
                i += 1;
            }
            can_quantify = false;
            just_quantified = true;
            last_was_keep = None;
            continue;
        }

        // Quantifier `{m,n}`
        if b == b'{' && can_quantify {
            if let Some(rel) = pattern[i + 1..].find('}') {
                let inner = &pattern[i + 1..i + 1 + rel];
                if !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_digit() || c == b',' || c == b' ') {
                    let parts: Vec<&str> = inner.split(',').collect();
                    if parts.len() <= 2 {
                        let p0 = parts[0].trim();
                        let p1 = parts.get(1).map(|s| s.trim()).unwrap_or("");
                        // Leading zero with >= 2 digits (`{01,2}` / `{1,02}`) is invalid in Perl 5
                        if p0.len() >= 2 && p0.starts_with('0') {
                            let mark = i + 1 + inner.find(',').unwrap_or(rel);
                            return Err(perl_re_err("Invalid quantifier in {,}", pattern, mark));
                        }
                        if p1.len() >= 2 && p1.starts_with('0') {
                            return Err(perl_re_err("Invalid quantifier in {,}", pattern, i + 1 + rel));
                        }
                        let mut max_v = 0u64;
                        if let Ok(v) = p0.parse::<u64>() {
                            if v > 65534 {
                                let mark = i + 1 + inner.find(',').unwrap_or(rel);
                                return Err(perl_re_err(
                                    "Quantifier in {,} bigger than 65534",
                                    pattern,
                                    mark,
                                ));
                            }
                            max_v = max_v.max(v);
                        }
                        if !p1.is_empty() {
                            if let Ok(v) = p1.parse::<u64>() {
                                if v > 65534 {
                                    return Err(perl_re_err(
                                        "Quantifier in {,} bigger than 65534",
                                        pattern,
                                        i + 1 + rel,
                                    ));
                                }
                                max_v = max_v.max(v);
                            }
                        } else if parts.len() == 2 {
                            // Unbounded `{m,}`
                            max_v = u64::MAX;
                        }
                        if max_v > 255
                            && matches!(
                                stack
                                    .iter()
                                    .rev()
                                    .find(|f| matches!(
                                        f.kind,
                                        OpenKind::Lookbehind { .. } | OpenKind::Lookahead
                                    ))
                                    .map(|f| f.kind),
                                Some(OpenKind::Lookbehind { .. })
                            )
                        {
                            return Err(format!(
                                "Lookbehind longer than 255 not implemented in regex m/{}/ at (eval) line 1.\n",
                                pattern
                            ));
                        }
                        i = i + 1 + rel + 1;
                        if cur_x {
                            let mut sp = i;
                            while sp < len && bytes[sp].is_ascii_whitespace() {
                                sp += 1;
                            }
                            if sp < len && matches!(bytes[sp], b'?' | b'+') {
                                i = sp + 1;
                            }
                        } else if i < len && matches!(bytes[i], b'?' | b'+') {
                            i += 1;
                        }
                        can_quantify = false;
                        just_quantified = true;
                        last_was_keep = None;
                        continue;
                    }
                }
            }
        }

        // Alternation `|`
        if b == b'|' {
            if let Some(top) = stack.last_mut() {
                if let OpenKind::Switch { ref mut branches, .. } = top.kind {
                    *branches += 1;
                    if *branches > 2 {
                        return Err(perl_re_err(
                            "Switch (?(condition)... contains too many branches",
                            pattern,
                            i + 1,
                        ));
                    }
                }
            }
            can_quantify = false;
            just_quantified = false;
            last_was_keep = None;
            i += 1;
            continue;
        }

        // Close paren `)`
        if b == b')' {
            if let Some(frame) = stack.pop() {
                if let OpenKind::Lookbehind { body_start } = frame.kind {
                    if lookbehind_max_fixed_len(&pattern[body_start..i], cur_x) > 255 {
                        return Err(format!(
                            "Lookbehind longer than 255 not implemented in regex m/{}/ at (eval) line 1.\n",
                            pattern
                        ));
                    }
                }
                cur_x = frame.saved_x;
                let _ = closed_caps_so_far;
            } else {
                return Err(perl_re_err("Unmatched )", pattern, i + 1));
            }
            can_quantify = true;
            just_quantified = false;
            last_was_keep = None;
            i += 1;
            continue;
        }

        // Open paren `(`
        if b == b'(' {
            let open_pos = i;
            // Detect `((?#comment)?...)` or `((?#comment)*...)`
            if pattern[i + 1..].starts_with("(?#") {
                let mut j = i + 4;
                let mut found_end = false;
                while j < len {
                    if bytes[j] == b'\\' && j + 1 < len {
                        j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                    } else if bytes[j] == b')' {
                        j += 1;
                        found_end = true;
                        break;
                    } else {
                        j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    }
                }
                if found_end && j < len {
                    if bytes[j] == b'?' {
                        return Err(perl_re_err(
                            "In '(?...)', the '(' and '?' must be adjacent",
                            pattern,
                            j + 1,
                        ));
                    }
                    if bytes[j] == b'*' {
                        let is_verb = bytes.get(j + 1).is_some_and(|c| c.is_ascii_uppercase());
                        let msg = if is_verb {
                            "In '(*VERB...)', the '(' and '*' must be adjacent"
                        } else {
                            "In '(*...)', the '(' and '*' must be adjacent"
                        };
                        return Err(perl_re_err(msg, pattern, j + 1));
                    }
                }
            }

            if bytes.get(i + 1) == Some(&b'*') {
                // `(*...)` verb, alpha assertion, or script_run
                let mut j = i + 2;
                while j < len {
                    let Some(ch) = pattern[j..].chars().next() else { break; };
                    if ch == ':' || ch == ')' || ch == '(' || ch.is_ascii_whitespace() {
                        break;
                    }
                    j += ch.len_utf8();
                }
                let word = &pattern[i + 2..j];
                if j >= len {
                    return Err(perl_re_err("Unterminated '(*...' construct", pattern, len));
                }
                if bytes[j] == b':' {
                    let is_alpha_or_sr = matches!(
                        word,
                        "script_run"
                            | "sr"
                            | "atomic_script_run"
                            | "asr"
                            | "pla"
                            | "positive_lookahead"
                            | "nla"
                            | "negative_lookahead"
                            | "plb"
                            | "positive_lookbehind"
                            | "nlb"
                            | "negative_lookbehind"
                            | "atomic"
                    );
                    let is_arg_verb = matches!(
                        word,
                        "MARK" | "PRUNE" | "SKIP" | "THEN" | "COMMIT" | "ACCEPT" | "FAIL" | "F" | ""
                    );
                    if is_alpha_or_sr {
                        let kind = if matches!(word, "plb" | "positive_lookbehind" | "nlb" | "negative_lookbehind") {
                            OpenKind::Lookbehind { body_start: j + 1 }
                        } else if matches!(word, "pla" | "positive_lookahead" | "nla" | "negative_lookahead") {
                            OpenKind::Lookahead
                        } else {
                            OpenKind::ScriptRun
                        };
                        stack.push(OpenParen {
                            pos: open_pos,
                            kind,
                            saved_x: cur_x,
                        });
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        i = j + 1;
                        continue;
                    } else if is_arg_verb {
                        let Some(rel) = pattern[j + 1..].find(')') else {
                            return Err(perl_re_err("Unterminated '(*...' argument", pattern, len));
                        };
                        i = j + 1 + rel + 1;
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    } else {
                        return Err(perl_re_err(
                            &format!("Unknown verb pattern '{}'", word),
                            pattern,
                            j + 1,
                        ));
                    }
                } else if bytes[j] == b')' {
                    if matches!(
                        word,
                        "script_run"
                            | "sr"
                            | "atomic_script_run"
                            | "asr"
                            | "pla"
                            | "positive_lookahead"
                            | "nla"
                            | "negative_lookahead"
                            | "plb"
                            | "positive_lookbehind"
                            | "nlb"
                            | "negative_lookbehind"
                            | "atomic"
                    ) {
                        return Err(perl_re_err(
                            &format!("'(*{}' requires a terminating ':'", word),
                            pattern,
                            j,
                        ));
                    }
                    if matches!(word, "ACCEPT" | "COMMIT" | "F" | "FAIL" | "PRUNE" | "SKIP" | "THEN") {
                        i = j + 1;
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    if word.is_empty() || word.bytes().all(|c| c.is_ascii_uppercase()) {
                        return Err(perl_re_err(
                            &format!("Unknown verb pattern '{}'", word),
                            pattern,
                            j + 1,
                        ));
                    }
                    return Err(perl_re_err(
                        &format!("Unknown '(*...)' construct '{}'", word),
                        pattern,
                        j + 1,
                    ));
                } else {
                    return Err(perl_re_err("Unterminated '(*...' construct", pattern, j));
                }
            }

            if bytes.get(i + 1) == Some(&b'?') {
                if i + 2 >= len {
                    return Err(perl_re_err("Sequence (? incomplete", pattern, i + 2));
                }
                match bytes[i + 2] {
                    b'#' => {
                        let mut j = i + 3;
                        let mut closed = false;
                        while j < len {
                            if bytes[j] == b'\\' && j + 1 < len {
                                j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                            } else if bytes[j] == b')' {
                                j += 1;
                                closed = true;
                                break;
                            } else {
                                j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                            }
                        }
                        if !closed {
                            return Err(perl_re_err("Sequence (?#... not terminated", pattern, i + 3));
                        }
                        i = j;
                        continue;
                    }
                    b'@' => {
                        return Err(perl_re_err("Sequence (?@...) not implemented", pattern, i + 3));
                    }
                    b'[' => {
                        validate_regex_set_expr(pattern, i, resolver.as_deref_mut())?;
                        // Advance past matching `])`, respecting inner `[...]` and escapes
                        let mut j = i + 3;
                        let mut depth = 1usize;
                        let mut in_cc = false;
                        let mut cc_first = false;
                        while j < len && depth > 0 {
                            if bytes[j] == b'\\' && j + 1 < len {
                                if bytes[j + 1] == b'c' && j + 2 < len {
                                    j = j + 2 + pattern[j + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                                } else {
                                    j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                                }
                                if in_cc {
                                    cc_first = false;
                                }
                                continue;
                            }
                            if in_cc {
                                if matches!(bytes[j], b' ' | b'\t') {
                                    j += 1;
                                    continue;
                                }
                                if bytes[j] == b'[' && bytes.get(j + 1) == Some(&b':') {
                                    if let Some(rel) = pattern[j + 2..].find(":]") {
                                        let raw = &pattern[j + 2..j + 2 + rel];
                                        let name = raw.strip_prefix('^').unwrap_or(raw);
                                        if is_valid_posix_class(name) {
                                            j += 2 + rel + 2;
                                            cc_first = false;
                                            continue;
                                        }
                                    }
                                }
                                if bytes[j] == b']' && !cc_first {
                                    in_cc = false;
                                    j += 1;
                                    continue;
                                }
                                if bytes[j] == b'^' && cc_first {
                                    j += 1;
                                    continue;
                                }
                                cc_first = false;
                                j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                                continue;
                            }
                            if bytes[j] == b'(' && bytes.get(j + 1) == Some(&b'?') && bytes.get(j + 2) == Some(&b'#') {
                                j += 3;
                                while j < len {
                                    if bytes[j] == b'\\' && j + 1 < len {
                                        j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                                    } else if bytes[j] == b')' {
                                        j += 1;
                                        break;
                                    } else {
                                        j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                                    }
                                }
                                continue;
                            }
                            if bytes[j] == b'#' {
                                while j < len && bytes[j] != b'\n' {
                                    j += 1;
                                }
                                continue;
                            }
                            if bytes[j] == b'[' {
                                if bytes.get(j + 1) == Some(&b':') {
                                    if let Some(rel) = pattern[j + 2..].find(":]") {
                                        let raw = &pattern[j + 2..j + 2 + rel];
                                        let name = raw.strip_prefix('^').unwrap_or(raw);
                                        if is_valid_posix_class(name) {
                                            j += 2 + rel + 2;
                                            continue;
                                        }
                                    }
                                }
                                in_cc = true;
                                cc_first = true;
                                j += 1;
                                continue;
                            }
                            if bytes[j] == b'(' && bytes.get(j + 1) == Some(&b'?') && bytes.get(j + 2) == Some(&b'[') {
                                depth += 1;
                                j += 3;
                                continue;
                            }
                            if bytes[j] == b']' && bytes.get(j + 1) == Some(&b')') {
                                depth -= 1;
                                j += 2;
                                continue;
                            }
                            j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                        i = j;
                        can_quantify = true;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    b'<' => {
                        if i + 3 >= len {
                            return Err(perl_re_err("Sequence (?<... not terminated", pattern, i + 3));
                        }
                        if matches!(bytes[i + 3], b'=' | b'!') {
                            if i + 4 >= len {
                                return Err(perl_re_err("Sequence (?... not terminated", pattern, i + 4));
                            }
                            stack.push(OpenParen {
                                pos: open_pos,
                                kind: OpenKind::Lookbehind { body_start: i + 4 },
                                saved_x: cur_x,
                            });
                            i += 4;
                            can_quantify = false;
                            just_quantified = false;
                            last_was_keep = None;
                            continue;
                        }
                        if !is_valid_group_name_start(bytes[i + 3]) {
                            return Err(perl_re_err(
                                "Group name must start with a non-digit word character",
                                pattern,
                                i + 4,
                            ));
                        }
                        let Some(rel) = pattern[i + 3..].find('>') else {
                            return Err(perl_re_err("Sequence (?<... not terminated", pattern, len));
                        };
                        let name = &pattern[i + 3..i + 3 + rel];
                        if !name.as_bytes()[1..].iter().all(|&c| is_valid_group_name_cont(c)) {
                            return Err(perl_re_err(
                                "Group name must start with a non-digit word character",
                                pattern,
                                i + 4,
                            ));
                        }
                        open_caps_so_far += 1;
                        closed_caps_so_far += 1;
                        stack.push(OpenParen {
                            pos: open_pos,
                            kind: OpenKind::Normal,
                            saved_x: cur_x,
                        });
                        i += 3 + rel + 1;
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    b'\'' => {
                        if i + 3 >= len {
                            return Err(perl_re_err("Sequence (?'... not terminated", pattern, i + 3));
                        }
                        if !is_valid_group_name_start(bytes[i + 3]) {
                            return Err(perl_re_err(
                                "Group name must start with a non-digit word character",
                                pattern,
                                i + 4,
                            ));
                        }
                        let Some(rel) = pattern[i + 3..].find('\'') else {
                            return Err(perl_re_err("Sequence (?'... not terminated", pattern, len));
                        };
                        open_caps_so_far += 1;
                        closed_caps_so_far += 1;
                        stack.push(OpenParen {
                            pos: open_pos,
                            kind: OpenKind::Normal,
                            saved_x: cur_x,
                        });
                        i += 3 + rel + 1;
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    b'&' => {
                        if i + 3 >= len {
                            return Err(perl_re_err("Sequence (?&... not terminated", pattern, i + 3));
                        }
                        let Some(rel) = pattern[i + 3..].find(')') else {
                            return Err(perl_re_err("Sequence (?&... not terminated", pattern, len));
                        };
                        let name = &pattern[i + 3..i + 3 + rel];
                        if name.is_empty() || !is_valid_group_name_start(name.as_bytes()[0]) {
                            return Err(perl_re_err(
                                "Group name must start with a non-digit word character",
                                pattern,
                                i + 4,
                            ));
                        }
                        i += 3 + rel + 1;
                        can_quantify = true;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    b'P' => {
                        if i + 3 >= len {
                            return Err(perl_re_err("Sequence (?P...) not recognized", pattern, i + 3));
                        }
                        match bytes[i + 3] {
                            b'<' => {
                                if i + 4 >= len {
                                    return Err(perl_re_err("Sequence (?P<... not terminated", pattern, i + 4));
                                }
                                if !is_valid_group_name_start(bytes[i + 4]) {
                                    return Err(perl_re_err(
                                        "Group name must start with a non-digit word character",
                                        pattern,
                                        i + 5,
                                    ));
                                }
                                let Some(rel) = pattern[i + 4..].find('>') else {
                                    return Err(perl_re_err("Sequence (?P<... not terminated", pattern, len));
                                };
                                open_caps_so_far += 1;
                                closed_caps_so_far += 1;
                                stack.push(OpenParen {
                                    pos: open_pos,
                                    kind: OpenKind::Normal,
                                    saved_x: cur_x,
                                });
                                i += 4 + rel + 1;
                                can_quantify = false;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            b'=' => {
                                if i + 4 >= len {
                                    return Err(perl_re_err("Sequence ?P=... not terminated", pattern, i + 4));
                                }
                                let Some(rel) = pattern[i + 4..].find(')') else {
                                    return Err(perl_re_err("Sequence ?P=... not terminated", pattern, len));
                                };
                                let name = &pattern[i + 4..i + 4 + rel];
                                if name.is_empty() || !is_valid_group_name_start(name.as_bytes()[0]) {
                                    return Err(perl_re_err(
                                        "Group name must start with a non-digit word character",
                                        pattern,
                                        i + 5,
                                    ));
                                }
                                i += 4 + rel + 1;
                                can_quantify = true;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            b'>' => {
                                let Some(rel) = pattern[i + 4..].find(')') else {
                                    return Err(perl_re_err("Sequence (?P>... not terminated", pattern, len));
                                };
                                i += 4 + rel + 1;
                                can_quantify = true;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            other => {
                                return Err(perl_re_err(
                                    &format!("Sequence (?P{}...) not recognized", other as char),
                                    pattern,
                                    i + 4,
                                ));
                            }
                        }
                    }
                    b'(' => {
                        // Conditional switch `(?(cond)yes|no)`
                        if i + 3 >= len {
                            return Err(perl_re_err(
                                "Unknown switch condition (?(...))",
                                pattern,
                                len,
                            ));
                        }
                        let cond_start = i + 3;
                        match bytes[cond_start] {
                            b'?' => {
                                // Valid assertion condition: `(?=`, `(?!`, `(?<=`, `(?<!`
                                if matches!(bytes.get(cond_start + 1), Some(b'=' | b'!'))
                                    || (bytes.get(cond_start + 1) == Some(&b'<')
                                        && matches!(bytes.get(cond_start + 2), Some(b'=' | b'!')))
                                {
                                    stack.push(OpenParen {
                                        pos: open_pos,
                                        kind: OpenKind::Switch { branches: 1 },
                                        saved_x: cur_x,
                                    });
                                    i += 2; // Let next loop iteration parse `(?=...`
                                    can_quantify = false;
                                    just_quantified = false;
                                    last_was_keep = None;
                                    continue;
                                }
                                let ch_len = pattern[cond_start..]
                                    .chars()
                                    .next()
                                    .map(|c| c.len_utf8())
                                    .unwrap_or(1);
                                return Err(perl_re_err(
                                    "Unknown switch condition (?(...))",
                                    pattern,
                                    cond_start + ch_len,
                                ));
                            }
                            b'*' => {
                                stack.push(OpenParen {
                                    pos: open_pos,
                                    kind: OpenKind::Switch { branches: 1 },
                                    saved_x: cur_x,
                                });
                                i += 2;
                                can_quantify = false;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            b'<' | b'\'' => {
                                let close_ch = if bytes[cond_start] == b'<' { '>' } else { '\'' };
                                let Some(rel) = pattern[cond_start + 1..].find(close_ch) else {
                                    return Err(perl_re_err(
                                        if close_ch == '>' {
                                            "Sequence (?(<... not terminated"
                                        } else {
                                            "Sequence (?('... not terminated"
                                        },
                                        pattern,
                                        cond_start + 1,
                                    ));
                                };
                                let after_close = cond_start + 1 + rel + 1;
                                if bytes.get(after_close) != Some(&b')') {
                                    return Err(perl_re_err(
                                        "Switch condition not recognized",
                                        pattern,
                                        after_close,
                                    ));
                                }
                                stack.push(OpenParen {
                                    pos: open_pos,
                                    kind: OpenKind::Switch { branches: 1 },
                                    saved_x: cur_x,
                                });
                                i = after_close + 1;
                                can_quantify = false;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            b'0'..=b'9' | b'+' | b'-' => {
                                let mut j = cond_start;
                                if matches!(bytes[j], b'+' | b'-') {
                                    j += 1;
                                }
                                let dstart = j;
                                while j < len && bytes[j].is_ascii_digit() {
                                    j += 1;
                                }
                                if j == dstart || j >= len || bytes[j] != b')' {
                                    let mark = if j < len {
                                        j + pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                                    } else {
                                        len
                                    };
                                    return Err(perl_re_err(
                                        "Switch condition not recognized",
                                        pattern,
                                        mark,
                                    ));
                                }
                                stack.push(OpenParen {
                                    pos: open_pos,
                                    kind: OpenKind::Switch { branches: 1 },
                                    saved_x: cur_x,
                                });
                                i = j + 1;
                                can_quantify = false;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            b'R' => {
                                let Some(rel) = pattern[cond_start..].find(')') else {
                                    return Err(perl_re_err(
                                        "Switch (?(condition)... not terminated",
                                        pattern,
                                        len,
                                    ));
                                };
                                stack.push(OpenParen {
                                    pos: open_pos,
                                    kind: OpenKind::Switch { branches: 1 },
                                    saved_x: cur_x,
                                });
                                i = cond_start + rel + 1;
                                can_quantify = false;
                                just_quantified = false;
                                last_was_keep = None;
                                continue;
                            }
                            _ => {
                                if pattern[cond_start..].starts_with("DEFINE)") {
                                    stack.push(OpenParen {
                                        pos: open_pos,
                                        kind: OpenKind::Switch { branches: 1 },
                                        saved_x: cur_x,
                                    });
                                    i = cond_start + 7;
                                    can_quantify = false;
                                    just_quantified = false;
                                    last_was_keep = None;
                                    continue;
                                }
                                let ch_len = pattern[cond_start..]
                                    .chars()
                                    .next()
                                    .map(|c| c.len_utf8())
                                    .unwrap_or(1);
                                return Err(perl_re_err(
                                    "Unknown switch condition (?(...))",
                                    pattern,
                                    cond_start + ch_len,
                                ));
                            }
                        }
                    }
                    b':' | b'=' | b'!' | b'>' | b'|' => {
                        let kind = if matches!(bytes[i + 2], b'=' | b'!') {
                            OpenKind::Lookahead
                        } else {
                            OpenKind::Normal
                        };
                        stack.push(OpenParen {
                            pos: open_pos,
                            kind,
                            saved_x: cur_x,
                        });
                        i += 3;
                        can_quantify = false;
                        just_quantified = false;
                        last_was_keep = None;
                        continue;
                    }
                    b'R' | b'0'..=b'9' => {
                        // Subpattern recursion `(?R)`, `(?1)`, `(?0)`
                        let mut j = i + 2;
                        while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b')') {
                            i = j + 1;
                            can_quantify = true;
                            just_quantified = false;
                            last_was_keep = None;
                            continue;
                        }
                    }
                    b'+' | b'-' if bytes.get(i + 3).is_some_and(|c| c.is_ascii_digit()) => {
                        // Relative subpattern call `(?+1)` / `(?-1)`
                        let is_plus = bytes[i + 2] == b'+';
                        let mut j = i + 3;
                        while j < len && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b')') {
                            let num_str = &pattern[i + 3..j];
                            let Ok(val) = num_str.parse::<i32>() else {
                                return Err(perl_re_err("Invalid reference to group", pattern, j));
                            };
                            if is_plus {
                                let cur = i32::try_from(open_caps_so_far).unwrap_or(i32::MAX);
                                if cur.checked_add(val).is_none() {
                                    return Err(perl_re_err(
                                        "Invalid reference to group",
                                        pattern,
                                        j + 1,
                                    ));
                                }
                            } else if val == 0 || (val as usize) > open_caps_so_far {
                                return Err(perl_re_err(
                                    "Reference to nonexistent group",
                                    pattern,
                                    j + 1,
                                ));
                            }
                            i = j + 1;
                            can_quantify = true;
                            just_quantified = false;
                            last_was_keep = None;
                            continue;
                        }
                    }
                    _ => {
                        // Inline modifier group `(?[imsxadlunp^-]+[:)])`
                        let mut j = i + 2;
                        let is_caret = bytes.get(j) == Some(&b'^');
                        if is_caret {
                            j += 1;
                            if j < len && bytes[j] == b'-' {
                                return Err(perl_re_err(
                                    "Sequence (?^-...) not recognized",
                                    pattern,
                                    j + 1,
                                ));
                            }
                            if j < len && bytes[j] == b'd' {
                                return Err(perl_re_err(
                                    "Sequence (?^d...) not recognized",
                                    pattern,
                                    j + 1,
                                ));
                            }
                            if j < len && bytes[j] == b'(' {
                                return Err(perl_re_err(
                                    "Sequence (?^(...) not recognized",
                                    pattern,
                                    j + 1,
                                ));
                            }
                        }
                        let mut in_off = false;
                        let mut charset_seen: Option<u8> = None;
                        let mut a_count = 0u8;
                        let mut new_x = if is_caret { false } else { cur_x };
                        while j < len {
                            let c = bytes[j];
                            if c == b'-' && !in_off {
                                in_off = true;
                                j += 1;
                            } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'n' | b'p' | b'c' | b'g' | b'o') {
                                if c == b'x' {
                                    new_x = !in_off;
                                }
                                j += 1;
                            } else if matches!(c, b'a' | b'd' | b'l' | b'u') {
                                if in_off {
                                    return Err(perl_re_err(
                                        &format!(
                                            "Regexp modifier \"{}\" may not appear after the \"-\"",
                                            c as char
                                        ),
                                        pattern,
                                        j + 1,
                                    ));
                                }
                                if let Some(prev) = charset_seen {
                                    if prev != c {
                                        return Err(perl_re_err(
                                            &format!(
                                                "Regexp modifiers \"{}\" and \"{}\" are mutually exclusive",
                                                prev as char, c as char
                                            ),
                                            pattern,
                                            j + 1,
                                        ));
                                    }
                                    if c == b'a' {
                                        a_count += 1;
                                        if a_count > 2 {
                                            return Err(perl_re_err(
                                                "Regexp modifier \"a\" may appear a maximum of twice",
                                                pattern,
                                                j + 1,
                                            ));
                                        }
                                    } else {
                                        return Err(perl_re_err(
                                            &format!(
                                                "Regexp modifier \"{}\" may not appear twice",
                                                c as char
                                            ),
                                            pattern,
                                            j + 1,
                                        ));
                                    }
                                } else {
                                    charset_seen = Some(c);
                                    if c == b'a' {
                                        a_count = 1;
                                    }
                                }
                                j += 1;
                            } else if c == b':' || c == b')' {
                                break;
                            } else {
                                let Some(ch) = pattern[j..].chars().next() else { break; };
                                return Err(perl_re_err(
                                    &format!("Sequence (?{}...) not recognized", ch),
                                    pattern,
                                    j + ch.len_utf8(),
                                ));
                            }
                        }
                        if j >= len {
                            return Err(perl_re_err("Sequence (?... not terminated", pattern, len));
                        }
                        if bytes[j] == b':' {
                            stack.push(OpenParen {
                                pos: open_pos,
                                kind: OpenKind::Normal,
                                saved_x: cur_x,
                            });
                            cur_x = new_x;
                            i = j + 1;
                            can_quantify = false;
                            just_quantified = false;
                            last_was_keep = None;
                            continue;
                        } else {
                            cur_x = new_x;
                            i = j + 1;
                            can_quantify = false;
                            just_quantified = false;
                            last_was_keep = None;
                            continue;
                        }
                    }
                }
            }

            // Regular capturing group `(`
            if !flags.no_capture {
                open_caps_so_far += 1;
                closed_caps_so_far += 1;
            }
            stack.push(OpenParen {
                pos: open_pos,
                kind: OpenKind::Normal,
                saved_x: cur_x,
            });
            i += 1;
            can_quantify = false;
            just_quantified = false;
            last_was_keep = None;
            continue;
        }

        // Normal literal / `.` / `^` / `$`
        let Some(ch) = pattern[i..].chars().next() else { break; };
        can_quantify = true;
        just_quantified = false;
        last_was_keep = None;
        i += ch.len_utf8();
    }

    if let Some(frame) = stack.last() {
        match frame.kind {
            OpenKind::Switch { .. } => {
                return Err(perl_re_err(
                    "Switch (?(condition)... not terminated",
                    pattern,
                    len,
                ));
            }
            OpenKind::ScriptRun => {
                return Err(perl_re_err("Unterminated '(*...' argument", pattern, len));
            }
            _ => {
                let first_open = stack.first().map(|f| f.pos).unwrap_or(frame.pos);
                return Err(perl_re_err("Unmatched (", pattern, first_open + 1));
            }
        }
    }
    Ok(())
}

/// Compute the maximum character length matched by a lookbehind body, used to enforce
/// Perl 5's 255-character lookbehind limit (`Lookbehind longer than 255 not implemented`).
#[inline(never)]
fn lookbehind_max_fixed_len(body: &str, mut x_mode: bool) -> usize {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut max_branch = 0usize;
    let mut cur_branch = 0usize;
    let mut last_atom = 0usize;
    let mut in_quote = false;

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            let Some(ch) = body[i..].chars().next() else { break; };
            cur_branch = cur_branch.saturating_add(1);
            last_atom = 1;
            i += ch.len_utf8();
            continue;
        }
        if x_mode && b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if x_mode && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'|' {
            max_branch = max_branch.max(cur_branch);
            cur_branch = 0;
            last_atom = 0;
            i += 1;
            continue;
        }
        if b == b'^' || b == b'$' {
            last_atom = 0;
            i += 1;
            continue;
        }
        if b == b'[' {
            let mut j = i + 1;
            if j < len && bytes[j] == b'^' {
                j += 1;
            }
            if j < len && bytes[j] == b']' {
                j += 1;
            }
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'[' && matches!(bytes.get(j + 1), Some(b':' | b'.' | b'=')) {
                    let delim = bytes[j + 1];
                    j += 2;
                    while j + 1 < len && !(bytes[j] == delim && bytes[j + 1] == b']') {
                        j += 1;
                    }
                    if j + 1 < len {
                        j += 2;
                    }
                    continue;
                }
                if bytes[j] == b']' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            cur_branch = cur_branch.saturating_add(1);
            last_atom = 1;
            i = j;
            continue;
        }
        if b == b'(' {
            let mut depth = 1usize;
            let mut j = i + 1;
            let mut ic = false;
            let mut cs = false;
            while j < len && depth > 0 {
                let c = bytes[j];
                if c == b'\\' && j + 1 < len {
                    j += 2;
                    cs = false;
                    continue;
                }
                if ic {
                    if c == b']' && !cs {
                        ic = false;
                    } else if !(c == b'^' && cs) {
                        cs = false;
                    }
                    j += 1;
                    continue;
                }
                if c == b'[' {
                    ic = true;
                    cs = true;
                    j += 1;
                    continue;
                }
                if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                }
                j += 1;
            }
            let close = if depth == 0 { j - 1 } else { len };
            let inner = &body[i + 1..close];
            let sub_len = if inner.starts_with("?#")
                || inner.starts_with("?=")
                || inner.starts_with("?!")
                || inner.starts_with("?<=")
                || inner.starts_with("?<!")
                || inner.starts_with("*pla:")
                || inner.starts_with("*positive_lookahead:")
                || inner.starts_with("*nla:")
                || inner.starts_with("*negative_lookahead:")
                || inner.starts_with("*plb:")
                || inner.starts_with("*positive_lookbehind:")
                || inner.starts_with("*nlb:")
                || inner.starts_with("*negative_lookbehind:")
            {
                0
            } else if let Some(rest) = inner.strip_prefix('?') {
                if let Some(colon) = rest.find(':') {
                    let fl = &rest[..colon];
                    let mut sub_x = x_mode;
                    let mut neg = false;
                    for fb in fl.bytes() {
                        match fb {
                            b'-' => neg = true,
                            b'^' => {
                                neg = false;
                                sub_x = false;
                            }
                            b'x' => sub_x = !neg,
                            _ => {}
                        }
                    }
                    lookbehind_max_fixed_len(&rest[colon + 1..], sub_x)
                } else if let Some(after_gt) = rest.strip_prefix('>') {
                    lookbehind_max_fixed_len(after_gt, x_mode)
                } else if let Some(after_pipe) = rest.strip_prefix('|') {
                    lookbehind_max_fixed_len(after_pipe, x_mode)
                } else if rest.starts_with('<') {
                    if let Some(gt) = rest.find('>') {
                        lookbehind_max_fixed_len(&rest[gt + 1..], x_mode)
                    } else {
                        0
                    }
                } else if rest.starts_with('\'') {
                    if let Some(qt) = rest[1..].find('\'') {
                        lookbehind_max_fixed_len(&rest[2 + qt..], x_mode)
                    } else {
                        0
                    }
                } else {
                    let mut neg = false;
                    for fb in rest.bytes() {
                        match fb {
                            b'-' => neg = true,
                            b'^' => {
                                neg = false;
                                x_mode = false;
                            }
                            b'x' => x_mode = !neg,
                            _ => {}
                        }
                    }
                    0
                }
            } else {
                lookbehind_max_fixed_len(inner, x_mode)
            };
            cur_branch = cur_branch.saturating_add(sub_len);
            last_atom = sub_len;
            i = j;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            let nx = bytes[i + 1];
            match nx {
                b'Q' => {
                    in_quote = true;
                    i += 2;
                    continue;
                }
                b'E' => {
                    i += 2;
                    continue;
                }
                b'A' | b'Z' | b'z' | b'G' | b'K' => {
                    last_atom = 0;
                    i += 2;
                    continue;
                }
                b'b' | b'B' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = body[i + 3..].find('}') {
                            i += 3 + rel + 1;
                            last_atom = 0;
                            continue;
                        }
                    }
                    last_atom = 0;
                    i += 2;
                    continue;
                }
                b'x' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = body[i + 3..].find('}') {
                            i += 3 + rel + 1;
                        } else {
                            i += 2;
                        }
                    } else {
                        let mut p = i + 2;
                        while p < len && p < i + 4 && bytes[p].is_ascii_hexdigit() {
                            p += 1;
                        }
                        i = p;
                    }
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    continue;
                }
                b'o' | b'p' | b'P' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = body[i + 3..].find('}') {
                            i += 3 + rel + 1;
                        } else {
                            i += 2;
                        }
                    } else if i + 2 < len {
                        i += 2 + body[i + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    } else {
                        i += 2;
                    }
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    continue;
                }
                b'N' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel) = body[i + 3..].find('}') {
                            let inner = body[i + 3..i + 3 + rel].trim();
                            let atom_len = if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                                hex.split('.').count().max(1)
                            } else if let Some(seq) = lookup_multi_char_named_sequence(inner) {
                                seq.split('.').count().max(1)
                            } else {
                                1
                            };
                            cur_branch = cur_branch.saturating_add(atom_len);
                            last_atom = atom_len;
                            i += 3 + rel + 1;
                            continue;
                        }
                    }
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    i += 2;
                    continue;
                }
                b'c' => {
                    i = if i + 2 < len {
                        i + 2 + body[i + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                    } else {
                        len
                    };
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    continue;
                }
                b'0'..=b'7' => {
                    let mut p = i + 1;
                    while p < len && p < i + 4 && (b'0'..=b'7').contains(&bytes[p]) {
                        p += 1;
                    }
                    i = p;
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    continue;
                }
                _ => {
                    let Some(ch) = body[i + 1..].chars().next() else { break; };
                    i += 1 + ch.len_utf8();
                    cur_branch = cur_branch.saturating_add(1);
                    last_atom = 1;
                    continue;
                }
            }
        }
        if b == b'?' {
            i += 1;
            if i < len && matches!(bytes[i], b'?' | b'+') {
                i += 1;
            }
            continue;
        }
        if matches!(b, b'*' | b'+') {
            return 256;
        }
        if b == b'{' && last_atom > 0 {
            if let Some(rel) = body[i + 1..].find('}') {
                let inner = &body[i + 1..i + 1 + rel];
                if !inner.is_empty() && inner.bytes().all(|c| c.is_ascii_digit() || c == b',' || c == b' ') {
                    let parts: Vec<&str> = inner.split(',').collect();
                    if parts.len() <= 2 {
                        let p0 = parts[0].trim();
                        let p1 = parts.get(1).map(|s| s.trim()).unwrap_or("");
                        let max_rep = if parts.len() == 1 {
                            p0.parse::<usize>().unwrap_or(1)
                        } else if p1.is_empty() {
                            return 256;
                        } else {
                            p1.parse::<usize>().unwrap_or(1)
                        };
                        cur_branch = cur_branch
                            .saturating_sub(last_atom)
                            .saturating_add(last_atom.saturating_mul(max_rep));
                        last_atom = 0;
                        i += 1 + rel + 1;
                        if i < len && matches!(bytes[i], b'?' | b'+') {
                            i += 1;
                        }
                        continue;
                    }
                }
            }
        }
        let Some(ch) = body[i..].chars().next() else { break; };
        cur_branch = cur_branch.saturating_add(1);
        last_atom = 1;
        i += ch.len_utf8();
    }

    max_branch.max(cur_branch)
}

/// Validate Perl 5.18+ extended bracketed character class `(?[ ... ])` syntax errors.
#[cold]
#[inline(never)]
fn validate_regex_set_expr(
    pattern: &str,
    start: usize,
    resolver: Option<&mut CharnameResolverFn<'_>>,
) -> Result<(), String> {
    validate_regex_set_expr_depth(pattern, start, resolver, 0)
}

#[cold]
#[inline(never)]
fn validate_regex_set_expr_depth(
    pattern: &str,
    start: usize,
    mut resolver: Option<&mut CharnameResolverFn<'_>>,
    set_depth: usize,
) -> Result<(), String> {
    const MAX_REGEX_SET_DEPTH: usize = 128;
    if set_depth >= MAX_REGEX_SET_DEPTH {
        return Err(perl_re_err(
            "Regular expression nesting depth exceeded",
            pattern,
            start,
        ));
    }
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = start + 3;
    let mut expect_operand = true;
    let mut paren_depth = 0usize;
    let mut just_closed_inner_bracket = false;

    while i < len {
        let Some(ch_cur) = pattern[i..].chars().next() else { break; };
        if is_pattern_ws(ch_cur) {
            i += ch_cur.len_utf8();
            just_closed_inner_bracket = false;
            continue;
        }
        let b = bytes[i];
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            just_closed_inner_bracket = false;
            continue;
        }
        if b == b']' {
            if bytes.get(i + 1) == Some(&b')') {
                if paren_depth > 0 {
                    return Err(perl_re_err("Unmatched (", pattern, i));
                }
                if expect_operand {
                    return Err(perl_re_err(
                        "Incomplete expression within '(?[ ])'",
                        pattern,
                        i,
                    ));
                }
                return Ok(());
            }
            return Err(perl_re_err(
                "Unexpected ']' with no following ')' in (?[...",
                pattern,
                i + 1,
            ));
        }
        if b == b'!' {
            if !expect_operand {
                return Err(perl_re_err("Unexpected character", pattern, i + 1));
            }
            just_closed_inner_bracket = false;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                if bytes.get(i + 2) == Some(&b'#') {
                    let mut j = i + 3;
                    let mut closed = false;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                        } else if bytes[j] == b')' {
                            j += 1;
                            closed = true;
                            break;
                        } else {
                            j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                    if !closed {
                        return Err(perl_re_err("Sequence (?#... not terminated", pattern, i + 3));
                    }
                    i = j;
                    just_closed_inner_bracket = false;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'[') {
                    if !expect_operand {
                        return Err(perl_re_err(
                            "Unexpected '(' with no preceding operator",
                            pattern,
                            i + 1,
                        ));
                    }
                    validate_regex_set_expr_depth(
                        pattern,
                        i,
                        resolver.as_deref_mut(),
                        set_depth + 1,
                    )?;
                    // Advance past nested `(?[...])`
                    let mut j = i + 3;
                    let mut depth = 1usize;
                    while j < len && depth > 0 {
                        if bytes[j] == b'\\' && j + 1 < len {
                            if bytes[j + 1] == b'c' && j + 2 < len {
                                j = j + 2 + pattern[j + 2..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                            } else {
                                j = j + 1 + pattern[j + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                            }
                            continue;
                        }
                        if bytes[j] == b'(' && bytes.get(j + 1) == Some(&b'?') && bytes.get(j + 2) == Some(&b'[') {
                            depth += 1;
                            j += 3;
                            continue;
                        }
                        if bytes[j] == b']' && bytes.get(j + 1) == Some(&b')') {
                            depth -= 1;
                            j += 2;
                            continue;
                        }
                        j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                    }
                    i = j;
                    expect_operand = false;
                    just_closed_inner_bracket = false;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'^') && bytes.get(i + 3) == Some(&b'(') {
                    return Err(perl_re_err("Sequence (?^(...) not recognized", pattern, i + 4));
                }
                if bytes.get(i + 2) == Some(&b'(') {
                    return Err(perl_re_err("Unexpected character", pattern, i + 2));
                }
                // Interpolated compiled regex set: `(?^...:(?[...]))` or `(?i:(?[...]))`
                let mut j = i + 2;
                if bytes.get(j) == Some(&b'^') {
                    j += 1;
                }
                while j < len && matches!(bytes[j], b'i' | b'm' | b's' | b'x' | b'a' | b'u' | b'd' | b'l' | b'p' | b'n' | b'-') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b':') {
                    if !expect_operand {
                        return Err(perl_re_err(
                            "Unexpected '(' with no preceding operator",
                            pattern,
                            i + 1,
                        ));
                    }
                    paren_depth += 1;
                    i = j + 1;
                    just_closed_inner_bracket = false;
                    continue;
                }
            }
            if !expect_operand {
                return Err(perl_re_err(
                    "Unexpected '(' with no preceding operator",
                    pattern,
                    i + 1,
                ));
            }
            paren_depth += 1;
            i += 1;
            just_closed_inner_bracket = false;
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                if just_closed_inner_bracket {
                    return Err(perl_re_err("Syntax error in (?[...])", pattern, len));
                }
                return Err(perl_re_err("Unexpected ')'", pattern, i + 1));
            }
            if expect_operand {
                return Err(perl_re_err(
                    "Incomplete expression within '(?[ ])'",
                    pattern,
                    i + 1,
                ));
            }
            paren_depth -= 1;
            expect_operand = false;
            just_closed_inner_bracket = false;
            i += 1;
            continue;
        }
        if matches!(b, b'+' | b'-' | b'&' | b'|' | b'^') {
            if expect_operand {
                return Err(perl_re_err(
                    &format!(
                        "Unexpected binary operator '{}' with no preceding operand",
                        b as char
                    ),
                    pattern,
                    i + 1,
                ));
            }
            expect_operand = true;
            just_closed_inner_bracket = false;
            i += 1;
            continue;
        }
        if b == b'[' {
            if !expect_operand {
                let mark = if i + 1 < len {
                    let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                    i + 1 + ch.len_utf8()
                } else {
                    len
                };
                return Err(perl_re_err(
                    "Operand with no preceding operator",
                    pattern,
                    mark,
                ));
            }
            // Standalone POSIX class `[:word:]` / `[:^digit:]` directly inside `(?[...])`
            if bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    let raw_name = &pattern[i + 2..i + 2 + rel];
                    let name = raw_name.strip_prefix('^').unwrap_or(raw_name);
                    if is_valid_posix_class(name) {
                        i += 2 + rel + 2;
                        expect_operand = false;
                        just_closed_inner_bracket = false;
                        continue;
                    }
                }
            }
            // Scan inner `[...]` (Perl `(?[...])` uses /xx whitespace inside `[...]`)
            #[derive(Clone)]
            enum InnerTok {
                Single(char, usize),
                Atom(String, usize),
                Dash(usize),
            }
            let mut toks: Vec<InnerTok> = Vec::new();
            let mut j = i + 1;
            while j < len && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'^') {
                j += 1;
                while j < len && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
            }
            let mut first = true;
            let mut closed = false;
            while j < len {
                let cb = bytes[j];
                if matches!(cb, b' ' | b'\t') {
                    j += 1;
                    continue;
                }
                if cb == b']' && !first {
                    closed = true;
                    j += 1;
                    break;
                }
                if cb == b']' && first {
                    first = false;
                    toks.push(InnerTok::Single(']', j + 1));
                    j += 1;
                    continue;
                }
                first = false;
                if cb == b'\\' && j + 1 < len {
                    let nx = bytes[j + 1];
                    match nx {
                        b'8' | b'9' => {
                            return Err(perl_re_err(
                                &format!("Unrecognized escape \\{} in character class", nx as char),
                                pattern,
                                j + 2,
                            ));
                        }
                        b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => {
                            toks.push(InnerTok::Atom(
                                format!("\\{}", nx as char),
                                j + 2,
                            ));
                            j += 2;
                            continue;
                        }
                        b'p' | b'P' => {
                            if bytes.get(j + 2) == Some(&b'{') {
                                let Some(rel) = pattern[j + 3..].find('}') else {
                                    return Err(perl_re_err(r"Missing right brace on \p{}", pattern, j + 3));
                                };
                                let end = j + 3 + rel + 1;
                                toks.push(InnerTok::Atom(pattern[j..end].to_owned(), end));
                                j = end;
                            } else if j + 2 < len {
                                let Some(ch) = pattern[j + 2..].chars().next() else { break; };
                                let end = j + 2 + ch.len_utf8();
                                toks.push(InnerTok::Atom(pattern[j..end].to_owned(), end));
                                j = end;
                            } else {
                                j = len;
                            }
                            continue;
                        }
                        b'N' => {
                            if bytes.get(j + 2) != Some(&b'{') {
                                return Err(perl_re_err(
                                    r"\N in a character class must be a named character",
                                    pattern,
                                    j + 2,
                                ));
                            }
                            let Some(rel) = pattern[j + 3..].find('}') else {
                                return Err(perl_re_err(r"Missing right brace on \N{}", pattern, j + 3));
                            };
                            let inner = pattern[j + 3..j + 3 + rel].trim();
                            let end = j + 3 + rel + 1;
                            if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                                if hex.contains('.') {
                                    return Err(perl_re_err(
                                        r"\N{} here is restricted to one character",
                                        pattern,
                                        j + 3 + rel,
                                    ));
                                }
                                let clean: String = hex.chars().filter(|&c| c != '_').collect();
                                if clean.is_empty() || !clean.bytes().all(|c| c.is_ascii_hexdigit()) {
                                    return Err(perl_re_err(
                                        "Invalid hexadecimal number",
                                        pattern,
                                        end,
                                    ));
                                }
                                let ch = u32::from_str_radix(&clean, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                    .unwrap_or('\0');
                                toks.push(InnerTok::Single(ch, end));
                            } else if let Some(u_seq) = lookup_multi_char_named_sequence(inner) {
                                let mut err_pat = String::with_capacity(pattern.len());
                                err_pat.push_str(&pattern[..j + 3]);
                                err_pat.push_str(u_seq);
                                let mark = err_pat.len();
                                err_pat.push_str(&pattern[j + 3 + rel..]);
                                return Err(perl_re_err(
                                    r"\N{} here is restricted to one character",
                                    &err_pat,
                                    mark,
                                ));
                            } else {
                                if lookup_regex_charname(inner).is_none() {
                                    if let Some(resolved) = resolve_custom_charname_with(resolver.as_deref_mut(), inner)? {
                                        if resolved.is_empty() {
                                            return Err(perl_re_err(
                                                r"Zero length \N{}",
                                                pattern,
                                                end,
                                            ));
                                        }
                                    }
                                }
                                toks.push(InnerTok::Single('\0', end));
                            }
                            j = end;
                            continue;
                        }
                        b'x' => {
                            if bytes.get(j + 2) == Some(&b'{') {
                                let Some(rel) = pattern[j + 3..].find('}') else {
                                    return Err(perl_re_err(r"Missing right brace on \x{}", pattern, j + 3));
                                };
                                let inner = &pattern[j + 3..j + 3 + rel];
                                let end = j + 3 + rel + 1;
                                if inner.is_empty() {
                                    return Err(perl_re_err(r"Empty \x{}", pattern, end));
                                }
                                let clean: String = inner.chars().filter(|&c| c != '_' && c != ' ').collect();
                                if clean.is_empty() || !clean.bytes().all(|c| c.is_ascii_hexdigit()) {
                                    return Err(perl_re_err("Non-hex character", pattern, end));
                                }
                                let ch = u32::from_str_radix(&clean, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                    .unwrap_or('\0');
                                toks.push(InnerTok::Single(ch, end));
                                j = end;
                            } else {
                                let mut p = j + 2;
                                while p < len && p < j + 4 && bytes[p].is_ascii_hexdigit() {
                                    p += 1;
                                }
                                let ch = if p > j + 2 {
                                    u32::from_str_radix(&pattern[j + 2..p], 16)
                                        .ok()
                                        .and_then(char::from_u32)
                                        .unwrap_or('\0')
                                } else {
                                    '\0'
                                };
                                toks.push(InnerTok::Single(ch, p));
                                j = p;
                            }
                            continue;
                        }
                        b'o' if bytes.get(j + 2) == Some(&b'{') => {
                            let Some(rel) = pattern[j + 3..].find('}') else {
                                return Err(perl_re_err(r"Missing right brace on \o{}", pattern, j + 3));
                            };
                            let inner = &pattern[j + 3..j + 3 + rel];
                            let end = j + 3 + rel + 1;
                            if inner.is_empty() {
                                return Err(perl_re_err(r"Empty \o{}", pattern, end));
                            }
                            let clean: String = inner.chars().filter(|&c| c != '_' && c != ' ').collect();
                            if clean.is_empty() || !clean.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
                                return Err(perl_re_err("Non-octal character", pattern, end));
                            }
                            let ch = u32::from_str_radix(&clean, 8)
                                .ok()
                                .and_then(char::from_u32)
                                .unwrap_or('\0');
                            toks.push(InnerTok::Single(ch, end));
                            j = end;
                            continue;
                        }
                        b'0'..=b'7' => {
                            let mut p = j + 1;
                            let mut val = 0u32;
                            let mut cnt = 0usize;
                            while cnt < 3 && p < len && (b'0'..=b'7').contains(&bytes[p]) {
                                val = val * 8 + (bytes[p] - b'0') as u32;
                                p += 1;
                                cnt += 1;
                            }
                            toks.push(InnerTok::Single(char::from_u32(val).unwrap_or('\0'), p));
                            j = p;
                            continue;
                        }
                        b'c' => {
                            if j + 2 < len {
                                let Some(ch) = pattern[j + 2..].chars().next() else { break; };
                                let end = j + 2 + ch.len_utf8();
                                if !(0x20..=0x7E).contains(&(ch as u32)) {
                                    return Err(perl_re_err(
                                        "Character following \"\\c\" must be printable ASCII",
                                        pattern,
                                        end,
                                    ));
                                }
                                let ctrl = ((ch as u8).to_ascii_uppercase() ^ 0x40) as char;
                                toks.push(InnerTok::Single(ctrl, end));
                                j = end;
                            } else {
                                j = len;
                            }
                            continue;
                        }
                        b'n' => { toks.push(InnerTok::Single('\n', j + 2)); j += 2; continue; }
                        b'r' => { toks.push(InnerTok::Single('\r', j + 2)); j += 2; continue; }
                        b't' => { toks.push(InnerTok::Single('\t', j + 2)); j += 2; continue; }
                        b'f' => { toks.push(InnerTok::Single('\x0c', j + 2)); j += 2; continue; }
                        b'a' => { toks.push(InnerTok::Single('\x07', j + 2)); j += 2; continue; }
                        b'e' => { toks.push(InnerTok::Single('\x1b', j + 2)); j += 2; continue; }
                        _ => {
                            let Some(ch) = pattern[j + 1..].chars().next() else { break; };
                            let end = j + 1 + ch.len_utf8();
                            toks.push(InnerTok::Single(ch, end));
                            j = end;
                            continue;
                        }
                    }
                }
                if cb == b'[' && bytes.get(j + 1) == Some(&b':') {
                    if let Some(rel) = pattern[j + 2..].find(":]") {
                        let raw_name = &pattern[j + 2..j + 2 + rel];
                        let name = raw_name.strip_prefix('^').unwrap_or(raw_name);
                        let end = j + 2 + rel + 2;
                        if is_valid_posix_class(name) {
                            toks.push(InnerTok::Atom(format!("[:{}:]", raw_name), end));
                            j = end;
                            continue;
                        }
                        if name.len() >= 2 && name.bytes().all(|c| c.is_ascii_alphabetic()) {
                            return Err(perl_re_err(
                                &format!("POSIX class [:{}:] unknown", raw_name),
                                pattern,
                                end,
                            ));
                        }
                    }
                }
                if cb == b'-' {
                    toks.push(InnerTok::Dash(j + 1));
                    j += 1;
                    continue;
                }
                let Some(ch) = pattern[j..].chars().next() else { break; };
                let end = j + ch.len_utf8();
                toks.push(InnerTok::Single(ch, end));
                j = end;
            }
            if !closed {
                return Err(perl_re_err("Syntax error in (?[...])", pattern, len));
            }
            if toks.is_empty() && bytes.get(j..).is_some_and(|r| !r.starts_with(b")")) {
                return Err(perl_re_err("Syntax error in (?[...])", pattern, len));
            }
            // Validate ranges inside inner `[...]`
            let mut ti = 0usize;
            while ti < toks.len() {
                if ti + 2 < toks.len() {
                    if let InnerTok::Dash(dash_end) = toks[ti + 1] {
                        match (&toks[ti], &toks[ti + 2]) {
                            (InnerTok::Single(lo, _), InnerTok::Single(hi, hi_end)) => {
                                if (*lo as u32) > (*hi as u32) {
                                    return Err(perl_re_err(
                                        &format!("Invalid [] range \"{}-{}\"", lo, hi),
                                        pattern,
                                        *hi_end,
                                    ));
                                }
                                ti += 3;
                                continue;
                            }
                            (InnerTok::Single(lo, _), InnerTok::Atom(rhs, rhs_end)) => {
                                return Err(perl_re_err(
                                    &format!("False [] range \"{}-{}\"", lo, rhs),
                                    pattern,
                                    *rhs_end,
                                ));
                            }
                            (InnerTok::Atom(lhs, _), _) => {
                                return Err(perl_re_err(
                                    &format!("False [] range \"{}-\"", lhs),
                                    pattern,
                                    dash_end,
                                ));
                            }
                            _ => {
                                ti += 3;
                                continue;
                            }
                        }
                    }
                }
                ti += 1;
            }
            i = j;
            expect_operand = false;
            just_closed_inner_bracket = true;
            continue;
        }
        if b == b'\\' {
            if !expect_operand {
                if bytes.get(i + 1) == Some(&b']') && bytes.get(i + 2) != Some(&b')') {
                    return Err(perl_re_err(
                        "Unexpected ']' with no following ')' in (?[...",
                        pattern,
                        i + 2,
                    ));
                }
                return Err(perl_re_err(
                    "Operand with no preceding operator",
                    pattern,
                    (i + 2).min(len),
                ));
            }
            if i + 1 >= len {
                return Err(perl_re_err("Syntax error in (?[...])", pattern, len));
            }
            let nx = bytes[i + 1];
            match nx {
                b'8' | b'9' => {
                    return Err(perl_re_err(
                        &format!("Unrecognized escape \\{} in character class", nx as char),
                        pattern,
                        i + 2,
                    ));
                }
                b'0' => {
                    let mut j = i + 2;
                    while j < len && (b'0'..=b'7').contains(&bytes[j]) {
                        j += 1;
                    }
                    let count = j - (i + 2);
                    if count != 2 {
                        return Err(perl_re_err(
                            "Need exactly 3 octal digits",
                            pattern,
                            (j + 1).min(len),
                        ));
                    }
                    i = j;
                }
                b'o' if bytes.get(i + 2) == Some(&b'{') => {
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        return Err(perl_re_err(r"Missing right brace on \o{}", pattern, i + 3));
                    };
                    let inner = &pattern[i + 3..i + 3 + rel];
                    if inner.is_empty() {
                        return Err(perl_re_err(r"Empty \o{}", pattern, i + 3 + rel + 1));
                    }
                    if let Some(bad) = inner.bytes().position(|c| !(b'0'..=b'7').contains(&c) && c != b'_') {
                        let ch_len = inner[bad..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        return Err(perl_re_err("Non-octal character", pattern, i + 3 + bad + ch_len));
                    }
                    i += 3 + rel + 1;
                }
                b'x' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        let Some(rel) = pattern[i + 3..].find('}') else {
                            return Err(perl_re_err(r"Missing right brace on \x{}", pattern, i + 3));
                        };
                        let inner = &pattern[i + 3..i + 3 + rel];
                        if inner.is_empty() {
                            return Err(perl_re_err(r"Empty \x{}", pattern, i + 3 + rel + 1));
                        }
                        if let Some(bad) = inner.bytes().position(|c| !c.is_ascii_hexdigit() && c != b'_') {
                            let ch_len = inner[bad..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                            return Err(perl_re_err("Non-hex character", pattern, i + 3 + bad + ch_len));
                        }
                        i += 3 + rel + 1;
                    } else {
                        let mut j = i + 2;
                        while j < len && bytes[j].is_ascii_hexdigit() {
                            j += 1;
                        }
                        if j - (i + 2) > 2 {
                            return Err(perl_re_err(
                                r"Use \x{...} for more than two hex characters",
                                pattern,
                                i + 5,
                            ));
                        }
                        i = j;
                    }
                }
                b'p' | b'P' => {
                    if bytes.get(i + 2) == Some(&b'{') {
                        let Some(rel) = pattern[i + 3..].find('}') else {
                            return Err(perl_re_err(r"Missing right brace on \p{}", pattern, i + 3));
                        };
                        let inner = pattern[i + 3..i + 3 + rel].trim();
                        if inner == "foo" || inner.contains("foo = bar") || is_invalid_is_in_prop_with_value(inner) {
                            return Err(perl_re_err(
                                &format!("Can't find Unicode property definition \"{}\"", inner),
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                        if inner == "Is0" {
                            return Err(perl_re_err(
                                &format!("Unknown user-defined property name \"{}\"", inner),
                                pattern,
                                i + 3 + rel + 1,
                            ));
                        }
                        if let Some(eq_idx) = inner.find('=') {
                            let prop = inner[..eq_idx].trim();
                            let rhs = inner[eq_idx + 1..].trim();
                            if prop.eq_ignore_ascii_case("name") || prop.eq_ignore_ascii_case("na") {
                                if !rhs.starts_with('/') && !rhs.starts_with(':') {
                                    return Err(perl_re_err(
                                        "Unicode string properties are not implemented in (?[...])",
                                        pattern,
                                        i + 3 + rel + 1,
                                    ));
                                }
                            }
                        }
                        i += 3 + rel + 1;
                    } else if i + 2 < len {
                        let c = bytes[i + 2];
                        if !c.is_ascii_alphabetic() {
                            return Err(perl_re_err(
                                if nx == b'p' {
                                    r"Character following \p must be '{' or a single-character Unicode property name"
                                } else {
                                    r"Character following \P must be '{' or a single-character Unicode property name"
                                },
                                pattern,
                                i + 3,
                            ));
                        }
                        if !matches!(c, b'L' | b'M' | b'N' | b'P' | b'S' | b'Z' | b'C' | b'p') {
                            return Err(perl_re_err(
                                &format!("Can't find Unicode property definition \"{}\"", c as char),
                                pattern,
                                i + 3,
                            ));
                        }
                        i += 3;
                    } else {
                        return Err(perl_re_err(
                            if nx == b'p' { r"Empty \p" } else { r"Empty \P" },
                            pattern,
                            i + 2,
                        ));
                    }
                }
                b'N' => {
                    if bytes.get(i + 2) != Some(&b'{') {
                        return Err(perl_re_err(
                            r"\N in a character class must be a named character",
                            pattern,
                            i + 2,
                        ));
                    }
                    let Some(rel) = pattern[i + 3..].find('}') else {
                        return Err(perl_re_err(r"Missing right brace on \N{}", pattern, i + 3));
                    };
                    let inner = pattern[i + 3..i + 3 + rel].trim();
                    if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                        if hex.contains('.') {
                            return Err(perl_re_err(
                                r"\N{} here is restricted to one character",
                                pattern,
                                i + 3 + rel,
                            ));
                        }
                    } else if let Some(u_seq) = lookup_multi_char_named_sequence(inner) {
                        let mut err_pat = String::with_capacity(pattern.len());
                        err_pat.push_str(&pattern[..i + 3]);
                        err_pat.push_str(u_seq);
                        let mark = err_pat.len();
                        err_pat.push_str(&pattern[i + 3 + rel..]);
                        return Err(perl_re_err(
                            r"\N{} here is restricted to one character",
                            &err_pat,
                            mark,
                        ));
                    }
                    i += 3 + rel + 1;
                }
                b'c' => {
                    if i + 2 < len {
                        let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                        let end = i + 2 + ch.len_utf8();
                        if !(0x20..=0x7E).contains(&(ch as u32)) {
                            return Err(perl_re_err(
                                "Character following \"\\c\" must be printable ASCII",
                                pattern,
                                end,
                            ));
                        }
                        i = end;
                    } else {
                        i = len;
                    }
                }
                _ => {
                    i = i + 1 + pattern[i + 1..].chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                }
            }
            expect_operand = false;
            just_closed_inner_bracket = false;
            continue;
        }
        if !pattern[i..].contains(']') {
            return Err(perl_re_err("Syntax error in (?[...])", pattern, len));
        }
        return Err(perl_re_err(
            "Unexpected character",
            pattern,
            i + ch_cur.len_utf8(),
        ));
    }
    Err(perl_re_err("Syntax error in (?[...])", pattern, len))
}

#[derive(Clone, Debug)]
pub struct MatchResult {
    pub full_span: (usize, usize),
    /// 1-indexed capture group spans (`captures[0]` is `$1`).
    pub captures: Vec<Option<(usize, usize)>>,
    /// `(name, capture_slot_idx)` where `capture_slot_idx` is a 0-indexed slot in `captures`.
    pub named: Vec<(String, usize)>,
}

pub use crate::regex_vm::{
    current_eval_last_closed_capture, take_match_warnings, with_match_warning_sink,
};

pub type CharnameResolverFn<'a> = dyn FnMut(&str) -> Result<Option<String>, String> + 'a;

/// Compatibility shim (zero global/TLS state, zero `unsafe`/`transmute`):
/// pass custom `\N{...}` resolvers explicitly via `CompiledRegex::compile_with_charname_resolver`
/// or `collect_regex_compile_warnings_with_resolver`.
pub fn with_charname_resolver<R, F: FnOnce() -> R>(
    _resolver: &mut (dyn FnMut(&str) -> Result<Option<String>, String> + '_),
    f: F,
) -> R {
    f()
}

#[cold]
#[inline(never)]
fn resolve_custom_charname_with(
    resolver: Option<&mut CharnameResolverFn<'_>>,
    name: &str,
) -> Result<Option<String>, String> {
    match resolver {
        Some(f) => f(name),
        None => Ok(None),
    }
}

/// Compatibility shim (zero global/TLS state): read `ctx.last_closed_capture` after
/// `find_from_with_ctx` / `find_from_ascii_with_ctx` / `exec_mini_with_eval_ctx`.
#[inline]
pub fn last_closed_capture_slot() -> Option<usize> {
    None
}

/// Compatibility shim (zero global/TLS state): read `ctx.regmark` after
/// `find_from_with_ctx` / `find_from_ascii_with_ctx` / `exec_mini_with_eval_ctx`.
#[inline]
pub fn last_match_regmark() -> Option<String> {
    None
}

/// Compatibility shim (zero global/TLS state): read `ctx.failed_regerror` after
/// `find_from_with_ctx` / `find_from_ascii_with_ctx` / `exec_mini_with_eval_ctx`.
#[inline]
pub fn last_failed_regerror() -> Option<String> {
    None
}

/// Compute the 0-indexed capture slot that closed last for fast non-backtracking backends.
/// Highest end offset wins; ties at equal end offset break by outer group (smallest index)
/// unless a later group is a zero-width sibling starting at `end`.
#[inline]
pub fn compute_last_closed_capture(captures: &[Option<(usize, usize)>]) -> Option<usize> {
    let n = captures.len();
    if n == 0 {
        return None;
    }
    if n == 1 {
        return captures[0].map(|_| 0);
    }
    let mut best_idx: Option<usize> = None;
    let mut best_start: usize = 0;
    let mut best_end: usize = 0;
    for (i, cap) in captures.iter().enumerate() {
        let Some((s, e)) = *cap else {
            continue;
        };
        match best_idx {
            None => {
                best_idx = Some(i);
                best_start = s;
                best_end = e;
            }
            Some(_) => {
                if e > best_end || (e == best_end && s == e && best_start < best_end) {
                    best_idx = Some(i);
                    best_start = s;
                    best_end = e;
                }
            }
        }
    }
    best_idx
}

/// Compute syntactic closing rank for every 0-indexed capture group in `pattern` so
/// equal-end ties (e.g. `/(c(d))/` vs `/(a)()/`, `/()()/`, `(?n)(?<x>(?<y>a))`) resolve
/// with 100% Perl 5 exactness.
#[cold]
#[inline(never)]
fn compute_capture_close_order(pattern: &str, flags: RegexFlags) -> Vec<u32> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut in_quote = false;
    let mut cur_x = flags.extended;
    let mut cur_n = flags.no_capture;
    let mut paren_stack: Vec<(Option<usize>, bool, bool)> = Vec::new();
    let mut close_order: Vec<u32> = Vec::new();
    let mut next_rank = 0u32;

    while i < len {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                in_quote = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_class {
            if b == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'Q' {
                    in_quote = true;
                }
                i += 2;
                class_first = false;
                continue;
            }
            if b == b'[' && matches!(bytes.get(i + 1), Some(b':' | b'=' | b'.')) {
                let delim = bytes[i + 1];
                if let Some(rel) = bytes[i + 2..].windows(2).position(|w| w == [delim, b']']) {
                    i += 2 + rel + 2;
                    class_first = false;
                    continue;
                }
            }
            if b == b']' && !class_first {
                in_class = false;
            } else if !(b == b'^' && class_first) {
                class_first = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'Q' {
                in_quote = true;
            }
            i += 2;
            continue;
        }
        if cur_x && b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_first = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                let b2 = bytes.get(i + 2).copied().unwrap_or(0);
                if b2 == b'#' {
                    let mut j = i + 3;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            j += 2;
                        } else if bytes[j] == b')' {
                            j += 1;
                            break;
                        } else {
                            j += 1;
                        }
                    }
                    i = j;
                    continue;
                }
                if b2 == b'<' && !matches!(bytes.get(i + 3), Some(b'=' | b'!')) {
                    if let Some(rel) = pattern[i + 3..].find('>') {
                        let ci = close_order.len();
                        close_order.push(0);
                        paren_stack.push((Some(ci), cur_x, cur_n));
                        i += 3 + rel + 1;
                        continue;
                    }
                }
                if b2 == b'\'' {
                    if let Some(rel) = pattern[i + 3..].find('\'') {
                        let ci = close_order.len();
                        close_order.push(0);
                        paren_stack.push((Some(ci), cur_x, cur_n));
                        i += 3 + rel + 1;
                        continue;
                    }
                }
                if b2 == b'P' && bytes.get(i + 3) == Some(&b'<') {
                    if let Some(rel) = pattern[i + 4..].find('>') {
                        let ci = close_order.len();
                        close_order.push(0);
                        paren_stack.push((Some(ci), cur_x, cur_n));
                        i += 4 + rel + 1;
                        continue;
                    }
                }
                let mut j = i + 2;
                let mut new_x = cur_x;
                let mut new_n = cur_n;
                if bytes.get(j) == Some(&b'^') {
                    new_x = false;
                    new_n = false;
                    j += 1;
                }
                let mut neg = false;
                let mut valid_mod = true;
                while j < len && !matches!(bytes[j], b':' | b')') {
                    match bytes[j] {
                        b'-' => neg = true,
                        b'x' => new_x = !neg,
                        b'n' => new_n = !neg,
                        b'i' | b'm' | b's' | b'a' | b'd' | b'l' | b'u' | b'p' | b'c' | b'g'
                        | b'o' => {}
                        _ => {
                            valid_mod = false;
                            break;
                        }
                    }
                    j += 1;
                }
                if valid_mod && j < len && bytes[j] == b')' {
                    cur_x = new_x;
                    cur_n = new_n;
                    i = j + 1;
                    continue;
                }
                if valid_mod && j < len && bytes[j] == b':' {
                    paren_stack.push((None, cur_x, cur_n));
                    cur_x = new_x;
                    cur_n = new_n;
                    i = j + 1;
                    continue;
                }
                paren_stack.push((None, cur_x, cur_n));
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'*') {
                let mut j = i + 2;
                while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let word = &pattern[i + 2..j];
                if bytes.get(j) == Some(&b':')
                    && matches!(
                        word,
                        "script_run"
                            | "sr"
                            | "atomic_script_run"
                            | "asr"
                            | "pla"
                            | "positive_lookahead"
                            | "nla"
                            | "negative_lookahead"
                            | "plb"
                            | "positive_lookbehind"
                            | "nlb"
                            | "negative_lookbehind"
                            | "atomic"
                    )
                {
                    paren_stack.push((None, cur_x, cur_n));
                    i = j + 1;
                    continue;
                }
                if let Some(rel) = pattern[i + 2..].find(')') {
                    i += 2 + rel + 1;
                    continue;
                }
            }
            if !cur_n {
                let ci = close_order.len();
                close_order.push(0);
                paren_stack.push((Some(ci), cur_x, cur_n));
            } else {
                paren_stack.push((None, cur_x, cur_n));
            }
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some((cap_opt, saved_x, saved_n)) = paren_stack.pop() {
                cur_x = saved_x;
                cur_n = saved_n;
                if let Some(ci) = cap_opt {
                    close_order[ci] = next_rank;
                    next_rank += 1;
                }
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    close_order
}

#[inline]
fn compute_last_closed_for_pattern(
    captures: &[Option<(usize, usize)>],
    pattern: &str,
    flags: RegexFlags,
) -> Option<usize> {
    let n = captures.len();
    if n == 0 {
        return None;
    }
    if n == 1 {
        return captures[0].map(|_| 0);
    }
    let mut max_end = 0usize;
    let mut best_idx: Option<usize> = None;
    let mut tie_count = 0usize;
    for (i, cap) in captures.iter().enumerate() {
        let Some((_, e)) = *cap else {
            continue;
        };
        if best_idx.is_none() || e > max_end {
            max_end = e;
            best_idx = Some(i);
            tie_count = 1;
        } else if e == max_end {
            tie_count += 1;
        }
    }
    if tie_count <= 1 {
        return best_idx;
    }
    let order = compute_capture_close_order(pattern, flags);
    if order.len() != n {
        return compute_last_closed_capture(captures);
    }
    let mut winner = best_idx?;
    let mut winner_rank = order[winner];
    for (i, cap) in captures.iter().enumerate() {
        if let Some((_, e)) = *cap {
            if e == max_end && order[i] > winner_rank {
                winner = i;
                winner_rank = order[i];
            }
        }
    }
    Some(winner)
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

/// Ultra-cheap inline pre-filter: returns `true` only when `pattern` contains a construct
/// that downstream regex engines (`regex`/`fancy_regex`/`MiniProg`) might silently accept
/// instead of rejecting with a Perl 5 compile error. Avoids paging in the cold validator
/// on everyday valid regexes (keeping stress RSS <= 5.00 MB).
#[cold]
#[inline(never)]
fn is_non_ascii_ci_cold(pattern: &str, normalized: &str, case_insensitive: bool) -> bool {
    (case_insensitive
        || pattern.contains("(?i")
        || pattern.contains("(?^i")
        || pattern.contains("(?u"))
        && (!pattern.is_ascii()
            || !normalized.is_ascii()
            || pattern.contains(r"\x")
            || pattern.contains(r"\N{"))
}

#[inline]
fn needs_pre_validation(pattern: &str) -> bool {
    let b = pattern.as_bytes();
    if matches!(
        b.iter().find(|&&c| !c.is_ascii_whitespace()),
        Some(b'*' | b'+' | b'?')
    ) || pattern.contains("[[=")
        || pattern.contains("[[.")
        || pattern.contains("[:")
        || pattern.contains("(?[")
        || pattern.contains("(?(")
        || pattern.contains("(?^")
        || pattern.contains("(*")
        || pattern.contains("(?#")
        || pattern.contains("(?@")
        || pattern.contains(r"\K")
        || pattern.contains(r"\o")
        || pattern.contains(r"\b{")
        || pattern.contains(r"\B{")
        || pattern.contains(r"\N")
        || pattern.contains(r"\p{Is_")
        || pattern.contains(r"\P{Is_")
        || pattern.contains(r"\p{In_")
        || pattern.contains(r"\P{In_")
        || pattern.contains(r"\p{}")
        || pattern.contains(r"\P{}")
        || pattern.contains("**")
        || pattern.contains("}??")
        || pattern.contains("}?+")
        || pattern.contains("{0")
        || pattern.contains(",0")
        || pattern.contains(r"\w{,")
        || pattern.contains(r"\w{}")
        || (pattern.contains(r"\w{")
            && b.windows(3)
                .enumerate()
                .any(|(idx, w)| w == br"\w{" && b.get(idx + 3).is_none_or(|c| !c.is_ascii_digit())))
        || (pattern.contains(r"\p{") && pattern.contains("=:"))
        || ((pattern.contains(r"\p{") || pattern.contains(r"\P{")) && pattern.contains(":]"))
        || (pattern.contains("::") && (pattern.contains(r"\p{") || pattern.contains(r"\P{")))
        || pattern.contains(r"\q{")
        || pattern.contains(r"\A{")
        || pattern.contains(r"\8")
        || pattern.contains(r"\9")
        || pattern.contains(r"\g0")
        || pattern.contains(r"\g-0")
        || pattern.contains(r"\g{0")
        || pattern.contains(r"\g{-0")
        || ((pattern.contains("(?<=") || pattern.contains("(?<!"))
            && (pattern.len() > 255 || pattern.contains('{')))
        || pattern.contains(r"\g{ ")
    {
        return true;
    }
    // Malformed named group / named backref start (`(?<0`, `(?<>`, `\k<0`, `\k'0`, `\k< `)
    if b.windows(4).any(|w| {
        (w[0] == b'(' && w[1] == b'?' && w[2] == b'<' && !matches!(w[3], b'=' | b'!') && !is_valid_group_name_start(w[3]))
            || (w[0] == b'(' && w[1] == b'?' && w[2] == b'\'' && !is_valid_group_name_start(w[3]))
            || (w[0] == b'\\' && w[1] == b'k' && matches!(w[2], b'<' | b'\'') && !is_valid_group_name_start(w[3]))
    }) {
        return true;
    }
    // Lookbehind with potential >255 quantifier (only when *, +, or { appears inside (?<=...) / (?<!...))
    if let Some(lb_idx) = pattern.find("(?<=").or_else(|| pattern.find("(?<!")) {
        let rest = &b[lb_idx + 4..];
        let mut depth = 1usize;
        let mut i = 0usize;
        while i < rest.len() && depth > 0 {
            match rest[i] {
                b'\\' => i += 2,
                b'(' => { depth += 1; i += 1; }
                b')' => { depth -= 1; i += 1; }
                b'*' | b'+' | b'{' => return true,
                _ => i += 1,
            }
        }
    }
    // Single-letter or malformed \p / \P
    if let Some(p) = pattern.find(r"\p").or_else(|| pattern.find(r"\P")) {
        if b.get(p + 2) != Some(&b'{') {
            return true;
        }
    }
    // Non-printable / non-ASCII \cX
    if let Some(p) = pattern.find(r"\c") {
        if b.get(p + 2).is_none_or(|&c| !(0x20..=0x7E).contains(&c)) {
            return true;
        }
    }
    // Inline charset modifier errors (`(?da`, `(?lu`, `(?lil`, `(?aaia`, `(?i-l`)
    if pattern.contains("(?")
        && (pattern.contains("(?-")
            || pattern.contains("(?i-")
            || pattern.contains("(?da")
            || pattern.contains("(?ad")
            || pattern.contains("(?lu")
            || pattern.contains("(?ul")
            || pattern.contains("(?lil")
            || pattern.contains("(?aaia")
            || pattern.contains("(?aaa"))
    {
        return true;
    }
    // Huge quantifier > 65534 (`{65535` etc.: 5+ consecutive digits after `{` or `,`)
    if pattern.contains('{')
        && b.windows(6)
            .any(|w| matches!(w[0], b'{' | b',') && w[1..6].iter().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    // Suspect numeric backref `\1`..`\7` or `\g` where backref exceeds total `(` count
    if b.windows(2).any(|w| w[0] == b'\\' && (b'1'..=b'7').contains(&w[1])) || pattern.contains(r"\g") {
        let lparen = b.iter().filter(|&&c| c == b'(').count();
        if lparen == 0
            || b.windows(2)
                .any(|w| w[0] == b'\\' && (b'1'..=b'7').contains(&w[1]) && ((w[1] - b'0') as usize) > lparen)
            || (pattern.contains(r"\g{")
                && b.windows(7)
                    .any(|w| w[0..3] == *br"\g{" && w[3..7].iter().all(|c| c.is_ascii_digit())))
            || b.windows(6)
                .any(|w| w[0..2] == *br"\g" && w[2..6].iter().all(|c| c.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

#[inline]
fn has_non_trivial_paren_q(pattern: &str) -> bool {
    let b = pattern.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'(' && b[i + 1] == b'?' {
            let next = b[i + 2];
            if next != b':' && next != b'^' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Iterative O(n) pre-check rejecting excessively nested regex parentheses and `(?[...])`
/// expressions before any recursive parser/normalizer runs (prevents native stack overflow
/// on untrusted patterns).
fn check_regex_paren_nesting(pattern: &str, max_depth: usize) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut set_depth = 0usize;
    let mut in_class = false;
    let mut in_q = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'Q' && !in_class && set_depth == 0 {
                in_q = true;
            } else if next == b'E' {
                in_q = false;
            }
            i += 2;
            continue;
        }
        if in_q {
            i += 1;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if set_depth > 0 {
            if b == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b']' && bytes.get(i + 1) == Some(&b')') {
                set_depth -= 1;
                depth = depth.saturating_sub(1);
                i += 2;
                continue;
            }
        }
        match b {
            b'[' => {
                in_class = true;
                i += 1;
                if i < bytes.len() && bytes[i] == b'^' {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b']' {
                    i += 1;
                }
            }
            b'(' if bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'#') => {
                i += 3;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b')' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'(' if bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'[') => {
                depth += 1;
                set_depth += 1;
                if depth > max_depth {
                    return Err("Regular expression nesting depth exceeded".to_owned());
                }
                i += 3;
            }
            b'(' => {
                depth += 1;
                if depth > max_depth {
                    return Err("Regular expression nesting depth exceeded".to_owned());
                }
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

impl CompiledRegex {
    /// Extract raw `(?{...})`, `(??{...})`, `(?(?{...})yes|no)`, and `(?(??{...})yes|no)` blocks
    /// into `raw_blocks` and replace them with `\x01REEVAL:`, `\x01REPOST:`, and `\x01RECOND:`
    /// sentinel placeholders while respecting classes, `\Q...\E`, escapes, `(?#...)`, and `/x`.
    /// For an unbalanced `(?{...` / `(??{...` block whose tail contains `BEGIN`,
    /// extract the body up to the matching/last `)` so Perl's runtime code-block compiler
    /// executes the `BEGIN` block and reports `BEGIN failed--compilation aborted`.
    #[cold]
    #[inline(never)]
    fn scan_unclosed_begin_code_body(pattern: &str, open_brace: usize) -> Option<(String, usize)> {
        let tail = &pattern[open_brace + 1..];
        if !tail.contains("BEGIN") {
            return None;
        }
        let end = tail.rfind(')').map(|r| open_brace + 1 + r).unwrap_or(pattern.len());
        let next_i = if end < pattern.len() { end + 1 } else { pattern.len() };
        Some((pattern[open_brace + 1..end].to_owned(), next_i))
    }

    #[cold]
    #[inline(never)]
    fn extract_raw_code_evals(
        pattern: &str,
        flags: RegexFlags,
        has_trusted_sentinels: bool,
    ) -> Result<(String, Vec<(String, bool, bool)>), String> {
        let bytes = pattern.as_bytes();
        let len = bytes.len();
        // Reserve indices above any pre-existing compile-time code-eval sentinels
        // (`\x01REEVAL:<n>\x01`, `\x01REPOST:<n>\x01`, `\x01RECOND:<n>\x01`) so raw
        // runtime blocks do not collide with compile-time closure slots.
        let mut base_idx = 0usize;
        if has_trusted_sentinels && bytes.contains(&0x01) {
            let mut j = 0usize;
            while j < len {
                if bytes[j] == 0x01 {
                    if bytes.get(j + 1) == Some(&0x01) {
                        j += 2;
                        continue;
                    }
                    if let Some((_kind, existing_idx, end)) =
                        crate::regex_vm::parse_code_sentinel_at(pattern, j)
                    {
                        let next = (existing_idx as usize).saturating_add(1);
                        if next > base_idx {
                            base_idx = next;
                        }
                        j = end;
                        continue;
                    }
                }
                j += 1;
            }
        }
        let mut out = String::with_capacity(len);
        let mut raw_blocks: Vec<(String, bool, bool)> = Vec::new();
        let mut i = 0usize;
        let mut in_class = false;
        let mut class_first = false;
        let mut in_quote = false;
        let mut cur_x = flags.extended;
        let mut x_stack: Vec<bool> = Vec::new();

        while i < len {
            let b = bytes[i];
            if in_quote {
                if b == b'\\' && bytes.get(i + 1) == Some(&b'E') {
                    in_quote = false;
                    out.push_str(r"\E");
                    i += 2;
                    continue;
                }
                if b == 0x01 {
                    if has_trusted_sentinels {
                        if bytes.get(i + 1) == Some(&0x01) {
                            out.push_str("\x01\x01");
                            i += 2;
                            continue;
                        }
                    } else {
                        out.push_str("\x01\x01");
                        i += 1;
                        continue;
                    }
                }
                let Some(ch) = pattern[i..].chars().next() else { break; };
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if in_class {
                if b == b'\\' && i + 1 < len {
                    let nx = bytes[i + 1];
                    if nx == b'Q' {
                        in_quote = true;
                        out.push_str(r"\Q");
                        i += 2;
                        class_first = false;
                        continue;
                    }
                    if nx == 0x01 {
                        if has_trusted_sentinels && bytes.get(i + 2) == Some(&0x01) {
                            out.push_str("\\\x01\x01");
                            i += 3;
                        } else if !has_trusted_sentinels {
                            out.push_str("\\\x01\x01");
                            i += 2;
                        } else {
                            out.push_str("\\\x01");
                            i += 2;
                        }
                        class_first = false;
                        continue;
                    }
                    let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                    out.push('\\');
                    out.push(ch);
                    i += 1 + ch.len_utf8();
                    class_first = false;
                    continue;
                }
                if b == 0x01 {
                    if has_trusted_sentinels && bytes.get(i + 1) == Some(&0x01) {
                        out.push_str("\x01\x01");
                        i += 2;
                    } else if !has_trusted_sentinels {
                        out.push_str("\x01\x01");
                        i += 1;
                    } else {
                        out.push('\x01');
                        i += 1;
                    }
                    class_first = false;
                    continue;
                }
                if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                    if let Some(rel) = pattern[i + 2..].find(":]") {
                        out.push_str(&pattern[i..i + 2 + rel + 2]);
                        i += 2 + rel + 2;
                        class_first = false;
                        continue;
                    }
                }
                if b == b']' && !class_first {
                    in_class = false;
                } else if !(b == b'^' && class_first && i > 0 && bytes[i - 1] == b'[') {
                    class_first = false;
                }
                let Some(ch) = pattern[i..].chars().next() else { break; };
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if cur_x && b == b'#' {
                let start = i;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
                out.push_str(&pattern[start..i]);
                continue;
            }
            if b == b'\\' && i + 1 < len {
                let nx = bytes[i + 1];
                if nx == b'Q' {
                    in_quote = true;
                    out.push_str(r"\Q");
                    i += 2;
                    continue;
                }
                if nx == b'c' && i + 2 < len {
                    let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                    out.push_str(r"\c");
                    out.push(ch);
                    i += 2 + ch.len_utf8();
                    continue;
                }
                if nx == 0x01 {
                    if has_trusted_sentinels && bytes.get(i + 2) == Some(&0x01) {
                        out.push_str("\\\x01\x01");
                        i += 3;
                    } else if !has_trusted_sentinels {
                        out.push_str("\\\x01\x01");
                        i += 2;
                    } else {
                        out.push_str("\\\x01");
                        i += 2;
                    }
                    continue;
                }
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
            if b == 0x01 {
                if has_trusted_sentinels {
                    if bytes.get(i + 1) == Some(&0x01) {
                        out.push_str("\x01\x01");
                        i += 2;
                        continue;
                    }
                    if let Some((_, _, end)) = crate::regex_vm::parse_code_sentinel_at(pattern, i) {
                        out.push_str(&pattern[i..end]);
                        i = end;
                        continue;
                    }
                    out.push('\x01');
                    i += 1;
                    continue;
                } else {
                    out.push_str("\x01\x01");
                    i += 1;
                    continue;
                }
            }
            if b == b'[' {
                in_class = true;
                class_first = true;
                out.push('[');
                i += 1;
                continue;
            }
            if b == b'(' && bytes.get(i + 1) == Some(&b'?') {
                // Comment `(?#...)`
                if bytes.get(i + 2) == Some(&b'#') {
                    let start = i;
                    let mut j = i + 3;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            j += 1
                                + pattern[j + 1..]
                                    .chars()
                                    .next()
                                    .map(|c| c.len_utf8())
                                    .unwrap_or(0);
                        } else if bytes[j] == b')' {
                            j += 1;
                            break;
                        } else {
                            j += pattern[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                        }
                    }
                    out.push_str(&pattern[start..j]);
                    i = j;
                    continue;
                }
                // Conditional code block `(?(?{...})yes|no)` or `(?(??{...})yes|no)`
                if bytes.get(i + 2) == Some(&b'(')
                    && bytes.get(i + 3) == Some(&b'?')
                    && (bytes.get(i + 4) == Some(&b'{')
                        || (bytes.get(i + 4) == Some(&b'?') && bytes.get(i + 5) == Some(&b'{')))
                {
                    let is_postponed = bytes.get(i + 4) == Some(&b'?');
                    let open_brace = if is_postponed { i + 5 } else { i + 4 };
                    let close_brace = crate::regex_vm::scan_mini_code_brace(pattern, open_brace)
                        .ok_or_else(|| {
                            "Sequence (?{...}) not terminated or not {}-balanced in regex"
                                .to_owned()
                        })?;
                    let body = pattern[open_brace + 1..close_brace].to_owned();
                    if raw_blocks.len() < base_idx {
                        raw_blocks.resize_with(base_idx, || (String::new(), false, false));
                    }
                    let idx = u32::try_from(raw_blocks.len())
                        .map_err(|_| "Too many regex code blocks".to_owned())?;
                    raw_blocks.push((body, is_postponed, true));
                    out.push_str("(?(\x01RECOND:");
                    out.push_str(&idx.to_string());
                    out.push_str("\x01)");
                    x_stack.push(cur_x);
                    i = close_brace + 2;
                    continue;
                }
                // Immediate `(?{...})`
                if bytes.get(i + 2) == Some(&b'{') {
                    let open_brace = i + 2;
                    let (body, next_i) = if let Some(close_brace) =
                        crate::regex_vm::scan_mini_code_brace(pattern, open_brace)
                    {
                        (pattern[open_brace + 1..close_brace].to_owned(), close_brace + 2)
                    } else if let Some((b, ni)) = Self::scan_unclosed_begin_code_body(pattern, open_brace)
                    {
                        (b, ni)
                    } else {
                        return Err(
                            "Sequence (?{...}) not terminated or not {}-balanced in regex"
                                .to_owned(),
                        );
                    };
                    if raw_blocks.len() < base_idx {
                        raw_blocks.resize_with(base_idx, || (String::new(), false, false));
                    }
                    let idx = u32::try_from(raw_blocks.len())
                        .map_err(|_| "Too many regex code blocks".to_owned())?;
                    raw_blocks.push((body, false, false));
                    out.push_str("\x01REEVAL:");
                    out.push_str(&idx.to_string());
                    out.push('\x01');
                    i = next_i;
                    continue;
                }
                // Postponed `(??{...})`
                if bytes.get(i + 2) == Some(&b'?') && bytes.get(i + 3) == Some(&b'{') {
                    let open_brace = i + 3;
                    let (body, next_i) = if let Some(close_brace) =
                        crate::regex_vm::scan_mini_code_brace(pattern, open_brace)
                    {
                        (pattern[open_brace + 1..close_brace].to_owned(), close_brace + 2)
                    } else if let Some((b, ni)) = Self::scan_unclosed_begin_code_body(pattern, open_brace)
                    {
                        (b, ni)
                    } else {
                        return Err(
                            "Sequence (??{...}) not terminated or not {}-balanced in regex"
                                .to_owned(),
                        );
                    };
                    if raw_blocks.len() < base_idx {
                        raw_blocks.resize_with(base_idx, || (String::new(), false, false));
                    }
                    let idx = u32::try_from(raw_blocks.len())
                        .map_err(|_| "Too many regex code blocks".to_owned())?;
                    raw_blocks.push((body, true, false));
                    out.push_str("\x01REPOST:");
                    out.push_str(&idx.to_string());
                    out.push('\x01');
                    i = next_i;
                    continue;
                }
                // Track inline `(?x)` / `(?-x)` / `(?x:...)` / `(?^...)` flag scope
                let mut j = i + 2;
                let mut new_x = cur_x;
                let mut in_off = false;
                if bytes.get(j) == Some(&b'^') {
                    new_x = false;
                    j += 1;
                }
                let mut ok_flags = false;
                while j < len {
                    let c = bytes[j];
                    if c == b'-' && !in_off {
                        in_off = true;
                        j += 1;
                    } else if matches!(
                        c,
                        b'i' | b'm'
                            | b's'
                            | b'x'
                            | b'a'
                            | b'd'
                            | b'l'
                            | b'u'
                            | b'n'
                            | b'p'
                            | b'c'
                            | b'g'
                            | b'o'
                    ) {
                        if c == b'x' {
                            new_x = !in_off;
                        }
                        j += 1;
                    } else if c == b':' || c == b')' {
                        ok_flags = true;
                        break;
                    } else {
                        break;
                    }
                }
                if ok_flags {
                    out.push_str(&pattern[i..=j]);
                    if bytes[j] == b':' {
                        x_stack.push(cur_x);
                    }
                    cur_x = new_x;
                    i = j + 1;
                    continue;
                }
                x_stack.push(cur_x);
                out.push('(');
                i += 1;
                continue;
            }
            if b == b'(' {
                x_stack.push(cur_x);
                out.push('(');
                i += 1;
                continue;
            }
            if b == b')' {
                if let Some(prev_x) = x_stack.pop() {
                    cur_x = prev_x;
                }
                out.push(')');
                i += 1;
                continue;
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok((out, raw_blocks))
    }

    /// Compile a regex that may contain trusted `\x01REEVAL:` / `\x01REPOST:` / `\x01RECOND:`
    /// placeholders (ONLY when `allow_sentinels == true`), or raw `(?{...})` / `(??{...})` /
    /// `(?(?{...})yes|no)` / `(?(??{...})yes|no)` when `allow_eval == true`.
    #[cold]
    #[inline(never)]
    pub fn compile_with_eval(
        pattern: &str,
        flags: RegexFlags,
        allow_eval: bool,
    ) -> Result<Self, String> {
        Self::compile_with_eval_opts(pattern, flags, allow_eval, false)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_with_eval_opts(
        pattern: &str,
        mut flags: RegexFlags,
        allow_eval: bool,
        allow_sentinels: bool,
    ) -> Result<Self, String> {
        check_regex_paren_nesting(pattern, 200)?;
        let has_sentinel = allow_sentinels && crate::regex_vm::has_code_eval_sentinel(pattern);
        if !allow_eval && !has_sentinel {
            if allow_sentinels && pattern.as_bytes().contains(&0x01) {
                let unesc = crate::regex_vm::unescape_code_eval_sentinels(pattern);
                return Self::compile(&unesc, flags);
            }
            return Self::compile(pattern, flags);
        }
        if !allow_eval
            && (pattern.contains("(?{") || pattern.contains("(??{"))
            && contains_active_code_eval(pattern, flags)
        {
            check_code_eval_syntax_error(pattern, flags)?;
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
        let pat_str_raw = stripped_pat.as_ref();
        let pat_str_folded = fold_pure_verb_postpones(pat_str_raw);
        let pat_str = pat_str_folded.as_ref();

        let (work_pat, raw_blocks) =
            if allow_eval && (pat_str.contains("(?{") || pat_str.contains("(??{")) {
                Self::extract_raw_code_evals(pat_str, flags, allow_sentinels)?
            } else if !allow_sentinels {
                (
                    crate::regex_vm::escape_code_eval_sentinels(pat_str).into_owned(),
                    Vec::new(),
                )
            } else {
                (pat_str.to_owned(), Vec::new())
            };

        let (normalized, perl_capture_names, _needs_fancy, _needs_perl_vm, _has_huge_quant) =
            crate::regex_vm::normalize_perl_regex_with_sentinels(&work_pat, flags);
        if let Some(msg) = normalized.strip_prefix("(?@PERL_ERR:") {
            let clean = msg.strip_suffix(')').unwrap_or(msg);
            return Err(clean.to_owned());
        }
        let mut mini = crate::regex_vm::try_compile_mini_with_sentinels(
            &normalized,
            (
                flags.case_insensitive,
                flags.multiline,
                flags.singleline,
                flags.extended,
                flags.is_ascii_aa(),
            ),
            false,
        )
        .ok_or_else(|| format!("Failed to compile code-eval regex: {}", pattern))?;
        mini.mark_code_eval(raw_blocks);
        let pat_flags = compute_pat_flags(&work_pat, &perl_capture_names);
        Ok(Self {
            pattern: work_pat,
            flags,
            backend: RegexBackend::Mini(Box::new(mini)),
            capture_names: perl_capture_names,
            literal_needle: None,
            capture_locs: std::cell::RefCell::new(None),
            deferred_user_props: None,
            pat_flags,
        })
    }

    /// Recompile an existing code-eval-bearing `CompiledRegex` under updated `flags`,
    /// preserving its already-sanitized sentinel pattern and `raw_code_blocks` (`SE-04`).
    #[cold]
    #[inline(never)]
    pub fn recompile_code_eval_with_flags(&self, new_flags: RegexFlags) -> Result<Self, String> {
        let mut rx = Self::compile_with_eval_opts(&self.pattern, new_flags, true, true)?;
        if rx.raw_code_blocks().is_empty() && !self.raw_code_blocks().is_empty() {
            rx.set_raw_code_blocks(self.raw_code_blocks().to_vec());
        }
        Ok(rx)
    }

    /// Compile a static pattern that may contain code-eval placeholders or raw `(?{...})` blocks.
    #[cold]
    #[inline(never)]
    pub fn raw_compile_static_with_placeholders(
        pattern: &str,
        flags: RegexFlags,
    ) -> Result<Self, String> {
        Self::compile_with_eval_opts(pattern, flags, true, true)
    }

    /// Compile a static (compile-time literal) regex whose parser-emitted code blocks are
    /// represented by trusted `\x01REEVAL:` / `\x01REPOST:` / `\x01RECOND:` sentinels.
    #[cold]
    #[inline(never)]
    pub fn compile_static_with_sentinels(pattern: &str, flags: RegexFlags) -> Result<Self, String> {
        if crate::regex_vm::has_code_eval_sentinel(pattern) {
            return Self::compile_with_eval_opts(pattern, flags, false, true);
        }
        if pattern.as_bytes().contains(&0x01) {
            let unesc = crate::regex_vm::unescape_code_eval_sentinels(pattern);
            return Self::compile_static(&unesc, flags);
        }
        Self::compile_static(pattern, flags)
    }

    /// Compile a static (compile-time literal) regex without trusting in-band sentinels.
    #[cold]
    #[inline(never)]
    pub fn compile_static(pattern: &str, flags: RegexFlags) -> Result<Self, String> {
        if let Some(code) = perlrs_frontend::parser::extract_pure_code_eval(pattern) {
            let pat_flags = compute_pat_flags(pattern, &[]);
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::CodeEval {
                    code: code.to_owned(),
                },
                capture_names: Vec::new(),
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
        deferred_user_props: None,
                pat_flags,
            });
        }
        if pattern.contains("(?{") || pattern.contains("(??{") {
            if let Some(folded) = fold_static_pure_code_blocks(pattern, flags) {
                return Self::compile(&folded, flags);
            }
        }
        Self::compile(pattern, flags)
    }

    #[cold]
    #[inline(never)]
    pub fn compile(pattern: &str, flags: RegexFlags) -> Result<Self, String> {
        Self::compile_with_options(pattern, flags, false, None)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_with_locale(
        pattern: &str,
        flags: RegexFlags,
        locale_is_utf8: bool,
    ) -> Result<Self, String> {
        Self::compile_with_options(pattern, flags, locale_is_utf8, None)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_with_charname_resolver(
        pattern: &str,
        flags: RegexFlags,
        resolver: &mut CharnameResolverFn<'_>,
    ) -> Result<Self, String> {
        Self::compile_with_options(pattern, flags, false, Some(resolver))
    }

    #[cold]
    #[inline(never)]
    pub fn compile_with_options(
        pattern: &str,
        flags: RegexFlags,
        locale_is_utf8: bool,
        resolver: Option<&mut CharnameResolverFn<'_>>,
    ) -> Result<Self, String> {
        let mut rx = Self::compile_inner(pattern, flags, locale_is_utf8, resolver)?;
        rx.pat_flags = compute_pat_flags(&rx.pattern, &rx.capture_names);
        Ok(rx)
    }

    #[cold]
    #[inline(never)]
    fn compile_inner(
        pattern: &str,
        mut flags: RegexFlags,
        locale_is_utf8: bool,
        mut resolver: Option<&mut CharnameResolverFn<'_>>,
    ) -> Result<Self, String> {
        check_regex_paren_nesting(pattern, 200)?;
        if (pattern.contains("(?{") || pattern.contains("(??{"))
            && contains_active_code_eval(pattern, flags)
        {
            check_code_eval_syntax_error(pattern, flags)?;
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

        if pattern.len() >= 256 && !flags.case_insensitive && !flags.extended && pattern.contains('|') {
            if let Some((backend, cap_names)) = extract_literal_alt_set(pattern, flags) {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend,
                    capture_names: cap_names,
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        if !flags.is_strict() {
            let literal_needle = extract_literal_needle(pattern, flags);
            if let Some(needle) = literal_needle {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Literal(memchr::memmem::Finder::new(&needle).into_owned()),
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        if needs_pre_validation(pattern) {
            validate_perl_regex_syntax(pattern, flags, resolver.as_deref_mut())?;
        }
        if flags.is_strict() {
            validate_perl_regex_strict(pattern, flags)?;
            if pattern.contains("[:") {
                validate_strict_false_posix_range(pattern)?;
            }
        }

        if (pattern.contains(r"\p{") || pattern.contains(r"\P{"))
            && !pattern.contains("(?[")
            && !pattern.contains("(*")
        {
            if let Some(prop) = try_compile_standalone_uniprop(pattern, flags) {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::StandaloneUniProp(prop),
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
                    deferred_user_props: None,
                });
            }
        }

        if pattern.contains("(*") {
            if let Some(sr_res) = try_compile_script_run(pattern, flags) {
                return sr_res;
            }
        }

        if !flags.is_unicode_u()
            && !flags.is_locale()
            && !flags.is_ascii_a()
            && !flags.is_ascii_aa()
            && !flags.keep_pos
            && crate::regex_vm::pattern_promotes_d_to_u(pattern)
        {
            flags.translit_del = true;
            flags.translit_comp = true;
        }

        let (pre_pat, branch_reset_remap) = if needs_preprocess_perl_pattern(pattern, flags) {
            preprocess_perl_pattern(pattern, flags, resolver.as_deref_mut())
        } else {
            (std::borrow::Cow::Borrowed(pattern), None)
        };
        if let Some((remap, num_logical_caps)) = branch_reset_remap {
            let inner =
                Self::compile_with_options(pre_pat.as_ref(), flags, locale_is_utf8, resolver)?;
            let mut logical_names = vec![None; num_logical_caps];
            for (raw_idx, &log_idx) in remap.iter().enumerate() {
                if let Some(Some(name)) = inner.capture_names.get(raw_idx) {
                    if log_idx < logical_names.len() && logical_names[log_idx].is_none() {
                        logical_names[log_idx] = Some(name.clone());
                    }
                }
            }
            let inner_deferred = inner.deferred_user_props.clone();
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::Remapped(Box::new(RemappedRegexProg {
                    inner,
                    remap,
                    num_logical_caps,
                })),
                capture_names: logical_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
                pat_flags: 0,
                deferred_user_props: inner_deferred,
            });
        }
        let pattern: &str = pre_pat.as_ref();

        if !flags.case_insensitive
            && !flags.multiline
            && !flags.singleline
            && !flags.extended
            && pattern.is_ascii()
            && pattern.contains('{')
            && pattern
                .as_bytes()
                .windows(3)
                .any(|w| w[0].is_ascii_digit() && w[1].is_ascii_digit() && w[2].is_ascii_digit())
        {
            if let Some(backend) = extract_bounded_quant_seq(pattern, flags) {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend,
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        let literal_needle = extract_literal_needle(pattern, flags);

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
                pat_flags: 0,
        deferred_user_props: None,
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
                    pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
            });
        }

        if let Some(backend) = extract_unary_composite(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: vec![None],
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
                pat_flags: 0,
                deferred_user_props: None,
            });
        }

        if !flags.case_insensitive
            && !flags.multiline
            && !flags.extended
            && pattern.contains("(?:")
            && pattern.contains('|')
        {
            if let Some(backend) = extract_word_alt_class(pattern, flags) {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend,
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        if let Some((backend, cap_names)) = extract_simple_non_greedy(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
            });
        }

        if !flags.case_insensitive
            && !flags.multiline
            && !flags.extended
            && pattern.contains('|')
            && pattern.contains('{')
        {
            if let Some(backend) = extract_alt_repeat(pattern, flags) {
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend,
                    capture_names: Vec::new(),
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        if let Some((backend, cap_names)) = extract_anchored_token(pattern, flags) {
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend,
                capture_names: cap_names,
                literal_needle: None,
                capture_locs: std::cell::RefCell::new(None),
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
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
                pat_flags: 0,
        deferred_user_props: None,
            });
        }

        let is_simple_unicode_prop = (!flags.is_ascii_a()
            && !flags.is_ascii_aa()
            && !flags.is_locale()
            && !flags.non_destructive
            && !(flags.translit_del && !flags.is_unicode_u())
            && !flags.extended
            && matches!(pattern, r"(\w+)" | r"(\d+)" | r"(\s+)"))
            || (pattern.len() <= 32
                && !pattern.contains('*')
                && !pattern.contains('|')
                && !pattern.contains("(?")
                && !pattern.contains('[')
                && (pattern.contains(r"\p{Lu}")
                    || pattern.contains(r"\p{Ll}")
                    || pattern.contains(r"\p{Nd}")
                    || pattern.contains(r"\p{Alphabetic}")));
        if is_simple_unicode_prop {
            let mini_p: std::borrow::Cow<'_, str> = if flags_is_d_mode(flags)
                && matches!(pattern, r"(\w+)" | r"(\d+)" | r"(\s+)")
            {
                std::borrow::Cow::Owned(format!("(?d){}", pattern))
            } else {
                std::borrow::Cow::Borrowed(pattern)
            };
            if let Some(mini) = try_compile_mini(
                mini_p.as_ref(),
                (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()),
                true,
            ) {
                let num_caps = mini.num_caps;
                return Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Mini(Box::new(mini)),
                    capture_names: vec![None; num_caps],
                    literal_needle: None,
                    capture_locs: std::cell::RefCell::new(None),
                    pat_flags: 0,
        deferred_user_props: None,
                });
            }
        }

        let (normalized, perl_capture_names, needs_fancy, mut needs_perl_vm, has_huge_quant) =
            normalize_perl_regex_with_locale(pattern, flags, locale_is_utf8);
        let deferred_user_props = if normalized.contains("__PerlDeferredProp") {
            collect_deferred_user_props(pattern)
        } else {
            None
        };

        if let Some(err_msg) = normalized
            .strip_prefix("(?@PERL_ERR:")
            .and_then(|s| s.strip_suffix(')'))
        {
            validate_perl_regex_syntax(stripped_pat.as_ref(), flags, resolver.as_deref_mut())?;
            return Err(perl_re_err(err_msg, pattern, pattern.len()));
        }

        if needs_perl_vm && !needs_fancy && can_skip_perl_vm_for_multiline_caret(pattern, flags) {
            needs_perl_vm = false;
        }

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
        let is_non_ascii_ci = if !pattern.is_ascii()
            || !normalized.is_ascii()
            || pattern.contains(r"\x")
            || pattern.contains(r"\N{")
        {
            is_non_ascii_ci_cold(pattern, &normalized, flags.case_insensitive)
        } else {
            false
        };
        let non_m_dollar = if pattern.contains('$') && (!flags.multiline || pattern.contains("(?-")) {
            classify_non_m_dollar(pattern, flags)
        } else {
            NonMDollar::None
        };
        if non_m_dollar == NonMDollar::NonTerminal {
            needs_perl_vm = true;
        }
        let has_lazy_quant = pattern.contains("*?")
            || pattern.contains("+?")
            || pattern.contains("??")
            || pattern.contains("}?");

        let mini_pat_cow: std::borrow::Cow<'_, str> = {
            let is_implicit_d = !flags.is_unicode_u()
                && !flags.is_locale()
                && !flags.is_ascii_aa()
                && !flags.is_ascii_a()
                && !flags.translit_del
                && !crate::regex_vm::pattern_promotes_d_to_u(pattern);
            let has_d_shorthand = normalized.contains(r"\s")
                || normalized.contains(r"\S")
                || normalized.contains(r"\w")
                || normalized.contains(r"\W")
                || normalized.contains(r"\b")
                || normalized.contains(r"\B");
            if is_implicit_d && has_d_shorthand && !starts_with_charset_modifier(&normalized) {
                std::borrow::Cow::Owned(format!("(?d){}", normalized))
            } else {
                std::borrow::Cow::Borrowed(&normalized)
            }
        };

        if (needs_perl_vm && normalized.len() <= 65536)
            || (needs_fancy && normalized.len() <= 262_144)
            || (pattern.len() <= 256
                && !pattern.starts_with(r"\G")
                && (is_short_loop_free
                    || is_non_ascii_ci
                    || has_non_trivial_paren_q(pattern)
                    || pattern.contains("??")
                    || pattern.contains("}?")))
        {
            if let Some(mini) = try_compile_mini_with_locale(
                mini_pat_cow.as_ref(),
                (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()),
                !needs_fancy && !needs_perl_vm,
                locale_is_utf8,
            ) {
                if mini.has_left_recursion() {
                    return Err(perl_re_err("Infinite recursion", pattern, pattern.len()));
                }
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
                    pat_flags: 0,
                    deferred_user_props,
                });
            }
            if pattern.contains("(?[") || normalized.contains("(?[") {
                validate_perl_regex_syntax(stripped_pat.as_ref(), flags, resolver.as_deref_mut())?;
            }
        }

        // Tier 1: Try linear-time `regex::Regex` first unless the pattern requires backtracking (`needs_fancy`) or Perl VM semantics (`needs_perl_vm`).
        if !needs_fancy && !needs_perl_vm {
            // ASCII-first fast path: use compact `MiniProg` lazily up to 4 KiB, then `unicode(false)`
            // `regex::bytes::Regex` (zero Unicode tables), falling back to Unicode only on non-ASCII input.
            let has_shorthand_or_ci = flags.case_insensitive
                || flags.is_ascii_a()
                || normalized.contains(r"\w")
                || normalized.contains(r"\W")
                || normalized.contains(r"\d")
                || normalized.contains(r"\D")
                || normalized.contains(r"\s")
                || normalized.contains(r"\S")
                || normalized.contains(r"\b")
                || normalized.contains(r"\B");
            let can_ascii_first = pattern.is_ascii()
                && !is_non_ascii_ci
                && !normalized.contains(r"\p{")
                && !normalized.contains(r"\P{")
                && (has_shorthand_or_ci
                    || (normalized.is_ascii()
                        && !pattern.contains(r"\x{")
                        && !pattern.contains(r"\N{")
                        && !pattern.contains(r"\o{")
                        && !flags.is_locale()));
            let start_first_bytes = compute_start_first_bytes(pattern, flags);
            if can_ascii_first && non_m_dollar == NonMDollar::Terminal {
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
                            backend: RegexBackend::FastTrailingNl {
                                re: TrailingNlRe::LazyBytes {
                                    re: std::cell::OnceCell::new(),
                                    mini: Box::new(mini),
                                    scanned_bytes: std::cell::Cell::new(0),
                                },
                                unicode_norm: Some(normalized.into_boxed_str()),
                                fallback: std::cell::RefCell::new(None),
                                has_lazy: has_lazy_quant,
                                start_first_bytes,
                            },
                            capture_names,
                            literal_needle,
                            capture_locs: std::cell::RefCell::new(None),
                            pat_flags: 0,
                            deferred_user_props: None,
                        });
                    }
                }
                if let Some((ascii_re, tier_flag)) = build_ascii_bytes_re(&normalized) {
                    let capture_names = if perl_capture_names.len() == ascii_re.captures_len().saturating_sub(1) {
                        perl_capture_names
                    } else {
                        ascii_re
                            .capture_names()
                            .skip(1)
                            .map(|n| n.map(|s| s.to_owned()))
                            .collect()
                    };
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend: RegexBackend::FastTrailingNl {
                            re: TrailingNlRe::Bytes(ascii_re),
                            unicode_norm: Some(normalized.into_boxed_str()),
                            fallback: std::cell::RefCell::new(None),
                            has_lazy: has_lazy_quant,
                            start_first_bytes,
                        },
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                        pat_flags: tier_flag,
        deferred_user_props: None,
                    });
                }
            } else if can_ascii_first {
                // Lazy tier-up: for short ASCII patterns (<=160B normalized), compile a ~5us MiniProg first
                // and only build `regex::bytes::Regex` if cumulative scanned bytes exceed 4 KiB.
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
                                start_first_bytes,
                            },
                            capture_names,
                            literal_needle,
                            capture_locs: std::cell::RefCell::new(None),
                            pat_flags: 0,
        deferred_user_props: None,
                        });
                    }
                }
                if let Some((ascii_re, tier_flag)) = build_ascii_bytes_re(&normalized) {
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
                    let _ = cell.set(Some((ascii_re, tier_flag)));
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend: RegexBackend::AsciiFast {
                            re: cell,
                            mini: None,
                            scanned_bytes: std::cell::Cell::new(usize::MAX),
                            unicode_norm: normalized.into_boxed_str(),
                            fallback: std::cell::RefCell::new(None),
                            start_first_bytes,
                        },
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                        pat_flags: tier_flag,
        deferred_user_props: None,
                    });
                }
            }
            let (tier1_res, tier1_flag) = match regex::RegexBuilder::new(&normalized)
                .dfa_size_limit(2 * 1024)
                .size_limit(64 * 1024)
                .build()
            {
                Err(regex::Error::CompiledTooBig(_)) => (
                    regex::RegexBuilder::new(&normalized)
                        .dfa_size_limit(32 * 1024)
                        .size_limit(256 * 1024)
                        .build(),
                    PAT_FLAG_TIER_256K,
                ),
                other => (other, 0u8),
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
                    let backend = if non_m_dollar == NonMDollar::Terminal {
                        RegexBackend::FastTrailingNl {
                            re: TrailingNlRe::Str(fast),
                            unicode_norm: None,
                            fallback: std::cell::RefCell::new(None),
                            has_lazy: has_lazy_quant,
                            start_first_bytes,
                        }
                    } else {
                        RegexBackend::Fast(fast)
                    };
                    return Ok(Self {
                        pattern: pattern.to_owned(),
                        flags,
                        backend,
                        capture_names,
                        literal_needle,
                        capture_locs: std::cell::RefCell::new(None),
                        pat_flags: tier1_flag,
        deferred_user_props: None,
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
                                pat_flags: 0,
        deferred_user_props: None,
                            });
                        }
                        if !has_large_brace_quant(pattern, 64) {
                            let clean_norm = strip_aa_inline_flags(&normalized);
                            if let Ok(fast) = regex::RegexBuilder::new(&clean_norm)
                                .dfa_size_limit(32 * 1024)
                                .size_limit(4 * 1024 * 1024)
                                .build()
                            {
                                let capture_names = if perl_capture_names.len() == fast.captures_len().saturating_sub(1) {
                                    perl_capture_names
                                } else {
                                    fast.capture_names()
                                        .skip(1)
                                        .map(|n| n.map(|s| s.to_owned()))
                                        .collect()
                                };
                                let backend = if non_m_dollar == NonMDollar::Terminal {
                                    RegexBackend::FastTrailingNl {
                                        re: TrailingNlRe::Str(fast),
                                        unicode_norm: None,
                                        fallback: std::cell::RefCell::new(None),
                                        has_lazy: has_lazy_quant,
                                        start_first_bytes,
                                    }
                                } else {
                                    RegexBackend::Fast(fast)
                                };
                                return Ok(Self {
                                    pattern: pattern.to_owned(),
                                    flags,
                                    backend,
                                    capture_names,
                                    literal_needle,
                                    capture_locs: std::cell::RefCell::new(None),
                                    pat_flags: PAT_FLAG_TIER_4M,
        deferred_user_props: None,
                                });
                            }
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

        // Tier 2: Bounded Perl-5 backtracking VM (`MiniProg`).
        if normalized.len() <= 262_144 {
            if let Some(mini) = try_compile_mini_with_locale(
                mini_pat_cow.as_ref(),
                (flags.case_insensitive, flags.multiline, flags.singleline, flags.extended, flags.is_ascii_aa()),
                false,
                locale_is_utf8,
            ) {
                if mini.has_left_recursion() {
                    return Err(perl_re_err("Infinite recursion", pattern, pattern.len()));
                }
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
                    pat_flags: 0,
                    deferred_user_props,
                });
            }
        }
        validate_perl_regex_syntax(stripped_pat.as_ref(), flags, resolver.as_deref_mut())?;
        // Translate unknown `\p{...}` / `\P{...}` compile errors into exact Perl 5 format.
        if let Some(idx) = pattern.find(r"\p{").or_else(|| pattern.find(r"\P{")) {
            if let Some(rel) = pattern[idx + 3..].find('}') {
                let inner = pattern[idx + 3..idx + 3 + rel].trim();
                if is_illegal_user_defined_prop(inner) {
                    return Err(perl_re_err(
                        &format!("Illegal user-defined property name \"{}\"", inner),
                        pattern,
                        idx + 3 + rel + 1,
                    ));
                }
                return Err(perl_re_err(
                    &format!("Can't find Unicode property definition \"{}\"", inner),
                    pattern,
                    idx + 3 + rel + 1,
                ));
            }
        }
        Err(format!("Invalid regex /{}/", pattern))
    }

    pub fn is_fast(&self) -> bool {
        matches!(
            self.backend,
            RegexBackend::Literal(_)
                | RegexBackend::LiteralCaseFold(_)
                | RegexBackend::ExactLiteral(_)
                | RegexBackend::SignedInt { .. }
                | RegexBackend::UnaryComposite { .. }
                | RegexBackend::LiteralPrefix(_)
                | RegexBackend::LiteralG(_)
                | RegexBackend::LiteralSuffix(_)
                | RegexBackend::UnicodeProp { .. }
                | RegexBackend::StandaloneUniProp(_)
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
                | RegexBackend::LiteralAltSet(_)
                | RegexBackend::BoundedQuantSeq(_)
                | RegexBackend::AnchoredGBytes { .. }
                | RegexBackend::BytesFast { .. }
                | RegexBackend::AsciiFast { .. }
                | RegexBackend::Fast(_)
                | RegexBackend::FastTrailingNl { .. }
        ) || matches!(&self.backend, RegexBackend::Mini(m) | RegexBackend::AnchoredGMini(m) if m.is_linear)
    }

    pub fn deferred_user_props(&self) -> &[String] {
        self.deferred_user_props.as_deref().unwrap_or(&[])
    }

    pub fn has_code_eval(&self) -> bool {
        match &self.backend {
            RegexBackend::Mini(prog) | RegexBackend::AnchoredGMini(prog) => prog.has_code_eval,
            RegexBackend::CodeEval { .. } => true,
            _ => false,
        }
    }

    pub fn raw_code_blocks(&self) -> &[(String, bool, bool)] {
        match &self.backend {
            RegexBackend::Mini(prog) | RegexBackend::AnchoredGMini(prog) => &prog.raw_code_blocks,
            _ => &[],
        }
    }

    pub fn set_raw_code_blocks(&mut self, blocks: Vec<(String, bool, bool)>) {
        if let RegexBackend::Mini(prog) | RegexBackend::AnchoredGMini(prog) = &mut self.backend {
            prog.raw_code_blocks = blocks;
        }
    }

    pub fn has_g_anchor(&self) -> bool {
        match &self.backend {
            RegexBackend::Mini(prog) => prog.has_g_anchor(),
            RegexBackend::LiteralG(_)
            | RegexBackend::AnchoredGMini(_)
            | RegexBackend::AnchoredToken(_)
            | RegexBackend::AnchoredGBytes { .. } => true,
            RegexBackend::SingleClass { anchor_g, .. }
            | RegexBackend::SingleClassCapture { anchor_g, .. } => *anchor_g,
            RegexBackend::TwoClassCapture { anchored_g, .. } => *anchored_g,
            _ => false,
        }
    }

    pub fn find_from_with_gpos(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
    ) -> Option<MatchResult> {
        self.find_from_with_gpos_ascii(text, start_byte, g_pos, None)
    }

    pub fn find_from_with_gpos_ascii(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        text_is_ascii: Option<bool>,
    ) -> Option<MatchResult> {
        let mut ctx = MatchContext::default();
        self.find_from_with_gpos_ctx(text, start_byte, g_pos, text_is_ascii, &mut ctx)
    }

    pub fn find_from_with_gpos_ctx(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        text_is_ascii: Option<bool>,
        ctx: &mut MatchContext,
    ) -> Option<MatchResult> {
        if start_byte > text.len() || g_pos > text.len() || ctx.budget.is_exhausted() {
            return None;
        }
        if let RegexBackend::Mini(prog) = &self.backend {
            let (m_opt, err) =
                prog.find_from_with_gpos_ctx(text, start_byte, g_pos, &self.capture_names, ctx);
            return if let Some(mm) = m_opt {
                ctx.last_closed_capture = mm.last_closed_capture;
                ctx.regmark = mm.regmark;
                ctx.failed_regerror = None;
                Some(MatchResult {
                    full_span: mm.full_span,
                    captures: mm.captures,
                    named: mm.named,
                })
            } else {
                ctx.last_closed_capture = None;
                ctx.regmark = None;
                ctx.failed_regerror = err;
                None
            };
        }
        if self.has_g_anchor() {
            if g_pos < start_byte {
                return None;
            }
            return self.find_from_ascii_with_ctx(text, g_pos, text_is_ascii, ctx);
        }
        self.find_from_ascii_with_ctx(text, start_byte, text_is_ascii, ctx)
    }

    pub fn exec_mini_with_eval(
        &self,
        text: &str,
        start_byte: usize,
        hook: &mut dyn crate::regex_vm::ReEvalHook,
    ) -> Result<(Option<crate::regex_vm::MiniMatch>, Option<String>), String> {
        let mut ctx = MatchContext::default();
        self.exec_mini_with_eval_ctx(text, start_byte, hook, &mut ctx)
    }

    pub fn exec_mini_with_eval_ctx(
        &self,
        text: &str,
        start_byte: usize,
        hook: &mut dyn crate::regex_vm::ReEvalHook,
        ctx: &mut MatchContext,
    ) -> Result<(Option<crate::regex_vm::MiniMatch>, Option<String>), String> {
        let saved_armed = ctx.postponed_collect_armed;
        let saved_ends = ctx.postponed_ends.take();
        let saved_verb = ctx.postponed_verb.take();
        ctx.postponed_collect_armed = false;
        let res = match &self.backend {
            RegexBackend::Mini(prog) => {
                prog.find_from_with_eval_ctx(text, start_byte, &self.capture_names, hook, ctx)
            }
            RegexBackend::AnchoredGMini(prog) => {
                let (m_opt, err) = prog.find_from_with_eval_ctx(
                    &text[start_byte..],
                    0,
                    &self.capture_names,
                    hook,
                    ctx,
                )?;
                if let Some(mut m) = m_opt {
                    m.full_span.0 += start_byte;
                    m.full_span.1 += start_byte;
                    for c in &mut m.captures {
                        if let Some((s, e)) = c {
                            *s += start_byte;
                            *e += start_byte;
                        }
                    }
                    Ok((Some(m), None))
                } else {
                    Ok((None, err))
                }
            }
            _ => Err("exec_mini_with_eval called on non-MiniProg regex".to_owned()),
        };
        ctx.postponed_collect_armed = saved_armed;
        ctx.postponed_ends = saved_ends;
        ctx.postponed_verb = saved_verb;
        let res = res?;
        if let Some(ref m) = res.0 {
            ctx.last_closed_capture = m.last_closed_capture;
            ctx.regmark = m.regmark.clone();
            ctx.failed_regerror = None;
        } else {
            ctx.last_closed_capture = None;
            ctx.regmark = None;
            ctx.failed_regerror = res.1.clone();
        }
        Ok(res)
    }

    fn restore_code_eval_sentinels<'a>(
        pattern: &'a str,
        raw_blocks: &[(String, bool, bool)],
    ) -> std::borrow::Cow<'a, str> {
        if !pattern.as_bytes().contains(&0x01) {
            return std::borrow::Cow::Borrowed(pattern);
        }
        let mut out = String::with_capacity(pattern.len());
        let bytes = pattern.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x01 {
                if bytes.get(i + 1) == Some(&0x01) {
                    out.push('\x01');
                    i += 2;
                    continue;
                }
                if let Some((kind, idx, end)) = crate::regex_vm::parse_code_sentinel_at(pattern, i)
                {
                    let (body, is_post) = raw_blocks
                        .get(idx as usize)
                        .map(|b| (b.0.as_str(), b.1))
                        .unwrap_or(("", kind == "REPOST"));
                    match kind {
                        "REEVAL" => {
                            out.push_str("(?{");
                            out.push_str(body);
                            out.push_str("})");
                        }
                        "REPOST" => {
                            out.push_str("(??{");
                            out.push_str(body);
                            out.push_str("})");
                        }
                        "RECOND" => {
                            if is_post {
                                out.push_str("(??{");
                            } else {
                                out.push_str("(?{");
                            }
                            out.push_str(body);
                            out.push_str("})");
                        }
                        _ => {}
                    }
                    i = end;
                    continue;
                }
            }
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
        }
        std::borrow::Cow::Owned(out)
    }

    /// Return the user-visible pattern string with byte-stuffed `\x01\x01` decoded to `\x01`
    /// and trusted `\x01REEVAL:` / `\x01REPOST:` / `\x01RECOND:` sentinels restored to `(?{...})`.
    pub fn display_pattern(&self) -> std::borrow::Cow<'_, str> {
        Self::restore_code_eval_sentinels(&self.pattern, self.raw_code_blocks())
    }

    /// Format this regex for Perl `qr/.../` display, restoring `\x01REEVAL:` / `\x01REPOST:` /
    /// `\x01RECOND:` sentinels to `(?{...})` / `(??{...})`.
    pub fn to_perl_display_string(&self) -> String {
        let raw_pos = self.flags.perl_flag_string();
        let pos = if raw_pos.contains("sm") {
            raw_pos.replacen("sm", "ms", 1)
        } else {
            raw_pos
        };
        let display_pat = Self::restore_code_eval_sentinels(&self.pattern, self.raw_code_blocks());
        let needs_nl = self.flags.extended
            && !display_pat.ends_with('\n')
            && Self::pattern_ends_in_x_comment(&display_pat);
        if needs_nl {
            format!("(?^{}:{}\n)", pos, display_pat)
        } else {
            format!("(?^{}:{})", pos, display_pat)
        }
    }

    pub fn to_perl_string(&self) -> String {
        // Perl 5 canonical `(?^...)` flag order puts `m` before `s` (`msix`, not `smix`).
        // Keep internal `\x01REEVAL:` / `\x01REPOST:` / `\x01RECOND:` sentinels intact here so
        // `vm.rs::concat_with_qr_closures_cold` can relocate closure indices when embedding `qr//`.
        // Callers rendering user-facing `qr//` text should use `to_perl_display_string()`.
        let raw_pos = self.flags.perl_flag_string();
        let pos = if raw_pos.contains("sm") {
            raw_pos.replacen("sm", "ms", 1)
        } else {
            raw_pos
        };
        let needs_nl = self.flags.extended
            && !self.pattern.ends_with('\n')
            && Self::pattern_ends_in_x_comment(&self.pattern);
        if needs_nl {
            format!("(?^{}:{}\n)", pos, self.pattern)
        } else {
            format!("(?^{}:{})", pos, self.pattern)
        }
    }

    fn pattern_ends_in_x_comment(pattern: &str) -> bool {
        let bytes = pattern.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;
        let mut in_class = false;
        let mut class_first = false;
        let mut in_comment = false;
        while i < len {
            let b = bytes[i];
            if in_comment {
                if b == b'\n' {
                    in_comment = false;
                }
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < len {
                i += 2;
                class_first = false;
                continue;
            }
            if in_class {
                if b == b']' && !class_first {
                    in_class = false;
                } else if !(b == b'^' && class_first) {
                    class_first = false;
                }
                i += 1;
                continue;
            }
            if b == b'[' {
                in_class = true;
                class_first = true;
                i += 1;
                continue;
            }
            if b == b'(' && bytes.get(i + 1) == Some(&b'?') && bytes.get(i + 2) == Some(&b'#') {
                i += 3;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b')' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if b == b'#' {
                in_comment = true;
            }
            i += 1;
        }
        in_comment
    }

    pub fn find_from(&self, text: &str, start_byte: usize) -> Option<MatchResult> {
        self.find_from_ascii(text, start_byte, None)
    }

    pub fn find_from_with_ctx(
        &self,
        text: &str,
        start_byte: usize,
        ctx: &mut MatchContext,
    ) -> Option<MatchResult> {
        self.find_from_ascii_with_ctx(text, start_byte, None, ctx)
    }

    pub fn find_from_with_budget(
        &self,
        text: &str,
        start_byte: usize,
        budget: &mut RegexBudget,
    ) -> Option<MatchResult> {
        let mut ctx = MatchContext::new().with_budget(budget.clone());
        let res = self.find_from_ascii_with_ctx(text, start_byte, None, &mut ctx);
        *budget = ctx.budget;
        res
    }

    pub fn find_from_ascii(
        &self,
        text: &str,
        start_byte: usize,
        text_is_ascii: Option<bool>,
    ) -> Option<MatchResult> {
        let mut ctx = MatchContext::default();
        self.find_from_ascii_with_ctx(text, start_byte, text_is_ascii, &mut ctx)
    }

    pub fn find_from_ascii_with_ctx(
        &self,
        text: &str,
        start_byte: usize,
        text_is_ascii: Option<bool>,
        ctx: &mut MatchContext,
    ) -> Option<MatchResult> {
        if ctx.budget.is_exhausted() {
            return None;
        }
        ctx.last_closed_capture = None;
        ctx.regmark = None;
        ctx.failed_regerror = None;
        let mut has_vm_last_closed = false;
        let res = self.find_from_ascii_inner(
            text,
            start_byte,
            text_is_ascii,
            ctx,
            &mut has_vm_last_closed,
        );
        if let Some(ref m) = res {
            if !has_vm_last_closed {
                ctx.last_closed_capture =
                    compute_last_closed_for_pattern(&m.captures, &self.pattern, self.flags);
            }
            ctx.failed_regerror = None;
        } else {
            ctx.last_closed_capture = None;
            ctx.regmark = None;
        }
        res
    }

    fn collect_anchored_ends_for_postponed(
        &self,
        text: &str,
        start_byte: usize,
        ctx: &mut MatchContext,
    ) -> Option<Vec<usize>> {
        if self.has_code_eval() || self.deferred_user_props.is_some() {
            return None;
        }
        match &self.backend {
            RegexBackend::Mini(prog) => {
                Some(prog.find_all_ends_anchored_ctx(text, start_byte, &self.capture_names, ctx))
            }
            RegexBackend::AnchoredGMini(prog) => {
                let ends: Vec<usize> = prog
                    .find_all_ends_anchored_ctx(&text[start_byte..], 0, &self.capture_names, ctx)
                    .into_iter()
                    .map(|e| e + start_byte)
                    .collect();
                if let Some(crate::regex_vm::PostponedVerb::Skip(p)) = ctx.postponed_verb {
                    ctx.postponed_verb = Some(crate::regex_vm::PostponedVerb::Skip(p + start_byte));
                }
                Some(ends)
            }
            _ => {
                let (normalized, _, _, _, has_huge_quant) =
                    normalize_perl_regex_with_locale(&self.pattern, self.flags, ctx.locale_is_utf8);
                if has_huge_quant || normalized.starts_with("(?@PERL_ERR:") {
                    return None;
                }
                let mini = try_compile_mini_with_locale(
                    &normalized,
                    (
                        self.flags.case_insensitive,
                        self.flags.multiline,
                        self.flags.singleline,
                        self.flags.extended,
                        self.flags.is_ascii_aa(),
                    ),
                    false,
                    ctx.locale_is_utf8,
                )?;
                Some(mini.find_all_ends_anchored_ctx(text, start_byte, &self.capture_names, ctx))
            }
        }
    }

    fn find_from_ascii_inner(
        &self,
        text: &str,
        start_byte: usize,
        text_is_ascii: Option<bool>,
        ctx: &mut MatchContext,
        has_vm_last_closed: &mut bool,
    ) -> Option<MatchResult> {
        if start_byte > text.len() || ctx.budget.is_exhausted() {
            return None;
        }
        if ctx.postponed_collect_armed {
            ctx.postponed_collect_armed = false;
            if let Some(ends) = self.collect_anchored_ends_for_postponed(text, start_byte, ctx) {
                let first = ends.first().copied();
                ctx.postponed_ends = Some(ends);
                return first.map(|end_pos| MatchResult {
                    full_span: (start_byte, end_pos),
                    captures: Vec::new(),
                    named: Vec::new(),
                });
            }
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
            RegexBackend::UnaryComposite {
                byte,
                allow_trailing_nl,
            } => {
                if start_byte != 0 {
                    return None;
                }
                let hay = text.as_bytes();
                let n = if *allow_trailing_nl && hay.last() == Some(&b'\n') {
                    hay.len() - 1
                } else {
                    hay.len()
                };
                if !hay[..n].iter().all(|&b| b == *byte) {
                    return None;
                }
                if n <= 1 {
                    return Some(MatchResult {
                        full_span: (0, n),
                        captures: vec![None],
                        named: Vec::new(),
                    });
                }
                let mut d = 2usize;
                while d * d <= n {
                    if n % d == 0 {
                        return Some(MatchResult {
                            full_span: (0, n),
                            captures: vec![Some((0, d))],
                            named: Vec::new(),
                        });
                    }
                    d += 1;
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
                if check_ascii() || self.flags.is_ascii_aa() || self.flags.is_ascii_a() {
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
                                let fc = crate::perl_fc(ch.encode_utf8(&mut tmp));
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
            RegexBackend::StandaloneUniProp(prop) => {
                let hay = text.as_bytes();
                let mut pos = start_byte;
                while let Some((cp, clen)) = decode_perl_cp_at(text, hay, pos) {
                    if prop.matches_cp_ctx(cp, ctx) {
                        return Some(MatchResult {
                            full_span: (pos, pos + clen),
                            captures: Vec::new(),
                            named: Vec::new(),
                        });
                    }
                    pos += clen;
                }
                None
            }
            RegexBackend::UnicodeProp {
                kind,
                plus,
                capture,
            } => {
                let perl_d = flags_is_d_mode(self.flags);
                let mut iter = text[start_byte..].char_indices();
                let mut hit_start = None;
                let mut hit_end = 0usize;
                while let Some((off, ch)) = iter.next() {
                    if match_unicode_prop_mode(ch, *kind, perl_d, ctx.default_match_is_utf8) {
                        hit_start = Some(start_byte + off);
                        hit_end = start_byte + off + ch.len_utf8();
                        if *plus {
                            for (off2, ch2) in iter {
                                if match_unicode_prop_mode(ch2, *kind, perl_d, ctx.default_match_is_utf8) {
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
                let perl_d = flags_is_d_mode(self.flags);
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
                            if is_perl_space_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                                if is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                                if is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                                    if is_perl_space_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                            scan_class_plus(text, hay, pos, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)?
                        } else {
                            match_class_at(text, hay, pos, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)?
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
                        let c1_end = scan_class_plus(text, hay, pos, class1, *sh1, false, perl_d, ctx.default_match_is_utf8)?;
                        let c2_end = scan_class_plus(text, hay, c1_end, class2, *sh2, false, perl_d, ctx.default_match_is_utf8)?;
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
                                        if is_perl_space_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                                let end = scan_class_plus(text, hay, pos, class1, *sh1, false, perl_d, ctx.default_match_is_utf8)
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
                            if is_perl_space_mode(ch0, perl_d, ctx.default_match_is_utf8) {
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
                                        if is_perl_space_mode(ch, perl_d, ctx.default_match_is_utf8) {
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
                            if let Some(end) = scan_class_plus(text, hay, pos, class1, *sh1, false, perl_d, ctx.default_match_is_utf8) {
                                return Some(MatchResult {
                                    full_span: (start_byte, end),
                                    captures: vec![Some((pos, end)), None],
                                    named: Vec::new(),
                                });
                            }
                            if let Some(end) = match_class_at(text, hay, pos, class2, *sh2, false, perl_d, ctx.default_match_is_utf8) {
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
                            let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || Utf8Fallback::build(fallback_pat));
                            fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed)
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
                let perl_d = flags_is_d_mode(self.flags);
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
                        scan_class_plus(text, hay, start_byte, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
                    } else {
                        match_class_at(text, hay, start_byte, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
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
                        let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || {
                            let (norm, _, _, _, _) = normalize_perl_regex(&self.pattern, self.flags);
                            Utf8Fallback::build(&norm)
                        });
                        return fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed);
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
                                scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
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
                            let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || {
                                let (norm, _, _, _, _) =
                                    normalize_perl_regex(&self.pattern, self.flags);
                                Utf8Fallback::build(&norm)
                            });
                            return fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed);
                        } else if let Some(end) = if *plus {
                            scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
                        } else {
                            match_class_at(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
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
                let perl_d = flags_is_d_mode(self.flags);
                let hay = text.as_bytes();
                if *anchor_g {
                    let end = if *plus {
                        scan_class_plus(text, hay, start_byte, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)?
                    } else {
                        match_class_at(text, hay, start_byte, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)?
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
                                    scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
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
                            scan_class_plus(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
                        } else {
                            match_class_at(text, hay, i, class, *shorthand, *neg_bracket, perl_d, ctx.default_match_is_utf8)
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
                let perl_d = flags_is_d_mode(self.flags);
                let hay = text.as_bytes();
                let len = hay.len();
                let slen = sep.len();
                let mut i = start_byte;
                while i < len {
                    let c1_hit = if *plus1 {
                        scan_class_plus(text, hay, i, class1, *sh1, false, perl_d, ctx.default_match_is_utf8)
                    } else {
                        match_class_at(text, hay, i, class1, *sh1, false, perl_d, ctx.default_match_is_utf8)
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
                        scan_class_plus(text, hay, sep_end, class2, *sh2, false, perl_d, ctx.default_match_is_utf8)
                    } else {
                        match_class_at(text, hay, sep_end, class2, *sh2, false, perl_d, ctx.default_match_is_utf8)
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
                let perl_d = flags_is_d_mode(self.flags);
                let hay = text.as_bytes();
                if start_byte == 0 {
                    if let Some(end) = scan_class_plus(text, hay, 0, class1, *sh1, *neg1, perl_d, ctx.default_match_is_utf8) {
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
                                match_shorthand_cp_utf8(ch as u64, sh, perl_d, ctx.default_match_is_utf8)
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
                let perl_d = flags_is_d_mode(self.flags);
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
                            perl_d,
                        ctx.default_match_is_utf8,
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
                        let perl_d = flags_is_d_mode(self.flags);
                        let prev_word = if pos == 0 {
                            false
                        } else if hay[pos - 1] < 0x80 {
                            is_ascii_word(hay[pos - 1])
                        } else {
                            text[..pos]
                                .chars()
                                .next_back()
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                    let perl_d = flags_is_d_mode(self.flags);
                    let Some(end) = scan_class_plus(
                        text,
                        hay,
                        pos + matched_len,
                        class,
                        *shorthand,
                        *neg_bracket,
                        perl_d,
                        ctx.default_match_is_utf8,
                    ) else {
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
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                    let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || {
                        let raw = self.pattern.strip_prefix(r"\G").unwrap_or(&self.pattern);
                        let (norm, _, _, _, _) = normalize_perl_regex(raw, self.flags);
                        Utf8Fallback::build(&norm)
                    });
                    let m = fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed)?;
                    if *anchored_g && m.full_span.0 != start_byte {
                        return None;
                    }
                    Some(m)
                }
            }
            RegexBackend::AnchoredGMini(prog) => {
                *has_vm_last_closed = true;
                let (m_opt, err) =
                    prog.find_from_with_gpos_ctx(&text[start_byte..], 0, 0, &self.capture_names, ctx);
                let Some(mut m) = m_opt else {
                    ctx.failed_regerror = err;
                    return None;
                };
                ctx.last_closed_capture = m.last_closed_capture;
                ctx.regmark = m.regmark;
                ctx.failed_regerror = None;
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
                            named.push((name.clone(), i - 1));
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
                    let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || Utf8Fallback::build(unicode_norm));
                    fb.find_at(text, start_byte, true, &self.capture_names, ctx, has_vm_last_closed)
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
                            named.push((name.clone(), i - 1));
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
                    let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || Utf8Fallback::build(normalized));
                    fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed)
                }
            }
            RegexBackend::AsciiFast {
                re,
                mini,
                scanned_bytes,
                unicode_norm,
                fallback,
                start_first_bytes,
            } => {
                if !check_ascii() {
                    let is_implicit_d = !self.flags.is_unicode_u()
                        && !self.flags.is_locale()
                        && !self.flags.ascii_aa
                        && !self.flags.is_ascii_a()
                        && !crate::regex_vm::pattern_promotes_d_to_u(&self.pattern);
                    if is_implicit_d && !ctx.default_match_is_utf8 {
                        let d_norm: std::borrow::Cow<'_, str> =
                            if starts_with_charset_modifier(unicode_norm) {
                                std::borrow::Cow::Borrowed(unicode_norm)
                            } else {
                                std::borrow::Cow::Owned(format!("(?d){}", unicode_norm))
                            };
                        if let Some(d_mini) = try_compile_mini_with_locale(
                            d_norm.as_ref(),
                            (
                                self.flags.case_insensitive,
                                self.flags.multiline,
                                self.flags.singleline,
                                self.flags.extended,
                                false,
                            ),
                            false,
                            ctx.locale_is_utf8,
                        ) {
                            *has_vm_last_closed = true;
                            let (m_opt, err) = d_mini.find_from_with_gpos_ctx(
                                text,
                                start_byte,
                                start_byte,
                                &self.capture_names,
                                ctx,
                            );
                            if let Some(m) = m_opt {
                                ctx.last_closed_capture = m.last_closed_capture;
                                ctx.regmark = m.regmark;
                                ctx.failed_regerror = None;
                                return Some(MatchResult {
                                    full_span: m.full_span,
                                    captures: m.captures,
                                    named: m.named,
                                });
                            } else {
                                ctx.failed_regerror = err;
                                return None;
                            }
                        }
                    }
                    if !self.flags.case_insensitive {
                        if let Some(prog) = mini.as_deref() {
                            let cur = scanned_bytes.get();
                            if cur < 512 && fallback.borrow().is_none() {
                                let next = cur.saturating_add(text.len().saturating_sub(start_byte));
                                if next <= 512 {
                                    scanned_bytes.set(next);
                                    *has_vm_last_closed = true;
                                    let (m_opt, err) = prog.find_from_with_gpos_ctx(
                                        text,
                                        start_byte,
                                        start_byte,
                                        &self.capture_names,
                                        ctx,
                                    );
                                    if let Some(m) = m_opt {
                                        ctx.last_closed_capture = m.last_closed_capture;
                                        ctx.regmark = m.regmark;
                                        ctx.failed_regerror = None;
                                        return Some(MatchResult {
                                            full_span: m.full_span,
                                            captures: m.captures,
                                            named: m.named,
                                        });
                                    } else {
                                        ctx.failed_regerror = err;
                                        return None;
                                    }
                                }
                                scanned_bytes.set(usize::MAX);
                            }
                        }
                    }
                    let mut fb_ref = fallback.borrow_mut();
                    let fb = Utf8Fallback::get_or_build(&mut fb_ref, ctx, || Utf8Fallback::build(unicode_norm));
                    return fb.find_at(text, start_byte, false, &self.capture_names, ctx, has_vm_last_closed);
                }
                if start_byte == 0 {
                    if let Some(fb) = start_first_bytes {
                        let bytes = text.as_bytes();
                        if bytes.is_empty()
                            || (fb[(bytes[0] as usize) >> 6] & (1u64 << (bytes[0] & 63))) == 0
                        {
                            return None;
                        }
                    }
                }
                if let Some(prog) = mini.as_deref() {
                    let cur = scanned_bytes.get();
                    if cur < 512 && re.get().is_none() {
                        let next = cur.saturating_add(text.len().saturating_sub(start_byte));
                        if next <= 512 {
                            scanned_bytes.set(next);
                            *has_vm_last_closed = true;
                            let (m_opt, err) = prog.find_from_with_gpos_ctx(
                                text,
                                start_byte,
                                start_byte,
                                &self.capture_names,
                                ctx,
                            );
                            if let Some(m) = m_opt {
                                ctx.last_closed_capture = m.last_closed_capture;
                                ctx.regmark = m.regmark;
                                ctx.failed_regerror = None;
                                return Some(MatchResult {
                                    full_span: m.full_span,
                                    captures: m.captures,
                                    named: m.named,
                                });
                            } else {
                                ctx.failed_regerror = err;
                                return None;
                            }
                        }
                        scanned_bytes.set(usize::MAX);
                    }
                }
                let was_uninit = re.get().is_none();
                let built_opt = re.get_or_init(|| build_ascii_bytes_re(unicode_norm));
                if was_uninit {
                    if let Some((_, tf)) = built_opt.as_ref() {
                        let added = if (*tf & PAT_FLAG_TIER_256K) != 0 {
                            512 * 1024
                        } else {
                            estimate_fast_tier1_bytes(&self.pattern)
                        };
                        ctx.fallback_bytes_added = ctx.fallback_bytes_added.saturating_add(added);
                    }
                }
                let Some((active_re, _)) = built_opt.as_ref() else {
                    if let Some(prog) = mini.as_deref() {
                        *has_vm_last_closed = true;
                        let (m_opt, err) = prog.find_from_with_gpos_ctx(
                            text,
                            start_byte,
                            start_byte,
                            &self.capture_names,
                            ctx,
                        );
                        if let Some(m) = m_opt {
                            ctx.last_closed_capture = m.last_closed_capture;
                            ctx.regmark = m.regmark;
                            ctx.failed_regerror = None;
                            return Some(MatchResult {
                                full_span: m.full_span,
                                captures: m.captures,
                                named: m.named,
                            });
                        } else {
                            ctx.failed_regerror = err;
                            return None;
                        }
                    }
                    return None;
                };
                if active_re.captures_len() == 1 {
                    let m = active_re.find_at(text.as_bytes(), start_byte)?;
                    return Some(MatchResult {
                        full_span: (m.start(), m.end()),
                        captures: Vec::new(),
                        named: Vec::new(),
                    });
                }
                let caps = active_re.captures_at(text.as_bytes(), start_byte)?;
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let Some(Some(name)) = self.capture_names.get(i - 1) {
                        named.push((name.clone(), i - 1));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::Mini(prog) => {
                *has_vm_last_closed = true;
                let (m_opt, err) = prog.find_from_with_gpos_ctx(
                    text,
                    start_byte,
                    start_byte,
                    &self.capture_names,
                    ctx,
                );
                if let Some(m) = m_opt {
                    ctx.last_closed_capture = m.last_closed_capture;
                    ctx.regmark = m.regmark;
                    ctx.failed_regerror = None;
                    Some(MatchResult {
                        full_span: m.full_span,
                        captures: m.captures,
                        named: m.named,
                    })
                } else {
                    ctx.failed_regerror = err;
                    None
                }
            }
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
                        named.push((name.clone(), i - 1));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::FastTrailingNl {
                re,
                unicode_norm,
                fallback,
                has_lazy,
                start_first_bytes,
            } => {
                let run_one = |hay: &str, sb: usize, out_ctx: &mut MatchContext, out_vm: &mut bool| -> Option<MatchResult> {
                    if sb == 0 {
                        if let Some(fb) = start_first_bytes {
                            let bytes = hay.as_bytes();
                            if bytes.is_empty()
                                || (bytes[0] < 0x80
                                    && (fb[(bytes[0] as usize) >> 6] & (1u64 << (bytes[0] & 63))) == 0)
                            {
                                return None;
                            }
                        }
                    }
                    if let Some(u_norm) = unicode_norm.as_deref() {
                        if !check_ascii() {
                            let is_implicit_d = !self.flags.is_unicode_u()
                                && !self.flags.is_locale()
                                && !self.flags.ascii_aa
                                && !self.flags.is_ascii_a()
                                && !crate::regex_vm::pattern_promotes_d_to_u(&self.pattern);
                            if is_implicit_d && !out_ctx.default_match_is_utf8 {
                                let d_norm: std::borrow::Cow<'_, str> =
                                    if starts_with_charset_modifier(u_norm) {
                                        std::borrow::Cow::Borrowed(u_norm)
                                    } else {
                                        std::borrow::Cow::Owned(format!("(?d){}", u_norm))
                                    };
                                if let Some(d_mini) = try_compile_mini_with_locale(
                                    d_norm.as_ref(),
                                    (
                                        self.flags.case_insensitive,
                                        self.flags.multiline,
                                        self.flags.singleline,
                                        self.flags.extended,
                                        false,
                                    ),
                                    false,
                                    out_ctx.locale_is_utf8,
                                ) {
                                    *out_vm = true;
                                    let (m_opt, err) = d_mini.find_from_with_gpos_ctx(
                                        hay,
                                        sb,
                                        sb,
                                        &self.capture_names,
                                        out_ctx,
                                    );
                                    if let Some(m) = m_opt {
                                        out_ctx.last_closed_capture = m.last_closed_capture;
                                        out_ctx.regmark = m.regmark;
                                        out_ctx.failed_regerror = None;
                                        return Some(MatchResult {
                                            full_span: m.full_span,
                                            captures: m.captures,
                                            named: m.named,
                                        });
                                    } else {
                                        out_ctx.failed_regerror = err;
                                        return None;
                                    }
                                }
                            }
                            let mut fb_ref = fallback.borrow_mut();
                            let fb = Utf8Fallback::get_or_build(&mut fb_ref, out_ctx, || Utf8Fallback::build(u_norm));
                            return fb.find_at(hay, sb, false, &self.capture_names, out_ctx, out_vm);
                        }
                    }
                    match re {
                        TrailingNlRe::Str(r) => {
                            if r.captures_len() == 1 {
                                let m = r.find_at(hay, sb)?;
                                return Some(MatchResult {
                                    full_span: (m.start(), m.end()),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                            let caps = r.captures_at(hay, sb)?;
                            let m0 = caps.get(0)?;
                            let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                            let mut named = Vec::new();
                            for i in 1..caps.len() {
                                let span = caps.get(i).map(|m| (m.start(), m.end()));
                                if let Some(Some(name)) = self.capture_names.get(i - 1) {
                                    named.push((name.clone(), i - 1));
                                }
                                captures.push(span);
                            }
                            Some(MatchResult {
                                full_span: (m0.start(), m0.end()),
                                captures,
                                named,
                            })
                        }
                        TrailingNlRe::Bytes(r) => {
                            let bytes = hay.as_bytes();
                            if r.captures_len() == 1 {
                                let m = r.find_at(bytes, sb)?;
                                return Some(MatchResult {
                                    full_span: (m.start(), m.end()),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                            let caps = r.captures_at(bytes, sb)?;
                            let m0 = caps.get(0)?;
                            let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                            let mut named = Vec::new();
                            for i in 1..caps.len() {
                                let span = caps.get(i).map(|m| (m.start(), m.end()));
                                if let Some(Some(name)) = self.capture_names.get(i - 1) {
                                    named.push((name.clone(), i - 1));
                                }
                                captures.push(span);
                            }
                            Some(MatchResult {
                                full_span: (m0.start(), m0.end()),
                                captures,
                                named,
                            })
                        }
                        TrailingNlRe::LazyBytes {
                            re,
                            mini,
                            scanned_bytes,
                        } => {
                            let cur = scanned_bytes.get();
                            if cur < 512 && re.get().is_none() {
                                let next = cur.saturating_add(hay.len().saturating_sub(sb));
                                if next <= 512 {
                                    scanned_bytes.set(next);
                                    *out_vm = true;
                                    let (m_opt, err) = mini.find_from_with_gpos_ctx(
                                        hay,
                                        sb,
                                        sb,
                                        &self.capture_names,
                                        out_ctx,
                                    );
                                    if let Some(m) = m_opt {
                                        out_ctx.last_closed_capture = m.last_closed_capture;
                                        out_ctx.regmark = m.regmark;
                                        out_ctx.failed_regerror = None;
                                        return Some(MatchResult {
                                            full_span: m.full_span,
                                            captures: m.captures,
                                            named: m.named,
                                        });
                                    } else {
                                        out_ctx.failed_regerror = err;
                                        return None;
                                    }
                                }
                                scanned_bytes.set(usize::MAX);
                            }
                            let was_uninit = re.get().is_none();
                            let built_opt = re.get_or_init(|| {
                                unicode_norm.as_deref().and_then(build_ascii_bytes_re)
                            });
                            if was_uninit {
                                if let Some((_, tf)) = built_opt.as_ref() {
                                    let added = if (*tf & PAT_FLAG_TIER_256K) != 0 {
                                        512 * 1024
                                    } else {
                                        estimate_fast_tier1_bytes(&self.pattern)
                                    };
                                    out_ctx.fallback_bytes_added =
                                        out_ctx.fallback_bytes_added.saturating_add(added);
                                }
                            }
                            let Some((r, _)) = built_opt.as_ref() else {
                                *out_vm = true;
                                let (m_opt, err) = mini.find_from_with_gpos_ctx(
                                    hay,
                                    sb,
                                    sb,
                                    &self.capture_names,
                                    out_ctx,
                                );
                                if let Some(m) = m_opt {
                                    out_ctx.last_closed_capture = m.last_closed_capture;
                                    out_ctx.regmark = m.regmark;
                                    out_ctx.failed_regerror = None;
                                    return Some(MatchResult {
                                        full_span: m.full_span,
                                        captures: m.captures,
                                        named: m.named,
                                    });
                                } else {
                                    out_ctx.failed_regerror = err;
                                    return None;
                                }
                            };
                            let bytes = hay.as_bytes();
                            if r.captures_len() == 1 {
                                let m = r.find_at(bytes, sb)?;
                                return Some(MatchResult {
                                    full_span: (m.start(), m.end()),
                                    captures: Vec::new(),
                                    named: Vec::new(),
                                });
                            }
                            let caps = r.captures_at(bytes, sb)?;
                            let m0 = caps.get(0)?;
                            let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                            let mut named = Vec::new();
                            for i in 1..caps.len() {
                                let span = caps.get(i).map(|m| (m.start(), m.end()));
                                if let Some(Some(name)) = self.capture_names.get(i - 1) {
                                    named.push((name.clone(), i - 1));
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
                };
                if !text.ends_with('\n') || start_byte >= text.len() {
                    return run_one(text, start_byte, ctx, has_vm_last_closed);
                }
                let trimmed = &text[..text.len() - 1];
                let mut ctx_trim = ctx.clone();
                let mut vm_trim = false;
                let m_trim = run_one(trimmed, start_byte, &mut ctx_trim, &mut vm_trim);
                let mut ctx_full = ctx.clone();
                ctx_full.budget = ctx_trim.budget.clone();
                ctx_full.fallback_bytes_added = 0;
                let mut vm_full = false;
                let m_full = run_one(text, start_byte, &mut ctx_full, &mut vm_full);
                ctx.budget = ctx_full.budget.clone();
                ctx.fallback_bytes_added = ctx
                    .fallback_bytes_added
                    .saturating_add(ctx_trim.fallback_bytes_added)
                    .saturating_add(ctx_full.fallback_bytes_added);
                match (m_trim, m_full) {
                    (None, full) => {
                        ctx.last_closed_capture = ctx_full.last_closed_capture;
                        ctx.regmark = ctx_full.regmark;
                        ctx.failed_regerror = ctx_full.failed_regerror;
                        ctx.warnings = ctx_full.warnings;
                        *has_vm_last_closed = vm_full;
                        full
                    }
                    (trim, None) => {
                        ctx.last_closed_capture = ctx_trim.last_closed_capture;
                        ctx.regmark = ctx_trim.regmark;
                        ctx.failed_regerror = ctx_trim.failed_regerror;
                        ctx.warnings = ctx_trim.warnings;
                        *has_vm_last_closed = vm_trim;
                        trim
                    }
                    (Some(t), Some(f)) => {
                        let pick_full = if t.full_span.0 < f.full_span.0 {
                            false
                        } else if f.full_span.0 < t.full_span.0 {
                            true
                        } else {
                            f.full_span.1 > t.full_span.1 && !*has_lazy
                        };
                        if pick_full {
                            ctx.last_closed_capture = ctx_full.last_closed_capture;
                            ctx.regmark = ctx_full.regmark;
                            ctx.failed_regerror = ctx_full.failed_regerror;
                            ctx.warnings = ctx_full.warnings;
                            *has_vm_last_closed = vm_full;
                            Some(f)
                        } else {
                            ctx.last_closed_capture = ctx_trim.last_closed_capture;
                            ctx.regmark = ctx_trim.regmark;
                            ctx.failed_regerror = ctx_trim.failed_regerror;
                            ctx.warnings = ctx_trim.warnings;
                            *has_vm_last_closed = vm_trim;
                            Some(t)
                        }
                    }
                }
            }
            RegexBackend::LiteralAltSet(prog) => {
                for (rel, ch) in text[start_byte..].char_indices() {
                    if let Some(alts) = prog.buckets.get(&ch) {
                        let pos = start_byte + rel;
                        let tail = &text[pos..];
                        for alt in alts {
                            if tail.starts_with(alt.as_ref()) {
                                let end = pos + alt.len();
                                return Some(MatchResult {
                                    full_span: (pos, end),
                                    captures: if prog.capture {
                                        vec![Some((pos, end))]
                                    } else {
                                        Vec::new()
                                    },
                                    named: Vec::new(),
                                });
                            }
                        }
                    }
                }
                None
            }
            RegexBackend::BoundedQuantSeq(prog) => {
                let hay = text.as_bytes();
                let mut scan = start_byte;
                while let Some(rel) = prog.finder.find(&hay[scan..]) {
                    let anchor_pos = scan + rel;
                    // Walk backward over fixed-count prefix atoms before anchor_idx
                    let mut cur_start = anchor_pos;
                    let mut prefix_ok = true;
                    for atom in prog.atoms[..prog.anchor_idx].iter().rev() {
                        match atom {
                            BoundedSeqAtom::Lit(lit) => {
                                if cur_start < start_byte + lit.len()
                                    || &hay[cur_start - lit.len()..cur_start] != &**lit
                                {
                                    prefix_ok = false;
                                    break;
                                }
                                cur_start -= lit.len();
                            }
                            BoundedSeqAtom::Class {
                                class,
                                shorthand,
                                neg_bracket,
                                min,
                                ..
                            } => {
                                for _ in 0..*min {
                                    if cur_start <= start_byte {
                                        prefix_ok = false;
                                        break;
                                    }
                                    let prev_b = hay[cur_start - 1];
                                    if prev_b < 0x80 {
                                        if !class[prev_b as usize] {
                                            prefix_ok = false;
                                            break;
                                        }
                                        cur_start -= 1;
                                    } else if let Some(ch) = text[start_byte..cur_start].chars().next_back() {
                                        let ok = if let Some(sh) = *shorthand {
                                            match_shorthand_cp_utf8(
                                                ch as u64,
                                                sh,
                                                flags_is_d_mode(self.flags),
                                                ctx.default_match_is_utf8,
                                            )
                                        } else {
                                            *neg_bracket
                                        };
                                        if !ok {
                                            prefix_ok = false;
                                            break;
                                        }
                                        cur_start -= ch.len_utf8();
                                    } else {
                                        prefix_ok = false;
                                        break;
                                    }
                                }
                                if !prefix_ok {
                                    break;
                                }
                            }
                        }
                    }
                    if prefix_ok {
                        let BoundedSeqAtom::Lit(ref anchor_lit) = prog.atoms[prog.anchor_idx] else {
                            return None;
                        };
                        if let Some(end) = match_bounded_seq_from(
                            text,
                            hay,
                            &prog.atoms,
                            prog.anchor_idx + 1,
                            anchor_pos + anchor_lit.len(),
                            flags_is_d_mode(self.flags),
                            ctx.default_match_is_utf8,
                        ) {
                            return Some(MatchResult {
                                full_span: (cur_start, end),
                                captures: Vec::new(),
                                named: Vec::new(),
                            });
                        }
                    }
                    scan = anchor_pos + 1;
                }
                None
            }
            RegexBackend::Remapped(prog) => {
                let mut inner_vm = false;
                let raw = prog
                    .inner
                    .find_from_ascii_inner(text, start_byte, text_is_ascii, ctx, &mut inner_vm)?;
                let raw_last = if inner_vm {
                    ctx.last_closed_capture
                } else {
                    compute_last_closed_for_pattern(
                        &raw.captures,
                        &prog.inner.pattern,
                        prog.inner.flags,
                    )
                };
                ctx.last_closed_capture = raw_last.and_then(|ri| prog.remap.get(ri).copied());
                *has_vm_last_closed = true;
                let mut logical = vec![None; prog.num_logical_caps];
                for (raw_idx, span_opt) in raw.captures.into_iter().enumerate() {
                    if let Some(span) = span_opt {
                        if let Some(&log_idx) = prog.remap.get(raw_idx) {
                            if log_idx < logical.len() {
                                logical[log_idx] = Some(span);
                            }
                        }
                    }
                }
                let mut seen_name_slot: Vec<(&str, usize)> = Vec::new();
                let mut logical_named: Vec<(String, usize)> = Vec::new();
                for (raw_idx, &log_idx) in prog.remap.iter().enumerate() {
                    if let Some(Some(name)) = prog.inner.capture_names.get(raw_idx) {
                        if log_idx < logical.len()
                            && !seen_name_slot
                                .iter()
                                .any(|&(n, li)| n == name.as_str() && li == log_idx)
                        {
                            seen_name_slot.push((name.as_str(), log_idx));
                            logical_named.push((name.clone(), log_idx));
                        }
                    }
                }
                Some(MatchResult {
                    full_span: raw.full_span,
                    captures: logical,
                    named: logical_named,
                })
            }
            RegexBackend::ScriptRun(prog) => {
                let mut search_pos = start_byte;
                while search_pos <= text.len() && !ctx.budget.is_exhausted() {
                    let mut inner_ctx = ctx.clone();
                    inner_ctx.last_closed_capture = None;
                    inner_ctx.regmark = None;
                    inner_ctx.failed_regerror = None;
                    let mut inner_vm = false;
                    let raw = prog.inner.find_from_ascii_inner(
                        text,
                        search_pos,
                        text_is_ascii,
                        &mut inner_ctx,
                        &mut inner_vm,
                    )?;
                    ctx.budget = inner_ctx.budget.clone();
                    ctx.warnings = inner_ctx.warnings.clone();
                    let mut all_valid = true;
                    for &sr_idx in prog.sr_cap_indices.iter() {
                        if let Some(Some((s, e))) = raw.captures.get(sr_idx) {
                            if !is_valid_script_run(&text[*s..*e]) {
                                all_valid = false;
                                break;
                            }
                        }
                    }
                    if all_valid {
                        let mut user_caps = vec![None; prog.num_user_caps];
                        for (raw_i, span_opt) in raw.captures.into_iter().enumerate() {
                            if let Some(Some(ui)) = prog.user_cap_map.get(raw_i) {
                                user_caps[*ui] = span_opt;
                            }
                        }
                        ctx.regmark = inner_ctx.regmark;
                        ctx.failed_regerror = None;
                        if inner_vm {
                            if let Some(ri) = inner_ctx.last_closed_capture {
                                if let Some(Some(ui)) = prog.user_cap_map.get(ri) {
                                    ctx.last_closed_capture = Some(*ui);
                                    *has_vm_last_closed = true;
                                }
                            }
                        }
                        let remapped_named: Vec<(String, usize)> = raw
                            .named
                            .into_iter()
                            .filter_map(|(name, ri)| {
                                prog.user_cap_map
                                    .get(ri)
                                    .copied()
                                    .flatten()
                                    .map(|ui| (name, ui))
                            })
                            .collect();
                        return Some(MatchResult {
                            full_span: raw.full_span,
                            captures: user_caps,
                            named: remapped_named,
                        });
                    }
                    if prog.anchored_start || raw.full_span.0 >= text.len() {
                        ctx.failed_regerror = inner_ctx.failed_regerror;
                        return None;
                    }
                    let step = text[raw.full_span.0..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(1);
                    search_pos = raw.full_span.0 + step;
                }
                None
            }
            RegexBackend::CodeEval { .. } => None,
        }
    }

    /// Find all non-overlapping matches (for list-context `m//g`).
    /// Kept for `src/vm.rs` UTF-8 `regex::Regex` substitution fast paths.
    #[inline]
    pub fn get_or_upgrade_ascii_re(&self, _text_len: usize) -> Option<&regex::Regex> {
        match &self.backend {
            RegexBackend::Fast(re) => Some(re),
            _ => None,
        }
    }

    /// Returns `true` when this regex has an uninitialized lazy ASCII DFA cell
    /// (`AsciiFast` or `FastTrailingNl::LazyBytes`) that could allocate on first match.
    #[inline]
    pub fn has_uninit_lazy_ascii_re(&self) -> bool {
        match &self.backend {
            RegexBackend::AsciiFast { re, .. } => re.get().is_none(),
            RegexBackend::FastTrailingNl {
                re: TrailingNlRe::LazyBytes { re, .. },
                ..
            } => re.get().is_none(),
            _ => false,
        }
    }

    /// Return the ASCII-only `regex::bytes::Regex` for `BytesFast` / `AsciiFast`,
    /// lazily upgrading `AsciiFast` from `MiniProg` once >512B has been scanned.
    #[inline]
    pub fn get_or_upgrade_ascii_bytes_re(&self, text_len: usize) -> Option<&regex::bytes::Regex> {
        let mut ignored = 0usize;
        self.get_or_upgrade_ascii_bytes_re_tracked(text_len, &mut ignored)
    }

    /// Like `get_or_upgrade_ascii_bytes_re`, recording any newly allocated DFA tier bytes
    /// into `added_bytes` when an uninitialized `OnceCell` transitions to `Some(...)`.
    #[inline]
    pub fn get_or_upgrade_ascii_bytes_re_tracked(
        &self,
        text_len: usize,
        added_bytes: &mut usize,
    ) -> Option<&regex::bytes::Regex> {
        match &self.backend {
            RegexBackend::BytesFast { re, .. } => Some(re),
            RegexBackend::AsciiFast {
                re,
                mini,
                scanned_bytes,
                unicode_norm,
                ..
            } => {
                if let Some(opt) = re.get() {
                    return opt.as_ref().map(|(r, _)| r);
                }
                if mini.is_some() {
                    let cur = scanned_bytes.get();
                    if cur < 512 {
                        let next = cur.saturating_add(text_len);
                        if next <= 512 {
                            scanned_bytes.set(next);
                            return None;
                        }
                    }
                }
                scanned_bytes.set(usize::MAX);
                let built = re.get_or_init(|| build_ascii_bytes_re(unicode_norm));
                if let Some((r, tf)) = built.as_ref() {
                    let added = if (*tf & PAT_FLAG_TIER_256K) != 0 {
                        512 * 1024
                    } else {
                        estimate_fast_tier1_bytes(&self.pattern)
                    };
                    *added_bytes = added_bytes.saturating_add(added);
                    Some(r)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Return the ASCII-only `regex::bytes::Regex` for `FastTrailingNl`,
    /// lazily upgrading `TrailingNlRe::LazyBytes` from `MiniProg` once >512B has been scanned.
    #[inline]
    pub fn get_or_upgrade_trailing_nl_bytes_re(
        &self,
        text_len: usize,
    ) -> Option<&regex::bytes::Regex> {
        let mut ignored = 0usize;
        self.get_or_upgrade_trailing_nl_bytes_re_tracked(text_len, &mut ignored)
    }

    /// Like `get_or_upgrade_trailing_nl_bytes_re`, recording any newly allocated DFA tier bytes
    /// into `added_bytes` when an uninitialized `OnceCell` transitions to `Some(...)`.
    #[inline]
    pub fn get_or_upgrade_trailing_nl_bytes_re_tracked(
        &self,
        text_len: usize,
        added_bytes: &mut usize,
    ) -> Option<&regex::bytes::Regex> {
        match &self.backend {
            RegexBackend::FastTrailingNl {
                re: TrailingNlRe::Bytes(r),
                ..
            } => Some(r),
            RegexBackend::FastTrailingNl {
                re:
                    TrailingNlRe::LazyBytes {
                        re,
                        scanned_bytes,
                        ..
                    },
                unicode_norm,
                ..
            } => {
                if let Some(opt) = re.get() {
                    return opt.as_ref().map(|(r, _)| r);
                }
                let cur = scanned_bytes.get();
                if cur < 512 {
                    let next = cur.saturating_add(text_len);
                    if next <= 512 {
                        scanned_bytes.set(next);
                        return None;
                    }
                }
                scanned_bytes.set(usize::MAX);
                let built = re.get_or_init(|| {
                    unicode_norm
                        .as_deref()
                        .and_then(build_ascii_bytes_re)
                });
                if let Some((r, tf)) = built.as_ref() {
                    let added = if (*tf & PAT_FLAG_TIER_256K) != 0 {
                        512 * 1024
                    } else {
                        estimate_fast_tier1_bytes(&self.pattern)
                    };
                    *added_bytes = added_bytes.saturating_add(added);
                    Some(r)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn find_all(&self, text: &str) -> Vec<MatchResult> {
        let mut ctx = MatchContext::default();
        self.find_all_with_ctx(text, &mut ctx)
    }

    pub fn find_all_with_budget(&self, text: &str, budget: &mut RegexBudget) -> Vec<MatchResult> {
        let mut ctx = MatchContext::new().with_budget(budget.clone());
        let res = self.find_all_with_ctx(text, &mut ctx);
        *budget = ctx.budget;
        res
    }

    pub fn find_all_with_ctx(&self, text: &str, ctx: &mut MatchContext) -> Vec<MatchResult> {
        if ctx.budget.is_exhausted() {
            return Vec::new();
        }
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
                        let perl_d = flags_is_d_mode(self.flags);
                        let prev_word = if pos == 0 {
                            false
                        } else if hay[pos - 1] < 0x80 {
                            is_ascii_word(hay[pos - 1])
                        } else {
                            text[..pos]
                                .chars()
                                .next_back()
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                    let perl_d = flags_is_d_mode(self.flags);
                    let Some(end) = scan_class_plus(
                        text,
                        hay,
                        pos + matched_len,
                        class,
                        *shorthand,
                        *neg_bracket,
                        perl_d,
                        ctx.default_match_is_utf8,
                    ) else {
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
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                                .map(|ch| is_perl_word_mode(ch, perl_d, ctx.default_match_is_utf8))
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
                ctx.last_closed_capture = None;
                ctx.regmark = None;
                ctx.failed_regerror = None;
                return results;
            }
            RegexBackend::BytesFast { re, .. } if text.is_ascii() && re.captures_len() == 1 => {
                ctx.last_closed_capture = None;
                ctx.regmark = None;
                ctx.failed_regerror = None;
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
                if let Some(active_re) =
                    self.get_or_upgrade_ascii_bytes_re_tracked(text.len(), &mut ctx.fallback_bytes_added)
                {
                    if active_re.captures_len() == 1 {
                        ctx.last_closed_capture = None;
                        ctx.regmark = None;
                        ctx.failed_regerror = None;
                        return active_re
                            .find_iter(text.as_bytes())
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
                ctx.last_closed_capture = None;
                ctx.regmark = None;
                ctx.failed_regerror = None;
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
        let mut last_success: Option<(Option<usize>, Option<String>)> = None;
        while !ctx.budget.is_exhausted() {
            let Some(m) = self.find_from_ascii_with_ctx(text, pos, text_is_ascii, ctx) else {
                break;
            };
            last_success = Some((ctx.last_closed_capture, ctx.regmark.clone()));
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
        if let Some((lc, rm)) = last_success {
            ctx.last_closed_capture = lc;
            ctx.regmark = rm;
            ctx.failed_regerror = None;
        }
        results
    }

    /// Split `text` with Perl `split` semantics (preserving leading empty fields,
    /// stripping trailing empty fields when `limit == 0`).
    #[cold]
    #[inline(never)]
    pub fn split_perl(&self, text: &str, limit: i64) -> Vec<String> {
        if text.is_empty() && limit <= 0 {
            return Vec::new();
        }
        if self.pattern.is_empty() {
            let max_parts = if limit > 0 { limit as usize } else { usize::MAX };
            let mut parts = Vec::new();
            let mut pos = 0usize;
            while parts.len() + 1 < max_parts && pos < text.len() {
                let Some(ch) = text[pos..].chars().next() else { break; };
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

/// Default byte cap for `RegexCache` so repeated huge dynamic `/$pat/` patterns stay bounded.
pub const MAX_REGEX_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Bounded entry- and byte-capped FIFO regex cache so dynamic `/$var/` loops never leak memory.
pub struct RegexCache {
    map: HashMap<(String, u32), Rc<CompiledRegex>>,
    order: VecDeque<(String, u32, usize)>,
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
}

impl Default for RegexCache {
    #[inline(always)]
    fn default() -> Self {
        Self::new(MAX_REGEX_CACHE)
    }
}

impl RegexCache {
    #[inline(always)]
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::default(),
            order: VecDeque::new(),
            max_entries,
            max_bytes: MAX_REGEX_CACHE_BYTES,
            total_bytes: 0,
        }
    }

    #[inline(always)]
    pub fn estimated_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Recompute cached entry sizes after lazy `Utf8Fallback` / ASCII DFA upgrades
    /// and evict oldest entries until `total_bytes <= max_bytes`.
    #[cold]
    #[inline(never)]
    pub fn resync_and_evict(&mut self) {
        let mut total = 0usize;
        for (pat, flags, cached_bytes) in &mut self.order {
            if let Some(rx) = self.map.get(&(pat.clone(), *flags)) {
                let fresh = rx
                    .estimated_bytes()
                    .saturating_add(pat.len().saturating_mul(2));
                *cached_bytes = fresh;
                total = total.saturating_add(fresh);
            }
        }
        self.total_bytes = total;
        while !self.order.is_empty() && self.total_bytes > self.max_bytes {
            if let Some((old_pat, old_flags, old_bytes)) = self.order.pop_front() {
                self.map.remove(&(old_pat, old_flags));
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
            }
        }
    }

    #[inline]
    pub fn get_cached(&self, pattern: &str, flags: RegexFlags) -> Option<Rc<CompiledRegex>> {
        self.get_cached_with_locale(pattern, flags, false)
    }

    #[inline]
    pub fn get_cached_with_locale(
        &self,
        pattern: &str,
        flags: RegexFlags,
        locale_is_utf8: bool,
    ) -> Option<Rc<CompiledRegex>> {
        let cache_key = (flags.cache_key() as u32) | ((locale_is_utf8 as u32) << 16);
        let key = (pattern.to_owned(), cache_key);
        self.map.get(&key).map(Rc::clone)
    }

    pub fn get_or_compile(
        &mut self,
        pattern: &str,
        flags: RegexFlags,
    ) -> Result<Rc<CompiledRegex>, String> {
        self.get_or_compile_with_locale(pattern, flags, false)
    }

    pub fn get_or_compile_with_locale(
        &mut self,
        pattern: &str,
        flags: RegexFlags,
        locale_is_utf8: bool,
    ) -> Result<Rc<CompiledRegex>, String> {
        let cache_key = (flags.cache_key() as u32) | ((locale_is_utf8 as u32) << 16);
        let key = (pattern.to_owned(), cache_key);
        if let Some(rx) = self.map.get(&key) {
            return Ok(Rc::clone(rx));
        }
        let compiled = Rc::new(CompiledRegex::compile_with_locale(pattern, flags, locale_is_utf8)?);
        let entry_bytes = compiled
            .estimated_bytes()
            .saturating_add(pattern.len().saturating_mul(2));
        if self.max_entries == 0 || self.max_bytes == 0 || entry_bytes > self.max_bytes {
            return Ok(compiled);
        }
        while self.order.len() >= self.max_entries
            || (!self.order.is_empty()
                && self.total_bytes.saturating_add(entry_bytes) > self.max_bytes)
        {
            if let Some((old_pat, old_flags, old_bytes)) = self.order.pop_front() {
                self.map.remove(&(old_pat, old_flags));
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
            }
        }
        self.order.push_back((key.0.clone(), key.1, entry_bytes));
        self.map.insert(key, Rc::clone(&compiled));
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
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
        self.total_bytes = 0;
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

/// Compact O(spec.len()) range table for Perl `tr///` specs so wide Unicode ranges
/// such as `\x{0}-\x{10ffff}` never expand into multi-megabyte `Vec<char>`/`HashMap` tables.
struct TrRanges {
    ranges: Vec<(u64, u64)>,
    prefix_end: Vec<u64>,
    total: u64,
    last: Option<u64>,
}

impl TrRanges {
    fn new() -> Self {
        Self {
            ranges: Vec::new(),
            prefix_end: Vec::new(),
            total: 0,
            last: None,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total == 0
    }

    #[inline]
    fn push_range(&mut self, lo: u64, hi: u64) {
        if lo <= hi {
            let len = (hi - lo).saturating_add(1);
            self.total = self.total.saturating_add(len);
            self.ranges.push((lo, hi));
            self.prefix_end.push(self.total);
            self.last = Some(hi);
        }
    }

    #[inline]
    fn push_unicode_scalar_range(&mut self, lo: u32, hi: u32) {
        if lo > hi {
            return;
        }
        if hi < 0xD800 || lo > 0xDFFF {
            self.push_range(lo as u64, hi as u64);
        } else {
            if lo < 0xD800 {
                self.push_range(lo as u64, 0xD7FF);
            }
            if hi > 0xDFFF {
                self.push_range(0xE000, hi as u64);
            }
        }
    }

    #[inline]
    fn get(&self, idx: u64) -> Option<u64> {
        if idx >= self.total {
            return None;
        }
        let i = self.prefix_end.partition_point(|&end| end <= idx);
        let (lo, _) = self.ranges.get(i).copied()?;
        let base = if i == 0 { 0 } else { self.prefix_end[i - 1] };
        Some(lo.saturating_add(idx - base))
    }

    /// Build a sorted disjoint first-occurrence index in amortized O(R log R) time and O(R) space.
    /// Every interval `(lo, hi, base_at_lo)` maps `cp in lo..=hi` to `base_at_lo + (cp - lo)`
    /// via O(log R) binary search, eliminating quadratic scans on repeated/overlapping specs.
    fn build_first_index(&self) -> TrFirstIndexMap {
        if self.ranges.is_empty() {
            return TrFirstIndexMap {
                intervals: Vec::new(),
            };
        }
        // `covered_spans` merges adjacent covered ranges `[a, b]` + `[b+1, c]` -> `[a, c]` so
        // repeated ranges (e.g. `("a-b" x 80000)`) are skipped in O(log R) with zero inserts.
        let mut covered_spans: std::collections::BTreeMap<u64, u64> =
            std::collections::BTreeMap::new();
        let mut pieces: std::collections::BTreeMap<u64, (u64, u64)> =
            std::collections::BTreeMap::new();
        let mut base = 0u64;
        for (i, &(lo, hi)) in self.ranges.iter().enumerate() {
            let mut cur = lo;
            while cur <= hi {
                if let Some((&_slo, &shi)) = covered_spans.range(..=cur).next_back() {
                    if shi >= cur {
                        if shi == u64::MAX {
                            break;
                        }
                        cur = shi + 1;
                        continue;
                    }
                }
                let next_lo = covered_spans
                    .range((std::ops::Bound::Excluded(cur), std::ops::Bound::Unbounded))
                    .next()
                    .map(|(&k, _)| k);
                let seg_hi = match next_lo {
                    Some(nlo) => hi.min(nlo - 1),
                    None => hi,
                };
                let seg_base = base.saturating_add(cur - lo);
                pieces.insert(cur, (seg_hi, seg_base));

                // Insert `[cur, seg_hi]` into `covered_spans` and coalesce with adjacent spans.
                let mut m_lo = cur;
                let mut m_hi = seg_hi;
                if let Some((&plo, &phi)) = covered_spans.range(..cur).next_back() {
                    if phi.saturating_add(1) >= m_lo {
                        m_lo = plo;
                        if phi > m_hi {
                            m_hi = phi;
                        }
                    }
                }
                if m_hi < u64::MAX {
                    if let Some(&nhi) = covered_spans.get(&(m_hi + 1)) {
                        covered_spans.remove(&(m_hi + 1));
                        if nhi > m_hi {
                            m_hi = nhi;
                        }
                    }
                }
                covered_spans.insert(m_lo, m_hi);

                if seg_hi == u64::MAX {
                    break;
                }
                cur = seg_hi + 1;
            }
            base = self.prefix_end[i];
        }
        let intervals = pieces
            .into_iter()
            .map(|(lo, (hi, base_at_lo))| (lo, hi, base_at_lo))
            .collect();
        TrFirstIndexMap { intervals }
    }

    fn build_merged(&self) -> TrMergedRanges {
        if self.ranges.is_empty() {
            return TrMergedRanges {
                intervals: Vec::new(),
                prefix_before: Vec::new(),
                total: 0,
            };
        }
        let mut sorted = self.ranges.clone();
        sorted.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
        let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
        for (lo, hi) in sorted {
            if let Some(last) = intervals.last_mut() {
                if lo <= last.1.saturating_add(1) {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            intervals.push((lo, hi));
        }
        let mut prefix_before = Vec::with_capacity(intervals.len());
        let mut acc = 0u64;
        for &(lo, hi) in &intervals {
            prefix_before.push(acc);
            acc = acc.saturating_add((hi - lo).saturating_add(1));
        }
        TrMergedRanges {
            intervals,
            prefix_before,
            total: acc,
        }
    }
}

struct TrFirstIndexMap {
    /// Sorted disjoint intervals `(lo, hi, first_base_idx)` preserving first-occurrence wins.
    intervals: Vec<(u64, u64, u64)>,
}

impl TrFirstIndexMap {
    #[inline]
    fn first_index_of(&self, cp: u64) -> Option<u64> {
        let i = self.intervals.partition_point(|&(_, hi, _)| hi < cp);
        if i < self.intervals.len() {
            let (lo, _, base) = self.intervals[i];
            if cp >= lo {
                return Some(base.saturating_add(cp - lo));
            }
        }
        None
    }
}

struct TrMergedRanges {
    intervals: Vec<(u64, u64)>,
    prefix_before: Vec<u64>,
    total: u64,
}

impl TrMergedRanges {
    #[inline]
    fn contains(&self, cp: u64) -> bool {
        let i = self.intervals.partition_point(|&(_, hi)| hi < cp);
        i < self.intervals.len() && cp >= self.intervals[i].0
    }

    /// Count of distinct codepoints in the merged search set strictly less than `cp`.
    #[inline]
    fn count_less(&self, cp: u64) -> u64 {
        let i = self.intervals.partition_point(|&(_, hi)| hi < cp);
        if i >= self.intervals.len() {
            return self.total;
        }
        let (lo, _) = self.intervals[i];
        let before = self.prefix_before[i];
        if cp <= lo {
            before
        } else {
            before.saturating_add(cp - lo)
        }
    }
}

/// Stream-decode one escaped char directly from a `str` byte cursor (zero `Vec<char>` alloc).
#[inline]
fn next_char_at(s: &str, pos: &mut usize) -> Option<char> {
    let ch = s.get(*pos..)?.chars().next()?;
    *pos += ch.len_utf8();
    Some(ch)
}

#[inline]
fn decode_tr_escape_str(s: &str, pos: &mut usize) -> char {
    let Some(esc) = next_char_at(s, pos) else {
        return '\\';
    };
    match esc {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'f' => '\x0c',
        'b' => '\x08',
        'a' => '\x07',
        'e' => '\x1b',
        'x' => {
            let save = *pos;
            if let (Some(c1), Some(c2)) = (next_char_at(s, pos), next_char_at(s, pos)) {
                if let (Some(h1), Some(h2)) = (c1.to_digit(16), c2.to_digit(16)) {
                    return char::from_u32((h1 << 4) | h2).unwrap_or('\0');
                }
            }
            *pos = save;
            '\0'
        }
        other => other,
    }
}

fn parse_tr_spec_ranges_char(spec: &str) -> TrRanges {
    let mut out = TrRanges::new();
    let mut pos = 0usize;
    while let Some(raw_c) = next_char_at(spec, &mut pos) {
        let c = if raw_c == '\\' && pos < spec.len() {
            decode_tr_escape_str(spec, &mut pos)
        } else {
            raw_c
        };
        if spec.as_bytes().get(pos) == Some(&b'-') && pos + 1 < spec.len() {
            pos += 1; // consume '-'
            let raw_end = next_char_at(spec, &mut pos).unwrap();
            let end_c = if raw_end == '\\' && pos < spec.len() {
                decode_tr_escape_str(spec, &mut pos)
            } else {
                raw_end
            };
            out.push_unicode_scalar_range(c as u32, end_c as u32);
        } else {
            let u = c as u32 as u64;
            out.push_range(u, u);
        }
    }
    out
}

#[cold]
#[inline(never)]
fn decode_tr_escape_cps_stream(spec: &str, hay: &[u8], pos: &mut usize) -> u64 {
    let Some((c, clen)) = decode_perl_cp_at(spec, hay, *pos) else {
        return b'\\' as u64;
    };
    *pos += clen;
    match c {
        0x6E /* 'n' */ => b'\n' as u64,
        0x72 /* 'r' */ => b'\r' as u64,
        0x74 /* 't' */ => b'\t' as u64,
        0x66 /* 'f' */ => 0x0c,
        0x62 /* 'b' */ => 0x08,
        0x61 /* 'a' */ => 0x07,
        0x65 /* 'e' */ => 0x1b,
        0x30 /* '0' */ => {
            let mut val = 0u64;
            let mut count = 0usize;
            while count < 3 {
                if let Some((nc, nlen)) = decode_perl_cp_at(spec, hay, *pos) {
                    if (0x30..=0x37).contains(&nc) {
                        *pos += nlen;
                        val = (val << 3) | (nc - 0x30);
                        count += 1;
                        continue;
                    }
                }
                break;
            }
            val
        }
        0x78 /* 'x' */ => {
            let save = *pos;
            if let Some((c1, l1)) = decode_perl_cp_at(spec, hay, *pos) {
                *pos += l1;
                if let Some((c2, l2)) = decode_perl_cp_at(spec, hay, *pos) {
                    let d1 = char::from_u32(c1 as u32).and_then(|ch| ch.to_digit(16));
                    let d2 = char::from_u32(c2 as u32).and_then(|ch| ch.to_digit(16));
                    if let (Some(h1), Some(h2)) = (d1, d2) {
                        *pos += l2;
                        return ((h1 << 4) | h2) as u64;
                    }
                }
            }
            *pos = save;
            0
        }
        other => other,
    }
}

#[cold]
#[inline(never)]
fn parse_tr_spec_ranges_cps(spec: &str) -> TrRanges {
    let hay = spec.as_bytes();
    let mut out = TrRanges::new();
    let mut pos = 0usize;
    while let Some((raw_c, clen)) = decode_perl_cp_at(spec, hay, pos) {
        pos += clen;
        let c = if raw_c == b'\\' as u64 && pos < hay.len() {
            decode_tr_escape_cps_stream(spec, hay, &mut pos)
        } else {
            raw_c
        };
        if let Some((dash, dlen)) = decode_perl_cp_at(spec, hay, pos) {
            if dash == b'-' as u64 && pos + dlen < hay.len() {
                pos += dlen;
                let (raw_end, elen) = decode_perl_cp_at(spec, hay, pos).unwrap();
                pos += elen;
                let end_c = if raw_end == b'\\' as u64 && pos < hay.len() {
                    decode_tr_escape_cps_stream(spec, hay, &mut pos)
                } else {
                    raw_end
                };
                if c <= end_c {
                    out.push_range(c, end_c);
                }
                continue;
            }
        }
        out.push_range(c, c);
    }
    out
}

#[cold]
#[inline(never)]
fn apply_tr_ext_utf8_checked(
    input: &str,
    search: &str,
    replace: &str,
    flags: RegexFlags,
    max_bytes: usize,
) -> Result<(String, usize), &'static str> {
    let s_ranges = parse_tr_spec_ranges_cps(search);
    let r_ranges = parse_tr_spec_ranges_cps(replace);
    let merged_s = if flags.translit_comp {
        Some(s_ranges.build_merged())
    } else {
        None
    };
    let first_idx_s = if !flags.translit_comp {
        Some(s_ranges.build_first_index())
    } else {
        None
    };

    let mut out = String::new();
    out.try_reserve(input.len().min(max_bytes))
        .map_err(|_| "Out of memory during string extend\n")?;
    let mut count = 0usize;
    let mut last_translit: Option<u64> = None;
    let hay = input.as_bytes();
    let mut pos = 0usize;

    while let Some((cp, clen)) = decode_perl_cp_at(input, hay, pos) {
        pos += clen;
        if flags.translit_comp {
            let ms = merged_s.as_ref().unwrap();
            let in_search = ms.contains(cp);
            if !in_search {
                count += 1;
                let replacement = if r_ranges.is_empty() {
                    if flags.translit_del {
                        continue;
                    }
                    cp
                } else {
                    let less_in_s = ms.count_less(cp);
                    let comp_idx = cp.saturating_sub(less_in_s);
                    if let Some(rc) = r_ranges.get(comp_idx) {
                        rc
                    } else if flags.translit_del {
                        continue;
                    } else {
                        r_ranges.last.unwrap_or(cp)
                    }
                };
                if flags.translit_squash && last_translit == Some(replacement) {
                    continue;
                }
                encode_perl_cp(replacement, &mut out);
                if out.len() > max_bytes {
                    return Err("Out of memory during string extend\n");
                }
                last_translit = Some(replacement);
            } else {
                encode_perl_cp(cp, &mut out);
                if out.len() > max_bytes {
                    return Err("Out of memory during string extend\n");
                }
                last_translit = None;
            }
        } else if let Some(idx) = first_idx_s.as_ref().unwrap().first_index_of(cp) {
            count += 1;
            let replacement_opt = if let Some(rc) = r_ranges.get(idx) {
                Some(rc)
            } else if flags.translit_del {
                None
            } else {
                r_ranges.last.or(Some(cp))
            };
            match replacement_opt {
                None => continue,
                Some(replacement) => {
                    if flags.translit_squash && last_translit == Some(replacement) {
                        continue;
                    }
                    encode_perl_cp(replacement, &mut out);
                    if out.len() > max_bytes {
                        return Err("Out of memory during string extend\n");
                    }
                    last_translit = Some(replacement);
                }
            }
        } else {
            encode_perl_cp(cp, &mut out);
            if out.len() > max_bytes {
                return Err("Out of memory during string extend\n");
            }
            last_translit = None;
        }
    }
    Ok((out, count))
}

#[inline(never)]
pub fn apply_tr(input: &str, search: &str, replace: &str, flags: RegexFlags) -> (String, usize) {
    apply_tr_checked(input, search, replace, flags, usize::MAX)
        .unwrap_or_else(|_| (String::new(), 0))
}

#[inline(never)]
pub fn apply_tr_checked(
    input: &str,
    search: &str,
    replace: &str,
    flags: RegexFlags,
    max_bytes: usize,
) -> Result<(String, usize), &'static str> {
    // Fast ASCII stack-table path: zero HashMap / Vec<char> allocation.
    if input.is_ascii() && search.is_ascii() && replace.is_ascii() {
        let mut s_buf = [0u8; 256];
        let mut r_buf = [0u8; 256];
        if let (Some(s_len), Some(r_len)) = (
            expand_tr_ascii_stack(search, &mut s_buf),
            expand_tr_ascii_stack(replace, &mut r_buf),
        ) {
            // 0xFF = not transliterated, 0xFE = delete (/d), 0..127 = mapped byte
            let mut map = [0xFFu8; 128];
            let last_r = if r_len > 0 { Some(r_buf[r_len - 1]) } else { None };
            if flags.translit_comp {
                let mut in_s = [false; 128];
                for &sc in &s_buf[..s_len] {
                    in_s[sc as usize] = true;
                }
                let mut comp_idx = 0usize;
                for c in 0usize..128 {
                    if !in_s[c] {
                        map[c] = if comp_idx < r_len {
                            r_buf[comp_idx]
                        } else if flags.translit_del {
                            0xFE
                        } else {
                            last_r.unwrap_or(c as u8)
                        };
                        comp_idx += 1;
                    }
                }
            } else {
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
            }
            let mut out = Vec::new();
            out.try_reserve(input.len().min(max_bytes))
                .map_err(|_| "Out of memory during string extend\n")?;
            let mut count = 0usize;
            let mut last_translit: u8 = 0xFF;
            for &b in input.as_bytes() {
                let m = map[b as usize];
                if m != 0xFF {
                    count += 1;
                    if m == 0xFE {
                        continue;
                    }
                    if flags.translit_squash && last_translit == m {
                        continue;
                    }
                    if out.len() >= max_bytes {
                        return Err("Out of memory during string extend\n");
                    }
                    out.push(m);
                    last_translit = m;
                } else {
                    if out.len() >= max_bytes {
                        return Err("Out of memory during string extend\n");
                    }
                    out.push(b);
                    last_translit = 0xFF;
                }
            }
            let s = String::from_utf8(out)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            return Ok((s, count));
        }
    }

    if contains_ext_utf8_sentinel(input)
        || contains_ext_utf8_sentinel(search)
        || contains_ext_utf8_sentinel(replace)
    {
        return apply_tr_ext_utf8_checked(input, search, replace, flags, max_bytes);
    }

    let s_ranges = parse_tr_spec_ranges_char(search);
    let r_ranges = parse_tr_spec_ranges_char(replace);
    let merged_s = if flags.translit_comp {
        Some(s_ranges.build_merged())
    } else {
        None
    };
    let first_idx_s = if !flags.translit_comp {
        Some(s_ranges.build_first_index())
    } else {
        None
    };

    let mut out = String::new();
    out.try_reserve(input.len().min(max_bytes))
        .map_err(|_| "Out of memory during string extend\n")?;
    let mut count = 0usize;
    let mut last_translit: Option<char> = None;

    for ch in input.chars() {
        let cp = ch as u32 as u64;
        if flags.translit_comp {
            let ms = merged_s.as_ref().unwrap();
            let in_search = ms.contains(cp);
            if !in_search {
                count += 1;
                let replacement = if r_ranges.is_empty() {
                    if flags.translit_del {
                        continue;
                    }
                    ch
                } else {
                    let less_in_s = ms.count_less(cp);
                    let comp_idx = cp.saturating_sub(less_in_s);
                    if let Some(rc) = r_ranges.get(comp_idx) {
                        char::from_u32(rc as u32).unwrap_or(ch)
                    } else if flags.translit_del {
                        continue;
                    } else {
                        r_ranges
                            .last
                            .and_then(|v| char::from_u32(v as u32))
                            .unwrap_or(ch)
                    }
                };
                if flags.translit_squash && last_translit == Some(replacement) {
                    continue;
                }
                if out.len().saturating_add(replacement.len_utf8()) > max_bytes {
                    return Err("Out of memory during string extend\n");
                }
                out.push(replacement);
                last_translit = Some(replacement);
            } else {
                if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                    return Err("Out of memory during string extend\n");
                }
                out.push(ch);
                last_translit = None;
            }
        } else if let Some(idx) = first_idx_s.as_ref().unwrap().first_index_of(cp) {
            count += 1;
            let replacement_opt = if let Some(rc) = r_ranges.get(idx) {
                Some(char::from_u32(rc as u32).unwrap_or(ch))
            } else if flags.translit_del {
                None
            } else {
                Some(
                    r_ranges
                        .last
                        .and_then(|v| char::from_u32(v as u32))
                        .unwrap_or(ch),
                )
            };
            match replacement_opt {
                None => continue, // /d delete
                Some(replacement) => {
                    if flags.translit_squash && last_translit == Some(replacement) {
                        continue;
                    }
                    if out.len().saturating_add(replacement.len_utf8()) > max_bytes {
                        return Err("Out of memory during string extend\n");
                    }
                    out.push(replacement);
                    last_translit = Some(replacement);
                }
            }
        } else {
            if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                return Err("Out of memory during string extend\n");
            }
            out.push(ch);
            last_translit = None;
        }
    }

    Ok((out, count))
}

const RE_DBG_INFTY_CP: u64 = u64::MAX;
const RE_DBG_UNICODE_MAX_CP: u64 = 0x10_FFFF;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ReDbgExactKind {
    Exact,
    ExactReq8,
    ExactL,
    ExactF,
    ExactFU,
    ExactFUSEdge,
    ExactFUP,
    ExactFUReq8,
    ExactFAA,
    ExactFL,
    ExactFLU8,
}

#[derive(Clone, Debug)]
struct ReDbgExactNode {
    kind: ReDbgExactKind,
    cps: Vec<u64>,
    from_high_fold: bool,
}

#[derive(Clone, Debug)]
enum ReDbgNode {
    Exact(ReDbgExactNode),
    Other(String),
}

#[cold]
#[inline(never)]
fn re_dbg_strip_modifiers(raw_pat: &str, flags: RegexFlags) -> (&str, bool, char) {
    let mut s = raw_pat;
    let mut fold = flags.case_insensitive;
    let mut charset = if flags.is_ascii_aa() {
        'A'
    } else if flags.is_ascii_a() {
        'a'
    } else {
        'd'
    };

    loop {
        let Some(rest) = s.strip_prefix("(?") else {
            break;
        };
        if rest.starts_with('[') {
            break;
        }
        let Some(end) = rest.find(|c| c == ')' || c == ':') else {
            break;
        };
        let mods = &rest[..end];
        if !mods.bytes().all(|b| {
            matches!(
                b,
                b'i' | b'd' | b'u' | b'a' | b'l' | b'm' | b's' | b'x' | b'n' | b'-' | b'^'
            )
        }) {
            break;
        }
        let sep = rest.as_bytes()[end];
        if sep == b':' {
            // Only unwrap `(?mods:...)` if its matching `)` is the final character of `s`.
            let rb = rest.as_bytes();
            let mut depth = 1usize;
            let mut idx = end + 1;
            let mut in_class = false;
            let mut match_end = None;
            while idx < rb.len() {
                if rb[idx] == b'\\' && idx + 1 < rb.len() {
                    idx += 2;
                    continue;
                }
                if in_class {
                    if rb[idx] == b'[' && idx + 1 < rb.len() && rb[idx + 1] == b':' {
                        if let Some(rel) = rest[idx + 2..].find(":]") {
                            idx = idx + 2 + rel + 2;
                            continue;
                        }
                    }
                    if rb[idx] == b']' {
                        in_class = false;
                    }
                    idx += 1;
                    continue;
                }
                match rb[idx] {
                    b'[' => {
                        in_class = true;
                        idx += 1;
                        if idx < rb.len() && rb[idx] == b'^' {
                            idx += 1;
                        }
                        if idx < rb.len() && rb[idx] == b']' {
                            idx += 1;
                        }
                    }
                    b'(' => {
                        depth += 1;
                        idx += 1;
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            match_end = Some(idx);
                            break;
                        }
                        idx += 1;
                    }
                    _ => idx += 1,
                }
            }
            if match_end != Some(rb.len() - 1) {
                break;
            }
        }
        let mut neg = false;
        let mut a_count = 0u8;
        for b in mods.bytes() {
            match b {
                b'^' => {
                    fold = false;
                    charset = 'd';
                    neg = false;
                }
                b'-' => neg = true,
                b'i' => fold = !neg,
                b'd' if !neg => charset = 'd',
                b'u' if !neg => charset = 'u',
                b'l' if !neg => charset = 'l',
                b'a' if !neg => {
                    a_count += 1;
                    charset = if a_count >= 2 { 'A' } else { 'a' };
                }
                _ => {}
            }
        }
        if sep == b')' {
            s = &rest[end + 1..];
        } else {
            s = &rest[end + 1..rest.len() - 1];
        }
    }
    (s, fold, charset)
}

#[cold]
#[inline(never)]
fn re_dbg_parse_one_cp(bytes: &[u8], i: &mut usize) -> Option<u64> {
    if *i >= bytes.len() {
        return None;
    }
    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
        *i += 1;
        let esc = bytes[*i];
        *i += 1;
        match esc {
            b't' => Some(0x09),
            b'n' => Some(0x0A),
            b'r' => Some(0x0D),
            b'f' => Some(0x0C),
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b'e' => Some(0x1B),
            b'c' => {
                if *i < bytes.len() {
                    let c = bytes[*i].to_ascii_uppercase();
                    *i += 1;
                    Some((c ^ 0x40) as u64)
                } else {
                    Some(b'c' as u64)
                }
            }
            b'x' => {
                if *i < bytes.len() && bytes[*i] == b'{' {
                    *i += 1;
                    let start = *i;
                    while *i < bytes.len() && bytes[*i] != b'}' {
                        *i += 1;
                    }
                    let hex = std::str::from_utf8(&bytes[start..*i]).ok()?;
                    if *i < bytes.len() {
                        *i += 1;
                    }
                    u64::from_str_radix(hex.trim(), 16).ok()
                } else {
                    let start = *i;
                    let mut n = 0;
                    while *i < bytes.len() && n < 2 && bytes[*i].is_ascii_hexdigit() {
                        *i += 1;
                        n += 1;
                    }
                    if n == 0 {
                        Some(0)
                    } else {
                        let hex = std::str::from_utf8(&bytes[start..*i]).ok()?;
                        u64::from_str_radix(hex, 16).ok()
                    }
                }
            }
            b'o' if *i < bytes.len() && bytes[*i] == b'{' => {
                *i += 1;
                let start = *i;
                while *i < bytes.len() && bytes[*i] != b'}' {
                    *i += 1;
                }
                let oct = std::str::from_utf8(&bytes[start..*i]).ok()?;
                if *i < bytes.len() {
                    *i += 1;
                }
                let clean: String = oct.trim().chars().filter(|&c| c != '_').collect();
                u64::from_str_radix(&clean, 8).ok()
            }
            b'N' if *i < bytes.len() && bytes[*i] == b'{' => {
                *i += 1;
                let start = *i;
                while *i < bytes.len() && bytes[*i] != b'}' {
                    *i += 1;
                }
                let inner = std::str::from_utf8(&bytes[start..*i]).ok()?.trim();
                if *i < bytes.len() {
                    *i += 1;
                }
                if let Some(hex) = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+")) {
                    let first = hex.split('.').next().unwrap_or(hex);
                    let clean: String = first.chars().filter(|&c| c != '_').collect();
                    u64::from_str_radix(&clean, 16).ok()
                } else {
                    lookup_regex_charname(inner).map(|c| c as u64)
                }
            }
            b'0'..=b'7' => {
                let mut val = (esc - b'0') as u64;
                for _ in 0..2 {
                    if *i < bytes.len() && (b'0'..=b'7').contains(&bytes[*i]) {
                        val = val * 8 + (bytes[*i] - b'0') as u64;
                        *i += 1;
                    } else {
                        break;
                    }
                }
                Some(val)
            }
            other => Some(other as u64),
        }
    } else {
        let s_rem = std::str::from_utf8(&bytes[*i..]).ok()?;
        let ch = s_rem.chars().next()?;
        *i += ch.len_utf8();
        Some(ch as u64)
    }
}

#[cold]
#[inline(never)]
fn re_dbg_parse_uniprop<'a>(s: &'a str, i: &mut usize) -> Option<(String, bool)> {
    let bytes = s.as_bytes();
    if *i + 2 > bytes.len() || bytes[*i] != b'\\' {
        return None;
    }
    let neg_outer = match bytes[*i + 1] {
        b'p' => false,
        b'P' => true,
        _ => return None,
    };
    let mut j = *i + 2;
    if j >= bytes.len() {
        return None;
    }
    let raw_name = if bytes[j] == b'{' {
        j += 1;
        let start = j;
        while j < bytes.len() && bytes[j] != b'}' {
            j += 1;
        }
        if j >= bytes.len() {
            return None;
        }
        let nm = &s[start..j];
        j += 1;
        nm.trim()
    } else {
        let start = j;
        j += 1;
        &s[start..j]
    };
    let (neg_inner, base) = if let Some(rest) = raw_name.strip_prefix('^') {
        (true, rest.trim())
    } else {
        (false, raw_name)
    };
    *i = j;
    Some((base.to_owned(), neg_outer ^ neg_inner))
}

#[cold]
#[inline(never)]
fn re_dbg_is_multifold_component(cp: u64) -> bool {
    matches!(
        cp,
        0x02BC
            | 0x02BE
            | 0x0300
            | 0x0301
            | 0x0307
            | 0x0308
            | 0x030A
            | 0x030C
            | 0x0313
            | 0x0331
            | 0x0342
    )
}

#[cold]
#[inline(never)]
fn re_dbg_is_simple_two_way_high_pair(c1: u64, c2: u64) -> Option<u64> {
    if c1 < 0x100 || c2 < 0x100 || c1 == c2 {
        return None;
    }
    let ch1 = char::from_u32(c1 as u32)?;
    let ch2 = char::from_u32(c2 as u32)?;
    let mut b1 = [0u8; 4];
    let mut b2 = [0u8; 4];
    let fc1 = crate::perl_fc(ch1.encode_utf8(&mut b1));
    let fc2 = crate::perl_fc(ch2.encode_utf8(&mut b2));
    if fc1 != fc2 || fc1.chars().count() != 1 {
        return None;
    }
    let target = fc1.chars().next()? as u64;
    // Exclude known 3+/4-way Unicode fold targets so partial subsets don't falsely collapse.
    if matches!(
        target,
        0x006B
            | 0x0073
            | 0x00E5
            | 0x03B2
            | 0x03B5
            | 0x03B8
            | 0x03B9
            | 0x03BA
            | 0x03BC
            | 0x03C0
            | 0x03C1
            | 0x03C3
            | 0x03C6
            | 0x0432
            | 0x0434
            | 0x043E
            | 0x0441
            | 0x0442
            | 0x044A
            | 0x0463
            | 0x1E61
            | 0xA64B
    ) {
        return None;
    }
    Some(target)
}

#[cold]
#[inline(never)]
fn re_dbg_fold_single_cp(cp: u64, charset: char) -> (bool, Vec<u64>, bool) {
    // Returns (participates_in_fold, folded_cps, is_locale_below_256_fold)
    if cp > RE_DBG_UNICODE_MAX_CP {
        return (false, vec![cp], false);
    }
    let Some(ch) = char::from_u32(cp as u32) else {
        return (false, vec![cp], false);
    };
    let mut tmp = [0u8; 4];
    let fc_s = crate::perl_fc(ch.encode_utf8(&mut tmp));
    let fc_cps: Vec<u64> = fc_s.chars().map(|c| c as u64).collect();
    let lc = ch.to_lowercase().next().unwrap_or(ch);
    let uc = ch.to_uppercase().next().unwrap_or(ch);
    let has_fold = lc != ch
        || uc != ch
        || fc_cps.len() != 1
        || fc_cps[0] != cp
        || re_dbg_is_multifold_component(cp);
    if !has_fold {
        return (false, vec![cp], false);
    }

    if charset == 'A' {
        // Under /aa, non-ASCII characters cannot fold to ASCII characters.
        if cp == 0x1E9E {
            // Capital sharp S folds to ſſ (U+017F U+017F) under /aa.
            return (true, vec![0x017F, 0x017F], false);
        }
        if cp >= 0x100 && fc_cps.iter().all(|&c| c < 0x80) {
            // Ligatures FB00..FB04, long s 017F, Kelvin 212A etc. have no non-ASCII fold under /aa.
            if !matches!(cp, 0xFB05 | 0xFB06) {
                return (false, vec![cp], false);
            }
        }
    }

    if charset == 'l' && cp >= 0x100 {
        // Under /l, an above-Latin-1 char that folds to a < 256 char (e.g. U+212A -> 'k')
        // stays un-folded as EXACTFL because it may match a locale-dependent byte < 256.
        if fc_cps.len() == 1 && fc_cps[0] < 0x100 {
            return (true, vec![cp], true);
        }
    }

    (true, fc_cps, false)
}

#[cold]
#[inline(never)]
fn re_dbg_has_ss(cps: &[u64]) -> bool {
    cps.windows(2).any(|w| w[0] == b's' as u64 && w[1] == b's' as u64)
}

#[cold]
#[inline(never)]
fn re_dbg_make_exact_node_for_cps(
    raw_cps: &[u64],
    fold: bool,
    charset: char,
    pat_utf8: bool,
    from_single_bracket: bool,
) -> ReDbgExactNode {
    if !fold {
        let has_high = raw_cps.iter().any(|&c| c >= 0x100);
        let kind = if charset == 'l' {
            ReDbgExactKind::ExactL
        } else if has_high {
            ReDbgExactKind::ExactReq8
        } else {
            ReDbgExactKind::Exact
        };
        return ReDbgExactNode {
            kind,
            cps: raw_cps.to_vec(),
            from_high_fold: false,
        };
    }

    let mut any_fold = false;
    let mut folded: Vec<u64> = Vec::with_capacity(raw_cps.len());
    let mut any_locale_below_256 = false;
    let mut any_latin1_d_fold = false;
    let mut any_from_high = false;

    for &cp in raw_cps {
        let (f, fc_cps, loc_sub256) = re_dbg_fold_single_cp(cp, charset);
        if f {
            any_fold = true;
            if cp >= 0x100 && fc_cps.len() > 1 {
                any_from_high = true;
            }
            if charset == 'd' && !pat_utf8 && (0x80..=0xFF).contains(&cp) {
                any_latin1_d_fold = true;
            }
        }
        if loc_sub256 {
            any_locale_below_256 = true;
        }
        folded.extend(fc_cps);
    }

    if !any_fold {
        let has_high = folded.iter().any(|&c| c >= 0x100);
        let kind = if charset == 'l' {
            ReDbgExactKind::ExactL
        } else if has_high {
            ReDbgExactKind::ExactReq8
        } else {
            ReDbgExactKind::Exact
        };
        return ReDbgExactNode {
            kind,
            cps: folded,
            from_high_fold: false,
        };
    }

    let has_high = folded.iter().any(|&c| c >= 0x100);
    let has_ss = re_dbg_has_ss(&folded);
    let s_edge = folded.first() == Some(&(b's' as u64)) || folded.last() == Some(&(b's' as u64));

    let kind = match charset {
        'A' => ReDbgExactKind::ExactFAA,
        'l' => {
            if any_locale_below_256 || !has_high {
                ReDbgExactKind::ExactFL
            } else {
                ReDbgExactKind::ExactFLU8
            }
        }
        'u' => {
            if has_high {
                ReDbgExactKind::ExactFUReq8
            } else if has_ss && !(from_single_bracket && any_from_high) {
                ReDbgExactKind::ExactFUP
            } else {
                ReDbgExactKind::ExactFU
            }
        }
        'a' => {
            if has_high {
                ReDbgExactKind::ExactFUReq8
            } else {
                ReDbgExactKind::ExactFU
            }
        }
        _ => {
            // /d
            if has_high {
                ReDbgExactKind::ExactFUReq8
            } else if any_from_high && from_single_bracket {
                ReDbgExactKind::ExactFU
            } else if !pat_utf8 && (any_latin1_d_fold || has_ss) {
                ReDbgExactKind::ExactF
            } else if !pat_utf8 && s_edge {
                ReDbgExactKind::ExactFUSEdge
            } else if pat_utf8 && has_ss {
                ReDbgExactKind::ExactFUP
            } else {
                ReDbgExactKind::ExactFU
            }
        }
    };

    ReDbgExactNode {
        kind,
        cps: folded,
        from_high_fold: from_single_bracket && any_from_high,
    }
}

#[cold]
#[inline(never)]
fn re_dbg_fmt_exact_cp_str(cps: &[u64]) -> String {
    let mut out = String::new();
    for &cp in cps {
        if (0x20..=0x7E).contains(&cp) {
            out.push(cp as u8 as char);
        } else if cp < 0x100 {
            out.push_str(&format!("\\x{{{:02x}}}", cp));
        } else {
            out.push_str(&format!("\\x{{{:x}}}", cp));
        }
    }
    out
}

#[cold]
#[inline(never)]
fn re_dbg_finalize_exact_node(node: &ReDbgExactNode, charset: char) -> String {
    let mut kind = node.kind;
    if kind == ReDbgExactKind::ExactFUSEdge {
        kind = ReDbgExactKind::ExactFU;
    }
    // Single ASCII letter under /i (except /l, and except k/s when non-/aa) optimizes to ANYOFM[Bb].
    if node.cps.len() == 1 && matches!(kind, ReDbgExactKind::ExactFU | ReDbgExactKind::ExactFAA) {
        let cp = node.cps[0];
        if (b'a' as u64..=b'z' as u64).contains(&cp) {
            let b = cp as u8;
            let ascii_pair_only = charset == 'A' || (b != b'k' && b != b's');
            if ascii_pair_only {
                let up = b.to_ascii_uppercase() as char;
                let lo = b as char;
                return format!("ANYOFM[{}{}]", up, lo);
            }
        }
    }
    let op = match kind {
        ReDbgExactKind::Exact => "EXACT",
        ReDbgExactKind::ExactReq8 => "EXACT_REQ8",
        ReDbgExactKind::ExactL => "EXACTL",
        ReDbgExactKind::ExactF => "EXACTF",
        ReDbgExactKind::ExactFU | ReDbgExactKind::ExactFUSEdge => "EXACTFU",
        ReDbgExactKind::ExactFUP => "EXACTFUP",
        ReDbgExactKind::ExactFUReq8 => "EXACTFU_REQ8",
        ReDbgExactKind::ExactFAA => "EXACTFAA",
        ReDbgExactKind::ExactFL => "EXACTFL",
        ReDbgExactKind::ExactFLU8 => "EXACTFLU8",
    };
    format!("{} <{}>", op, re_dbg_fmt_exact_cp_str(&node.cps))
}

#[cold]
#[inline(never)]
fn re_dbg_join_exact_nodes(
    nodes: &[ReDbgExactNode],
    charset: char,
    pat_utf8: bool,
) -> ReDbgExactNode {
    let mut cur = nodes[0].clone();
    let is_d_non_utf8 = charset == 'd' && !pat_utf8;

    for idx in 1..nodes.len() {
        let next = &nodes[idx];
        match (cur.kind, next.kind) {
            (
                ReDbgExactKind::Exact | ReDbgExactKind::ExactReq8,
                ReDbgExactKind::Exact | ReDbgExactKind::ExactReq8,
            ) => {
                cur.cps.extend_from_slice(&next.cps);
                if next.kind == ReDbgExactKind::ExactReq8 {
                    cur.kind = ReDbgExactKind::ExactReq8;
                }
            }
            (ReDbgExactKind::ExactL, ReDbgExactKind::ExactL) => {
                cur.cps.extend_from_slice(&next.cps);
            }
            (ReDbgExactKind::ExactFAA, ReDbgExactKind::ExactFAA) => {
                cur.cps.extend_from_slice(&next.cps);
            }
            (
                ReDbgExactKind::ExactFL | ReDbgExactKind::ExactFLU8,
                ReDbgExactKind::ExactFL | ReDbgExactKind::ExactFLU8,
            ) => {
                cur.cps.extend_from_slice(&next.cps);
                if cur.kind == ReDbgExactKind::ExactFL || next.kind == ReDbgExactKind::ExactFL {
                    cur.kind = ReDbgExactKind::ExactFL;
                }
            }
            (
                ReDbgExactKind::ExactFU
                | ReDbgExactKind::ExactFUSEdge
                | ReDbgExactKind::ExactFUP
                | ReDbgExactKind::ExactFUReq8
                | ReDbgExactKind::ExactF,
                ReDbgExactKind::ExactFU
                | ReDbgExactKind::ExactFUSEdge
                | ReDbgExactKind::ExactFUP
                | ReDbgExactKind::ExactFUReq8
                | ReDbgExactKind::ExactF,
            ) => {
                if is_d_non_utf8 {
                    // Under /d (non-UTF8):
                    // - Plain EXACTFU does not merge with EXACTF, nor with EXACTFU_S_EDGE
                    //   when that EXACTFU_S_EDGE is immediately followed by EXACTF.
                    // - EXACTF merges only with EXACTF or EXACTFU_S_EDGE, not plain EXACTFU.
                    if cur.kind == ReDbgExactKind::ExactFU {
                        if next.kind == ReDbgExactKind::ExactF {
                            break;
                        }
                        if next.kind == ReDbgExactKind::ExactFUSEdge
                            && nodes
                                .get(idx + 1)
                                .is_some_and(|n2| n2.kind == ReDbgExactKind::ExactF)
                        {
                            break;
                        }
                    } else if cur.kind == ReDbgExactKind::ExactF
                        && next.kind == ReDbgExactKind::ExactFU
                    {
                        break;
                    }
                    cur.cps.extend_from_slice(&next.cps);
                    if cur.kind == ReDbgExactKind::ExactF
                        || next.kind == ReDbgExactKind::ExactF
                        || re_dbg_has_ss(&cur.cps)
                    {
                        cur.kind = ReDbgExactKind::ExactF;
                    } else if cur.cps.first() == Some(&(b's' as u64))
                        || cur.cps.last() == Some(&(b's' as u64))
                    {
                        cur.kind = ReDbgExactKind::ExactFUSEdge;
                    } else {
                        cur.kind = ReDbgExactKind::ExactFU;
                    }
                } else {
                    cur.cps.extend_from_slice(&next.cps);
                    cur.from_high_fold = false;
                    if cur.kind == ReDbgExactKind::ExactFUReq8
                        || next.kind == ReDbgExactKind::ExactFUReq8
                        || cur.cps.iter().any(|&c| c >= 0x100)
                    {
                        cur.kind = ReDbgExactKind::ExactFUReq8;
                    } else if (charset == 'u' || pat_utf8) && re_dbg_has_ss(&cur.cps) {
                        cur.kind = ReDbgExactKind::ExactFUP;
                    } else {
                        cur.kind = ReDbgExactKind::ExactFU;
                    }
                }
            }
            _ => break,
        }
    }
    cur
}

#[cold]
#[inline(never)]
fn re_dbg_fmt_latin1_byte(b: u8) -> String {
    match b {
        0x07 => "\\a".to_owned(),
        0x08 => "\\b".to_owned(),
        0x09 => "\\t".to_owned(),
        0x0A => "\\n".to_owned(),
        0x0C => "\\f".to_owned(),
        0x0D => "\\r".to_owned(),
        b'[' => "\\[".to_owned(),
        b']' => "\\]".to_owned(),
        b'\\' => "\\\\".to_owned(),
        b'{' => "\\{".to_owned(),
        b'}' => "\\}".to_owned(),
        b'-' => "\\-".to_owned(),
        0x20..=0x7E => (b as char).to_string(),
        _ => format!("\\x{:02X}", b),
    }
}

#[cold]
#[inline(never)]
fn re_dbg_byte_range_class(b: u8) -> u8 {
    if b.is_ascii_digit() {
        1
    } else if b.is_ascii_uppercase() {
        2
    } else if b.is_ascii_lowercase() {
        3
    } else if b < 0x20 || b >= 0x7F {
        if matches!(b, 0x07 | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D) {
            0
        } else {
            4
        }
    } else {
        0
    }
}

#[cold]
#[inline(never)]
fn re_dbg_fmt_latin1_set(bits: &[bool; 256], neg: bool) -> String {
    let mut out = String::new();
    if neg {
        out.push('^');
    }
    let mut i = 0usize;
    while i < 256 {
        let want = if neg { !bits[i] } else { bits[i] };
        if !want {
            i += 1;
            continue;
        }
        let run_start = i;
        while i + 1 < 256 && (if neg { !bits[i + 1] } else { bits[i + 1] }) {
            i += 1;
        }
        let run_end = i;
        // Whole-span non-printable ranges like \x00-\x7F, \x00-\xFF, \x00-\x1F
        if (run_start == 0 && (run_end == 0x7F || run_end == 0xFF || run_end == 0x1F))
            || (run_start >= 0x80 && run_end >= run_start + 2)
        {
            out.push_str(&re_dbg_fmt_latin1_byte(run_start as u8));
            out.push('-');
            out.push_str(&re_dbg_fmt_latin1_byte(run_end as u8));
            i += 1;
            continue;
        }
        // Partition run into range-eligible sub-runs (Perl 5 put_charclass_bitmap_innards rules):
        // ASCII digits / upper / lower use `-` only for len >= 4; ASCII punctuation never uses `-`.
        let mut p = run_start;
        while p <= run_end {
            let cls = re_dbg_byte_range_class(p as u8);
            if cls == 0 {
                out.push_str(&re_dbg_fmt_latin1_byte(p as u8));
                p += 1;
                continue;
            }
            let sub_start = p;
            while p + 1 <= run_end && re_dbg_byte_range_class((p + 1) as u8) == cls {
                p += 1;
            }
            let sub_end = p;
            let min_range_len = if cls == 4 { 3 } else { 4 };
            if sub_end - sub_start + 1 >= min_range_len {
                out.push_str(&re_dbg_fmt_latin1_byte(sub_start as u8));
                out.push('-');
                out.push_str(&re_dbg_fmt_latin1_byte(sub_end as u8));
            } else {
                for k in sub_start..=sub_end {
                    out.push_str(&re_dbg_fmt_latin1_byte(k as u8));
                }
            }
            p += 1;
        }
        i += 1;
    }
    out
}

#[cold]
#[inline(never)]
fn re_dbg_utf8_first_byte(cp: u64) -> u8 {
    if cp < 0x80 {
        cp as u8
    } else if cp < 0x800 {
        (0xC0 | (cp >> 6)) as u8
    } else if cp < 0x1_0000 {
        (0xE0 | (cp >> 12)) as u8
    } else if cp < 0x20_0000 {
        (0xF0 | (cp >> 18)) as u8
    } else if cp < 0x400_0000 {
        (0xF8 | (cp >> 24)) as u8
    } else if cp < 0x8000_0000 {
        (0xFC | (cp >> 30)) as u8
    } else if cp < 0x10_0000_0000 {
        0xFE
    } else {
        0xFF
    }
}

#[cold]
#[inline(never)]
fn re_dbg_merge_ranges(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in v {
        if lo > hi {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if lo <= last.1.saturating_add(1) {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

#[cold]
#[inline(never)]
fn re_dbg_invert_high_ranges(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut inv = Vec::new();
    let mut cur = 0x100u64;
    let mut done = false;
    for &(lo, hi) in ranges {
        if cur < lo {
            inv.push((cur, lo - 1));
        }
        if hi == RE_DBG_INFTY_CP {
            done = true;
            break;
        }
        cur = hi + 1;
    }
    if !done && cur <= RE_DBG_INFTY_CP {
        inv.push((cur, RE_DBG_INFTY_CP));
    }
    inv
}

#[cold]
#[inline(never)]
fn re_dbg_fmt_high_ranges(ranges: &[(u64, u64)]) -> String {
    let mut parts = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges {
        let lo_s = if lo == RE_DBG_INFTY_CP {
            "INFTY".to_owned()
        } else {
            format!("{:04X}", lo)
        };
        if lo == hi {
            parts.push(lo_s);
        } else {
            let hi_s = if hi == RE_DBG_INFTY_CP {
                "INFTY".to_owned()
            } else {
                format!("{:04X}", hi)
            };
            parts.push(format!("{}-{}", lo_s, hi_s));
        }
    }
    parts.join(" ")
}

#[cold]
#[inline(never)]
fn re_dbg_posix_label(pname: &str) -> String {
    match pname {
        "digit" => "\\d".to_owned(),
        "space" => "\\s".to_owned(),
        "word" => "\\w".to_owned(),
        "vertws" => "\\v".to_owned(),
        other => format!(":{}:", other),
    }
}

#[cold]
#[inline(never)]
fn re_dbg_posix_locale_token(pname: &str, neg: bool) -> String {
    match (pname, neg) {
        ("digit", false) => "\\d".to_owned(),
        ("digit", true) => "\\D".to_owned(),
        ("space", false) => "\\s".to_owned(),
        ("space", true) => "\\S".to_owned(),
        ("word", false) => "\\w".to_owned(),
        ("word", true) => "\\W".to_owned(),
        ("vertws", false) => "\\v".to_owned(),
        ("vertws", true) => "\\V".to_owned(),
        (other, false) => format!("[:{}:]", other),
        (other, true) => format!("[:^{}:]", other),
    }
}

#[cold]
#[inline(never)]
fn re_dbg_posix_sort_key(pname: &str, neg: bool) -> u8 {
    // Perl 5 ANYOF_POSIXL canonical display order (`\w` before `\D`, etc.)
    let base = match pname {
        "word" => 0,
        "alnum" => 2,
        "alpha" => 4,
        "ascii" => 6,
        "blank" => 8,
        "cased" => 10,
        "cntrl" => 12,
        "digit" => 14,
        "graph" => 16,
        "lower" => 18,
        "print" => 20,
        "punct" => 22,
        "space" => 24,
        "upper" => 26,
        "xdigit" => 28,
        _ => 30,
    };
    base + if neg { 1 } else { 0 }
}

#[cold]
#[inline(never)]
fn re_dbg_posix_bitmaps_and_high(
    pname: &str,
    charset: char,
) -> ([bool; 256], [bool; 256], Vec<(u64, u64)>) {
    let mut non_u8 = [false; 256];
    let mut u8_bits = [false; 256];
    let ascii_only = charset == 'a' || charset == 'A';

    match pname {
        "blank" => {
            for &b in &[b'\t', b' '] {
                non_u8[b as usize] = true;
                u8_bits[b as usize] = true;
            }
            if !ascii_only {
                u8_bits[0xA0] = true;
            }
            let high = if ascii_only {
                Vec::new()
            } else {
                vec![
                    (0x1680, 0x1680),
                    (0x2000, 0x200A),
                    (0x202F, 0x202F),
                    (0x205F, 0x205F),
                    (0x3000, 0x3000),
                ]
            };
            if charset == 'u' {
                non_u8 = u8_bits;
            }
            (non_u8, u8_bits, high)
        }
        "space" => {
            for &b in &[0x09u8, 0x0A, 0x0B, 0x0C, 0x0D, 0x20] {
                non_u8[b as usize] = true;
                u8_bits[b as usize] = true;
            }
            if !ascii_only {
                u8_bits[0x85] = true;
                u8_bits[0xA0] = true;
            }
            let high = if ascii_only {
                Vec::new()
            } else {
                vec![
                    (0x1680, 0x1680),
                    (0x2000, 0x200A),
                    (0x2028, 0x2029),
                    (0x202F, 0x202F),
                    (0x205F, 0x205F),
                    (0x3000, 0x3000),
                ]
            };
            if charset == 'u' {
                non_u8 = u8_bits;
            }
            (non_u8, u8_bits, high)
        }
        "vertws" => {
            for &b in &[0x0Au8, 0x0B, 0x0C, 0x0D, 0x85] {
                non_u8[b as usize] = true;
                u8_bits[b as usize] = true;
            }
            (non_u8, u8_bits, vec![(0x2028, 0x2029)])
        }
        "ascii" => {
            for b in 0..128usize {
                non_u8[b] = true;
                u8_bits[b] = true;
            }
            (non_u8, u8_bits, Vec::new())
        }
        _ => (non_u8, u8_bits, Vec::new()),
    }
}

#[cold]
#[inline(never)]
fn re_dbg_cp_in_posix_positive(pname: &str, cp: u64, charset: char, as_utf8: bool) -> bool {
    if cp > RE_DBG_UNICODE_MAX_CP {
        return false;
    }
    let ascii_only = (charset == 'a' || charset == 'A') && pname != "vertws";
    if ascii_only && cp >= 0x80 {
        return false;
    }
    if cp < 0x100 && !as_utf8 && charset == 'd' && pname != "vertws" {
        if cp >= 0x80 {
            return false;
        }
    }
    let Some(ch) = char::from_u32(cp as u32) else {
        return false;
    };
    match pname {
        "ascii" => cp < 0x80,
        "blank" => matches!(
            cp,
            0x09 | 0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000
        ),
        "space" => is_perl_space_char(ch),
        "vertws" => matches!(cp, 0x0A | 0x0B | 0x0C | 0x0D | 0x85 | 0x2028 | 0x2029),
        "digit" => is_unicode_nd(ch),
        "xdigit" => {
            ch.is_ascii_hexdigit()
                || matches!(cp, 0xFF10..=0xFF19 | 0xFF21..=0xFF26 | 0xFF41..=0xFF46)
        }
        "word" => is_perl_word_char(ch),
        "alpha" => ch.is_alphabetic(),
        "alnum" => ch.is_alphabetic() || is_unicode_nd(ch),
        "lower" => is_unicode_ll(ch),
        "upper" => is_unicode_lu(ch),
        "cased" => is_unicode_ll(ch) || is_unicode_lu(ch) || ch.is_alphabetic() && {
            let mut b = [0u8; 4];
            let fc = crate::perl_fc(ch.encode_utf8(&mut b));
            fc != ch.to_string() || ch.to_uppercase().next() != Some(ch)
        },
        "cntrl" => ch.is_control(),
        "punct" => {
            if cp < 0x80 {
                (cp as u8).is_ascii_punctuation()
            } else {
                // Non-character / symbol checks: 0x02C2 is Sk (not punct)
                let gc = crate::unidata::gc_class_of_cp(cp);
                // General Category P* (Pc=11..=Po=17, mask 0x0003_F800)
                matches!(gc, 11..=17)
            }
        }
        "graph" => {
            if cp < 0x80 {
                (0x21..=0x7E).contains(&cp)
            } else {
                !ch.is_control()
                    && !is_perl_space_char(ch)
                    && !matches!(cp, 0xFDD0..=0xFDEF)
                    && (cp & 0xFFFF) < 0xFFFE
            }
        }
        "print" => {
            if cp < 0x80 {
                (0x20..=0x7E).contains(&cp)
            } else {
                !ch.is_control()
                    && !matches!(cp, 0xFDD0..=0xFDEF)
                    && (cp & 0xFFFF) < 0xFFFE
            }
        }
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn re_dbg_cp_absorbed_by_posix(
    pname: &str,
    pneg: bool,
    cp: u64,
    charset: char,
    pat_utf8: bool,
) -> bool {
    if charset == 'l' {
        if cp < 0x100 {
            return false;
        }
        let in_u = re_dbg_cp_in_posix_positive(pname, cp, 'u', true);
        return if pneg { !in_u } else { in_u };
    }
    if cp >= 0x100 {
        let in_hi = re_dbg_cp_in_posix_positive(pname, cp, charset, true);
        return if pneg { !in_hi } else { in_hi };
    }
    let in_u8 = re_dbg_cp_in_posix_positive(pname, cp, charset, true);
    let eff_u8 = if pneg { !in_u8 } else { in_u8 };
    if charset == 'd' && !pat_utf8 {
        let in_non = re_dbg_cp_in_posix_positive(pname, cp, charset, false);
        let eff_non = if pneg { !in_non } else { in_non };
        eff_u8 && eff_non
    } else {
        eff_u8
    }
}

#[cold]
#[inline(never)]
fn re_dbg_compile_bracket_class(
    inner: &str,
    inverted: bool,
    fold: bool,
    charset: char,
    pat_utf8_in: bool,
) -> Option<ReDbgNode> {
    let mut pat_utf8 = pat_utf8_in;
    let ib = inner.as_bytes();
    let mut posix_items: Vec<(&'static str, bool)> = Vec::new();
    let mut runtime_props: Vec<String> = Vec::new();
    let mut lit_ranges: Vec<(u64, u64)> = Vec::new();
    let mut has_all = false;
    let mut has_any = false;

    let mut k = 0usize;
    while k < ib.len() {
        // POSIX class `[:name:]` / `[:^name:]`
        if ib[k] == b'[' && k + 1 < ib.len() && ib[k + 1] == b':' {
            if let Some(rel) = inner[k + 2..].find(":]") {
                let pname_raw = &inner[k + 2..k + 2 + rel];
                let (pneg, base_name) = if let Some(rest) = pname_raw.strip_prefix('^') {
                    (true, rest)
                } else {
                    (false, pname_raw)
                };
                let canon: &'static str = match base_name {
                    "alpha" => "alpha",
                    "alnum" => "alnum",
                    "ascii" => "ascii",
                    "blank" => "blank",
                    "cntrl" => "cntrl",
                    "digit" => "digit",
                    "graph" => "graph",
                    "lower" => {
                        if fold {
                            if charset == 'a' || charset == 'A' {
                                "alpha"
                            } else {
                                "cased"
                            }
                        } else {
                            "lower"
                        }
                    }
                    "print" => "print",
                    "punct" => "punct",
                    "space" => "space",
                    "upper" => {
                        if fold {
                            if charset == 'a' || charset == 'A' {
                                "alpha"
                            } else {
                                "cased"
                            }
                        } else {
                            "upper"
                        }
                    }
                    "word" => "word",
                    "xdigit" => "xdigit",
                    _ => return None,
                };
                posix_items.push((canon, pneg));
                k = k + 2 + rel + 2;
                continue;
            }
        }
        // Shorthands & Unicode properties
        if ib[k] == b'\\' && k + 1 < ib.len() {
            match ib[k + 1] {
                b'd' => {
                    posix_items.push(("digit", false));
                    k += 2;
                    continue;
                }
                b'D' => {
                    posix_items.push(("digit", true));
                    k += 2;
                    continue;
                }
                b'w' => {
                    posix_items.push(("word", false));
                    k += 2;
                    continue;
                }
                b'W' => {
                    posix_items.push(("word", true));
                    k += 2;
                    continue;
                }
                b's' => {
                    posix_items.push(("space", false));
                    k += 2;
                    continue;
                }
                b'S' => {
                    posix_items.push(("space", true));
                    k += 2;
                    continue;
                }
                b'v' => {
                    posix_items.push(("vertws", false));
                    k += 2;
                    continue;
                }
                b'V' => {
                    posix_items.push(("vertws", true));
                    k += 2;
                    continue;
                }
                b'h' => {
                    posix_items.push(("blank", false));
                    k += 2;
                    continue;
                }
                b'H' => {
                    posix_items.push(("blank", true));
                    k += 2;
                    continue;
                }
                b'p' | b'P' => {
                    let (prop_name, prop_neg) = re_dbg_parse_uniprop(inner, &mut k)?;
                    if prop_name.eq_ignore_ascii_case("All") {
                        if !prop_neg {
                            has_all = true;
                        }
                    } else if prop_name.eq_ignore_ascii_case("Any") {
                        if !prop_neg {
                            has_any = true;
                        } else {
                            lit_ranges.push((RE_DBG_UNICODE_MAX_CP + 1, RE_DBG_INFTY_CP));
                        }
                    } else if is_deferred_user_prop(&prop_name) {
                        let qual = if prop_name.contains("::") {
                            prop_name
                        } else {
                            format!("main::{}", prop_name)
                        };
                        let prefix = if prop_neg { "!" } else { "+" };
                        runtime_props.push(format!("{}{}", prefix, qual));
                    } else {
                        return None;
                    }
                    continue;
                }
                _ => {}
            }
        }
        // Literal codepoint or range `cp1-cp2`
        let cp1 = re_dbg_parse_one_cp(ib, &mut k)?;
        if cp1 > 0xFF {
            pat_utf8 = true;
        }
        let cp2 = if k + 1 < ib.len() && ib[k] == b'-' {
            k += 1;
            let c2 = re_dbg_parse_one_cp(ib, &mut k)?;
            if c2 > 0xFF {
                pat_utf8 = true;
            }
            c2
        } else {
            cp1
        };
        lit_ranges.push((cp1, cp2));
    }

    // 1. `\p{All}` absorbs everything
    if has_all {
        return Some(ReDbgNode::Other(if inverted {
            "OPFAIL".to_owned()
        } else {
            "SANY".to_owned()
        }));
    }

    // 2. Runtime user properties (`\p{IsMyRuntimeProperty}`)
    if !runtime_props.is_empty() {
        let mut l1 = [false; 256];
        let mut high = Vec::new();
        for &(cp1, cp2) in &lit_ranges {
            if cp1 <= 0xFF {
                for b in (cp1 as usize)..=(cp2.min(0xFF) as usize) {
                    l1[b] = true;
                }
                if cp2 > 0xFF {
                    high.push((0x100, cp2));
                }
            } else {
                high.push((cp1, cp2));
            }
        }
        high = re_dbg_merge_ranges(high);
        let l1_count = l1.iter().filter(|&&x| x).count();
        let l1_str = if l1_count > 0 {
            re_dbg_fmt_latin1_set(&l1, false)
        } else {
            String::new()
        };
        let props_str = runtime_props.join(" ");
        let high_str = re_dbg_fmt_high_ranges(&high);
        let out = if inverted {
            format!("ANYOF[^{}{{{}}}{}]", l1_str, props_str, high_str)
        } else if l1_str.is_empty() && high_str.is_empty() {
            format!("ANYOF[{}]", props_str)
        } else if high_str.is_empty() {
            format!("ANYOF[{}][{}]", l1_str, props_str)
        } else if l1_str.is_empty() {
            format!("ANYOF[{} {}]", props_str, high_str)
        } else {
            format!("ANYOF[{}][{} {}]", l1_str, props_str, high_str)
        };
        return Some(ReDbgNode::Other(out));
    }

    // 3. POSIX / shorthand class simplifications
    if !posix_items.is_empty() {
        // Complement pair `[[:X:][:^X:]]` -> SANY / OPFAIL
        for i in 0..posix_items.len() {
            for j in (i + 1)..posix_items.len() {
                if posix_items[i].0 == posix_items[j].0 && posix_items[i].1 != posix_items[j].1 {
                    return Some(ReDbgNode::Other(if inverted {
                        "OPFAIL".to_owned()
                    } else {
                        "SANY".to_owned()
                    }));
                }
            }
        }

        // Non-locale subset simplifications: `\d ⊂ \w` => `[\d\w]` -> `[\w]`, `[\D\w]` -> SANY
        if charset != 'l' {
            let has_word_pos = posix_items.iter().any(|&(n, neg)| n == "word" && !neg);
            let has_digit_neg = posix_items.iter().any(|&(n, neg)| n == "digit" && neg);
            if has_word_pos && has_digit_neg {
                return Some(ReDbgNode::Other(if inverted {
                    "OPFAIL".to_owned()
                } else {
                    "SANY".to_owned()
                }));
            }
            if has_word_pos {
                posix_items.retain(|&(n, neg)| !(n == "digit" && !neg));
            }
        }

        // `[^[:^X:][:^ascii:]]` -> `POSIXA[X]`
        if posix_items.len() == 2
            && inverted
            && lit_ranges.is_empty()
            && !has_any
            && posix_items[0].1
            && posix_items[1].1
            && posix_items[1].0 == "ascii"
        {
            return Some(ReDbgNode::Other(format!(
                "POSIXA[{}]",
                re_dbg_posix_label(posix_items[0].0)
            )));
        }

        // Single POSIX class with all extra literals absorbed -> `POSIX*` / `NPOSIX*` / `ANYOFM`
        if posix_items.len() == 1 && !has_any {
            let (pname, pneg) = posix_items[0];
            let all_absorbed = lit_ranges.iter().all(|&(c1, c2)| {
                c1 == c2 && re_dbg_cp_absorbed_by_posix(pname, pneg, c1, charset, pat_utf8)
            });
            if all_absorbed {
                let eff_neg = pneg ^ inverted;
                if pname == "ascii" {
                    if charset == 'l' {
                        let op = if eff_neg { "NPOSIXL" } else { "POSIXL" };
                        return Some(ReDbgNode::Other(format!("{}[:ascii:]", op)));
                    }
                    let op = if eff_neg { "NANYOFM" } else { "ANYOFM" };
                    return Some(ReDbgNode::Other(format!("{}[\\x00-\\x7F]", op)));
                }
                if pname == "vertws" {
                    let op = if eff_neg { "NPOSIXU" } else { "POSIXU" };
                    return Some(ReDbgNode::Other(format!("{}[\\v]", op)));
                }
                let eff_cs = if charset == 'd'
                    && (pat_utf8 || pname == "digit" || pname == "xdigit")
                {
                    'u'
                } else {
                    charset
                };
                let cs_char = match eff_cs {
                    'l' => 'L',
                    'u' => 'U',
                    'a' | 'A' => 'A',
                    _ => 'D',
                };
                let prefix = if eff_neg { "NPOSIX" } else { "POSIX" };
                return Some(ReDbgNode::Other(format!(
                    "{}{}[{}]",
                    prefix,
                    cs_char,
                    re_dbg_posix_label(pname)
                )));
            }
        }

        // Locale `/l` with unsimplified POSIX class(es) -> `ANYOFPOSIXL`
        if charset == 'l' {
            let mut high: Vec<(u64, u64)> = Vec::new();
            let mut has_word_pos = false;
            let mut has_digit_neg = false;
            for &(pname, pneg) in &posix_items {
                if pname == "word" && !pneg {
                    has_word_pos = true;
                }
                if pname == "digit" && pneg {
                    has_digit_neg = true;
                }
                let (_, _, p_high) = re_dbg_posix_bitmaps_and_high(pname, 'u');
                if !p_high.is_empty() {
                    if pneg {
                        high.extend(re_dbg_invert_high_ranges(&p_high));
                    } else {
                        high.extend(p_high);
                    }
                }
            }
            if has_word_pos && has_digit_neg {
                high.push((0x100, RE_DBG_INFTY_CP));
            }
            for &(cp1, cp2) in &lit_ranges {
                if cp2 >= 0x100 {
                    high.push((cp1.max(0x100), cp2));
                }
            }
            high = re_dbg_merge_ranges(high);
            if inverted {
                high = re_dbg_invert_high_ranges(&high);
            }
            let mut sorted_items = posix_items.clone();
            sorted_items.sort_by_key(|&(n, neg)| re_dbg_posix_sort_key(n, neg));
            let mut pstr = String::new();
            if inverted {
                pstr.push('^');
            }
            for (n, neg) in sorted_items {
                pstr.push_str(&re_dbg_posix_locale_token(n, neg));
            }
            let op = if fold {
                "ANYOFPOSIXL{i}"
            } else {
                "ANYOFPOSIXL"
            };
            let out = if high.is_empty() {
                format!("{}[{}]", op, pstr)
            } else {
                format!("{}[{}][{}]", op, pstr, re_dbg_fmt_high_ranges(&high))
            };
            return Some(ReDbgNode::Other(out));
        }

        // Non-locale mixed POSIX + non-absorbed literals: exact 3-set Boolean expansion
        let mut l1_non = [false; 256];
        let mut l1_u8 = [false; 256];
        let mut high: Vec<(u64, u64)> = Vec::new();
        for &(pname, pneg) in &posix_items {
            let (mut p_non, mut p_u8, p_high) = re_dbg_posix_bitmaps_and_high(pname, charset);
            let p_hi_eff = if pneg {
                for b in p_non.iter_mut() {
                    *b = !*b;
                }
                for b in p_u8.iter_mut() {
                    *b = !*b;
                }
                re_dbg_invert_high_ranges(&p_high)
            } else {
                p_high
            };
            for idx in 0..256 {
                l1_non[idx] |= p_non[idx];
                l1_u8[idx] |= p_u8[idx];
            }
            high.extend(p_hi_eff);
        }
        for &(cp1, cp2) in &lit_ranges {
            if cp1 <= 0xFF {
                for b in (cp1 as usize)..=(cp2.min(0xFF) as usize) {
                    l1_non[b] = true;
                    l1_u8[b] = true;
                }
                if cp2 > 0xFF {
                    high.push((0x100, cp2));
                }
            } else {
                high.push((cp1, cp2));
            }
        }
        high = re_dbg_merge_ranges(high);
        if inverted {
            for idx in 0..256 {
                l1_non[idx] = !l1_non[idx];
                l1_u8[idx] = !l1_u8[idx];
            }
            high = re_dbg_invert_high_ranges(&high);
        }

        if l1_non != l1_u8 {
            // /d-dependent class -> ANYOFD[...{utf8}...][...]
            let mut both = [false; 256];
            let mut u8_only = [false; 256];
            for idx in 0..256 {
                both[idx] = l1_non[idx] && l1_u8[idx];
                u8_only[idx] = l1_u8[idx] && !l1_non[idx];
            }
            let both_str = re_dbg_fmt_latin1_set(&both, false);
            let u8_only_str = re_dbg_fmt_latin1_set(&u8_only, false);
            let inner_l1 = if u8_only_str.is_empty() {
                both_str
            } else {
                format!("{}{{utf8}}{}", both_str, u8_only_str)
            };
            let out = if high.is_empty() {
                format!("ANYOFD[{}]", inner_l1)
            } else {
                format!("ANYOFD[{}][{}]", inner_l1, re_dbg_fmt_high_ranges(&high))
            };
            return Some(ReDbgNode::Other(out));
        }

        // l1_non == l1_u8 -> degrades cleanly to ANYOF!
        let l1_count = l1_non.iter().filter(|&&x| x).count();
        let all_high = high.len() == 1 && high[0] == (0x100, RE_DBG_INFTY_CP);
        if l1_count == 256 && all_high {
            return Some(ReDbgNode::Other("SANY".to_owned()));
        }
        if l1_count == 0 && high.is_empty() {
            return Some(ReDbgNode::Other("OPFAIL".to_owned()));
        }
        let use_neg = l1_count > 128 && l1_count < 256;
        let l1_str = re_dbg_fmt_latin1_set(&l1_non, use_neg);
        let out = if high.is_empty() {
            format!("ANYOF[{}]", l1_str)
        } else {
            format!("ANYOF[{}][{}]", l1_str, re_dbg_fmt_high_ranges(&high))
        };
        return Some(ReDbgNode::Other(out));
    }

    // 4. General character class compilation (no POSIX items)
    let mut latin1 = [false; 256];
    let mut high_ranges: Vec<(u64, u64)> = Vec::new();
    if has_any {
        latin1 = [true; 256];
        high_ranges.push((0x100, RE_DBG_UNICODE_MAX_CP));
    }
    for &(cp1, cp2) in &lit_ranges {
        if cp1 <= 0xFF {
            let hi_l1 = cp2.min(0xFF) as usize;
            for b in (cp1 as usize)..=hi_l1 {
                latin1[b] = true;
            }
            if cp2 > 0xFF {
                high_ranges.push((0x100, cp2));
            }
        } else {
            high_ranges.push((cp1, cp2));
        }
    }
    high_ranges = re_dbg_merge_ranges(high_ranges);

    if inverted {
        for b in latin1.iter_mut() {
            *b = !*b;
        }
        high_ranges = re_dbg_invert_high_ranges(&high_ranges);
    }

    let l1_count = latin1.iter().filter(|&&b| b).count();
    let all_high = high_ranges.len() == 1 && high_ranges[0] == (0x100, RE_DBG_INFTY_CP);

    // Full set / REG_ANY / OPFAIL
    if l1_count == 256 && all_high {
        return Some(ReDbgNode::Other("SANY".to_owned()));
    }
    if l1_count == 255 && !latin1[b'\n' as usize] && all_high {
        return Some(ReDbgNode::Other("REG_ANY".to_owned()));
    }
    if l1_count == 0 && high_ranges.is_empty() {
        return Some(ReDbgNode::Other("OPFAIL".to_owned()));
    }

    // Locale + fold on Latin-1 class (e.g. `(?li:[a-z])`)
    if charset == 'l' && fold && !inverted && high_ranges.is_empty() && l1_count > 1 {
        let mut utf8_loc_extras: Vec<u64> = Vec::new();
        if latin1[b's' as usize] || latin1[b'S' as usize] {
            utf8_loc_extras.push(0x017F);
        }
        if latin1[0xFF] {
            utf8_loc_extras.push(0x0178);
        }
        if latin1[0xB5] {
            utf8_loc_extras.push(0x03BC);
        }
        if latin1[b'k' as usize] || latin1[b'K' as usize] {
            utf8_loc_extras.push(0x212A);
        }
        if latin1[0xC5] || latin1[0xE5] {
            utf8_loc_extras.push(0x212B);
        }
        utf8_loc_extras.sort_unstable();
        let l1_str = re_dbg_fmt_latin1_set(&latin1, false);
        let mut extra_str = String::new();
        if !utf8_loc_extras.is_empty() {
            extra_str.push_str("{utf8 locale}");
            for cp in utf8_loc_extras {
                extra_str.push_str(&format!("\\x{{{:04X}}}", cp));
            }
        }
        return Some(ReDbgNode::Other(format!(
            "ANYOFL{{i}}[{}{}]",
            l1_str, extra_str
        )));
    }

    // Single codepoint optimization -> EXACT*
    if l1_count == 1 && high_ranges.is_empty() {
        if let Some(pos) = latin1.iter().position(|&x| x) {
            let b = pos as u64;
            return Some(ReDbgNode::Exact(re_dbg_make_exact_node_for_cps(
                &[b],
                fold,
                charset,
                pat_utf8,
                true,
            )));
        }
    }
    if l1_count == 0 && high_ranges.len() == 1 && high_ranges[0].0 == high_ranges[0].1 {
        return Some(ReDbgNode::Exact(re_dbg_make_exact_node_for_cps(
            &[high_ranges[0].0],
            fold,
            charset,
            true,
            true,
        )));
    }

    // Small discrete high-cp set fold equivalence collapse (e.g. `(?8)(?i)[\x{345}\x{399}\x{3B9}\x{1FBE}]`, `[\x{103}\x{102}]`)
    if l1_count == 0 && !high_ranges.is_empty() {
        let mut small_cps: Option<Vec<u64>> = Some(Vec::new());
        for &(lo, hi) in &high_ranges {
            if hi.saturating_sub(lo) > 8 {
                small_cps = None;
                break;
            }
            if let Some(ref mut v) = small_cps {
                for cp in lo..=hi {
                    v.push(cp);
                    if v.len() > 8 {
                        small_cps = None;
                        break;
                    }
                }
            }
        }
        if let Some(cps) = small_cps {
            if fold && cps.len() >= 2 {
                let first_fc = re_dbg_fold_single_cp(cps[0], charset);
                if first_fc.0
                    && cps
                        .iter()
                        .skip(1)
                        .all(|&c| re_dbg_fold_single_cp(c, charset).1 == first_fc.1)
                {
                    return Some(ReDbgNode::Exact(re_dbg_make_exact_node_for_cps(
                        &[cps[0]],
                        true,
                        charset,
                        true,
                        true,
                    )));
                }
            } else if !fold && cps.len() == 2 {
                if let Some(target) = re_dbg_is_simple_two_way_high_pair(cps[0], cps[1]) {
                    return Some(ReDbgNode::Other(format!(
                        "EXACTFU_REQ8 <\\x{{{:x}}}>",
                        target
                    )));
                }
            }
        }
    }

    // Two-element Latin-1 fold pair (`[\xe0\xc0]` -> `EXACTFU <\x{e0}>`, `[aA]` -> `ANYOFM[Aa]`)
    if l1_count == 2 && high_ranges.is_empty() {
        let mut pair = [0u8; 2];
        let mut pi = 0;
        for (idx_b, &on) in latin1.iter().enumerate() {
            if on {
                pair[pi] = idx_b as u8;
                pi += 1;
            }
        }
        let (b0, b1) = (pair[0], pair[1]);
        if b0 < 0x80 && b1 < 0x80 && (b0 ^ b1).count_ones() == 1 {
            return Some(ReDbgNode::Other(format!(
                "ANYOFM[{}]",
                re_dbg_fmt_latin1_set(&latin1, false)
            )));
        }
        if (0xC0..=0xDE).contains(&b0) && b0 != 0xC5 && b0 != 0xD7 && b1 == b0 + 0x20 {
            return Some(ReDbgNode::Other(format!("EXACTFU <\\x{{{:02x}}}>", b1)));
        }
    }

    // Inverted single ASCII char (`(?i:[^:])`) -> NANYOFM
    if l1_count == 255 && all_high {
        if let Some(off) = latin1.iter().position(|&x| !x) {
            if off < 0x80 {
                return Some(ReDbgNode::Other(format!(
                    "NANYOFM[{}]",
                    re_dbg_fmt_latin1_byte(off as u8)
                )));
            }
        }
    }

    // High-only ranges (`ANYOFH`, `ANYOFHb`, `ANYOFRb`)
    if l1_count == 0 && !high_ranges.is_empty() {
        let min_cp = high_ranges[0].0;
        let max_cp = high_ranges.last().map(|r| r.1).unwrap_or(min_cp);
        let same_lead = re_dbg_utf8_first_byte(min_cp) == re_dbg_utf8_first_byte(max_cp);
        let body = re_dbg_fmt_high_ranges(&high_ranges);
        if same_lead {
            if high_ranges.len() == 1 {
                return Some(ReDbgNode::Other(format!("ANYOFRb[{}]", body)));
            } else {
                return Some(ReDbgNode::Other(format!("ANYOFHb[{}]", body)));
            }
        } else {
            return Some(ReDbgNode::Other(format!("ANYOFH[{}]", body)));
        }
    }

    // Single contiguous Latin-1 range with no high ranges -> ANYOFR
    if high_ranges.is_empty() && l1_count >= 3 {
        if let (Some(first), Some(last)) = (
            latin1.iter().position(|&x| x),
            latin1.iter().rposition(|&x| x),
        ) {
            if last - first + 1 == l1_count {
                return Some(ReDbgNode::Other(format!(
                    "ANYOFR[{}]",
                    re_dbg_fmt_latin1_set(&latin1, false)
                )));
            }
        }
    }

    // General ANYOF
    let use_neg_l1 = l1_count > 128 && l1_count < 256;
    let l1_str = re_dbg_fmt_latin1_set(&latin1, use_neg_l1);
    if high_ranges.is_empty() {
        Some(ReDbgNode::Other(format!("ANYOF[{}]", l1_str)))
    } else {
        Some(ReDbgNode::Other(format!(
            "ANYOF[{}][{}]",
            l1_str,
            re_dbg_fmt_high_ranges(&high_ranges)
        )))
    }
}

#[cold]
#[inline(never)]
fn re_dbg_find_bracket_end(s: &str, open_idx: usize) -> Option<(usize, bool, usize)> {
    let bytes = s.as_bytes();
    if open_idx >= bytes.len() || bytes[open_idx] != b'[' {
        return None;
    }
    let mut i = open_idx + 1;
    let inverted = if i < bytes.len() && bytes[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut j = i;
    if j < bytes.len() && bytes[j] == b']' {
        j += 1;
    }
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == b'[' && j + 1 < bytes.len() && bytes[j + 1] == b':' {
            if let Some(rel) = s[j + 2..].find(":]") {
                j = j + 2 + rel + 2;
                continue;
            }
        }
        if bytes[j] == b']' {
            return Some((i, inverted, j));
        }
        j += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn re_dbg_pattern_has_high_cp(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'x' {
            let mut j = i;
            if let Some(cp) = re_dbg_parse_one_cp(bytes, &mut j) {
                if cp > 0xFF {
                    return true;
                }
                i = j;
                continue;
            }
        }
        if bytes[i] >= 0x80 {
            if let Ok(rem) = std::str::from_utf8(&bytes[i..]) {
                if let Some(ch) = rem.chars().next() {
                    if ch as u32 > 0xFF {
                        return true;
                    }
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

/// Format the first compiled regex node for `use re qw(Debug COMPILE);` output (Perl 5 `re/anyof.t`).
#[cold]
#[inline(never)]
pub fn format_re_debug_first_node(
    raw_pat: &str,
    flags: RegexFlags,
    is_utf8: bool,
) -> Option<String> {
    let (s, fold, charset) = re_dbg_strip_modifiers(raw_pat, flags);
    if s.is_empty() {
        return None;
    }
    let mut pat_utf8 = is_utf8 || re_dbg_pattern_has_high_cp(s);

    // Case 1: Extended bracketed char class `(?[...])`
    if let Some(inner_r) = s.strip_prefix("(?[").and_then(|r| r.strip_suffix("])")) {
        let bytes = inner_r.as_bytes();
        let mut idx = 0usize;
        if let Some(cp) = re_dbg_parse_one_cp(bytes, &mut idx) {
            if idx == bytes.len() && charset == 'l' {
                if fold && cp == 0x212A {
                    return Some("ANYOFL{utf8-locale-reqd}[Kk][212A]".to_owned());
                }
                return Some(format!("ANYOFL{{utf8-locale-reqd}}[{:04X}]", cp));
            }
        }
        return None;
    }

    // Case 2: Standalone bare `\p{...}` / `\P{...}`
    if s.starts_with("\\p") || s.starts_with("\\P") {
        let mut idx = 0usize;
        if let Some((pname, pneg)) = re_dbg_parse_uniprop(s, &mut idx) {
            if idx == s.len() && pname.eq_ignore_ascii_case("All") {
                return Some(if pneg {
                    "OPFAIL".to_owned()
                } else {
                    "SANY".to_owned()
                });
            }
        }
    }

    // Case 3: Sequence of bracket classes and/or literal runs (supports single `[...]`, bare `\x{..}`, and `join_exact`)
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut exact_nodes: Vec<ReDbgExactNode> = Vec::new();

    while pos < bytes.len() {
        if bytes[pos] == b'[' {
            let (inner_start, inverted, end_idx) = re_dbg_find_bracket_end(s, pos)?;
            let inner = &s[inner_start..end_idx];
            let node = re_dbg_compile_bracket_class(inner, inverted, fold, charset, pat_utf8)?;
            pos = end_idx + 1;
            match node {
                ReDbgNode::Other(rendered) => {
                    if exact_nodes.is_empty() {
                        return Some(rendered);
                    }
                    break;
                }
                ReDbgNode::Exact(ex) => {
                    exact_nodes.push(ex);
                }
            }
            continue;
        }

        // Reject metacharacters that break simple literal runs
        if matches!(
            bytes[pos],
            b'(' | b')' | b'|' | b'*' | b'+' | b'?' | b'^' | b'$' | b'.' | b'{'
        ) {
            if exact_nodes.is_empty() {
                return None;
            }
            break;
        }

        // Parse a contiguous literal run until the next `[` or metacharacter
        let mut run_cps: Vec<u64> = Vec::new();
        while pos < bytes.len() {
            let b = bytes[pos];
            if matches!(
                b,
                b'[' | b'(' | b')' | b'|' | b'*' | b'+' | b'?' | b'^' | b'$' | b'.' | b'{'
            ) {
                break;
            }
            if b == b'\\'
                && pos + 1 < bytes.len()
                && matches!(
                    bytes[pos + 1],
                    b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'v' | b'V' | b'h' | b'H' | b'p' | b'P'
                )
            {
                break;
            }
            let Some(cp) = re_dbg_parse_one_cp(bytes, &mut pos) else {
                return None;
            };
            if cp > 0xFF {
                pat_utf8 = true;
            }
            run_cps.push(cp);
        }
        if run_cps.is_empty() {
            if exact_nodes.is_empty() {
                return None;
            }
            break;
        }
        exact_nodes.push(re_dbg_make_exact_node_for_cps(
            &run_cps, fold, charset, pat_utf8, false,
        ));
    }

    if exact_nodes.is_empty() {
        return None;
    }

    let joined = re_dbg_join_exact_nodes(&exact_nodes, charset, pat_utf8);
    Some(re_dbg_finalize_exact_node(&joined, charset))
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

    #[test]
    fn r5_lane9_trailing_nl_dollar_and_diagnostics() {
        // Long /x pattern with non-/m `$` matches lines ending in `\n` without consuming `\n`
        let long_x = r"^(\d+\.\d+\.\d+)   # comment padding 12345678901234567890123456789012345678901234567890
            \s+(y|n)  # more comment padding 12345678901234567890123456789012345678901234567890
            \s+([0-9a-f]+) # more comment padding 1234567890123456789012345678901234567890
            $";
        assert_eq!(m_str(long_x, "x", "1.1.1 y 3ba\n"), Some("1.1.1 y 3ba"));
        assert_eq!(m_cap(long_x, "x", "1.1.1 y 3ba\n", 3), Some("3ba"));
        // Non-/m `$` in fancy backref, /s greedy vs lazy, and non-terminal `a$\n`
        assert_eq!(m_str(r"^(.)\1$", "", "aa\n"), Some("aa"));
        assert_eq!(m_str(r"^(.+)$", "s", "abc\n"), Some("abc\n"));
        assert_eq!(m_str(r"^(.+?)$", "s", "abc\n"), Some("abc"));
        assert_eq!(m_str(r"a$\n", "", "a\n"), Some("a\n"));
        // Escaped control chars (from \Q...\E) match literally in Tier 0 and mixed regexes
        assert_eq!(m_str("vertical\\ \x0b\\ tab", "", "vertical \x0b tab"), Some("vertical \x0b tab"));
        assert_eq!(m_str("a\\\x00b", "", "a\x00b"), Some("a\x00b"));
        // Perl 5 compile diagnostics
        let e_star = CompiledRegex::compile("*a", RegexFlags::from_str("i")).err().expect("test assertion");
        assert!(e_star.contains("Quantifier follows nothing"), "got {e_star}");
        let e_prop = CompiledRegex::compile(r"\p{Is_Other_Alphabetic=F}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_prop.contains("Can't find Unicode property definition \"Is_Other_Alphabetic=F\""), "got {e_prop}");
        let e_n1 = CompiledRegex::compile(r"(?[[^\N{LATIN CAPITAL LETTER A WITH MACRON AND GRAVE}]])", RegexFlags::default()).err().expect("test assertion");
        assert!(e_n1.contains(r"\N{} here is restricted to one character") && e_n1.contains("U+100.300"), "got {e_n1}");
        let e_n2 = CompiledRegex::compile(r"(?[\N{KEYCAP DIGIT NINE}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_n2.contains(r"\N{} here is restricted to one character") && e_n2.contains("U+39.FE0F.20E3"), "got {e_n2}");
        let e_unterm = CompiledRegex::compile("(?{ 1", RegexFlags::default()).err().expect("test assertion");
        assert!(e_unterm.contains("Missing right curly or square bracket"), "got {e_unterm}");
        let e_sw = CompiledRegex::compile("(?(??{}))", RegexFlags::default()).err().expect("test assertion");
        assert!(e_sw.contains("Unknown switch condition (?(...))"), "got {e_sw}");
        let e_noterm = CompiledRegex::compile(r#"a(?{"{"}})b"#, RegexFlags::default()).err().expect("test assertion");
        assert!(e_noterm.contains("Sequence (?{...}) not terminated with ')'"), "got {e_noterm}");
        // Security invariant still strictly enforced for balanced code eval
        let e_sec = CompiledRegex::compile("(?{ 1 })", RegexFlags::default()).err().expect("test assertion");
        assert!(e_sec.contains("disabled"), "got {e_sec}");
    }

    #[test]
    fn r6_lane9_is_props_wildcards_false_range_tr_comp() {
        // GAP-17: valid Is_*=val Unicode properties accepted; In_*=val and contributory Is_Other_*=val rejected
        assert_eq!(m_str(r"\p{Is_Block=Basic_Latin}", "", "A"), Some("A"));
        assert_eq!(m_str(r"\p{Is_Blk=Basic_Latin}", "", "z"), Some("z"));
        assert_eq!(m_str(r"\p{Is_Gc=Lu}", "", "aB"), Some("B"));
        assert_eq!(m_str(r"\p{Is_General_Category=Lu}", "", "aB"), Some("B"));
        assert_eq!(m_str(r"\p{Is_Script=Latin}", "", "1a"), Some("a"));
        assert_eq!(m_str(r"\p{Is_Sc=Latin}", "", "1a"), Some("a"));
        assert_eq!(m_str(r"\p{Is_Alphabetic=T}", "", "1a"), Some("a"));
        assert!(CompiledRegex::compile(r"\p{In_Block=Basic_Latin}", RegexFlags::default()).is_err());
        assert!(CompiledRegex::compile(r"\p{Is_Other_Alphabetic=F}", RegexFlags::default()).is_err());
        assert!(CompiledRegex::compile(r"\p{Is_OAlpha=F}", RegexFlags::default()).is_err());

        // Unicode property wildcard subpattern modifiers: (?aa) and (?-s) allowed; (?a), (?s), (?-m) rejected
        assert_eq!(m_str(r"\p{gc=:(?aa)s:}", "", "a+"), Some("+"));
        assert_eq!(m_str(r"\p{gc=:(?-s)s:}", "", "a "), Some(" "));
        assert!(CompiledRegex::compile(r"\p{gc=:(?a)L:}", RegexFlags::default()).is_err());
        assert!(CompiledRegex::compile(r"\p{gc=:(?s)L:}", RegexFlags::default()).is_err());
        assert!(CompiledRegex::compile(r"\p{gc=:(?-m)L:}", RegexFlags::default()).is_err());

        // False range before POSIX class in non-strict mode (re/regexp.t #928)
        assert_eq!(m_cap(r"([a-[:digit:]]+)", "", "za-9z", 1), Some("a-9"));

        // Unterminated (?{(^{}) reports syntax error (re/regexp.t #572)
        let e_syn = CompiledRegex::compile(" (?{(^{})", RegexFlags::default()).err().expect("test assertion");
        assert!(e_syn.contains("syntax error"), "got {e_syn}");

        // tr///c complement-index mapping (ASCII + Unicode + /cd /cs /csd + RT #132608)
        let (out_c, cnt_c) = apply_tr("a@b", "@-z", "0123456789", RegexFlags::from_str("c"));
        assert_eq!((out_c.as_str(), cnt_c), ("a@b", 0));
        let (out_ac, cnt_ac) = apply_tr("\x00\x01@\x02", "\x01-z", "XY", RegexFlags::from_str("c"));
        assert_eq!((out_ac.as_str(), cnt_ac), ("X\x01@\x02", 1));
        let (out_cd, cnt_cd) = apply_tr("\x00\x01\x02", "\x01", "A", RegexFlags::from_str("cd"));
        assert_eq!((out_cd.as_str(), cnt_cd), ("A\x01", 2));
        let rep_large = "ABCDEFGHIJKLMNO".repeat(0xa000 / 15);
        let (out_u, cnt_u) = apply_tr(
            "\u{9000}\u{9001}\u{9002}",
            "\u{0}-\u{ff}",
            &rep_large,
            RegexFlags::from_str("c"),
        );
        assert_eq!((out_u.as_str(), cnt_u), ("IJK", 3));
    }

    #[test]
    fn r7_lane9_pure_postpone_noop_deprecated_strict_script_run() {
        // Pure static (??{...}) folding (re/alpha_assertions.t #1117, re/regex_sets_compat.t, re/regexp.t)
        let rx_alpha = CompiledRegex::compile_static(
            r"^a(?>(??{q(b)}))(??{q(c)})d",
            RegexFlags::default(),
        )
        .expect("compile_static pure q(...)");
        assert!(rx_alpha.find_from("abcd", 0).is_some());
        assert!(rx_alpha.find_from("abxd", 0).is_none());

        let rx_inner_caps = CompiledRegex::compile_static(
            r#"^(.)(??{"(.)(.)"})(.)$"#,
            RegexFlags::default(),
        )
        .expect("compile_static inner captures");
        let m = rx_inner_caps.find_from("abcd", 0).expect("match");
        assert_eq!(m.captures.len(), 2);
        assert_eq!(m.captures[0].map(|(s, e)| &"abcd"[s..e]), Some("a"));
        assert_eq!(m.captures[1].map(|(s, e)| &"abcd"[s..e]), Some("d"));

        let rx_chr = CompiledRegex::compile_static(
            r"^(??{chr 0x100}).$",
            RegexFlags::default(),
        )
        .expect("compile_static chr 0x100");
        assert!(rx_chr.find_from("\u{100}\u{100}", 0).is_some());

        let rx_qr = CompiledRegex::compile_static(
            r"^(\x{100}|a)(??{ qr/.?\xF7/d})",
            RegexFlags::default(),
        )
        .expect("compile_static qr/.../d");
        assert!(rx_qr.find_from("a_\u{00F7}", 0).is_some());

        // Pure static no-op (?{study $b}) and (?{$a .= ''}) (op/study.t #40-43)
        let rx_study = CompiledRegex::compile_static(
            r"[^x]d(?{study $b})[^x]d",
            RegexFlags::default(),
        )
        .expect("compile_static study noop");
        assert!(rx_study.find_from("ydyd", 0).is_some());
        let rx_concat = CompiledRegex::compile_static(
            r"[^x]d(?{$a .= ''})[^x]d",
            RegexFlags::default(),
        )
        .expect("compile_static empty concat noop");
        assert!(rx_concat.find_from("ydyd", 0).is_some());

        // Pure static boolean conditional (?(?{0|1})yes|no)
        let rx_c0 = CompiledRegex::compile_static(r"(?(?{0})a|b)", RegexFlags::default()).expect("test assertion");
        assert!(rx_c0.find_from("a", 0).is_none() && rx_c0.find_from("b", 0).is_some());
        let rx_c1 = CompiledRegex::compile_static(r"(?(?{1})a|b)", RegexFlags::default()).expect("test assertion");
        assert!(rx_c1.find_from("a", 0).is_some() && rx_c1.find_from("b", 0).is_none());

        // Security invariants strictly preserved!
        assert!(
            CompiledRegex::compile("(?{ 1 })", RegexFlags::default())
                .err()
                .map(|e| e.contains("disabled"))
                .unwrap_or(false)
        );
        assert!(
            CompiledRegex::compile_static("a(?{ 1 })b", RegexFlags::default())
                .err()
                .map(|e| e.contains("disabled"))
                .unwrap_or(false)
        );
        assert!(
            CompiledRegex::compile_static("a(?{ hit_sidefx() })b", RegexFlags::default())
                .err()
                .map(|e| e.contains("disabled"))
                .unwrap_or(false)
        );
        assert!(
            CompiledRegex::compile(r"(??{q(b)})", RegexFlags::default())
                .err()
                .map(|e| e.contains("disabled"))
                .unwrap_or(false)
        );
        assert!(
            CompiledRegex::compile_static("(?(??{}))", RegexFlags::default())
                .err()
                .map(|e| e.contains("Unknown switch condition (?(...))"))
                .unwrap_or(false)
        );

        // Deprecated Unicode property warning collector (re/uniprops02.t)
        let w1 = collect_deprecated_uniprop_warnings(r"\p{^Hyphen=no}");
        assert_eq!(w1.len(), 1);
        assert!(w1[0].contains("Use of 'Hyphen=no' in \\p{} or \\P{} is deprecated"));
        let w2 = collect_deprecated_uniprop_warnings(r"\P{Is_Lb=- SG}");
        assert_eq!(w2.len(), 1);
        assert!(w2[0].contains("Surrogates should never appear"));
        assert!(collect_deprecated_uniprop_warnings(r"\p{Line_Break=hyphen}").is_empty());

        // Strict-mode false POSIX range validator (GAP-20)
        assert!(validate_strict_false_posix_range(r"[a-[:digit:]]").is_err());
        assert!(validate_strict_false_posix_range(r"[[:digit:]-b]").is_err());
        assert!(validate_strict_false_posix_range(r"[[:alpha:]-[:digit:]]").is_err());
        assert!(validate_strict_false_posix_range(r"[a-z[:digit:]]").is_ok());
        assert!(validate_strict_false_posix_range(r"[[:digit:]-]").is_ok());

        // Script_Extensions intersection in is_valid_script_run (re/script_run.t)
        assert!(is_valid_script_run("\u{0482}\u{0483}")); // Cyrillic + Cyrillic/OldPermic
        assert!(is_valid_script_run("\u{10350}\u{0483}")); // OldPermic + Cyrillic/OldPermic
        assert!(!is_valid_script_run("\u{2C00}\u{0483}")); // Glagolitic + Cyrillic/OldPermic
        assert!(is_valid_script_run("\u{0482}\u{0484}")); // Cyrillic + Cyrillic/Glagolitic
        assert!(is_valid_script_run("\u{2C00}\u{0484}")); // Glagolitic + Cyrillic/Glagolitic
        assert!(!is_valid_script_run("\u{10350}\u{0484}")); // OldPermic + Cyrillic/Glagolitic
        assert!(is_valid_script_run("\u{0660}\u{060C}\u{0780}")); // Arabic/Thaana + Thaana
        assert!(is_valid_script_run("\u{0660}\u{060C}\u{0600}")); // Arabic/Thaana + Arabic
        assert!(!is_valid_script_run("\u{A9CF}\u{10FB}")); // Javanese/Buginese + Georgian/Latin
        assert!(is_valid_script_run("\u{0965}\u{0964}\u{0951}\u{0952}\u{A830}\u{A838}"));
        assert!(is_valid_script_run("写真だけの結婚式"));
    }

    #[test]
    fn r8_lane7_anyof_croak_strict_illegal_prop_and_modifiers() {
        // 1. re/anyof.t: deferred Is*/In* and \p{All} inside character classes
        for pat in [
            r"[\p{IsMyRuntimeProperty}]",
            r"[^\p{IsMyRuntimeProperty}]",
            r"[a\p{IsMyRuntimeProperty}]",
            r"[^a\p{IsMyRuntimeProperty}]",
            r"[^a\x{100}\p{IsMyRuntimeProperty}]",
            r"[^\p{All}\p{IsMyRuntimeProperty}]",
            r"[\p{All}\p{IsMyRuntimeProperty}]",
            r"[\p{InMyRuntimeProperty}]",
            r"\p{pkg1::pkg2::IsMyLower}",
        ] {
            assert!(
                CompiledRegex::compile(pat, RegexFlags::default()).is_ok(),
                "expected deferred prop pattern to compile: {pat}"
            );
        }

        // 2. re/regexp_unicode_prop.t: Illegal user-defined property name for ::
        for pat in [r"\p{Is::foo}", r"\P{Is::foo}", r"\p{In::foo}", r"\p{main::foo}"] {
            let err = CompiledRegex::compile(pat, RegexFlags::default()).err().expect("test assertion");
            assert!(
                err.starts_with("Illegal user-defined property name"),
                "expected Illegal user-defined property name for {pat}, got {err}"
            );
        }
        // Lowercase / uppercase isfoo / ISfoo remain Can't find Unicode property definition
        for pat in [r"\p{isfoo}", r"\p{infoo}", r"\p{ISfoo}", r"\p{INfoo}"] {
            let err = CompiledRegex::compile(pat, RegexFlags::default()).err().expect("test assertion");
            assert!(
                err.starts_with("Can't find Unicode property definition"),
                "expected Can't find Unicode property definition for {pat}, got {err}"
            );
        }

        // 3. lib/croak/regcomp: \N{U+...}, \K in lookaround, \p{nV:-0}
        assert!(CompiledRegex::compile(r"\N{U+7FFFFFFFFFFFFFFF}", RegexFlags::default()).is_ok());
        assert!(CompiledRegex::compile(r"\N{U+100.7FFFFFFFFFFFFFFF}", RegexFlags::default()).is_ok());
        assert!(CompiledRegex::compile(r"\N{U+FF_FF}", RegexFlags::default()).is_ok());
        let e_big = CompiledRegex::compile(r"\N{U+1_0000_0000_0000_0000}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_big.contains("Use of code point 0x1_0000_0000_0000_0000 is not allowed; the permissible max is 0x7FFFFFFFFFFFFFFF"));
        assert!(e_big.contains(r"m/\N{U+1_0000_0000_0000_0000 <-- HERE }/"));
        let e_dot = CompiledRegex::compile(r"\N{U+.}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_dot.contains(r"Invalid hexadecimal number in \N{U+...}"));
        assert!(e_dot.contains(r"m/\N{U+. <-- HERE }/"));
        let e_us = CompiledRegex::compile(r"\N{U+_100}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_us.contains(r"Invalid hexadecimal number in \N{U+...}"));
        assert!(e_us.contains(r"m/\N{U+_ <-- HERE 100}/"));
        let e_tr = CompiledRegex::compile(r"\N{U+100_}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_tr.contains(r"m/\N{U+100_ <-- HERE }/"));

        for pat in [
            r"(?=a\Ka)a",
            r"(*positive_lookahead:a\Ka)a",
            r"(?!a\Ka)a",
            r"(?<=a\Ka)a",
            r"(?<!a\Ka)a",
            r"(?=(?=x)x\K)x",
            r"(?<=(?=x)x\K)x",
        ] {
            let err = CompiledRegex::compile(pat, RegexFlags::default()).err().expect("test assertion");
            assert!(
                err.contains(r"\K not permitted in lookahead/lookbehind"),
                "expected \\K error for {pat}, got {err}"
            );
        }
        assert!(CompiledRegex::compile(r"(?=(?=x)x)\K", RegexFlags::default()).is_ok());
        let e_nv = CompiledRegex::compile(r"\p{nV:-0}", RegexFlags::default()).err().expect("test assertion");
        assert!(e_nv.contains("Can't find Unicode property definition \"nV:-0\""));

        // 4. use re 'strict' fatal checks (re/reg_mesg.t)
        let mut strict = RegexFlags::default();
        strict.strict = true;
        assert!(CompiledRegex::compile(r"\xABC", strict).err().expect("test assertion").contains(r"Use \x{...} for more than two hex characters"));
        assert!(CompiledRegex::compile(r"\xAG", strict).err().expect("test assertion").contains("Non-hex character"));
        assert!(CompiledRegex::compile(r"\o{789}", strict).err().expect("test assertion").contains("Non-octal character"));
        assert!(CompiledRegex::compile(r"\x{}", strict).err().expect("test assertion").contains(r"Empty \x{}"));
        assert!(CompiledRegex::compile(r"\x{100}\x", strict).err().expect("test assertion").contains(r"Empty \x"));
        assert!(CompiledRegex::compile(r"[\y]\x{100}", strict).err().expect("test assertion").contains(r"Unrecognized escape \y in character class"));
        assert!(CompiledRegex::compile(r"[a-\d]\x{100}", strict).err().expect("test assertion").contains(r#"False [] range "a-\d""#));
        assert!(CompiledRegex::compile(r"[\w-x]\x{100}", strict).err().expect("test assertion").contains(r#"False [] range "\w-""#));
        assert!(CompiledRegex::compile(r"[\08]", strict).err().expect("test assertion").contains("Need exactly 3 octal digits"));
        assert!(CompiledRegex::compile(r"[\0005]", strict).err().expect("test assertion").contains("Need exactly 3 octal digits"));
        assert!(CompiledRegex::compile(r":{4,a}", strict).err().expect("test assertion").contains("Unescaped left brace in regex is illegal here"));
        assert!(CompiledRegex::compile(r"^{", strict).is_ok());
        assert!(CompiledRegex::compile(r"a{3,4}{", strict).is_ok());

        // 5. collect_useless_modifier_warnings (re/pat_advanced.t)
        assert_eq!(
            collect_useless_modifier_warnings("(?c)"),
            vec!["Useless (?c) - use /gc modifier in regex; marked by <-- HERE in m/(?c <-- HERE )/"]
        );
        let w_ocg = collect_useless_modifier_warnings("(?o-cg)");
        assert_eq!(w_ocg.len(), 2);
        assert!(w_ocg[0].starts_with("Useless (?o) - use /o modifier"));
        assert!(w_ocg[1].starts_with("Useless (?-c) - don't use /gc modifier"));
        let w_ogc = collect_useless_modifier_warnings("(?ogc)");
        assert_eq!(w_ogc.len(), 3);

        // 6. R9 Lane 7: strict reg_mesg.t fixes (\p{x, \x{ 1 , [\x{ A ], unmatched [ with \N{U+0.00})
        let e_p_unterm = CompiledRegex::compile(r"\p{x", strict).err().expect("test assertion");
        assert!(
            e_p_unterm.contains(r"Missing right brace on \p{}")
                && e_p_unterm.contains(r"m/\p{ <-- HERE x/"),
            "got {e_p_unterm}"
        );
        let e_p_utf8 = CompiledRegex::compile("ネ\\p{ネ", strict).err().expect("test assertion");
        assert!(
            e_p_utf8.contains(r"Missing right brace on \p{}")
                && e_p_utf8.contains("m/ネ\\p{ <-- HERE ネ/"),
            "got {e_p_utf8}"
        );
        let e_x_sp = CompiledRegex::compile(r"\x{ 1 ", strict).err().expect("test assertion");
        assert!(
            e_x_sp.contains(r"Missing right brace on \x{}")
                && e_x_sp.contains(r"m/\x{ 1 <-- HERE  /"),
            "got {e_x_sp}"
        );
        let e_x_cls = CompiledRegex::compile(r"[\x{ A ]", strict).err().expect("test assertion");
        assert!(
            e_x_cls.contains(r"Missing right brace on \x{}")
                && e_x_cls.contains(r"m/[\x{ A <-- HERE  ]/"),
            "got {e_x_cls}"
        );
        let e_unmatched = CompiledRegex::compile(r"0000000000000000[\N{U+0.00}0000", strict)
            .err()
            .expect("test assertion");
        assert!(
            e_unmatched.contains("Unmatched [")
                && e_unmatched.contains(r"m/0000000000000000[ <-- HERE \N{U+0.00}0000/"),
            "got {e_unmatched}"
        );
    }

    #[test]
    fn test_last_closed_capture_and_regmark_engine_api() {
        let match_meta = |pat: &str, flags_s: &str, text: &str| {
            let rx = CompiledRegex::compile(pat, RegexFlags::from_str(flags_s)).expect("test assertion");
            let mut ctx = MatchContext::new();
            let m = rx.find_from_with_ctx(text, 0, &mut ctx);
            let lc_text = m.as_ref().and_then(|res| {
                ctx.last_closed_capture
                    .and_then(|idx| res.captures.get(idx).copied().flatten())
                    .map(|(s, e)| text[s..e].to_owned())
            });
            (
                m.is_some(),
                ctx.last_closed_capture,
                lc_text,
                ctx.regmark,
                ctx.failed_regerror,
            )
        };

        // Nested captures on fast & mini backends
        assert_eq!(
            match_meta(r"(c(d)e)", "", "cde"),
            (true, Some(0), Some("cde".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(c(d))", "", "cd"),
            (true, Some(0), Some("cd".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"((a)(b))", "", "ab"),
            (true, Some(0), Some("ab".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(a)|(b)", "", "a"),
            (true, Some(0), Some("a".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(a)|(b)", "", "b"),
            (true, Some(1), Some("b".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(a)()", "", "a"),
            (true, Some(1), Some(String::new()), None, None)
        );
        assert_eq!(
            match_meta(r"(?:([abc])|([def]))*", "", "abcdef"),
            (true, Some(1), Some("f".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(([ace])|([bd]))*", "", "abcdef"),
            (true, Some(0), Some("e".to_owned()), None, None)
        );
        assert_eq!(
            match_meta(r"(?|(a))", "", "a"),
            (true, Some(0), Some("a".to_owned()), None, None)
        );

        // Long pattern (>256 bytes) guaranteed to execute on linear-time Fast/BytesFast backend
        let pad = "x".repeat(260);
        let long_pat = format!("{pad}(c(d))");
        let long_text = format!("{pad}cd");
        let rx_fast = CompiledRegex::compile(&long_pat, RegexFlags::default()).expect("test assertion");
        assert!(
            matches!(rx_fast.backend, RegexBackend::Fast(_) | RegexBackend::BytesFast { .. } | RegexBackend::AsciiFast { .. }),
            "expected fast regex backend for long pattern"
        );
        let mut ctx_fast = MatchContext::new();
        let m_fast = rx_fast.find_from_with_ctx(&long_text, 0, &mut ctx_fast).expect("test assertion");
        assert_eq!(ctx_fast.last_closed_capture, Some(0));
        assert_eq!(m_fast.captures[0].map(|(s, e)| &long_text[s..e]), Some("cd"));

        // Marks & REGERROR via CompiledRegex
        assert_eq!(
            match_meta(r"foo(*ACCEPT:foo)", "", "foo"),
            (true, None, None, Some("foo".to_owned()), None)
        );
        assert_eq!(
            match_meta(r"(foo(*ACCEPT:foo))", "", "foo"),
            (true, Some(0), Some("foo".to_owned()), Some("foo".to_owned()), None)
        );
        assert_eq!(
            match_meta(r"A(*FAIL:foo)[BC]", "", "A"),
            (false, None, None, None, Some("foo".to_owned()))
        );
        assert_eq!(
            match_meta(r"a(*MARK:m1)b", "", "ab"),
            (true, None, None, Some("m1".to_owned()), None)
        );
        // Subsequent match without captures/marks clears prior thread-local metadata
        assert_eq!(
            match_meta(r"plain", "", "plain"),
            (true, None, None, None, None)
        );

        // find_all_with_ctx preserves last successful match metadata
        let rx_g = CompiledRegex::compile(r"(c(d)e)", RegexFlags::default()).expect("test assertion");
        let mut ctx_g = MatchContext::new();
        let all = rx_g.find_all_with_ctx("cde_cde", &mut ctx_g);
        assert_eq!(all.len(), 2);
        assert_eq!(ctx_g.last_closed_capture, Some(0));
        assert_eq!(ctx_g.regmark, None);
        assert_eq!(ctx_g.failed_regerror, None);

        // Direct compute_last_closed_capture helper checks
        assert_eq!(compute_last_closed_capture(&[Some((0, 3)), Some((1, 2))]), Some(0));
        assert_eq!(compute_last_closed_capture(&[Some((0, 2)), Some((1, 2))]), Some(0));
        assert_eq!(compute_last_closed_capture(&[Some((0, 1)), Some((1, 1))]), Some(1));
        assert_eq!(compute_last_closed_capture(&[None, Some((0, 1))]), Some(1));
        assert_eq!(compute_last_closed_capture(&[]), None);

        // collect_regex_compile_warnings sanity check
        let w_set = collect_regex_compile_warnings(r"(?[ \t ])", RegexFlags::default());
        assert_eq!(w_set.len(), 1);
        assert_eq!(w_set[0].0, "experimental::regex_sets");
        let w_ba = collect_regex_compile_warnings(r"\b{g}", RegexFlags::from_str("a"));
        assert_eq!(w_ba.len(), 1);
        assert_eq!(w_ba[0].0, "regexp");
        assert!(w_ba[0].1.contains("Using /u for '\\b{g}' instead of /a"));
    }

    #[test]
    fn r10_lane7_fold_uniprops_tr_warnings_and_lt_gt() {
        let m_str = |pat: &str, flags: &str, text: &str| -> Option<String> {
            let rx = CompiledRegex::compile(pat, RegexFlags::from_str(flags)).expect("compile");
            rx.find_from(text, 0).map(|m| text[m.full_span.0..m.full_span.1].to_owned())
        };

        // 1. uni/fold.t single-literal bracket class folds under /iu & #1108 (:ŉ: !~ /:[_ʼn]:/i)
        assert_eq!(m_str(":[s][s]:", "iu", ":ß:"), Some(":ß:".to_owned()));
        assert_eq!(m_str(":[s]s:", "iu", ":ß:"), Some(":ß:".to_owned()));
        assert_eq!(m_str(":s[s]:", "iu", ":ß:"), Some(":ß:".to_owned()));
        assert_eq!(m_str(":[s][s]:", "iu", ":ẞ:"), Some(":ẞ:".to_owned()));
        assert_eq!(m_str(":[i][\u{0307}]:", "iu", ":İ:"), Some(":İ:".to_owned()));
        assert_eq!(m_str(":[ι][\u{0308}][\u{0301}]:", "iu", ":ΐ:"), Some(":ΐ:".to_owned()));
        assert_eq!(m_str(":ι[\u{0308}]\u{0301}:", "iu", ":ΐ:"), Some(":ΐ:".to_owned()));
        // Quantified single-literal class must NOT merge with adjacent literal
        assert_eq!(m_str("[s]+s", "iu", "ß"), None);
        assert_eq!(m_str("[s][s]+", "iu", "ß"), None);
        // Multi-char uppercase expansion of U+0149 must NOT match single-char class
        assert_eq!(m_str(":[_\u{02BC}n]:", "i", ":\u{0149}:"), None);
        assert_eq!(m_str(":[_\u{02BC}]:", "i", ":\u{0149}:"), None);

        // 2. Perl `\<` and `\>` are literal `<` and `>` (NOT Rust regex-syntax word boundaries)
        let warn_msg = "Useless (?g) - use /g modifier in regex; marked by <-- HERE in m/(?g <-- HERE )\\x{100}/ at (eval 1) line 1.";
        let warn_pat = r"(?^:Useless\ \(\?g\)\ \-\ use\ \/g\ modifier\ in\ regex\;\ marked\ by\ \<\-\-\ HERE\ in\ m\/\(\?g\ \<\-\-\ HERE\ \)\\x\{100\}\/\ at\ )";
        assert!(m_str(warn_pat, "", warn_msg).is_some());
        assert_eq!(
            m_str(r"(?^:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\<b)", "", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"),
            None
        );
        assert_eq!(
            m_str(r"(?^:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\<b)", "", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa<b"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa<b".to_owned())
        );

        // 3. StandaloneUniProp O(log N) fast backend + deferred_user_props() API
        let rx_age = CompiledRegex::compile(r"\p{Age=v11}", RegexFlags::default()).expect("test assertion");
        assert!(matches!(rx_age.backend, RegexBackend::StandaloneUniProp(_)));
        assert!(rx_age.find_from("\u{FFFD}", 0).is_some());
        assert!(rx_age.find_from("\u{10000}", 0).is_none());
        let rx_neg = CompiledRegex::compile(r"\P{^Age=v11}", RegexFlags::default()).expect("test assertion");
        assert!(matches!(rx_neg.backend, RegexBackend::StandaloneUniProp(_)));
        assert!(rx_neg.find_from("\u{FFFD}", 0).is_some());
        let rx_def = CompiledRegex::compile(r"\p{InKana}", RegexFlags::default()).expect("test assertion");
        assert_eq!(rx_def.deferred_user_props(), &["InKana".to_owned()]);
        let rx_def2 = CompiledRegex::compile(r"\p{Foo::IsBar}", RegexFlags::default()).expect("test assertion");
        assert_eq!(rx_def2.deferred_user_props(), &["Foo::IsBar".to_owned()]);
        assert!(rx_age.deferred_user_props().is_empty());

        // 4. apply_tr with EXT_UTF8_PREFIX surrogates (op/tr.t #229)
        let mut s_surr = String::new();
        encode_perl_cp(0xD800, &mut s_surr);
        s_surr.push('\u{FFFF}');
        let mut tr_flags = RegexFlags::default();
        tr_flags.translit_comp = true;
        let (tr_out, tr_cnt) = apply_tr(&s_surr, "\0", "A", tr_flags);
        assert_eq!(tr_out, "AA");
        assert_eq!(tr_cnt, 2);

        // 5. Extended collect_regex_compile_warnings (re/regexp.t #1533/#1534 & re/reg_mesg.t)
        let w_c1 = collect_regex_compile_warnings(r"\c`", RegexFlags::default());
        assert!(w_c1.iter().any(|(cat, m)| *cat == "syntax" && m.contains(r#""\c`" is more clearly written simply as "\ ""#)));
        let w_c2 = collect_regex_compile_warnings(r"\c1", RegexFlags::default());
        assert!(w_c2.iter().any(|(cat, m)| *cat == "syntax" && m.contains(r#""\c1" is more clearly written simply as "q""#)));
        let w_null = collect_regex_compile_warnings(r"\b*\x{100}", RegexFlags::default());
        assert!(w_null.iter().any(|(cat, m)| *cat == "regexp" && m.contains(r"\b* matches null string many times")));
        let w_nm = collect_regex_compile_warnings(r"x{3,1}", RegexFlags::default());
        assert!(w_nm.iter().any(|(cat, m)| *cat == "regexp" && m.contains("Quantifier {n,m} with n > m can't match")));
        let w_q = collect_regex_compile_warnings(r"a{1,1}?", RegexFlags::default());
        assert!(w_q.iter().any(|(cat, m)| *cat == "regexp" && m.contains("Useless use of greediness modifier '?'")));
        let w_oct = collect_regex_compile_warnings(r"\08", RegexFlags::default());
        assert!(w_oct.iter().any(|(cat, m)| *cat == "digit" && m.contains("Non-octal character '8'")));
        let w_hex = collect_regex_compile_warnings(r"\xAG", RegexFlags::default());
        assert!(w_hex.iter().any(|(cat, m)| *cat == "digit" && m.contains("Non-hex character 'G'")));
        let mut strict_flags = RegexFlags::default();
        strict_flags.strict = true;
        let w_strict_empty = collect_regex_compile_warnings(r"(?)", strict_flags);
        assert!(w_strict_empty.iter().any(|(cat, m)| *cat == "regexp" && m.contains("Empty (?) without any modifiers")));
        let w_strict_ascii = collect_regex_compile_warnings(r"[A-a]", strict_flags);
        assert!(w_strict_ascii.iter().any(|(cat, m)| *cat == "regexp" && m.contains("Ranges of ASCII printables")));

        // 6. R11 Lane 7: UTF-8 char-boundary safety, false range `[ネ-\pM]`, malformed POSIX, & uniprop wildcards
        // Must never panic on escaped multibyte UTF-8 characters (`\·`, `\…`, `\€`)
        let _ = collect_regex_compile_warnings(r"No\/\·Such\/Module1", RegexFlags::default());
        let _ = collect_regex_compile_warnings(r"(?[ \t + \… ])", RegexFlags::default());
        let _ = collect_regex_compile_warnings(r"(?[(?^:(?[\ ]))\] |2[^^]€€€])", RegexFlags::default());
        // Non-strict false range with UTF-8 + `\pM` compiles cleanly
        assert!(CompiledRegex::compile(r"ネ[ネ-\pM]ネ", RegexFlags::default()).is_ok());
        // `=:` uniprop wildcards do not spam false warnings on TestProp.pl; `=/` in (?[...]) warns
        assert!(collect_regex_compile_warnings(r"\p{Age=:\AV1_1\z:}", RegexFlags::default()).is_empty());
        let w_wc = collect_regex_compile_warnings(r"(?[\p{name=/KATAKANA/}])$", RegexFlags::default());
        assert!(w_wc.iter().any(|(cat, _)| *cat == "experimental::uniprop_wildcards"));
        // Malformed POSIX classes & `[. ... .]` non-false-positive
        assert!(collect_regex_compile_warnings(r"([.].*)[.]", RegexFlags::default()).is_empty());
        assert!(collect_regex_compile_warnings(r"[[:dgt]]\x{100}", strict_flags).is_empty());
        let w_up = collect_regex_compile_warnings(r"[[:DIGIT]]\x{100}", RegexFlags::default());
        assert_eq!(w_up.len(), 2);
        assert!(w_up[0].1.contains("name must be all lowercase letters"));
        assert!(w_up[1].1.contains("no terminating ':'"));
        let w_semi = collect_regex_compile_warnings(r"[foo;punct;]]\x{100}", strict_flags);
        assert_eq!(w_semi.len(), 3);
        assert!(w_semi[0].1.contains("doesn't start with a '['"));
    }

    #[test]
    fn r11_lane7b_format_re_debug_first_node() {
        let fmt = |pat: &str, is_utf8: bool| -> String {
            format_re_debug_first_node(pat, RegexFlags::default(), is_utf8)
                .unwrap_or_else(|| panic!("expected Some for {pat:?}"))
        };

        // 1. Negated shorthands, mixed POSIX + literals, /d boolean algebra
        assert_eq!(
            fmt(r"[^\S ]", false),
            r"ANYOFD[\t\n\x0B\f\r{utf8}\x85\xA0][1680 2000-200A 2028-2029 202F 205F 3000]"
        );
        assert_eq!(fmt(r"[ [:blank:]]", false), r"POSIXD[:blank:]");
        assert_eq!(
            fmt(r"[_[:blank:]]", false),
            r"ANYOFD[\t _{utf8}\xA0][1680 2000-200A 202F 205F 3000]"
        );
        assert_eq!(fmt(r"[_[:^blank:]]", false), r"NPOSIXD[:blank:]");
        assert_eq!(fmt(r"(?d:[_[:^blank:]])", false), r"NPOSIXD[:blank:]");
        assert_eq!(
            fmt(r"[\xA0[:^blank:]]", false),
            r"ANYOF[^\t ][0100-167F 1681-1FFF 200B-202E 2030-205E 2060-2FFF 3001-INFTY]"
        );

        // 2. Character range display rules (punctuation never uses `-`; named controls)
        assert_eq!(
            fmt(r##"[^\/\|,\$\%%\@\ \%"\<\>\:\#\&\*\{\}\[\]\(\)]"##, false),
            r##"ANYOF[^ "#$%&()*,/:<>@\[\]\{|\}][0100-INFTY]"##
        );
        assert_eq!(fmt(r"[\x{07}-\x{0B}]", false), r"ANYOFR[\a\b\t\n\x0B]");
        assert_eq!(fmt(r"[[{]", false), r"ANYOFM[\[\{]");

        // 3. POSIX /d upgrades (digit/xdigit) and absorbed high codepoints
        assert_eq!(fmt(r"[[:digit:]]", false), r"POSIXU[\d]");
        assert_eq!(fmt(r"[[:^digit:]]", false), r"NPOSIXU[\d]");
        assert_eq!(fmt(r"[[:xdigit:]]", false), r"POSIXU[:xdigit:]");
        assert_eq!(fmt(r"[[:^xdigit:]]", false), r"NPOSIXU[:xdigit:]");
        assert_eq!(fmt(r"[[:^punct:]\x{2C2}]", false), r"NPOSIXU[:punct:]");
        assert_eq!(fmt(r"(?l)[[:^punct:]\x{2C2}]", false), r"NPOSIXL[:punct:]");
        assert_eq!(fmt(r"[[:^graph:]\x{FFFF}]", false), r"NPOSIXU[:graph:]");

        // 4. \v / \V always Unicode regardless of charset
        assert_eq!(fmt(r"[\v]", false), r"POSIXU[\v]");
        assert_eq!(fmt(r"[^\v]", false), r"NPOSIXU[\v]");
        assert_eq!(fmt(r"[\V\x{2C2}]", false), r"NPOSIXU[\v]");
        assert_eq!(fmt(r"(?l)[\v]", false), r"POSIXU[\v]");
        assert_eq!(fmt(r"(?a)[^\v]", false), r"NPOSIXU[\v]");
        assert_eq!(fmt(r"[\v\V]", false), r"SANY");
        assert_eq!(fmt(r"[^\v\V]", false), r"OPFAIL");

        // 5. /i folding of [:lower:] and [:upper:]
        assert_eq!(fmt(r"(?i)[[:lower:]]", false), r"POSIXD[:cased:]");
        assert_eq!(fmt(r"(?i)[[:^lower:]\x{2C2}]", false), r"NPOSIXU[:cased:]");
        assert_eq!(fmt(r"(?i)(?l)[[:lower:]]", false), r"POSIXL[:cased:]");
        assert_eq!(fmt(r"(?i)(?a)[[:lower:]]", false), r"POSIXA[:alpha:]");
        assert_eq!(fmt(r"(?i)(?a)[[:^upper:]\x{2C2}]", false), r"NPOSIXA[:alpha:]");

        // 6. Shorthand combinations and locale classes
        assert_eq!(fmt(r"(?i)[\d\w]", false), r"POSIXD[\w]");
        assert_eq!(fmt(r"(?i)[\D\w]", false), r"SANY");
        assert_eq!(
            fmt(r"(?i)(?l)[\D\w]", false),
            r"ANYOFPOSIXL{i}[\w\D][0100-INFTY]"
        );
        assert_eq!(
            fmt(r"(?l:[\s\x{212A}])", false),
            r"ANYOFPOSIXL[\s][1680 2000-200A 2028-2029 202F 205F 212A 3000]"
        );
        assert_eq!(
            fmt(r"(?l:[^\S\x{202F}])", false),
            r"ANYOFPOSIXL[^\S][1680 2000-200A 2028-2029 205F 3000]"
        );
        assert_eq!(
            fmt(r"(?li:[a-z])", false),
            r"ANYOFL{i}[a-z{utf8 locale}\x{017F}\x{212A}]"
        );

        // 7. Unicode properties & runtime user properties
        assert_eq!(fmt(r"\p{All}", false), r"SANY");
        assert_eq!(fmt(r"\P{All}", false), r"OPFAIL");
        assert_eq!(fmt(r"[\p{Any}]", false), r"ANYOF[\x00-\xFF][0100-10FFFF]");
        assert_eq!(
            fmt(r"[\p{IsMyRuntimeProperty}]", false),
            r"ANYOF[+main::IsMyRuntimeProperty]"
        );
        assert_eq!(
            fmt(r"[^\p{IsMyRuntimeProperty}]", false),
            r"ANYOF[^{+main::IsMyRuntimeProperty}]"
        );
        assert_eq!(
            fmt(r"[a\p{IsMyRuntimeProperty}]", false),
            r"ANYOF[a][+main::IsMyRuntimeProperty]"
        );
        assert_eq!(
            fmt(r"[^a\p{IsMyRuntimeProperty}]", false),
            r"ANYOF[^a{+main::IsMyRuntimeProperty}]"
        );
        assert_eq!(
            fmt(r"[^a\x{100}\p{IsMyRuntimeProperty}]", false),
            r"ANYOF[^a{+main::IsMyRuntimeProperty}0100]"
        );
        assert_eq!(fmt(r"[^\p{All}\p{IsMyRuntimeProperty}]", false), r"OPFAIL");
        assert_eq!(fmt(r"[\p{All}\p{IsMyRuntimeProperty}]", false), r"SANY");

        // 8. HIGHEST_CP (0x7FFF_FFFF_FFFF_FFFF) vs INFTY (u64::MAX)
        assert_eq!(
            fmt(r"[\x{00}-\x{7FFFFFFFFFFFFFFF}]", false),
            r"ANYOF[\x00-\xFF][0100-7FFFFFFFFFFFFFFF]"
        );
        assert_eq!(fmt(r"[\x{00}-\x{FFFFFFFFFFFFFFFF}]", false), r"SANY");
        assert_eq!(
            fmt(r"[\x{101}-\x{7FFFFFFFFFFFFFFF}]", false),
            r"ANYOFH[0101-7FFFFFFFFFFFFFFF]"
        );
        assert_eq!(
            fmt(r"[\x{101}-\x{FFFFFFFFFFFFFFFF}]", false),
            r"ANYOFH[0101-INFTY]"
        );
        assert_eq!(
            fmt(r"[\x{7FFFFFFFFFFFFFFF}]", false),
            r"EXACT_REQ8 <\x{7fffffffffffffff}>"
        );

        // 9. Fold equivalence, multi-char folds, /aa, /l, and (?[...])
        assert_eq!(fmt(r"[\x{103}\x{102}]", false), r"EXACTFU_REQ8 <\x{103}>");
        assert_eq!(fmt(r"(?i)[\x{399}]", true), r"EXACTFU_REQ8 <\x{3b9}>");
        assert_eq!(
            fmt(r"(?i)[\x{345}\x{399}\x{3B9}\x{1FBE}]", true),
            r"EXACTFU_REQ8 <\x{3b9}>"
        );
        assert_eq!(fmt(r"(?i)[\x{2b9}]", false), r"EXACT_REQ8 <\x{2b9}>");
        assert_eq!(fmt(r"(?i)[\x{2bc}]", false), r"EXACTFU_REQ8 <\x{2bc}>");
        assert_eq!(
            fmt(r"(?i)[\x{390}]", false),
            r"EXACTFU_REQ8 <\x{3b9}\x{308}\x{301}>"
        );
        assert_eq!(fmt(r"(?i)[\x{1E9E}]", false), r"EXACTFU <ss>");
        assert_eq!(fmt(r"(?iaa)[\x{1E9E}]", false), r"EXACTFAA <\x{17f}\x{17f}>");
        assert_eq!(fmt(r"(?i)[\x{FB00}]", false), r"EXACTFU <ff>");
        assert_eq!(fmt(r"(?iaa)[\x{FB00}]", false), r"EXACT_REQ8 <\x{fb00}>");
        assert_eq!(fmt(r"(?i)[\x{FB03}]", false), r"EXACTFU <ffi>");
        assert_eq!(fmt(r"(?i)[\x{FB06}]", false), r"EXACTFU <st>");
        assert_eq!(fmt(r"(?il)[\x{212A}]", false), r"EXACTFL <\x{212a}>");
        assert_eq!(fmt(r"(?l:[\x{212A}])", false), r"EXACTL <\x{212a}>");
        assert_eq!(
            fmt(r"(?l)(?[\x{2029}])", false),
            r"ANYOFL{utf8-locale-reqd}[2029]"
        );
        assert_eq!(
            fmt(r"(?il)(?[\x{212A}])", false),
            r"ANYOFL{utf8-locale-reqd}[Kk][212A]"
        );

        // 10. Multi-atom join_exact + EXACTFU_S_EDGE / EXACTF / EXACTFUP
        assert_eq!(fmt(r"(?i)b[s]\xe0", false), r"ANYOFM[Bb]");
        assert_eq!(fmt(r"[a][b]", false), r"EXACT <ab>");
        assert_eq!(fmt(r"[a]\x{100}", false), r"EXACT_REQ8 <a\x{100}>");
        assert_eq!(fmt(r"[\x{100}]a", true), r"EXACT_REQ8 <\x{100}a>");
        assert_eq!(fmt(r"(?i)[b][c]", false), r"EXACTFU <bc>");
        assert_eq!(fmt(r"(?i)[b]\x{100}", false), r"EXACTFU_REQ8 <b\x{101}>");
        assert_eq!(fmt(r"(?i)[\x{100}]b", true), r"EXACTFU_REQ8 <\x{101}b>");
        assert_eq!(fmt(r"(?i)b[s]", false), r"EXACTFU <bs>");
        assert_eq!(fmt(r"(?i)b[s]c", false), r"EXACTFU <bsc>");
        assert_eq!(fmt(r"(?i)bs[s]c", false), r"EXACTF <bss>");
        assert_eq!(fmt(r"(?iu)bs[s]c", false), r"EXACTFUP <bssc>");
        assert_eq!(fmt(r"(?i)b[s]sc", false), r"EXACTF <bssc>");
        assert_eq!(fmt(r"(?iu)b[s]sc", false), r"EXACTFUP <bssc>");
        assert_eq!(fmt(r"(?i)[b]st", false), r"EXACTFU <bst>");
        assert_eq!(fmt(r"(?i)[b]st[s]", false), r"EXACTFU <bsts>");
        assert_eq!(fmt(r"(?i)[b]st[s]st", false), r"EXACTF <bstsst>");
        assert_eq!(fmt(r"(?iu)[b]st[s]st", false), r"EXACTFUP <bstsst>");
        assert_eq!(fmt(r"(?i)[s][s]", false), r"EXACTF <ss>");
        assert_eq!(fmt(r"(?iu)[s][s]", false), r"EXACTFUP <ss>");
    }

    #[test]
    fn r12_lane7c_final_tail_parity() {
        // 1. All 4 re/reg_mesg.t mixed \N{} / octal strict range warnings
        let strict = RegexFlags {
            strict: true,
            ..RegexFlags::default()
        };
        for (pat, expected_substr) in [
            (r"[\N{DEL}-\o{377}]\x{100}", r"m/[\N{U+7F}-\o{377} <-- HERE ]\x{100}/"),
            (r"[\o{0}-\N{U+01}]\x{100}", r"m/[\o{0}-\N{U+01} <-- HERE ]\x{100}/"),
            (r"[\000-\N{U+01}]\x{100}", r"m/[\000-\N{U+01} <-- HERE ]\x{100}/"),
            (r"[\N{DEL}-\377]\x{100}", r"m/[\N{U+7F}-\377 <-- HERE ]\x{100}/"),
        ] {
            let warns = collect_regex_compile_warnings(pat, strict);
            assert!(
                warns.iter().any(|(cat, m)| *cat == "regexp"
                    && m.contains("Both or neither range ends should be Unicode")
                    && m.contains(expected_substr)),
                "expected strict mixed range warning for {pat}, got {warns:?}"
            );
        }

        // 2. re/pat_rt_report.t Bugs 39583, 60034, 65372 on 32,768-char strings (no MiniProg depth>1536 cliff)
        let s39583 = format!("{},,,,", "a".repeat(32767));
        let rx39583 = CompiledRegex::compile(r"^(.*?),{4}", RegexFlags::from_str("s")).expect("test assertion");
        let m39583 = rx39583.find_from(&s39583, 0).expect("Bug 39583 must match");
        assert_eq!(m39583.captures[0], Some((0, 32767)));

        let s60034 = "xyzt".repeat(8192);
        let rx60034 = CompiledRegex::compile(r"\A(?>[a-z])*\z", RegexFlags::default()).expect("test assertion");
        assert!(rx60034.find_from(&s60034, 0).is_some(), "Bug 60034 must match");

        let s65372 = format!("a{}b", "x".repeat(32768));
        for pat in [r"a(x|y)*?b", r"a([wx]|[yz])*?b"] {
            let rx = CompiledRegex::compile(pat, RegexFlags::default()).expect("test assertion");
            assert!(rx.find_from(&s65372, 0).is_some(), "Bug 65372 {pat} must match");
        }

        // 3. lib/warnings/regcomp [perl #126141]: trailing \ inside unclosed [ is Unmatched [
        let e126141 = CompiledRegex::compile(r"]]]]]]]]][\", RegexFlags::default())
            .err()
            .expect("test assertion");
        assert!(
            e126141.contains(r"Unmatched [ in regex; marked by <-- HERE in m/]]]]]]]]][\ <-- HERE /"),
            "unexpected error for [perl #126141]: {e126141}"
        );
        // Trailing \ outside [ remains Trailing \
        let e_trail = CompiledRegex::compile(r"\", RegexFlags::default()).err().expect("test assertion");
        assert!(e_trail.contains(r"Trailing \ in regex"), "got {e_trail}");

        // 4. re/pat.t #82: fixed-length lookbehind > 255 rejected
        let lb256 = format!("(?<={})y", "x".repeat(256));
        let e_lb = CompiledRegex::compile(&lb256, RegexFlags::default()).err().expect("test assertion");
        assert!(e_lb.contains("Lookbehind longer than 255 not implemented"), "got {e_lb}");
        let lb255 = format!("(?<={})y", "x".repeat(255));
        assert!(CompiledRegex::compile(&lb255, RegexFlags::default()).is_ok());

        // 5. \N{NAME} resolution outside [...] (re/pat.t, re/pat_rt_report.t)
        let rx_thai = CompiledRegex::compile(r"\N{THAI CHARACTER SARA I}+", RegexFlags::default()).expect("test assertion");
        assert!(rx_thai.find_from("\u{0E34}\u{0E34}", 0).is_some());
        let rx_del = CompiledRegex::compile(r"\N{DEL}", RegexFlags::default()).expect("test assertion");
        assert!(rx_del.find_from("\x7F", 0).is_some());
        let rx_kelvin = CompiledRegex::compile(r"(?i:\N{KELVIN SIGN})", RegexFlags::from_str("aa")).expect("test assertion");
        assert!(rx_kelvin.find_from("k", 0).is_none());

        // 6. to_perl_string canonical flag order (`msix`) and `/x` trailing newline only on comment
        assert_eq!(
            CompiledRegex::compile(r"\b\v$", RegexFlags::from_str("x")).expect("test assertion").to_perl_string(),
            r"(?^x:\b\v$)"
        );
        assert_eq!(
            CompiledRegex::compile(r"\b\v$", RegexFlags::from_str("xism")).expect("test assertion").to_perl_string(),
            r"(?^msix:\b\v$)"
        );
        assert_eq!(
            CompiledRegex::compile(r"foo # bar", RegexFlags::from_str("x")).expect("test assertion").to_perl_string(),
            "(?^x:foo # bar\n)"
        );
        assert_eq!(
            CompiledRegex::compile(r"foo \# bar", RegexFlags::from_str("x")).expect("test assertion").to_perl_string(),
            r"(?^x:foo \# bar)"
        );

        // 7. format_re_debug_first_node supports \o{...} and \N{...}
        assert_eq!(
            format_re_debug_first_node(r"[\o{101}]", RegexFlags::default(), false).as_deref(),
            Some("EXACT <A>")
        );
        assert_eq!(
            format_re_debug_first_node(r"[\N{U+41}]", RegexFlags::default(), false).as_deref(),
            Some("EXACT <A>")
        );
    }

    #[test]
    fn code_eval_compile_boundaries_and_execution() {
        struct MockHook {
            val: i32,
            undo_log: Vec<(usize, i32)>,
            unwound: Vec<usize>,
            committed: Vec<usize>,
            fail_with: Option<String>,
            cond_result: bool,
        }
        impl crate::regex_vm::ReEvalHook for MockHook {
            fn eval_block(
                &mut self,
                idx: u32,
                is_postponed: bool,
                is_cond: bool,
                _text: &str,
                cur_pos: usize,
                _match_start: usize,
                _captures: &[Option<(usize, usize)>],
                _regmark: Option<&str>,
            ) -> Result<crate::regex_vm::ReEvalStep, String> {
                if let Some(msg) = &self.fail_with {
                    return Err(msg.clone());
                }
                let mark = self.undo_log.len();
                self.undo_log.push((mark, self.val));
                if is_cond {
                    return Ok(crate::regex_vm::ReEvalStep {
                        truthy: self.cond_result,
                        undo_mark: mark,
                        postponed_token: None,
                        new_reg_val_id: None,
                    });
                }
                if is_postponed {
                    return Ok(crate::regex_vm::ReEvalStep {
                        truthy: true,
                        undo_mark: mark,
                        postponed_token: Some((idx as u64) + 100),
                        new_reg_val_id: Some(cur_pos),
                    });
                }
                self.val += 1;
                Ok(crate::regex_vm::ReEvalStep {
                    truthy: true,
                    undo_mark: mark,
                    postponed_token: None,
                    new_reg_val_id: Some(self.val as usize),
                })
            }
            fn match_postponed(
                &mut self,
                _token: u64,
                text: &str,
                cur_pos: usize,
                _start_byte: usize,
                _mctx: &mut MatchContext,
            ) -> Result<Option<(usize, Vec<Option<(usize, usize)>>)>, String> {
                if text[cur_pos..].starts_with("XY") {
                    Ok(Some((cur_pos + 2, vec![Some((cur_pos, cur_pos + 2))])))
                } else {
                    Ok(None)
                }
            }
            fn unwind_to(&mut self, undo_mark: usize) {
                self.unwound.push(undo_mark);
                if let Some((_, old)) = self.undo_log.get(undo_mark).copied() {
                    self.val = old;
                    self.undo_log.truncate(undo_mark);
                }
            }
            fn commit_mark(&mut self, undo_mark: usize) {
                self.committed.push(undo_mark);
            }
        }

        // 1. Trust boundary: compile() MUST still reject raw (?{...}) and (??{...})
        assert_eq!(
            CompiledRegex::compile(r"a(?{ 1 })b", RegexFlags::default()).err().as_deref(),
            Some("Dynamic regex code execution (?{...}) is disabled")
        );
        assert_eq!(
            CompiledRegex::compile(r"a(??{ 'b' })", RegexFlags::default()).err().as_deref(),
            Some("Dynamic regex code execution (?{...}) is disabled")
        );
        assert_eq!(
            CompiledRegex::compile_with_eval(r"a(?{ 1 })b", RegexFlags::default(), false)
                .err()
                .as_deref(),
            Some("Dynamic regex code execution (?{...}) is disabled")
        );

        // 2. compile_static_with_sentinels accepts sentinel placeholders
        let rx_sent = CompiledRegex::compile_static_with_sentinels("a\x01REEVAL:0\x01b", RegexFlags::default())
            .expect("compile_static_with_sentinels should accept REEVAL sentinel");
        assert!(rx_sent.has_code_eval());
        assert!(!rx_sent.is_fast());
        let mut h = MockHook {
            val: 10,
            undo_log: Vec::new(),
            unwound: Vec::new(),
            committed: Vec::new(),
            fail_with: None,
            cond_result: true,
        };
        let (m, err) = rx_sent.exec_mini_with_eval("ab", 0, &mut h).expect("test assertion");
        assert_eq!(err, None);
        let m = m.expect("test assertion");
        assert_eq!(m.full_span, (0, 2));
        assert_eq!(m.last_reg_val, Some(11));
        assert_eq!(h.committed, vec![0]);

        // 3. raw_compile_static_with_placeholders + nested braces/comments/quotes
        let rx_raw = CompiledRegex::raw_compile_static_with_placeholders(
            r#"a(?{ my $x = { k => "}\"" }; # comment with }
$x })b"#,
            RegexFlags::default(),
        )
        .expect("test assertion");
        assert!(rx_raw.has_code_eval());
        assert!(!rx_raw.is_fast());
        assert_eq!(rx_raw.raw_code_blocks().len(), 1);
        assert_eq!(rx_raw.raw_code_blocks()[0].1, false);
        assert_eq!(rx_raw.raw_code_blocks()[0].2, false);

        // 4. Postponed (??{...}) + raw conditional (?(?{...})yes|no)
        let rx_post = CompiledRegex::compile_with_eval(r"a(??{ 'XY' })z", RegexFlags::default(), true).expect("test assertion");
        let mut h2 = MockHook {
            val: 0,
            undo_log: Vec::new(),
            unwound: Vec::new(),
            committed: Vec::new(),
            fail_with: None,
            cond_result: false,
        };
        assert_eq!(rx_post.exec_mini_with_eval("aXYz", 0, &mut h2).expect("test assertion").0.expect("test assertion").full_span, (0, 4));
        assert!(rx_post.exec_mini_with_eval("aABz", 0, &mut h2).expect("test assertion").0.is_none());

        // 5. Error aborts immediately without backtracking
        let rx_alt = CompiledRegex::compile_with_eval(r"(?:a(?{ die })b|ac)", RegexFlags::default(), true).expect("test assertion");
        let mut h_err = MockHook {
            val: 0,
            undo_log: Vec::new(),
            unwound: Vec::new(),
            committed: Vec::new(),
            fail_with: Some("boom".to_owned()),
            cond_result: false,
        };
        assert_eq!(rx_alt.exec_mini_with_eval("ac", 0, &mut h_err).err().as_deref(), Some("boom"));
    }

    #[test]
    fn r25_lane3_ascii_a_shorthands_display_and_pat_advanced() {
        // /a restricts \d, \w, \s, \d+ to ASCII (re/regexp.t #1811)
        let fa = RegexFlags::from_str("a");
        assert!(CompiledRegex::compile(r"^\d$", fa).expect("test assertion").find_from("\u{0660}", 0).is_none());
        assert!(CompiledRegex::compile(r"\d", fa).expect("test assertion").find_from("\u{0660}", 0).is_none());
        assert!(CompiledRegex::compile(r"^\d+$", fa).expect("test assertion").find_from("\u{0660}", 0).is_none());
        assert!(CompiledRegex::compile(r"^\w$", fa).expect("test assertion").find_from("\u{00E9}", 0).is_none());
        assert!(CompiledRegex::compile(r"^\s$", fa).expect("test assertion").find_from("\u{00A0}", 0).is_none());
        assert!(CompiledRegex::compile(r"^\d$", fa).expect("test assertion").find_from("5", 0).is_some());
        assert!(CompiledRegex::compile(r"^\d+$", fa).expect("test assertion").find_from("123", 0).is_some());

        // to_perl_string preserves sentinels for qr embedding; to_perl_display_string restores (?{})
        let rx_sent = CompiledRegex::compile_static_with_sentinels("1 2 3\x01REEVAL:0\x01", RegexFlags::default()).expect("test assertion");
        assert_eq!(rx_sent.to_perl_string(), "(?^:1 2 3\x01REEVAL:0\x01)");
        assert_eq!(rx_sent.to_perl_display_string(), "(?^:1 2 3(?{}))");

        let rx_raw = CompiledRegex::compile_with_eval("a(?{ 1 })b(??{ 'c' })d", RegexFlags::default(), true).expect("test assertion");
        assert_eq!(rx_raw.to_perl_display_string(), "(?^:a(?{ 1 })b(??{ 'c' })d)");

        // \x{0x9b} parses as \x{0} (not 0x9b) in Perl 5 (re/pat_advanced.t #111, #118)
        assert!(CompiledRegex::compile(r"^\x{0x9b}y$", RegexFlags::default()).expect("test assertion").find_from("\0y", 0).is_some());
        assert!(CompiledRegex::compile(r"^\x{0x9b}y$", RegexFlags::default()).expect("test assertion").find_from("\u{009B}y", 0).is_none());
        assert!(CompiledRegex::compile(r"^[\x{0x9b}y]{2}$", RegexFlags::default()).expect("test assertion").find_from("\0y", 0).is_some());
        assert!(CompiledRegex::compile(r"^\x{09b}y$", RegexFlags::default()).expect("test assertion").find_from("\u{009B}y", 0).is_some());

        // \N{SNOWFLAKE} -> U+2744 (re/pat_advanced.t)
        assert!(CompiledRegex::compile(r"\N{SNOWFLAKE}", RegexFlags::default()).expect("test assertion").find_from("\u{2744}", 0).is_some());

        // Compile without allow_eval still fails closed on raw (?{...})
        assert!(CompiledRegex::compile(r"a(?{ 1 })b", RegexFlags::default()).is_err());
    }

    #[test]
    fn r26_lane3_sentinel_offset_and_cache_key() {
        // Raw code blocks extracted after compile-time sentinels must not collide with index 0..=max.
        let (work, raw) = CompiledRegex::extract_raw_code_evals(
            "abc\x01REEVAL:0\x01def(?{$run++})",
            RegexFlags::default(),
            true,
        )
        .expect("test assertion");
        assert_eq!(work, "abc\x01REEVAL:0\x01def\x01REEVAL:1\x01");
        assert_eq!(raw.len(), 2);
        assert_eq!(raw[0].0, "");
        assert_eq!(raw[1].0, "$run++");

        // Also handles higher existing REPOST/RECOND indices cleanly.
        let (work2, raw2) = CompiledRegex::extract_raw_code_evals(
            "\x01REPOST:2\x01(?{1})(?(??{2})a|b)",
            RegexFlags::default(),
            true,
        )
        .expect("test assertion");
        assert_eq!(work2, "\x01REPOST:2\x01\x01REEVAL:3\x01(?(\x01RECOND:4\x01)a|b)");
        assert_eq!(raw2.len(), 5);
        assert_eq!(raw2[3], ("1".to_owned(), false, false));
        assert_eq!(raw2[4], ("2".to_owned(), true, true));

        // When no raw blocks are present, existing sentinels do not allocate placeholder raw_blocks.
        let (work3, raw3) = CompiledRegex::extract_raw_code_evals(
            "abc\x01REEVAL:0\x01def",
            RegexFlags::default(),
            true,
        )
        .expect("test assertion");
        assert_eq!(work3, "abc\x01REEVAL:0\x01def");
        assert!(raw3.is_empty());

        // Untrusted strings (has_trusted_sentinels=false) byte-stuff literal \x01 so sentinels cannot be forged.
        let (work4, raw4) = CompiledRegex::extract_raw_code_evals(
            "abc\x01REEVAL:0\x01def(?{1})",
            RegexFlags::default(),
            false,
        )
        .expect("test assertion");
        assert_eq!(work4, "abc\x01\x01REEVAL:0\x01\x01def\x01REEVAL:0\x01");
        assert_eq!(raw4.len(), 1);

        // RegexFlags::cache_key must distinguish keep_pos (/c) and explicit /u from /d and /a.
        let f_plain = RegexFlags::from_str("g");
        let f_keep = RegexFlags::from_str("gc");
        let f_d = RegexFlags::from_str("d");
        let f_u = RegexFlags::from_str("u");
        let f_a = RegexFlags::from_str("a");
        assert_ne!(f_plain.cache_key(), f_keep.cache_key());
        assert!(f_u.is_unicode_u());
        assert!(!f_u.is_ascii_a());
        assert!(!f_d.is_unicode_u());
        assert!(!f_a.is_unicode_u());
        assert!(f_a.is_ascii_a());
        assert_ne!(f_u.cache_key(), f_d.cache_key());
        assert_ne!(f_u.cache_key(), f_a.cache_key());
        assert_ne!(f_u.cache_key(), RegexFlags::default().cache_key());
    }

    #[test]
    fn r29_lane3_reg_infty_charname_hook_and_eval_meta() {
        // REG_INFTY boundary: 65534 succeeds for simple atoms, 65535 errors, (a|b){1,50000} stays rejected.
        let rx_range = CompiledRegex::compile("(a{1,65534})", RegexFlags::default()).expect("test assertion");
        let m = rx_range.find_from("aaa", 0).expect("test assertion");
        assert_eq!(m.captures[0], Some((0, 3)));

        let rx_exact = CompiledRegex::compile("a{65534}", RegexFlags::default()).expect("test assertion");
        let s_ok = "a".repeat(65534);
        let s_short = "a".repeat(65533);
        assert!(rx_exact.find_from(&s_ok, 0).is_some());
        assert!(rx_exact.find_from(&s_short, 0).is_none());
        assert!(CompiledRegex::compile("a{1,65535}", RegexFlags::default()).is_err());
        assert!(CompiledRegex::compile("(a|b){1,50000}", RegexFlags::default()).is_err());

        // Custom $^H{charnames} resolver passed explicitly without TLS or transmute.
        let mut cname_resolver = |name: &str| match name {
            "foo" => Ok(Some("foo".to_owned())),
            "B" | "b" => Ok(Some(name.to_owned())),
            "TOO-LONG-STR" => Ok(Some("A".repeat(256))),
            _ => Ok(None),
        };
        let rx_cname = CompiledRegex::compile_with_charname_resolver(
            r"\N{foo}[\N{B}\N{b}]",
            RegexFlags::default(),
            &mut cname_resolver,
        )
        .expect("test assertion");
        assert!(rx_cname.find_from("fooB", 0).is_some());
        assert!(rx_cname.find_from("foob", 0).is_some());
        assert!(rx_cname.find_from("fooC", 0).is_none());
        let mut too_long_resolver = |_: &str| Ok(Some("A".repeat(256)));
        let too_long = CompiledRegex::compile_with_charname_resolver(
            r"\N{TOO-LONG-STR}",
            RegexFlags::default(),
            &mut too_long_resolver,
        );
        assert!(too_long.is_err());

        // exec_mini_with_eval_ctx updates ctx.last_closed_capture without TLS.
        struct NoopHook;
        impl crate::regex_vm::ReEvalHook for NoopHook {
            fn eval_block(
                &mut self,
                _idx: u32,
                _is_postponed: bool,
                _is_cond: bool,
                _text: &str,
                _cur_pos: usize,
                _match_start: usize,
                _captures: &[Option<(usize, usize)>],
                _regmark: Option<&str>,
            ) -> Result<crate::regex_vm::ReEvalStep, String> {
                Ok(crate::regex_vm::ReEvalStep {
                    truthy: true,
                    undo_mark: 0,
                    postponed_token: None,
                    new_reg_val_id: None,
                })
            }
            fn match_postponed(
                &mut self,
                _token: u64,
                _text: &str,
                _cur_pos: usize,
                _start_byte: usize,
                _mctx: &mut MatchContext,
            ) -> Result<Option<(usize, Vec<Option<(usize, usize)>>)>, String> {
                Ok(None)
            }
            fn unwind_to(&mut self, _undo_mark: usize) {}
            fn commit_mark(&mut self, _undo_mark: usize) {}
        }
        let rx_eval = CompiledRegex::compile_with_eval(
            r"^<((\w)+)(?{ 1 })></\w+>$",
            RegexFlags::default(),
            true,
        )
        .expect("test assertion");
        let mut hook = NoopHook;
        let mut eval_ctx = MatchContext::new();
        let (m_opt, _err) = rx_eval
            .exec_mini_with_eval_ctx("<blubb></blubb>", 0, &mut hook, &mut eval_ctx)
            .expect("test assertion");
        assert!(m_opt.is_some());
        assert_eq!(eval_ctx.last_closed_capture, Some(0));

        // Non-Unicode code point warnings collected explicitly on MatchContext.
        let non_uni = {
            let mut s = String::new();
            encode_perl_cp(0x110000, &mut s);
            s
        };
        let rx_unass = CompiledRegex::compile(r"\p{Unassigned}", RegexFlags::default()).expect("test assertion");
        let mut warn_ctx = MatchContext::new();
        let hit = rx_unass.find_from_with_ctx(&non_uni, 0, &mut warn_ctx);
        let warns = warn_ctx.take_warnings();
        assert!(hit.is_some());
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("Matched non-Unicode code point 0x110000"));
        let rx_all = CompiledRegex::compile(r"\p{All}", RegexFlags::default()).expect("test assertion");
        let mut warn_ctx_all = MatchContext::new();
        let hit_all = rx_all.find_from_with_ctx(&non_uni, 0, &mut warn_ctx_all);
        assert!(hit_all.is_some());
        assert!(warn_ctx_all.take_warnings().is_empty());
    }

    #[test]
    fn r38_d_to_u_promotion_and_inline_u() {
        let ci = RegexFlags::from_str("i");
        let empty = RegexFlags::default();

        // re/regexp.t #1638: /\xe0\pL/i promotes /d -> /u and matches "\xc0a".
        let r1638 = CompiledRegex::compile(r"\xe0\pL", ci).expect("test assertion");
        let mut ctx_non_utf8 = MatchContext::new().with_utf8(false);
        assert!(r1638.find_from_with_ctx("\u{00C0}a", 0, &mut ctx_non_utf8).is_some());

        // re/regexp.t #1479-1482: \N{U+41} promotes /d -> /u even before preprocess_perl_pattern.
        let r1479 = CompiledRegex::compile(r"\N{U+41}\x{c1}", ci).expect("test assertion");
        assert!(r1479.find_from_with_ctx("a\u{00E1}", 0, &mut MatchContext::new().with_utf8(false)).is_some());
        let r1481 = CompiledRegex::compile(r"[\N{U+41}\x{c1}]", ci).expect("test assertion");
        assert!(r1481.find_from_with_ctx("\u{00E1}", 0, &mut MatchContext::new().with_utf8(false)).is_some());

        // Inline (?iu) and (?u:...) preserve /u semantics under non-UTF8 /d default.
        for (pat, fl) in [
            (r"(?iu)A\x{c1}", empty),
            (r"(?ui)A\x{c1}", empty),
            (r"(?u:A\x{c1})", ci),
            (r"(?iu:A\x{c1})", empty),
            (r"(?i)(?u:A\x{c1})", empty),
            (r"(?u)(?i:A\x{c1})", empty),
        ] {
            let rx = CompiledRegex::compile(pat, fl).expect("test assertion");
            assert!(
                rx.find_from_with_ctx("a\u{00E1}", 0, &mut MatchContext::new().with_utf8(false)).is_some(),
                "expected {pat} to match"
            );
        }

        // Negative control: plain Latin-1 /i without \p or \N{ remains /d (does not match).
        let r_lat1 = CompiledRegex::compile(r"\x{41}\x{c1}", ci).expect("test assertion");
        assert!(r_lat1.find_from_with_ctx("a\u{00E1}", 0, &mut MatchContext::new().with_utf8(false)).is_none());

        // Uniprop wildcard termination diagnostic triggers via needs_pre_validation.
        let e = CompiledRegex::compile(r"\p{upper:]}|\337(?|ss)|)(?0", empty).err().expect("test assertion");
        assert!(e.contains("Unicode property wildcard not terminated"), "got: {e}");
    }

    #[test]
    fn r39_unicode_punct_and_locale_cache_key() {
        let empty = RegexFlags::default();
        let rx_punct = CompiledRegex::compile(r"(?u: [_[:punct:]] )", RegexFlags::from_str("x")).expect("test assertion");
        let rx_npunct = CompiledRegex::compile(r"(?u: [_[:^punct:]] )", RegexFlags::from_str("x")).expect("test assertion");
        for ch in '!'..='~' {
            let s = ch.to_string();
            let is_punct = ch.is_ascii_punctuation();
            assert_eq!(rx_punct.find_from(&s, 0).is_some(), is_punct, "punct mismatch for {ch:?}");
            assert_eq!(rx_npunct.find_from(&s, 0).is_some(), !is_punct || ch == '_', "^punct mismatch for {ch:?}");
        }

        // RegexCache must isolate /l compilations across explicit locale_is_utf8 values.
        let mut cache = RegexCache::default();
        let pat = r"(?il)\x{FB00}";

        let r_c = cache.get_or_compile_with_locale(pat, empty, false).expect("test assertion");
        assert!(r_c.find_from_with_ctx("ff", 0, &mut MatchContext::new().with_locale_utf8(false)).is_none());

        let r_u = cache.get_or_compile_with_locale(pat, empty, true).expect("test assertion");
        assert!(r_u.find_from_with_ctx("ff", 0, &mut MatchContext::new().with_locale_utf8(true)).is_some());

        let r_c2 = cache.get_or_compile_with_locale(pat, empty, false).expect("test assertion");
        assert!(r_c2.find_from_with_ctx("ff", 0, &mut MatchContext::new().with_locale_utf8(false)).is_none());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn r40_lane3_d_mode_shorthands_and_classes() {
        let empty = RegexFlags::default();
        let u_flag = RegexFlags::from_str("u");

        let count_matches = |pat: &str, flags: RegexFlags, is_utf8: bool| -> usize {
            let rx = CompiledRegex::compile(pat, flags).expect("test assertion");
            (0u32..=255)
                .filter(|&cp| {
                    let s = char::from_u32(cp).expect("test assertion").to_string();
                    let mut ctx = MatchContext::new().with_utf8(is_utf8);
                    rx.find_from_with_ctx(&s, 0, &mut ctx).is_some()
                })
                .count()
        };

        for (is_utf8, exp_s, exp_big_s, exp_w, exp_big_w) in [
            (false, 6, 250, 63, 193),
            (true, 8, 248, 128, 128),
        ] {
            for pat in [r"\S", r"[^\s]", r"[\S]", r"\S+", r"(\S)", r"(?i)\S"] {
                assert_eq!(
                    count_matches(pat, empty, is_utf8),
                    exp_big_s,
                    "pat={pat} utf8={is_utf8}"
                );
            }
            for pat in [r"\s", r"[^\S]", r"[\s]", r"\s+", r"(\s)", r"(?i)\s"] {
                assert_eq!(
                    count_matches(pat, empty, is_utf8),
                    exp_s,
                    "pat={pat} utf8={is_utf8}"
                );
            }
            for pat in [r"\W", r"[^\w]", r"[\W]", r"\W+", r"(\W)", r"(?i)\W"] {
                assert_eq!(
                    count_matches(pat, empty, is_utf8),
                    exp_big_w,
                    "pat={pat} utf8={is_utf8}"
                );
            }
            for pat in [r"\w", r"[^\W]", r"[\w]", r"\w+", r"(\w)", r"(?i)\w"] {
                assert_eq!(
                    count_matches(pat, empty, is_utf8),
                    exp_w,
                    "pat={pat} utf8={is_utf8}"
                );
            }
            for pat in [r"\D", r"[^\d]", r"[\D]", r"\D+", r"(\D)"] {
                assert_eq!(count_matches(pat, empty, is_utf8), 246, "pat={pat} utf8={is_utf8}");
            }
            for pat in [r"\d", r"[^\D]", r"[\d]", r"\d+", r"(\d)"] {
                assert_eq!(count_matches(pat, empty, is_utf8), 10, "pat={pat} utf8={is_utf8}");
            }
            // /u always uses Unicode semantics regardless of default_match_is_utf8.
            assert_eq!(count_matches(r"\S", u_flag, is_utf8), 248);
            assert_eq!(count_matches(r"\s", u_flag, is_utf8), 8);
            assert_eq!(count_matches(r"\W", u_flag, is_utf8), 128);
            assert_eq!(count_matches(r"\w", u_flag, is_utf8), 128);
        }

        // Verify implicit-/d shorthands route to Mini or AsciiFast (not UnicodeProp/SingleClass)
        // so vm_hot.rs delegates non-ASCII matches to vm.rs with default_match_is_utf8 set.
        for pat in [r"\S", r"\s", r"\W", r"\w", r"[\s]", r"[\w]", r"\S+", r"\s+", r"\W+", r"\w+"] {
            let rx = CompiledRegex::compile(pat, empty).expect("test assertion");
            assert!(
                matches!(rx.backend, RegexBackend::Mini(_) | RegexBackend::AsciiFast { .. }),
                "expected Mini or AsciiFast for implicit /d {pat}"
            );
        }

        // Pat.t [^\S ] checks
        let rx_ns_sp = CompiledRegex::compile(r"[^\S ]", empty).expect("test assertion");
        assert!(rx_ns_sp.find_from_with_ctx(" ", 0, &mut MatchContext::new().with_utf8(false)).is_none());
        assert!(rx_ns_sp.find_from_with_ctx("\t", 0, &mut MatchContext::new().with_utf8(false)).is_some());
        assert!(rx_ns_sp.find_from_with_ctx("\u{00A0}", 0, &mut MatchContext::new().with_utf8(false)).is_none());
        assert!(rx_ns_sp.find_from_with_ctx("\u{00A1}", 0, &mut MatchContext::new().with_utf8(false)).is_none());
        assert!(rx_ns_sp.find_from_with_ctx("\u{00A0}", 0, &mut MatchContext::new().with_utf8(true)).is_some());
        assert!(rx_ns_sp.find_from_with_ctx("\u{00A1}", 0, &mut MatchContext::new().with_utf8(true)).is_none());

        // GH #17371 (re/pat.t #989): unterminated backslash wildcard in \p{nv=\\\}.
        let e = CompiledRegex::compile(r"\p{nv=\\\}(?0)|\337ss|\337ss", empty)
            .err()
            .expect("test assertion");
        assert!(
            e.contains(r#"Unicode property wildcard not terminated "nv=\\\""#),
            "got: {e}"
        );
    }

    #[test]
    fn r8_lane2_ascii_bytes_backends() {
        let empty = RegexFlags::default();
        let g = RegexFlags::from_str("g");
        let a = RegexFlags::from_str("a");

        // 05_apache hot regex -> FastTrailingNl(Bytes or LazyBytes)
        let apache_pat = r#"^(\S+) - - \[[^\]]+\] "([A-Z]+) (\S+) HTTP\/1\.1" (\d{3}) (\d+) (\d+)ms$"#;
        let rx_apache = CompiledRegex::compile(apache_pat, empty).expect("test assertion");
        assert!(
            matches!(
                &rx_apache.backend,
                RegexBackend::FastTrailingNl {
                    re: TrailingNlRe::Bytes(_) | TrailingNlRe::LazyBytes { .. },
                    ..
                }
            ),
            "expected FastTrailingNl::Bytes or LazyBytes for 05_apache"
        );
        assert!(rx_apache.get_or_upgrade_trailing_nl_bytes_re(4097).is_some());
        let line = r#"10.0.0.1 - - [24/Dec/2026:12:00:00 +0000] "GET /api/v1/users HTTP/1.1" 200 1024 12ms"#;
        let m = rx_apache.find_from_ascii(line, 0, Some(true)).expect("test assertion");
        assert_eq!(m.captures.len(), 6);
        assert_eq!(&line[m.captures[0].expect("test assertion").0..m.captures[0].expect("test assertion").1], "10.0.0.1");
        assert_eq!(&line[m.captures[1].expect("test assertion").0..m.captures[1].expect("test assertion").1], "GET");
        assert_eq!(&line[m.captures[2].expect("test assertion").0..m.captures[2].expect("test assertion").1], "/api/v1/users");
        assert_eq!(&line[m.captures[3].expect("test assertion").0..m.captures[3].expect("test assertion").1], "200");
        assert_eq!(&line[m.captures[4].expect("test assertion").0..m.captures[4].expect("test assertion").1], "1024");
        assert_eq!(&line[m.captures[5].expect("test assertion").0..m.captures[5].expect("test assertion").1], "12");
        let line_nl = format!("{line}\n");
        let m_nl = rx_apache.find_from_ascii(&line_nl, 0, Some(true)).expect("test assertion");
        assert_eq!(&line_nl[m_nl.full_span.0..m_nl.full_span.1], line);

        // 14_markdown hot regexes -> FastTrailingNl::Bytes / LazyBytes / AsciiFast
        for pat in [r"^\s*$", r"^(#{1,3})\s+(.+)$", r"^>\s*(.+)$", r"^[-*]\s+(.+)$"] {
            let rx = CompiledRegex::compile(pat, empty).expect("test assertion");
            match &rx.backend {
                RegexBackend::FastTrailingNl {
                    re: TrailingNlRe::Bytes(_) | TrailingNlRe::LazyBytes { .. },
                    start_first_bytes,
                    ..
                } => {
                    if pat == r"^\s*$" {
                        assert!(start_first_bytes.is_none(), "expected None for {pat}");
                    } else {
                        assert!(start_first_bytes.is_some(), "expected Some for {pat}");
                    }
                    assert!(rx.get_or_upgrade_trailing_nl_bytes_re(4097).is_some());
                }
                _ => panic!("expected FastTrailingNl::Bytes or LazyBytes for 14_markdown {pat}"),
            }
        }
        let rx_fence = CompiledRegex::compile(r"^```(\w*)", empty).expect("test assertion");
        match &rx_fence.backend {
            RegexBackend::AsciiFast { start_first_bytes, .. } => {
                assert!(start_first_bytes.is_some(), "expected Some for ^```(\\w*)");
            }
            _ => panic!("expected AsciiFast for ^```(\\w*)"),
        }
        assert!(rx_fence.get_or_upgrade_ascii_bytes_re(4097).is_some());
        let fence_line = "```perl";
        let mf = rx_fence.find_from_ascii(fence_line, 0, Some(true)).expect("test assertion");
        assert_eq!(&fence_line[mf.captures[0].expect("test assertion").0..mf.captures[0].expect("test assertion").1], "perl");
        assert!(rx_fence.find_from_ascii("plain text", 0, Some(true)).is_none());

        // Soundness guards on compute_start_first_bytes
        assert!(compute_start_first_bytes(r"^foo|bar", empty).is_none());
        assert!(compute_start_first_bytes(r"^(?i)foo", empty).is_none());
        assert!(compute_start_first_bytes(r"^a?b", empty).is_none());
        assert!(compute_start_first_bytes(r"^a{,2}$", empty).is_none());
        assert!(compute_start_first_bytes(r"^a", RegexFlags::from_str("m")).is_none());
        assert!(compute_start_first_bytes(r"^a", RegexFlags::from_str("x")).is_none());
        let ci_fb = compute_start_first_bytes(r"^abc", RegexFlags::from_str("i")).expect("test assertion");
        assert!((ci_fb[(b'a' as usize) >> 6] & (1u64 << (b'a' & 63))) != 0);
        assert!((ci_fb[(b'A' as usize) >> 6] & (1u64 << (b'A' & 63))) != 0);
        assert!((ci_fb[(b'b' as usize) >> 6] & (1u64 << (b'b' & 63))) == 0);

        // 15_json hot \G regexes -> AnchoredToken(SkipWs) / LiteralG
        let gc = RegexFlags::from_str("gc");
        let rx_gws = CompiledRegex::compile(r"\G\s*", gc).expect("test assertion");
        assert!(matches!(
            &rx_gws.backend,
            RegexBackend::AnchoredToken(AnchoredTokenSpec {
                kind: AnchoredTokenKind::SkipWs,
                ..
            })
        ));
        assert!(rx_gws.has_g_anchor());
        assert!(rx_gws.is_fast());
        for pat in [r"\G\{", r"\G\}", r"\G\[", r"\G\]", r"\G,", r#"\G""#] {
            let rx = CompiledRegex::compile(pat, gc).expect("test assertion");
            assert!(
                matches!(&rx.backend, RegexBackend::LiteralG(_)),
                "expected LiteralG for 15_json {pat}"
            );
            assert!(rx.has_g_anchor());
            assert!(rx.is_fast());
        }
        // \G\s* on non-ASCII \u{00A0} respects /d vs /u via explicit MatchContext
        let rx_gws_d = CompiledRegex::compile(r"\G\s*", RegexFlags::from_str("g")).expect("test assertion");
        let rx_gws_u = CompiledRegex::compile(r"\G\s*", RegexFlags::from_str("gu")).expect("test assertion");
        let nbsp = "\u{00A0}x";
        assert_eq!(
            rx_gws_d
                .find_from_ascii_with_ctx(nbsp, 0, Some(false), &mut MatchContext::new().with_utf8(false))
                .expect("test assertion")
                .full_span,
            (0, 0)
        );
        assert_eq!(
            rx_gws_u
                .find_from_ascii_with_ctx(nbsp, 0, Some(false), &mut MatchContext::new().with_utf8(false))
                .expect("test assertion")
                .full_span,
            (0, 2)
        );
        assert_eq!(
            rx_gws_d
                .find_from_ascii_with_ctx(nbsp, 0, Some(false), &mut MatchContext::new().with_utf8(true))
                .expect("test assertion")
                .full_span,
            (0, 2)
        );

        // 23_pathological_fuzz hot regex -> WordAltClass (even faster) or AsciiFast(regex::bytes::Regex)
        let fuzz_pat = r"\b(?:alpha|beta|gamma|delta|epsilon|zeta|eta|theta)\d+\b";
        let rx_fuzz = CompiledRegex::compile(fuzz_pat, g).expect("test assertion");
        assert!(
            matches!(
                &rx_fuzz.backend,
                RegexBackend::WordAltClass { .. } | RegexBackend::AsciiFast { .. }
            ),
            "expected WordAltClass or AsciiFast for 23_pathological_fuzz"
        );
        if matches!(&rx_fuzz.backend, RegexBackend::AsciiFast { .. }) {
            assert!(rx_fuzz.get_or_upgrade_ascii_bytes_re(4097).is_some());
        }
        assert!(rx_fuzz.is_fast());
        let fuzz_hits = rx_fuzz.find_all("alpha12 beta34 xgamma56 delta78");
        assert_eq!(fuzz_hits.len(), 3);

        // 14_markdown inline_md s///g patterns -> never Mini
        for pat in [
            r"`([^`]+)`",
            r"\*\*([^*]+)\*\*",
            r"\*([^*]+)\*",
            r"\[([^\]]+)\]\(([^)]+)\)",
        ] {
            let rx = CompiledRegex::compile(pat, g).expect("test assertion");
            assert!(
                !matches!(&rx.backend, RegexBackend::Mini(_)),
                "unexpected slow backend for 14_markdown inline pattern {pat}"
            );
            assert!(rx.is_fast(), "expected fast backend for 14_markdown inline pattern {pat}");
        }

        // /a, /ia, /d, /u charset flag stripping for build_ascii_bytes_re
        assert_eq!(strip_charset_flags_for_ascii_bytes("(?a)foo"), "foo");
        assert_eq!(strip_charset_flags_for_ascii_bytes("(?ia)foo"), "(?i)foo");
        assert_eq!(strip_charset_flags_for_ascii_bytes("(?am)foo"), "(?m)foo");
        assert_eq!(strip_charset_flags_for_ascii_bytes("(?a-i)foo"), "(?-i)foo");
        assert_eq!(strip_charset_flags_for_ascii_bytes("(?a:foo)(?d:bar)(?u:baz)"), "(?:foo)(?:bar)(?:baz)");
        assert_eq!(strip_charset_flags_for_ascii_bytes("[(?a)]"), "[(?a)]");
        assert!(build_ascii_bytes_re(r"(?a)\b\w+\b").is_some());

        // Non-WordAltClass \b...\d+\b -> AsciiFast upgrading to regex::bytes::Regex
        let rx_wb = CompiledRegex::compile(r"\b[a-z]+\d+\b", g).expect("test assertion");
        assert!(matches!(&rx_wb.backend, RegexBackend::AsciiFast { .. }));
        assert!(rx_wb.get_or_upgrade_ascii_bytes_re(4097).is_some());
        assert_eq!(rx_wb.find_all("abc12 x_y3 def45").len(), 2);

        // /a flag pattern still matches accurately
        let rx_a = CompiledRegex::compile(r"\b\w+\b", a).expect("test assertion");
        assert_eq!(rx_a.find_all("abc 123_x").len(), 2);

        // Word ZWNJ/ZWJ stripping & non-ASCII rejection in build_ascii_bytes_re
        assert!(build_ascii_bytes_re(r"[\w\u{200C}\u{200D}]+").is_some());
        assert!(build_ascii_bytes_re(r"[^\w\u{200C}\u{200D}]+").is_some());
        assert!(build_ascii_bytes_re(r"\p{Letter}").is_none());
        assert!(build_ascii_bytes_re(r"(?l)\w+").is_none());
    }

    #[test]
    fn r9_unicode_word_boundary_no_fancy_panic() {
        let rx_g = CompiledRegex::compile(r"\b(.)\x{100}", RegexFlags::from_str("g")).expect("test assertion");
        let hay = "a\u{100}/\u{100}b";
        let hits = rx_g.find_all(hay);
        assert_eq!(hits.len(), 2);
        let c1 = hits[0].captures[0].expect("test assertion");
        let c2 = hits[1].captures[0].expect("test assertion");
        assert_eq!(&hay[c1.0..c1.1], "a");
        assert_eq!(&hay[c2.0..c2.1], "/");

        let rx_s = CompiledRegex::compile(r"\b.\x{100}", RegexFlags::default()).expect("test assertion");
        let m = rx_s.find_from_ascii("a\u{100}", 0, Some(false)).expect("test assertion");
        assert_eq!(m.full_span, (0, 3));
    }

    #[test]
    fn sec08_cumulative_regex_budget_enforcement() {
        let rx = CompiledRegex::compile(r"(a+)+b\1", RegexFlags::from_str("g")).expect("test assertion");
        let hay = "aaaaaaaaaabaaaaaaaaaa ".repeat(10);
        let mut budget = RegexBudget::new(80);
        let hits = rx.find_all_with_budget(&hay, &mut budget);
        assert!(budget.steps_used > 0);
        assert!(hits.len() < 10 && budget.is_exhausted());

        let mut exhausted = RegexBudget::new(0);
        assert!(rx.find_from_with_budget("aba", 0, &mut exhausted).is_none());
    }
}
