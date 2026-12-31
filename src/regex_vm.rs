use std::collections::{HashMap, HashSet};

pub struct MiniMatch {
    pub full_span: (usize, usize),
    pub captures: Vec<Option<(usize, usize)>>,
    /// `(name, capture_slot_idx)` where `capture_slot_idx` is a 0-indexed slot in `captures`.
    pub named: Vec<(String, usize)>,
    /// 0-indexed capture slot (`captures[idx]`) of the most-recently-closed capture group (`$^N`).
    pub last_closed_capture: Option<usize>,
    /// Mark name of the last passed `(*MARK:NAME)` / `(*:NAME)` / `(*ACCEPT:NAME)` etc. (`$::REGMARK`).
    pub regmark: Option<String>,
    /// Final value of `$^R` saved by the last surviving `(?{...})` block on the winning match path.
    pub last_reg_val: Option<usize>,
}

/// Callback interface allowing `MiniProg` to execute embedded Perl `(?{...})`,
/// `(??{...})`, and `(?(?{...})yes|no)` blocks while keeping `perlrs-regex-vm`
/// decoupled from the host VM crate.
pub trait ReEvalHook {
    /// Execute a code block (`is_postponed == false` for `(?{...})` / condition,
    /// `is_postponed == true` for `(??{...})`).
    /// Returns:
    /// - `Ok((truthy, postponed_pattern_or_qr_tag, local_undo_mark))`
    /// - `Err(err_msg)` on uncaught `die` or runtime security error.
    fn eval_block(
        &mut self,
        idx: u32,
        is_postponed: bool,
        is_cond: bool,
        text: &str,
        cur_pos: usize,
        match_start: usize,
        captures: &[Option<(usize, usize)>],
        regmark: Option<&str>,
    ) -> Result<ReEvalStep, String>;

    /// Match a postponed `(??{...})` sub-expression produced by the host VM at `cur_pos`.
    /// Returns `Ok(Some((end_pos, next_caps)))` or `Ok(None)` if it failed to match.
    /// Implementations MUST thread `mctx` so postponed regex execution shares the outer
    /// cumulative `RegexBudget` and match context.
    fn match_postponed(
        &mut self,
        token: u64,
        text: &str,
        cur_pos: usize,
        start_byte: usize,
        mctx: &mut MatchContext,
    ) -> Result<Option<(usize, Vec<Option<(usize, usize)>>)>, String>;

    /// Match a postponed `(??{...})` sub-expression at `cur_pos`, returning all candidate
    /// `(end_pos, next_caps)` matches in Perl backtracking order (first tried first).
    ///
    /// Default implementation delegates to `match_postponed` for backwards compatibility.
    fn match_postponed_all(
        &mut self,
        token: u64,
        text: &str,
        cur_pos: usize,
        start_byte: usize,
        mctx: &mut MatchContext,
    ) -> Result<Vec<(usize, Vec<Option<(usize, usize)>>)>, String> {
        match self.match_postponed(token, text, cur_pos, start_byte, mctx)? {
            Some(m) => Ok(vec![m]),
            None => Ok(Vec::new()),
        }
    }

    /// Unwind host `local` mutations and `$^R` back to `undo_mark` when backtracking past a code block.
    fn unwind_to(&mut self, undo_mark: usize);

    /// Discard a temporary undo mark on match success (keeping `$^R` / side effects).
    fn commit_mark(&mut self, undo_mark: usize);
}

const MAX_MATCH_WARNINGS: usize = 64;

/// Default maximum backtracking / VM steps across a regex match or global `/g` loop.
pub const DEFAULT_REGEX_STEP_BUDGET: usize = 1_000_000;

/// Cumulative step budget shared across regex execution (including `/g` and `s///g` loops).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexBudget {
    pub step_budget: usize,
    pub steps_used: usize,
}

impl RegexBudget {
    #[inline]
    pub const fn new(step_budget: usize) -> Self {
        Self {
            step_budget,
            steps_used: 0,
        }
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.step_budget.saturating_sub(self.steps_used)
    }

    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        self.steps_used >= self.step_budget
    }

    #[inline]
    pub fn charge(&mut self, steps: usize) -> bool {
        self.steps_used = self.steps_used.saturating_add(steps);
        self.steps_used <= self.step_budget
    }

    #[inline]
    pub fn reset(&mut self) {
        self.steps_used = 0;
    }
}

impl Default for RegexBudget {
    #[inline]
    fn default() -> Self {
        Self::new(DEFAULT_REGEX_STEP_BUDGET)
    }
}

/// Backtracking control verb propagated out of a postponed `(??{...})` subpattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostponedVerb {
    Prune,
    Commit,
    Skip(usize),
}

/// Explicit per-match execution context replacing global/TLS regex state
/// (`LOCALE_IS_UTF8`, `DEFAULT_MATCH_IS_UTF8`, `POSTPONED_ENDS_SLOT`,
/// `MATCH_WARNINGS`, `CURRENT_EVAL_LAST_CLOSED`, and `LAST_MATCH_META`).
#[derive(Clone, Debug)]
pub struct MatchContext {
    pub locale_is_utf8: bool,
    pub default_match_is_utf8: bool,
    pub budget: RegexBudget,
    pub warnings: Vec<String>,
    pub eval_last_closed_capture: Option<usize>,
    pub last_closed_capture: Option<usize>,
    pub regmark: Option<String>,
    pub failed_regerror: Option<String>,
    pub postponed_collect_armed: bool,
    pub postponed_ends: Option<Vec<usize>>,
    pub postponed_verb: Option<PostponedVerb>,
    /// When `Some(start)`, reject zero-width top-level matches starting at `start`
    /// so scalar `/g` zero-width retries advance cleanly without bypassing `RegexBudget`.
    pub require_nonempty_at: Option<usize>,
    /// Cumulative estimated bytes allocated by lazy `Utf8Fallback` or lazy ASCII DFA
    /// upgrades during matching so callers can resync `RegexCache` and heap budgets.
    pub fallback_bytes_added: usize,
    /// Optional backtracking memory limit in bytes (0 = default 32 MiB cap).
    pub max_bt_bytes: usize,
    /// Cumulative backtracking bytes held by active ancestor `exec_at` frames.
    pub bt_outer_bytes: usize,
    /// Set when `MiniProg` aborts due to backtracking memory exhaustion so callers
    /// propagate a clean OOM error instead of silently returning no-match.
    pub oom_error: Option<String>,
}

impl Default for MatchContext {
    #[inline]
    fn default() -> Self {
        Self {
            locale_is_utf8: false,
            default_match_is_utf8: true,
            budget: RegexBudget::default(),
            warnings: Vec::new(),
            eval_last_closed_capture: None,
            last_closed_capture: None,
            regmark: None,
            failed_regerror: None,
            postponed_collect_armed: false,
            postponed_ends: None,
            postponed_verb: None,
            require_nonempty_at: None,
            fallback_bytes_added: 0,
            max_bt_bytes: 0,
            bt_outer_bytes: 0,
            oom_error: None,
        }
    }
}

impl MatchContext {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn with_utf8(mut self, default_match_is_utf8: bool) -> Self {
        self.default_match_is_utf8 = default_match_is_utf8;
        self
    }

    #[inline]
    pub fn with_locale_utf8(mut self, locale_is_utf8: bool) -> Self {
        self.locale_is_utf8 = locale_is_utf8;
        self
    }

    #[inline]
    pub fn with_budget(mut self, budget: RegexBudget) -> Self {
        self.budget = budget;
        self
    }

    #[inline]
    pub fn with_max_bt_bytes(mut self, max_bt_bytes: usize) -> Self {
        self.max_bt_bytes = max_bt_bytes;
        self
    }

    #[cold]
    #[inline(never)]
    pub fn record_non_unicode_prop_warning(&mut self, cp: u64) {
        if self.warnings.len() < MAX_MATCH_WARNINGS {
            self.warnings.push(format!(
                "Matched non-Unicode code point 0x{:X} against Unicode property; may not be portable",
                cp
            ));
        }
    }

    #[inline]
    pub fn take_warnings(&mut self) -> Vec<String> {
        if self.warnings.is_empty() {
            Vec::new()
        } else {
            std::mem::take(&mut self.warnings)
        }
    }
}

/// Compatibility shim (zero global/TLS state): postponed end collection is now explicit on `MatchContext`.
pub fn take_postponed_collect_armed() -> bool {
    false
}

/// Compatibility shim (zero global/TLS state): postponed end collection is now explicit on `MatchContext`.
pub fn store_postponed_ends(_ends: Vec<usize>) {}

/// Compatibility shim (zero global/TLS state): `$^N` during eval is now tracked on `MatchContext::eval_last_closed_capture`.
pub fn current_eval_last_closed_capture() -> Option<usize> {
    None
}

/// Compatibility shim (zero global/TLS state): match warnings are now collected on `MatchContext::warnings`.
pub fn take_match_warnings() -> Vec<String> {
    Vec::new()
}

/// Compatibility shim (zero global/TLS state): pass a `&mut MatchContext` to `find_from_with_ctx` to collect match warnings.
pub fn with_match_warning_sink<R, F: FnOnce() -> R>(f: F) -> (R, Vec<String>) {
    (f(), Vec::new())
}

#[derive(Clone, Debug)]
pub struct ReEvalStep {
    pub truthy: bool,
    pub undo_mark: usize,
    pub postponed_token: Option<u64>,
    pub new_reg_val_id: Option<usize>,
}

static ND_RANGES: [(u32, u32); 71] = [
    (48, 57), (1632, 1641), (1776, 1785), (1984, 1993), (2406, 2415), (2534, 2543),
    (2662, 2671), (2790, 2799), (2918, 2927), (3046, 3055), (3174, 3183), (3302, 3311),
    (3430, 3439), (3558, 3567), (3664, 3673), (3792, 3801), (3872, 3881), (4160, 4169),
    (4240, 4249), (6112, 6121), (6160, 6169), (6470, 6479), (6608, 6617), (6784, 6793),
    (6800, 6809), (6992, 7001), (7088, 7097), (7232, 7241), (7248, 7257), (42528, 42537),
    (43216, 43225), (43264, 43273), (43472, 43481), (43504, 43513), (43600, 43609),
    (44016, 44025), (65296, 65305), (66720, 66729), (68912, 68921), (68928, 68937),
    (69734, 69743), (69872, 69881), (69942, 69951), (70096, 70105), (70384, 70393),
    (70736, 70745), (70864, 70873), (71248, 71257), (71360, 71369), (71376, 71395),
    (71472, 71481), (71904, 71913), (72016, 72025), (72688, 72697), (72784, 72793),
    (73040, 73049), (73120, 73129), (73552, 73561), (90416, 90425), (92768, 92777),
    (92864, 92873), (93008, 93017), (93552, 93561), (118000, 118009), (120782, 120831),
    (123200, 123209), (123632, 123641), (124144, 124153), (124401, 124410), (125264, 125273),
    (130032, 130041),
];

static LU_EXCEPTIONS: [(u32, u32); 5] = [
    (8544, 8559), (9398, 9423), (127280, 127305), (127312, 127337), (127344, 127369),
];

static LL_EXCEPTIONS: [(u32, u32); 28] = [
    (170, 170), (186, 186), (688, 696), (704, 705), (736, 740), (837, 837), (890, 890),
    (4348, 4348), (7468, 7530), (7544, 7544), (7579, 7615), (8305, 8305), (8319, 8319),
    (8336, 8348), (8560, 8575), (9424, 9449), (11388, 11389), (42652, 42653), (42864, 42864),
    (42994, 42996), (43000, 43001), (43868, 43871), (43881, 43881), (67456, 67456),
    (67459, 67461), (67463, 67504), (67506, 67514), (122928, 122989),
];

#[inline]
fn in_cp_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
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

#[inline]
pub fn is_unicode_nd(ch: char) -> bool {
    if ch.is_ascii_digit() {
        return true;
    }
    let cp = ch as u32;
    cp >= 1632 && in_cp_ranges(cp, &ND_RANGES)
}

#[inline]
pub fn is_unicode_lu(ch: char) -> bool {
    if ch.is_ascii_uppercase() {
        return true;
    }
    !ch.is_ascii() && ch.is_uppercase() && !in_cp_ranges(ch as u32, &LU_EXCEPTIONS)
}

#[inline]
pub fn is_unicode_ll(ch: char) -> bool {
    if ch.is_ascii_lowercase() {
        return true;
    }
    !ch.is_ascii() && ch.is_lowercase() && !in_cp_ranges(ch as u32, &LL_EXCEPTIONS)
}

#[inline]
pub fn is_perl_word_char(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || ch == '_'
    } else {
        ch.is_alphabetic()
            || is_unicode_nd(ch)
            || ch == '_'
            || ch == '\u{200C}'
            || ch == '\u{200D}'
    }
}

#[inline]
pub fn is_perl_space_char(ch: char) -> bool {
    if ch.is_ascii() {
        matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b')
    } else {
        ch.is_whitespace()
    }
}


#[inline]
pub fn match_shorthand_char(ch: char, sh: u8) -> bool {
    match sh {
        b'd' => is_unicode_nd(ch),
        b'D' => !is_unicode_nd(ch),
        b'w' => is_perl_word_char(ch),
        b'W' => !is_perl_word_char(ch),
        b's' => is_perl_space_char(ch),
        b'S' => !is_perl_space_char(ch),
        _ => false,
    }
}

pub fn is_valid_posix_name(name: &str) -> bool {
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MiniPropKind {
    Lu,
    Ll,
    L,
    LC,
    M,
    Nd,
    N,
    Pc,
    P,
    S,
    Cc,
    C,
    Z,
    Zs,
    Zl,
    Zp,
    Alphabetic,
    Lowercase,
    Uppercase,
    Ascii,
    UnicodeAny,
    All,
    Surrogate,
    HighSurrogates,
    HighPuSurrogates,
    LowSurrogates,
    Assigned,
    Unassigned,
    Unknown,
    Word,
    Space,
    Thai,
    Lao,
    Arabic,
    Latin,
    Greek,
    Han,
    Hiragana,
    Katakana,
    Cyrillic,
    Emoji,
    LbCr,
    Deferred,
}

#[inline]
fn is_unicode_mark(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
    )
}

#[inline]
fn is_unicode_lt(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x01C5 | 0x01C8 | 0x01CB | 0x01F2 | 0x1F88..=0x1F8F | 0x1F98..=0x1F9F | 0x1FA8..=0x1FAF | 0x1FBC | 0x1FCC | 0x1FFC
    )
}

#[inline]
fn in_u16_ranges(cp: u32, ranges: &[(u16, u16)]) -> bool {
    if cp > 0xFFFF {
        return false;
    }
    let v = cp as u16;
    ranges
        .binary_search_by(|&(lo, hi)| {
            if v < lo {
                std::cmp::Ordering::Greater
            } else if v > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

#[cold]
#[inline(never)]
fn match_unicode_script(cp: u32, kind: MiniPropKind) -> bool {
    static LAO_BMP: [(u16, u16); 11] = [
        (0x0E81, 0x0E82), (0x0E84, 0x0E84), (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3),
        (0x0EA5, 0x0EA5), (0x0EA7, 0x0EBD), (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6),
        (0x0EC8, 0x0ECE), (0x0ED0, 0x0ED9), (0x0EDC, 0x0EDF),
    ];
    static ARABIC_BMP: [(u16, u16); 22] = [
        (0x0600, 0x0604), (0x0606, 0x060B), (0x060D, 0x061A), (0x061C, 0x061E),
        (0x0620, 0x063F), (0x0641, 0x064A), (0x0656, 0x066F), (0x0671, 0x06DC),
        (0x06DE, 0x06FF), (0x0750, 0x077F), (0x0870, 0x088E), (0x0890, 0x0891),
        (0x0898, 0x08E1), (0x08E3, 0x08FF), (0xFB50, 0xFBC2), (0xFBD3, 0xFD3D),
        (0xFD40, 0xFD8F), (0xFD92, 0xFDC7), (0xFDCF, 0xFDCF), (0xFDF0, 0xFDFF),
        (0xFE70, 0xFE74), (0xFE76, 0xFEFC),
    ];
    static LATIN_BMP: [(u16, u16); 31] = [
        (0x0041, 0x005A), (0x0061, 0x007A), (0x00AA, 0x00AA), (0x00BA, 0x00BA),
        (0x00C0, 0x00D6), (0x00D8, 0x00F6), (0x00F8, 0x02B8), (0x02E0, 0x02E4),
        (0x1D00, 0x1D25), (0x1D2C, 0x1D5C), (0x1D62, 0x1D65), (0x1D6B, 0x1D77),
        (0x1D79, 0x1DBE), (0x1E00, 0x1EFF), (0x2071, 0x2071), (0x207F, 0x207F),
        (0x2090, 0x209C), (0x212A, 0x212B), (0x2132, 0x2132), (0x214E, 0x214E),
        (0x2160, 0x2188), (0x2C60, 0x2C7F), (0xA722, 0xA787), (0xA78B, 0xA7BF),
        (0xA7C2, 0xA7CA), (0xA7F5, 0xA7FF), (0xAB30, 0xAB5A), (0xAB5C, 0xAB68),
        (0xFB00, 0xFB06), (0xFF21, 0xFF3A), (0xFF41, 0xFF5A),
    ];
    static GREEK_BMP: [(u16, u16); 33] = [
        (0x0370, 0x0373), (0x0375, 0x0377), (0x037A, 0x037D), (0x037F, 0x037F),
        (0x0384, 0x0384), (0x0386, 0x0386), (0x0388, 0x038A), (0x038C, 0x038C),
        (0x038E, 0x03A1), (0x03A3, 0x03E1), (0x03F0, 0x03FF), (0x1D26, 0x1D2A),
        (0x1D5D, 0x1D61), (0x1D66, 0x1D6A), (0x1DBF, 0x1DBF), (0x1F00, 0x1F15),
        (0x1F18, 0x1F1D), (0x1F20, 0x1F45), (0x1F48, 0x1F4D), (0x1F50, 0x1F57),
        (0x1F59, 0x1F59), (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D),
        (0x1F80, 0x1FB4), (0x1FB6, 0x1FC4), (0x1FC6, 0x1FD3), (0x1FD6, 0x1FDB),
        (0x1FDD, 0x1FEF), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFE), (0x2126, 0x2126),
        (0xAB65, 0xAB65),
    ];
    static HAN_BMP: [(u16, u16); 11] = [
        (0x2E80, 0x2E99), (0x2E9B, 0x2EF3), (0x2F00, 0x2FD5), (0x3005, 0x3005),
        (0x3007, 0x3007), (0x3021, 0x3029), (0x3038, 0x303B), (0x3400, 0x4DBF),
        (0x4E00, 0x9FFC), (0xF900, 0xFA6D), (0xFA70, 0xFAD9),
    ];
    static KATAKANA_BMP: [(u16, u16); 7] = [
        (0x30A1, 0x30FA), (0x30FD, 0x30FF), (0x31F0, 0x31FF), (0x32D0, 0x32FE),
        (0x3300, 0x3357), (0xFF66, 0xFF6F), (0xFF71, 0xFF9D),
    ];
    static CYRILLIC_BMP: [(u16, u16); 8] = [
        (0x0400, 0x0484), (0x0487, 0x052F), (0x1C80, 0x1C88), (0x1D2B, 0x1D2B),
        (0x1D78, 0x1D78), (0x2DE0, 0x2DFF), (0xA640, 0xA69F), (0xFE2E, 0xFE2F),
    ];
    static EMOJI_BMP: [(u16, u16); 90] = [
        (0x0023, 0x0023), (0x002A, 0x002A), (0x0030, 0x0039), (0x00A9, 0x00A9),
        (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122),
        (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B),
        (0x2328, 0x2328), (0x23CF, 0x23CF), (0x23E9, 0x23F3), (0x23F8, 0x23FA),
        (0x24C2, 0x24C2), (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0),
        (0x25FB, 0x25FE), (0x2600, 0x2604), (0x260E, 0x260E), (0x2611, 0x2611),
        (0x2614, 0x2615), (0x2618, 0x2618), (0x261D, 0x261D), (0x2620, 0x2620),
        (0x2622, 0x2623), (0x2626, 0x2626), (0x262A, 0x262A), (0x262E, 0x262F),
        (0x2638, 0x263A), (0x2640, 0x2640), (0x2642, 0x2642), (0x2648, 0x2653),
        (0x265F, 0x2660), (0x2663, 0x2663), (0x2665, 0x2666), (0x2668, 0x2668),
        (0x267B, 0x267B), (0x267E, 0x267F), (0x2692, 0x2697), (0x2699, 0x2699),
        (0x269B, 0x269C), (0x26A0, 0x26A1), (0x26A7, 0x26A7), (0x26AA, 0x26AB),
        (0x26B0, 0x26B1), (0x26BD, 0x26BE), (0x26C4, 0x26C5), (0x26C8, 0x26C8),
        (0x26CE, 0x26CF), (0x26D1, 0x26D1),
        (0x26D3, 0x26D4), (0x26E9, 0x26EA), (0x26F0, 0x26F5), (0x26F7, 0x26FA),
        (0x26FD, 0x26FD), (0x2702, 0x2702), (0x2705, 0x2705), (0x2708, 0x270D),
        (0x270F, 0x270F), (0x2712, 0x2712), (0x2714, 0x2714), (0x2716, 0x2716),
        (0x271D, 0x271D), (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734),
        (0x2744, 0x2744), (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E),
        (0x2753, 0x2755), (0x2757, 0x2757), (0x2763, 0x2764), (0x2795, 0x2797),
        (0x27A1, 0x27A1), (0x27B0, 0x27B0), (0x27BF, 0x27BF), (0x2934, 0x2935),
        (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55),
        (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
    ];
    static EMOJI_SMP: [(u32, u32); 19] = [
        (0x1F004, 0x1F004), (0x1F0CF, 0x1F0CF), (0x1F170, 0x1F171), (0x1F17E, 0x1F17F),
        (0x1F18E, 0x1F18E), (0x1F191, 0x1F19A), (0x1F1E6, 0x1F1FF), (0x1F201, 0x1F202),
        (0x1F21A, 0x1F21A), (0x1F22F, 0x1F22F), (0x1F232, 0x1F23A), (0x1F250, 0x1F251),
        (0x1F300, 0x1F3FA), (0x1F400, 0x1F6D7), (0x1F6E0, 0x1F6EC), (0x1F6F0, 0x1F6FC),
        (0x1F7E0, 0x1F7EB), (0x1F90C, 0x1F9FF), (0x1FA70, 0x1FAFF),
    ];
    match kind {
        MiniPropKind::Thai => matches!(cp, 0x0E01..=0x0E3A | 0x0E40..=0x0E5B),
        MiniPropKind::Lao => in_u16_ranges(cp, &LAO_BMP),
        MiniPropKind::Arabic => {
            in_u16_ranges(cp, &ARABIC_BMP)
                || matches!(
                    cp,
                    0x10E60..=0x10E7E | 0x10EC2..=0x10EC4 | 0x10EFC..=0x10EFF | 0x1EE00..=0x1EEBB
                )
        }
        MiniPropKind::Latin => in_u16_ranges(cp, &LATIN_BMP),
        MiniPropKind::Greek => {
            in_u16_ranges(cp, &GREEK_BMP)
                || matches!(cp, 0x10140..=0x1018E | 0x101A0 | 0x1D200..=0x1D245)
        }
        MiniPropKind::Han => {
            in_u16_ranges(cp, &HAN_BMP)
                || matches!(
                    cp,
                    0x20000..=0x2A6DD
                        | 0x2A700..=0x2B734
                        | 0x2B740..=0x2B81D
                        | 0x2B820..=0x2CEA1
                        | 0x2CEB0..=0x2EBE0
                        | 0x2F800..=0x2FA1D
                        | 0x30000..=0x3134A
                )
        }
        MiniPropKind::Hiragana => matches!(
            cp,
            0x3041..=0x3096 | 0x309D..=0x309F | 0x1B001..=0x1B11E | 0x1B150..=0x1B152 | 0x1F200
        ),
        MiniPropKind::Katakana => {
            in_u16_ranges(cp, &KATAKANA_BMP) || matches!(cp, 0x1B000 | 0x1B164..=0x1B167)
        }
        MiniPropKind::Cyrillic => in_u16_ranges(cp, &CYRILLIC_BMP),
        MiniPropKind::Emoji => in_u16_ranges(cp, &EMOJI_BMP) || in_cp_ranges(cp, &EMOJI_SMP),
        _ => false,
    }
}

#[inline]
fn match_mini_prop_raw(ch: char, kind: MiniPropKind) -> bool {
    let cp = ch as u32;
    match kind {
        MiniPropKind::Lu => is_unicode_lu(ch),
        MiniPropKind::Ll => is_unicode_ll(ch),
        MiniPropKind::L | MiniPropKind::Alphabetic => ch.is_alphabetic(),
        MiniPropKind::LC => is_unicode_lu(ch) || is_unicode_ll(ch) || is_unicode_lt(ch),
        MiniPropKind::Lowercase => ch.is_lowercase(),
        MiniPropKind::Uppercase => ch.is_uppercase(),
        MiniPropKind::M => is_unicode_mark(ch),
        MiniPropKind::Nd => is_unicode_nd(ch),
        MiniPropKind::N => ch.is_numeric(),
        MiniPropKind::Pc => {
            ch == '_'
                || matches!(
                    cp,
                    0x203F | 0x2040 | 0x2054 | 0xFE33 | 0xFE34 | 0xFE4D..=0xFE4F | 0xFF3F
                )
        }
        MiniPropKind::Cc => ch.is_control(),
        MiniPropKind::C => {
            ch.is_control()
                || matches!(
                    cp,
                    0x00AD
                        | 0x0378..=0x0379
                        | 0x0380..=0x0383
                        | 0x038B
                        | 0x038D
                        | 0x03A2
                        | 0x061C
                        | 0x200B..=0x200F
                        | 0x202A..=0x202E
                        | 0x2060..=0x206F
                        | 0xFDD0..=0xFDEF
                        | 0xFEFF
                        | 0xE000..=0xF8FF
                )
                || (cp & 0xFFFF) >= 0xFFFE
        }
        MiniPropKind::Zs => {
            ch == ' '
                || ch == '\u{00A0}'
                || ch == '\u{1680}'
                || (0x2000..=0x200A).contains(&cp)
                || matches!(cp, 0x202F | 0x205F | 0x3000)
        }
        MiniPropKind::Zl => cp == 0x2028,
        MiniPropKind::Zp => cp == 0x2029,
        MiniPropKind::Z => {
            ch == ' '
                || ch == '\u{00A0}'
                || ch == '\u{1680}'
                || (0x2000..=0x200A).contains(&cp)
                || matches!(cp, 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
        }
        MiniPropKind::P | MiniPropKind::S => {
            ch.is_ascii_punctuation()
                || (!ch.is_alphanumeric() && !ch.is_whitespace() && !ch.is_control() && !is_unicode_mark(ch))
        }
        MiniPropKind::Ascii => ch.is_ascii(),
        MiniPropKind::UnicodeAny | MiniPropKind::All => true,
        MiniPropKind::Surrogate
        | MiniPropKind::HighSurrogates
        | MiniPropKind::HighPuSurrogates
        | MiniPropKind::LowSurrogates
        | MiniPropKind::Deferred => false,
        MiniPropKind::Assigned => crate::unidata::gc_class_of_cp(cp as u64) != 29,
        MiniPropKind::Unassigned => crate::unidata::gc_class_of_cp(cp as u64) == 29,
        MiniPropKind::Unknown => matches!(crate::unidata::gc_class_of_cp(cp as u64), 27 | 28 | 29),
        MiniPropKind::Word => is_perl_word_char(ch) || is_unicode_mark(ch),
        MiniPropKind::Space => is_perl_space_char(ch),
        MiniPropKind::Thai
        | MiniPropKind::Lao
        | MiniPropKind::Arabic
        | MiniPropKind::Latin
        | MiniPropKind::Greek
        | MiniPropKind::Han
        | MiniPropKind::Hiragana
        | MiniPropKind::Katakana
        | MiniPropKind::Cyrillic
        | MiniPropKind::Emoji => match_unicode_script(cp, kind),
        MiniPropKind::LbCr => ch == '\r',
    }
}

#[inline]
fn single_char_case<I: Iterator<Item = char>>(mut it: I, fallback: char) -> char {
    match (it.next(), it.next()) {
        (Some(c), None) => c,
        _ => fallback,
    }
}

#[inline]
fn match_mini_prop(ch: char, kind: MiniPropKind, ci: bool) -> bool {
    if match_mini_prop_raw(ch, kind) {
        return true;
    }
    if ci
        && matches!(
            kind,
            MiniPropKind::Lu
                | MiniPropKind::Ll
                | MiniPropKind::L
                | MiniPropKind::LC
                | MiniPropKind::Alphabetic
                | MiniPropKind::Lowercase
                | MiniPropKind::Uppercase
        )
    {
        let lc = single_char_case(ch.to_lowercase(), ch);
        if lc != ch && match_mini_prop_raw(lc, kind) {
            return true;
        }
        let uc = single_char_case(ch.to_uppercase(), ch);
        if uc != ch && match_mini_prop_raw(uc, kind) {
            return true;
        }
    }
    false
}

/// Compatibility shim (zero global/TLS state): pass `locale_is_utf8` via `MatchContext`
/// or `normalize_perl_regex_with_locale` / `try_compile_mini_with_locale`.
pub fn set_locale_is_utf8(_is_utf8: bool) {}

#[inline]
pub fn is_locale_utf8() -> bool {
    false
}

/// Compatibility shim (zero global/TLS state): pass `default_match_is_utf8` via `MatchContext`.
pub fn set_default_match_is_utf8(_is_utf8: bool) {}

#[inline]
pub fn is_default_match_utf8() -> bool {
    true
}

const EXT_UTF8_PREFIX: &str = "\u{10FFFE}\u{10FFFF}\u{10FFFE}";
const EXT_UTF8_SUFFIX: char = '\u{10FFFF}';

#[cold]
#[inline(never)]
fn parse_ext_utf8_sentinel_cold(s: &str) -> Option<(u64, usize)> {
    let rest = s.strip_prefix(EXT_UTF8_PREFIX)?;
    let end = rest.find(EXT_UTF8_SUFFIX)?;
    let hex_part = &rest[..end];
    if hex_part.is_empty()
        || hex_part.len() > 16
        || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let cp = u64::from_str_radix(hex_part, 16).ok()?;
    if cp <= 0x10_FFFF && !(0xD800..=0xDFFF).contains(&cp) {
        return None;
    }
    Some((cp, EXT_UTF8_PREFIX.len() + end + EXT_UTF8_SUFFIX.len_utf8()))
}

/// Decode one Perl character at byte offset `pos` in `text`, returning `(code_point, byte_len)`.
/// Handles `EXT_UTF8_PREFIX` sentinels for surrogates (`0xD800..=0xDFFF`) and above-Unicode
/// (`> 0x10FFFF`) code points as single atomic characters with zero fast-path overhead.
#[inline]
pub fn decode_perl_cp_at(text: &str, hay: &[u8], pos: usize) -> Option<(u64, usize)> {
    if pos >= hay.len() {
        return None;
    }
    let b0 = hay[pos];
    if b0 < 0x80 {
        return Some((b0 as u64, 1));
    }
    if b0 == 0xF4
        && pos + 17 <= hay.len()
        && hay[pos + 1] == 0x8F
        && hay[pos + 2] == 0xBF
        && hay[pos + 3] == 0xBE
    {
        if let Some(ext) = parse_ext_utf8_sentinel_cold(&text[pos..]) {
            return Some(ext);
        }
    }
    let ch = text[pos..].chars().next()?;
    Some((ch as u64, ch.len_utf8()))
}

#[cold]
#[inline(never)]
pub fn encode_perl_cp(cp: u64, out: &mut String) {
    if cp <= 0x10_FFFF && !(0xD800..=0xDFFF).contains(&cp) {
        if let Some(ch) = char::from_u32(cp as u32) {
            out.push(ch);
            return;
        }
    }
    use std::fmt::Write;
    out.push_str(EXT_UTF8_PREFIX);
    let _ = write!(out, "{:x}", cp);
    out.push(EXT_UTF8_SUFFIX);
}

#[inline]
pub fn contains_ext_utf8_sentinel(s: &str) -> bool {
    s.contains(EXT_UTF8_PREFIX)
}

#[inline]
fn match_mini_prop_cp(cp: u64, kind: MiniPropKind, ci: bool, ctx: Option<&mut MatchContext>) -> bool {
    if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
        return match_mini_prop(ch, kind, ci);
    }
    if (0xD800..=0xDFFF).contains(&cp) {
        return match kind {
            MiniPropKind::Surrogate
            | MiniPropKind::UnicodeAny
            | MiniPropKind::All
            | MiniPropKind::C
            | MiniPropKind::Assigned
            | MiniPropKind::Unknown => true,
            MiniPropKind::HighSurrogates => (0xD800..=0xDB7F).contains(&cp),
            MiniPropKind::HighPuSurrogates => (0xDB80..=0xDBFF).contains(&cp),
            MiniPropKind::LowSurrogates => (0xDC00..=0xDFFF).contains(&cp),
            _ => false,
        };
    }
    // Above-Unicode code point (> 0x10FFFF): Gc=Cn (Unassigned), Sc=Unknown, Any/Unicode=false, All=true
    let matched = matches!(
        kind,
        MiniPropKind::All | MiniPropKind::C | MiniPropKind::Unassigned | MiniPropKind::Unknown
    );
    if matched && !matches!(kind, MiniPropKind::All) {
        if let Some(ctx) = ctx {
            ctx.record_non_unicode_prop_warning(cp);
        }
    }
    matched
}

#[inline]
pub fn match_shorthand_cp_utf8(cp: u64, sh: u8, perl_d: bool, default_match_is_utf8: bool) -> bool {
    if cp < 0x80 {
        let b0 = cp as u8;
        return match sh {
            b'd' => b0.is_ascii_digit(),
            b'D' => !b0.is_ascii_digit(),
            b'w' => b0.is_ascii_alphanumeric() || b0 == b'_',
            b'W' => !(b0.is_ascii_alphanumeric() || b0 == b'_'),
            b's' => matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
            b'S' => !matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
            _ => false,
        };
    }
    if cp <= 0xFF && perl_d && !default_match_is_utf8 {
        return matches!(sh, b'D' | b'W' | b'S');
    }
    if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
        match_shorthand_char(ch, sh)
    } else {
        matches!(sh, b'D' | b'W' | b'S')
    }
}

#[inline]
pub fn match_shorthand_cp(cp: u64, sh: u8, perl_d: bool) -> bool {
    match_shorthand_cp_utf8(cp, sh, perl_d, true)
}

#[inline]
fn match_shorthand_cp_locale(cp: u64, sh: u8, locale_is_utf8: bool) -> bool {
    if cp < 0x80 {
        let b0 = cp as u8;
        return match sh {
            b'd' => b0.is_ascii_digit(),
            b'D' => !b0.is_ascii_digit(),
            b'w' => b0.is_ascii_alphanumeric() || b0 == b'_',
            b'W' => !(b0.is_ascii_alphanumeric() || b0 == b'_'),
            b's' => matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
            b'S' => !matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
            _ => false,
        };
    }
    if cp <= 0xFF && !locale_is_utf8 {
        return matches!(sh, b'D' | b'W' | b'S');
    }
    if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
        match_shorthand_char(ch, sh)
    } else {
        matches!(sh, b'D' | b'W' | b'S')
    }
}

#[cold]
#[inline(never)]
fn parse_mini_prop_name(prop: &str) -> Option<MiniPropKind> {
    let trimmed = prop.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "__perlsurrogate" | "cs" | "surrogate" => Some(MiniPropKind::Surrogate),
        "__perlhighsurrogates" => Some(MiniPropKind::HighSurrogates),
        "__perlhighpusurrogates" => Some(MiniPropKind::HighPuSurrogates),
        "__perllowsurrogates" => Some(MiniPropKind::LowSurrogates),
        "__perlunicodeany" | "any" | "unicode" => Some(MiniPropKind::UnicodeAny),
        "__perlall" | "all" => Some(MiniPropKind::All),
        "__perldeferredprop" => Some(MiniPropKind::Deferred),
        "lu" | "uppercase_letter" => Some(MiniPropKind::Lu),
        "ll" | "lowercase_letter" => Some(MiniPropKind::Ll),
        "l" | "letter" => Some(MiniPropKind::L),
        "lc" | "l&" | "l_" | "cased_letter" => Some(MiniPropKind::LC),
        "m" | "mark" => Some(MiniPropKind::M),
        "nd" | "decimal_number" | "digit" | "xposixdigit" => Some(MiniPropKind::Nd),
        "n" | "number" => Some(MiniPropKind::N),
        "pc" | "connector_punctuation" => Some(MiniPropKind::Pc),
        "p" | "punct" | "punctuation" | "xposixpunct" => Some(MiniPropKind::P),
        "s" | "symbol" => Some(MiniPropKind::S),
        "cc" | "control" | "cntrl" | "xposixcntrl" => Some(MiniPropKind::Cc),
        "c" | "other" => Some(MiniPropKind::C),
        "z" | "separator" => Some(MiniPropKind::Z),
        "zs" | "space_separator" => Some(MiniPropKind::Zs),
        "zl" | "line_separator" => Some(MiniPropKind::Zl),
        "zp" | "paragraph_separator" => Some(MiniPropKind::Zp),
        "alphabetic" | "alpha" | "xposixalpha" => Some(MiniPropKind::Alphabetic),
        "lowercase" | "lower" | "xposixlower" => Some(MiniPropKind::Lowercase),
        "uppercase" | "upper" | "xposixupper" => Some(MiniPropKind::Uppercase),
        "ascii" | "blk=ascii" | "block=ascii" | "inbasiclatin" | "block=basic_latin" => {
            Some(MiniPropKind::Ascii)
        }
        "assigned" => Some(MiniPropKind::Assigned),
        "cn" | "unassigned" => Some(MiniPropKind::Unassigned),
        "unknown" | "zzzz" => Some(MiniPropKind::Unknown),
        "word" | "xposixword" => Some(MiniPropKind::Word),
        "space" | "xposixspace" | "white_space" | "wspace" => Some(MiniPropKind::Space),
        "thai" | "script=thai" | "sc=thai" | "isthai" => Some(MiniPropKind::Thai),
        "lao" | "script=lao" | "sc=lao" | "islao" => Some(MiniPropKind::Lao),
        "arabic" | "script=arabic" | "sc=arabic" | "isarabic" => Some(MiniPropKind::Arabic),
        "latin" | "script=latin" | "sc=latin" | "islatin" => Some(MiniPropKind::Latin),
        "greek" | "script=greek" | "sc=greek" | "isgreek" => Some(MiniPropKind::Greek),
        "han" | "script=han" | "sc=han" | "ishan" => Some(MiniPropKind::Han),
        "hiragana" | "script=hiragana" | "sc=hiragana" | "ishiragana" => Some(MiniPropKind::Hiragana),
        "katakana" | "script=katakana" | "sc=katakana" | "iskatakana" => Some(MiniPropKind::Katakana),
        "cyrillic" | "script=cyrillic" | "sc=cyrillic" | "iscyrillic" => Some(MiniPropKind::Cyrillic),
        "emoji" => Some(MiniPropKind::Emoji),
        "lb=cr" | "line_break=cr" | "line_break=carriage_return" => {
            Some(MiniPropKind::LbCr)
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn simple_casefold_non_ascii(ch: char) -> char {
    let cp = ch as u32;
    match cp {
        0x00B5 => '\u{03BC}',
        0x017F => 's',
        0x0345 => '\u{03B9}',
        0x03C2 => '\u{03C3}',
        0x03D0 => '\u{03B2}',
        0x03D1 | 0x03F4 => '\u{03B8}',
        0x03D5 => '\u{03C6}',
        0x03D6 => '\u{03C0}',
        0x03F0 => '\u{03BA}',
        0x03F1 => '\u{03C1}',
        0x03F5 => '\u{03B5}',
        0x13A0..=0x13F5 => ch,
        0x13F8..=0x13FD => char::from_u32(cp - 8).unwrap_or(ch),
        0x1C80 => '\u{0432}',
        0x1C81 => '\u{0434}',
        0x1C82 => '\u{043E}',
        0x1C83 => '\u{0441}',
        0x1C84 | 0x1C85 => '\u{0442}',
        0x1C86 => '\u{044A}',
        0x1C87 => '\u{0463}',
        0x1C88 => '\u{A64B}',
        0x1E9B => '\u{1E61}',
        0x1E9E => '\u{00DF}',
        0x1FBE => '\u{03B9}',
        0x1FD3 => '\u{0390}',
        0x1FE3 => '\u{03B0}',
        0x2126 => '\u{03C9}',
        0x212A => 'k',
        0x212B => '\u{00E5}',
        0xFB06 => '\u{FB05}',
        0xAB70..=0xABBF => char::from_u32(cp - 0xAB70 + 0x13A0).unwrap_or(ch),
        // U+0130 has no 1-to-1 simple casefold (only F -> i + U+0307)
        0x0130 => '\u{0130}',
        _ => {
            let mut it = ch.to_lowercase();
            let first = it.next().unwrap_or(ch);
            if it.next().is_some() {
                ch
            } else {
                first
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum FoldMode {
    Default,
    AsciiAA,
    Locale,
    PerlDefault,
}

#[inline]
fn is_ascii_only_latin1_fold(mode: FoldMode, ctx: &MatchContext) -> bool {
    (mode == FoldMode::Locale && !ctx.locale_is_utf8)
        || (mode == FoldMode::PerlDefault && !ctx.default_match_is_utf8)
}

#[inline]
fn is_full_unicode_fold(mode: FoldMode, ctx: &MatchContext) -> bool {
    mode == FoldMode::Default
        || (mode == FoldMode::Locale && ctx.locale_is_utf8)
        || (mode == FoldMode::PerlDefault && ctx.default_match_is_utf8)
}

#[inline]
fn chars_eq_ci(a: char, b: char, mode: FoldMode, ctx: &MatchContext) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return (a as u8).eq_ignore_ascii_case(&(b as u8));
    }
    if mode == FoldMode::AsciiAA && a.is_ascii() != b.is_ascii() {
        return false;
    }
    if is_ascii_only_latin1_fold(mode, ctx) {
        let ca = a as u32;
        let cb = b as u32;
        if ca < 256 || cb < 256 {
            return false;
        }
        let fa = simple_casefold_non_ascii(a);
        let fb = simple_casefold_non_ascii(b);
        if (fa as u32) < 256 || (fb as u32) < 256 {
            return false;
        }
        return fa == fb;
    }
    let fa = if a.is_ascii() {
        a.to_ascii_lowercase()
    } else {
        simple_casefold_non_ascii(a)
    };
    let fb = if b.is_ascii() {
        b.to_ascii_lowercase()
    } else {
        simple_casefold_non_ascii(b)
    };
    fa == fb
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BoundaryKind {
    Word,
    WordDefault,
    WordLocale,
    WordAscii,
    Grapheme,
    Line,
    Sentence,
    UnicodeWord,
}

#[derive(Clone)]
enum MiniClassAtom {
    Shorthand(u8),
    ShorthandDefault(u8),
    ShorthandLocale(u8),
    UnicodeProp(MiniPropKind, bool),
    Nested(Box<MiniClass>),
    /// Wraps a positive Unicode POSIX class under `/d`: suppresses matches for `0x80..=0xFF`
    /// when `!ctx.default_match_is_utf8`, then applies outer negation if present.
    DefaultGuard(Box<MiniClass>, bool),
    /// Above-Unicode or surrogate code point range (`u64`) inside a character class or standalone `\x{...}`.
    ExtRange(u64, u64),
}

impl MiniClassAtom {
    #[inline]
    fn matches_char(&self, ch: char, ci: bool, ctx: &mut MatchContext) -> bool {
        match self {
            MiniClassAtom::Shorthand(sh) => match_shorthand_char(ch, *sh),
            MiniClassAtom::ShorthandDefault(sh) => {
                match_shorthand_cp_utf8(ch as u64, *sh, true, ctx.default_match_is_utf8)
            }
            MiniClassAtom::ShorthandLocale(sh) => {
                match_shorthand_cp_locale(ch as u64, *sh, ctx.locale_is_utf8)
            }
            MiniClassAtom::UnicodeProp(kind, neg) => match_mini_prop(ch, *kind, ci) != *neg,
            MiniClassAtom::Nested(cls) => cls.matches_char(ch, ctx),
            MiniClassAtom::DefaultGuard(cls, neg) => {
                let cp = ch as u32;
                let hit = if (0x80..=0xFF).contains(&cp) && !ctx.default_match_is_utf8 {
                    false
                } else {
                    cls.matches_char(ch, ctx)
                };
                hit != *neg
            }
            MiniClassAtom::ExtRange(lo, hi) => {
                let cp = ch as u64;
                cp >= *lo && cp <= *hi
            }
        }
    }

    #[inline]
    fn matches_cp(&self, cp: u64, ci: bool, ctx: &mut MatchContext) -> bool {
        if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
            return self.matches_char(ch, ci, ctx);
        }
        match self {
            MiniClassAtom::Shorthand(sh) => {
                match_shorthand_cp_utf8(cp, *sh, false, ctx.default_match_is_utf8)
            }
            MiniClassAtom::ShorthandDefault(sh) => {
                match_shorthand_cp_utf8(cp, *sh, true, ctx.default_match_is_utf8)
            }
            MiniClassAtom::ShorthandLocale(sh) => {
                match_shorthand_cp_locale(cp, *sh, ctx.locale_is_utf8)
            }
            MiniClassAtom::UnicodeProp(kind, neg) => {
                match_mini_prop_cp(cp, *kind, ci, Some(ctx)) != *neg
            }
            MiniClassAtom::Nested(cls) => cls.matches_cp(cp, ctx),
            MiniClassAtom::DefaultGuard(cls, neg) => cls.matches_cp(cp, ctx) != *neg,
            MiniClassAtom::ExtRange(lo, hi) => cp >= *lo && cp <= *hi,
        }
    }
}

#[derive(Clone)]
struct MiniClass {
    table: Box<[bool; 256]>,
    ranges: Vec<(u32, u32)>,
    atoms: Vec<MiniClassAtom>,
    neg: bool,
    ci: bool,
    fold_mode: FoldMode,
}

impl MiniClass {
    #[inline]
    fn matches_cp(&self, cp: u64, ctx: &mut MatchContext) -> bool {
        if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
            return self.matches_char(ch, ctx);
        }
        let in_range = if cp <= u32::MAX as u64 {
            let c32 = cp as u32;
            self.ranges.iter().any(|&(lo, hi)| c32 >= lo && c32 <= hi)
        } else {
            false
        };
        let hit = in_range || self.atoms.iter().any(|a| a.matches_cp(cp, self.ci, ctx));
        hit != self.neg
    }

    #[inline]
    fn matches_char(&self, ch: char, ctx: &mut MatchContext) -> bool {
        let hit = if ch.is_ascii() {
            let b = ch as u8;
            if self.table[b as usize] {
                true
            } else if self.ci
                && is_full_unicode_fold(self.fold_mode, ctx)
                && !self.ranges.is_empty()
                && matches!(b, b'k' | b'K' | b's' | b'S')
            {
                let target = if matches!(b, b'k' | b'K') { 0x212A } else { 0x017F };
                self.ranges.iter().any(|&(lo, hi)| target >= lo && target <= hi)
                    || self.atoms.iter().any(|a| a.matches_char(ch, self.ci, ctx))
            } else {
                self.atoms.iter().any(|a| a.matches_char(ch, self.ci, ctx))
            }
        } else {
            let cp = ch as u32;
            let in_range = self.ranges.iter().any(|&(lo, hi)| cp >= lo && cp <= hi);
            let in_ci = if !in_range && self.ci {
                if is_ascii_only_latin1_fold(self.fold_mode, ctx) {
                    if cp < 256 {
                        false
                    } else {
                        let scf = simple_casefold_non_ascii(ch) as u32;
                        if scf < 256 {
                            false
                        } else {
                            let lc = single_char_case(ch.to_lowercase(), ch) as u32;
                            let uc = single_char_case(ch.to_uppercase(), ch) as u32;
                            let peers = simple_casefold_peers(cp);
                            self.ranges.iter().any(|&(lo, hi)| {
                                (lc >= 256 && lc >= lo && lc <= hi)
                                    || (uc >= 256 && uc >= lo && uc <= hi)
                                    || (scf >= lo && scf <= hi)
                                    || peers.iter().any(|&p| p >= 256 && p >= lo && p <= hi)
                                    || (lo == hi
                                        && lo >= 256
                                        && char::from_u32(lo)
                                            .map(|c| {
                                                let c_scf = simple_casefold_non_ascii(c) as u32;
                                                c_scf >= 256 && c_scf == scf
                                            })
                                            .unwrap_or(false))
                            })
                        }
                    }
                } else {
                    let ascii_fold = is_full_unicode_fold(self.fold_mode, ctx)
                        && ((ch == '\u{017F}'
                            && (self.table[b's' as usize] || self.table[b'S' as usize]))
                            || (ch == '\u{212A}'
                                && (self.table[b'k' as usize] || self.table[b'K' as usize])));
                    ascii_fold || {
                        let lc = single_char_case(ch.to_lowercase(), ch) as u32;
                        let uc = single_char_case(ch.to_uppercase(), ch) as u32;
                        let scf = simple_casefold_non_ascii(ch) as u32;
                        let peers = simple_casefold_peers(cp);
                        self.ranges.iter().any(|&(lo, hi)| {
                            (lc >= lo && lc <= hi)
                                || (uc >= lo && uc <= hi)
                                || (scf >= lo && scf <= hi)
                                || peers.iter().any(|&p| p >= lo && p <= hi)
                                || (lo == hi
                                    && char::from_u32(lo)
                                        .map(|c| simple_casefold_non_ascii(c) as u32 == scf)
                                        .unwrap_or(false))
                        })
                    }
                }
            } else {
                false
            };
            in_range || in_ci || self.atoms.iter().any(|a| a.matches_char(ch, self.ci, ctx))
        };
        hit != self.neg
    }
}

#[cold]
#[inline(never)]
fn full_casefold_char(ch: char, out: &mut Vec<char>) {
    if ch.is_ascii() {
        out.push(ch.to_ascii_lowercase());
        return;
    }
    match ch as u32 {
        0x00DF | 0x1E9E => out.extend_from_slice(&['s', 's']),
        0x0130 => out.extend_from_slice(&['i', '\u{0307}']),
        0x0149 => out.extend_from_slice(&['\u{02BC}', 'n']),
        0x01F0 => out.extend_from_slice(&['j', '\u{030C}']),
        0x0390 | 0x1FD3 => out.extend_from_slice(&['\u{03B9}', '\u{0308}', '\u{0301}']),
        0x03B0 | 0x1FE3 => out.extend_from_slice(&['\u{03C5}', '\u{0308}', '\u{0301}']),
        0x0587 => out.extend_from_slice(&['\u{0565}', '\u{0582}']),
        0x13F8..=0x13FD => {
            if let Some(c) = char::from_u32(ch as u32 - 8) {
                out.push(c);
            }
        }
        0xAB70..=0xABBF => {
            if let Some(c) = char::from_u32(ch as u32 - 0x97D0) {
                out.push(c);
            }
        }
        0x1E96 => out.extend_from_slice(&['h', '\u{0331}']),
        0x1E97 => out.extend_from_slice(&['t', '\u{0308}']),
        0x1E98 => out.extend_from_slice(&['w', '\u{030A}']),
        0x1E99 => out.extend_from_slice(&['y', '\u{030A}']),
        0x1E9A => out.extend_from_slice(&['a', '\u{02BE}']),
        0x1F50 => out.extend_from_slice(&['\u{03C5}', '\u{0313}']),
        0x1F52 => out.extend_from_slice(&['\u{03C5}', '\u{0313}', '\u{0300}']),
        0x1F54 => out.extend_from_slice(&['\u{03C5}', '\u{0313}', '\u{0301}']),
        0x1F56 => out.extend_from_slice(&['\u{03C5}', '\u{0313}', '\u{0342}']),
        0x1F80..=0x1F87 => {
            if let Some(base) = char::from_u32(0x1F00 + (ch as u32 - 0x1F80)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1F88..=0x1F8F => {
            if let Some(base) = char::from_u32(0x1F00 + (ch as u32 - 0x1F88)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1F90..=0x1F97 => {
            if let Some(base) = char::from_u32(0x1F20 + (ch as u32 - 0x1F90)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1F98..=0x1F9F => {
            if let Some(base) = char::from_u32(0x1F20 + (ch as u32 - 0x1F98)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1FA0..=0x1FA7 => {
            if let Some(base) = char::from_u32(0x1F60 + (ch as u32 - 0x1FA0)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1FA8..=0x1FAF => {
            if let Some(base) = char::from_u32(0x1F60 + (ch as u32 - 0x1FA8)) {
                out.push(base);
            }
            out.push('\u{03B9}');
        }
        0x1FB2 => out.extend_from_slice(&['\u{1F70}', '\u{03B9}']),
        0x1FB3 | 0x1FBC => out.extend_from_slice(&['\u{03B1}', '\u{03B9}']),
        0x1FB4 => out.extend_from_slice(&['\u{03AC}', '\u{03B9}']),
        0x1FB6 => out.extend_from_slice(&['\u{03B1}', '\u{0342}']),
        0x1FB7 => out.extend_from_slice(&['\u{03B1}', '\u{0342}', '\u{03B9}']),
        0x1FC2 => out.extend_from_slice(&['\u{1F74}', '\u{03B9}']),
        0x1FC3 | 0x1FCC => out.extend_from_slice(&['\u{03B7}', '\u{03B9}']),
        0x1FC4 => out.extend_from_slice(&['\u{03AE}', '\u{03B9}']),
        0x1FC6 => out.extend_from_slice(&['\u{03B7}', '\u{0342}']),
        0x1FC7 => out.extend_from_slice(&['\u{03B7}', '\u{0342}', '\u{03B9}']),
        0x1FD2 => out.extend_from_slice(&['\u{03B9}', '\u{0308}', '\u{0300}']),
        0x1FD6 => out.extend_from_slice(&['\u{03B9}', '\u{0342}']),
        0x1FD7 => out.extend_from_slice(&['\u{03B9}', '\u{0308}', '\u{0342}']),
        0x1FE2 => out.extend_from_slice(&['\u{03C5}', '\u{0308}', '\u{0300}']),
        0x1FE4 => out.extend_from_slice(&['\u{03C1}', '\u{0313}']),
        0x1FE6 => out.extend_from_slice(&['\u{03C5}', '\u{0342}']),
        0x1FE7 => out.extend_from_slice(&['\u{03C5}', '\u{0308}', '\u{0342}']),
        0x1FF2 => out.extend_from_slice(&['\u{1F7C}', '\u{03B9}']),
        0x1FF3 | 0x1FFC => out.extend_from_slice(&['\u{03C9}', '\u{03B9}']),
        0x1FF4 => out.extend_from_slice(&['\u{03CE}', '\u{03B9}']),
        0x1FF6 => out.extend_from_slice(&['\u{03C9}', '\u{0342}']),
        0x1FF7 => out.extend_from_slice(&['\u{03C9}', '\u{0342}', '\u{03B9}']),
        0xFB00 => out.extend_from_slice(&['f', 'f']),
        0xFB01 => out.extend_from_slice(&['f', 'i']),
        0xFB02 => out.extend_from_slice(&['f', 'l']),
        0xFB03 => out.extend_from_slice(&['f', 'f', 'i']),
        0xFB04 => out.extend_from_slice(&['f', 'f', 'l']),
        0xFB05 | 0xFB06 => out.extend_from_slice(&['s', 't']),
        0xFB13 => out.extend_from_slice(&['\u{0574}', '\u{0576}']),
        0xFB14 => out.extend_from_slice(&['\u{0574}', '\u{0565}']),
        0xFB15 => out.extend_from_slice(&['\u{0574}', '\u{056B}']),
        0xFB16 => out.extend_from_slice(&['\u{057E}', '\u{0576}']),
        0xFB17 => out.extend_from_slice(&['\u{0574}', '\u{056D}']),
        _ => out.push(simple_casefold_non_ascii(ch)),
    }
}

#[cold]
#[inline(never)]
fn full_casefold_char_aa(ch: char, out: &mut Vec<char>) {
    if ch.is_ascii() {
        out.push(ch.to_ascii_lowercase());
        return;
    }
    match ch as u32 {
        // Under /aa, ASCII characters never fold to non-ASCII, so non-ASCII ligatures
        // that fold to ASCII stay non-ASCII (except ß/ẞ <-> ſſ and ﬅ <-> ﬆ).
        0x00DF | 0x1E9E => out.extend_from_slice(&['\u{017F}', '\u{017F}']),
        0x017F => out.push('\u{017F}'),
        0x212A => out.push('\u{212A}'),
        0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => out.push(ch),
        0xFB05 | 0xFB06 => out.push('\u{FB05}'),
        _ => full_casefold_char(ch, out),
    }
}

#[cold]
#[inline(never)]
fn full_casefold_char_locale(ch: char, out: &mut Vec<char>, locale_is_utf8: bool) {
    if locale_is_utf8 {
        full_casefold_char(ch, out);
        return;
    }
    let cp = ch as u32;
    if cp < 128 {
        out.push(ch.to_ascii_lowercase());
        return;
    }
    if cp < 256 {
        // Under C locale /il, Latin-1 non-ASCII (128..=255) has no casefold.
        out.push(ch);
        return;
    }
    match cp {
        0x1E9E => out.extend_from_slice(&['\u{017F}', '\u{017F}']),
        0x0178 | 0x017F | 0x212A | 0x212B
        | 0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => out.push(ch),
        0xFB05 | 0xFB06 => out.push('\u{FB05}'),
        _ => full_casefold_char(ch, out),
    }
}

#[cold]
#[inline(never)]
fn full_casefold_char_perl_default(ch: char, out: &mut Vec<char>, default_match_is_utf8: bool) {
    if default_match_is_utf8 {
        full_casefold_char(ch, out);
        return;
    }
    let cp = ch as u32;
    if cp < 128 {
        out.push(ch.to_ascii_lowercase());
        return;
    }
    if cp < 256 {
        out.push(ch);
        return;
    }
    match cp {
        0x1E9E => out.extend_from_slice(&['\u{017F}', '\u{017F}']),
        0x0178 | 0x017F | 0x212A | 0x212B
        | 0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => out.push(ch),
        0xFB05 | 0xFB06 => out.push('\u{FB05}'),
        _ => full_casefold_char(ch, out),
    }
}

#[cold]
#[inline(never)]
fn match_backref_ci_full(
    text: &str,
    pos: usize,
    sub: &str,
    mode: FoldMode,
    ctx: &MatchContext,
) -> Option<usize> {
    let mut sub_folded: Vec<char> = Vec::with_capacity(sub.len());
    for sc in sub.chars() {
        match mode {
            FoldMode::AsciiAA => full_casefold_char_aa(sc, &mut sub_folded),
            FoldMode::Locale => full_casefold_char_locale(sc, &mut sub_folded, ctx.locale_is_utf8),
            FoldMode::PerlDefault => {
                full_casefold_char_perl_default(sc, &mut sub_folded, ctx.default_match_is_utf8)
            }
            FoldMode::Default => full_casefold_char(sc, &mut sub_folded),
        }
    }
    let mut cur = pos;
    let mut idx = 0usize;
    let mut tc_buf: Vec<char> = Vec::with_capacity(4);
    while idx < sub_folded.len() {
        let tc = text[cur..].chars().next()?;
        tc_buf.clear();
        match mode {
            FoldMode::AsciiAA => full_casefold_char_aa(tc, &mut tc_buf),
            FoldMode::Locale => full_casefold_char_locale(tc, &mut tc_buf, ctx.locale_is_utf8),
            FoldMode::PerlDefault => {
                full_casefold_char_perl_default(tc, &mut tc_buf, ctx.default_match_is_utf8)
            }
            FoldMode::Default => full_casefold_char(tc, &mut tc_buf),
        }
        if idx + tc_buf.len() > sub_folded.len()
            || sub_folded[idx..idx + tc_buf.len()] != tc_buf[..]
        {
            return None;
        }
        idx += tc_buf.len();
        cur += tc.len_utf8();
    }
    Some(cur)
}

#[inline(never)]
fn multifold_peer_for_cp(cp: u32, mode: FoldMode, locale_is_utf8: bool) -> Option<&'static str> {
    if ((mode == FoldMode::Locale && !locale_is_utf8) || mode == FoldMode::PerlDefault)
        && matches!(cp, 0x00DF | 0x1E9E)
    {
        return None;
    }
    match cp {
        0x00DF => Some("\u{1E9E}"),
        0x1E9E => Some("\u{00DF}"),
        0x0390 => Some("\u{1FD3}"),
        0x1FD3 => Some("\u{0390}"),
        0x03B0 => Some("\u{1FE3}"),
        0x1FE3 => Some("\u{03B0}"),
        0xFB05 => Some("\u{FB06}"),
        0xFB06 => Some("\u{FB05}"),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn multifold_expansion_for_cp_perl_default(cp: u32) -> Option<(&'static str, &'static str)> {
    match cp {
        0x00DF => Some(("(?@DU)(?:ss|\u{1E9E})", "(?:(?@DU)(?:ss|\u{1E9E})|\u{00DF})")),
        0x1E9E => Some(("ss", "(?:ss|(?@DU)\u{00DF}|\u{1E9E})")),
        _ => multifold_expansion_for_cp(cp),
    }
}

#[cold]
#[inline(never)]
fn multifold_expansion_for_cp_locale(cp: u32, locale_is_utf8: bool) -> Option<(&'static str, &'static str)> {
    if locale_is_utf8 {
        return multifold_expansion_for_cp(cp);
    }
    if cp < 256 {
        return None;
    }
    match cp {
        0x1E9E => Some(("\u{017F}\u{017F}", "(?:\u{017F}\u{017F}|\u{1E9E})")),
        0xFB05 | 0xFB06 => Some(("", "(?:\u{FB05}|\u{FB06})")),
        0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => None,
        _ => multifold_expansion_for_cp(cp),
    }
}

#[cold]
#[inline(never)]
fn multifold_expansion_for_cp_aa(cp: u32) -> Option<(&'static str, &'static str)> {
    match cp {
        0x00DF | 0x1E9E => Some(("\u{017F}\u{017F}", "(?:\u{017F}\u{017F}|\u{00DF}|\u{1E9E})")),
        0xFB05 | 0xFB06 => Some(("", "(?:\u{FB05}|\u{FB06})")),
        0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => None,
        _ => multifold_expansion_for_cp(cp),
    }
}

#[inline(never)]
fn multifold_expansion_for_cp(cp: u32) -> Option<(&'static str, &'static str)> {
    match cp {
        0x00DF | 0x1E9E => Some(("ss", "(?:ss|\u{00DF}|\u{1E9E})")),
        0x0130 => Some(("i\u{0307}", "(?:i\u{0307}|\u{0130})")),
        0x0149 => Some(("\u{02BC}n", "(?:\u{02BC}n|\u{0149})")),
        0x01F0 => Some(("j\u{030C}", "(?:j\u{030C}|\u{01F0})")),
        0x0390 | 0x1FD3 => Some(("\u{03B9}\u{0308}\u{0301}", "(?:\u{03B9}\u{0308}\u{0301}|\u{0390}|\u{1FD3})")),
        0x03B0 | 0x1FE3 => Some(("\u{03C5}\u{0308}\u{0301}", "(?:\u{03C5}\u{0308}\u{0301}|\u{03B0}|\u{1FE3})")),
        0x0587 => Some(("\u{0565}\u{0582}", "(?:\u{0565}\u{0582}|\u{0587})")),
        0x1E96 => Some(("h\u{0331}", "(?:h\u{0331}|\u{1E96})")),
        0x1E97 => Some(("t\u{0308}", "(?:t\u{0308}|\u{1E97})")),
        0x1E98 => Some(("w\u{030A}", "(?:w\u{030A}|\u{1E98})")),
        0x1E99 => Some(("y\u{030A}", "(?:y\u{030A}|\u{1E99})")),
        0x1E9A => Some(("a\u{02BE}", "(?:a\u{02BE}|\u{1E9A})")),
        0x1F50 => Some(("\u{03C5}\u{0313}", "(?:\u{03C5}\u{0313}|\u{1F50})")),
        0x1F52 => Some(("\u{03C5}\u{0313}\u{0300}|\u{1F50}\u{0300}", "(?:\u{03C5}\u{0313}\u{0300}|\u{1F50}\u{0300}|\u{1F52})")),
        0x1F54 => Some(("\u{03C5}\u{0313}\u{0301}|\u{1F50}\u{0301}", "(?:\u{03C5}\u{0313}\u{0301}|\u{1F50}\u{0301}|\u{1F54})")),
        0x1F56 => Some(("\u{03C5}\u{0313}\u{0342}|\u{1F50}\u{0342}", "(?:\u{03C5}\u{0313}\u{0342}|\u{1F50}\u{0342}|\u{1F56})")),
        0x1F80 | 0x1F88 => Some(("\u{1F00}\u{03B9}", "(?:\u{1F00}\u{03B9}|\u{1F80}|\u{1F88})")),
        0x1F81 | 0x1F89 => Some(("\u{1F01}\u{03B9}", "(?:\u{1F01}\u{03B9}|\u{1F81}|\u{1F89})")),
        0x1F82 | 0x1F8A => Some(("\u{1F02}\u{03B9}", "(?:\u{1F02}\u{03B9}|\u{1F82}|\u{1F8A})")),
        0x1F83 | 0x1F8B => Some(("\u{1F03}\u{03B9}", "(?:\u{1F03}\u{03B9}|\u{1F83}|\u{1F8B})")),
        0x1F84 | 0x1F8C => Some(("\u{1F04}\u{03B9}", "(?:\u{1F04}\u{03B9}|\u{1F84}|\u{1F8C})")),
        0x1F85 | 0x1F8D => Some(("\u{1F05}\u{03B9}", "(?:\u{1F05}\u{03B9}|\u{1F85}|\u{1F8D})")),
        0x1F86 | 0x1F8E => Some(("\u{1F06}\u{03B9}", "(?:\u{1F06}\u{03B9}|\u{1F86}|\u{1F8E})")),
        0x1F87 | 0x1F8F => Some(("\u{1F07}\u{03B9}", "(?:\u{1F07}\u{03B9}|\u{1F87}|\u{1F8F})")),
        0x1F90 | 0x1F98 => Some(("\u{1F20}\u{03B9}", "(?:\u{1F20}\u{03B9}|\u{1F90}|\u{1F98})")),
        0x1F91 | 0x1F99 => Some(("\u{1F21}\u{03B9}", "(?:\u{1F21}\u{03B9}|\u{1F91}|\u{1F99})")),
        0x1F92 | 0x1F9A => Some(("\u{1F22}\u{03B9}", "(?:\u{1F22}\u{03B9}|\u{1F92}|\u{1F9A})")),
        0x1F93 | 0x1F9B => Some(("\u{1F23}\u{03B9}", "(?:\u{1F23}\u{03B9}|\u{1F93}|\u{1F9B})")),
        0x1F94 | 0x1F9C => Some(("\u{1F24}\u{03B9}", "(?:\u{1F24}\u{03B9}|\u{1F94}|\u{1F9C})")),
        0x1F95 | 0x1F9D => Some(("\u{1F25}\u{03B9}", "(?:\u{1F25}\u{03B9}|\u{1F95}|\u{1F9D})")),
        0x1F96 | 0x1F9E => Some(("\u{1F26}\u{03B9}", "(?:\u{1F26}\u{03B9}|\u{1F96}|\u{1F9E})")),
        0x1F97 | 0x1F9F => Some(("\u{1F27}\u{03B9}", "(?:\u{1F27}\u{03B9}|\u{1F97}|\u{1F9F})")),
        0x1FA0 | 0x1FA8 => Some(("\u{1F60}\u{03B9}", "(?:\u{1F60}\u{03B9}|\u{1FA0}|\u{1FA8})")),
        0x1FA1 | 0x1FA9 => Some(("\u{1F61}\u{03B9}", "(?:\u{1F61}\u{03B9}|\u{1FA1}|\u{1FA9})")),
        0x1FA2 | 0x1FAA => Some(("\u{1F62}\u{03B9}", "(?:\u{1F62}\u{03B9}|\u{1FA2}|\u{1FAA})")),
        0x1FA3 | 0x1FAB => Some(("\u{1F63}\u{03B9}", "(?:\u{1F63}\u{03B9}|\u{1FA3}|\u{1FAB})")),
        0x1FA4 | 0x1FAC => Some(("\u{1F64}\u{03B9}", "(?:\u{1F64}\u{03B9}|\u{1FA4}|\u{1FAC})")),
        0x1FA5 | 0x1FAD => Some(("\u{1F65}\u{03B9}", "(?:\u{1F65}\u{03B9}|\u{1FA5}|\u{1FAD})")),
        0x1FA6 | 0x1FAE => Some(("\u{1F66}\u{03B9}", "(?:\u{1F66}\u{03B9}|\u{1FA6}|\u{1FAE})")),
        0x1FA7 | 0x1FAF => Some(("\u{1F67}\u{03B9}", "(?:\u{1F67}\u{03B9}|\u{1FA7}|\u{1FAF})")),
        0x1FB2 => Some(("\u{1F70}\u{03B9}", "(?:\u{1F70}\u{03B9}|\u{1FB2})")),
        0x1FB3 | 0x1FBC => Some(("\u{03B1}\u{03B9}", "(?:\u{03B1}\u{03B9}|\u{1FB3}|\u{1FBC})")),
        0x1FB4 => Some(("\u{03AC}\u{03B9}", "(?:\u{03AC}\u{03B9}|\u{1FB4})")),
        0x1FB6 => Some(("\u{03B1}\u{0342}", "(?:\u{03B1}\u{0342}|\u{1FB6})")),
        0x1FB7 => Some(("\u{03B1}\u{0342}\u{03B9}|\u{1FB6}\u{03B9}", "(?:\u{03B1}\u{0342}\u{03B9}|\u{1FB6}\u{03B9}|\u{1FB7})")),
        0x1FC2 => Some(("\u{1F74}\u{03B9}", "(?:\u{1F74}\u{03B9}|\u{1FC2})")),
        0x1FC3 | 0x1FCC => Some(("\u{03B7}\u{03B9}", "(?:\u{03B7}\u{03B9}|\u{1FC3}|\u{1FCC})")),
        0x1FC4 => Some(("\u{03AE}\u{03B9}", "(?:\u{03AE}\u{03B9}|\u{1FC4})")),
        0x1FC6 => Some(("\u{03B7}\u{0342}", "(?:\u{03B7}\u{0342}|\u{1FC6})")),
        0x1FC7 => Some(("\u{03B7}\u{0342}\u{03B9}|\u{1FC6}\u{03B9}", "(?:\u{03B7}\u{0342}\u{03B9}|\u{1FC6}\u{03B9}|\u{1FC7})")),
        0x1FD2 => Some(("\u{03B9}\u{0308}\u{0300}", "(?:\u{03B9}\u{0308}\u{0300}|\u{1FD2})")),
        0x1FD6 => Some(("\u{03B9}\u{0342}", "(?:\u{03B9}\u{0342}|\u{1FD6})")),
        0x1FD7 => Some(("\u{03B9}\u{0308}\u{0342}", "(?:\u{03B9}\u{0308}\u{0342}|\u{1FD7})")),
        0x1FE2 => Some(("\u{03C5}\u{0308}\u{0300}", "(?:\u{03C5}\u{0308}\u{0300}|\u{1FE2})")),
        0x1FE4 => Some(("\u{03C1}\u{0313}", "(?:\u{03C1}\u{0313}|\u{1FE4})")),
        0x1FE6 => Some(("\u{03C5}\u{0342}", "(?:\u{03C5}\u{0342}|\u{1FE6})")),
        0x1FE7 => Some(("\u{03C5}\u{0308}\u{0342}", "(?:\u{03C5}\u{0308}\u{0342}|\u{1FE7})")),
        0x1FF2 => Some(("\u{1F7C}\u{03B9}", "(?:\u{1F7C}\u{03B9}|\u{1FF2})")),
        0x1FF3 | 0x1FFC => Some(("\u{03C9}\u{03B9}", "(?:\u{03C9}\u{03B9}|\u{1FF3}|\u{1FFC})")),
        0x1FF4 => Some(("\u{03CE}\u{03B9}", "(?:\u{03CE}\u{03B9}|\u{1FF4})")),
        0x1FF6 => Some(("\u{03C9}\u{0342}", "(?:\u{03C9}\u{0342}|\u{1FF6})")),
        0x1FF7 => Some(("\u{03C9}\u{0342}\u{03B9}|\u{1FF6}\u{03B9}", "(?:\u{03C9}\u{0342}\u{03B9}|\u{1FF6}\u{03B9}|\u{1FF7})")),
        0xFB00 => Some(("ff", "(?:ff|\u{FB00})")),
        0xFB01 => Some(("fi", "(?:fi|\u{FB01})")),
        0xFB02 => Some(("fl", "(?:fl|\u{FB02})")),
        0xFB03 => Some(("ffi|\u{FB00}i|f\u{FB01}", "(?:ffi|\u{FB00}i|f\u{FB01}|\u{FB03})")),
        0xFB04 => Some(("ffl|\u{FB00}l|f\u{FB02}", "(?:ffl|\u{FB00}l|f\u{FB02}|\u{FB04})")),
        0xFB05 | 0xFB06 => Some(("st", "(?:st|\u{FB05}|\u{FB06})")),
        0xFB13 => Some(("\u{0574}\u{0576}", "(?:\u{0574}\u{0576}|\u{FB13})")),
        0xFB14 => Some(("\u{0574}\u{0565}", "(?:\u{0574}\u{0565}|\u{FB14})")),
        0xFB15 => Some(("\u{0574}\u{056B}", "(?:\u{0574}\u{056B}|\u{FB15})")),
        0xFB16 => Some(("\u{057E}\u{0576}", "(?:\u{057E}\u{0576}|\u{FB16})")),
        0xFB17 => Some(("\u{0574}\u{056D}", "(?:\u{0574}\u{056D}|\u{FB17})")),
        _ => None,
    }
}

#[inline(never)]
fn parse_pat_atom_cp(pattern: &str, i: usize) -> Option<(u32, usize)> {
    let bytes = pattern.as_bytes();
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'\\' {
        if bytes.get(i + 1) == Some(&b'x') {
            if bytes.get(i + 2) == Some(&b'{') {
                let rel = pattern[i + 3..].find('}')?;
                let end = i + 3 + rel + 1;
                let cleaned: String = pattern[i + 3..i + 3 + rel]
                    .chars()
                    .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                    .collect();
                let cp = u32::from_str_radix(&cleaned, 16).ok()?;
                return Some((cp, end));
            } else if i + 3 < bytes.len()
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
            {
                let cp = u32::from_str_radix(&pattern[i + 2..i + 4], 16).ok()?;
                return Some((cp, i + 4));
            }
        }
        return None;
    }
    if bytes[i] == b'[' {
        // Non-negated single-literal character class `[c]` (e.g. `[s]`, `[\x{0308}]`):
        // Perl 5 regcomp simplifies single-literal classes to plain literals so multi-char
        // Unicode case-folds match across `[s][s]`, `[s]s`, `s[s]`, `[ι][̈][́]`, etc.
        if bytes.get(i + 1) == Some(&b'^')
            || bytes.get(i + 1) == Some(&b']')
            || (bytes.get(i + 1) == Some(&b'[')
                && matches!(bytes.get(i + 2), Some(b':' | b'.' | b'=')))
        {
            return None;
        }
        let inner_start = i + 1;
        if inner_start >= bytes.len() {
            return None;
        }
        let (cp, after_item) = if bytes[inner_start] == b'\\' {
            if bytes.get(inner_start + 1) == Some(&b'x') {
                if bytes.get(inner_start + 2) == Some(&b'{') {
                    let rel = pattern[inner_start + 3..].find('}')?;
                    let end = inner_start + 3 + rel + 1;
                    let cleaned: String = pattern[inner_start + 3..inner_start + 3 + rel]
                        .chars()
                        .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                        .collect();
                    let cp = u32::from_str_radix(&cleaned, 16).ok()?;
                    (cp, end)
                } else if inner_start + 3 < bytes.len()
                    && bytes[inner_start + 2].is_ascii_hexdigit()
                    && bytes[inner_start + 3].is_ascii_hexdigit()
                {
                    let cp = u32::from_str_radix(&pattern[inner_start + 2..inner_start + 4], 16).ok()?;
                    (cp, inner_start + 4)
                } else {
                    return None;
                }
            } else if let Some(&esc) = bytes.get(inner_start + 1) {
                if esc.is_ascii_alphanumeric() {
                    return None;
                }
                let ch = pattern[inner_start + 1..].chars().next()?;
                (ch as u32, inner_start + 1 + ch.len_utf8())
            } else {
                return None;
            }
        } else {
            let ch = pattern[inner_start..].chars().next()?;
            (ch as u32, inner_start + ch.len_utf8())
        };
        if bytes.get(after_item) == Some(&b']') {
            return Some((cp, after_item + 1));
        }
        return None;
    }
    if is_regex_meta(bytes[i]) {
        return None;
    }
    let ch = pattern[i..].chars().next()?;
    Some((ch as u32, i + ch.len_utf8()))
}

#[cold]
#[inline(never)]
fn multifold_seq_expansion(c1: u32, c2: u32, c3: Option<u32>) -> Option<&'static str> {
    let f = |cp: u32| -> u32 {
        char::from_u32(cp)
            .map(|c| {
                if c.is_ascii() {
                    c.to_ascii_lowercase() as u32
                } else {
                    simple_casefold_non_ascii(c) as u32
                }
            })
            .unwrap_or(cp)
    };
    let a = f(c1);
    let b = f(c2);
    if let Some(c3v) = c3 {
        let c = f(c3v);
        return match (a, b, c) {
            (0x0066, 0x0066, 0x0069) => Some("(?:ffi|\u{FB00}i|f\u{FB01}|\u{FB03})"),
            (0x0066, 0x0066, 0x006C) => Some("(?:ffl|\u{FB00}l|f\u{FB02}|\u{FB04})"),
            (0x03B1, 0x0342, 0x03B9) => Some("(?:\u{03B1}\u{0342}\u{03B9}|\u{1FB6}\u{03B9}|\u{1FB7})"),
            (0x03B7, 0x0342, 0x03B9) => Some("(?:\u{03B7}\u{0342}\u{03B9}|\u{1FC6}\u{03B9}|\u{1FC7})"),
            (0x03B9, 0x0308, 0x0300) => Some("(?:\u{03B9}\u{0308}\u{0300}|\u{1FD2})"),
            (0x03B9, 0x0308, 0x0301) => Some("(?:\u{03B9}\u{0308}\u{0301}|\u{0390}|\u{1FD3})"),
            (0x03B9, 0x0308, 0x0342) => Some("(?:\u{03B9}\u{0308}\u{0342}|\u{1FD7})"),
            (0x03C5, 0x0308, 0x0300) => Some("(?:\u{03C5}\u{0308}\u{0300}|\u{1FE2})"),
            (0x03C5, 0x0308, 0x0301) => Some("(?:\u{03C5}\u{0308}\u{0301}|\u{03B0}|\u{1FE3})"),
            (0x03C5, 0x0308, 0x0342) => Some("(?:\u{03C5}\u{0308}\u{0342}|\u{1FE7})"),
            (0x03C5, 0x0313, 0x0300) => Some("(?:\u{03C5}\u{0313}\u{0300}|\u{1F50}\u{0300}|\u{1F52})"),
            (0x03C5, 0x0313, 0x0301) => Some("(?:\u{03C5}\u{0313}\u{0301}|\u{1F50}\u{0301}|\u{1F54})"),
            (0x03C5, 0x0313, 0x0342) => Some("(?:\u{03C5}\u{0313}\u{0342}|\u{1F50}\u{0342}|\u{1F56})"),
            (0x03C9, 0x0342, 0x03B9) => Some("(?:\u{03C9}\u{0342}\u{03B9}|\u{1FF6}\u{03B9}|\u{1FF7})"),
            _ => None,
        };
    }
    match (a, b) {
        (0x0061, 0x02BE) => Some("(?:a\u{02BE}|\u{1E9A})"),
        (0x0066, 0x0066) => Some("(?:ff|\u{FB00})"),
        (0x0066, 0x0069) => Some("(?:fi|\u{FB01})"),
        (0x0066, 0x006C) => Some("(?:fl|\u{FB02})"),
        (0x0068, 0x0331) => Some("(?:h\u{0331}|\u{1E96})"),
        (0x0069, 0x0307) => Some("(?:i\u{0307}|\u{0130})"),
        (0x006A, 0x030C) => Some("(?:j\u{030C}|\u{01F0})"),
        (0x0073, 0x0073) => Some("(?:ss|\u{00DF}|\u{1E9E})"),
        (0x0073, 0x0074) => Some("(?:st|\u{FB05}|\u{FB06})"),
        (0x0074, 0x0308) => Some("(?:t\u{0308}|\u{1E97})"),
        (0x0077, 0x030A) => Some("(?:w\u{030A}|\u{1E98})"),
        (0x0079, 0x030A) => Some("(?:y\u{030A}|\u{1E99})"),
        (0x02BC, 0x006E) => Some("(?:\u{02BC}n|\u{0149})"),
        (0x03AC, 0x03B9) => Some("(?:\u{03AC}\u{03B9}|\u{1FB4})"),
        (0x03AE, 0x03B9) => Some("(?:\u{03AE}\u{03B9}|\u{1FC4})"),
        (0x03B1, 0x0342) => Some("(?:\u{03B1}\u{0342}|\u{1FB6})"),
        (0x03B1, 0x03B9) => Some("(?:\u{03B1}\u{03B9}|\u{1FB3}|\u{1FBC})"),
        (0x03B7, 0x0342) => Some("(?:\u{03B7}\u{0342}|\u{1FC6})"),
        (0x03B7, 0x03B9) => Some("(?:\u{03B7}\u{03B9}|\u{1FC3}|\u{1FCC})"),
        (0x03B9, 0x0342) => Some("(?:\u{03B9}\u{0342}|\u{1FD6})"),
        (0x03C1, 0x0313) => Some("(?:\u{03C1}\u{0313}|\u{1FE4})"),
        (0x03C5, 0x0313) => Some("(?:\u{03C5}\u{0313}|\u{1F50})"),
        (0x03C5, 0x0342) => Some("(?:\u{03C5}\u{0342}|\u{1FE6})"),
        (0x03C9, 0x0342) => Some("(?:\u{03C9}\u{0342}|\u{1FF6})"),
        (0x03C9, 0x03B9) => Some("(?:\u{03C9}\u{03B9}|\u{1FF3}|\u{1FFC})"),
        (0x03CE, 0x03B9) => Some("(?:\u{03CE}\u{03B9}|\u{1FF4})"),
        (0x0565, 0x0582) => Some("(?:\u{0565}\u{0582}|\u{0587})"),
        (0x0574, 0x0565) => Some("(?:\u{0574}\u{0565}|\u{FB14})"),
        (0x0574, 0x056B) => Some("(?:\u{0574}\u{056B}|\u{FB15})"),
        (0x0574, 0x056D) => Some("(?:\u{0574}\u{056D}|\u{FB17})"),
        (0x0574, 0x0576) => Some("(?:\u{0574}\u{0576}|\u{FB13})"),
        (0x057E, 0x0576) => Some("(?:\u{057E}\u{0576}|\u{FB16})"),
        (0x1F00, 0x03B9) => Some("(?:\u{1F00}\u{03B9}|\u{1F80}|\u{1F88})"),
        (0x1F01, 0x03B9) => Some("(?:\u{1F01}\u{03B9}|\u{1F81}|\u{1F89})"),
        (0x1F02, 0x03B9) => Some("(?:\u{1F02}\u{03B9}|\u{1F82}|\u{1F8A})"),
        (0x1F03, 0x03B9) => Some("(?:\u{1F03}\u{03B9}|\u{1F83}|\u{1F8B})"),
        (0x1F04, 0x03B9) => Some("(?:\u{1F04}\u{03B9}|\u{1F84}|\u{1F8C})"),
        (0x1F05, 0x03B9) => Some("(?:\u{1F05}\u{03B9}|\u{1F85}|\u{1F8D})"),
        (0x1F06, 0x03B9) => Some("(?:\u{1F06}\u{03B9}|\u{1F86}|\u{1F8E})"),
        (0x1F07, 0x03B9) => Some("(?:\u{1F07}\u{03B9}|\u{1F87}|\u{1F8F})"),
        (0x1F20, 0x03B9) => Some("(?:\u{1F20}\u{03B9}|\u{1F90}|\u{1F98})"),
        (0x1F21, 0x03B9) => Some("(?:\u{1F21}\u{03B9}|\u{1F91}|\u{1F99})"),
        (0x1F22, 0x03B9) => Some("(?:\u{1F22}\u{03B9}|\u{1F92}|\u{1F9A})"),
        (0x1F23, 0x03B9) => Some("(?:\u{1F23}\u{03B9}|\u{1F93}|\u{1F9B})"),
        (0x1F24, 0x03B9) => Some("(?:\u{1F24}\u{03B9}|\u{1F94}|\u{1F9C})"),
        (0x1F25, 0x03B9) => Some("(?:\u{1F25}\u{03B9}|\u{1F95}|\u{1F9D})"),
        (0x1F26, 0x03B9) => Some("(?:\u{1F26}\u{03B9}|\u{1F96}|\u{1F9E})"),
        (0x1F27, 0x03B9) => Some("(?:\u{1F27}\u{03B9}|\u{1F97}|\u{1F9F})"),
        (0x1F60, 0x03B9) => Some("(?:\u{1F60}\u{03B9}|\u{1FA0}|\u{1FA8})"),
        (0x1F61, 0x03B9) => Some("(?:\u{1F61}\u{03B9}|\u{1FA1}|\u{1FA9})"),
        (0x1F62, 0x03B9) => Some("(?:\u{1F62}\u{03B9}|\u{1FA2}|\u{1FAA})"),
        (0x1F63, 0x03B9) => Some("(?:\u{1F63}\u{03B9}|\u{1FA3}|\u{1FAB})"),
        (0x1F64, 0x03B9) => Some("(?:\u{1F64}\u{03B9}|\u{1FA4}|\u{1FAC})"),
        (0x1F65, 0x03B9) => Some("(?:\u{1F65}\u{03B9}|\u{1FA5}|\u{1FAD})"),
        (0x1F66, 0x03B9) => Some("(?:\u{1F66}\u{03B9}|\u{1FA6}|\u{1FAE})"),
        (0x1F67, 0x03B9) => Some("(?:\u{1F67}\u{03B9}|\u{1FA7}|\u{1FAF})"),
        (0x1F70, 0x03B9) => Some("(?:\u{1F70}\u{03B9}|\u{1FB2})"),
        (0x1F74, 0x03B9) => Some("(?:\u{1F74}\u{03B9}|\u{1FC2})"),
        (0x1F7C, 0x03B9) => Some("(?:\u{1F7C}\u{03B9}|\u{1FF2})"),
        _ => None,
    }
}

#[inline(never)]
fn try_expand_ci_multifold_seq(
    pattern: &str,
    i: usize,
    mode: FoldMode,
    locale_is_utf8: bool,
) -> Option<(&'static str, usize)> {
    let bytes = pattern.as_bytes();
    let (c1, e1) = parse_pat_atom_cp(pattern, i)?;
    if mode == FoldMode::PerlDefault {
        if let Some((c2, e2)) = parse_pat_atom_cp(pattern, e1) {
            if matches!(c1, 0x73 | 0x53 | 0x017F)
                && matches!(c2, 0x73 | 0x53 | 0x017F)
                && !is_quantifier_byte(bytes.get(e2).copied())
            {
                return Some(("(?:ss|(?@DU)\u{00DF}|\u{1E9E})", e2));
            }
            if let Some((c3, e3)) = parse_pat_atom_cp(pattern, e2) {
                if !is_quantifier_byte(bytes.get(e3).copied()) {
                    if let Some(exp) = multifold_seq_expansion(c1, c2, Some(c3)) {
                        return Some((exp, e3));
                    }
                }
            }
            if !is_quantifier_byte(bytes.get(e2).copied()) {
                if let Some(exp) = multifold_seq_expansion(c1, c2, None) {
                    return Some((exp, e2));
                }
            }
        }
        if let Some((_, full)) = multifold_expansion_for_cp_perl_default(c1) {
            return Some((full, e1));
        }
        return None;
    }
    if mode == FoldMode::Locale && !locale_is_utf8 {
        if let Some((c2, e2)) = parse_pat_atom_cp(pattern, e1) {
            if c1 == 0x017F && c2 == 0x017F && !is_quantifier_byte(bytes.get(e2).copied()) {
                return Some(("(?:\u{017F}\u{017F}|\u{1E9E})", e2));
            }
            if c1 >= 0x100 && c2 >= 0x100 && c1 != 0x017F && c2 != 0x017F {
                if let Some((c3, e3)) = parse_pat_atom_cp(pattern, e2) {
                    if c3 >= 0x100 && !is_quantifier_byte(bytes.get(e3).copied()) {
                        if let Some(exp) = multifold_seq_expansion(c1, c2, Some(c3)) {
                            return Some((exp, e3));
                        }
                    }
                }
                if !is_quantifier_byte(bytes.get(e2).copied()) {
                    if let Some(exp) = multifold_seq_expansion(c1, c2, None) {
                        return Some((exp, e2));
                    }
                }
            }
        }
        if let Some((_, full)) = multifold_expansion_for_cp_locale(c1, locale_is_utf8) {
            return Some((full, e1));
        }
        return None;
    }
    if mode == FoldMode::AsciiAA {
        if let Some((c2, e2)) = parse_pat_atom_cp(pattern, e1) {
            if c1 == 0x017F && c2 == 0x017F && !is_quantifier_byte(bytes.get(e2).copied()) {
                return Some(("(?:\u{017F}\u{017F}|\u{00DF}|\u{1E9E})", e2));
            }
            if c1 >= 0x80 && c2 >= 0x80 {
                if let Some((c3, e3)) = parse_pat_atom_cp(pattern, e2) {
                    if c3 >= 0x80 && !is_quantifier_byte(bytes.get(e3).copied()) {
                        if let Some(exp) = multifold_seq_expansion(c1, c2, Some(c3)) {
                            return Some((exp, e3));
                        }
                    }
                }
                if !is_quantifier_byte(bytes.get(e2).copied()) {
                    if let Some(exp) = multifold_seq_expansion(c1, c2, None) {
                        return Some((exp, e2));
                    }
                }
            }
        }
        if let Some((_, full)) = multifold_expansion_for_cp_aa(c1) {
            return Some((full, e1));
        }
        return None;
    }
    if let Some((c2, e2)) = parse_pat_atom_cp(pattern, e1) {
        if let Some((c3, e3)) = parse_pat_atom_cp(pattern, e2) {
            if !is_quantifier_byte(bytes.get(e3).copied()) {
                if let Some(exp) = multifold_seq_expansion(c1, c2, Some(c3)) {
                    return Some((exp, e3));
                }
            }
        }
        if !is_quantifier_byte(bytes.get(e2).copied()) {
            if let Some(exp) = multifold_seq_expansion(c1, c2, None) {
                return Some((exp, e2));
            }
        }
    }
    if let Some((_, full)) = multifold_expansion_for_cp(c1) {
        return Some((full, e1));
    }
    None
}

#[inline(never)]
fn try_expand_ci_multifold_class(
    pattern: &str,
    start: usize,
    mode: FoldMode,
    locale_is_utf8: bool,
) -> Option<(String, usize)> {
    let bytes = pattern.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let negated = bytes.get(start + 1) == Some(&b'^');
    let mut i = if negated { start + 2 } else { start + 1 };
    let mut first = true;
    let mut item_count = 0usize;
    let mut single_cp: Option<u32> = None;
    let mut extra_alts: Vec<&'static str> = Vec::new();
    let mut added_peer = false;
    let mut normalized_body = String::new();

    while i < bytes.len() {
        if bytes[i] == b']' && !first {
            let end = i + 1;
            if extra_alts.is_empty() && !added_peer {
                return None;
            }
            if negated {
                let mut out = String::with_capacity(normalized_body.len() + 4);
                out.push_str("[^");
                out.push_str(&normalized_body);
                out.push(']');
                return Some((out, end));
            }
            if item_count == 1 {
                if let Some(cp) = single_cp {
                    let exp = match mode {
                        FoldMode::AsciiAA => multifold_expansion_for_cp_aa(cp),
                        FoldMode::Locale => multifold_expansion_for_cp_locale(cp, locale_is_utf8),
                        FoldMode::PerlDefault => multifold_expansion_for_cp_perl_default(cp),
                        FoldMode::Default => multifold_expansion_for_cp(cp),
                    };
                    if let Some((_, full)) = exp {
                        return Some((full.to_owned(), end));
                    }
                }
            }
            if extra_alts.is_empty() {
                let mut out = String::with_capacity(normalized_body.len() + 2);
                out.push('[');
                out.push_str(&normalized_body);
                out.push(']');
                return Some((out, end));
            }
            let mut out = String::with_capacity(normalized_body.len() + 24);
            out.push_str("(?:");
            for alt in &extra_alts {
                out.push_str(alt);
                out.push('|');
            }
            out.push('[');
            out.push_str(&normalized_body);
            out.push_str("])");
            return Some((out, end));
        }
        first = false;
        // Skip POSIX class [:...:]
        if bytes[i] == b'[' && bytes.get(i + 1) == Some(&b':') {
            if let Some(rel) = pattern[i + 2..].find(":]") {
                let end_posix = i + 2 + rel + 2;
                normalized_body.push_str(&pattern[i..end_posix]);
                item_count += 2;
                i = end_posix;
                continue;
            }
        }
        let item_start = i;
        let mut parsed_cp: Option<u32> = None;
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'x' && bytes.get(i + 2) == Some(&b'{') {
                if let Some(rel_end) = pattern[i + 3..].find('}') {
                    let close_brace = i + 3 + rel_end;
                    let cleaned: String = pattern[i + 3..close_brace]
                        .chars()
                        .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                        .collect();
                    if let Ok(cp) = u32::from_str_radix(&cleaned, 16) {
                        parsed_cp = Some(cp);
                        normalized_body.push_str("\\x{");
                        normalized_body.push_str(&cleaned);
                        normalized_body.push('}');
                        i = close_brace + 1;
                    } else {
                        normalized_body.push_str(&pattern[i..close_brace + 1]);
                        i = close_brace + 1;
                    }
                } else {
                    return None;
                }
            } else if bytes[i + 1] == b'x'
                && i + 3 < bytes.len()
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
            {
                if let Ok(cp) = u32::from_str_radix(&pattern[i + 2..i + 4], 16) {
                    parsed_cp = Some(cp);
                }
                normalized_body.push_str(&pattern[i..i + 4]);
                i += 4;
            } else {
                let ch = pattern[i + 1..].chars().next()?;
                normalized_body.push_str(&pattern[i..i + 1 + ch.len_utf8()]);
                i += 1 + ch.len_utf8();
            }
        } else {
            let ch = pattern[i..].chars().next()?;
            parsed_cp = Some(ch as u32);
            normalized_body.push(ch);
            i += ch.len_utf8();
        }
        // If this item is part of a range `a-b`, do not treat endpoints as standalone multi-char folds.
        let body_start = if negated { start + 2 } else { start + 1 };
        let is_range_start = bytes.get(i) == Some(&b'-') && bytes.get(i + 1) != Some(&b']');
        let is_range_end =
            item_start > body_start && bytes[item_start - 1] == b'-' && item_start - 1 > body_start;
        item_count += 1;
        if let Some(cp) = parsed_cp {
            if !is_range_start && !is_range_end {
                if let Some(peer) = multifold_peer_for_cp(cp, mode, locale_is_utf8) {
                    normalized_body.push_str(peer);
                    added_peer = true;
                }
                if !negated {
                    let exp = match mode {
                        FoldMode::AsciiAA => multifold_expansion_for_cp_aa(cp),
                        FoldMode::Locale => multifold_expansion_for_cp_locale(cp, locale_is_utf8),
                        FoldMode::PerlDefault => multifold_expansion_for_cp_perl_default(cp),
                        FoldMode::Default => multifold_expansion_for_cp(cp),
                    };
                    if let Some((alt, _)) = exp {
                        if !alt.is_empty() && !extra_alts.contains(&alt) {
                            extra_alts.push(alt);
                        }
                        if item_count == 1 {
                            single_cp = Some(cp);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cold]
#[inline(never)]
fn simple_casefold_peers(cp: u32) -> &'static [u32] {
    match cp {
        0x00DF | 0x1E9E => &[0x00DF, 0x1E9E],
        0x00C5 | 0x00E5 | 0x212B => &[0x00C5, 0x00E5, 0x212B],
        0x00B5 | 0x039C | 0x03BC => &[0x00B5, 0x039C, 0x03BC],
        0x0392 | 0x03B2 | 0x03D0 => &[0x0392, 0x03B2, 0x03D0],
        0x0395 | 0x03B5 | 0x03F5 => &[0x0395, 0x03B5, 0x03F5],
        0x0398 | 0x03B8 | 0x03D1 | 0x03F4 => &[0x0398, 0x03B8, 0x03D1, 0x03F4],
        0x0399 | 0x03B9 | 0x1FBE => &[0x0399, 0x03B9, 0x1FBE],
        0x039A | 0x03BA | 0x03F0 => &[0x039A, 0x03BA, 0x03F0],
        0x03A0 | 0x03C0 | 0x03D6 => &[0x03A0, 0x03C0, 0x03D6],
        0x03A1 | 0x03C1 | 0x03F1 => &[0x03A1, 0x03C1, 0x03F1],
        0x03A3 | 0x03C2 | 0x03C3 => &[0x03A3, 0x03C2, 0x03C3],
        0x03A6 | 0x03C6 | 0x03D5 => &[0x03A6, 0x03C6, 0x03D5],
        0x03A9 | 0x03C9 | 0x2126 => &[0x03A9, 0x03C9, 0x2126],
        0x01C4 | 0x01C5 | 0x01C6 => &[0x01C4, 0x01C5, 0x01C6],
        0x01C7 | 0x01C8 | 0x01C9 => &[0x01C7, 0x01C8, 0x01C9],
        0x01CA | 0x01CB | 0x01CC => &[0x01CA, 0x01CB, 0x01CC],
        0x01F1 | 0x01F2 | 0x01F3 => &[0x01F1, 0x01F2, 0x01F3],
        0x1E60 | 0x1E61 | 0x1E9B => &[0x1E60, 0x1E61, 0x1E9B],
        0x1C80 | 0x0412 | 0x0432 => &[0x1C80, 0x0412, 0x0432],
        0x1C81 | 0x0414 | 0x0434 => &[0x1C81, 0x0414, 0x0434],
        0x1C82 | 0x041E | 0x043E => &[0x1C82, 0x041E, 0x043E],
        0x1C83 | 0x0421 | 0x0441 => &[0x1C83, 0x0421, 0x0441],
        0x1C84 | 0x1C85 | 0x0422 | 0x0442 => &[0x1C84, 0x1C85, 0x0422, 0x0442],
        0x1C86 | 0x042A | 0x044A => &[0x1C86, 0x042A, 0x044A],
        0x1C87 | 0x0462 | 0x0463 => &[0x1C87, 0x0462, 0x0463],
        0x1C88 | 0xA64A | 0xA64B => &[0x1C88, 0xA64A, 0xA64B],
        _ => &[],
    }
}

#[derive(Clone)]
enum MiniSetExpr {
    Class(Box<MiniClass>),
    Not(Box<MiniSetExpr>),
    /// Flat left-associative binary operator chain (`b'+'` = union, `b'-'` = sub,
    /// `b'^'` = symdiff, `b'&'` = intersect) so arbitrarily long chains use O(1)
    /// call-stack depth during both evaluation and `Drop`.
    Chain(Box<MiniSetExpr>, Vec<(u8, MiniSetExpr)>),
}

impl MiniSetExpr {
    #[inline]
    fn matches_char(&self, ch: char, ctx: &mut MatchContext) -> bool {
        match self {
            MiniSetExpr::Class(c) => c.matches_char(ch, ctx),
            MiniSetExpr::Not(e) => !e.matches_char(ch, ctx),
            MiniSetExpr::Chain(head, ops) => {
                let mut acc = head.matches_char(ch, ctx);
                for (op, rhs) in ops {
                    match *op {
                        b'+' => acc = acc || rhs.matches_char(ch, ctx),
                        b'&' => acc = acc && rhs.matches_char(ch, ctx),
                        b'-' => acc = acc && !rhs.matches_char(ch, ctx),
                        b'^' => acc ^= rhs.matches_char(ch, ctx),
                        _ => unreachable!(),
                    }
                }
                acc
            }
        }
    }

    #[inline]
    fn matches_cp(&self, cp: u64, ctx: &mut MatchContext) -> bool {
        match self {
            MiniSetExpr::Class(c) => c.matches_cp(cp, ctx),
            MiniSetExpr::Not(e) => !e.matches_cp(cp, ctx),
            MiniSetExpr::Chain(head, ops) => {
                let mut acc = head.matches_cp(cp, ctx);
                for (op, rhs) in ops {
                    match *op {
                        b'+' => acc = acc || rhs.matches_cp(cp, ctx),
                        b'&' => acc = acc && rhs.matches_cp(cp, ctx),
                        b'-' => acc = acc && !rhs.matches_cp(cp, ctx),
                        b'^' => acc ^= rhs.matches_cp(cp, ctx),
                        _ => unreachable!(),
                    }
                }
                acc
            }
        }
    }
}

#[derive(Clone)]
struct LoopStepInst {
    slot: usize,
    min: usize,
    max: Option<usize>,
    body_pc: usize,
    exit_pc: usize,
    lazy: bool,
    clear_caps: Option<(usize, usize)>,
}

struct LookbehindInst {
    neg: bool,
    min_len: usize,
    max_len: Option<usize>,
    end_pc: usize,
}

struct CondAssertInst {
    cond_end_pc: usize,
    neg: bool,
    is_lookbehind: bool,
    lb_min: usize,
    lb_max: Option<usize>,
    no_pc: usize,
}

struct LiteralTrieNode {
    edges_start: u32,
    edges_len: u16,
    accept: bool,
}

struct LiteralTrie {
    nodes: Vec<LiteralTrieNode>,
    edges: Vec<(u8, u32)>,
    min_len: usize,
    max_len: usize,
}

impl LiteralTrie {
    fn try_from_branches(branches: &[Vec<MiniInst>]) -> Option<Self> {
        if branches.len() < 16 {
            return None;
        }
        // Build prefix-free byte trie in a flat arena (eliminates per-node Vec heap allocs
        // on large alternations such as 20,000+ numeric branches in re/pat.t).
        // Bail out to ordered AltSplit if any branch is non-literal, empty, or a strict prefix.
        let mut head: Vec<u32> = vec![u32::MAX];
        let mut build_accept: Vec<bool> = vec![false];
        let mut pool: Vec<(u8, u32, u32)> = Vec::with_capacity(branches.len().saturating_mul(2));
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;

        for branch in branches {
            if branch.is_empty() {
                return None;
            }
            let mut node = 0usize;
            for (idx, inst) in branch.iter().enumerate() {
                let MiniInst::Byte(b) = *inst else {
                    return None;
                };
                if build_accept[node] {
                    return None;
                }
                let mut e = head[node];
                let mut found = None;
                while e != u32::MAX {
                    let (eb, child, next_e) = pool[e as usize];
                    if eb == b {
                        found = Some(child as usize);
                        break;
                    }
                    e = next_e;
                }
                let next = if let Some(ni) = found {
                    ni
                } else {
                    let ni = head.len();
                    let ei = pool.len();
                    if ni >= u32::MAX as usize || ei >= u32::MAX as usize {
                        return None;
                    }
                    head.push(u32::MAX);
                    build_accept.push(false);
                    pool.push((b, ni as u32, head[node]));
                    head[node] = ei as u32;
                    ni
                };
                node = next;
                if idx + 1 == branch.len() {
                    if head[node] != u32::MAX {
                        return None;
                    }
                    build_accept[node] = true;
                }
            }
            min_len = min_len.min(branch.len());
            max_len = max_len.max(branch.len());
        }

        let mut nodes = Vec::with_capacity(head.len());
        let mut edges = Vec::with_capacity(pool.len());
        let mut scratch: Vec<(u8, u32)> = Vec::new();
        for (first_e, accept) in head.into_iter().zip(build_accept) {
            scratch.clear();
            let mut e = first_e;
            while e != u32::MAX {
                let (eb, child, next_e) = pool[e as usize];
                scratch.push((eb, child));
                e = next_e;
            }
            if scratch.len() > 12 {
                scratch.sort_unstable_by_key(|&(eb, _)| eb);
            } else {
                scratch.reverse();
            }
            let edges_start = u32::try_from(edges.len()).ok()?;
            let edges_len = u16::try_from(scratch.len()).ok()?;
            edges.extend_from_slice(&scratch);
            nodes.push(LiteralTrieNode {
                edges_start,
                edges_len,
                accept,
            });
        }
        Some(Self {
            nodes,
            edges,
            min_len,
            max_len,
        })
    }

    #[inline]
    fn match_at(&self, hay: &[u8], mut pos: usize) -> Option<usize> {
        let mut node_idx = 0usize;
        loop {
            let node = &self.nodes[node_idx];
            if node.accept {
                return Some(pos);
            }
            if pos >= hay.len() {
                return None;
            }
            let b = hay[pos];
            let start = node.edges_start as usize;
            let end = start + node.edges_len as usize;
            let slice = &self.edges[start..end];
            let next = if slice.len() <= 12 {
                slice.iter().find(|&&(eb, _)| eb == b).map(|&(_, ni)| ni)
            } else {
                slice.binary_search_by_key(&b, |&(eb, _)| eb).ok().map(|i| slice[i].1)
            };
            match next {
                Some(ni) => {
                    node_idx = ni as usize;
                    pos += 1;
                }
                None => return None,
            }
        }
    }
}

enum MiniInst {
    Byte(u8),
    LiteralTrie(Box<LiteralTrie>),
    ByteCI { b: u8, fold_mode: FoldMode },
    Char(char),
    CharCI { ch: char, fold_mode: FoldMode },
    Any { dotall: bool },
    Class(Box<MiniClass>),
    SetExpr(Box<MiniSetExpr>),
    Shorthand(u8),
    ShorthandDefault(u8),
    ShorthandLocale(u8),
    UnicodeProp(MiniPropKind, bool, bool), // (kind, neg, ci)
    AssertDefaultUtf8,
    AnchorStart { multiline: bool },
    AnchorEnd { multiline: bool },
    AnchorAbsStart,
    AnchorG,
    AnchorAbsEnd,
    SetMatchStart,
    Boundary { kind: BoundaryKind, negated: bool },
    Split(usize, usize),
    AltSplit(usize, usize),
    Jump(usize),
    SaveStart(usize),
    SaveEnd(usize),
    ClearCaps(usize, usize),
    GroupEntry(usize),
    SubEnd(usize),
    SubCall { group: usize, target_pc: usize },
    SubCallNamed(Box<(String, usize)>),
    Backref { group: usize, ci: bool, fold_mode: FoldMode },
    LoopInit(usize),
    LoopStep(Box<LoopStepInst>),
    Lookahead { neg: bool, end_pc: usize },
    Lookbehind(Box<LookbehindInst>),
    Atomic { end_pc: usize },
    CondCap { group: usize, no_pc: usize },
    CondRec { target_group: Option<usize>, no_pc: usize },
    CondAssert(Box<CondAssertInst>),
    VerbFail,
    VerbAccept,
    VerbPrune,
    VerbCommit,
    VerbThen,
    VerbSkip(Option<u32>),
    VerbMark(u32),
    CodeEval { idx: u32, is_postponed: bool },
    CondCode { idx: u32, no_pc: usize },
    Match,
}

pub struct MiniProg {
    code: Vec<MiniInst>,
    pub num_caps: usize,
    num_loops: usize,
    pub is_linear: bool,
    anchored_g: bool,
    anchored_start: bool,
    has_g_anchor: bool,
    has_branch_reset: bool,
    can_memo_fail: bool,
    named_groups: Vec<(String, usize)>,
    mark_names: Vec<String>,
    pub has_code_eval: bool,
    pub raw_code_blocks: Vec<(String, bool, bool)>,
}

impl MiniProg {
    /// Conservative heap footprint estimate covering bytecode instructions,
    /// boxed character classes/tries, and captured metadata tables.
    pub fn estimated_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(
                self.code
                    .capacity()
                    .saturating_mul(std::mem::size_of::<MiniInst>()),
            )
            .saturating_add(
                self.named_groups
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(String, usize)>()),
            )
            .saturating_add(
                self.mark_names
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.raw_code_blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(String, bool, bool)>()),
            );
        for (s, _) in &self.named_groups {
            total = total.saturating_add(s.capacity());
        }
        for s in &self.mark_names {
            total = total.saturating_add(s.capacity());
        }
        for (s, _, _) in &self.raw_code_blocks {
            total = total.saturating_add(s.capacity());
        }
        for inst in &self.code {
            match inst {
                MiniInst::Class(c) => {
                    // Each `MiniClass` owns a boxed 256-byte ASCII bitmap plus range/atom vecs
                    // and macOS/allocator slab overhead; account generously so repeated `{N}`
                    // classes stay tightly bounded under `--sandboxed` / `--hardened`.
                    let extra = std::mem::size_of::<MiniClass>()
                        .saturating_add(1024)
                        .saturating_add(
                            c.ranges
                                .capacity()
                                .saturating_mul(std::mem::size_of::<(u32, u32)>()),
                        )
                        .saturating_add(
                            c.atoms
                                .capacity()
                                .saturating_mul(std::mem::size_of::<MiniClassAtom>()),
                        );
                    total = total.saturating_add(extra);
                }
                MiniInst::LiteralTrie(t) => {
                    total = total
                        .saturating_add(std::mem::size_of::<LiteralTrie>())
                        .saturating_add(
                            t.nodes
                                .capacity()
                                .saturating_mul(std::mem::size_of::<LiteralTrieNode>()),
                        )
                        .saturating_add(
                            t.edges
                                .capacity()
                                .saturating_mul(std::mem::size_of::<(u8, u32)>()),
                        );
                }
                MiniInst::SetExpr(_) => {
                    total = total.saturating_add(1024);
                }
                MiniInst::SubCallNamed(b) => {
                    total = total.saturating_add(b.0.capacity().saturating_add(32));
                }
                MiniInst::LoopStep(_) | MiniInst::Lookbehind(_) | MiniInst::CondAssert(_) => {
                    total = total.saturating_add(64);
                }
                _ => {}
            }
        }
        total
    }
}

/// Escape literal `\x01` bytes as `\x01\x01` so untrusted text interpolated into a
/// code-eval-bearing regex pattern can never forge `\x01REEVAL:` / `\x01REPOST:` /
/// `\x01RECOND:` sentinels (bijective byte-stuffing; `SE-04`).
#[inline]
pub fn escape_code_eval_sentinels(s: &str) -> std::borrow::Cow<'_, str> {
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

/// Reverse `escape_code_eval_sentinels` (`\x01\x01` -> `\x01`).
#[inline]
pub fn unescape_code_eval_sentinels(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.as_bytes().contains(&0x01) {
        return std::borrow::Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x01 && bytes.get(i + 1) == Some(&0x01) {
            out.push('\x01');
            i += 2;
            continue;
        }
        let Some(ch) = s[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

/// Detect unescaped cross-lane code-eval sentinel placeholders (`\x01REEVAL:`, `\x01REPOST:`,
/// `\x01RECOND:`), ignoring byte-stuffed `\x01\x01` literal pairs.
#[inline]
pub fn has_code_eval_sentinel(pat: &str) -> bool {
    let bytes = pat.as_bytes();
    if !bytes.contains(&0x01) {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x01 {
            if bytes.get(i + 1) == Some(&0x01) {
                i += 2;
                continue;
            }
            if parse_code_sentinel_at(pat, i).is_some() {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Parse `\x01REEVAL:<idx>\x01`, `\x01REPOST:<idx>\x01`, or `\x01RECOND:<idx>\x01` at byte offset `pos`.
pub(crate) fn parse_code_sentinel_at(pat: &str, pos: usize) -> Option<(&'static str, u32, usize)> {
    let rest = pat.get(pos..)?;
    if !rest.starts_with('\x01') {
        return None;
    }
    let (kind, after_prefix) = if let Some(r) = rest.strip_prefix("\x01REEVAL:") {
        ("REEVAL", r)
    } else if let Some(r) = rest.strip_prefix("\x01REPOST:") {
        ("REPOST", r)
    } else if let Some(r) = rest.strip_prefix("\x01RECOND:") {
        ("RECOND", r)
    } else {
        return None;
    };
    let end_rel = after_prefix.find('\x01')?;
    let digits = &after_prefix[..end_rel];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = digits.parse::<u32>().ok()?;
    let prefix_len = 1 + kind.len() + 1;
    Some((kind, idx, pos + prefix_len + end_rel + 1))
}

/// Balance-scan a `{ ... }` code block starting at `open_brace` (`bytes[open_brace] == b'{'`),
/// respecting nested braces, `# ... \n` comments, `'...'`, `"..."`, escapes, and `q`/`qr` quotes.
/// Returns `Some(close_brace)` ONLY when balanced AND immediately followed by `')'`.
pub(crate) fn scan_mini_code_brace(pat: &str, open_brace: usize) -> Option<usize> {
    let bytes = pat.as_bytes();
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
        if c == b'#' && (j == open_brace + 1 || bytes[j - 1] != b'$') {
            while j < len && bytes[j] != b'\n' {
                j += 1;
            }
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
                || (!bytes[j - 1].is_ascii_alphanumeric() && bytes[j - 1] != b'_'))
        {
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

fn shift_mini_pcs(insts: &mut [MiniInst], delta: usize) {
    if delta == 0 {
        return;
    }
    for inst in insts {
        match inst {
            MiniInst::Split(a, b) | MiniInst::AltSplit(a, b) => {
                *a += delta;
                *b += delta;
            }
            MiniInst::Jump(a) => {
                *a += delta;
            }
            MiniInst::LoopStep(ls) => {
                ls.body_pc += delta;
                ls.exit_pc += delta;
            }
            MiniInst::Lookahead { end_pc, .. } | MiniInst::Atomic { end_pc } => {
                *end_pc += delta;
            }
            MiniInst::Lookbehind(lb) => {
                lb.end_pc += delta;
            }
            MiniInst::CondCap { no_pc, .. }
            | MiniInst::CondRec { no_pc, .. }
            | MiniInst::CondCode { no_pc, .. } => {
                *no_pc += delta;
            }
            MiniInst::CondAssert(ca) => {
                ca.cond_end_pc += delta;
                ca.no_pc += delta;
            }
            _ => {}
        }
    }
}

/// Conservative UTF-8 byte length bounds `(min_bytes, max_bytes_opt)` for lookbehind scanning.
fn measure_mini_len(insts: &[MiniInst], start: usize, end: usize) -> (usize, Option<usize>) {
    let mut pc = start;
    let mut min_l = 0usize;
    let mut max_l: Option<usize> = Some(0);
    while pc < end {
        match &insts[pc] {
            MiniInst::Byte(_) => {
                min_l += 1;
                max_l = max_l.map(|m| m.saturating_add(1));
                pc += 1;
            }
            MiniInst::LiteralTrie(trie) => {
                min_l = min_l.saturating_add(trie.min_len);
                max_l = max_l.map(|m| m.saturating_add(trie.max_len));
                pc += 1;
            }
            MiniInst::ByteCI { fold_mode, .. } => {
                min_l += 1;
                let mx = if *fold_mode != FoldMode::Default { 1 } else { 3 };
                max_l = max_l.map(|m| m.saturating_add(mx));
                pc += 1;
            }
            MiniInst::Char(c) => {
                let len = c.len_utf8();
                min_l += len;
                max_l = max_l.map(|m| m.saturating_add(len));
                pc += 1;
            }
            MiniInst::CharCI { .. }
            | MiniInst::Any { .. }
            | MiniInst::Class(_)
            | MiniInst::SetExpr(_)
            | MiniInst::Shorthand(_)
            | MiniInst::ShorthandDefault(_)
            | MiniInst::ShorthandLocale(_)
            | MiniInst::UnicodeProp(_, _, _) => {
                min_l += 1;
                max_l = max_l.map(|m| m.saturating_add(4));
                pc += 1;
            }
            MiniInst::AnchorStart { .. }
            | MiniInst::AnchorEnd { .. }
            | MiniInst::AnchorAbsStart
            | MiniInst::AnchorG
            | MiniInst::AnchorAbsEnd
            | MiniInst::SetMatchStart
            | MiniInst::AssertDefaultUtf8
            | MiniInst::Boundary { .. }
            | MiniInst::SaveStart(_)
            | MiniInst::SaveEnd(_)
            | MiniInst::ClearCaps(_, _)
            | MiniInst::GroupEntry(_)
            | MiniInst::SubEnd(_)
            | MiniInst::LoopInit(_)
            | MiniInst::VerbFail
            | MiniInst::VerbAccept
            | MiniInst::VerbPrune
            | MiniInst::VerbCommit
            | MiniInst::VerbThen
            | MiniInst::VerbSkip(_)
            | MiniInst::VerbMark(_)
            | MiniInst::CodeEval { is_postponed: false, .. }
            | MiniInst::Match => {
                pc += 1;
            }
            MiniInst::Lookahead { end_pc, .. } => {
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::Lookbehind(lb) => {
                pc = (lb.end_pc + 1).min(end);
            }
            MiniInst::Atomic { end_pc } => {
                let (bmin, bmax) = measure_mini_len(insts, pc + 1, (*end_pc).min(end));
                min_l += bmin;
                max_l = max_l.and_then(|m| bmax.map(|bm| m.saturating_add(bm)));
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::LoopStep(ls) => {
                let min = &ls.min;
                let max = &ls.max;
                let body_pc = &ls.body_pc;
                let exit_pc = &ls.exit_pc;
                let body_end = exit_pc.saturating_sub(1).min(end);
                let (bmin, bmax) = if *body_pc < body_end {
                    measure_mini_len(insts, *body_pc, body_end)
                } else {
                    (0, Some(0))
                };
                min_l = min_l.saturating_add(min.saturating_mul(bmin));
                max_l = match (max_l, *max, bmax) {
                    (Some(m), Some(mx), Some(bm)) => Some(m.saturating_add(mx.saturating_mul(bm))),
                    _ => None,
                };
                pc = (*exit_pc).min(end);
            }
            MiniInst::Split(a, b) | MiniInst::AltSplit(a, b) => {
                if *a == pc + 1 && *b > *a && *b <= end {
                    if let Some(MiniInst::Jump(after)) = insts.get(*b - 1) {
                        if *after >= *b && *after <= end {
                            let (min1, max1) = measure_mini_len(insts, *a, *b - 1);
                            let (min2, max2) = measure_mini_len(insts, *b, *after);
                            min_l += min1.min(min2);
                            max_l = match (max_l, max1, max2) {
                                (Some(m), Some(m1), Some(m2)) => Some(m.saturating_add(m1.max(m2))),
                                _ => None,
                            };
                            pc = *after;
                            continue;
                        }
                    }
                    // Simple optional `?`: Split(pc+1, after) or Split(after, pc+1)
                    let (min1, max1) = measure_mini_len(insts, *a, *b);
                    let _ = min1;
                    max_l = max_l.and_then(|m| max1.map(|m1| m.saturating_add(m1)));
                    pc = *b;
                    continue;
                }
                if *b == pc + 1 && *a > *b && *a <= end {
                    let (_, max1) = measure_mini_len(insts, *b, *a);
                    max_l = max_l.and_then(|m| max1.map(|m1| m.saturating_add(m1)));
                    pc = *a;
                    continue;
                }
                return (0, None);
            }
            MiniInst::Jump(target) => {
                if *target > pc && *target <= end {
                    pc = *target;
                } else {
                    return (0, None);
                }
            }
            _ => return (0, None),
        }
    }
    (min_l, max_l)
}

fn find_direct_cap_range(atom: &[MiniInst]) -> Option<(usize, usize)> {
    let first = match atom.first() {
        Some(MiniInst::SaveStart(g)) => *g,
        _ => return None,
    };
    if !matches!(atom.last(), Some(MiniInst::SaveEnd(g)) if *g == first) {
        return None;
    }
    let mut max_g = first;
    for inst in atom {
        if let MiniInst::SaveStart(g) = inst {
            if *g > max_g {
                max_g = *g;
            }
        }
    }
    Some((first, max_g))
}

fn measure_mini_max_chars(insts: &[MiniInst], start: usize, end: usize) -> Option<(usize, bool)> {
    // Returns Some((max_chars, has_subcall)) or None if unbounded loop.
    let mut pc = start;
    let mut max_c = 0usize;
    let mut has_sub = false;
    while pc < end {
        match &insts[pc] {
            MiniInst::LiteralTrie(trie) => {
                max_c = max_c.saturating_add(trie.max_len);
                pc += 1;
            }
            MiniInst::Byte(_)
            | MiniInst::ByteCI { .. }
            | MiniInst::Char(_)
            | MiniInst::CharCI { .. }
            | MiniInst::Any { .. }
            | MiniInst::Class(_)
            | MiniInst::SetExpr(_)
            | MiniInst::Shorthand(_)
            | MiniInst::ShorthandDefault(_)
            | MiniInst::ShorthandLocale(_)
            | MiniInst::UnicodeProp(_, _, _) => {
                max_c = max_c.saturating_add(1);
                pc += 1;
            }
            MiniInst::SubCall { .. } | MiniInst::SubCallNamed(_) => {
                has_sub = true;
                pc += 1;
            }
            MiniInst::AnchorStart { .. }
            | MiniInst::AnchorEnd { .. }
            | MiniInst::AnchorAbsStart
            | MiniInst::AnchorG
            | MiniInst::AnchorAbsEnd
            | MiniInst::SetMatchStart
            | MiniInst::AssertDefaultUtf8
            | MiniInst::Boundary { .. }
            | MiniInst::SaveStart(_)
            | MiniInst::SaveEnd(_)
            | MiniInst::ClearCaps(_, _)
            | MiniInst::GroupEntry(_)
            | MiniInst::SubEnd(_)
            | MiniInst::LoopInit(_)
            | MiniInst::VerbFail
            | MiniInst::VerbAccept
            | MiniInst::VerbPrune
            | MiniInst::VerbCommit
            | MiniInst::VerbThen
            | MiniInst::VerbSkip(_)
            | MiniInst::VerbMark(_)
            | MiniInst::CodeEval { is_postponed: false, .. }
            | MiniInst::Match => {
                pc += 1;
            }
            MiniInst::Lookahead { end_pc, .. } => {
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::Lookbehind(lb) => {
                pc = (lb.end_pc + 1).min(end);
            }
            MiniInst::Atomic { end_pc } => {
                let (bc, bs) = measure_mini_max_chars(insts, pc + 1, (*end_pc).min(end))?;
                max_c = max_c.saturating_add(bc);
                has_sub |= bs;
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::LoopStep(ls) => {
                let max = &ls.max;
                let body_pc = &ls.body_pc;
                let exit_pc = &ls.exit_pc;
                let mx = (*max)?;
                let body_end = exit_pc.saturating_sub(1).min(end);
                let (bc, bs) = if *body_pc < body_end {
                    measure_mini_max_chars(insts, *body_pc, body_end)?
                } else {
                    (0, false)
                };
                max_c = max_c.saturating_add(mx.saturating_mul(bc));
                has_sub |= bs;
                pc = (*exit_pc).min(end);
            }
            MiniInst::Split(a, b) | MiniInst::AltSplit(a, b) => {
                if *a == pc + 1 && *b > *a && *b <= end {
                    if let Some(MiniInst::Jump(after)) = insts.get(*b - 1) {
                        if *after >= *b && *after <= end {
                            let (m1, s1) = measure_mini_max_chars(insts, *a, *b - 1)?;
                            let (m2, s2) = measure_mini_max_chars(insts, *b, *after)?;
                            max_c = max_c.saturating_add(m1.max(m2));
                            has_sub |= s1 || s2;
                            pc = *after;
                            continue;
                        }
                    }
                    let (m1, s1) = measure_mini_max_chars(insts, *a, *b)?;
                    max_c = max_c.saturating_add(m1);
                    has_sub |= s1;
                    pc = *b;
                    continue;
                }
                if *b == pc + 1 && *a > *b && *a <= end {
                    let (m1, s1) = measure_mini_max_chars(insts, *b, *a)?;
                    max_c = max_c.saturating_add(m1);
                    has_sub |= s1;
                    pc = *a;
                    continue;
                }
                return Some((max_c, true));
            }
            MiniInst::Jump(target) => {
                if *target > pc && *target <= end {
                    pc = *target;
                } else {
                    return Some((max_c, true));
                }
            }
            _ => return Some((max_c, true)),
        }
    }
    Some((max_c, has_sub))
}

#[derive(Copy, Clone)]
struct MiniFlagFrame {
    ci: bool,
    m: bool,
    s: bool,
    x: bool,
    ascii_a: bool,
    perl_d: bool,
    perl_l: bool,
    fold_mode: FoldMode,
}

#[inline]
fn is_perl_x_ws(ch: char) -> bool {
    ch.is_ascii_whitespace()
        || matches!(ch, '\u{0085}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}')
}

#[cold]
#[inline(never)]
fn precollect_group_names(pat: &str) -> HashMap<String, usize> {
    let mut map = HashMap::default();
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    let mut cap = 0usize;
    let mut in_cc = false;
    let mut cc_first = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let ch = pat[i + 1..].chars().next().unwrap_or('\0');
            i += 1 + ch.len_utf8();
            if in_cc {
                cc_first = false;
            }
            continue;
        }
        if in_cc {
            if b == b']' && !cc_first {
                in_cc = false;
            } else {
                cc_first = false;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            in_cc = true;
            cc_first = true;
            i += 1;
            if bytes.get(i) == Some(&b'^') {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                if bytes.get(i + 2) == Some(&b'#') {
                    let mut j = i + 3;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' && j + 1 < bytes.len() {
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
                if (bytes.get(i + 2) == Some(&b'<')
                    && !matches!(bytes.get(i + 3), Some(b'=') | Some(b'!')))
                    || bytes.get(i + 2) == Some(&b'\'')
                {
                    let close = if bytes[i + 2] == b'<' { '>' } else { '\'' };
                    if let Some(rel) = pat[i + 3..].find(close) {
                        let name = &pat[i + 3..i + 3 + rel];
                        cap += 1;
                        map.entry(name.to_owned()).or_insert(cap);
                        i = i + 3 + rel + 1;
                        continue;
                    }
                }
                if bytes.get(i + 2) == Some(&b'P') && bytes.get(i + 3) == Some(&b'<') {
                    if let Some(rel) = pat[i + 4..].find('>') {
                        let name = &pat[i + 4..i + 4 + rel];
                        cap += 1;
                        map.entry(name.to_owned()).or_insert(cap);
                        i = i + 4 + rel + 1;
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            cap += 1;
            i += 1;
            continue;
        }
        i += 1;
    }
    map
}

fn skip_x_ws_impl(bytes: &[u8], pat: &str, mut pos: usize) -> usize {
    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_whitespace() {
            pos += 1;
        } else if b >= 0x80 {
            if let Some(ch) = pat[pos..].chars().next() {
                if is_perl_x_ws(ch) {
                    pos += ch.len_utf8();
                    continue;
                }
            }
            break;
        } else if b == b'#' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            if pos < bytes.len() && bytes[pos] == b'\n' {
                pos += 1;
            }
        } else {
            break;
        }
    }
    pos
}

const MAX_REGEX_PARSE_DEPTH: usize = 128;

struct MiniCompiler<'a> {
    pat: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    flag_stack: Vec<MiniFlagFrame>,
    num_caps: usize,
    num_loops: usize,
    name_to_group: HashMap<String, usize>,
    fwd_name_to_group: HashMap<String, usize>,
    named_groups: Vec<(String, usize)>,
    has_branch_reset: bool,
    mark_names: Vec<String>,
    raw_code_blocks: Vec<(String, bool, bool)>,
    locale_is_utf8: bool,
    allow_sentinels: bool,
}

impl<'a> MiniCompiler<'a> {
    fn intern_mark(&mut self, name: &str) -> u32 {
        if let Some(pos) = self.mark_names.iter().position(|s| s == name) {
            return pos as u32;
        }
        let id = self.mark_names.len() as u32;
        self.mark_names.push(name.to_owned());
        id
    }
    fn cur_flags(&self) -> MiniFlagFrame {
        *self.flag_stack.last().unwrap_or(&MiniFlagFrame {
            ci: false,
            m: false,
            s: false,
            x: false,
            ascii_a: false,
            perl_d: false,
            perl_l: false,
            fold_mode: FoldMode::Default,
        })
    }

    fn skip_x_ws(&mut self) {
        if self.cur_flags().x && self.pos < self.bytes.len() {
            self.pos = skip_x_ws_impl(self.bytes, self.pat, self.pos);
        }
    }

    fn parse_alt(&mut self) -> Option<Vec<MiniInst>> {
        if self.depth >= MAX_REGEX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = (|| {
            let mut branches = Vec::new();
            branches.push(self.parse_seq()?);
            loop {
                self.skip_x_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'|' {
                    self.pos += 1;
                    branches.push(self.parse_seq()?);
                } else {
                    break;
                }
            }
            if branches.len() == 1 {
                return branches.pop();
            }
            if branches.len() >= 16 {
                if let Some(trie) = LiteralTrie::try_from_branches(&branches) {
                    return Some(vec![MiniInst::LiteralTrie(Box::new(trie))]);
                }
            }
            let mut out = branches.pop()?;
            while let Some(mut left) = branches.pop() {
                let left_len = left.len();
                let right_len = out.len();
                shift_mini_pcs(&mut left, 1);
                shift_mini_pcs(&mut out, 1 + left_len + 1);
                let mut combined = Vec::with_capacity(1 + left_len + 1 + right_len);
                combined.push(MiniInst::AltSplit(1, 1 + left_len + 1));
                combined.extend(left);
                combined.push(MiniInst::Jump(1 + left_len + 1 + right_len));
                combined.extend(out);
                out = combined;
            }
            Some(out)
        })();
        self.depth -= 1;
        res
    }

    fn parse_seq(&mut self) -> Option<Vec<MiniInst>> {
        let mut out = Vec::new();
        loop {
            self.skip_x_ws();
            if self.pos >= self.bytes.len() {
                break;
            }
            let b = self.bytes[self.pos];
            if b == b')' || b == b'|' {
                break;
            }
            let mut piece = self.parse_quantified()?;
            let delta = out.len();
            shift_mini_pcs(&mut piece, delta);
            out.extend(piece);
        }
        Some(out)
    }

    fn wrap_quant(
        &mut self,
        atom: Vec<MiniInst>,
        min_rep: usize,
        max_opt: Option<usize>,
        lazy: bool,
        possessive: bool,
    ) -> Option<Vec<MiniInst>> {
        let is_simple_atom = atom.len() == 1
            && matches!(
                atom[0],
                MiniInst::Byte(_)
                    | MiniInst::ByteCI { .. }
                    | MiniInst::Char(_)
                    | MiniInst::CharCI { .. }
                    | MiniInst::Any { .. }
                    | MiniInst::Class(_)
                    | MiniInst::SetExpr(_)
                    | MiniInst::Shorthand(_)
                    | MiniInst::ShorthandDefault(_)
                    | MiniInst::ShorthandLocale(_)
                    | MiniInst::UnicodeProp(..)
            );
        let quant_cap = if is_simple_atom { 65534 } else { 32766 };
        if max_opt.is_some_and(|m| m < min_rep) {
            // Impossible quantifier `{m,n}` with `m > n` (Perl 5.34+ RT #130561):
            // fail immediately without entering the body, while keeping any
            // GroupEntry markers inside callable by `(?N)`.
            if atom.is_empty() {
                return Some(vec![MiniInst::VerbFail]);
            }
            let mut body = atom;
            shift_mini_pcs(&mut body, 1);
            let fail_pc = 1 + body.len();
            let mut out = Vec::with_capacity(fail_pc + 1);
            out.push(MiniInst::Jump(fail_pc));
            out.extend(body);
            out.push(MiniInst::VerbFail);
            return Some(out);
        }
        if min_rep > quant_cap || max_opt.map(|m| m > quant_cap).unwrap_or(false) {
            return None;
        }
        if atom.is_empty() {
            return Some(Vec::new());
        }
        let clear_caps = if min_rep == 0 {
            find_direct_cap_range(&atom)
        } else {
            None
        };
        let mut inner = if max_opt == Some(0) {
            // `{0}`: jump over body while keeping GroupEntry markers callable by `(?N)`!
            let mut body = atom;
            let prefix_len = if clear_caps.is_some() { 2 } else { 1 };
            shift_mini_pcs(&mut body, prefix_len);
            let mut out = Vec::with_capacity(prefix_len + body.len());
            if let Some((lo, hi)) = clear_caps {
                out.push(MiniInst::ClearCaps(lo, hi));
            }
            out.push(MiniInst::Jump(prefix_len + body.len()));
            out.extend(body);
            out
        } else if min_rep == 0 && max_opt == Some(1) {
            let n = atom.len();
            let mut body = atom;
            shift_mini_pcs(&mut body, 1);
            if let Some((lo, hi)) = clear_caps {
                let mut out = Vec::with_capacity(n + 3);
                if lazy {
                    out.push(MiniInst::Split(n + 2, 1));
                } else {
                    out.push(MiniInst::Split(1, n + 2));
                }
                out.extend(body);
                out.push(MiniInst::Jump(n + 3));
                out.push(MiniInst::ClearCaps(lo, hi));
                out
            } else {
                let mut out = Vec::with_capacity(n + 1);
                if lazy {
                    out.push(MiniInst::Split(n + 1, 1));
                } else {
                    out.push(MiniInst::Split(1, n + 1));
                }
                out.extend(body);
                out
            }
        } else if min_rep == 1 && max_opt == Some(1) {
            atom
        } else {
            let slot = self.num_loops;
            self.num_loops += 1;
            let n = atom.len();
            let mut body = atom;
            shift_mini_pcs(&mut body, 2);
            let mut out = Vec::with_capacity(n + 3);
            out.push(MiniInst::LoopInit(slot));
            out.push(MiniInst::LoopStep(Box::new(LoopStepInst {
                slot,
                min: min_rep,
                max: max_opt,
                body_pc: 2,
                exit_pc: 2 + n + 1,
                lazy,
                clear_caps,
            })));
            out.extend(body);
            out.push(MiniInst::Jump(1));
            out
        };

        if possessive {
            let end_pc = 1 + inner.len();
            shift_mini_pcs(&mut inner, 1);
            let mut out = Vec::with_capacity(inner.len() + 2);
            out.push(MiniInst::Atomic { end_pc });
            out.extend(inner);
            out.push(MiniInst::Match);
            Some(out)
        } else {
            Some(inner)
        }
    }

    fn parse_quantified(&mut self) -> Option<Vec<MiniInst>> {
        let atom = self.parse_atom()?;
        self.skip_x_ws();
        if self.pos >= self.bytes.len() {
            return Some(atom);
        }
        let b = self.bytes[self.pos];
        if b == b'*' || b == b'+' || b == b'?' {
            if matches!(atom.as_slice(), [MiniInst::SetMatchStart]) && matches!(b, b'*' | b'+') {
                return None;
            }
            self.pos += 1;
            let mut lazy = false;
            let mut possessive = false;
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'?' {
                self.pos += 1;
                lazy = true;
            } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b'+' {
                self.pos += 1;
                possessive = true;
            }
            let (min_rep, max_opt) = match b {
                b'*' => (0, None),
                b'+' => (1, None),
                b'?' => (0, Some(1)),
                _ => unreachable!(),
            };
            return self.wrap_quant(atom, min_rep, max_opt, lazy, possessive);
        }
        if b == b'{' {
            let save_pos = self.pos;
            let mut j = self.pos + 1;
            let d1 = j;
            while j < self.bytes.len() && self.bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > d1 && j < self.bytes.len() {
                let min_rep = self.pat[d1..j].parse::<usize>().ok()?;
                let max_opt = if self.bytes[j] == b',' {
                    j += 1;
                    let d2 = j;
                    while j < self.bytes.len() && self.bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > d2 {
                        Some(self.pat[d2..j].parse::<usize>().ok()?)
                    } else {
                        None
                    }
                } else {
                    Some(min_rep)
                };
                if j < self.bytes.len() && self.bytes[j] == b'}' {
                    self.pos = j + 1;
                    let mut lazy = false;
                    let mut possessive = false;
                    if self.pos < self.bytes.len() && self.bytes[self.pos] == b'?' {
                        self.pos += 1;
                        lazy = true;
                    } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b'+' {
                        self.pos += 1;
                        possessive = true;
                    }
                    if matches!(atom.as_slice(), [MiniInst::SetMatchStart])
                        && (max_opt.is_none() || max_opt.unwrap_or(0) > 1)
                    {
                        return None;
                    }
                    return self.wrap_quant(atom, min_rep, max_opt, lazy, possessive);
                }
            }
            self.pos = save_pos;
        }
        Some(atom)
    }

    fn parse_atom(&mut self) -> Option<Vec<MiniInst>> {
        self.skip_x_ws();
        if self.pos >= self.bytes.len() {
            return None;
        }
        let cur = self.cur_flags();
        let (cur_i, cur_m, cur_s, cur_fm) = (cur.ci, cur.m, cur.s, cur.fold_mode);
        let b = self.bytes[self.pos];
        match b {
            b'^' => {
                self.pos += 1;
                Some(vec![MiniInst::AnchorStart { multiline: cur_m }])
            }
            b'$' => {
                self.pos += 1;
                Some(vec![MiniInst::AnchorEnd { multiline: cur_m }])
            }
            b'.' => {
                self.pos += 1;
                Some(vec![MiniInst::Any { dotall: cur_s }])
            }
            b'*' | b'+' | b'?' => None,
            b'[' => self.parse_class().map(|c| vec![MiniInst::Class(Box::new(c))]),
            b'\\' => self.parse_escape(),
            b'(' => self.parse_group(),
            0x01 => {
                if self.allow_sentinels {
                    if let Some((kind, idx, end)) = parse_code_sentinel_at(self.pat, self.pos) {
                        match kind {
                            "REEVAL" => {
                                self.pos = end;
                                return Some(vec![MiniInst::CodeEval {
                                    idx,
                                    is_postponed: false,
                                }]);
                            }
                            "REPOST" => {
                                self.pos = end;
                                return Some(vec![MiniInst::CodeEval {
                                    idx,
                                    is_postponed: true,
                                }]);
                            }
                            "RECOND" => return None,
                            _ => {}
                        }
                    }
                }
                let ch = self.pat[self.pos..].chars().next()?;
                self.pos += ch.len_utf8();
                Some(vec![MiniInst::Byte(ch as u8)])
            }
            _ => {
                let ch = self.pat[self.pos..].chars().next()?;
                self.pos += ch.len_utf8();
                if ch.is_ascii() {
                    if cur_i {
                        Some(vec![MiniInst::ByteCI {
                            b: ch as u8,
                            fold_mode: cur_fm,
                        }])
                    } else {
                        Some(vec![MiniInst::Byte(ch as u8)])
                    }
                } else if cur_i {
                    Some(vec![MiniInst::CharCI {
                        ch,
                        fold_mode: cur_fm,
                    }])
                } else {
                    Some(vec![MiniInst::Char(ch)])
                }
            }
        }
    }

    fn build_posix_class(&self, pname: &str, pneg: bool, ci: bool, ascii_only: bool, fold_mode: FoldMode) -> Option<MiniClass> {
        if !is_valid_posix_name(pname) {
            return None;
        }
        let mut sub_tbl = Box::new([false; 256]);
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut atoms: Vec<MiniClassAtom> = Vec::new();
        if ascii_only || pname == "ascii" {
            for c in 0u8..=127u8 {
                let ch = c as char;
                let m = match pname {
                    "alnum" => ch.is_ascii_alphanumeric(),
                    "alpha" => ch.is_ascii_alphabetic(),
                    "ascii" => true,
                    "blank" => c == b' ' || c == b'\t',
                    "cntrl" => ch.is_ascii_control(),
                    "digit" => ch.is_ascii_digit(),
                    "graph" => ch.is_ascii_graphic(),
                    "lower" => ch.is_ascii_lowercase(),
                    "print" => (0x20..=0x7E).contains(&c),
                    "punct" => ch.is_ascii_punctuation(),
                    "space" => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                    "upper" => ch.is_ascii_uppercase(),
                    "word" => ch.is_ascii_alphanumeric() || c == b'_',
                    "xdigit" => ch.is_ascii_hexdigit(),
                    _ => false,
                };
                sub_tbl[c as usize] = m;
            }
            if ci && pname != "ascii" {
                for c in b'a'..=b'z' {
                    let u = c.to_ascii_uppercase();
                    if sub_tbl[c as usize] || sub_tbl[u as usize] {
                        sub_tbl[c as usize] = true;
                        sub_tbl[u as usize] = true;
                    }
                }
            }
        } else {
            match pname {
                "alnum" => {
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Alphabetic, false));
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Nd, false));
                }
                "alpha" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Alphabetic, false)),
                "blank" => {
                    sub_tbl[b'\t' as usize] = true;
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Zs, false));
                }
                "cntrl" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Cc, false)),
                "digit" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Nd, false)),
                "graph" => {
                    let mut excl_tbl = Box::new([false; 256]);
                    for &c in b" \t\n\r\x0b\x0c" {
                        excl_tbl[c as usize] = true;
                    }
                    atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                        table: excl_tbl,
                        ranges: Vec::new(),
                        atoms: vec![
                            MiniClassAtom::UnicodeProp(MiniPropKind::C, false),
                            MiniClassAtom::UnicodeProp(MiniPropKind::Z, false),
                            MiniClassAtom::Shorthand(b's'),
                        ],
                        neg: true,
                        ci: false,
                        fold_mode: FoldMode::Default,
                    })));
                }
                "lower" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Lowercase, false)),
                "print" => {
                    atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                        table: Box::new([false; 256]),
                        ranges: Vec::new(),
                        atoms: vec![
                            MiniClassAtom::UnicodeProp(MiniPropKind::C, false),
                            MiniClassAtom::UnicodeProp(MiniPropKind::Zl, false),
                            MiniClassAtom::UnicodeProp(MiniPropKind::Zp, false),
                        ],
                        neg: true,
                        ci: false,
                        fold_mode: FoldMode::Default,
                    })));
                }
                "punct" => {
                    for c in 0u8..=127u8 {
                        if c.is_ascii_punctuation() {
                            sub_tbl[c as usize] = true;
                        }
                    }
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::P, false));
                }
                "space" => atoms.push(MiniClassAtom::Shorthand(b's')),
                "upper" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Uppercase, false)),
                "word" => atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::Word, false)),
                "xdigit" => {
                    for c in b'0'..=b'9' {
                        sub_tbl[c as usize] = true;
                    }
                    for c in b'A'..=b'F' {
                        sub_tbl[c as usize] = true;
                    }
                    for c in b'a'..=b'f' {
                        sub_tbl[c as usize] = true;
                    }
                    ranges.push((0xFF10, 0xFF19));
                    ranges.push((0xFF21, 0xFF26));
                    ranges.push((0xFF41, 0xFF46));
                }
                _ => return None,
            }
        }
        Some(MiniClass {
            table: sub_tbl,
            ranges,
            atoms,
            neg: pneg,
            ci: ci && pname != "ascii",
            fold_mode: if pname == "ascii" { FoldMode::AsciiAA } else { fold_mode },
        })
    }

    #[cold]
    #[inline(never)]
    fn skip_set_ws(&mut self) {
        loop {
            if self.pos >= self.bytes.len() {
                break;
            }
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'#' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'\n' {
                    self.pos += 1;
                }
            } else if b == b'('
                && self.bytes.get(self.pos + 1) == Some(&b'?')
                && self.bytes.get(self.pos + 2) == Some(&b'#')
            {
                let mut j = self.pos + 3;
                let mut closed = false;
                while j < self.bytes.len() {
                    if self.bytes[j] == b'\\' && j + 1 < self.bytes.len() {
                        j += 2;
                    } else if self.bytes[j] == b')' {
                        j += 1;
                        closed = true;
                        break;
                    } else {
                        j += 1;
                    }
                }
                if !closed {
                    break;
                }
                self.pos = j;
            } else if b >= 0x80 {
                if let Some(ch) = self.pat[self.pos..].chars().next() {
                    if ch == '\u{0085}' || ch.is_whitespace() {
                        self.pos += ch.len_utf8();
                        continue;
                    }
                }
                break;
            } else {
                break;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_regex_set(&mut self) -> Option<MiniSetExpr> {
        if self.depth >= MAX_REGEX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        // `self.pos` points right after `(?[`
        // Under `/l`, Perl 5 `(?[...])` still applies Unicode simple folding
        // for above-Latin-1 code points (e.g. `\N{KELVIN SIGN}` matches `K`/`k`
        // even in C locale).
        let pushed_locale_fold = if self.cur_flags().fold_mode == FoldMode::Locale {
            let mut f = self.cur_flags();
            f.fold_mode = FoldMode::Default;
            self.flag_stack.push(f);
            true
        } else {
            false
        };
        let expr = self.parse_set_expr();
        if pushed_locale_fold {
            self.flag_stack.pop();
        }
        self.depth -= 1;
        let expr = expr?;
        self.skip_set_ws();
        if self.bytes.get(self.pos) == Some(&b']') && self.bytes.get(self.pos + 1) == Some(&b')') {
            self.pos += 2;
            Some(expr)
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_set_expr(&mut self) -> Option<MiniSetExpr> {
        if self.depth >= MAX_REGEX_PARSE_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = (|| {
            let head = self.parse_set_inter()?;
            let mut ops: Vec<(u8, MiniSetExpr)> = Vec::new();
            loop {
                self.skip_set_ws();
                let op = match self.bytes.get(self.pos).copied() {
                    Some(b'+') | Some(b'|') => b'+',
                    Some(b'-') => b'-',
                    Some(b'^') => b'^',
                    _ => break,
                };
                self.pos += 1;
                let rhs = self.parse_set_inter()?;
                ops.push((op, rhs));
            }
            if ops.is_empty() {
                Some(head)
            } else {
                Some(MiniSetExpr::Chain(Box::new(head), ops))
            }
        })();
        self.depth -= 1;
        res
    }

    #[cold]
    #[inline(never)]
    fn parse_set_inter(&mut self) -> Option<MiniSetExpr> {
        let head = self.parse_set_unary()?;
        let mut ops: Vec<(u8, MiniSetExpr)> = Vec::new();
        loop {
            self.skip_set_ws();
            if self.bytes.get(self.pos) == Some(&b'&') {
                self.pos += 1;
                let rhs = self.parse_set_unary()?;
                ops.push((b'&', rhs));
            } else {
                break;
            }
        }
        if ops.is_empty() {
            Some(head)
        } else {
            Some(MiniSetExpr::Chain(Box::new(head), ops))
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_set_unary(&mut self) -> Option<MiniSetExpr> {
        let mut negate = false;
        loop {
            self.skip_set_ws();
            if self.bytes.get(self.pos) == Some(&b'!') {
                self.pos += 1;
                negate = !negate;
            } else {
                break;
            }
        }
        let inner = self.parse_set_primary()?;
        Some(if negate {
            MiniSetExpr::Not(Box::new(inner))
        } else {
            inner
        })
    }

    #[cold]
    #[inline(never)]
    fn parse_set_primary(&mut self) -> Option<MiniSetExpr> {
        self.skip_set_ws();
        let b = *self.bytes.get(self.pos)?;
        match b {
            b'(' => {
                self.pos += 1;
                if self.bytes.get(self.pos) == Some(&b'?') {
                    self.pos += 1;
                    if self.bytes.get(self.pos) == Some(&b'[') {
                        self.pos += 1;
                        return self.parse_regex_set();
                    }
                    // Interpolated compiled regex set: `(?^u:(?[...]))`, `(?^i:(?[...]))`, `(?^a:(?[...]))`, `(?x:(?[...]))`, etc.
                    let cur = self.cur_flags();
                    let mut new_f = cur;
                    let mut in_off = false;
                    let mut a_cnt = 0u8;
                    if self.bytes.get(self.pos) == Some(&b'^') {
                        self.pos += 1;
                        new_f = MiniFlagFrame {
                            ci: false,
                            m: false,
                            s: false,
                            x: false,
                            ascii_a: false,
                            perl_d: false,
                            perl_l: false,
                            fold_mode: FoldMode::Default,
                        };
                    }
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'-' && !in_off {
                            in_off = true;
                            self.pos += 1;
                        } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'u' | b'd' | b'l' | b'p' | b'n') {
                            let val = !in_off;
                            match c {
                                b'i' => new_f.ci = val,
                                b'm' => new_f.m = val,
                                b's' => new_f.s = val,
                                b'x' => new_f.x = val,
                                b'a' if !in_off => {
                                    a_cnt = a_cnt.saturating_add(1);
                                    new_f.ascii_a = true;
                                    new_f.perl_d = false;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = if a_cnt >= 2 {
                                        FoldMode::AsciiAA
                                    } else {
                                        FoldMode::Default
                                    };
                                }
                                b'u' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = false;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = FoldMode::Default;
                                }
                                b'd' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = true;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = FoldMode::PerlDefault;
                                }
                                b'l' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = false;
                                    new_f.perl_l = true;
                                    new_f.fold_mode = if self.locale_is_utf8 {
                                        FoldMode::Default
                                    } else {
                                        FoldMode::Locale
                                    };
                                }
                                _ => {}
                            }
                            self.pos += 1;
                        } else if c == b':' {
                            self.pos += 1;
                            self.flag_stack.push(new_f);
                            self.skip_set_ws();
                            let inner = if self.bytes.get(self.pos) == Some(&b'(')
                                && self.bytes.get(self.pos + 1) == Some(&b'?')
                                && self.bytes.get(self.pos + 2) == Some(&b'[')
                            {
                                self.pos += 3;
                                self.parse_regex_set()?
                            } else {
                                self.parse_set_expr()?
                            };
                            self.skip_set_ws();
                            self.flag_stack.pop();
                            if self.bytes.get(self.pos) != Some(&b')') {
                                return None;
                            }
                            self.pos += 1;
                            return Some(inner);
                        } else {
                            return None;
                        }
                    }
                    return None;
                }
                let inner = self.parse_set_expr()?;
                self.skip_set_ws();
                if self.bytes.get(self.pos) != Some(&b')') {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            b'[' => {
                // Standalone POSIX class `[:word:]` / `[:^digit:]` directly inside `(?[...])`
                if self.bytes.get(self.pos + 1) == Some(&b':') {
                    if let Some(rel) = self.pat[self.pos + 2..].find(":]") {
                        let inner = &self.pat[self.pos + 2..self.pos + 2 + rel];
                        let (pneg, pname) = if let Some(r) = inner.strip_prefix('^') {
                            (true, r)
                        } else {
                            (false, inner)
                        };
                        if !pname.is_empty() && pname.bytes().all(|c| c.is_ascii_alphabetic()) {
                            let cur = self.cur_flags();
                            let cls = self.build_posix_class(
                                pname,
                                pneg,
                                cur.ci,
                                cur.ascii_a || cur.fold_mode == FoldMode::AsciiAA,
                                cur.fold_mode,
                            )?;
                            self.pos += 2 + rel + 2;
                            return Some(MiniSetExpr::Class(Box::new(cls)));
                        }
                    }
                }
                let cls = self.parse_set_bracket_class()?;
                Some(MiniSetExpr::Class(Box::new(cls)))
            }
            b'\\' => self.parse_set_escape(),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_set_escape(&mut self) -> Option<MiniSetExpr> {
        let cur = self.cur_flags();
        let ascii_mode = cur.ascii_a || cur.fold_mode == FoldMode::AsciiAA;
        self.pos += 1; // skip `\`
        let next = *self.bytes.get(self.pos)?;
        self.pos += 1;

        let make_single = |ch: char| -> MiniSetExpr {
            let mut table = Box::new([false; 256]);
            let mut ranges = Vec::new();
            let cp = ch as u32;
            if cp < 128 {
                table[cp as usize] = true;
                if cur.ci {
                    let lo = (cp as u8).to_ascii_lowercase();
                    let hi = (cp as u8).to_ascii_uppercase();
                    table[lo as usize] = true;
                    table[hi as usize] = true;
                }
            } else {
                ranges.push((cp, cp));
            }
            MiniSetExpr::Class(Box::new(MiniClass {
                table,
                ranges,
                atoms: Vec::new(),
                neg: false,
                ci: cur.ci,
                fold_mode: cur.fold_mode,
            }))
        };

        let make_shorthand = |sh: u8| -> MiniSetExpr {
            if ascii_mode {
                let mut tbl = Box::new([false; 256]);
                let neg = matches!(sh, b'D' | b'W' | b'S');
                let base = sh.to_ascii_lowercase();
                for c in 0u8..=127u8 {
                    let m = match base {
                        b'd' => c.is_ascii_digit(),
                        b'w' => c.is_ascii_alphanumeric() || c == b'_',
                        b's' => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                        _ => false,
                    };
                    tbl[c as usize] = m;
                }
                MiniSetExpr::Class(Box::new(MiniClass {
                    table: tbl,
                    ranges: Vec::new(),
                    atoms: Vec::new(),
                    neg,
                    ci: false,
                    fold_mode: cur.fold_mode,
                }))
            } else {
                MiniSetExpr::Class(Box::new(MiniClass {
                    table: Box::new([false; 256]),
                    ranges: Vec::new(),
                    atoms: vec![MiniClassAtom::Shorthand(sh)],
                    neg: false,
                    ci: false,
                    fold_mode: cur.fold_mode,
                }))
            }
        };

        match next {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => Some(make_shorthand(next)),
            b'h' | b'H' => {
                let mut tbl = Box::new([false; 256]);
                tbl[0x09] = true;
                tbl[0x20] = true;
                Some(MiniSetExpr::Class(Box::new(MiniClass {
                    table: tbl,
                    ranges: vec![
                        (0xA0, 0xA0),
                        (0x1680, 0x1680),
                        (0x2000, 0x200A),
                        (0x202F, 0x202F),
                        (0x205F, 0x205F),
                        (0x3000, 0x3000),
                    ],
                    atoms: Vec::new(),
                    neg: next == b'H',
                    ci: false,
                    fold_mode: FoldMode::Default,
                })))
            }
            b'v' | b'V' => {
                let mut tbl = Box::new([false; 256]);
                for &c in &[0x0Au8, 0x0B, 0x0C, 0x0D] {
                    tbl[c as usize] = true;
                }
                Some(MiniSetExpr::Class(Box::new(MiniClass {
                    table: tbl,
                    ranges: vec![(0x85, 0x85), (0x2028, 0x2029)],
                    atoms: Vec::new(),
                    neg: next == b'V',
                    ci: false,
                    fold_mode: FoldMode::Default,
                })))
            }
            b'p' | b'P' => {
                let prop = if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let s = &self.pat[self.pos + 1..self.pos + 1 + rel];
                    self.pos += 1 + rel + 1;
                    s
                } else if self
                    .bytes
                    .get(self.pos)
                    .map(|c| c.is_ascii_alphabetic())
                    .unwrap_or(false)
                {
                    let s = &self.pat[self.pos..self.pos + 1];
                    self.pos += 1;
                    s
                } else {
                    return None;
                };
                let kind = parse_mini_prop_name(prop)?;
                Some(MiniSetExpr::Class(Box::new(MiniClass {
                    table: Box::new([false; 256]),
                    ranges: Vec::new(),
                    atoms: vec![MiniClassAtom::UnicodeProp(kind, next == b'P')],
                    neg: false,
                    ci: cur.ci,
                    fold_mode: cur.fold_mode,
                })))
            }
            b'c' => {
                let cb = *self.bytes.get(self.pos)?;
                if cb.is_ascii() {
                    self.pos += 1;
                    let ctrl = cb.to_ascii_uppercase() ^ 0x40;
                    Some(make_single(ctrl as char))
                } else {
                    let ch = self.pat[self.pos..].chars().next()?;
                    self.pos += ch.len_utf8();
                    Some(make_single(ch))
                }
            }
            b'0'..=b'7' => {
                let mut val = (next - b'0') as u32;
                let mut digits = 1usize;
                while digits < 3
                    && self.pos < self.bytes.len()
                    && (b'0'..=b'7').contains(&self.bytes[self.pos])
                {
                    val = val * 8 + (self.bytes[self.pos] - b'0') as u32;
                    self.pos += 1;
                    digits += 1;
                }
                let ch = char::from_u32(val)?;
                Some(make_single(ch))
            }
            b'o' if self.bytes.get(self.pos) == Some(&b'{') => {
                let rel = self.pat[self.pos + 1..].find('}')?;
                let raw = &self.pat[self.pos + 1..self.pos + 1 + rel];
                self.pos += 1 + rel + 1;
                let ch = parse_octal_str(raw)?;
                Some(make_single(ch))
            }
            b'N' if self.bytes.get(self.pos) == Some(&b'{') => {
                let rel = self.pat[self.pos + 1..].find('}')?;
                let raw = &self.pat[self.pos + 1..self.pos + 1 + rel];
                self.pos += 1 + rel + 1;
                let ch = parse_n_uplus_str(raw)?;
                Some(make_single(ch))
            }
            b'x' | b'u' => {
                let cp = if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let cleaned: String = self.pat[self.pos + 1..self.pos + 1 + rel]
                        .chars()
                        .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                        .collect();
                    self.pos += 1 + rel + 1;
                    u32::from_str_radix(&cleaned, 16).ok()?
                } else if next == b'x' {
                    let mut j = self.pos;
                    while j < self.pos + 2
                        && j < self.bytes.len()
                        && self.bytes[j].is_ascii_hexdigit()
                    {
                        j += 1;
                    }
                    let val = if j > self.pos {
                        u32::from_str_radix(&self.pat[self.pos..j], 16).ok()?
                    } else {
                        0
                    };
                    self.pos = j;
                    val
                } else {
                    return None;
                };
                let ch = char::from_u32(cp)?;
                Some(make_single(ch))
            }
            b'n' => Some(make_single('\n')),
            b'r' => Some(make_single('\r')),
            b't' => Some(make_single('\t')),
            b'f' => Some(make_single('\x0c')),
            b'a' => Some(make_single('\x07')),
            b'e' => Some(make_single('\x1b')),
            other => {
                if other < 0x80 {
                    Some(make_single(other as char))
                } else {
                    self.pos -= 1;
                    let ch = self.pat[self.pos..].chars().next()?;
                    self.pos += ch.len_utf8();
                    Some(make_single(ch))
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_set_bracket_class(&mut self) -> Option<MiniClass> {
        let cur = self.cur_flags();
        let ascii_mode = cur.ascii_a || cur.fold_mode == FoldMode::AsciiAA;
        self.pos += 1; // skip `[`
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t') {
            self.pos += 1;
        }
        let mut neg = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'^' {
            neg = true;
            self.pos += 1;
            while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t') {
                self.pos += 1;
            }
        }
        let mut table = Box::new([false; 256]);
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut atoms: Vec<MiniClassAtom> = Vec::new();
        let mut first = true;
        // Token kinds: Char(escaped, ch) or ClassAtom (cannot be range endpoint!)
        #[derive(Copy, Clone)]
        enum SetClsTok {
            Char(bool, char),
            Atom,
        }
        let mut tokens: Vec<SetClsTok> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if matches!(b, b' ' | b'\t') {
                self.pos += 1;
                continue;
            }
            if b == b']' && !first {
                self.pos += 1;
                let mut ti = 0usize;
                while ti < tokens.len() {
                    if ti + 2 < tokens.len()
                        && matches!(tokens[ti + 1], SetClsTok::Char(false, '-'))
                    {
                        match (tokens[ti], tokens[ti + 2]) {
                            (SetClsTok::Char(_, lo_c), SetClsTok::Char(_, hi_c)) => {
                                let lo = lo_c as u32;
                                let hi = hi_c as u32;
                                if lo > hi {
                                    return None;
                                }
                                if hi < 128 {
                                    for c in lo..=hi {
                                        table[c as usize] = true;
                                    }
                                } else if lo < 128 {
                                    for c in lo..128 {
                                        table[c as usize] = true;
                                    }
                                    ranges.push((128, hi));
                                } else {
                                    ranges.push((lo, hi));
                                }
                                ti += 3;
                                continue;
                            }
                            _ => {
                                // False [] range inside `(?[...])`, e.g. `[a-[:digit:]]`
                                return None;
                            }
                        }
                    }
                    if let SetClsTok::Char(_, ch) = tokens[ti] {
                        let cp = ch as u32;
                        if cp < 128 {
                            table[cp as usize] = true;
                        } else {
                            ranges.push((cp, cp));
                        }
                    }
                    ti += 1;
                }
                if cur.ci {
                    for c in b'a'..=b'z' {
                        let u = c.to_ascii_uppercase();
                        if table[c as usize] || table[u as usize] {
                            table[c as usize] = true;
                            table[u as usize] = true;
                        }
                    }
                }
                return Some(MiniClass {
                    table,
                    ranges,
                    atoms,
                    neg,
                    ci: cur.ci,
                    fold_mode: cur.fold_mode,
                });
            }
            if b == b']' && first {
                first = false;
                self.pos += 1;
                tokens.push(SetClsTok::Char(true, ']'));
                continue;
            }
            first = false;
            if b == b'[' {
                if self.bytes.get(self.pos + 1) == Some(&b':') {
                    if let Some(rel) = self.pat[self.pos + 2..].find(":]") {
                        let inner = &self.pat[self.pos + 2..self.pos + 2 + rel];
                        let (pneg, pname) = if let Some(r) = inner.strip_prefix('^') {
                            (true, r)
                        } else {
                            (false, inner)
                        };
                        if !pname.is_empty() && pname.bytes().all(|c| c.is_ascii_alphabetic()) {
                            let cls = self.build_posix_class(
                                pname,
                                pneg,
                                cur.ci,
                                ascii_mode,
                                cur.fold_mode,
                            )?;
                            atoms.push(MiniClassAtom::Nested(Box::new(cls)));
                            tokens.push(SetClsTok::Atom);
                            self.pos += 2 + rel + 2;
                            continue;
                        }
                    }
                }
                self.pos += 1;
                tokens.push(SetClsTok::Char(false, '['));
                continue;
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return None;
                }
                let next = self.bytes[self.pos];
                self.pos += 1;
                match next {
                    b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                        if ascii_mode {
                            let mut tbl = Box::new([false; 256]);
                            let sneg = matches!(next, b'D' | b'W' | b'S');
                            let base = next.to_ascii_lowercase();
                            for c in 0u8..=127u8 {
                                let m = match base {
                                    b'd' => c.is_ascii_digit(),
                                    b'w' => c.is_ascii_alphanumeric() || c == b'_',
                                    b's' => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                                    _ => false,
                                };
                                tbl[c as usize] = m;
                            }
                            atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                                table: tbl,
                                ranges: Vec::new(),
                                atoms: Vec::new(),
                                neg: sneg,
                                ci: false,
                                fold_mode: cur.fold_mode,
                            })));
                        } else {
                            atoms.push(MiniClassAtom::Shorthand(next));
                        }
                        tokens.push(SetClsTok::Atom);
                    }
                    b'h' | b'H' => {
                        let mut tbl = Box::new([false; 256]);
                        tbl[0x09] = true;
                        tbl[0x20] = true;
                        atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                            table: tbl,
                            ranges: vec![
                                (0xA0, 0xA0),
                                (0x1680, 0x1680),
                                (0x2000, 0x200A),
                                (0x202F, 0x202F),
                                (0x205F, 0x205F),
                                (0x3000, 0x3000),
                            ],
                            atoms: Vec::new(),
                            neg: next == b'H',
                            ci: false,
                            fold_mode: FoldMode::Default,
                        })));
                        tokens.push(SetClsTok::Atom);
                    }
                    b'v' | b'V' => {
                        let mut tbl = Box::new([false; 256]);
                        for &c in &[0x0Au8, 0x0B, 0x0C, 0x0D] {
                            tbl[c as usize] = true;
                        }
                        atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                            table: tbl,
                            ranges: vec![(0x85, 0x85), (0x2028, 0x2029)],
                            atoms: Vec::new(),
                            neg: next == b'V',
                            ci: false,
                            fold_mode: FoldMode::Default,
                        })));
                        tokens.push(SetClsTok::Atom);
                    }
                    b'p' | b'P' => {
                        let prop = if self.bytes.get(self.pos) == Some(&b'{') {
                            let rel = self.pat[self.pos + 1..].find('}')?;
                            let s = &self.pat[self.pos + 1..self.pos + 1 + rel];
                            self.pos += 1 + rel + 1;
                            s
                        } else if self
                            .bytes
                            .get(self.pos)
                            .map(|c| c.is_ascii_alphabetic())
                            .unwrap_or(false)
                        {
                            let s = &self.pat[self.pos..self.pos + 1];
                            self.pos += 1;
                            s
                        } else {
                            return None;
                        };
                        let kind = parse_mini_prop_name(prop)?;
                        atoms.push(MiniClassAtom::UnicodeProp(kind, next == b'P'));
                        tokens.push(SetClsTok::Atom);
                    }
                    b'c' => {
                        let cb = *self.bytes.get(self.pos)?;
                        if cb.is_ascii() {
                            self.pos += 1;
                            tokens.push(SetClsTok::Char(true, (cb.to_ascii_uppercase() ^ 0x40) as char));
                        } else {
                            let ch = self.pat[self.pos..].chars().next()?;
                            self.pos += ch.len_utf8();
                            tokens.push(SetClsTok::Char(true, ch));
                        }
                    }
                    b'0'..=b'7' => {
                        let mut val = (next - b'0') as u32;
                        let mut digits = 1usize;
                        while digits < 3
                            && self.pos < self.bytes.len()
                            && (b'0'..=b'7').contains(&self.bytes[self.pos])
                        {
                            val = val * 8 + (self.bytes[self.pos] - b'0') as u32;
                            self.pos += 1;
                            digits += 1;
                        }
                        tokens.push(SetClsTok::Char(true, char::from_u32(val)?));
                    }
                    b'8' | b'9' => {
                        return None;
                    }
                    b'o' if self.bytes.get(self.pos) == Some(&b'{') => {
                        let rel = self.pat[self.pos + 1..].find('}')?;
                        let raw = &self.pat[self.pos + 1..self.pos + 1 + rel];
                        self.pos += 1 + rel + 1;
                        tokens.push(SetClsTok::Char(true, parse_octal_str(raw)?));
                    }
                    b'N' => {
                        if self.bytes.get(self.pos) == Some(&b'{') {
                            let rel = self.pat[self.pos + 1..].find('}')?;
                            let raw = &self.pat[self.pos + 1..self.pos + 1 + rel];
                            self.pos += 1 + rel + 1;
                            tokens.push(SetClsTok::Char(true, parse_n_uplus_str(raw)?));
                        } else {
                            return None;
                        }
                    }
                    b'x' | b'u' => {
                        let cp = if self.bytes.get(self.pos) == Some(&b'{') {
                            let rel = self.pat[self.pos + 1..].find('}')?;
                            let cleaned: String = self.pat[self.pos + 1..self.pos + 1 + rel]
                                .chars()
                                .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                                .collect();
                            self.pos += 1 + rel + 1;
                            u32::from_str_radix(&cleaned, 16).ok()?
                        } else if next == b'x' {
                            let mut j = self.pos;
                            while j < self.pos + 2
                                && j < self.bytes.len()
                                && self.bytes[j].is_ascii_hexdigit()
                            {
                                j += 1;
                            }
                            let val = if j > self.pos {
                                u32::from_str_radix(&self.pat[self.pos..j], 16).ok()?
                            } else {
                                0
                            };
                            self.pos = j;
                            val
                        } else {
                            return None;
                        };
                        tokens.push(SetClsTok::Char(true, char::from_u32(cp)?));
                    }
                    b'n' => tokens.push(SetClsTok::Char(true, '\n')),
                    b'r' => tokens.push(SetClsTok::Char(true, '\r')),
                    b't' => tokens.push(SetClsTok::Char(true, '\t')),
                    b'f' => tokens.push(SetClsTok::Char(true, '\x0c')),
                    b'a' => tokens.push(SetClsTok::Char(true, '\x07')),
                    b'e' => tokens.push(SetClsTok::Char(true, '\x1b')),
                    other => {
                        if other < 0x80 {
                            tokens.push(SetClsTok::Char(true, other as char));
                        } else {
                            self.pos -= 1;
                            let ch = self.pat[self.pos..].chars().next()?;
                            self.pos += ch.len_utf8();
                            tokens.push(SetClsTok::Char(true, ch));
                        }
                    }
                }
            } else {
                let ch = self.pat[self.pos..].chars().next()?;
                self.pos += ch.len_utf8();
                tokens.push(SetClsTok::Char(false, ch));
            }
        }
        None
    }

    fn parse_class(&mut self) -> Option<MiniClass> {
        let cur = self.cur_flags();
        let (cur_i, cur_fm) = (cur.ci, cur.fold_mode);
        self.pos += 1; // skip `[`
        let mut neg = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'^' {
            neg = true;
            self.pos += 1;
        }
        let mut table = Box::new([false; 256]);
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut atoms: Vec<MiniClassAtom> = Vec::new();
        let mut first = true;
        enum ClsTok {
            Ch(bool, char),
            Ext(u64),
        }
        let mut tokens: Vec<ClsTok> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b']' && !first {
                self.pos += 1;
                let mut ti = 0usize;
                while ti < tokens.len() {
                    if ti + 2 < tokens.len() && matches!(tokens[ti + 1], ClsTok::Ch(false, '-')) {
                        let lo: u64 = match tokens[ti] {
                            ClsTok::Ch(_, c) => c as u64,
                            ClsTok::Ext(cp) => cp,
                        };
                        let hi: u64 = match tokens[ti + 2] {
                            ClsTok::Ch(_, c) => c as u64,
                            ClsTok::Ext(cp) => cp,
                        };
                        if lo > hi {
                            return None;
                        }
                        if hi > 0x10_FFFF || lo > 0x10_FFFF {
                            if lo < 128 {
                                let ascii_hi = hi.min(127) as u32;
                                for c in lo as u32..=ascii_hi {
                                    table[c as usize] = true;
                                }
                                atoms.push(MiniClassAtom::ExtRange(128, hi));
                            } else {
                                atoms.push(MiniClassAtom::ExtRange(lo, hi));
                            }
                        } else {
                            let lo32 = lo as u32;
                            let hi32 = hi as u32;
                            if hi32 < 128 {
                                for c in lo32..=hi32 {
                                    table[c as usize] = true;
                                }
                            } else if lo32 < 128 {
                                for c in lo32..128 {
                                    table[c as usize] = true;
                                }
                                ranges.push((128, hi32));
                            } else {
                                ranges.push((lo32, hi32));
                            }
                        }
                        ti += 3;
                    } else {
                        match tokens[ti] {
                            ClsTok::Ext(cp) => atoms.push(MiniClassAtom::ExtRange(cp, cp)),
                            ClsTok::Ch(_, c) => {
                                let cp = c as u32;
                                if cp < 128 {
                                    table[cp as usize] = true;
                                } else {
                                    ranges.push((cp, cp));
                                }
                            }
                        }
                        ti += 1;
                    }
                }
                if cur_i {
                    for c in b'a'..=b'z' {
                        let u = c.to_ascii_uppercase();
                        if table[c as usize] || table[u as usize] {
                            table[c as usize] = true;
                            table[u as usize] = true;
                        }
                    }
                }
                return Some(MiniClass {
                    table,
                    ranges,
                    atoms,
                    neg,
                    ci: cur_i,
                    fold_mode: cur_fm,
                });
            }
            first = false;
            // Nested bracket class (e.g. `[^\x09...]` or `[:posix:]`) emitted by normalizer
            if b == b'[' {
                if self.bytes.get(self.pos + 1) == Some(&b':') {
                    if let Some(rel) = self.pat[self.pos + 2..].find(":]") {
                        let inner = &self.pat[self.pos + 2..self.pos + 2 + rel];
                        let (pneg, pname) = if let Some(r) = inner.strip_prefix('^') {
                            (true, r)
                        } else {
                            (false, inner)
                        };
                        if is_valid_posix_name(pname) {
                            if cur.perl_d && pname != "ascii"
                                || (!cur.ascii_a && !cur.perl_l && matches!(pname, "cntrl" | "punct"))
                            {
                                let pos_cls = self.build_posix_class(
                                    pname,
                                    false,
                                    cur_i,
                                    false,
                                    cur_fm,
                                )?;
                                atoms.push(MiniClassAtom::DefaultGuard(Box::new(pos_cls), pneg));
                            } else if cur.perl_l && pname != "ascii" && self.locale_is_utf8 {
                                let pos_cls = self.build_posix_class(
                                    pname,
                                    pneg,
                                    cur_i,
                                    false,
                                    cur_fm,
                                )?;
                                atoms.push(MiniClassAtom::Nested(Box::new(pos_cls)));
                            } else {
                                let mut sub_tbl = Box::new([false; 256]);
                                for c in 0u8..=127u8 {
                                    let ch = c as char;
                                    let m = match pname {
                                        "alnum" => ch.is_ascii_alphanumeric(),
                                        "alpha" => ch.is_ascii_alphabetic(),
                                        "ascii" => true,
                                        "blank" => c == b' ' || c == b'\t',
                                        "cntrl" => ch.is_ascii_control(),
                                        "digit" => ch.is_ascii_digit(),
                                        "graph" => ch.is_ascii_graphic(),
                                        "lower" => ch.is_ascii_lowercase(),
                                        "print" => (0x20..=0x7E).contains(&c),
                                        "punct" => ch.is_ascii_punctuation(),
                                        "space" => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                                        "upper" => ch.is_ascii_uppercase(),
                                        "word" => ch.is_ascii_alphanumeric() || c == b'_',
                                        "xdigit" => ch.is_ascii_hexdigit(),
                                        _ => false,
                                    };
                                    sub_tbl[c as usize] = m;
                                }
                                if cur_i && pname != "ascii" {
                                    for c in b'a'..=b'z' {
                                        let u = c.to_ascii_uppercase();
                                        if sub_tbl[c as usize] || sub_tbl[u as usize] {
                                            sub_tbl[c as usize] = true;
                                            sub_tbl[u as usize] = true;
                                        }
                                    }
                                }
                                atoms.push(MiniClassAtom::Nested(Box::new(MiniClass {
                                    table: sub_tbl,
                                    ranges: Vec::new(),
                                    atoms: Vec::new(),
                                    neg: pneg,
                                    ci: cur_i && pname != "ascii",
                                    fold_mode: if pname == "ascii" { FoldMode::AsciiAA } else { cur_fm },
                                })));
                            }
                            self.pos += 2 + rel + 2;
                            continue;
                        }
                    }
                }
                let nested = self.parse_class()?;
                atoms.push(MiniClassAtom::Nested(Box::new(nested)));
                continue;
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return None;
                }
                let next = self.bytes[self.pos];
                self.pos += 1;
                match next {
                    b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                        if cur.perl_d {
                            atoms.push(MiniClassAtom::ShorthandDefault(next));
                        } else if cur.perl_l {
                            atoms.push(MiniClassAtom::ShorthandLocale(next));
                        } else {
                            atoms.push(MiniClassAtom::Shorthand(next));
                        }
                    }
                    b'p' | b'P' if self.bytes.get(self.pos) == Some(&b'{') => {
                        let rel = self.pat[self.pos + 1..].find('}')?;
                        let prop = &self.pat[self.pos + 1..self.pos + 1 + rel];
                        self.pos += 1 + rel + 1;
                        let kind = parse_mini_prop_name(prop)?;
                        atoms.push(MiniClassAtom::UnicodeProp(kind, next == b'P'));
                    }
                    b'x' | b'u' => {
                        let cp: u64 = if self.bytes.get(self.pos) == Some(&b'{') {
                            let rel = self.pat[self.pos + 1..].find('}')?;
                            let hex = &self.pat[self.pos + 1..self.pos + 1 + rel];
                            self.pos += 1 + rel + 1;
                            u64::from_str_radix(hex, 16).ok()?
                        } else if next == b'x' && self.pos + 2 <= self.bytes.len() {
                            let hex = &self.pat[self.pos..self.pos + 2];
                            self.pos += 2;
                            u64::from_str_radix(hex, 16).ok()?
                        } else {
                            return None;
                        };
                        if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                            tokens.push(ClsTok::Ext(cp));
                        } else {
                            let ch = char::from_u32(cp as u32)?;
                            tokens.push(ClsTok::Ch(true, ch));
                        }
                    }
                    b'n' => tokens.push(ClsTok::Ch(true, '\n')),
                    b'r' => tokens.push(ClsTok::Ch(true, '\r')),
                    b't' => tokens.push(ClsTok::Ch(true, '\t')),
                    b'f' => tokens.push(ClsTok::Ch(true, '\x0c')),
                    b'a' => tokens.push(ClsTok::Ch(true, '\x07')),
                    b'e' => tokens.push(ClsTok::Ch(true, '\x1b')),
                    other => {
                        if other < 0x80 {
                            tokens.push(ClsTok::Ch(true, other as char));
                        } else {
                            self.pos -= 1;
                            let ch = self.pat[self.pos..].chars().next()?;
                            self.pos += ch.len_utf8();
                            tokens.push(ClsTok::Ch(true, ch));
                        }
                    }
                }
            } else {
                let ch = self.pat[self.pos..].chars().next()?;
                self.pos += ch.len_utf8();
                tokens.push(ClsTok::Ch(false, ch));
            }
        }
        None
    }

    fn parse_escape(&mut self) -> Option<Vec<MiniInst>> {
        let cur = self.cur_flags();
        let (cur_i, cur_fm) = (cur.ci, cur.fold_mode);
        self.pos += 1;
        if self.pos >= self.bytes.len() {
            return None;
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        match b {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                if cur.perl_d {
                    Some(vec![MiniInst::ShorthandDefault(b)])
                } else if cur.perl_l {
                    Some(vec![MiniInst::ShorthandLocale(b)])
                } else {
                    Some(vec![MiniInst::Shorthand(b)])
                }
            }
            b'b' | b'B' => {
                let negated = b == b'B';
                if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let inner = self.pat[self.pos + 1..self.pos + 1 + rel].trim();
                    self.pos += 1 + rel + 1;
                    let kind = match inner {
                        "gcb" | "g" => BoundaryKind::Grapheme,
                        "lb" => BoundaryKind::Line,
                        "sb" => BoundaryKind::Sentence,
                        "wb" => BoundaryKind::UnicodeWord,
                        _ => return None,
                    };
                    Some(vec![MiniInst::Boundary { kind, negated }])
                } else {
                    Some(vec![MiniInst::Boundary {
                        kind: if cur.ascii_a {
                            BoundaryKind::WordAscii
                        } else if cur.perl_l {
                            BoundaryKind::WordLocale
                        } else if cur.perl_d {
                            BoundaryKind::WordDefault
                        } else {
                            BoundaryKind::Word
                        },
                        negated,
                    }])
                }
            }
            b'A' => Some(vec![MiniInst::AnchorAbsStart]),
            b'G' => Some(vec![MiniInst::AnchorG]),
            b'z' => Some(vec![MiniInst::AnchorAbsEnd]),
            b'K' => Some(vec![MiniInst::SetMatchStart]),
            b'n' => Some(vec![MiniInst::Byte(b'\n')]),
            b'r' => Some(vec![MiniInst::Byte(b'\r')]),
            b't' => Some(vec![MiniInst::Byte(b'\t')]),
            b'f' => Some(vec![MiniInst::Byte(b'\x0c')]),
            b'a' => Some(vec![MiniInst::Byte(b'\x07')]),
            b'e' => Some(vec![MiniInst::Byte(b'\x1b')]),
            b'1'..=b'9' => {
                let mut g = (b - b'0') as usize;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    g = g.saturating_mul(10).saturating_add((self.bytes[self.pos] - b'0') as usize);
                    self.pos += 1;
                }
                Some(vec![MiniInst::Backref {
                    group: g,
                    ci: cur_i,
                    fold_mode: cur_fm,
                }])
            }
            b'k' if self.bytes.get(self.pos) == Some(&b'<') => {
                let rel = self.pat[self.pos + 1..].find('>')?;
                let name = &self.pat[self.pos + 1..self.pos + 1 + rel];
                self.pos += 1 + rel + 1;
                let &g = self
                    .name_to_group
                    .get(name)
                    .or_else(|| self.fwd_name_to_group.get(name))?;
                Some(vec![MiniInst::Backref {
                    group: g,
                    ci: cur_i,
                    fold_mode: cur_fm,
                }])
            }
            b'p' | b'P' => {
                if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let prop = &self.pat[self.pos + 1..self.pos + 1 + rel];
                    self.pos += 1 + rel + 1;
                    let kind = parse_mini_prop_name(prop)?;
                    Some(vec![MiniInst::UnicodeProp(kind, b == b'P', cur_i)])
                } else {
                    None
                }
            }
            b'x' | b'u' => {
                let cp: u64 = if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let hex = &self.pat[self.pos + 1..self.pos + 1 + rel];
                    self.pos += 1 + rel + 1;
                    u64::from_str_radix(hex, 16).ok()?
                } else if b == b'x' && self.pos + 2 <= self.bytes.len() {
                    let hex = &self.pat[self.pos..self.pos + 2];
                    self.pos += 2;
                    u64::from_str_radix(hex, 16).ok()?
                } else {
                    return None;
                };
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    return Some(vec![MiniInst::Class(Box::new(MiniClass {
                        table: Box::new([false; 256]),
                        ranges: Vec::new(),
                        atoms: vec![MiniClassAtom::ExtRange(cp, cp)],
                        neg: false,
                        ci: false,
                        fold_mode: cur_fm,
                    }))]);
                }
                let ch = char::from_u32(cp as u32)?;
                if ch.is_ascii() {
                    if cur_i {
                        Some(vec![MiniInst::ByteCI {
                            b: ch as u8,
                            fold_mode: cur_fm,
                        }])
                    } else {
                        Some(vec![MiniInst::Byte(ch as u8)])
                    }
                } else if cur_i {
                    Some(vec![MiniInst::CharCI {
                        ch,
                        fold_mode: cur_fm,
                    }])
                } else {
                    Some(vec![MiniInst::Char(ch)])
                }
            }
            b'g' | b'U' | b'l' | b'L' | b'N' | b'c' | b'0' | b'h' | b'H' | b'v' | b'V'
            | b'R' | b'X' | b'Z' => None,
            other => {
                if other < 0x80 {
                    if cur_i {
                        Some(vec![MiniInst::ByteCI {
                            b: other,
                            fold_mode: cur_fm,
                        }])
                    } else {
                        Some(vec![MiniInst::Byte(other)])
                    }
                } else {
                    self.pos -= 1;
                    let ch = self.pat[self.pos..].chars().next()?;
                    self.pos += ch.len_utf8();
                    if cur_i {
                        Some(vec![MiniInst::CharCI {
                            ch,
                            fold_mode: cur_fm,
                        }])
                    } else {
                        Some(vec![MiniInst::Char(ch)])
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_conditional(&mut self) -> Option<Vec<MiniInst>> {
        let cur = self.cur_flags();
        // `self.pos` points right after `(?(`
        if self.pos >= self.bytes.len() {
            return None;
        }
        // Code-eval condition: `(?(\x01RECOND:<idx>\x01)yes|no)`
        if self.allow_sentinels && self.bytes[self.pos] == 0x01 {
            if let Some(("RECOND", idx, end)) = parse_code_sentinel_at(self.pat, self.pos) {
                self.pos = end;
                if self.bytes.get(self.pos) != Some(&b')') {
                    return None;
                }
                self.pos += 1;
                self.flag_stack.push(cur);
                let mut yes_branch = self.parse_seq()?;
                let mut no_branch = if self.bytes.get(self.pos) == Some(&b'|') {
                    self.pos += 1;
                    Some(self.parse_seq()?)
                } else {
                    None
                };
                self.flag_stack.pop();
                if self.bytes.get(self.pos) != Some(&b')') {
                    return None;
                }
                self.pos += 1;
                let has_no = no_branch.is_some();
                let no_pc = 1 + yes_branch.len() + if has_no { 1 } else { 0 };
                shift_mini_pcs(&mut yes_branch, 1);
                let mut out = Vec::new();
                out.push(MiniInst::CondCode { idx, no_pc });
                out.extend(yes_branch);
                if let Some(ref mut nb) = no_branch {
                    let after = no_pc + nb.len();
                    out.push(MiniInst::Jump(after));
                    shift_mini_pcs(nb, no_pc);
                    out.extend(nb.drain(..));
                }
                return Some(out);
            }
        }
        // Raw code-eval condition: `(?(?{...})yes|no)` or `(?(??{...})yes|no)`
        if self.bytes[self.pos] == b'?'
            && (self.bytes.get(self.pos + 1) == Some(&b'{')
                || (self.bytes.get(self.pos + 1) == Some(&b'?')
                    && self.bytes.get(self.pos + 2) == Some(&b'{')))
        {
            let is_postponed = self.bytes.get(self.pos + 1) == Some(&b'?');
            let open_brace = if is_postponed {
                self.pos + 2
            } else {
                self.pos + 1
            };
            let close_brace = scan_mini_code_brace(self.pat, open_brace)?;
            let raw_code = self.pat[open_brace + 1..close_brace].to_owned();
            let idx = u32::try_from(self.raw_code_blocks.len()).ok()?;
            self.raw_code_blocks.push((raw_code, is_postponed, true));
            self.pos = close_brace + 2; // past `})`
            self.flag_stack.push(cur);
            let mut yes_branch = self.parse_seq()?;
            let mut no_branch = if self.bytes.get(self.pos) == Some(&b'|') {
                self.pos += 1;
                Some(self.parse_seq()?)
            } else {
                None
            };
            self.flag_stack.pop();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;
            let has_no = no_branch.is_some();
            let no_pc = 1 + yes_branch.len() + if has_no { 1 } else { 0 };
            shift_mini_pcs(&mut yes_branch, 1);
            let mut out = Vec::new();
            out.push(MiniInst::CondCode { idx, no_pc });
            out.extend(yes_branch);
            if let Some(ref mut nb) = no_branch {
                let after = no_pc + nb.len();
                out.push(MiniInst::Jump(after));
                shift_mini_pcs(nb, no_pc);
                out.extend(nb.drain(..));
            }
            return Some(out);
        }
        // Assertion condition: `(?(?=...)...)`, `(?(?!...)...)`, `(?(?<=...)...)`, `(?(?<!...)...)`
        if self.bytes[self.pos] == b'?' {
            self.pos += 1;
            let (is_lb, neg) = match self.bytes.get(self.pos).copied() {
                Some(b'=') => {
                    self.pos += 1;
                    (false, false)
                }
                Some(b'!') => {
                    self.pos += 1;
                    (false, true)
                }
                Some(b'<') => {
                    self.pos += 1;
                    match self.bytes.get(self.pos).copied() {
                        Some(b'=') => {
                            self.pos += 1;
                            (true, false)
                        }
                        Some(b'!') => {
                            self.pos += 1;
                            (true, true)
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            };
            self.flag_stack.push(cur);
            let mut cond_body = self.parse_alt()?;
            self.flag_stack.pop();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;
            let (lb_min, lb_max) = if is_lb {
                measure_mini_len(&cond_body, 0, cond_body.len())
            } else {
                (0, Some(0))
            };
            self.flag_stack.push(cur);
            let mut yes_branch = self.parse_seq()?;
            let mut no_branch = if self.bytes.get(self.pos) == Some(&b'|') {
                self.pos += 1;
                Some(self.parse_seq()?)
            } else {
                None
            };
            self.flag_stack.pop();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;

            let cond_end_pc = 1 + cond_body.len();
            shift_mini_pcs(&mut cond_body, 1);
            let yes_start = cond_end_pc + 1;
            shift_mini_pcs(&mut yes_branch, yes_start);
            let has_no = no_branch.is_some();
            let no_pc = yes_start + yes_branch.len() + if has_no { 1 } else { 0 };
            let mut out = Vec::new();
            out.push(MiniInst::CondAssert(Box::new(CondAssertInst {
                cond_end_pc,
                neg,
                is_lookbehind: is_lb,
                lb_min,
                lb_max,
                no_pc,
            })));
            out.extend(cond_body);
            out.push(MiniInst::Match);
            out.extend(yes_branch);
            if let Some(ref mut nb) = no_branch {
                let after = no_pc + nb.len();
                out.push(MiniInst::Jump(after));
                shift_mini_pcs(nb, no_pc);
                out.extend(nb.drain(..));
            }
            return Some(out);
        }

        // Non-assertion condition: `(DEFINE)`, `(R)`, `(R1)`, `(1)`, `(-1)`, `(<name>)`, `('name')`
        let rel = self.pat[self.pos..].find(')')?;
        let cond_str = self.pat[self.pos..self.pos + rel].trim().to_owned();
        self.pos += rel + 1;

        self.flag_stack.push(cur);
        let mut yes_branch = self.parse_seq()?;
        let mut no_branch = if self.bytes.get(self.pos) == Some(&b'|') {
            self.pos += 1;
            Some(self.parse_seq()?)
        } else {
            None
        };
        self.flag_stack.pop();
        if self.bytes.get(self.pos) != Some(&b')') {
            return None;
        }
        self.pos += 1;

        if cond_str == "DEFINE" {
            // Skip over DEFINE body inline while keeping all GroupEntry definitions callable!
            let mut body = yes_branch;
            shift_mini_pcs(&mut body, 1);
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(MiniInst::Jump(1 + body.len()));
            out.extend(body);
            return Some(out);
        }

        let has_no = no_branch.is_some();
        let no_pc = 1 + yes_branch.len() + if has_no { 1 } else { 0 };
        let head = if cond_str == "R" {
            MiniInst::CondRec {
                target_group: None,
                no_pc,
            }
        } else if let Some(rest) = cond_str.strip_prefix('R') {
            if let Ok(g) = rest.parse::<usize>() {
                MiniInst::CondRec {
                    target_group: Some(g),
                    no_pc,
                }
            } else if let Some(name) = rest.strip_prefix('&') {
                let g = self.name_to_group.get(name).copied().unwrap_or(usize::MAX);
                MiniInst::CondRec {
                    target_group: Some(g),
                    no_pc,
                }
            } else {
                return None;
            }
        } else if let Ok(g) = cond_str.parse::<usize>() {
            MiniInst::CondCap { group: g, no_pc }
        } else if let Some(neg_s) = cond_str.strip_prefix('-') {
            let n = neg_s.parse::<usize>().ok()?;
            let g = if n >= 1 && n <= self.num_caps {
                self.num_caps + 1 - n
            } else {
                usize::MAX
            };
            MiniInst::CondCap { group: g, no_pc }
        } else if (cond_str.starts_with('<') && cond_str.ends_with('>'))
            || (cond_str.starts_with('\'') && cond_str.ends_with('\''))
        {
            let name = &cond_str[1..cond_str.len() - 1];
            let g = self.name_to_group.get(name).copied().unwrap_or(usize::MAX);
            MiniInst::CondCap { group: g, no_pc }
        } else {
            return None;
        };

        shift_mini_pcs(&mut yes_branch, 1);
        let mut out = Vec::new();
        out.push(head);
        out.extend(yes_branch);
        if let Some(ref mut nb) = no_branch {
            let after = no_pc + nb.len();
            out.push(MiniInst::Jump(after));
            shift_mini_pcs(nb, no_pc);
            out.extend(nb.drain(..));
        }
        Some(out)
    }

    fn parse_group(&mut self) -> Option<Vec<MiniInst>> {
        self.pos += 1; // skip `(`
        let cur = self.cur_flags();
        // Backtracking control verbs `(*FAIL)`, `(*F)`, `(*ACCEPT)`, `(*PRUNE)`, `(*COMMIT)`, `(*THEN)`, `(*SKIP)`, `(*MARK:...)`, `(*:...)`
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'*' {
            let rel = self.pat[self.pos + 1..].find(')')?;
            let raw_verb = &self.pat[self.pos + 1..self.pos + 1 + rel];
            self.pos += 1 + rel + 1;
            let (verb, arg) = match raw_verb.find(':') {
                Some(ci) => (&raw_verb[..ci], Some(&raw_verb[ci + 1..])),
                None => (raw_verb, None),
            };
            let mut out = Vec::new();
            match verb {
                "MARK" => {
                    let name = arg?;
                    let id = self.intern_mark(name);
                    out.push(MiniInst::VerbMark(id));
                }
                "" => {
                    let name = arg?;
                    let id = self.intern_mark(name);
                    out.push(MiniInst::VerbMark(id));
                }
                "FAIL" | "F" => {
                    if let Some(name) = arg {
                        let id = self.intern_mark(name);
                        out.push(MiniInst::VerbMark(id));
                    }
                    out.push(MiniInst::VerbFail);
                }
                "ACCEPT" => {
                    if let Some(name) = arg {
                        let id = self.intern_mark(name);
                        out.push(MiniInst::VerbMark(id));
                    }
                    out.push(MiniInst::VerbAccept);
                }
                "PRUNE" => {
                    if let Some(name) = arg {
                        let id = self.intern_mark(name);
                        out.push(MiniInst::VerbMark(id));
                    }
                    out.push(MiniInst::VerbPrune);
                }
                "COMMIT" => {
                    if let Some(name) = arg {
                        let id = self.intern_mark(name);
                        out.push(MiniInst::VerbMark(id));
                    }
                    out.push(MiniInst::VerbCommit);
                }
                "THEN" => {
                    if let Some(name) = arg {
                        let id = self.intern_mark(name);
                        out.push(MiniInst::VerbMark(id));
                    }
                    out.push(MiniInst::VerbThen);
                }
                "SKIP" => {
                    let target = arg.map(|name| self.intern_mark(name));
                    out.push(MiniInst::VerbSkip(target));
                }
                _ => return None,
            }
            return Some(out);
        }

        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'?' {
            self.pos += 1;
            if self.pos >= self.bytes.len() {
                return None;
            }
            match self.bytes[self.pos] {
                b'{' => {
                    let close_brace = scan_mini_code_brace(self.pat, self.pos)?;
                    let raw_code = self.pat[self.pos + 1..close_brace].to_owned();
                    let idx = u32::try_from(self.raw_code_blocks.len()).ok()?;
                    self.raw_code_blocks.push((raw_code, false, false));
                    self.pos = close_brace + 2; // past `})`
                    return Some(vec![MiniInst::CodeEval {
                        idx,
                        is_postponed: false,
                    }]);
                }
                b'?' if self.bytes.get(self.pos + 1) == Some(&b'{') => {
                    let close_brace = scan_mini_code_brace(self.pat, self.pos + 1)?;
                    let raw_code = self.pat[self.pos + 2..close_brace].to_owned();
                    let idx = u32::try_from(self.raw_code_blocks.len()).ok()?;
                    self.raw_code_blocks.push((raw_code, true, false));
                    self.pos = close_brace + 2; // past `})`
                    return Some(vec![MiniInst::CodeEval {
                        idx,
                        is_postponed: true,
                    }]);
                }
                b'@' if self.pat[self.pos..].starts_with("@DU)") => {
                    self.pos += 4;
                    return Some(vec![MiniInst::AssertDefaultUtf8]);
                }
                b'[' => {
                    self.pos += 1;
                    let expr = self.parse_regex_set()?;
                    return Some(vec![MiniInst::SetExpr(Box::new(expr))]);
                }
                b'|' => {
                    // Branch reset group `(?|...|...)`
                    self.pos += 1;
                    self.has_branch_reset = true;
                    let base_caps = self.num_caps;
                    let mut max_caps = base_caps;
                    let mut branches = Vec::new();
                    self.flag_stack.push(cur);
                    branches.push(self.parse_seq()?);
                    loop {
                        self.skip_x_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'|' {
                            max_caps = max_caps.max(self.num_caps);
                            self.num_caps = base_caps;
                            self.pos += 1;
                            branches.push(self.parse_seq()?);
                        } else {
                            break;
                        }
                    }
                    self.flag_stack.pop();
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    self.pos += 1;
                    self.num_caps = max_caps.max(self.num_caps);
                    if branches.len() == 1 {
                        return branches.pop();
                    }
                    let mut out = branches.pop()?;
                    while let Some(mut left) = branches.pop() {
                        let left_len = left.len();
                        let right_len = out.len();
                        shift_mini_pcs(&mut left, 1);
                        shift_mini_pcs(&mut out, 1 + left_len + 1);
                        let mut combined = Vec::with_capacity(1 + left_len + 1 + right_len);
                        combined.push(MiniInst::AltSplit(1, 1 + left_len + 1));
                        combined.extend(left);
                        combined.push(MiniInst::Jump(1 + left_len + 1 + right_len));
                        combined.extend(out);
                        out = combined;
                    }
                    return Some(out);
                }
                b'(' => {
                    self.pos += 1;
                    return self.parse_conditional();
                }
                b'R' if self.bytes.get(self.pos + 1) == Some(&b')') => {
                    self.pos += 2;
                    return Some(vec![MiniInst::SubCall {
                        group: 0,
                        target_pc: 0,
                    }]);
                }
                b'&' => {
                    let rel = self.pat[self.pos + 1..].find(')')?;
                    let name = self.pat[self.pos + 1..self.pos + 1 + rel].to_owned();
                    self.pos += 1 + rel + 1;
                    return Some(vec![MiniInst::SubCallNamed(Box::new((name, 0)))]);
                }
                b'0'..=b'9' => {
                    let start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    let g = self.pat[start..self.pos].parse::<usize>().ok()?;
                    self.pos += 1;
                    return Some(vec![MiniInst::SubCall {
                        group: g,
                        target_pc: 0,
                    }]);
                }
                b'+' | b'-'
                    if self
                        .bytes
                        .get(self.pos + 1)
                        .map(|b| b.is_ascii_digit())
                        .unwrap_or(false) =>
                {
                    let is_neg = self.bytes[self.pos] == b'-';
                    self.pos += 1;
                    let start = self.pos;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    let n = self.pat[start..self.pos].parse::<usize>().ok()?;
                    self.pos += 1;
                    let g = if is_neg {
                        if n == 0 || n > self.num_caps {
                            return None;
                        }
                        self.num_caps + 1 - n
                    } else {
                        if n == 0 {
                            return None;
                        }
                        self.num_caps.checked_add(n)?
                    };
                    return Some(vec![MiniInst::SubCall {
                        group: g,
                        target_pc: 0,
                    }]);
                }
                b':' => {
                    self.pos += 1;
                    self.flag_stack.push(cur);
                    let body = self.parse_alt()?;
                    self.flag_stack.pop();
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    self.pos += 1;
                    Some(body)
                }
                b'=' | b'!' => {
                    let neg = self.bytes[self.pos] == b'!';
                    self.pos += 1;
                    self.flag_stack.push(cur);
                    let mut body = self.parse_alt()?;
                    self.flag_stack.pop();
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    self.pos += 1;
                    let end_pc = 1 + body.len();
                    shift_mini_pcs(&mut body, 1);
                    let mut out = Vec::with_capacity(body.len() + 2);
                    out.push(MiniInst::Lookahead { neg, end_pc });
                    out.extend(body);
                    out.push(MiniInst::Match);
                    Some(out)
                }
                b'>' => {
                    self.pos += 1;
                    self.flag_stack.push(cur);
                    let mut body = self.parse_alt()?;
                    self.flag_stack.pop();
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    self.pos += 1;
                    let end_pc = 1 + body.len();
                    shift_mini_pcs(&mut body, 1);
                    let mut out = Vec::with_capacity(body.len() + 2);
                    out.push(MiniInst::Atomic { end_pc });
                    out.extend(body);
                    out.push(MiniInst::Match);
                    Some(out)
                }
                b'<' => {
                    self.pos += 1;
                    if self.pos < self.bytes.len()
                        && (self.bytes[self.pos] == b'=' || self.bytes[self.pos] == b'!')
                    {
                        let neg = self.bytes[self.pos] == b'!';
                        self.pos += 1;
                        self.flag_stack.push(cur);
                        let mut body = self.parse_alt()?;
                        self.flag_stack.pop();
                        if self.bytes.get(self.pos) != Some(&b')') {
                            return None;
                        }
                        self.pos += 1;
                        let (min_len, max_len) = measure_mini_len(&body, 0, body.len());
                        match measure_mini_max_chars(&body, 0, body.len()) {
                            None => return None,
                            Some((mc, has_sub)) if !has_sub && mc > 255 => return None,
                            _ => {}
                        }
                        let end_pc = 1 + body.len();
                        shift_mini_pcs(&mut body, 1);
                        let mut out = Vec::with_capacity(body.len() + 2);
                        out.push(MiniInst::Lookbehind(Box::new(LookbehindInst {
                            neg,
                            min_len,
                            max_len,
                            end_pc,
                        })));
                        out.extend(body);
                        out.push(MiniInst::Match);
                        return Some(out);
                    }
                    let rel = self.pat[self.pos..].find('>')?;
                    let name = self.pat[self.pos..self.pos + rel].to_owned();
                    if !is_valid_group_name(&name) {
                        return None;
                    }
                    self.pos += rel + 1;
                    self.num_caps += 1;
                    let g = self.num_caps;
                    self.name_to_group.entry(name.clone()).or_insert(g);
                    let perl_name = strip_pdup_prefix(&name);
                    if !self.named_groups.iter().any(|(n, cg)| n == perl_name && *cg == g) {
                        self.named_groups.push((perl_name.to_owned(), g));
                    }
                    self.flag_stack.push(cur);
                    let mut body = self.parse_alt()?;
                    self.flag_stack.pop();
                    if self.bytes.get(self.pos) != Some(&b')') {
                        return None;
                    }
                    self.pos += 1;
                    shift_mini_pcs(&mut body, 2);
                    let mut out = Vec::with_capacity(body.len() + 4);
                    out.push(MiniInst::SaveStart(g));
                    out.push(MiniInst::GroupEntry(g));
                    out.extend(body);
                    out.push(MiniInst::SubEnd(g));
                    out.push(MiniInst::SaveEnd(g));
                    return Some(out);
                }
                _ => {
                    let mut new_f = cur;
                    let mut in_off = false;
                    let mut a_cnt = 0u8;
                    if self.bytes.get(self.pos) == Some(&b'^') {
                        self.pos += 1;
                        new_f = MiniFlagFrame {
                            ci: false,
                            m: false,
                            s: false,
                            x: false,
                            ascii_a: false,
                            perl_d: false,
                            perl_l: false,
                            fold_mode: FoldMode::Default,
                        };
                    }
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'-' && !in_off {
                            in_off = true;
                            self.pos += 1;
                        } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'u' | b'd' | b'l' | b'p' | b'n')
                        {
                            let val = !in_off;
                            match c {
                                b'i' => new_f.ci = val,
                                b'm' => new_f.m = val,
                                b's' => new_f.s = val,
                                b'x' => new_f.x = val,
                                b'a' if !in_off => {
                                    a_cnt = a_cnt.saturating_add(1);
                                    new_f.ascii_a = true;
                                    new_f.perl_d = false;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = if a_cnt >= 2 {
                                        FoldMode::AsciiAA
                                    } else {
                                        FoldMode::Default
                                    };
                                }
                                b'u' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = false;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = FoldMode::Default;
                                }
                                b'd' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = true;
                                    new_f.perl_l = false;
                                    new_f.fold_mode = FoldMode::PerlDefault;
                                }
                                b'l' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.perl_d = false;
                                    new_f.perl_l = true;
                                    new_f.fold_mode = if self.locale_is_utf8 {
                                        FoldMode::Default
                                    } else {
                                        FoldMode::Locale
                                    };
                                }
                                _ => {}
                            }
                            self.pos += 1;
                        } else if c == b':' {
                            self.pos += 1;
                            self.flag_stack.push(new_f);
                            let body = self.parse_alt()?;
                            self.flag_stack.pop();
                            if self.bytes.get(self.pos) != Some(&b')') {
                                return None;
                            }
                            self.pos += 1;
                            return Some(body);
                        } else if c == b')' {
                            self.pos += 1;
                            if let Some(top) = self.flag_stack.last_mut() {
                                *top = new_f;
                            }
                            return Some(Vec::new());
                        } else {
                            return None;
                        }
                    }
                    None
                }
            }
        } else {
            self.num_caps += 1;
            let g = self.num_caps;
            self.flag_stack.push(cur);
            let mut body = self.parse_alt()?;
            self.flag_stack.pop();
            if self.bytes.get(self.pos) != Some(&b')') {
                return None;
            }
            self.pos += 1;
            shift_mini_pcs(&mut body, 2);
            let mut out = Vec::with_capacity(body.len() + 4);
            out.push(MiniInst::SaveStart(g));
            out.push(MiniInst::GroupEntry(g));
            out.extend(body);
            out.push(MiniInst::SubEnd(g));
            out.push(MiniInst::SaveEnd(g));
            Some(out)
        }
    }
}

#[cold]
#[inline(never)]
pub fn try_compile_mini(normalized: &str, flags: (bool, bool, bool, bool, bool), is_linear: bool) -> Option<MiniProg> {
    try_compile_mini_with_options(normalized, flags, is_linear, false, false)
}

#[cold]
#[inline(never)]
pub fn try_compile_mini_with_sentinels(
    normalized: &str,
    flags: (bool, bool, bool, bool, bool),
    is_linear: bool,
) -> Option<MiniProg> {
    try_compile_mini_with_options(normalized, flags, is_linear, false, true)
}

#[cold]
#[inline(never)]
pub fn try_compile_mini_with_locale(
    normalized: &str,
    flags: (bool, bool, bool, bool, bool),
    is_linear: bool,
    locale_is_utf8: bool,
) -> Option<MiniProg> {
    try_compile_mini_with_options(normalized, flags, is_linear, locale_is_utf8, false)
}

#[cold]
#[inline(never)]
pub fn try_compile_mini_with_options(
    normalized: &str,
    flags: (bool, bool, bool, bool, bool),
    is_linear: bool,
    locale_is_utf8: bool,
    allow_sentinels: bool,
) -> Option<MiniProg> {
    let mut comp = MiniCompiler {
        pat: normalized,
        bytes: normalized.as_bytes(),
        pos: 0,
        depth: 0,
        flag_stack: vec![MiniFlagFrame {
            ci: flags.0,
            m: flags.1,
            s: flags.2,
            x: flags.3,
            ascii_a: flags.4,
            perl_d: false,
            perl_l: false,
            fold_mode: if flags.4 { FoldMode::AsciiAA } else { FoldMode::Default },
        }],
        num_caps: 0,
        num_loops: 0,
        name_to_group: HashMap::default(),
        fwd_name_to_group: if normalized.contains(r"\k<") {
            precollect_group_names(normalized)
        } else {
            HashMap::default()
        },
        named_groups: Vec::new(),
        has_branch_reset: false,
        mark_names: Vec::new(),
        raw_code_blocks: Vec::new(),
        locale_is_utf8,
        allow_sentinels,
    };
    let mut code = comp.parse_alt()?;
    comp.skip_x_ws();
    if comp.pos != comp.bytes.len() || code.len() > 262_144 {
        return None;
    }
    code.push(MiniInst::Match);

    // Patch pass: resolve GroupEntry(g) PCs, validate Backrefs, and patch SubCall / SubCallNamed targets.
    let mut group_pcs: Vec<Option<usize>> = vec![None; comp.num_caps + 1];
    group_pcs[0] = Some(0);
    for (idx, inst) in code.iter().enumerate() {
        if let MiniInst::GroupEntry(g) = inst {
            if *g < group_pcs.len() && group_pcs[*g].is_none() {
                group_pcs[*g] = Some(idx + 1);
            }
        }
    }
    for inst in &mut code {
        match inst {
            MiniInst::Backref { group, .. } => {
                if *group == 0 || *group > comp.num_caps {
                    return None;
                }
            }
            MiniInst::SubCall { group, target_pc } => {
                let pc = *group_pcs.get(*group)?.as_ref()?;
                *target_pc = pc;
            }
            MiniInst::SubCallNamed(sc) => {
                let &g = comp.name_to_group.get(sc.0.as_str())?;
                let pc = *group_pcs.get(g)?.as_ref()?;
                sc.1 = pc;
            }
            _ => {}
        }
    }

    let has_code_eval = !comp.raw_code_blocks.is_empty()
        || code
            .iter()
            .any(|inst| matches!(inst, MiniInst::CodeEval { .. } | MiniInst::CondCode { .. }));

    let has_g_anchor = code.iter().any(|inst| matches!(inst, MiniInst::AnchorG));
    let can_memo_fail = !has_code_eval
        && !has_g_anchor
        && !code.iter().any(|inst| {
            matches!(
                inst,
                MiniInst::Backref { .. }
                    | MiniInst::CondCap { .. }
                    | MiniInst::CondRec { .. }
                    | MiniInst::VerbPrune
                    | MiniInst::VerbCommit
                    | MiniInst::VerbThen
                    | MiniInst::VerbSkip(_)
                    | MiniInst::VerbMark(_)
                    | MiniInst::CodeEval { .. }
                    | MiniInst::CondCode { .. }
            ) || matches!(inst, MiniInst::LoopStep(ls) if ls.max.is_some() || ls.min > 1)
        });

    let anchored_g = matches!(code.first(), Some(MiniInst::AnchorG));
    let anchored_start = matches!(
        code.first(),
        Some(MiniInst::AnchorAbsStart | MiniInst::AnchorStart { multiline: false })
    );
    Some(MiniProg {
        code,
        num_caps: comp.num_caps,
        num_loops: comp.num_loops,
        is_linear: is_linear && !has_code_eval,
        anchored_g,
        anchored_start,
        has_g_anchor,
        has_branch_reset: comp.has_branch_reset,
        can_memo_fail,
        named_groups: comp.named_groups,
        mark_names: comp.mark_names,
        has_code_eval,
        raw_code_blocks: comp.raw_code_blocks,
    })
}

#[derive(Clone)]
struct MiniCallFrame {
    ret_pc: usize,
    group: usize,
    entry_pos: usize,
    saved_caps: Vec<Option<(usize, usize)>>,
    saved_pending: Vec<usize>,
    saved_open: Vec<usize>,
    saved_loop_counts: Vec<usize>,
    saved_loop_pos: Vec<usize>,
    saved_last_closed_capture: Option<usize>,
}

#[derive(Clone)]
struct MiniExecState {
    caps: Vec<Option<(usize, usize)>>,
    pending: Vec<usize>,
    open_groups: Vec<usize>,
    loop_counts: Vec<usize>,
    loop_pos: Vec<usize>,
    call_stack: Vec<MiniCallFrame>,
    match_start: usize,
    last_closed_capture: Option<usize>,
    regmark: Option<u32>,
    mark_pos: Vec<(u32, usize)>,
    last_reg_val: Option<usize>,
    hit_g_anchor: bool,
}

struct EvalCtx<'a> {
    hook: &'a mut dyn ReEvalHook,
    depth: usize,
    marks: Vec<usize>,
}

#[inline]
fn eval_ctx_mark_len(ctx: &Option<&mut EvalCtx<'_>>) -> usize {
    ctx.as_ref().map(|c| c.marks.len()).unwrap_or(0)
}

#[inline]
fn unwind_eval_marks(ctx: &mut Option<&mut EvalCtx<'_>>, to_len: usize) {
    if let Some(c) = ctx.as_deref_mut() {
        if c.marks.len() > to_len {
            let m = c.marks[to_len];
            c.marks.truncate(to_len);
            c.hook.unwind_to(m);
        }
    }
}

enum MiniOutcome {
    Matched(usize),
    Accepted(usize),
    Backtrack,
    Prune,
    Commit,
    Skip(usize),
    Then,
    Error(String),
}

#[cold]
#[inline(never)]
fn lookup_u32_trans(cp: u32, table: &[u32]) -> u8 {
    let idx = table.partition_point(|&e| (e >> 8) <= cp);
    if idx == 0 {
        0
    } else {
        (table[idx - 1] & 0xFF) as u8
    }
}

#[cold]
#[inline(never)]
fn in_u32_packed_ranges(cp: u32, data: &[u32]) -> bool {
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        if (v & 0x8000_0000) != 0 {
            let lo = v & 0x7FFF_FFFF;
            let hi = data[k + 1];
            if cp < lo {
                return false;
            }
            if cp <= hi {
                return true;
            }
            k += 2;
        } else {
            if cp < v {
                return false;
            }
            if cp == v {
                return true;
            }
            k += 1;
        }
    }
    false
}

const GCB_CR: u8 = 1;
const GCB_LF: u8 = 2;
const GCB_CONTROL: u8 = 3;
const GCB_EXTEND: u8 = 4;
const GCB_ZWJ: u8 = 5;
const GCB_RI: u8 = 6;
const GCB_PREPEND: u8 = 7;
const GCB_SPACINGMARK: u8 = 8;
const GCB_L: u8 = 9;
const GCB_V: u8 = 10;
const GCB_T: u8 = 11;
const GCB_LV: u8 = 12;
const GCB_LVT: u8 = 13;

#[cold]
#[inline(never)]
fn gcb_class_u8(ch: char) -> u8 {
    let cp = ch as u32;
    if (0xAC00..=0xD7A3).contains(&cp) {
        if (cp - 0xAC00) % 28 == 0 {
            return GCB_LV;
        }
        return GCB_LVT;
    }
    lookup_u32_trans(cp, &GCB_TRANS)
}

#[cold]
#[inline(never)]
fn is_gcb_extpict(ch: char) -> bool {
    in_u32_packed_ranges(ch as u32, &EXTPICT_PACKED_RANGES)
}

#[cold]
#[inline(never)]
fn is_gcb_break_unicode(text: &str, pos: usize) -> bool {
    let Some(prev_ch) = text[..pos].chars().next_back() else {
        return true;
    };
    let Some(next_ch) = text[pos..].chars().next() else {
        return true;
    };
    let a = gcb_class_u8(prev_ch);
    let b = gcb_class_u8(next_ch);
    // GB3: CR × LF
    if a == GCB_CR && b == GCB_LF {
        return false;
    }
    // GB4 / GB5: (Control | CR | LF) ÷ Any, Any ÷ (Control | CR | LF)
    if matches!(a, GCB_CONTROL | GCB_CR | GCB_LF)
        || matches!(b, GCB_CONTROL | GCB_CR | GCB_LF)
    {
        return true;
    }
    // GB6: L × (L | V | LV | LVT)
    if a == GCB_L && matches!(b, GCB_L | GCB_V | GCB_LV | GCB_LVT) {
        return false;
    }
    // GB7: (LV | V) × (V | T)
    if matches!(a, GCB_LV | GCB_V) && matches!(b, GCB_V | GCB_T) {
        return false;
    }
    // GB8: (LVT | T) × T
    if matches!(a, GCB_LVT | GCB_T) && b == GCB_T {
        return false;
    }
    // GB9: × (Extend | ZWJ)
    if matches!(b, GCB_EXTEND | GCB_ZWJ) {
        return false;
    }
    // GB9a: × SpacingMark
    if b == GCB_SPACINGMARK {
        return false;
    }
    // GB9b: Prepend ×
    if a == GCB_PREPEND {
        return false;
    }
    // GB11: ExtPict Extend* ZWJ × ExtPict
    if a == GCB_ZWJ && is_gcb_extpict(next_ch) {
        let mut it = text[..pos].chars().rev();
        let _ = it.next(); // skip ZWJ
        for c in it {
            if gcb_class_u8(c) == GCB_EXTEND {
                continue;
            }
            if is_gcb_extpict(c) {
                return false;
            }
            break;
        }
    }
    // GB12 / GB13: RI × RI when odd number of RIs precede pos
    if a == GCB_RI && b == GCB_RI {
        let mut ri_count = 0usize;
        for c in text[..pos].chars().rev() {
            if gcb_class_u8(c) == GCB_RI {
                ri_count += 1;
            } else {
                break;
            }
        }
        if ri_count % 2 == 1 {
            return false;
        }
    }
    true
}

const WB_CR: u8 = 1;
const WB_LF: u8 = 2;
const WB_NEWLINE: u8 = 3;
const WB_EXTEND: u8 = 4;
const WB_ZWJ: u8 = 5;
const WB_RI: u8 = 6;
const WB_FORMAT: u8 = 7;
const WB_KATAKANA: u8 = 8;
const WB_HEBREW_LETTER: u8 = 9;
const WB_ALETTER: u8 = 10;
const WB_SINGLE_QUOTE: u8 = 11;
const WB_DOUBLE_QUOTE: u8 = 12;
const WB_MIDNUMLET: u8 = 13;
const WB_MIDLETTER: u8 = 14;
const WB_MIDNUM: u8 = 15;
const WB_NUMERIC: u8 = 16;
const WB_EXTENDNUMLET: u8 = 17;
const WB_WSEGSPACE: u8 = 18;

#[cold]
#[inline(never)]
fn is_wb_vspace(ch: char) -> bool {
    matches!(ch as u32, 0x0A..=0x0D | 0x85 | 0x2028 | 0x2029)
}

#[cold]
#[inline(never)]
fn is_wb_break_unicode(text: &str, pos: usize) -> bool {
    let Some(prev_ch) = text[..pos].chars().next_back() else {
        return true;
    };
    let Some(next_ch) = text[pos..].chars().next() else {
        return true;
    };
    let c_prev = lookup_u32_trans(prev_ch as u32, &WB_TRANS);
    let c_next = lookup_u32_trans(next_ch as u32, &WB_TRANS);

    // Perl tailoring: adjacent whitespace chars do not break, EXCEPT when rhs is a horizontal
    // whitespace char immediately followed by Extend|Format|ZWJ (in which case rhs binds to FEZ).
    if is_perl_space_char(prev_ch) && is_perl_space_char(next_ch) {
        if !is_wb_vspace(next_ch) {
            let after_next = pos + next_ch.len_utf8();
            if let Some(nn) = text[after_next..].chars().next() {
                if matches!(lookup_u32_trans(nn as u32, &WB_TRANS), WB_EXTEND | WB_FORMAT | WB_ZWJ) {
                    return true;
                }
            }
        }
        return false;
    }

    // WB3: CR × LF
    if c_prev == WB_CR && c_next == WB_LF {
        return false;
    }
    // WB3a / WB3b: (Newline | CR | LF) ÷, ÷ (Newline | CR | LF)
    if matches!(c_prev, WB_NEWLINE | WB_CR | WB_LF)
        || matches!(c_next, WB_NEWLINE | WB_CR | WB_LF)
    {
        return true;
    }
    // WB3c: ZWJ × \p{Extended_Pictographic}
    if c_prev == WB_ZWJ && is_gcb_extpict(next_ch) {
        return false;
    }
    // WB3d: WSegSpace × WSegSpace
    if c_prev == WB_WSEGSPACE && c_next == WB_WSEGSPACE {
        return false;
    }
    // WB4: X (Extend | Format | ZWJ)* -> X
    if matches!(c_next, WB_EXTEND | WB_FORMAT | WB_ZWJ) {
        return false;
    }

    let prev_non_fez = |mut end: usize| -> Option<(usize, u8)> {
        while end > 0 {
            let ch = text[..end].chars().next_back()?;
            let start = end - ch.len_utf8();
            let c = lookup_u32_trans(ch as u32, &WB_TRANS);
            if !matches!(c, WB_EXTEND | WB_FORMAT | WB_ZWJ) {
                return Some((start, c));
            }
            end = start;
        }
        None
    };
    let next_non_fez = |mut start: usize| -> Option<u8> {
        while start < text.len() {
            let ch = text[start..].chars().next()?;
            let c = lookup_u32_trans(ch as u32, &WB_TRANS);
            if !matches!(c, WB_EXTEND | WB_FORMAT | WB_ZWJ) {
                return Some(c);
            }
            start += ch.len_utf8();
        }
        None
    };

    let Some((li, l_cls)) = prev_non_fez(pos) else {
        return true;
    };
    let r_cls = c_next;
    let is_ah = |c: u8| matches!(c, WB_ALETTER | WB_HEBREW_LETTER);
    let is_mid_mlq = |c: u8| matches!(c, WB_MIDLETTER | WB_MIDNUMLET | WB_SINGLE_QUOTE);
    let is_mid_mnq = |c: u8| matches!(c, WB_MIDNUM | WB_MIDNUMLET | WB_SINGLE_QUOTE);
    let after_next = pos + next_ch.len_utf8();

    // WB5: AHLetter × AHLetter
    if is_ah(l_cls) && is_ah(r_cls) {
        return false;
    }
    // WB6: AHLetter × (MidLetter | MidNumLetQ) AHLetter
    if is_ah(l_cls) && is_mid_mlq(r_cls) {
        if next_non_fez(after_next).map_or(false, is_ah) {
            return false;
        }
    }
    // WB7: AHLetter (MidLetter | MidNumLetQ) × AHLetter
    if is_mid_mlq(l_cls) && is_ah(r_cls) {
        if prev_non_fez(li).map_or(false, |(_, c)| is_ah(c)) {
            return false;
        }
    }
    // WB7a: Hebrew_Letter × Single_Quote
    if l_cls == WB_HEBREW_LETTER && r_cls == WB_SINGLE_QUOTE {
        return false;
    }
    // WB7b: Hebrew_Letter × Double_Quote Hebrew_Letter
    if l_cls == WB_HEBREW_LETTER && r_cls == WB_DOUBLE_QUOTE {
        if next_non_fez(after_next) == Some(WB_HEBREW_LETTER) {
            return false;
        }
    }
    // WB7c: Hebrew_Letter Double_Quote × Hebrew_Letter
    if l_cls == WB_DOUBLE_QUOTE && r_cls == WB_HEBREW_LETTER {
        if prev_non_fez(li).map(|(_, c)| c) == Some(WB_HEBREW_LETTER) {
            return false;
        }
    }
    // WB8: Numeric × Numeric
    if l_cls == WB_NUMERIC && r_cls == WB_NUMERIC {
        return false;
    }
    // WB9: AHLetter × Numeric
    if is_ah(l_cls) && r_cls == WB_NUMERIC {
        return false;
    }
    // WB10: Numeric × AHLetter
    if l_cls == WB_NUMERIC && is_ah(r_cls) {
        return false;
    }
    // WB11: Numeric (MidNum | MidNumLetQ) × Numeric
    if is_mid_mnq(l_cls) && r_cls == WB_NUMERIC {
        if prev_non_fez(li).map(|(_, c)| c) == Some(WB_NUMERIC) {
            return false;
        }
    }
    // WB12: Numeric × (MidNum | MidNumLetQ) Numeric
    if l_cls == WB_NUMERIC && is_mid_mnq(r_cls) {
        if next_non_fez(after_next) == Some(WB_NUMERIC) {
            return false;
        }
    }
    // WB13: Katakana × Katakana
    if l_cls == WB_KATAKANA && r_cls == WB_KATAKANA {
        return false;
    }
    // WB13a: (AHLetter | Numeric | Katakana | ExtendNumLet) × ExtendNumLet
    if matches!(
        l_cls,
        WB_ALETTER | WB_HEBREW_LETTER | WB_NUMERIC | WB_KATAKANA | WB_EXTENDNUMLET
    ) && r_cls == WB_EXTENDNUMLET
    {
        return false;
    }
    // WB13b: ExtendNumLet × (AHLetter | Numeric | Katakana)
    if l_cls == WB_EXTENDNUMLET
        && matches!(r_cls, WB_ALETTER | WB_HEBREW_LETTER | WB_NUMERIC | WB_KATAKANA)
    {
        return false;
    }
    // WB15 / WB16: odd number of RIs immediately before pos
    if l_cls == WB_RI && r_cls == WB_RI {
        let mut cnt = 1usize;
        let mut cur = li;
        while let Some((prev_i, pc)) = prev_non_fez(cur) {
            if pc == WB_RI {
                cnt += 1;
                cur = prev_i;
            } else {
                break;
            }
        }
        if cnt % 2 == 1 {
            return false;
        }
    }
    true
}

const SB_CR: u8 = 1;
const SB_LF: u8 = 2;
const SB_EXTEND: u8 = 3;
const SB_SEP: u8 = 4;
const SB_FORMAT: u8 = 5;
const SB_SP: u8 = 6;
const SB_LOWER: u8 = 7;
const SB_UPPER: u8 = 8;
const SB_OLETTER: u8 = 9;
const SB_NUMERIC: u8 = 10;
const SB_ATERM: u8 = 11;
const SB_SCONTINUE: u8 = 12;
const SB_STERM: u8 = 13;
const SB_CLOSE: u8 = 14;

#[cold]
#[inline(never)]
fn is_sb_break_unicode(text: &str, pos: usize) -> bool {
    let Some(prev_ch) = text[..pos].chars().next_back() else {
        return true;
    };
    let Some(next_ch) = text[pos..].chars().next() else {
        return true;
    };
    let c_prev = lookup_u32_trans(prev_ch as u32, &SB_TRANS);
    let c_next = lookup_u32_trans(next_ch as u32, &SB_TRANS);

    // SB3: CR × LF
    if c_prev == SB_CR && c_next == SB_LF {
        return false;
    }
    // SB4: (Sep | CR | LF) ÷
    if matches!(c_prev, SB_SEP | SB_CR | SB_LF) {
        return true;
    }
    // SB5: × (Extend | Format)
    if matches!(c_next, SB_EXTEND | SB_FORMAT) {
        return false;
    }

    let prev_non_fe = |mut end: usize| -> Option<(usize, u8)> {
        while end > 0 {
            let ch = text[..end].chars().next_back()?;
            let start = end - ch.len_utf8();
            let c = lookup_u32_trans(ch as u32, &SB_TRANS);
            if !matches!(c, SB_EXTEND | SB_FORMAT) {
                return Some((start, c));
            }
            end = start;
        }
        None
    };

    let Some((li, l_cls)) = prev_non_fe(pos) else {
        return false;
    };
    let r_cls = c_next;

    // SB6: ATerm × Numeric
    if l_cls == SB_ATERM && r_cls == SB_NUMERIC {
        return false;
    }
    // SB7: (Upper | Lower) ATerm × Upper
    if l_cls == SB_ATERM && r_cls == SB_UPPER {
        if let Some((_, l2)) = prev_non_fe(li) {
            if matches!(l2, SB_UPPER | SB_LOWER) {
                return false;
            }
        }
    }

    let left_ends_with = |aterm_only: bool, allow_sp: bool| -> bool {
        let mut cur_i = li;
        let mut cur_c = l_cls;
        if allow_sp {
            while cur_c == SB_SP {
                if let Some((ni, nc)) = prev_non_fe(cur_i) {
                    cur_i = ni;
                    cur_c = nc;
                } else {
                    return false;
                }
            }
        }
        while cur_c == SB_CLOSE {
            if let Some((ni, nc)) = prev_non_fe(cur_i) {
                cur_i = ni;
                cur_c = nc;
            } else {
                return false;
            }
        }
        if aterm_only {
            cur_c == SB_ATERM
        } else {
            matches!(cur_c, SB_STERM | SB_ATERM)
        }
    };

    // SB8: ATerm Close* Sp* × ( ¬(OLetter | Upper | Lower | ParaSep | SATerm) )* Lower
    if left_ends_with(true, true) {
        for ch in text[pos..].chars() {
            let ck = lookup_u32_trans(ch as u32, &SB_TRANS);
            if matches!(ck, SB_EXTEND | SB_FORMAT) {
                continue;
            }
            if ck == SB_LOWER {
                return false;
            }
            if matches!(
                ck,
                SB_OLETTER | SB_UPPER | SB_SEP | SB_CR | SB_LF | SB_STERM | SB_ATERM
            ) {
                break;
            }
        }
    }
    // SB8a: (STerm | ATerm) Close* Sp* × (SContinue | STerm | ATerm)
    if matches!(r_cls, SB_SCONTINUE | SB_STERM | SB_ATERM) && left_ends_with(false, true) {
        return false;
    }
    // SB9: (STerm | ATerm) Close* × (Close | Sp | ParaSep)
    if matches!(r_cls, SB_CLOSE | SB_SP | SB_SEP | SB_CR | SB_LF) && left_ends_with(false, false) {
        return false;
    }
    // SB10: (STerm | ATerm) Close* Sp* × (Sp | ParaSep)
    if matches!(r_cls, SB_SP | SB_SEP | SB_CR | SB_LF) && left_ends_with(false, true) {
        return false;
    }
    // SB11: (STerm | ATerm) Close* Sp* ParaSep? ÷
    if left_ends_with(false, true) {
        return true;
    }
    // SB998: Any × Any
    false
}

const LB_XX: u8 = 0;
const LB_AI: u8 = 1;
const LB_AL: u8 = 2;
const LB_B2: u8 = 3;
const LB_BA: u8 = 4;
const LB_BB: u8 = 5;
const LB_BK: u8 = 6;
const LB_CB: u8 = 7;
const LB_CJ: u8 = 8;
const LB_CL: u8 = 9;
const LB_CM: u8 = 10;
const LB_CP: u8 = 11;
const LB_CR: u8 = 12;
const LB_EB: u8 = 13;
const LB_EM: u8 = 14;
const LB_EX: u8 = 15;
const LB_GL: u8 = 16;
const LB_H2: u8 = 17;
const LB_H3: u8 = 18;
const LB_HL: u8 = 19;
const LB_HY: u8 = 20;
const LB_ID: u8 = 21;
const LB_IN: u8 = 22;
const LB_IS: u8 = 23;
const LB_JL: u8 = 24;
const LB_JT: u8 = 25;
const LB_JV: u8 = 26;
const LB_LF: u8 = 27;
const LB_NL: u8 = 28;
const LB_NS: u8 = 29;
const LB_NU: u8 = 30;
const LB_OP: u8 = 31;
const LB_PO: u8 = 32;
const LB_PR: u8 = 33;
const LB_QU: u8 = 34;
const LB_RI: u8 = 35;
const LB_SA: u8 = 36;
const LB_SG: u8 = 37;
const LB_SP: u8 = 38;
const LB_SY: u8 = 39;
const LB_WJ: u8 = 40;
const LB_ZW: u8 = 41;
const LB_ZWJ: u8 = 42;

#[cold]
#[inline(never)]
fn lb1_class_u8(ch: char) -> u8 {
    let cp = ch as u32;
    if (0xAC00..=0xD7A3).contains(&cp) {
        return if (cp - 0xAC00) % 28 == 0 { LB_H2 } else { LB_H3 };
    }
    let raw = lookup_u32_trans(cp, &LB_TRANS);
    match raw {
        LB_AI | LB_SG | LB_XX => LB_AL,
        LB_SA => {
            if in_u32_packed_ranges(cp, &LB_SA_MARK_RANGES) {
                LB_CM
            } else {
                LB_AL
            }
        }
        LB_CJ => LB_NS,
        other => other,
    }
}

#[cold]
#[inline(never)]
fn is_lb_break_unicode(text: &str, pos: usize) -> bool {
    let Some(prev_ch) = text[..pos].chars().next_back() else {
        return false;
    };
    let Some(next_ch) = text[pos..].chars().next() else {
        return true;
    };
    let l_raw = lb1_class_u8(prev_ch);
    let r_raw = lb1_class_u8(next_ch);

    // LB4: BK !
    if l_raw == LB_BK {
        return true;
    }
    // LB5: CR × LF; CR !; LF !; NL !
    if l_raw == LB_CR && r_raw == LB_LF {
        return false;
    }
    if matches!(l_raw, LB_CR | LB_LF | LB_NL) {
        return true;
    }
    // LB6: × (BK | CR | LF | NL)
    if matches!(r_raw, LB_BK | LB_CR | LB_LF | LB_NL) {
        return false;
    }
    // LB7: × SP; × ZW
    if matches!(r_raw, LB_SP | LB_ZW) {
        return false;
    }
    // LB8: ZW SP* ÷
    {
        let mut it = text[..pos].chars().rev();
        while let Some(c) = it.next() {
            let cls = lb1_class_u8(c);
            if cls == LB_SP {
                continue;
            }
            if cls == LB_ZW {
                return true;
            }
            break;
        }
    }
    // LB8a: ZWJ ×
    if l_raw == LB_ZWJ {
        return false;
    }
    // LB9: X (CM | ZWJ)* -> X where X not in (BK | CR | LF | NL | SP | ZW)
    let is_lb9_break_base =
        |c: u8| matches!(c, LB_BK | LB_CR | LB_LF | LB_NL | LB_SP | LB_ZW);
    if matches!(r_raw, LB_CM | LB_ZWJ) && !is_lb9_break_base(l_raw) {
        return false;
    }

    let eff_at = |end: usize| -> Option<(usize, char, u8)> {
        let mut ch = text[..end].chars().next_back()?;
        let mut start = end - ch.len_utf8();
        let mut c = lb1_class_u8(ch);
        while matches!(c, LB_CM | LB_ZWJ) && start > 0 {
            let pch = text[..start].chars().next_back()?;
            let pc = lb1_class_u8(pch);
            if is_lb9_break_base(pc) {
                break;
            }
            ch = pch;
            start -= pch.len_utf8();
            c = pc;
        }
        if matches!(c, LB_CM | LB_ZWJ) {
            c = LB_AL;
        }
        Some((start, ch, c))
    };

    let prev_eff = |base_start: usize| -> Option<(usize, char, u8)> {
        if base_start == 0 {
            None
        } else {
            eff_at(base_start)
        }
    };

    let next_eff = |start: usize| -> Option<u8> {
        let ch = text[start..].chars().next()?;
        let mut k = start + ch.len_utf8();
        let base_c = lb1_class_u8(ch);
        if !is_lb9_break_base(base_c) {
            while k < text.len() {
                let nc = text[k..].chars().next()?;
                if matches!(lb1_class_u8(nc), LB_CM | LB_ZWJ) {
                    k += nc.len_utf8();
                } else {
                    break;
                }
            }
        }
        let nch = text[k..].chars().next()?;
        let mut c = lb1_class_u8(nch);
        if matches!(c, LB_CM | LB_ZWJ) {
            c = LB_AL;
        }
        Some(c)
    };

    let Some((li, l_base_ch, l_cls)) = eff_at(pos) else {
        return false;
    };
    let r_cls = if matches!(r_raw, LB_CM | LB_ZWJ) {
        LB_AL
    } else {
        r_raw
    };

    // LB11: × WJ; WJ ×
    if r_cls == LB_WJ || l_cls == LB_WJ {
        return false;
    }
    // LB12: GL ×
    if l_cls == LB_GL {
        return false;
    }
    // LB12a: [^SP BA HY] × GL
    if r_cls == LB_GL && !matches!(l_cls, LB_SP | LB_BA | LB_HY) {
        return false;
    }
    // LB13: × CL; × CP; × EX; × IS; × SY
    if matches!(r_cls, LB_CL | LB_CP | LB_EX | LB_IS | LB_SY) {
        return false;
    }

    // Skip SP* backwards from (li, l_cls) for LB14..LB17
    let mut sp_base = Some((li, l_cls));
    while let Some((si, sc)) = sp_base {
        if sc == LB_SP {
            sp_base = prev_eff(si).map(|(pi, _, pc)| (pi, pc));
        } else {
            break;
        }
    }
    // LB14: OP SP* ×
    if let Some((_, LB_OP)) = sp_base {
        return false;
    }
    // LB15: QU SP* × OP
    if r_cls == LB_OP && matches!(sp_base, Some((_, LB_QU))) {
        return false;
    }
    // LB16: (CL | CP) SP* × NS
    if r_cls == LB_NS && matches!(sp_base, Some((_, LB_CL | LB_CP))) {
        return false;
    }
    // LB17: B2 SP* × B2
    if r_cls == LB_B2 && matches!(sp_base, Some((_, LB_B2))) {
        return false;
    }
    // LB18: SP ÷
    if l_cls == LB_SP {
        return true;
    }
    // LB19: × QU; QU ×
    if r_cls == LB_QU || l_cls == LB_QU {
        return false;
    }
    // LB20: ÷ CB; CB ÷
    if r_cls == LB_CB || l_cls == LB_CB {
        return true;
    }
    // LB21: × BA; × HY; × NS; BB ×
    if matches!(r_cls, LB_BA | LB_HY | LB_NS) || l_cls == LB_BB {
        return false;
    }
    // LB21a: HL (HY | BA) ×
    if matches!(l_cls, LB_HY | LB_BA) {
        if let Some((_, _, LB_HL)) = prev_eff(li) {
            return false;
        }
    }
    // LB21b: SY × HL
    if l_cls == LB_SY && r_cls == LB_HL {
        return false;
    }
    // LB22: × IN
    if r_cls == LB_IN {
        return false;
    }
    // LB23: (AL | HL) × NU; NU × (AL | HL)
    if (matches!(l_cls, LB_AL | LB_HL) && r_cls == LB_NU)
        || (l_cls == LB_NU && matches!(r_cls, LB_AL | LB_HL))
    {
        return false;
    }
    // LB23a: PR × (ID | EB | EM); (ID | EB | EM) × PO
    if (l_cls == LB_PR && matches!(r_cls, LB_ID | LB_EB | LB_EM))
        || (matches!(l_cls, LB_ID | LB_EB | LB_EM) && r_cls == LB_PO)
    {
        return false;
    }
    // LB24: (PR | PO) × (AL | HL); (AL | HL) × (PR | PO)
    if (matches!(l_cls, LB_PR | LB_PO) && matches!(r_cls, LB_AL | LB_HL))
        || (matches!(l_cls, LB_AL | LB_HL) && matches!(r_cls, LB_PR | LB_PO))
    {
        return false;
    }
    // LB25 (Unicode 13.0 Example 7 numeric tailoring used by LBTest.txt & Perl):
    if matches!(l_cls, LB_PR | LB_PO) {
        if r_cls == LB_NU
            || (matches!(r_cls, LB_OP | LB_HY) && next_eff(pos) == Some(LB_NU))
        {
            return false;
        }
    }
    if matches!(l_cls, LB_OP | LB_HY) && r_cls == LB_NU {
        return false;
    }
    if r_cls == LB_NU {
        let mut cur = Some((li, l_cls));
        while let Some((ki, kc)) = cur {
            if matches!(kc, LB_SY | LB_IS) {
                cur = prev_eff(ki).map(|(pi, _, pc)| (pi, pc));
            } else {
                break;
            }
        }
        if matches!(cur, Some((_, LB_NU))) {
            return false;
        }
    }
    if matches!(r_cls, LB_PO | LB_PR) {
        let mut cur = Some((li, l_cls));
        if let Some((ki, LB_CL | LB_CP)) = cur {
            cur = prev_eff(ki).map(|(pi, _, pc)| (pi, pc));
        }
        while let Some((ki, kc)) = cur {
            if matches!(kc, LB_SY | LB_IS) {
                cur = prev_eff(ki).map(|(pi, _, pc)| (pi, pc));
            } else {
                break;
            }
        }
        if matches!(cur, Some((_, LB_NU))) {
            return false;
        }
    }
    // LB26: Hangul L/V/T
    if (l_cls == LB_JL && matches!(r_cls, LB_JL | LB_JV | LB_H2 | LB_H3))
        || (matches!(l_cls, LB_JV | LB_H2) && matches!(r_cls, LB_JV | LB_JT))
        || (matches!(l_cls, LB_JT | LB_H3) && r_cls == LB_JT)
    {
        return false;
    }
    // LB27: Hangul with PO / PR
    if (matches!(l_cls, LB_JL | LB_JV | LB_JT | LB_H2 | LB_H3) && r_cls == LB_PO)
        || (l_cls == LB_PR && matches!(r_cls, LB_JL | LB_JV | LB_JT | LB_H2 | LB_H3))
    {
        return false;
    }
    // LB28: (AL | HL) × (AL | HL)
    if matches!(l_cls, LB_AL | LB_HL) && matches!(r_cls, LB_AL | LB_HL) {
        return false;
    }
    // LB29: IS × (AL | HL)
    if l_cls == LB_IS && matches!(r_cls, LB_AL | LB_HL) {
        return false;
    }
    // LB30: (AL | HL | NU) × [OP-[F,W,H]]; [CP-[F,W,H]] × (AL | HL | NU)
    if matches!(l_cls, LB_AL | LB_HL | LB_NU)
        && r_cls == LB_OP
        && !in_u32_packed_ranges(next_ch as u32, &LB_OPCP_FWH_RANGES)
    {
        return false;
    }
    if l_cls == LB_CP
        && !in_u32_packed_ranges(l_base_ch as u32, &LB_OPCP_FWH_RANGES)
        && matches!(r_cls, LB_AL | LB_HL | LB_NU)
    {
        return false;
    }
    // LB30a: odd RI × RI
    if l_cls == LB_RI && r_cls == LB_RI {
        let mut cnt = 1usize;
        let mut cur_i = li;
        while let Some((pi, _, pc)) = prev_eff(cur_i) {
            if pc == LB_RI {
                cnt += 1;
                cur_i = pi;
            } else {
                break;
            }
        }
        if cnt % 2 == 1 {
            return false;
        }
    }
    // LB30b: EB × EM; (ExtPict & Cn) × EM
    if r_cls == LB_EM
        && (l_cls == LB_EB || in_u32_packed_ranges(l_base_ch as u32, &LB_EXTPICT_CN_RANGES))
    {
        return false;
    }
    // LB31: ALL ÷ ALL
    true
}

#[inline]
fn is_perl_word_char_default(ch: char, default_match_is_utf8: bool) -> bool {
    let cp = ch as u32;
    if cp < 0x80 {
        ch.is_ascii_alphanumeric() || ch == '_'
    } else if cp <= 0xFF && !default_match_is_utf8 {
        false
    } else {
        is_perl_word_char(ch)
    }
}

#[inline]
fn is_perl_word_char_locale(ch: char, locale_is_utf8: bool) -> bool {
    let cp = ch as u32;
    if cp < 0x80 {
        ch.is_ascii_alphanumeric() || ch == '_'
    } else if cp <= 0xFF && !locale_is_utf8 {
        false
    } else {
        is_perl_word_char(ch)
    }
}

#[inline]
fn check_boundary(text: &str, hay: &[u8], pos: usize, kind: BoundaryKind, ctx: &MatchContext) -> bool {
    match kind {
        BoundaryKind::Word => {
            if hay.is_empty() {
                return false;
            }
            let before = if pos == 0 {
                false
            } else if hay[pos - 1] < 0x80 {
                hay[pos - 1].is_ascii_alphanumeric() || hay[pos - 1] == b'_'
            } else {
                text[..pos]
                    .chars()
                    .next_back()
                    .map(is_perl_word_char)
                    .unwrap_or(false)
            };
            let after = if pos >= hay.len() {
                false
            } else if hay[pos] < 0x80 {
                hay[pos].is_ascii_alphanumeric() || hay[pos] == b'_'
            } else {
                text[pos..]
                    .chars()
                    .next()
                    .map(is_perl_word_char)
                    .unwrap_or(false)
            };
            before != after
        }
        BoundaryKind::WordDefault => {
            if hay.is_empty() {
                return false;
            }
            let before = if pos == 0 {
                false
            } else if hay[pos - 1] < 0x80 {
                hay[pos - 1].is_ascii_alphanumeric() || hay[pos - 1] == b'_'
            } else {
                text[..pos]
                    .chars()
                    .next_back()
                    .map(|ch| is_perl_word_char_default(ch, ctx.default_match_is_utf8))
                    .unwrap_or(false)
            };
            let after = if pos >= hay.len() {
                false
            } else if hay[pos] < 0x80 {
                hay[pos].is_ascii_alphanumeric() || hay[pos] == b'_'
            } else {
                text[pos..]
                    .chars()
                    .next()
                    .map(|ch| is_perl_word_char_default(ch, ctx.default_match_is_utf8))
                    .unwrap_or(false)
            };
            before != after
        }
        BoundaryKind::WordLocale => {
            if hay.is_empty() {
                return false;
            }
            let before = if pos == 0 {
                false
            } else if hay[pos - 1] < 0x80 {
                hay[pos - 1].is_ascii_alphanumeric() || hay[pos - 1] == b'_'
            } else {
                text[..pos]
                    .chars()
                    .next_back()
                    .map(|ch| is_perl_word_char_locale(ch, ctx.locale_is_utf8))
                    .unwrap_or(false)
            };
            let after = if pos >= hay.len() {
                false
            } else if hay[pos] < 0x80 {
                hay[pos].is_ascii_alphanumeric() || hay[pos] == b'_'
            } else {
                text[pos..]
                    .chars()
                    .next()
                    .map(|ch| is_perl_word_char_locale(ch, ctx.locale_is_utf8))
                    .unwrap_or(false)
            };
            before != after
        }
        BoundaryKind::WordAscii => {
            if hay.is_empty() {
                return false;
            }
            let before = pos > 0 && (hay[pos - 1].is_ascii_alphanumeric() || hay[pos - 1] == b'_');
            let after = pos < hay.len() && (hay[pos].is_ascii_alphanumeric() || hay[pos] == b'_');
            before != after
        }
        BoundaryKind::UnicodeWord => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            is_wb_break_unicode(text, pos)
        }
        BoundaryKind::Grapheme => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            if hay[pos - 1] < 0x80 && hay[pos] < 0x80 {
                return !(hay[pos - 1] == b'\r' && hay[pos] == b'\n');
            }
            is_gcb_break_unicode(text, pos)
        }
        BoundaryKind::Line => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 {
                return false;
            }
            if pos == hay.len() {
                return true;
            }
            is_lb_break_unicode(text, pos)
        }
        BoundaryKind::Sentence => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            is_sb_break_unicode(text, pos)
        }
    }
}

enum LoopAltAction {
    None,
    IncLoop {
        slot: usize,
        next_count: usize,
        pos: usize,
    },
    ClearCaps {
        lo: usize,
        hi: usize,
    },
}

enum MiniUndo {
    Cap(u32, Option<(usize, usize)>),
    Pending(u32, usize),
    OpenPush,
    OpenRemove(usize, usize),
    Loop(u32, usize, usize),
    MatchStart(usize),
    LastClosed(Option<usize>),
    Regmark(Option<u32>),
    MarkPosSet(usize, usize),
    MarkPosPush,
    HitG(bool),
    CallPush,
    CallPop(Box<MiniCallFrame>, usize),
    FullState(Box<MiniExecState>, usize),
}

#[inline]
fn mini_call_frame_bytes(frame: &MiniCallFrame) -> usize {
    std::mem::size_of::<MiniCallFrame>()
        .saturating_add(frame.saved_caps.capacity().saturating_mul(std::mem::size_of::<Option<(usize, usize)>>()))
        .saturating_add(frame.saved_pending.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(frame.saved_open.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(frame.saved_loop_counts.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(frame.saved_loop_pos.capacity().saturating_mul(std::mem::size_of::<usize>()))
}

#[inline]
fn mini_call_stack_bytes(stack: &[MiniCallFrame]) -> usize {
    let mut total = stack.len().saturating_mul(std::mem::size_of::<MiniCallFrame>());
    for f in stack {
        total = total.saturating_add(mini_call_frame_bytes(f));
    }
    total
}

#[inline]
fn mini_state_extra_bytes(state: &MiniExecState) -> usize {
    std::mem::size_of::<MiniExecState>()
        .saturating_add(state.caps.capacity().saturating_mul(std::mem::size_of::<Option<(usize, usize)>>()))
        .saturating_add(state.pending.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(state.open_groups.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(state.loop_counts.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(state.loop_pos.capacity().saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(state.mark_pos.capacity().saturating_mul(std::mem::size_of::<(u32, usize)>()))
        .saturating_add(mini_call_stack_bytes(&state.call_stack))
}

#[inline]
fn unwind_mini_trail(
    state: &mut MiniExecState,
    trail: &mut Vec<MiniUndo>,
    to_len: usize,
    trail_full_bytes: &mut usize,
    call_stack_bytes: &mut usize,
) {
    while trail.len() > to_len {
        match trail.pop().unwrap() {
            MiniUndo::Cap(idx, prev) => state.caps[idx as usize] = prev,
            MiniUndo::Pending(idx, prev) => state.pending[idx as usize] = prev,
            MiniUndo::OpenPush => {
                state.open_groups.pop();
            }
            MiniUndo::OpenRemove(pos_idx, gi) => state.open_groups.insert(pos_idx, gi),
            MiniUndo::Loop(slot, prev_cnt, prev_pos) => {
                state.loop_counts[slot as usize] = prev_cnt;
                state.loop_pos[slot as usize] = prev_pos;
            }
            MiniUndo::MatchStart(prev) => state.match_start = prev,
            MiniUndo::LastClosed(prev) => state.last_closed_capture = prev,
            MiniUndo::Regmark(prev) => state.regmark = prev,
            MiniUndo::MarkPosSet(idx, prev) => state.mark_pos[idx].1 = prev,
            MiniUndo::MarkPosPush => {
                state.mark_pos.pop();
            }
            MiniUndo::HitG(prev) => state.hit_g_anchor = prev,
            MiniUndo::CallPush => {
                if let Some(frame) = state.call_stack.pop() {
                    *call_stack_bytes = call_stack_bytes.saturating_sub(mini_call_frame_bytes(&frame));
                }
            }
            MiniUndo::CallPop(mut frame, bytes) => {
                *trail_full_bytes = trail_full_bytes.saturating_sub(bytes);
                std::mem::swap(&mut state.caps, &mut frame.saved_caps);
                std::mem::swap(&mut state.pending, &mut frame.saved_pending);
                std::mem::swap(&mut state.open_groups, &mut frame.saved_open);
                std::mem::swap(&mut state.loop_counts, &mut frame.saved_loop_counts);
                std::mem::swap(&mut state.loop_pos, &mut frame.saved_loop_pos);
                std::mem::swap(&mut state.last_closed_capture, &mut frame.saved_last_closed_capture);
                *call_stack_bytes = call_stack_bytes.saturating_add(mini_call_frame_bytes(&frame));
                state.call_stack.push(*frame);
            }
            MiniUndo::FullState(saved, bytes) => {
                *trail_full_bytes = trail_full_bytes.saturating_sub(bytes);
                *state = *saved;
                *call_stack_bytes = mini_call_stack_bytes(&state.call_stack);
            }
        }
    }
}

enum MiniBtFrame {
    Choice {
        alt_pc: u32,
        pos: usize,
        trail_len: u32,
        pre_marks: u32,
        is_alt: bool,
        loop_action: LoopAltAction,
    },
    FailMemo {
        key: (u32, u32, u64),
    },
    CodeUndo {
        mark_len: usize,
        prev_reg_val: Option<usize>,
        saved_caps: Option<(Vec<Option<(usize, usize)>>, Option<usize>)>,
    },
    VerbPrune,
    VerbCommit,
    VerbThen,
    VerbSkip {
        skip_pos: usize,
    },
}

#[inline]
fn resolve_failed_mark_name(mark_names: &[String], last_failed_mark: Option<u32>) -> Option<String> {
    match last_failed_mark {
        Some(u32::MAX) => Some(String::new()),
        Some(idx) => mark_names.get(idx as usize).cloned(),
        None => None,
    }
}

impl MiniProg {
    /// Detect compile-time zero-width left recursion (and lookbehind-induced recursion cycles)
    /// across `SubCall` / `SubCallNamed` instructions (`[perl #126182]`).
    #[cold]
    #[inline(never)]
    pub fn has_left_recursion(&self) -> bool {
        let has_calls = self
            .code
            .iter()
            .any(|inst| matches!(inst, MiniInst::SubCall { .. } | MiniInst::SubCallNamed(_)));
        if !has_calls {
            return false;
        }
        let n_groups = self.num_caps + 1;
        let mut group_pcs: Vec<Option<usize>> = vec![None; n_groups];
        group_pcs[0] = Some(0);
        for (idx, inst) in self.code.iter().enumerate() {
            if let MiniInst::GroupEntry(g) = inst {
                if *g < n_groups && group_pcs[*g].is_none() {
                    group_pcs[*g] = Some(idx + 1);
                }
            }
        }
        let resolve_callee = |inst: &MiniInst| -> Option<usize> {
            match inst {
                MiniInst::SubCall { group, .. } => Some(*group),
                MiniInst::SubCallNamed(sc) => match self.code.get(sc.1.saturating_sub(1)) {
                    Some(MiniInst::GroupEntry(g)) => Some(*g),
                    _ => None,
                },
                _ => None,
            }
        };
        let mut has_lb_call = false;
        for (idx, inst) in self.code.iter().enumerate() {
            if let MiniInst::Lookbehind(lb) = inst {
                let end = lb.end_pc.min(self.code.len());
                if self.code[idx + 1..end]
                    .iter()
                    .any(|i| matches!(i, MiniInst::SubCall { .. } | MiniInst::SubCallNamed(_)))
                {
                    has_lb_call = true;
                    break;
                }
            }
        }

        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n_groups];
        let mut visited = vec![false; self.code.len()];
        let mut stack = Vec::new();
        for g in 0..n_groups {
            let Some(entry) = group_pcs[g] else {
                continue;
            };
            visited.fill(false);
            stack.clear();
            stack.push(entry);
            while let Some(pc) = stack.pop() {
                if pc >= self.code.len() || visited[pc] {
                    continue;
                }
                visited[pc] = true;
                let inst = &self.code[pc];
                if let Some(callee) = resolve_callee(inst) {
                    if callee < n_groups && !edges[g].contains(&callee) {
                        edges[g].push(callee);
                    }
                    if has_lb_call {
                        stack.push(pc + 1);
                    }
                    continue;
                }
                match inst {
                    MiniInst::Match => {}
                    MiniInst::SubEnd(eg) => {
                        if *eg != g {
                            stack.push(pc + 1);
                        }
                    }
                    MiniInst::Jump(t) => stack.push(*t),
                    MiniInst::Split(a, b) | MiniInst::AltSplit(a, b) => {
                        stack.push(*a);
                        stack.push(*b);
                    }
                    MiniInst::LoopStep(ls) => {
                        if ls.max != Some(0) {
                            stack.push(ls.body_pc);
                        }
                        if ls.min == 0 || has_lb_call {
                            stack.push(ls.exit_pc);
                        }
                    }
                    MiniInst::CondCap { no_pc, .. }
                    | MiniInst::CondRec { no_pc, .. }
                    | MiniInst::CondCode { no_pc, .. } => {
                        stack.push(pc + 1);
                        stack.push(*no_pc);
                    }
                    MiniInst::CondAssert(ca) => {
                        stack.push(pc + 1);
                        stack.push(ca.cond_end_pc);
                        stack.push(ca.no_pc);
                    }
                    MiniInst::Lookahead { end_pc, .. } | MiniInst::Atomic { end_pc } => {
                        stack.push(pc + 1);
                        stack.push(*end_pc);
                    }
                    MiniInst::Lookbehind(lb) => {
                        stack.push(pc + 1);
                        stack.push(lb.end_pc);
                    }
                    MiniInst::Byte(_)
                    | MiniInst::LiteralTrie(_)
                    | MiniInst::ByteCI { .. }
                    | MiniInst::Char(_)
                    | MiniInst::CharCI { .. }
                    | MiniInst::Any { .. }
                    | MiniInst::Class(_)
                    | MiniInst::SetExpr(_)
                    | MiniInst::Shorthand(_)
                    | MiniInst::ShorthandDefault(_)
                    | MiniInst::ShorthandLocale(_)
                    | MiniInst::UnicodeProp(_, _, _)
                    | MiniInst::Backref { .. } => {
                        if has_lb_call {
                            stack.push(pc + 1);
                        }
                    }
                    MiniInst::AssertDefaultUtf8
                    | MiniInst::AnchorStart { .. }
                    | MiniInst::AnchorEnd { .. }
                    | MiniInst::AnchorAbsStart
                    | MiniInst::AnchorG
                    | MiniInst::AnchorAbsEnd
                    | MiniInst::SetMatchStart
                    | MiniInst::Boundary { .. }
                    | MiniInst::SaveStart(_)
                    | MiniInst::SaveEnd(_)
                    | MiniInst::ClearCaps(_, _)
                    | MiniInst::GroupEntry(_)
                    | MiniInst::LoopInit(_)
                    | MiniInst::VerbAccept
                    | MiniInst::VerbPrune
                    | MiniInst::VerbCommit
                    | MiniInst::VerbThen
                    | MiniInst::VerbSkip(_)
                    | MiniInst::VerbMark(_)
                    | MiniInst::CodeEval { .. } => {
                        stack.push(pc + 1);
                    }
                    MiniInst::VerbFail => {}
                    MiniInst::SubCall { .. } | MiniInst::SubCallNamed(_) => unreachable!(),
                }
            }
        }

        // Only check groups reachable from pc=0 (so unreachable groups inside
        // impossible quantifiers like `((?1)){8,0}` do not trigger compile-time
        // infinite-recursion errors; RT #130561).
        let mut reachable_groups = vec![false; n_groups];
        reachable_groups[0] = true;
        {
            let mut rvis = vec![false; self.code.len()];
            let mut rstack = vec![0usize];
            while let Some(pc) = rstack.pop() {
                if pc >= self.code.len() || rvis[pc] {
                    continue;
                }
                rvis[pc] = true;
                match &self.code[pc] {
                    MiniInst::Match | MiniInst::VerbFail => {}
                    MiniInst::Jump(t) => rstack.push(*t),
                    MiniInst::Split(a, b) | MiniInst::AltSplit(a, b) => {
                        rstack.push(*a);
                        rstack.push(*b);
                    }
                    MiniInst::LoopStep(ls) => {
                        if ls.max != Some(0) {
                            rstack.push(ls.body_pc);
                        }
                        rstack.push(ls.exit_pc);
                    }
                    MiniInst::SubCall { group, target_pc } => {
                        if *group < n_groups {
                            reachable_groups[*group] = true;
                        }
                        rstack.push(*target_pc);
                        rstack.push(pc + 1);
                    }
                    MiniInst::SubCallNamed(sc) => {
                        if let Some(MiniInst::GroupEntry(g)) =
                            self.code.get(sc.1.saturating_sub(1))
                        {
                            if *g < n_groups {
                                reachable_groups[*g] = true;
                            }
                        }
                        rstack.push(sc.1);
                        rstack.push(pc + 1);
                    }
                    MiniInst::GroupEntry(g) => {
                        if *g < n_groups {
                            reachable_groups[*g] = true;
                        }
                        rstack.push(pc + 1);
                    }
                    MiniInst::CondCap { no_pc, .. }
                    | MiniInst::CondRec { no_pc, .. }
                    | MiniInst::CondCode { no_pc, .. } => {
                        rstack.push(pc + 1);
                        rstack.push(*no_pc);
                    }
                    MiniInst::CondAssert(ca) => {
                        rstack.push(pc + 1);
                        rstack.push(ca.cond_end_pc);
                        rstack.push(ca.no_pc);
                    }
                    MiniInst::Lookahead { end_pc, .. } | MiniInst::Atomic { end_pc } => {
                        rstack.push(pc + 1);
                        rstack.push(*end_pc);
                    }
                    MiniInst::Lookbehind(lb) => {
                        rstack.push(pc + 1);
                        rstack.push(lb.end_pc);
                    }
                    _ => rstack.push(pc + 1),
                }
            }
        }

        let mut color = vec![0u8; n_groups];
        for start in 0..n_groups {
            if !reachable_groups[start] || color[start] != 0 || edges[start].is_empty() {
                continue;
            }
            let mut dfs: Vec<(usize, usize)> = vec![(start, 0)];
            color[start] = 1;
            while let Some((u, idx)) = dfs.last_mut() {
                let u = *u;
                if *idx < edges[u].len() {
                    let v = edges[u][*idx];
                    *idx += 1;
                    if color[v] == 1 {
                        return true;
                    }
                    if color[v] == 0 {
                        color[v] = 1;
                        dfs.push((v, 0));
                    }
                } else {
                    color[u] = 2;
                    dfs.pop();
                }
            }
        }
        false
    }

    fn new_state(&self, match_start: usize) -> MiniExecState {
        MiniExecState {
            caps: vec![None; self.num_caps + 1],
            pending: vec![0; self.num_caps + 1],
            open_groups: Vec::new(),
            loop_counts: vec![0; self.num_loops],
            loop_pos: vec![usize::MAX; self.num_loops],
            call_stack: Vec::new(),
            match_start,
            last_closed_capture: None,
            regmark: None,
            mark_pos: Vec::new(),
            last_reg_val: None,
            hit_g_anchor: false,
        }
    }

    pub fn mark_code_eval(&mut self, raw_code_blocks: Vec<(String, bool, bool)>) {
        self.has_code_eval = true;
        self.is_linear = false;
        self.can_memo_fail = false;
        if !raw_code_blocks.is_empty() {
            self.raw_code_blocks = raw_code_blocks;
        }
    }

    pub fn named_groups(&self) -> &[(String, usize)] {
        &self.named_groups
    }

    /// Collect all distinct match end positions starting strictly at `start_byte`,
    /// ordered in Perl backtracking order (first match tried first).
    pub fn find_all_ends_anchored(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
    ) -> Vec<usize> {
        let mut ctx = MatchContext::default();
        self.find_all_ends_anchored_ctx(text, start_byte, capture_names, &mut ctx)
    }

    pub fn find_all_ends_anchored_ctx(
        &self,
        text: &str,
        start_byte: usize,
        _capture_names: &[Option<String>],
        ctx: &mut MatchContext,
    ) -> Vec<usize> {
        if start_byte > text.len() || !text.is_char_boundary(start_byte) || ctx.budget.is_exhausted() {
            return Vec::new();
        }
        let mut fail_memo: HashSet<(u32, u32, u64)> = HashSet::default();
        let mut last_failed_mark: Option<u32> = None;
        let mut state = self.new_state(start_byte);
        let mut collector = (Vec::<usize>::new(), HashSet::<usize>::default());
        let outcome = self.exec_at(
            text,
            0,
            start_byte,
            start_byte,
            &mut state,
            ctx,
            &mut fail_memo,
            &mut last_failed_mark,
            None,
            0,
            0,
            None,
            Some(&mut collector),
        );
        match outcome {
            MiniOutcome::Prune => ctx.postponed_verb = Some(PostponedVerb::Prune),
            MiniOutcome::Commit => ctx.postponed_verb = Some(PostponedVerb::Commit),
            MiniOutcome::Skip(skip_pos) => ctx.postponed_verb = Some(PostponedVerb::Skip(skip_pos)),
            _ => {}
        }
        collector.0
    }

    pub fn find_from(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
    ) -> Option<MiniMatch> {
        self.find_from_with_error(text, start_byte, capture_names).0
    }

    pub fn find_from_with_ctx(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
        ctx: &mut MatchContext,
    ) -> Option<MiniMatch> {
        self.find_from_with_gpos_ctx(text, start_byte, start_byte, capture_names, ctx)
            .0
    }

    pub fn has_g_anchor(&self) -> bool {
        self.has_g_anchor
    }

    pub fn find_from_with_error(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
    ) -> (Option<MiniMatch>, Option<String>) {
        let mut ctx = MatchContext::default();
        self.find_from_with_gpos_ctx(text, start_byte, start_byte, capture_names, &mut ctx)
    }

    pub fn find_from_with_gpos(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        capture_names: &[Option<String>],
    ) -> (Option<MiniMatch>, Option<String>) {
        let mut ctx = MatchContext::default();
        self.find_from_with_gpos_ctx(text, start_byte, g_pos, capture_names, &mut ctx)
    }

    pub fn find_from_with_gpos_ctx(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        capture_names: &[Option<String>],
        ctx: &mut MatchContext,
    ) -> (Option<MiniMatch>, Option<String>) {
        if ctx.budget.is_exhausted() {
            return (None, None);
        }
        let mut fail_memo: HashSet<(u32, u32, u64)> = HashSet::default();
        let mut last_failed_mark: Option<u32> = None;
        if self.anchored_g || self.anchored_start {
            let try_pos = if self.anchored_g {
                if g_pos < start_byte || g_pos > text.len() {
                    return (None, None);
                }
                g_pos
            } else if start_byte == 0 {
                0
            } else {
                return (None, None);
            };
            let mut state = self.new_state(try_pos);
            match self.exec_at(
                text,
                0,
                try_pos,
                g_pos,
                &mut state,
                ctx,
                &mut fail_memo,
                &mut last_failed_mark,
                None,
                0,
                0,
                None,
                None,
            ) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    return (
                        Some(self.build_result(text, state.match_start, end_pos, &state, capture_names)),
                        None,
                    );
                }
                MiniOutcome::Error(msg) => {
                    return (None, Some(msg));
                }
                _ => {
                    return (
                        None,
                        resolve_failed_mark_name(&self.mark_names, last_failed_mark),
                    );
                }
            }
        }

        let hay = text.as_bytes();
        let mut pos = start_byte;
        while pos <= hay.len() {
            let mut state = self.new_state(pos);
            match self.exec_at(
                text,
                0,
                pos,
                g_pos,
                &mut state,
                ctx,
                &mut fail_memo,
                &mut last_failed_mark,
                None,
                0,
                0,
                None,
                None,
            ) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    return (
                        Some(self.build_result(text, state.match_start, end_pos, &state, capture_names)),
                        None,
                    );
                }
                MiniOutcome::Error(msg) => {
                    return (None, Some(msg));
                }
                MiniOutcome::Commit => {
                    break;
                }
                MiniOutcome::Skip(skip_to) => {
                    if ctx.budget.is_exhausted() || pos == hay.len() {
                        break;
                    }
                    let next_step = pos
                        + decode_perl_cp_at(text, hay, pos).map(|(_, l)| l).unwrap_or(1);
                    pos = if skip_to > pos && skip_to <= hay.len() && text.is_char_boundary(skip_to)
                    {
                        skip_to
                    } else {
                        next_step
                    };
                    continue;
                }
                MiniOutcome::Backtrack | MiniOutcome::Prune | MiniOutcome::Then => {}
            }
            if ctx.budget.is_exhausted() || pos == hay.len() {
                break;
            }
            pos += decode_perl_cp_at(text, hay, pos).map(|(_, l)| l).unwrap_or(1);
        }
        (
            None,
            resolve_failed_mark_name(&self.mark_names, last_failed_mark),
        )
    }

    fn code_eval_preflight_impossible(&self, text: &str, start_byte: usize, ctx: &MatchContext) -> bool {
        if self.has_g_anchor {
            return false;
        }
        let mut pc = 0usize;
        let mut min_len = 0usize;
        let mut max_len: Option<usize> = Some(0);
        let mut has_end_anchor = false;
        let mut has_abs_end = false;
        let mut cur_lit: Vec<u8> = Vec::new();
        let mut req_lits: Vec<Vec<u8>> = Vec::new();
        let mut visited = 0usize;
        while pc < self.code.len() && visited < self.code.len() + 4 {
            visited += 1;
            match &self.code[pc] {
                MiniInst::Match => {
                    let rem = text.len().saturating_sub(start_byte);
                    if rem < min_len {
                        return true;
                    }
                    if (self.anchored_start || self.anchored_g)
                        && (has_end_anchor || has_abs_end)
                    {
                        if let Some(mx) = max_len {
                            let allow_nl = has_end_anchor
                                && !has_abs_end
                                && text.as_bytes().last() == Some(&b'\n');
                            if rem > mx + usize::from(allow_nl) {
                                return true;
                            }
                        }
                    }
                    if !cur_lit.is_empty() {
                        req_lits.push(cur_lit);
                    }
                    if !req_lits.is_empty() {
                        let hay = &text.as_bytes()[start_byte..];
                        let mut search_from = 0usize;
                        for needle in &req_lits {
                            if needle.is_empty() {
                                continue;
                            }
                            let Some(rel) = hay[search_from..]
                                .windows(needle.len())
                                .position(|w| w == needle.as_slice())
                            else {
                                return true;
                            };
                            search_from += rel + needle.len();
                        }
                    }
                    return false;
                }
                MiniInst::Jump(target) => {
                    pc = *target;
                    continue;
                }
                MiniInst::Byte(b) => {
                    min_len += 1;
                    max_len = max_len.map(|m| m + 1);
                    cur_lit.push(*b);
                }
                MiniInst::LiteralTrie(trie) => {
                    min_len += trie.min_len;
                    max_len = max_len.map(|m| m + trie.max_len);
                    if !cur_lit.is_empty() {
                        req_lits.push(std::mem::take(&mut cur_lit));
                    }
                }
                MiniInst::ByteCI { fold_mode, .. } => {
                    min_len += 1;
                    max_len = if is_full_unicode_fold(*fold_mode, ctx) {
                        None
                    } else {
                        max_len.map(|m| m + 1)
                    };
                    if !cur_lit.is_empty() {
                        req_lits.push(std::mem::take(&mut cur_lit));
                    }
                }
                MiniInst::Char(c) => {
                    let mut buf = [0u8; 4];
                    let encoded = c.encode_utf8(&mut buf).as_bytes();
                    min_len += encoded.len();
                    max_len = max_len.map(|m| m + encoded.len());
                    cur_lit.extend_from_slice(encoded);
                }
                MiniInst::Any { .. }
                | MiniInst::Class(_)
                | MiniInst::SetExpr(_)
                | MiniInst::Shorthand(_)
                | MiniInst::ShorthandDefault(_)
                | MiniInst::ShorthandLocale(_)
                | MiniInst::UnicodeProp(..) => {
                    min_len += 1;
                    max_len = max_len.map(|m| m + 4);
                    if !cur_lit.is_empty() {
                        req_lits.push(std::mem::take(&mut cur_lit));
                    }
                }
                MiniInst::AnchorStart { multiline: false }
                | MiniInst::AnchorAbsStart
                | MiniInst::AnchorG
                | MiniInst::SaveStart(_)
                | MiniInst::SaveEnd(_)
                | MiniInst::ClearCaps(..)
                | MiniInst::GroupEntry(_)
                | MiniInst::AssertDefaultUtf8
                | MiniInst::SetMatchStart
                | MiniInst::Boundary { .. }
                | MiniInst::VerbMark(_)
                | MiniInst::CodeEval {
                    is_postponed: false,
                    ..
                } => {}
                MiniInst::AnchorEnd { multiline: false } => {
                    has_end_anchor = true;
                }
                MiniInst::AnchorAbsEnd => {
                    has_abs_end = true;
                }
                _ => return false,
            }
            pc += 1;
        }
        false
    }

    pub fn find_from_with_eval(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
        hook: &mut dyn ReEvalHook,
    ) -> Result<(Option<MiniMatch>, Option<String>), String> {
        let mut ctx = MatchContext::default();
        self.find_from_with_eval_gpos_ctx(text, start_byte, start_byte, capture_names, hook, &mut ctx)
    }

    pub fn find_from_with_eval_ctx(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
        hook: &mut dyn ReEvalHook,
        ctx: &mut MatchContext,
    ) -> Result<(Option<MiniMatch>, Option<String>), String> {
        self.find_from_with_eval_gpos_ctx(text, start_byte, start_byte, capture_names, hook, ctx)
    }

    pub fn find_from_with_eval_gpos(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        capture_names: &[Option<String>],
        hook: &mut dyn ReEvalHook,
    ) -> Result<(Option<MiniMatch>, Option<String>), String> {
        let mut ctx = MatchContext::default();
        self.find_from_with_eval_gpos_ctx(text, start_byte, g_pos, capture_names, hook, &mut ctx)
    }

    pub fn find_from_with_eval_gpos_ctx(
        &self,
        text: &str,
        start_byte: usize,
        g_pos: usize,
        capture_names: &[Option<String>],
        hook: &mut dyn ReEvalHook,
        ctx: &mut MatchContext,
    ) -> Result<(Option<MiniMatch>, Option<String>), String> {
        if self.code_eval_preflight_impossible(text, start_byte, ctx) || ctx.budget.is_exhausted() {
            return Ok((None, None));
        }
        let mut fail_memo: HashSet<(u32, u32, u64)> = HashSet::default();
        let mut last_failed_mark: Option<u32> = None;
        let mut eval_ctx = EvalCtx {
            hook,
            depth: 0,
            marks: Vec::new(),
        };
        if self.anchored_g || self.anchored_start {
            let try_pos = if self.anchored_g {
                if g_pos < start_byte || g_pos > text.len() {
                    return Ok((None, None));
                }
                g_pos
            } else if start_byte == 0 {
                0
            } else {
                return Ok((None, None));
            };
            let mut state = self.new_state(try_pos);
            match self.exec_at(
                text,
                0,
                try_pos,
                g_pos,
                &mut state,
                ctx,
                &mut fail_memo,
                &mut last_failed_mark,
                None,
                0,
                0,
                Some(&mut eval_ctx),
                None,
            ) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    for m in eval_ctx.marks.drain(..) {
                        eval_ctx.hook.commit_mark(m);
                    }
                    return Ok((
                        Some(self.build_result(text, state.match_start, end_pos, &state, capture_names)),
                        None,
                    ));
                }
                MiniOutcome::Error(msg) => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                    return Err(msg);
                }
                _ => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                    return Ok((
                        None,
                        resolve_failed_mark_name(&self.mark_names, last_failed_mark),
                    ));
                }
            }
        }

        let hay = text.as_bytes();
        let mut pos = start_byte;
        while pos <= hay.len() {
            let mut state = self.new_state(pos);
            match self.exec_at(
                text,
                0,
                pos,
                g_pos,
                &mut state,
                ctx,
                &mut fail_memo,
                &mut last_failed_mark,
                None,
                0,
                0,
                Some(&mut eval_ctx),
                None,
            ) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    for m in eval_ctx.marks.drain(..) {
                        eval_ctx.hook.commit_mark(m);
                    }
                    return Ok((
                        Some(self.build_result(text, state.match_start, end_pos, &state, capture_names)),
                        None,
                    ));
                }
                MiniOutcome::Error(msg) => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                    return Err(msg);
                }
                MiniOutcome::Commit => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                    break;
                }
                MiniOutcome::Skip(skip_to) => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                    if ctx.budget.is_exhausted() || pos == hay.len() {
                        break;
                    }
                    let next_step = pos
                        + decode_perl_cp_at(text, hay, pos).map(|(_, l)| l).unwrap_or(1);
                    pos = if skip_to > pos && skip_to <= hay.len() && text.is_char_boundary(skip_to)
                    {
                        skip_to
                    } else {
                        next_step
                    };
                    continue;
                }
                MiniOutcome::Backtrack | MiniOutcome::Prune | MiniOutcome::Then => {
                    if let Some(&m) = eval_ctx.marks.first() {
                        eval_ctx.hook.unwind_to(m);
                        eval_ctx.marks.clear();
                    }
                }
            }
            if ctx.budget.is_exhausted() || pos == hay.len() {
                break;
            }
            pos += decode_perl_cp_at(text, hay, pos).map(|(_, l)| l).unwrap_or(1);
        }
        Ok((
            None,
            resolve_failed_mark_name(&self.mark_names, last_failed_mark),
        ))
    }

    fn build_result(
        &self,
        _text: &str,
        start: usize,
        end: usize,
        state: &MiniExecState,
        capture_names: &[Option<String>],
    ) -> MiniMatch {
        let caps = &state.caps;
        let mut captures = Vec::with_capacity(self.num_caps);
        let mut named = Vec::new();
        for i in 1..=self.num_caps {
            let sp = caps.get(i).copied().flatten();
            if !self.has_branch_reset {
                if let Some(Some(name)) = capture_names.get(i - 1) {
                    named.push((name.clone(), i - 1));
                }
            }
            captures.push(sp);
        }
        if self.has_branch_reset {
            for (name, g) in &self.named_groups {
                if *g >= 1 && *g <= self.num_caps {
                    named.push((name.clone(), *g - 1));
                }
            }
        }
        MiniMatch {
            full_span: (start, end),
            captures,
            named,
            last_closed_capture: state.last_closed_capture,
            regmark: state
                .regmark
                .and_then(|idx| self.mark_names.get(idx as usize).cloned()),
            last_reg_val: state.last_reg_val,
        }
    }

    #[inline]
    fn call_stack_sig(stack: &[MiniCallFrame]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for f in stack {
            h ^= f.ret_pc as u64;
            h = h.wrapping_mul(0x100000001b3);
            h ^= (f.group as u64) << 16;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_at(
        &self,
        text: &str,
        mut pc: usize,
        mut pos: usize,
        g_pos: usize,
        state: &mut MiniExecState,
        mctx: &mut MatchContext,
        fail_memo: &mut HashSet<(u32, u32, u64)>,
        last_failed_mark: &mut Option<u32>,
        exact_end: Option<usize>,
        depth: usize,
        base_call_depth: usize,
        mut eval_ctx: Option<&mut EvalCtx<'_>>,
        mut collect_ends: Option<&mut (Vec<usize>, HashSet<usize>)>,
    ) -> MiniOutcome {
        if depth > 256 {
            return MiniOutcome::Backtrack;
        }
        let hay = text.as_bytes();
        let bt_limit: usize = if mctx.max_bt_bytes != 0 {
            mctx.max_bt_bytes
        } else {
            32 * 1024 * 1024
        };
        let outer_bt_bytes = mctx.bt_outer_bytes;
        let mut bt_stack: Vec<MiniBtFrame> = Vec::new();
        let mut trail: Vec<MiniUndo> = Vec::new();
        let mut trail_full_bytes: usize = 0;
        let mut call_stack_bytes: usize = mini_call_stack_bytes(&state.call_stack);
        macro_rules! cur_bt_bytes {
            () => {
                outer_bt_bytes
                    .saturating_add(bt_stack.len().saturating_mul(std::mem::size_of::<MiniBtFrame>()))
                    .saturating_add(trail.len().saturating_mul(std::mem::size_of::<MiniUndo>()))
                    .saturating_add(trail_full_bytes)
                    .saturating_add(call_stack_bytes)
            };
        }
        macro_rules! check_bt_mem {
            () => {{
                if cur_bt_bytes!() > bt_limit {
                    let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                    mctx.oom_error = Some(msg.clone());
                    while let Some(frame) = bt_stack.pop() {
                        if let MiniBtFrame::CodeUndo {
                            mark_len,
                            prev_reg_val,
                            saved_caps,
                        } = frame
                        {
                            unwind_eval_marks(&mut eval_ctx, mark_len);
                            state.last_reg_val = prev_reg_val;
                            if let Some((caps, last_closed)) = saved_caps {
                                state.caps = caps;
                                state.last_closed_capture = last_closed;
                            }
                        }
                    }
                    return MiniOutcome::Error(msg);
                }
            }};
        }
        macro_rules! save_full_state_if_bt {
            () => {{
                if !bt_stack.is_empty() {
                    let b = mini_state_extra_bytes(state);
                    trail_full_bytes = trail_full_bytes.saturating_add(b);
                    trail.push(MiniUndo::FullState(Box::new(state.clone()), b));
                    check_bt_mem!();
                }
            }};
        }
        check_bt_mem!();
        'outer: loop {
            let mut outcome = 'exec: loop {
            if !mctx.budget.charge(1) || pc >= self.code.len() {
                break 'exec MiniOutcome::Backtrack;
            }
            match &self.code[pc] {
                MiniInst::Match => {
                    if state.call_stack.len() > base_call_depth
                        && state.call_stack.last().map(|f| f.group) == Some(0)
                    {
                        let Some(mut frame) = state.call_stack.pop() else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        call_stack_bytes =
                            call_stack_bytes.saturating_sub(mini_call_frame_bytes(&frame));
                        let ret_pc = frame.ret_pc;
                        if !bt_stack.is_empty() {
                            std::mem::swap(&mut state.caps, &mut frame.saved_caps);
                            std::mem::swap(&mut state.pending, &mut frame.saved_pending);
                            std::mem::swap(&mut state.open_groups, &mut frame.saved_open);
                            std::mem::swap(&mut state.loop_counts, &mut frame.saved_loop_counts);
                            std::mem::swap(&mut state.loop_pos, &mut frame.saved_loop_pos);
                            std::mem::swap(
                                &mut state.last_closed_capture,
                                &mut frame.saved_last_closed_capture,
                            );
                            let fb = mini_call_frame_bytes(&frame);
                            trail_full_bytes = trail_full_bytes.saturating_add(fb);
                            trail.push(MiniUndo::CallPop(Box::new(frame), fb));
                            check_bt_mem!();
                        } else {
                            state.caps = frame.saved_caps;
                            state.pending = frame.saved_pending;
                            state.open_groups = frame.saved_open;
                            state.loop_counts = frame.saved_loop_counts;
                            state.loop_pos = frame.saved_loop_pos;
                            state.last_closed_capture = frame.saved_last_closed_capture;
                        }
                        pc = ret_pc;
                        continue;
                    }
                    if let Some(target) = exact_end {
                        if pos == target {
                            return MiniOutcome::Matched(pos);
                        }
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if let Some((out, seen)) = collect_ends.as_deref_mut() {
                        if seen.insert(pos) {
                            out.push(pos);
                        }
                        if out.len() >= 16_384 {
                            return MiniOutcome::Matched(pos);
                        }
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if self.has_g_anchor
                        && !self.anchored_g
                        && state.match_start < g_pos
                        && !state.hit_g_anchor
                    {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if depth == 0
                        && mctx.require_nonempty_at == Some(state.match_start)
                        && pos <= state.match_start
                    {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    return MiniOutcome::Matched(pos);
                }
                MiniInst::Jump(target) => {
                    pc = *target;
                }
                MiniInst::Split(a, b) => {
                    let memo_key =
                        if self.can_memo_fail && exact_end.is_none() && collect_ends.is_none() {
                            let sig = Self::call_stack_sig(&state.call_stack[base_call_depth..]);
                            let k = (pc as u32, pos as u32, sig);
                            if fail_memo.contains(&k) {
                                break 'exec MiniOutcome::Backtrack;
                            }
                            Some(k)
                        } else {
                            None
                        };
                    let pre_marks = eval_ctx_mark_len(&eval_ctx) as u32;
                    if let Some(k) = memo_key {
                        bt_stack.push(MiniBtFrame::FailMemo { key: k });
                    }
                    bt_stack.push(MiniBtFrame::Choice {
                        alt_pc: *b as u32,
                        pos,
                        trail_len: trail.len() as u32,
                        pre_marks,
                        is_alt: false,
                        loop_action: LoopAltAction::None,
                    });
                    check_bt_mem!();
                    pc = *a;
                }
                MiniInst::AltSplit(a, b) => {
                    let memo_key =
                        if self.can_memo_fail && exact_end.is_none() && collect_ends.is_none() {
                            let sig = Self::call_stack_sig(&state.call_stack[base_call_depth..]);
                            let k = (pc as u32, pos as u32, sig);
                            if fail_memo.contains(&k) {
                                break 'exec MiniOutcome::Backtrack;
                            }
                            Some(k)
                        } else {
                            None
                        };
                    let pre_marks = eval_ctx_mark_len(&eval_ctx) as u32;
                    if let Some(k) = memo_key {
                        bt_stack.push(MiniBtFrame::FailMemo { key: k });
                    }
                    bt_stack.push(MiniBtFrame::Choice {
                        alt_pc: *b as u32,
                        pos,
                        trail_len: trail.len() as u32,
                        pre_marks,
                        is_alt: true,
                        loop_action: LoopAltAction::None,
                    });
                    check_bt_mem!();
                    pc = *a;
                }
                MiniInst::SaveStart(g) => {
                    let gi = *g;
                    let track = !bt_stack.is_empty();
                    if gi < state.pending.len() {
                        if track {
                            trail.push(MiniUndo::Pending(gi as u32, state.pending[gi]));
                        }
                        state.pending[gi] = pos;
                    }
                    if track {
                        trail.push(MiniUndo::OpenPush);
                        check_bt_mem!();
                    }
                    state.open_groups.push(gi);
                    pc += 1;
                }
                MiniInst::SaveEnd(g) => {
                    let gi = *g;
                    let track = !bt_stack.is_empty();
                    if gi < state.caps.len() {
                        let st = state.pending[gi];
                        if track {
                            trail.push(MiniUndo::Cap(gi as u32, state.caps[gi]));
                        }
                        state.caps[gi] = Some((st, pos));
                        if gi >= 1 {
                            if track {
                                trail.push(MiniUndo::LastClosed(state.last_closed_capture));
                            }
                            state.last_closed_capture = Some(gi - 1);
                        }
                    }
                    if let Some(p) = state.open_groups.iter().rposition(|&x| x == gi) {
                        if track {
                            trail.push(MiniUndo::OpenRemove(p, gi));
                        }
                        state.open_groups.remove(p);
                    }
                    if track {
                        check_bt_mem!();
                    }
                    pc += 1;
                }
                MiniInst::ClearCaps(lo, hi) => {
                    let end = (*hi).min(state.caps.len().saturating_sub(1));
                    let track = !bt_stack.is_empty();
                    for idx in *lo..=end {
                        if state.caps[idx].is_some() {
                            if track {
                                trail.push(MiniUndo::Cap(idx as u32, state.caps[idx]));
                            }
                            state.caps[idx] = None;
                        }
                    }
                    if track {
                        check_bt_mem!();
                    }
                    pc += 1;
                }
                MiniInst::GroupEntry(_) => {
                    pc += 1;
                }
                MiniInst::SubEnd(g) => {
                    if state.call_stack.len() > base_call_depth
                        && state.call_stack.last().map(|f| f.group) == Some(*g)
                    {
                        let Some(mut frame) = state.call_stack.pop() else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        call_stack_bytes =
                            call_stack_bytes.saturating_sub(mini_call_frame_bytes(&frame));
                        let ret_pc = frame.ret_pc;
                        if !bt_stack.is_empty() {
                            std::mem::swap(&mut state.caps, &mut frame.saved_caps);
                            std::mem::swap(&mut state.pending, &mut frame.saved_pending);
                            std::mem::swap(&mut state.open_groups, &mut frame.saved_open);
                            std::mem::swap(&mut state.loop_counts, &mut frame.saved_loop_counts);
                            std::mem::swap(&mut state.loop_pos, &mut frame.saved_loop_pos);
                            std::mem::swap(
                                &mut state.last_closed_capture,
                                &mut frame.saved_last_closed_capture,
                            );
                            let fb = mini_call_frame_bytes(&frame);
                            trail_full_bytes = trail_full_bytes.saturating_add(fb);
                            trail.push(MiniUndo::CallPop(Box::new(frame), fb));
                            check_bt_mem!();
                        } else {
                            state.caps = frame.saved_caps;
                            state.pending = frame.saved_pending;
                            state.open_groups = frame.saved_open;
                            state.loop_counts = frame.saved_loop_counts;
                            state.loop_pos = frame.saved_loop_pos;
                            state.last_closed_capture = frame.saved_last_closed_capture;
                        }
                        pc = ret_pc;
                    } else {
                        pc += 1;
                    }
                }
                MiniInst::SubCall { group, target_pc } => {
                    if state.call_stack.len() >= 128
                        || state
                            .call_stack
                            .iter()
                            .any(|f| f.group == *group && f.entry_pos == pos)
                    {
                        break 'exec MiniOutcome::Error("Infinite recursion in regex".to_owned());
                    }
                    let est_frame = std::mem::size_of::<MiniCallFrame>()
                        .saturating_add(state.caps.len().saturating_mul(std::mem::size_of::<Option<(usize, usize)>>()))
                        .saturating_add(state.pending.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.open_groups.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.loop_counts.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.loop_pos.len().saturating_mul(std::mem::size_of::<usize>()));
                    if cur_bt_bytes!().saturating_add(est_frame) > bt_limit {
                        let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                        mctx.oom_error = Some(msg.clone());
                        break 'exec MiniOutcome::Error(msg);
                    }
                    let cap_steps = state.caps.len() / 16;
                    if cap_steps > 0 && !mctx.budget.charge(cap_steps) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let frame = MiniCallFrame {
                        ret_pc: pc + 1,
                        group: *group,
                        entry_pos: pos,
                        saved_caps: state.caps.clone(),
                        saved_pending: state.pending.clone(),
                        saved_open: state.open_groups.clone(),
                        saved_loop_counts: state.loop_counts.clone(),
                        saved_loop_pos: state.loop_pos.clone(),
                        saved_last_closed_capture: state.last_closed_capture,
                    };
                    call_stack_bytes = call_stack_bytes.saturating_add(mini_call_frame_bytes(&frame));
                    if !bt_stack.is_empty() {
                        trail.push(MiniUndo::CallPush);
                    }
                    state.call_stack.push(frame);
                    check_bt_mem!();
                    pc = *target_pc;
                }
                MiniInst::SubCallNamed(sc) => {
                    let target_pc = &sc.1;
                    // Patched during compile; find group from target_pc - 1
                    let group = match self.code.get(target_pc.saturating_sub(1)) {
                        Some(MiniInst::GroupEntry(g)) => *g,
                        _ => 0,
                    };
                    if state.call_stack.len() >= 128
                        || state
                            .call_stack
                            .iter()
                            .any(|f| f.group == group && f.entry_pos == pos)
                    {
                        break 'exec MiniOutcome::Error("Infinite recursion in regex".to_owned());
                    }
                    let est_frame = std::mem::size_of::<MiniCallFrame>()
                        .saturating_add(state.caps.len().saturating_mul(std::mem::size_of::<Option<(usize, usize)>>()))
                        .saturating_add(state.pending.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.open_groups.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.loop_counts.len().saturating_mul(std::mem::size_of::<usize>()))
                        .saturating_add(state.loop_pos.len().saturating_mul(std::mem::size_of::<usize>()));
                    if cur_bt_bytes!().saturating_add(est_frame) > bt_limit {
                        let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                        mctx.oom_error = Some(msg.clone());
                        break 'exec MiniOutcome::Error(msg);
                    }
                    let cap_steps = state.caps.len() / 16;
                    if cap_steps > 0 && !mctx.budget.charge(cap_steps) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let frame = MiniCallFrame {
                        ret_pc: pc + 1,
                        group,
                        entry_pos: pos,
                        saved_caps: state.caps.clone(),
                        saved_pending: state.pending.clone(),
                        saved_open: state.open_groups.clone(),
                        saved_loop_counts: state.loop_counts.clone(),
                        saved_loop_pos: state.loop_pos.clone(),
                        saved_last_closed_capture: state.last_closed_capture,
                    };
                    call_stack_bytes = call_stack_bytes.saturating_add(mini_call_frame_bytes(&frame));
                    if !bt_stack.is_empty() {
                        trail.push(MiniUndo::CallPush);
                    }
                    state.call_stack.push(frame);
                    check_bt_mem!();
                    pc = *target_pc;
                }
                MiniInst::LoopInit(slot) => {
                    if !bt_stack.is_empty() {
                        trail.push(MiniUndo::Loop(
                            *slot as u32,
                            state.loop_counts[*slot],
                            state.loop_pos[*slot],
                        ));
                        check_bt_mem!();
                    }
                    state.loop_counts[*slot] = 0;
                    state.loop_pos[*slot] = usize::MAX;
                    pc += 1;
                }
                MiniInst::LoopStep(ls) => {
                    let LoopStepInst {
                        slot,
                        min,
                        max,
                        body_pc,
                        exit_pc,
                        lazy,
                        clear_caps,
                    } = ls.as_ref();
                    let count = state.loop_counts[*slot];
                    let last_pos = state.loop_pos[*slot];
                    if count < *min {
                        if !bt_stack.is_empty() {
                            trail.push(MiniUndo::Loop(*slot as u32, count, last_pos));
                            check_bt_mem!();
                        }
                        state.loop_counts[*slot] = count + 1;
                        state.loop_pos[*slot] = pos;
                        pc = *body_pc;
                        continue;
                    }
                    let at_max = max.map(|mx| count >= mx).unwrap_or(false);
                    let empty_progress = count > *min && pos == last_pos;
                    if at_max || empty_progress {
                        if count == 0 {
                            if let Some((lo, hi)) = *clear_caps {
                                let end = hi.min(state.caps.len().saturating_sub(1));
                                let track = !bt_stack.is_empty();
                                for idx in lo..=end {
                                    if state.caps[idx].is_some() {
                                        if track {
                                            trail.push(MiniUndo::Cap(idx as u32, state.caps[idx]));
                                        }
                                        state.caps[idx] = None;
                                    }
                                }
                                if track {
                                    check_bt_mem!();
                                }
                            }
                        }
                        pc = *exit_pc;
                        continue;
                    }
                    let memo_key = if self.can_memo_fail && exact_end.is_none() && max.is_none() {
                        let sig = Self::call_stack_sig(&state.call_stack[base_call_depth..]);
                        let k = (pc as u32, pos as u32, sig);
                        if fail_memo.contains(&k) {
                            break 'exec MiniOutcome::Backtrack;
                        }
                        Some(k)
                    } else {
                        None
                    };
                    let pre_marks = eval_ctx_mark_len(&eval_ctx) as u32;
                    let trail_len = trail.len() as u32;
                    if let Some(k) = memo_key {
                        bt_stack.push(MiniBtFrame::FailMemo { key: k });
                    }
                    if *lazy {
                        bt_stack.push(MiniBtFrame::Choice {
                            alt_pc: *body_pc as u32,
                            pos,
                            trail_len,
                            pre_marks,
                            is_alt: false,
                            loop_action: LoopAltAction::IncLoop {
                                slot: *slot,
                                next_count: count + 1,
                                pos,
                            },
                        });
                        if count == 0 {
                            if let Some((lo, hi)) = *clear_caps {
                                let end = hi.min(state.caps.len().saturating_sub(1));
                                for idx in lo..=end {
                                    if state.caps[idx].is_some() {
                                        trail.push(MiniUndo::Cap(idx as u32, state.caps[idx]));
                                        state.caps[idx] = None;
                                    }
                                }
                            }
                        }
                        check_bt_mem!();
                        pc = *exit_pc;
                    } else {
                        let loop_action = if count == 0 {
                            clear_caps
                                .map(|(lo, hi)| LoopAltAction::ClearCaps { lo, hi })
                                .unwrap_or(LoopAltAction::None)
                        } else {
                            LoopAltAction::None
                        };
                        bt_stack.push(MiniBtFrame::Choice {
                            alt_pc: *exit_pc as u32,
                            pos,
                            trail_len,
                            pre_marks,
                            is_alt: false,
                            loop_action,
                        });
                        trail.push(MiniUndo::Loop(*slot as u32, count, last_pos));
                        check_bt_mem!();
                        state.loop_counts[*slot] = count + 1;
                        state.loop_pos[*slot] = pos;
                        pc = *body_pc;
                    }
                }
                MiniInst::Byte(b) => {
                    if pos < hay.len() && hay[pos] == *b {
                        pos += 1;
                        pc += 1;
                    } else {
                        break 'exec MiniOutcome::Backtrack;
                    }
                }
                MiniInst::LiteralTrie(trie) => {
                    if let Some(next_pos) = trie.match_at(hay, pos) {
                        pos = next_pos;
                        pc += 1;
                    } else {
                        break 'exec MiniOutcome::Backtrack;
                    }
                }
                MiniInst::ByteCI { b, fold_mode } => {
                    if pos >= hay.len() {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if hay[pos] < 0x80 {
                        if hay[pos].eq_ignore_ascii_case(b) {
                            pos += 1;
                            pc += 1;
                        } else {
                            break 'exec MiniOutcome::Backtrack;
                        }
                    } else if is_full_unicode_fold(*fold_mode, mctx) {
                        let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
                            if chars_eq_ci(*b as char, ch, FoldMode::Default, mctx) {
                                pos += len;
                                pc += 1;
                                continue;
                            }
                        }
                        break 'exec MiniOutcome::Backtrack;
                    } else {
                        break 'exec MiniOutcome::Backtrack;
                    }
                }
                MiniInst::Char(c) => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    if cp == (*c as u64) {
                        pos += len;
                        pc += 1;
                    } else {
                        break 'exec MiniOutcome::Backtrack;
                    }
                }
                MiniInst::CharCI { ch: target, fold_mode } => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
                        if chars_eq_ci(*target, ch, *fold_mode, mctx) {
                            pos += len;
                            pc += 1;
                            continue;
                        }
                    }
                    break 'exec MiniOutcome::Backtrack;
                }
                MiniInst::Any { dotall } => {
                    if pos >= hay.len() {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if !*dotall && b0 == b'\n' {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if b0 < 0x80 {
                        pos += 1;
                    } else {
                        let Some((_, len)) = decode_perl_cp_at(text, hay, pos) else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        pos += len;
                    }
                    pc += 1;
                }
                MiniInst::Class(cls) => {
                    if pos >= hay.len() {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if b0 < 0x80 {
                        if cls.matches_char(b0 as char, mctx) {
                            pos += 1;
                            pc += 1;
                        } else {
                            break 'exec MiniOutcome::Backtrack;
                        }
                    } else {
                        let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        if cls.matches_cp(cp, mctx) {
                            pos += len;
                            pc += 1;
                        } else {
                            break 'exec MiniOutcome::Backtrack;
                        }
                    }
                }
                MiniInst::SetExpr(expr) => {
                    if pos >= hay.len() {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if b0 < 0x80 {
                        if expr.matches_char(b0 as char, mctx) {
                            pos += 1;
                            pc += 1;
                        } else {
                            break 'exec MiniOutcome::Backtrack;
                        }
                    } else {
                        let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        if expr.matches_cp(cp, mctx) {
                            pos += len;
                            pc += 1;
                        } else {
                            break 'exec MiniOutcome::Backtrack;
                        }
                    }
                }
                MiniInst::Shorthand(sh) => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    if !match_shorthand_cp_utf8(cp, *sh, false, mctx.default_match_is_utf8) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pos += len;
                    pc += 1;
                }
                MiniInst::ShorthandDefault(sh) => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    if !match_shorthand_cp_utf8(cp, *sh, true, mctx.default_match_is_utf8) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pos += len;
                    pc += 1;
                }
                MiniInst::ShorthandLocale(sh) => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    if !match_shorthand_cp_locale(cp, *sh, mctx.locale_is_utf8) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pos += len;
                    pc += 1;
                }
                MiniInst::UnicodeProp(kind, neg, ci) => {
                    let Some((cp, len)) = decode_perl_cp_at(text, hay, pos) else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    let ok = match_mini_prop_cp(cp, *kind, *ci, Some(mctx));
                    if ok == *neg {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pos += len;
                    pc += 1;
                }
                MiniInst::AssertDefaultUtf8 => {
                    if !mctx.default_match_is_utf8 {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorStart { multiline } => {
                    // Perl `/m` `^` matches at start of string OR after `\n` (NOT at EOF after trailing `\n`).
                    let ok = pos == 0
                        || (*multiline && pos > 0 && pos < hay.len() && hay[pos - 1] == b'\n');
                    if !ok {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorEnd { multiline } => {
                    let ok = if *multiline {
                        pos == hay.len() || hay[pos] == b'\n'
                    } else {
                        pos == hay.len() || (hay[pos] == b'\n' && pos + 1 == hay.len())
                    };
                    if !ok {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorAbsStart => {
                    if pos != 0 {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorG => {
                    if pos != g_pos {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if !state.hit_g_anchor {
                        if !bt_stack.is_empty() {
                            trail.push(MiniUndo::HitG(false));
                            check_bt_mem!();
                        }
                        state.hit_g_anchor = true;
                    }
                    pc += 1;
                }
                MiniInst::AnchorAbsEnd => {
                    if pos != hay.len() {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::SetMatchStart => {
                    if !bt_stack.is_empty() {
                        trail.push(MiniUndo::MatchStart(state.match_start));
                        check_bt_mem!();
                    }
                    state.match_start = pos;
                    pc += 1;
                }
                MiniInst::Boundary { kind, negated } => {
                    let is_b = check_boundary(text, hay, pos, *kind, mctx);
                    if is_b == *negated {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::Backref {
                    group,
                    ci,
                    fold_mode,
                } => {
                    let Some((cs, ce)) = state.caps.get(*group).copied().flatten() else {
                        break 'exec MiniOutcome::Backtrack;
                    };
                    let sub = &text[cs..ce];
                    if *ci {
                        if text.is_ascii() {
                            if hay.len() - pos < sub.len()
                                || !hay[pos..pos + sub.len()].eq_ignore_ascii_case(sub.as_bytes())
                            {
                                break 'exec MiniOutcome::Backtrack;
                            }
                            pos += sub.len();
                        } else {
                            let Some(next_pos) =
                                match_backref_ci_full(text, pos, sub, *fold_mode, mctx)
                            else {
                                break 'exec MiniOutcome::Backtrack;
                            };
                            pos = next_pos;
                        }
                    } else {
                        if !hay[pos..].starts_with(sub.as_bytes()) {
                            break 'exec MiniOutcome::Backtrack;
                        }
                        pos += sub.len();
                    }
                    pc += 1;
                }
                MiniInst::Lookahead { neg, end_pc } => {
                    let tmp_bytes = mini_state_extra_bytes(state);
                    let child_outer = cur_bt_bytes!().saturating_add(tmp_bytes);
                    if child_outer > bt_limit {
                        let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                        mctx.oom_error = Some(msg.clone());
                        break 'exec MiniOutcome::Error(msg);
                    }
                    let cap_steps = state.caps.len() / 16;
                    if cap_steps > 0 && !mctx.budget.charge(cap_steps) {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    let mut tmp = state.clone();
                    let sub_base = tmp.call_stack.len();
                    let mut sub_memo = HashSet::default();
                    let mut scratch_mark: Option<u32> = None;
                    let mark_slot = if *neg { &mut scratch_mark } else { &mut *last_failed_mark };
                    let pre_marks = eval_ctx_mark_len(&eval_ctx);
                    let prev_outer = mctx.bt_outer_bytes;
                    mctx.bt_outer_bytes = child_outer;
                    let exec_res = self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        &mut tmp,
                        mctx,
                        &mut sub_memo,
                        mark_slot,
                        None,
                        depth + 1,
                        sub_base,
                        eval_ctx.as_deref_mut(),
                        None,
                    );
                    mctx.bt_outer_bytes = prev_outer;
                    let matched = match exec_res {
                        MiniOutcome::Error(e) => break 'exec MiniOutcome::Error(e),
                        MiniOutcome::Matched(_) | MiniOutcome::Accepted(_) => true,
                        _ => false,
                    };
                    if *neg {
                        if matched {
                            unwind_eval_marks(&mut eval_ctx, pre_marks);
                            break 'exec MiniOutcome::Backtrack;
                        }
                    } else {
                        if !matched {
                            unwind_eval_marks(&mut eval_ctx, pre_marks);
                            break 'exec MiniOutcome::Backtrack;
                        }
                        save_full_state_if_bt!();
                        state.caps = tmp.caps;
                        state.pending = tmp.pending;
                        state.last_closed_capture = tmp.last_closed_capture;
                        state.regmark = tmp.regmark;
                        state.mark_pos = tmp.mark_pos;
                        state.last_reg_val = tmp.last_reg_val;
                        if tmp.hit_g_anchor {
                            state.hit_g_anchor = true;
                        }
                    }
                    pc = *end_pc + 1;
                }
                MiniInst::Lookbehind(lb) => {
                    let LookbehindInst {
                        neg,
                        min_len,
                        max_len,
                        end_pc,
                    } = lb.as_ref();
                    let mut matched = false;
                    let pre_marks = eval_ctx_mark_len(&eval_ctx);
                    if pos >= *min_len {
                        let min_start = match *max_len {
                            Some(mx) => pos.saturating_sub(mx),
                            None => 0,
                        };
                        let max_start = pos - *min_len;
                        let mut cand = min_start;
                        let mut sub_memo = HashSet::default();
                        let mut scratch_mark: Option<u32> = None;
                        while cand <= max_start {
                            if text.is_char_boundary(cand) {
                                let tmp_bytes = mini_state_extra_bytes(state);
                                let child_outer = cur_bt_bytes!().saturating_add(tmp_bytes);
                                if child_outer > bt_limit {
                                    let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                                    mctx.oom_error = Some(msg.clone());
                                    break 'exec MiniOutcome::Error(msg);
                                }
                                let mut tmp = state.clone();
                                let sub_base = tmp.call_stack.len();
                                let mark_slot = if *neg { &mut scratch_mark } else { &mut *last_failed_mark };
                                let prev_outer = mctx.bt_outer_bytes;
                                mctx.bt_outer_bytes = child_outer;
                                let exec_res = self.exec_at(
                                    text,
                                    pc + 1,
                                    cand,
                                    g_pos,
                                    &mut tmp,
                                    mctx,
                                    &mut sub_memo,
                                    mark_slot,
                                    Some(pos),
                                    depth + 1,
                                    sub_base,
                                    eval_ctx.as_deref_mut(),
                                    None,
                                );
                                mctx.bt_outer_bytes = prev_outer;
                                match exec_res {
                                    MiniOutcome::Error(e) => break 'exec MiniOutcome::Error(e),
                                    MiniOutcome::Matched(_) | MiniOutcome::Accepted(_) => {
                                        matched = true;
                                        if !*neg {
                                            save_full_state_if_bt!();
                                            state.caps = tmp.caps;
                                            state.pending = tmp.pending;
                                            state.last_closed_capture = tmp.last_closed_capture;
                                            state.regmark = tmp.regmark;
                                            state.mark_pos = tmp.mark_pos;
                                            state.last_reg_val = tmp.last_reg_val;
                                            if tmp.hit_g_anchor {
                                                state.hit_g_anchor = true;
                                            }
                                        }
                                        break;
                                    }
                                    _ => {
                                        unwind_eval_marks(&mut eval_ctx, pre_marks);
                                    }
                                }
                            }
                            cand += 1;
                        }
                    }
                    if matched == *neg {
                        unwind_eval_marks(&mut eval_ctx, pre_marks);
                        break 'exec MiniOutcome::Backtrack;
                    }
                    pc = *end_pc + 1;
                }
                MiniInst::Atomic { end_pc } => {
                    save_full_state_if_bt!();
                    let sub_base = state.call_stack.len();
                    let mut sub_memo = HashSet::default();
                    let prev_outer = mctx.bt_outer_bytes;
                    mctx.bt_outer_bytes = cur_bt_bytes!();
                    let exec_res = self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        mctx,
                        &mut sub_memo,
                        last_failed_mark,
                        None,
                        depth + 1,
                        sub_base,
                        eval_ctx.as_deref_mut(),
                        None,
                    );
                    mctx.bt_outer_bytes = prev_outer;
                    call_stack_bytes = mini_call_stack_bytes(&state.call_stack);
                    match exec_res {
                        MiniOutcome::Matched(new_pos) | MiniOutcome::Accepted(new_pos) => {
                            pos = new_pos;
                            pc = *end_pc + 1;
                        }
                        other => break 'exec other,
                    }
                }
                MiniInst::CondCap { group, no_pc } => {
                    let is_set = state.caps.get(*group).copied().flatten().is_some();
                    if is_set {
                        pc += 1;
                    } else {
                        pc = *no_pc;
                    }
                }
                MiniInst::CondRec {
                    target_group,
                    no_pc,
                } => {
                    let in_rec = match *target_group {
                        None => !state.call_stack.is_empty(),
                        Some(g) => state.call_stack.iter().any(|f| f.group == g),
                    };
                    if in_rec {
                        pc += 1;
                    } else {
                        pc = *no_pc;
                    }
                }
                MiniInst::CondAssert(ca) => {
                    let CondAssertInst {
                        cond_end_pc,
                        neg,
                        is_lookbehind,
                        lb_min,
                        lb_max,
                        no_pc,
                    } = ca.as_ref();
                    let mut cond_ok = false;
                    let mut sub_memo = HashSet::default();
                    let mut scratch_mark: Option<u32> = None;
                    let pre_marks = eval_ctx_mark_len(&eval_ctx);
                    if *is_lookbehind {
                        if pos >= *lb_min {
                            let min_start = match *lb_max {
                                Some(mx) => pos.saturating_sub(mx),
                                None => 0,
                            };
                            let max_start = pos - *lb_min;
                            let mut cand = min_start;
                            while cand <= max_start {
                                if text.is_char_boundary(cand) {
                                    let tmp_bytes = mini_state_extra_bytes(state);
                                    let child_outer = cur_bt_bytes!().saturating_add(tmp_bytes);
                                    if child_outer > bt_limit {
                                        let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                                        mctx.oom_error = Some(msg.clone());
                                        break 'exec MiniOutcome::Error(msg);
                                    }
                                    let mut tmp = state.clone();
                                    let sub_base = tmp.call_stack.len();
                                    let mark_slot = if *neg { &mut scratch_mark } else { &mut *last_failed_mark };
                                    let prev_outer = mctx.bt_outer_bytes;
                                    mctx.bt_outer_bytes = child_outer;
                                    let exec_res = self.exec_at(
                                        text,
                                        pc + 1,
                                        cand,
                                        g_pos,
                                        &mut tmp,
                                        mctx,
                                        &mut sub_memo,
                                        mark_slot,
                                        Some(pos),
                                        depth + 1,
                                        sub_base,
                                        eval_ctx.as_deref_mut(),
                                        None,
                                    );
                                    mctx.bt_outer_bytes = prev_outer;
                                    match exec_res {
                                        MiniOutcome::Error(e) => break 'exec MiniOutcome::Error(e),
                                        MiniOutcome::Matched(_) | MiniOutcome::Accepted(_) => {
                                            cond_ok = true;
                                            if !*neg {
                                                save_full_state_if_bt!();
                                                state.caps = tmp.caps;
                                                state.pending = tmp.pending;
                                                state.last_closed_capture = tmp.last_closed_capture;
                                                state.regmark = tmp.regmark;
                                                state.mark_pos = tmp.mark_pos;
                                                state.last_reg_val = tmp.last_reg_val;
                                            }
                                            break;
                                        }
                                        _ => {
                                            unwind_eval_marks(&mut eval_ctx, pre_marks);
                                        }
                                    }
                                }
                                cand += 1;
                            }
                        }
                    } else {
                        let tmp_bytes = mini_state_extra_bytes(state);
                        let child_outer = cur_bt_bytes!().saturating_add(tmp_bytes);
                        if child_outer > bt_limit {
                            let msg = "Out of memory: regex backtrack memory limit exceeded\n".to_owned();
                            mctx.oom_error = Some(msg.clone());
                            break 'exec MiniOutcome::Error(msg);
                        }
                        let mut tmp = state.clone();
                        let sub_base = tmp.call_stack.len();
                        let mark_slot = if *neg { &mut scratch_mark } else { &mut *last_failed_mark };
                        let prev_outer = mctx.bt_outer_bytes;
                        mctx.bt_outer_bytes = child_outer;
                        let exec_res = self.exec_at(
                            text,
                            pc + 1,
                            pos,
                            g_pos,
                            &mut tmp,
                            mctx,
                            &mut sub_memo,
                            mark_slot,
                            None,
                            depth + 1,
                            sub_base,
                            eval_ctx.as_deref_mut(),
                            None,
                        );
                        mctx.bt_outer_bytes = prev_outer;
                        match exec_res {
                            MiniOutcome::Error(e) => break 'exec MiniOutcome::Error(e),
                            MiniOutcome::Matched(_) | MiniOutcome::Accepted(_) => {
                                cond_ok = true;
                                if !*neg {
                                    save_full_state_if_bt!();
                                    state.caps = tmp.caps;
                                    state.pending = tmp.pending;
                                    state.last_closed_capture = tmp.last_closed_capture;
                                    state.regmark = tmp.regmark;
                                    state.mark_pos = tmp.mark_pos;
                                    state.last_reg_val = tmp.last_reg_val;
                                }
                            }
                            _ => {
                                unwind_eval_marks(&mut eval_ctx, pre_marks);
                            }
                        }
                    }
                    let branch_yes = cond_ok != *neg;
                    if branch_yes {
                        pc = *cond_end_pc + 1;
                    } else {
                        if cond_ok && *neg {
                            unwind_eval_marks(&mut eval_ctx, pre_marks);
                        }
                        pc = *no_pc;
                    }
                }
                MiniInst::CodeEval { idx, is_postponed } => {
                    let Some(ctx) = eval_ctx.as_deref_mut() else {
                        break 'exec MiniOutcome::Error(
                            "Dynamic regex code execution (?{...}) requires eval hook".to_owned(),
                        );
                    };
                    ctx.depth += 1;
                    if ctx.depth > 64 {
                        ctx.depth -= 1;
                        break 'exec MiniOutcome::Error(
                            "Dynamic regex recursion depth exceeded (max 64)".to_owned(),
                        );
                    }
                    let cap_end = (self.num_caps + 1).min(state.caps.len());
                    let regmark_str = state
                        .regmark
                        .and_then(|id| self.mark_names.get(id as usize).map(|s| s.as_str()));
                    let prev_eval_last_closed = mctx.eval_last_closed_capture;
                    let prev_postponed_armed = mctx.postponed_collect_armed;
                    let prev_postponed_ends = mctx.postponed_ends.take();
                    let prev_postponed_verb = mctx.postponed_verb.take();
                    mctx.eval_last_closed_capture = state.last_closed_capture;
                    mctx.postponed_collect_armed = false;
                    let step = match ctx.hook.eval_block(
                        *idx,
                        *is_postponed,
                        false,
                        text,
                        pos,
                        state.match_start,
                        &state.caps[1..cap_end],
                        regmark_str,
                    ) {
                        Ok(s) => {
                            ctx.depth -= 1;
                            s
                        }
                        Err(e) => {
                            mctx.eval_last_closed_capture = prev_eval_last_closed;
                            mctx.postponed_collect_armed = prev_postponed_armed;
                            mctx.postponed_ends = prev_postponed_ends;
                            mctx.postponed_verb = prev_postponed_verb;
                            ctx.depth -= 1;
                            break 'exec MiniOutcome::Error(e);
                        }
                    };
                    mctx.eval_last_closed_capture = prev_eval_last_closed;
                    mctx.postponed_collect_armed = prev_postponed_armed;
                    mctx.postponed_ends = prev_postponed_ends;
                    mctx.postponed_verb = prev_postponed_verb;
                    let mark_len = ctx.marks.len();
                    ctx.marks.push(step.undo_mark);
                    let prev_reg_val = state.last_reg_val;
                    if let Some(id) = step.new_reg_val_id {
                        state.last_reg_val = Some(id);
                    }
                    if *is_postponed {
                        if let Some(tok) = step.postponed_token {
                            ctx.depth += 1;
                            if ctx.depth > 64 {
                                ctx.depth -= 1;
                                state.last_reg_val = prev_reg_val;
                                unwind_eval_marks(&mut eval_ctx, mark_len);
                                break 'exec MiniOutcome::Error(
                                    "Dynamic regex recursion depth exceeded (max 64)".to_owned(),
                                );
                            }
                            let keep_marks = ctx.marks.len();
                            let saved_armed = mctx.postponed_collect_armed;
                            let saved_ends = mctx.postponed_ends.take();
                            let saved_verb = mctx.postponed_verb.take();
                            let saved_req_nonempty = mctx.require_nonempty_at.take();
                            mctx.postponed_collect_armed = true;
                            let post_res = ctx.hook.match_postponed_all(tok, text, pos, g_pos, mctx);
                            let collected_ends = mctx.postponed_ends.take();
                            let collected_verb = mctx.postponed_verb.take();
                            mctx.postponed_collect_armed = saved_armed;
                            mctx.postponed_ends = saved_ends;
                            mctx.postponed_verb = saved_verb;
                            mctx.require_nonempty_at = saved_req_nonempty;
                            ctx.depth -= 1;
                            if mctx.budget.is_exhausted() {
                                state.last_reg_val = prev_reg_val;
                                unwind_eval_marks(&mut eval_ctx, mark_len);
                                break 'exec MiniOutcome::Backtrack;
                            }
                            match post_res {
                                Ok(alts) => {
                                    // Prefer direct `match_postponed_all` results when the host VM
                                    // returned multiple alternatives; otherwise use collected
                                    // anchored ends from the default `match_postponed` path.
                                    let end_positions: Vec<usize> = if alts.len() > 1 {
                                        alts.into_iter().map(|(e, _)| e).collect()
                                    } else if let Some(ends) = collected_ends {
                                        ends
                                    } else {
                                        alts.into_iter().map(|(e, _)| e).collect()
                                    };
                                    if let Some((&first_end, rest_ends)) =
                                        end_positions.split_first()
                                    {
                                        // Perl 5 capture isolation: captures inside `(??{...})`
                                        // do NOT overwrite the outer pattern's `$1..$N` or `$^N`.
                                        bt_stack.push(MiniBtFrame::CodeUndo {
                                            mark_len,
                                            prev_reg_val,
                                            saved_caps: None,
                                        });
                                        if let Some(verb) = collected_verb {
                                            match verb {
                                                PostponedVerb::Prune => {
                                                    bt_stack.push(MiniBtFrame::VerbPrune);
                                                }
                                                PostponedVerb::Commit => {
                                                    bt_stack.push(MiniBtFrame::VerbCommit);
                                                }
                                                PostponedVerb::Skip(skip_pos) => {
                                                    bt_stack.push(MiniBtFrame::VerbSkip {
                                                        skip_pos,
                                                    });
                                                }
                                            }
                                        }
                                        let cur_trail_len = trail.len() as u32;
                                        for &alt_end in rest_ends.iter().rev() {
                                            bt_stack.push(MiniBtFrame::Choice {
                                                alt_pc: (pc + 1) as u32,
                                                pos: alt_end,
                                                trail_len: cur_trail_len,
                                                pre_marks: keep_marks as u32,
                                                is_alt: false,
                                                loop_action: LoopAltAction::None,
                                            });
                                        }
                                        check_bt_mem!();
                                        pc += 1;
                                        pos = first_end;
                                        continue 'exec;
                                    }
                                    state.last_reg_val = prev_reg_val;
                                    unwind_eval_marks(&mut eval_ctx, mark_len);
                                    break 'exec MiniOutcome::Backtrack;
                                }
                                Err(e) => {
                                    state.last_reg_val = prev_reg_val;
                                    unwind_eval_marks(&mut eval_ctx, mark_len);
                                    break 'exec MiniOutcome::Error(e);
                                }
                            }
                        } else if !step.truthy {
                            state.last_reg_val = prev_reg_val;
                            unwind_eval_marks(&mut eval_ctx, mark_len);
                            break 'exec MiniOutcome::Backtrack;
                        }
                    }
                    bt_stack.push(MiniBtFrame::CodeUndo {
                        mark_len,
                        prev_reg_val,
                        saved_caps: None,
                    });
                    pc += 1;
                }
                MiniInst::CondCode { idx, no_pc } => {
                    let Some(ctx) = eval_ctx.as_deref_mut() else {
                        break 'exec MiniOutcome::Error(
                            "Dynamic regex code execution (?{...}) requires eval hook".to_owned(),
                        );
                    };
                    ctx.depth += 1;
                    if ctx.depth > 64 {
                        ctx.depth -= 1;
                        break 'exec MiniOutcome::Error(
                            "Dynamic regex recursion depth exceeded (max 64)".to_owned(),
                        );
                    }
                    let is_postponed = self
                        .raw_code_blocks
                        .get(*idx as usize)
                        .map(|b| b.1)
                        .unwrap_or(false);
                    let cap_end = (self.num_caps + 1).min(state.caps.len());
                    let regmark_str = state
                        .regmark
                        .and_then(|id| self.mark_names.get(id as usize).map(|s| s.as_str()));
                    let prev_eval_last_closed = mctx.eval_last_closed_capture;
                    let prev_postponed_armed = mctx.postponed_collect_armed;
                    let prev_postponed_ends = mctx.postponed_ends.take();
                    let prev_postponed_verb = mctx.postponed_verb.take();
                    mctx.eval_last_closed_capture = state.last_closed_capture;
                    mctx.postponed_collect_armed = false;
                    let step = match ctx.hook.eval_block(
                        *idx,
                        is_postponed,
                        true,
                        text,
                        pos,
                        state.match_start,
                        &state.caps[1..cap_end],
                        regmark_str,
                    ) {
                        Ok(s) => {
                            ctx.depth -= 1;
                            s
                        }
                        Err(e) => {
                            mctx.eval_last_closed_capture = prev_eval_last_closed;
                            mctx.postponed_collect_armed = prev_postponed_armed;
                            mctx.postponed_ends = prev_postponed_ends;
                            mctx.postponed_verb = prev_postponed_verb;
                            ctx.depth -= 1;
                            break 'exec MiniOutcome::Error(e);
                        }
                    };
                    mctx.eval_last_closed_capture = prev_eval_last_closed;
                    mctx.postponed_collect_armed = prev_postponed_armed;
                    mctx.postponed_ends = prev_postponed_ends;
                    mctx.postponed_verb = prev_postponed_verb;
                    let mark_len = ctx.marks.len();
                    ctx.marks.push(step.undo_mark);
                    let prev_reg_val = state.last_reg_val;
                    if let Some(id) = step.new_reg_val_id {
                        state.last_reg_val = Some(id);
                    }
                    // Perl 5 semantics: if condition was truthy and `yes` branch fails,
                    // do NOT fall into the `no` branch.
                    let target_pc = if step.truthy { pc + 1 } else { *no_pc };
                    bt_stack.push(MiniBtFrame::CodeUndo {
                        mark_len,
                        prev_reg_val,
                        saved_caps: None,
                    });
                    pc = target_pc;
                }
                MiniInst::VerbMark(idx) => {
                    let track = !bt_stack.is_empty();
                    if track {
                        trail.push(MiniUndo::Regmark(state.regmark));
                    }
                    state.regmark = Some(*idx);
                    if let Some((entry_idx, entry)) = state
                        .mark_pos
                        .iter_mut()
                        .enumerate()
                        .find(|(_, (id, _))| *id == *idx)
                    {
                        if track {
                            trail.push(MiniUndo::MarkPosSet(entry_idx, entry.1));
                        }
                        entry.1 = pos;
                    } else {
                        if track {
                            trail.push(MiniUndo::MarkPosPush);
                        }
                        state.mark_pos.push((*idx, pos));
                    }
                    if track {
                        check_bt_mem!();
                    }
                    *last_failed_mark = Some(*idx);
                    pc += 1;
                }
                MiniInst::VerbFail => {
                    break 'exec MiniOutcome::Backtrack;
                }
                MiniInst::VerbAccept => {
                    if state.call_stack.len() > base_call_depth {
                        let Some(mut frame) = state.call_stack.pop() else {
                            break 'exec MiniOutcome::Backtrack;
                        };
                        call_stack_bytes =
                            call_stack_bytes.saturating_sub(mini_call_frame_bytes(&frame));
                        let ret_pc = frame.ret_pc;
                        if !bt_stack.is_empty() {
                            std::mem::swap(&mut state.caps, &mut frame.saved_caps);
                            std::mem::swap(&mut state.pending, &mut frame.saved_pending);
                            std::mem::swap(&mut state.open_groups, &mut frame.saved_open);
                            std::mem::swap(&mut state.loop_counts, &mut frame.saved_loop_counts);
                            std::mem::swap(&mut state.loop_pos, &mut frame.saved_loop_pos);
                            std::mem::swap(
                                &mut state.last_closed_capture,
                                &mut frame.saved_last_closed_capture,
                            );
                            let fb = mini_call_frame_bytes(&frame);
                            trail_full_bytes = trail_full_bytes.saturating_add(fb);
                            trail.push(MiniUndo::CallPop(Box::new(frame), fb));
                            check_bt_mem!();
                        } else {
                            state.caps = frame.saved_caps;
                            state.pending = frame.saved_pending;
                            state.open_groups = frame.saved_open;
                            state.loop_counts = frame.saved_loop_counts;
                            state.loop_pos = frame.saved_loop_pos;
                            state.last_closed_capture = frame.saved_last_closed_capture;
                        }
                        pc = ret_pc;
                        continue;
                    }
                    // Close all currently open capturing groups from innermost to outermost at `pos`!
                    let track = !bt_stack.is_empty();
                    for &g in state.open_groups.iter().rev() {
                        if g < state.caps.len() {
                            if track {
                                trail.push(MiniUndo::Cap(g as u32, state.caps[g]));
                            }
                            state.caps[g] = Some((state.pending[g], pos));
                            if g >= 1 {
                                if track {
                                    trail.push(MiniUndo::LastClosed(state.last_closed_capture));
                                }
                                state.last_closed_capture = Some(g - 1);
                            }
                        }
                    }
                    if track {
                        check_bt_mem!();
                    }
                    if let Some((out, seen)) = collect_ends.as_deref_mut() {
                        if seen.insert(pos) {
                            out.push(pos);
                        }
                        if out.len() >= 16_384 {
                            return MiniOutcome::Accepted(pos);
                        }
                        break 'exec MiniOutcome::Backtrack;
                    }
                    if depth == 0
                        && mctx.require_nonempty_at == Some(state.match_start)
                        && pos <= state.match_start
                    {
                        break 'exec MiniOutcome::Backtrack;
                    }
                    return MiniOutcome::Accepted(pos);
                }
                MiniInst::VerbPrune => {
                    bt_stack.push(MiniBtFrame::VerbPrune);
                    pc += 1;
                }
                MiniInst::VerbCommit => {
                    bt_stack.push(MiniBtFrame::VerbCommit);
                    pc += 1;
                }
                MiniInst::VerbThen => {
                    bt_stack.push(MiniBtFrame::VerbThen);
                    pc += 1;
                }
                MiniInst::VerbSkip(target) => {
                    match target {
                        None => bt_stack.push(MiniBtFrame::VerbSkip { skip_pos: pos }),
                        Some(mark_id) => {
                            if let Some(&(_, mpos)) =
                                state.mark_pos.iter().find(|(id, _)| id == mark_id)
                            {
                                bt_stack.push(MiniBtFrame::VerbSkip { skip_pos: mpos });
                            }
                        }
                    }
                    pc += 1;
                }
            }
            };
            if matches!(outcome, MiniOutcome::Error(_)) {
                while let Some(frame) = bt_stack.pop() {
                    if let MiniBtFrame::CodeUndo {
                        mark_len,
                        prev_reg_val,
                        saved_caps,
                    } = frame
                    {
                        unwind_eval_marks(&mut eval_ctx, mark_len);
                        state.last_reg_val = prev_reg_val;
                        if let Some((caps, last_closed)) = saved_caps {
                            state.caps = caps;
                            state.last_closed_capture = last_closed;
                        }
                    }
                }
                return outcome;
            }
            while let Some(frame) = bt_stack.pop() {
                match frame {
                    MiniBtFrame::FailMemo { key } => {
                        if matches!(outcome, MiniOutcome::Backtrack) && fail_memo.len() < 65_536 {
                            fail_memo.insert(key);
                        }
                    }
                    MiniBtFrame::CodeUndo {
                        mark_len,
                        prev_reg_val,
                        saved_caps,
                    } => {
                        unwind_eval_marks(&mut eval_ctx, mark_len);
                        state.last_reg_val = prev_reg_val;
                        if let Some((caps, last_closed)) = saved_caps {
                            state.caps = caps;
                            state.last_closed_capture = last_closed;
                        }
                    }
                    MiniBtFrame::VerbPrune => {
                        if matches!(outcome, MiniOutcome::Backtrack) {
                            if last_failed_mark.is_none() {
                                *last_failed_mark = Some(u32::MAX);
                            }
                            outcome = MiniOutcome::Prune;
                        }
                    }
                    MiniBtFrame::VerbCommit => {
                        if matches!(outcome, MiniOutcome::Backtrack) {
                            if last_failed_mark.is_none() {
                                *last_failed_mark = Some(u32::MAX);
                            }
                            outcome = MiniOutcome::Commit;
                        }
                    }
                    MiniBtFrame::VerbThen => {
                        if matches!(outcome, MiniOutcome::Backtrack) {
                            outcome = MiniOutcome::Then;
                        }
                    }
                    MiniBtFrame::VerbSkip { skip_pos } => {
                        if matches!(outcome, MiniOutcome::Backtrack) {
                            if last_failed_mark.is_none() {
                                *last_failed_mark = Some(u32::MAX);
                            }
                            outcome = MiniOutcome::Skip(skip_pos);
                        }
                    }
                    MiniBtFrame::Choice {
                        alt_pc,
                        pos: alt_pos,
                        trail_len,
                        pre_marks,
                        is_alt,
                        loop_action,
                    } => {
                        let catch = matches!(outcome, MiniOutcome::Backtrack)
                            || (is_alt && matches!(outcome, MiniOutcome::Then));
                        if catch && !mctx.budget.is_exhausted() {
                            unwind_eval_marks(&mut eval_ctx, pre_marks as usize);
                            unwind_mini_trail(
                                state,
                                &mut trail,
                                trail_len as usize,
                                &mut trail_full_bytes,
                                &mut call_stack_bytes,
                            );
                            let track = !bt_stack.is_empty();
                            match loop_action {
                                LoopAltAction::None => {}
                                LoopAltAction::IncLoop {
                                    slot,
                                    next_count,
                                    pos: lp,
                                } => {
                                    if track {
                                        trail.push(MiniUndo::Loop(
                                            slot as u32,
                                            state.loop_counts[slot],
                                            state.loop_pos[slot],
                                        ));
                                    }
                                    state.loop_counts[slot] = next_count;
                                    state.loop_pos[slot] = lp;
                                }
                                LoopAltAction::ClearCaps { lo, hi } => {
                                    let end = hi.min(state.caps.len().saturating_sub(1));
                                    for idx in lo..=end {
                                        if state.caps[idx].is_some() {
                                            if track {
                                                trail.push(MiniUndo::Cap(
                                                    idx as u32,
                                                    state.caps[idx],
                                                ));
                                            }
                                            state.caps[idx] = None;
                                        }
                                    }
                                }
                            }
                            pc = alt_pc as usize;
                            pos = alt_pos;
                            continue 'outer;
                        }
                    }
                }
            }
            return outcome;
        }
    }
}


#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegexFlags {
    pub case_insensitive: bool, // /i
    pub multiline: bool,        // /m
    pub singleline: bool,       // /s
    pub extended: bool,         // /x
    pub global: bool,           // /g
    pub keep_pos: bool,         // /c
    pub compile_once: bool,     // /o
    pub non_destructive: bool,  // /r
    pub eval_replace: bool,     // /e
    pub translit_comp: bool,    // /c for tr///
    pub translit_del: bool,     // /d for tr///
    pub translit_squash: bool,  // /s for tr///
    pub extended_xx: bool,      // /xx
    pub ascii_aa: bool,         // /aa
    pub no_capture: bool,       // /n
    pub preserve_match: bool,   // /p
    pub match_once: bool,       // m?pat?
    pub strict: bool,           // use re 'strict'
}

impl RegexFlags {
    #[inline]
    pub fn is_strict(&self) -> bool {
        self.strict
    }

    pub fn from_str(s: &str) -> Self {
        let mut f = Self::default();
        let mut a_count = 0u8;
        let mut x_count = 0u8;
        let mut has_u = false;
        for ch in s.chars() {
            match ch {
                'i' => f.case_insensitive = true,
                'm' => f.multiline = true,
                's' => {
                    f.singleline = true;
                    f.translit_squash = true;
                }
                'x' => {
                    f.extended = true;
                    x_count = x_count.saturating_add(1);
                }
                'a' => {
                    a_count = a_count.saturating_add(1);
                    has_u = false;
                }
                'g' => f.global = true,
                'c' => {
                    f.keep_pos = true;
                    f.translit_comp = true;
                }
                'o' => f.compile_once = true,
                'l' => {
                    f.non_destructive = true;
                    has_u = false;
                }
                'e' => f.eval_replace = true,
                'd' => {
                    f.translit_del = true;
                    has_u = false;
                }
                'u' => {
                    has_u = true;
                }
                'n' => f.no_capture = true,
                'p' => f.preserve_match = true,
                '?' => f.match_once = true,
                _ => {}
            }
        }
        if a_count >= 2 {
            f.ascii_aa = true;
        } else if a_count == 1 && !f.keep_pos {
            // Reuse `translit_comp` (unused by regexes when `keep_pos` is false) to track single `/a`
            // without changing `RegexFlags` struct layout.
            f.translit_comp = true;
        } else if has_u && !f.keep_pos && !f.ascii_aa && !f.translit_del && !f.non_destructive {
            // Reuse `translit_del && translit_comp` (impossible for `tr///` since `c` sets `keep_pos`)
            // to track explicit `/u` without changing `RegexFlags` struct layout.
            f.translit_del = true;
            f.translit_comp = true;
        }
        if x_count >= 2 {
            f.extended_xx = true;
        }
        f
    }

    #[inline]
    pub fn is_unicode_u(&self) -> bool {
        self.translit_del && self.translit_comp && !self.keep_pos && !self.ascii_aa
    }

    #[inline]
    pub fn is_ascii_a(&self) -> bool {
        self.translit_comp && !self.translit_del && !self.keep_pos && !self.ascii_aa
    }

    #[inline]
    pub fn is_ascii_aa(&self) -> bool {
        self.ascii_aa || (self.non_destructive && self.case_insensitive)
    }

    #[inline]
    pub fn is_locale(&self) -> bool {
        self.non_destructive
    }

    #[inline]
    pub fn is_extended_xx(&self) -> bool {
        self.extended_xx
    }

    pub fn flag_string(&self) -> String {
        let mut out = String::new();
        if self.singleline {
            out.push('s');
        }
        if self.multiline {
            out.push('m');
        }
        if self.case_insensitive {
            out.push('i');
        }
        if self.extended {
            out.push('x');
            if self.is_extended_xx() {
                out.push('x');
            }
        }
        out
    }

    pub fn perl_flag_string(&self) -> String {
        let mut out = String::new();
        if self.ascii_aa {
            out.push_str("aa");
        } else if self.is_ascii_a() {
            out.push('a');
        } else if self.is_unicode_u() {
            out.push('u');
        } else if self.is_locale() {
            out.push('l');
        }
        if self.preserve_match {
            out.push('p');
        }
        out.push_str(&self.flag_string());
        if self.no_capture {
            out.push('n');
        }
        out
    }

    pub fn cache_key(&self) -> u16 {
        (self.case_insensitive as u16)
            | ((self.multiline as u16) << 1)
            | ((self.singleline as u16) << 2)
            | ((self.extended as u16) << 3)
            | ((self.global as u16) << 4)
            | ((self.ascii_aa as u16) << 5)
            | ((self.is_extended_xx() as u16) << 6)
            | ((self.translit_del as u16) << 7)
            | ((self.no_capture as u16) << 8)
            | ((self.preserve_match as u16) << 9)
            | ((self.match_once as u16) << 10)
            | ((self.is_locale() as u16) << 11)
            | ((self.is_ascii_a() as u16) << 12)
            | ((self.keep_pos as u16) << 13)
            | ((self.is_unicode_u() as u16) << 14)
    }
}



fn is_regex_meta(b: u8) -> bool {
    matches!(
        b,
        b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|'
    )
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_quantifier_byte(b: Option<u8>) -> bool {
    matches!(b, Some(b'*') | Some(b'+') | Some(b'?') | Some(b'{'))
}

fn emit_backref_num(out: &mut String, num: usize, next_is_digit: bool) {
    if next_is_digit {
        out.push_str(&format!("(?:\\{})", num));
    } else {
        out.push_str(&format!("\\{}", num));
    }
}

#[inline(never)]
fn emit_named_backref(
    out: &mut String,
    name: &str,
    name_to_internal: &HashMap<String, Vec<(usize, String)>>,
    _next_is_digit: bool,
) {
    if let Some(entries) = name_to_internal.get(name) {
        if entries.len() == 1 {
            out.push_str("\\k<");
            out.push_str(&entries[0].1);
            out.push('>');
        } else {
            out.push_str("(?:");
            for (k, (_, internal)) in entries.iter().rev().enumerate() {
                if k > 0 {
                    out.push('|');
                }
                out.push_str("\\k<");
                out.push_str(internal);
                out.push('>');
            }
            out.push(')');
        }
    } else {
        out.push_str("\\k<");
        out.push_str(name);
        out.push('>');
    }
}

#[inline(never)]
fn emit_numbered_backref(
    out: &mut String,
    num: usize,
    capture_names: &[Option<String>],
    name_to_internal: &HashMap<String, Vec<(usize, String)>>,
    next_is_digit: bool,
) {
    if let Some(Some(orig_name)) = capture_names.get(num.saturating_sub(1)) {
        if let Some(entries) = name_to_internal.get(orig_name) {
            if let Some((_, internal)) = entries.iter().find(|(idx, _)| *idx == num) {
                out.push_str("\\k<");
                out.push_str(internal);
                out.push('>');
                return;
            }
        }
    }
    emit_backref_num(out, num, next_is_digit);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CharsetMode {
    Default,
    DefaultExplicit,
    Unicode,
    Ascii,
    AsciiAA,
    Locale,
}

impl CharsetMode {
    #[inline]
    fn fold_mode(self, locale_is_utf8: bool) -> FoldMode {
        match self {
            CharsetMode::AsciiAA => FoldMode::AsciiAA,
            CharsetMode::DefaultExplicit => FoldMode::PerlDefault,
            CharsetMode::Locale => {
                if locale_is_utf8 {
                    FoldMode::Default
                } else {
                    FoldMode::Locale
                }
            }
            _ => FoldMode::Default,
        }
    }
}

#[cold]
#[inline(never)]
fn emit_posix_unicode_class(name: &str, neg: bool, out: &mut String) -> bool {
    let mut body = String::with_capacity(64);
    let mut invert = neg;
    match name {
        "alnum" => {
            if let Some(a) = crate::unidata::lookup_bin_prop("alphabetic") {
                append_u32_packed_body(a, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("nd") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "alpha" => {
            if let Some(a) = crate::unidata::lookup_bin_prop("alphabetic") {
                append_u32_packed_body(a, &mut body);
            }
        }
        "ascii" => return false,
        "blank" => {
            body.push_str(r"\x09");
            if let Some(m) = crate::unidata::lookup_gc_mask("zs") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "cntrl" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("cc") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "digit" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("nd") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "graph" => {
            invert = !neg;
            if let Some(m) = crate::unidata::lookup_gc_mask("c") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("z") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(a) = crate::unidata::lookup_bin_prop("whitespace") {
                append_u32_packed_body(a, &mut body);
            }
        }
        "lower" => {
            if let Some(a) = crate::unidata::lookup_bin_prop("lowercase") {
                append_u32_packed_body(a, &mut body);
            }
        }
        "print" => {
            invert = !neg;
            if let Some(m) = crate::unidata::lookup_gc_mask("c") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("zl") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("zp") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "punct" => {
            // Perl 5.34 /u [:punct:]: ASCII punctuation (including $+<=>^`|~) U gc=P
            body.push_str(r"\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E");
            if let Some(m) = crate::unidata::lookup_gc_mask("p") {
                append_gc_mask_body(m, &mut body);
            }
        }
        "space" => {
            out.push_str(if neg { r"\S" } else { r"\s" });
            return true;
        }
        "upper" => {
            if let Some(a) = crate::unidata::lookup_bin_prop("uppercase") {
                append_u32_packed_body(a, &mut body);
            }
        }
        "word" => {
            if let Some(a) = crate::unidata::lookup_bin_prop("alphabetic") {
                append_u32_packed_body(a, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("m") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("nd") {
                append_gc_mask_body(m, &mut body);
            }
            if let Some(m) = crate::unidata::lookup_gc_mask("pc") {
                append_gc_mask_body(m, &mut body);
            }
            body.push_str(r"\x{200C}\x{200D}");
        }
        "xdigit" => body.push_str(r"0-9A-Fa-f\x{FF10}-\x{FF19}\x{FF21}-\x{FF26}\x{FF41}-\x{FF46}"),
        _ => return false,
    }
    emit_class_body(&body, invert, true, out);
    true
}

#[derive(Copy, Clone)]
struct NormFlagFrame {
    i: bool,
    m: bool,
    s: bool,
    x: bool,
    xx: bool,
    n: bool,
    charset: CharsetMode,
}

/// Normalize Perl regex syntax idioms to Rust `regex` / `fancy-regex` / `MiniProg` syntax,
/// returning `(normalized_pattern, perl_capture_names, needs_fancy, needs_perl_vm, has_huge_quant)`.
#[cold]
#[inline(never)]
fn match_alpha_assertion_prefix(after: &str) -> Option<(&'static str, usize)> {
    if after.starts_with("pla:") {
        Some(("(?=", 4))
    } else if after.starts_with("positive_lookahead:") {
        Some(("(?=", 19))
    } else if after.starts_with("nla:") {
        Some(("(?!", 4))
    } else if after.starts_with("negative_lookahead:") {
        Some(("(?!", 19))
    } else if after.starts_with("plb:") {
        Some(("(?<=", 4))
    } else if after.starts_with("positive_lookbehind:") {
        Some(("(?<=", 20))
    } else if after.starts_with("nlb:") {
        Some(("(?<!", 4))
    } else if after.starts_with("negative_lookbehind:") {
        Some(("(?<!", 20))
    } else if after.starts_with("atomic:") {
        Some(("(?>", 7))
    } else {
        None
    }
}

#[cold]
#[inline(never)]
fn is_unicode_xid_cont_non_ascii(ch: char) -> bool {
    let cp = ch as u32;
    let Some(data) = crate::unidata::lookup_bin_prop("xidc") else {
        return false;
    };
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        if (v & 0x8000_0000) != 0 {
            let lo = v & 0x7FFF_FFFF;
            let hi = data[k + 1];
            if cp >= lo && cp <= hi {
                return true;
            }
            if lo > cp {
                return false;
            }
            k += 2;
        } else {
            if cp == v {
                return true;
            }
            if v > cp {
                return false;
            }
            k += 1;
        }
    }
    false
}

#[inline]
fn is_valid_group_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = if first.is_ascii() {
        is_ident_start(first as u8)
    } else {
        first.is_alphabetic()
    };
    if !first_ok {
        return false;
    }
    chars.all(|c| {
        if c.is_ascii() {
            is_ident_cont(c as u8)
        } else {
            is_perl_word_char(c) || is_unicode_xid_cont_non_ascii(c)
        }
    })
}

fn strip_pdup_prefix(name: &str) -> &str {
    if let Some(rest) = name.strip_prefix("__pdup_") {
        if let Some(pos) = rest.find('_') {
            if !rest[..pos].is_empty() && rest[..pos].bytes().all(|b| b.is_ascii_digit()) {
                return &rest[pos + 1..];
            }
        }
    }
    name
}

#[cold]
#[inline(never)]
fn is_quantifier_brace(bytes: &[u8], start: usize) -> bool {
    if bytes.get(start) != Some(&b'{') {
        return false;
    }
    let mut j = start + 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let d1 = j;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    let has_d1 = j > d1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let mut has_comma = false;
    let mut has_d2 = false;
    if j < bytes.len() && bytes[j] == b',' {
        has_comma = true;
        j += 1;
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        }
        let d2 = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        has_d2 = j > d2;
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        }
    }
    j < bytes.len() && bytes[j] == b'}' && (has_d1 || (has_comma && has_d2))
}

#[cold]
#[inline(never)]
fn parse_octal_str(raw: &str) -> Option<char> {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() || !cleaned.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let val = u32::from_str_radix(&cleaned, 8).ok()?;
    char::from_u32(val)
}

#[cold]
#[inline(never)]
fn parse_n_uplus_hex_part(part: &str) -> Option<u64> {
    let pb = part.as_bytes();
    if pb.is_empty() || pb[0] == b'_' || pb[pb.len() - 1] == b'_' {
        return None;
    }
    let mut val: u128 = 0;
    let mut prev_underscore = false;
    let mut digits = 0usize;
    for &b in pb {
        if b == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
            continue;
        }
        prev_underscore = false;
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u128,
            b'a'..=b'f' => (b - b'a' + 10) as u128,
            b'A'..=b'F' => (b - b'A' + 10) as u128,
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(d)?;
        if val > 0x7FFF_FFFF_FFFF_FFFFu128 {
            return None;
        }
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    Some(val as u64)
}

#[cold]
#[inline(never)]
fn parse_n_uplus_cps(raw: &str) -> Option<Vec<u64>> {
    let inner = raw.trim();
    let body = inner.strip_prefix("U+").or_else(|| inner.strip_prefix("u+"))?;
    if body.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for part in body.split('.') {
        out.push(parse_n_uplus_hex_part(part)?);
    }
    Some(out)
}

fn parse_n_uplus_str(raw: &str) -> Option<char> {
    let cps = parse_n_uplus_cps(raw)?;
    if cps.len() != 1 {
        return None;
    }
    u32::try_from(cps[0]).ok().and_then(char::from_u32)
}

#[cold]
#[inline(never)]
fn scan_regex_set_end(pattern: &str, start: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    if bytes.get(start) != Some(&b'(')
        || bytes.get(start + 1) != Some(&b'?')
        || bytes.get(start + 2) != Some(&b'[')
    {
        return None;
    }
    let mut i = start + 3;
    let mut set_paren_stack: Vec<usize> = vec![0];
    let mut paren_depth: usize = 0;
    let mut in_bracket = false;
    let mut bracket_first = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_bracket {
            if matches!(b, b' ' | b'\t') {
                i += 1;
                continue;
            }
            if b == b'\\' {
                if bytes.get(i + 1) == Some(&b'c') {
                    if i + 2 >= bytes.len() {
                        return None;
                    }
                    let ch = pattern[i + 2..].chars().next()?;
                    i += 2 + ch.len_utf8();
                } else {
                    let ch = pattern[i + 1..].chars().next()?;
                    i += 1 + ch.len_utf8();
                }
                bracket_first = false;
                continue;
            }
            if b == b'^' && bracket_first {
                i += 1;
                continue;
            }
            if b == b']' && bracket_first {
                bracket_first = false;
                i += 1;
                continue;
            }
            if b == b']' {
                in_bracket = false;
                i += 1;
                continue;
            }
            if b == b'[' && bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    let inner = &pattern[i + 2..i + 2 + rel];
                    let pname = inner.strip_prefix('^').unwrap_or(inner);
                    if !pname.is_empty() && pname.bytes().all(|c| c.is_ascii_alphabetic()) {
                        i += 2 + rel + 2;
                        bracket_first = false;
                        continue;
                    }
                }
            }
            bracket_first = false;
            let ch = pattern[i..].chars().next()?;
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' {
            if bytes.get(i + 1) == Some(&b'c') {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let ch = pattern[i + 2..].chars().next()?;
                i += 2 + ch.len_utf8();
            } else {
                let ch = pattern[i + 1..].chars().next()?;
                i += 1 + ch.len_utf8();
            }
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            if bytes.get(i + 1) == Some(&b'?') {
                if bytes.get(i + 2) == Some(&b'#') {
                    let mut j = i + 3;
                    let mut closed = false;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' && j + 1 < bytes.len() {
                            j += 2;
                        } else if bytes[j] == b')' {
                            j += 1;
                            closed = true;
                            break;
                        } else {
                            j += 1;
                        }
                    }
                    if !closed {
                        return None;
                    }
                    i = j;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'[') {
                    set_paren_stack.push(paren_depth);
                    i += 3;
                    continue;
                }
            }
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            if bytes.get(i + 1) == Some(&b')') {
                let expected_pd = *set_paren_stack.last()?;
                if paren_depth != expected_pd {
                    return None;
                }
                set_paren_stack.pop();
                i += 2;
                if set_paren_stack.is_empty() {
                    return Some(i);
                }
                continue;
            }
            return None;
        }
        if b == b')' {
            if paren_depth == 0 {
                return None;
            }
            paren_depth -= 1;
            i += 1;
            continue;
        }
        if b == b'[' {
            if bytes.get(i + 1) == Some(&b':') {
                if let Some(rel) = pattern[i + 2..].find(":]") {
                    let inner = &pattern[i + 2..i + 2 + rel];
                    let pname = inner.strip_prefix('^').unwrap_or(inner);
                    if !pname.is_empty() && pname.bytes().all(|c| c.is_ascii_alphabetic()) {
                        i += 2 + rel + 2;
                        continue;
                    }
                }
            }
            in_bracket = true;
            bracket_first = true;
            i += 1;
            continue;
        }
        let ch = pattern[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

/// Returns `true` when `pattern` contains an unescaped Unicode escape that promotes
/// Perl 5.34.1 `/d` matching semantics to `/u`: `\N{...}`, `\p{...}`, `\P{...}`,
/// `\p<alpha>`, or `\P<alpha>`.
#[inline]
pub(crate) fn pattern_promotes_d_to_u(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'\\' {
            if let Some(&nx) = bytes.get(i + 1) {
                match nx {
                    b'N' if bytes.get(i + 2) == Some(&b'{') => return true,
                    b'p' | b'P' => {
                        if let Some(&c2) = bytes.get(i + 2) {
                            if c2 == b'{' || c2.is_ascii_alphabetic() {
                                return true;
                            }
                        }
                    }
                    _ => {}
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

pub fn normalize_perl_regex(
    pattern: &str,
    flags: RegexFlags,
) -> (String, Vec<Option<String>>, bool, bool, bool) {
    normalize_perl_regex_with_options(pattern, flags, false, false)
}

pub fn normalize_perl_regex_with_sentinels(
    pattern: &str,
    flags: RegexFlags,
) -> (String, Vec<Option<String>>, bool, bool, bool) {
    normalize_perl_regex_with_options(pattern, flags, false, true)
}

pub fn normalize_perl_regex_with_locale(
    pattern: &str,
    flags: RegexFlags,
    locale_is_utf8: bool,
) -> (String, Vec<Option<String>>, bool, bool, bool) {
    normalize_perl_regex_with_options(pattern, flags, locale_is_utf8, false)
}

pub fn normalize_perl_regex_with_options(
    pattern: &str,
    flags: RegexFlags,
    locale_is_utf8: bool,
    allow_sentinels: bool,
) -> (String, Vec<Option<String>>, bool, bool, bool) {
    let mut prefix = String::new();
    let f = flags.flag_string();
    let has_word_bound = pattern.contains(r"\b") || pattern.contains(r"\B");
    let has_locale_sensitive = has_word_bound
        || pattern.contains(r"\w")
        || pattern.contains(r"\W")
        || pattern.contains(r"\d")
        || pattern.contains(r"\D")
        || pattern.contains(r"\s")
        || pattern.contains(r"\S");
    let emit_l_prefix = flags.is_locale()
        && (flags.case_insensitive
            || pattern.contains("(?i")
            || pattern.contains("(?^")
            || has_locale_sensitive);
    let emit_a_prefix = flags.is_ascii_a()
        && !flags.ascii_aa
        && !flags.is_locale()
        && (has_locale_sensitive || pattern.contains("[:"));
    let promotes_d_to_u = !flags.is_unicode_u()
        && !flags.is_locale()
        && !flags.ascii_aa
        && !flags.is_ascii_a()
        && pattern_promotes_d_to_u(pattern);
    let has_implicit_d_ci = !flags.is_unicode_u()
        && !flags.is_locale()
        && !flags.ascii_aa
        && !flags.is_ascii_a()
        && !promotes_d_to_u
        && (flags.case_insensitive || pattern.contains("(?i"))
        && (!pattern.is_ascii() || pattern.contains(r"\x") || pattern.contains(r"\o"));
    let emit_d_prefix = (flags.translit_del || has_implicit_d_ci)
        && !flags.is_unicode_u()
        && !flags.is_locale()
        && !flags.ascii_aa
        && !flags.is_ascii_a()
        && !promotes_d_to_u
        && !pattern.contains(r"\X");
    let emit_u_prefix = promotes_d_to_u && (flags.case_insensitive || pattern.contains("(?i"));
    if !f.is_empty() || emit_l_prefix || emit_d_prefix || emit_a_prefix || emit_u_prefix {
        prefix.push_str("(?");
        prefix.push_str(&f);
        if emit_l_prefix {
            prefix.push('l');
        } else if emit_d_prefix {
            prefix.push('d');
        } else if emit_a_prefix {
            prefix.push('a');
        } else if emit_u_prefix {
            prefix.push('u');
        }
        prefix.push(')');
    }

    let mut out = String::with_capacity(prefix.len() + pattern.len() + 16);
    out.push_str(&prefix);

    let mut capture_names: Vec<Option<String>> = Vec::new();
    let mut name_to_internal: HashMap<String, Vec<(usize, String)>> = HashMap::default();
    let mut capture_count = 0usize;
    let mut max_capture_count = 0usize;
    let mut has_named_caps = false;
    let mut branch_reset_stack: Vec<(usize, usize, usize)> = Vec::new();
    let mut referenced_backrefs: Vec<usize> = Vec::new();
    let mut referenced_subcalls: Vec<usize> = Vec::new();

    let init_charset = if flags.is_locale() {
        CharsetMode::Locale
    } else if flags.ascii_aa {
        CharsetMode::AsciiAA
    } else if flags.is_ascii_a() {
        CharsetMode::Ascii
    } else if flags.is_unicode_u() || promotes_d_to_u {
        CharsetMode::Unicode
    } else if emit_d_prefix {
        CharsetMode::DefaultExplicit
    } else {
        CharsetMode::Default
    };
    let mut flag_stack: Vec<NormFlagFrame> = vec![NormFlagFrame {
        i: flags.case_insensitive,
        m: flags.multiline,
        s: flags.singleline,
        x: flags.extended,
        xx: flags.is_extended_xx(),
        n: flags.no_capture,
        charset: init_charset,
    }];
    let mut group_start_stack: Vec<usize> = Vec::new();
    // Track open groups: (cap_num_or_0, has_opt_cap_inside)
    let mut group_meta_stack: Vec<(usize, bool)> = vec![(0, false)];
    let mut last_closed_cap = false;
    let mut last_closed_had_opt_cap = false;
    let mut last_was_quant = false;
    let mut last_was_keep = false;
    let mut last_atom_start = out.len();
    let mut needs_fancy = false;
    let mut needs_perl_vm = flags.ascii_aa || emit_l_prefix || emit_d_prefix || emit_a_prefix;
    let has_regex_set = pattern.contains("(?[");
    let mut has_huge_quant = false;
    let mut in_char_class = false;
    let mut class_start = false;
    let mut ci_expand_count = 0usize;

    let make_err = |msg: &str| {
        (
            format!("(?@PERL_ERR:{})", msg),
            Vec::<Option<String>>::new(),
            true,
            true,
            false,
        )
    };

    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let cur = *flag_stack.last().unwrap_or(&NormFlagFrame {
            i: false,
            m: false,
            s: false,
            x: false,
            xx: false,
            n: false,
            charset: CharsetMode::Default,
        });
        let cur_i = cur.i;
        let cur_m = cur.m;
        let cur_x = cur.x;
        let cur_xx = cur.xx;
        let cur_charset = cur.charset;

        if in_char_class {
            // In /xx mode, unescaped ASCII spaces and tabs inside `[...]` are ignored
            // (including before `^` at the start of the class!).
            if cur_xx && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                match next {
                    0x01 if allow_sentinels && bytes.get(i + 2) == Some(&0x01) => {
                        out.push_str("\\x{01}");
                        i += 3;
                        class_start = false;
                        continue;
                    }
                    b'c' if i + 2 < bytes.len() => {
                        if bytes[i + 2].is_ascii() {
                            let ctrl = bytes[i + 2].to_ascii_uppercase() ^ 0x40;
                            out.push_str(&format!("\\x{{{:02X}}}", ctrl));
                            i += 3;
                        } else {
                            let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                            out.push(ch);
                            i += 2 + ch.len_utf8();
                        }
                        class_start = false;
                        continue;
                    }
                    b'0'..=b'7' => {
                        let mut j = i + 1;
                        let mut val = 0u32;
                        let mut digits = 0usize;
                        while j < bytes.len()
                            && digits < 3
                            && (b'0'..=b'7').contains(&bytes[j])
                        {
                            val = val * 8 + (bytes[j] - b'0') as u32;
                            j += 1;
                            digits += 1;
                        }
                        out.push_str(&format!("\\x{{{:X}}}", val));
                        i = j;
                        class_start = false;
                        continue;
                    }
                    b'x' if bytes.get(i + 2) == Some(&b'{') => {
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let raw_hex = &pattern[i + 3..i + 3 + rel_end];
                            let cleaned: String = raw_hex
                                .chars()
                                .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                                .collect();
                            if let Ok(cp) = u64::from_str_radix(&cleaned, 16) {
                                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                                    needs_fancy = true;
                                    needs_perl_vm = true;
                                }
                            }
                            out.push_str("\\x{");
                            out.push_str(&cleaned);
                            out.push('}');
                            i = i + 3 + rel_end + 1;
                            class_start = false;
                            continue;
                        }
                    }
                    b'h' => {
                        out.push_str(r"\x09\x20\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}");
                        i += 2;
                        class_start = false;
                        continue;
                    }
                    b'H' => {
                        out.push_str(r"[^\x09\x20\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}]");
                        i += 2;
                        class_start = false;
                        continue;
                    }
                    b'v' => {
                        out.push_str(r"\x0a\x0b\x0c\x0d\x85\u{2028}\u{2029}");
                        i += 2;
                        class_start = false;
                        continue;
                    }
                    b'V' => {
                        out.push_str(r"[^\x0a\x0b\x0c\x0d\x85\u{2028}\u{2029}]");
                        i += 2;
                        class_start = false;
                        continue;
                    }
                    b'w' | b'W' | b'd' | b'D' | b's' | b'S' => {
                        if matches!(cur_charset, CharsetMode::Ascii | CharsetMode::AsciiAA) {
                            match next {
                                b'w' => out.push_str("0-9A-Za-z_"),
                                b'W' => out.push_str("[^0-9A-Za-z_]"),
                                b'd' => out.push_str("0-9"),
                                b'D' => out.push_str("[^0-9]"),
                                b's' => out.push_str(r"\x09\x0a\x0b\x0c\x0d\x20"),
                                b'S' => out.push_str(r"[^\x09\x0a\x0b\x0c\x0d\x20]"),
                                _ => {}
                            }
                        } else if matches!(cur_charset, CharsetMode::DefaultExplicit | CharsetMode::Locale) {
                            out.push('\\');
                            out.push(next as char);
                        } else if next == b'w' {
                            out.push_str(r"\w\u{200C}\u{200D}");
                        } else if next == b'W' {
                            out.push_str(r"[^\w\u{200C}\u{200D}]");
                        } else {
                            out.push('\\');
                            out.push(next as char);
                        }
                        i += 2;
                        class_start = false;
                        continue;
                    }
                    b'o' if bytes.get(i + 2) == Some(&b'{') => {
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let raw = &pattern[i + 3..i + 3 + rel_end];
                            if let Some(ch) = parse_octal_str(raw) {
                                out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                i = i + 3 + rel_end + 1;
                                class_start = false;
                                continue;
                            }
                            return make_err("Invalid octal number");
                        }
                        return make_err("Missing right brace on \\o{}");
                    }
                    b'N' => {
                        if bytes.get(i + 2) == Some(&b'{') {
                            if let Some(rel_end) = pattern[i + 3..].find('}') {
                                let raw = &pattern[i + 3..i + 3 + rel_end];
                                if let Some(cps) = parse_n_uplus_cps(raw) {
                                    let cp = cps[0];
                                    if let Some(ch) = u32::try_from(cp).ok().and_then(char::from_u32) {
                                        out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                    } else {
                                        out.push_str(r"\p{__PerlSurrogate}");
                                        needs_perl_vm = true;
                                    }
                                    i = i + 3 + rel_end + 1;
                                    class_start = false;
                                    continue;
                                }
                                return make_err(r"Invalid hexadecimal number in \N{U+...}");
                            }
                            return make_err("Missing right brace on \\N{}");
                        }
                        return make_err("\\N in a character class must be a named character");
                    }
                    b'p' | b'P' if bytes.get(i + 2) == Some(&b'{') => {
                        if let Some(close_brace) = scan_braced_prop_end(pattern, i + 2) {
                            let prop = &pattern[i + 3..close_brace];
                            let eff_prop = if cur_i && is_titlecase_prop_name(prop) {
                                "cased"
                            } else {
                                prop
                            };
                            let before_len = out.len();
                            if normalize_perl_uniprop(eff_prop, next == b'P', true, &mut out) {
                                if out[before_len..].contains("__Perl") {
                                    needs_perl_vm = true;
                                }
                                i = close_brace + 1;
                                class_start = false;
                                continue;
                            }
                            out.push_str(&pattern[i..=close_brace]);
                            i = close_brace + 1;
                            class_start = false;
                            continue;
                        }
                    }
                    b'p' | b'P'
                        if bytes.get(i + 2).map(|b| b.is_ascii_alphabetic()).unwrap_or(false) =>
                    {
                        out.push('\\');
                        out.push(next as char);
                        out.push('{');
                        out.push(bytes[i + 2] as char);
                        out.push('}');
                        i += 3;
                        class_start = false;
                        continue;
                    }
                    _ => {}
                }
                let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                class_start = false;
                continue;
            }
            if bytes[i] == b'[' {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    if let Some(rel_end) = pattern[i + 2..].find(":]") {
                        let inner = &pattern[i + 2..i + 2 + rel_end];
                        let (neg, name) = if let Some(rest) = inner.strip_prefix('^') {
                            (true, rest)
                        } else {
                            (false, inner)
                        };
                        if is_valid_posix_name(name) {
                            let end = i + 2 + rel_end + 2;
                            if matches!(
                                cur_charset,
                                CharsetMode::Ascii
                                    | CharsetMode::AsciiAA
                                    | CharsetMode::DefaultExplicit
                            ) {
                                out.push_str(&pattern[i..end]);
                            } else if cur_charset == CharsetMode::Default
                                && (name == "cntrl" || name == "punct")
                            {
                                out.push_str(&pattern[i..end]);
                                needs_perl_vm = true;
                            } else if emit_posix_unicode_class(name, neg, &mut out) {
                            } else {
                                if name == "ascii" && cur_i {
                                    needs_perl_vm = true;
                                }
                                out.push_str(&pattern[i..end]);
                            }
                            i = end;
                            class_start = false;
                            continue;
                        } else if !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphabetic()) {
                            return make_err("POSIX class unknown");
                        }
                    }
                }
                // Bare `[` inside `[...]` is a literal `[` in Perl (avoid Rust regex set-op parse error).
                out.push_str("\\[");
                i += 1;
                class_start = false;
                continue;
            }
            if bytes[i] == b'^' && class_start {
                out.push('^');
                i += 1;
                continue;
            }
            if bytes[i] == b']' && !class_start {
                in_char_class = false;
                out.push(']');
                i += 1;
                continue;
            }
            if allow_sentinels && bytes[i] == 0x01 && bytes.get(i + 1) == Some(&0x01) {
                out.push_str("\\x{01}");
                i += 2;
                class_start = false;
                continue;
            }
            class_start = false;
            let Some(ch) = pattern[i..].chars().next() else { break; };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // In /x extended mode, skip `# ... \n` comments verbatim without parsing parens/escapes inside them.
        if cur_x && bytes[i] == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            out.push_str(&pattern[start..i]);
            continue;
        }

        // Preserve cross-lane code-eval sentinel placeholders verbatim ONLY when `allow_sentinels`
        // is set; decode byte-stuffed `\x01\x01` back into a literal `\x{01}` atom (`SE-04`).
        if allow_sentinels && bytes[i] == 0x01 {
            if bytes.get(i + 1) == Some(&0x01) {
                last_closed_cap = false;
                last_closed_had_opt_cap = false;
                last_was_quant = false;
                last_was_keep = false;
                last_atom_start = out.len();
                out.push_str("\\x{01}");
                i += 2;
                continue;
            }
            if let Some((_kind, _idx, end)) = parse_code_sentinel_at(pattern, i) {
                needs_fancy = true;
                needs_perl_vm = true;
                last_closed_cap = false;
                last_closed_had_opt_cap = false;
                last_was_quant = false;
                last_was_keep = false;
                last_atom_start = out.len();
                out.push_str(&pattern[i..end]);
                i = end;
                continue;
            }
        }

        if bytes[i] == b'[' {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            last_atom_start = out.len();
            // Positive or negated Unicode multi-char casefold class / single-literal fold sequence
            if cur_i && ci_expand_count < 16 {
                if let Some((exp, end_pos)) =
                    try_expand_ci_multifold_seq(pattern, i, cur_charset.fold_mode(locale_is_utf8), locale_is_utf8)
                {
                    out.push_str(exp);
                    ci_expand_count += 1;
                    i = end_pos;
                    continue;
                }
                if let Some((expanded, end_pos)) =
                    try_expand_ci_multifold_class(pattern, i, cur_charset.fold_mode(locale_is_utf8), locale_is_utf8)
                {
                    out.push_str(&expanded);
                    ci_expand_count += 1;
                    i = end_pos;
                    continue;
                }
            }
            in_char_class = true;
            class_start = true;
            out.push('[');
            i += 1;
            continue;
        }

        if bytes[i] == b'^' {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            last_atom_start = out.len();
            if cur_m {
                // Perl `/m` `^` does NOT match at EOF after a trailing `\n`.
                needs_perl_vm = true;
            }
            out.push('^');
            i += 1;
            continue;
        }

        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            let next = bytes[i + 1];
            match next {
                // Perl \Z is zero-width before optional trailing newline at end of string
                b'Z' => {
                    last_atom_start = out.len();
                    out.push_str("(?=\\n?\\z)");
                    needs_fancy = true;
                    i += 2;
                    continue;
                }
                // Perl \G matches at the start position of the search (`g_pos`)
                b'G' => {
                    last_atom_start = out.len();
                    out.push_str("\\G");
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i += 2;
                    continue;
                }
                // Perl \K keeps everything before \K out of $&
                b'K' => {
                    last_atom_start = out.len();
                    last_was_keep = true;
                    out.push_str("\\K");
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i += 2;
                    continue;
                }
                // Perl \N ([^\n], \N{m,n} quantifier, or \N{U+HEX})
                b'N' => {
                    last_atom_start = out.len();
                    if bytes.get(i + 2) == Some(&b'{') {
                        if is_quantifier_brace(bytes, i + 2) {
                            out.push_str("[^\\n]");
                            i += 2;
                            continue;
                        }
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let raw = &pattern[i + 3..i + 3 + rel_end];
                            if let Some(cps) = parse_n_uplus_cps(raw) {
                                if cps.len() > 1 {
                                    out.push_str("(?:");
                                }
                                for cp in &cps {
                                    if let Some(ch) = u32::try_from(*cp).ok().and_then(char::from_u32) {
                                        out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                    } else {
                                        out.push_str(r"\p{__PerlSurrogate}");
                                        needs_perl_vm = true;
                                    }
                                }
                                if cps.len() > 1 {
                                    out.push(')');
                                }
                                i = i + 3 + rel_end + 1;
                                continue;
                            }
                            return make_err(r"Invalid hexadecimal number in \N{U+...}");
                        }
                        return make_err("Missing right brace on \\N{}");
                    }
                    // Check for `\N {U+41}` / `\N(?#comment){SPACE}` (Missing braces on \N{})
                    let mut ahead = i + 2;
                    while ahead < bytes.len() {
                        if cur_x && bytes[ahead].is_ascii_whitespace() {
                            ahead += 1;
                        } else if bytes[ahead] == b'('
                            && bytes.get(ahead + 1) == Some(&b'?')
                            && bytes.get(ahead + 2) == Some(&b'#')
                        {
                            let mut j = ahead + 3;
                            while j < bytes.len() {
                                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                                    j += 2;
                                } else if bytes[j] == b')' {
                                    j += 1;
                                    break;
                                } else {
                                    j += 1;
                                }
                            }
                            ahead = j;
                        } else {
                            break;
                        }
                    }
                    if bytes.get(ahead) == Some(&b'{') && !is_quantifier_brace(bytes, ahead) {
                        return make_err("Missing braces on \\N{}");
                    }
                    out.push_str("[^\\n]");
                    i += 2;
                    continue;
                }
                // Perl \o{...} octal character escape
                b'o' if bytes.get(i + 2) == Some(&b'{') => {
                    last_atom_start = out.len();
                    if let Some(rel_end) = pattern[i + 3..].find('}') {
                        let raw = &pattern[i + 3..i + 3 + rel_end];
                        if let Some(ch) = parse_octal_str(raw) {
                            out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                            i = i + 3 + rel_end + 1;
                            continue;
                        }
                        return make_err("Invalid octal number");
                    }
                    return make_err("Missing right brace on \\o{}");
                }
                // Perl \R matches \r\n atomically or any vertical whitespace char
                b'R' => {
                    last_atom_start = out.len();
                    out.push_str(r"(?>\r\n|[\x0a\x0b\x0c\x0d\x85\u{2028}\u{2029}])");
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i += 2;
                    continue;
                }
                // Perl \X matches an extended grapheme cluster
                b'X' => {
                    last_atom_start = out.len();
                    out.push_str(r"(?>(?s:.)(?:\B{gcb}(?s:.))*)");
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i += 2;
                    continue;
                }
                // Perl \v, \V, \h, \H
                b'v' => {
                    last_atom_start = out.len();
                    out.push_str(r"[\x0a\x0b\x0c\x0d\x85\u{2028}\u{2029}]");
                    i += 2;
                    continue;
                }
                b'V' => {
                    last_atom_start = out.len();
                    out.push_str(r"[^\x0a\x0b\x0c\x0d\x85\u{2028}\u{2029}]");
                    i += 2;
                    continue;
                }
                b'h' => {
                    last_atom_start = out.len();
                    out.push_str(r"[\x09\x20\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}]");
                    i += 2;
                    continue;
                }
                b'H' => {
                    last_atom_start = out.len();
                    out.push_str(r"[^\x09\x20\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}]");
                    i += 2;
                    continue;
                }
                // Perl \cX control character
                b'c' if i + 2 < bytes.len() => {
                    last_atom_start = out.len();
                    if bytes[i + 2].is_ascii() {
                        let ctrl = bytes[i + 2].to_ascii_uppercase() ^ 0x40;
                        out.push_str(&format!("\\x{{{:02X}}}", ctrl));
                        i += 3;
                    } else {
                        let Some(ch) = pattern[i + 2..].chars().next() else { break; };
                        out.push(ch);
                        i += 2 + ch.len_utf8();
                    }
                    continue;
                }
                // Perl \b{gcb|wb|sb|lb} / \B{...} boundary assertions
                b'b' | b'B' if bytes.get(i + 2) == Some(&b'{') => {
                    last_atom_start = out.len();
                    if let Some(rel_end) = pattern[i + 3..].find('}') {
                        let end = i + 3 + rel_end + 1;
                        out.push_str(&pattern[i..end]);
                        needs_fancy = true;
                        needs_perl_vm = true;
                        i = end;
                        continue;
                    }
                    out.push('\\');
                    out.push(next as char);
                    i += 2;
                    continue;
                }
                // Charset-aware shorthands \w, \W, \d, \D, \s, \S
                b'w' | b'W' | b'd' | b'D' | b's' | b'S' => {
                    last_atom_start = out.len();
                    if matches!(cur_charset, CharsetMode::Ascii | CharsetMode::AsciiAA) {
                        match next {
                            b'w' => out.push_str("[0-9A-Za-z_]"),
                            b'W' => out.push_str("[^0-9A-Za-z_]"),
                            b'd' => out.push_str("[0-9]"),
                            b'D' => out.push_str("[^0-9]"),
                            b's' => out.push_str(r"[\x09\x0a\x0b\x0c\x0d\x20]"),
                            b'S' => out.push_str(r"[^\x09\x0a\x0b\x0c\x0d\x20]"),
                            _ => {}
                        }
                    } else if matches!(cur_charset, CharsetMode::DefaultExplicit | CharsetMode::Locale) {
                        out.push('\\');
                        out.push(next as char);
                    } else if next == b'w' {
                        out.push_str(r"[\w\u{200C}\u{200D}]");
                    } else if next == b'W' {
                        out.push_str(r"[^\w\u{200C}\u{200D}]");
                    } else {
                        out.push('\\');
                        out.push(next as char);
                    }
                    i += 2;
                    continue;
                }
                // \Q...\E literal quoting
                b'Q' => {
                    last_atom_start = out.len();
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'E' {
                            i += 2;
                            break;
                        }
                        if allow_sentinels && bytes[i] == 0x01 && bytes.get(i + 1) == Some(&0x01) {
                            out.push_str("\\x{01}");
                            i += 2;
                            continue;
                        }
                        let Some(ch) = pattern[i..].chars().next() else { break; };
                        if ch.is_ascii()
                            && (is_regex_meta(ch as u8)
                                || (cur_x && (ch == '#' || ch.is_ascii_whitespace())))
                        {
                            out.push('\\');
                        }
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    continue;
                }
                // \x{...} (with optional `_` / whitespace inside) and \xNN
                b'x' => {
                    last_atom_start = out.len();
                    if cur_i && ci_expand_count < 1024 {
                        if let Some((exp, end_pos)) =
                            try_expand_ci_multifold_seq(pattern, i, cur_charset.fold_mode(locale_is_utf8), locale_is_utf8)
                        {
                            out.push_str(exp);
                            ci_expand_count += 1;
                            i = end_pos;
                            continue;
                        }
                    }
                    if bytes.get(i + 2) == Some(&b'{') {
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let raw_hex = &pattern[i + 3..i + 3 + rel_end];
                            let cleaned: String = raw_hex
                                .chars()
                                .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                                .collect();
                            if let Ok(cp) = u64::from_str_radix(&cleaned, 16) {
                                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                                    needs_fancy = true;
                                    needs_perl_vm = true;
                                }
                            }
                            let end = i + 3 + rel_end + 1;
                            out.push_str("\\x{");
                            out.push_str(&cleaned);
                            out.push('}');
                            i = end;
                            continue;
                        }
                    } else if i + 3 < bytes.len()
                        && bytes[i + 2].is_ascii_hexdigit()
                        && bytes[i + 3].is_ascii_hexdigit()
                    {
                        let hex = &pattern[i + 2..i + 4];
                        if let Ok(cp) = u32::from_str_radix(hex, 16) {
                            if cur_i && ci_expand_count < 1024 && cp == 0xDF {
                                if cur_charset.fold_mode(locale_is_utf8) == FoldMode::PerlDefault {
                                    out.push_str("(?:(?@DU)(?:ss|\u{1E9E})|\u{00DF})");
                                    ci_expand_count += 1;
                                    i += 4;
                                    continue;
                                } else if cur_charset.fold_mode(locale_is_utf8) == FoldMode::Default {
                                    out.push_str("(?:ss|\u{00DF}|\u{1E9E})");
                                    ci_expand_count += 1;
                                    i += 4;
                                    continue;
                                }
                            }
                        }
                        out.push_str(&pattern[i..i + 4]);
                        i += 4;
                        continue;
                    }
                    out.push_str("\\x");
                    i += 2;
                    continue;
                }
                // \p{...}, \P{...} are single atoms; also single-letter \pL / \PL
                b'p' | b'P' if bytes.get(i + 2) == Some(&b'{') => {
                    last_atom_start = out.len();
                    if let Some(close_brace) = scan_braced_prop_end(pattern, i + 2) {
                        let prop = &pattern[i + 3..close_brace];
                        let eff_prop = if cur_i && is_titlecase_prop_name(prop) {
                            "cased"
                        } else {
                            prop
                        };
                        let before_len = out.len();
                        if normalize_perl_uniprop(eff_prop, next == b'P', false, &mut out) {
                            if out[before_len..].contains("__Perl") {
                                needs_perl_vm = true;
                            }
                        } else {
                            out.push_str(&pattern[i..=close_brace]);
                        }
                        i = close_brace + 1;
                        continue;
                    }
                    out.push('\\');
                    out.push(next as char);
                    i += 2;
                    continue;
                }
                b'p' | b'P'
                    if bytes.get(i + 2).map(|b| b.is_ascii_alphabetic()).unwrap_or(false) =>
                {
                    last_atom_start = out.len();
                    out.push('\\');
                    out.push(next as char);
                    out.push('{');
                    out.push(bytes[i + 2] as char);
                    out.push('}');
                    i += 3;
                    continue;
                }
                // \g{N}, \g{-N}, \g{name}, \gN, \g-N
                b'g' => {
                    last_atom_start = out.len();
                    needs_fancy = true;
                    if i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let inner = pattern[i + 3..i + 3 + rel_end].trim();
                            let after = i + 3 + rel_end + 1;
                            let next_dig = bytes.get(after).map(|b| b.is_ascii_digit()).unwrap_or(false);
                            if let Some(neg_s) = inner.strip_prefix('-') {
                                if !neg_s.is_empty() && neg_s.bytes().all(|b| b.is_ascii_digit()) {
                                    if let Ok(n) = neg_s.parse::<usize>() {
                                        if n == 0 {
                                            return make_err("Reference to invalid group 0");
                                        }
                                        if n <= capture_count {
                                            let target_g = capture_count + 1 - n;
                                            referenced_backrefs.push(target_g);
                                            emit_numbered_backref(
                                                &mut out,
                                                target_g,
                                                &capture_names,
                                                &name_to_internal,
                                                next_dig,
                                            );
                                            i = after;
                                            continue;
                                        }
                                        return make_err("Reference to nonexistent or unclosed group");
                                    }
                                    return make_err("Reference to nonexistent or unclosed group");
                                }
                                return make_err("Group name must start with a non-digit word character");
                            } else if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                                if let Ok(n) = inner.parse::<usize>() {
                                    if n == 0 {
                                        return make_err("Reference to invalid group 0");
                                    }
                                    referenced_backrefs.push(n);
                                    emit_numbered_backref(
                                        &mut out,
                                        n,
                                        &capture_names,
                                        &name_to_internal,
                                        next_dig,
                                    );
                                    i = after;
                                    continue;
                                }
                                return make_err("Reference to nonexistent group");
                            } else if is_valid_group_name(inner) {
                                if !name_to_internal.contains_key(inner) {
                                    needs_perl_vm = true;
                                }
                                emit_named_backref(&mut out, inner, &name_to_internal, next_dig);
                                i = after;
                                continue;
                            }
                            return make_err("Group name must start with a non-digit word character");
                        }
                    } else {
                        let mut j = i + 2;
                        let neg = j < bytes.len() && bytes[j] == b'-';
                        if neg {
                            j += 1;
                        }
                        let dstart = j;
                        while j < bytes.len() && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j > dstart {
                            let next_dig = bytes.get(j).map(|b| b.is_ascii_digit()).unwrap_or(false);
                            if let Ok(n) = pattern[dstart..j].parse::<usize>() {
                                if n == 0 {
                                    return make_err("Reference to invalid group 0");
                                }
                                if neg {
                                    if n <= capture_count {
                                        let target_g = capture_count + 1 - n;
                                        referenced_backrefs.push(target_g);
                                        emit_numbered_backref(
                                            &mut out,
                                            target_g,
                                            &capture_names,
                                            &name_to_internal,
                                            next_dig,
                                        );
                                        i = j;
                                        continue;
                                    }
                                    return make_err("Reference to nonexistent or unclosed group");
                                } else {
                                    referenced_backrefs.push(n);
                                    emit_numbered_backref(
                                        &mut out,
                                        n,
                                        &capture_names,
                                        &name_to_internal,
                                        next_dig,
                                    );
                                    i = j;
                                    continue;
                                }
                            }
                            return make_err("Reference to nonexistent group");
                        }
                    }
                    out.push_str("\\g");
                    i += 2;
                    continue;
                }
                // \k<name>, \k'name', \k{name}, \k{ name }
                b'k' if i + 2 < bytes.len()
                    && matches!(bytes[i + 2], b'<' | b'\'' | b'{') =>
                {
                    last_atom_start = out.len();
                    needs_fancy = true;
                    if cur_i {
                        needs_perl_vm = true;
                    }
                    let is_brace = bytes[i + 2] == b'{';
                    let close_ch = match bytes[i + 2] {
                        b'<' => '>',
                        b'\'' => '\'',
                        _ => '}',
                    };
                    if let Some(rel_end) = pattern[i + 3..].find(close_ch) {
                        let raw_name = &pattern[i + 3..i + 3 + rel_end];
                        let name = if is_brace { raw_name.trim() } else { raw_name };
                        let after = i + 3 + rel_end + 1;
                        let next_dig = bytes.get(after).map(|b| b.is_ascii_digit()).unwrap_or(false);
                        if !is_valid_group_name(name) {
                            return make_err("Group name must start with a non-digit word character");
                        }
                        if !name_to_internal.contains_key(name) {
                            needs_perl_vm = true;
                        }
                        emit_named_backref(&mut out, name, &name_to_internal, next_dig);
                        i = after;
                        continue;
                    }
                    return make_err("Sequence \\k... not terminated");
                }
                b'k' => {
                    return make_err("Sequence \\k... not terminated");
                }
                // Octal escape \0, \00, \000..
                b'0' => {
                    last_atom_start = out.len();
                    let mut j = i + 1;
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    while j < bytes.len() && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                        val = val * 8 + (bytes[j] - b'0') as u32;
                        j += 1;
                        digits += 1;
                    }
                    out.push_str(&format!("\\x{{{:X}}}", val));
                    i = j;
                    continue;
                }
                // Backref \1..\9 or multi-digit backref vs octal (\10, \400, \777)
                b'1'..=b'9' => {
                    last_atom_start = out.len();
                    let dstart = i + 1;
                    let mut dend = dstart;
                    while dend < bytes.len() && bytes[dend].is_ascii_digit() {
                        dend += 1;
                    }
                    if dend - dstart == 1 {
                        let g = (next - b'0') as usize;
                        needs_fancy = true;
                        let is_self_or_fwd = g > capture_count
                            || group_meta_stack.iter().any(|&(cg, _)| cg == g);
                        if is_self_or_fwd || has_named_caps || cur_i {
                            needs_perl_vm = true;
                        }
                        referenced_backrefs.push(g);
                        out.push('\\');
                        out.push(next as char);
                        i += 2;
                        continue;
                    }
                    // Multi-digit: if decimal <= capture_count, it's a backref; otherwise octal (unless starts with 8/9).
                    let dec_opt = pattern[dstart..dend].parse::<usize>().ok();
                    if let Some(g) = dec_opt {
                        if g <= capture_count {
                            needs_fancy = true;
                            needs_perl_vm = true;
                            referenced_backrefs.push(g);
                            out.push('\\');
                            out.push_str(&pattern[dstart..dend]);
                            i = dend;
                            continue;
                        }
                    }
                    if matches!(next, b'8' | b'9') {
                        return make_err("Reference to nonexistent group");
                    }
                    // Parse up to 3 octal digits
                    let mut j = dstart;
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    while j < bytes.len() && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                        val = val * 8 + (bytes[j] - b'0') as u32;
                        j += 1;
                        digits += 1;
                    }
                    if digits > 0 {
                        out.push_str(&format!("\\x{{{:X}}}", val));
                        i = j;
                    } else {
                        out.push('\\');
                        out.push(next as char);
                        i += 2;
                    }
                    continue;
                }
                b'<' => {
                    // Rust `regex-syntax` treats `\<` as a word-start assertion,
                    // whereas Perl 5 treats `\<` (including from `\Q...\E`) as literal `<`.
                    last_atom_start = out.len();
                    out.push_str("\\x3C");
                    i += 2;
                    continue;
                }
                b'>' => {
                    // Rust `regex-syntax` treats `\>` as a word-end assertion,
                    // whereas Perl 5 treats `\>` (including from `\Q...\E`) as literal `>`.
                    last_atom_start = out.len();
                    out.push_str("\\x3E");
                    i += 2;
                    continue;
                }
                0x01 if allow_sentinels && bytes.get(i + 2) == Some(&0x01) => {
                    last_atom_start = out.len();
                    out.push_str("\\x{01}");
                    i += 3;
                    continue;
                }
                _ => {
                    last_atom_start = out.len();
                    let Some(ch) = pattern[i + 1..].chars().next() else { break; };
                    out.push('\\');
                    out.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
            }
        }

        if bytes[i] == b'(' {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            // Backtracking control verbs & Perl 5.28+ alphabetic assertions `(*pla:...)`, `(*nla:...)`, etc.
            if i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                if let Some((repl, plen)) = match_alpha_assertion_prefix(&pattern[i + 2..]) {
                    needs_fancy = true;
                    needs_perl_vm = true;
                    group_start_stack.push(out.len());
                    last_atom_start = out.len();
                    flag_stack.push(cur);
                    group_meta_stack.push((0, false));
                    out.push_str(repl);
                    i += 2 + plen;
                    continue;
                }
                if let Some(rel_end) = pattern[i + 2..].find(')') {
                    let raw_verb = &pattern[i + 2..i + 2 + rel_end];
                    if raw_verb.is_empty() {
                        return make_err("Unknown verb");
                    }
                    let end = i + 2 + rel_end + 1;
                    last_atom_start = out.len();
                    out.push_str(&pattern[i..end]);
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i = end;
                    continue;
                }
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'?' {
                if i + 2 < bytes.len() {
                    match bytes[i + 2] {
                        // Extended bracketed character class `(?[...])`
                        b'[' => {
                            if let Some(end) = scan_regex_set_end(pattern, i) {
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                out.push_str(&pattern[i..end]);
                                i = end;
                                continue;
                            }
                            return make_err("Syntax error in (?[...])");
                        }
                        // Branch reset group `(?|...|...)`
                        b'|' => {
                            needs_fancy = true;
                            needs_perl_vm = true;
                            group_start_stack.push(out.len());
                            last_atom_start = out.len();
                            flag_stack.push(cur);
                            group_meta_stack.push((0, false));
                            branch_reset_stack.push((
                                group_start_stack.len(),
                                capture_count,
                                capture_count,
                            ));
                            out.push_str("(?|");
                            i += 3;
                            continue;
                        }
                        // Inline comment `(?#...)`
                        b'#' => {
                            let mut j = i + 3;
                            let mut closed = false;
                            while j < bytes.len() {
                                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                                    j += 2;
                                } else if bytes[j] == b')' {
                                    j += 1;
                                    closed = true;
                                    break;
                                } else {
                                    j += 1;
                                }
                            }
                            if !closed {
                                return make_err("Sequence (?#... not terminated");
                            }
                            i = j;
                            continue;
                        }
                        // Conditional group `(?(cond)yes|no)`
                        b'(' => {
                            needs_fancy = true;
                            needs_perl_vm = true;
                            group_start_stack.push(out.len());
                            last_atom_start = out.len();
                            flag_stack.push(cur);
                            group_meta_stack.push((0, false));
                            if bytes.get(i + 3) == Some(&b'?') || bytes.get(i + 3) == Some(&b'*') {
                                // Assertion condition `(?(?=...)...)` or `(?(*pla:...)...)` — emit `(?` and let next iter parse assertion
                                out.push_str("(?");
                                i += 2;
                            } else if let Some(rel_end) = pattern[i + 3..].find(')') {
                                let end = i + 3 + rel_end + 1;
                                out.push_str(&pattern[i..end]);
                                i = end;
                            } else {
                                out.push_str("(?(");
                                i += 3;
                            }
                            continue;
                        }
                        // Recursion `(?R)` or named subpattern call `(?&name)`
                        b'R' if bytes.get(i + 3) == Some(&b')') => {
                            needs_fancy = true;
                            needs_perl_vm = true;
                            last_atom_start = out.len();
                            out.push_str("(?R)");
                            i += 4;
                            continue;
                        }
                        b'&' => {
                            if let Some(rel_end) = pattern[i + 3..].find(')') {
                                let end = i + 3 + rel_end + 1;
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                out.push_str(&pattern[i..end]);
                                i = end;
                                continue;
                            }
                        }
                        // Numbered or relative subpattern call `(?0)`, `(?1)`, `(?+1)`, `(?-1)`
                        b'0'..=b'9' => {
                            let mut j = i + 2;
                            while j < bytes.len() && bytes[j].is_ascii_digit() {
                                j += 1;
                            }
                            if bytes.get(j) == Some(&b')') {
                                if let Ok(n) = pattern[i + 2..j].parse::<usize>() {
                                    if n > 0 {
                                        referenced_subcalls.push(n);
                                    }
                                }
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                out.push_str(&pattern[i..=j]);
                                i = j + 1;
                                continue;
                            }
                        }
                        b'+' | b'-'
                            if bytes
                                .get(i + 3)
                                .map(|b| b.is_ascii_digit())
                                .unwrap_or(false) =>
                        {
                            let mut j = i + 3;
                            while j < bytes.len() && bytes[j].is_ascii_digit() {
                                j += 1;
                            }
                            if bytes.get(j) == Some(&b')') {
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                out.push_str(&pattern[i..=j]);
                                i = j + 1;
                                continue;
                            }
                        }
                        // Perl 5.14 flag reset `(?^...)`
                        b'^' => {
                            let mut j = i + 3;
                            let mut on = String::new();
                            let mut a_cnt = 0u8;
                            let mut x_cnt = 0u8;
                            let mut saw_u = false;
                            let mut n_on = false;
                            let mut new_charset = CharsetMode::Default;
                            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                                let ch = bytes[j] as char;
                                match ch {
                                    'n' => n_on = true,
                                    'i' | 'm' | 's' => {
                                        if !on.contains(ch) {
                                            on.push(ch);
                                        }
                                    }
                                    'x' => {
                                        x_cnt = x_cnt.saturating_add(1);
                                        if !on.contains('x') {
                                            on.push('x');
                                        }
                                    }
                                    'a' => {
                                        a_cnt = a_cnt.saturating_add(1);
                                        new_charset = if a_cnt >= 2 {
                                            CharsetMode::AsciiAA
                                        } else {
                                            CharsetMode::Ascii
                                        };
                                    }
                                    'u' => {
                                        saw_u = true;
                                        new_charset = CharsetMode::Unicode;
                                    }
                                    'd' => {
                                        new_charset = if !pattern.contains(r"\X") {
                                            CharsetMode::DefaultExplicit
                                        } else {
                                            CharsetMode::Default
                                        };
                                    }
                                    'l' => new_charset = CharsetMode::Locale,
                                    _ => {}
                                }
                                j += 1;
                            }
                            if new_charset == CharsetMode::AsciiAA {
                                needs_perl_vm = true;
                                on.push_str("aa");
                            } else if new_charset == CharsetMode::DefaultExplicit {
                                needs_perl_vm = true;
                                on.push('d');
                            } else if new_charset == CharsetMode::Unicode && saw_u {
                                if on.contains('i')
                                    || flags.case_insensitive
                                    || pattern.contains("(?i")
                                {
                                    needs_perl_vm = true;
                                }
                                on.push('u');
                            } else if new_charset == CharsetMode::Locale
                                && (on.contains('i')
                                    || pattern.contains("(?i")
                                    || has_locale_sensitive
                                    || pattern.contains("[:"))
                            {
                                needs_perl_vm = true;
                                on.push('l');
                            } else if new_charset == CharsetMode::Ascii
                                && (has_regex_set
                                    || has_locale_sensitive
                                    || pattern.contains("[:")
                                    || on.contains('i')
                                    || flags.case_insensitive
                                    || pattern.contains("(?i"))
                            {
                                needs_perl_vm = true;
                                on.push('a');
                            }
                            let mut off = String::new();
                            for c in ['i', 'm', 's', 'x'] {
                                if !on.contains(c) {
                                    off.push(c);
                                }
                            }
                            let new_frame = NormFlagFrame {
                                i: on.contains('i'),
                                m: on.contains('m'),
                                s: on.contains('s'),
                                x: on.contains('x'),
                                xx: x_cnt >= 2,
                                n: n_on,
                                charset: new_charset,
                            };
                            if j < bytes.len() && bytes[j] == b':' {
                                group_start_stack.push(out.len());
                                last_atom_start = out.len();
                                out.push_str("(?");
                                out.push_str(&on);
                                if !off.is_empty() {
                                    out.push('-');
                                    out.push_str(&off);
                                }
                                out.push(':');
                                flag_stack.push(new_frame);
                                group_meta_stack.push((0, false));
                                i = j + 1;
                            } else if j < bytes.len() && bytes[j] == b')' {
                                out.push_str("(?");
                                out.push_str(&on);
                                if !off.is_empty() {
                                    out.push('-');
                                    out.push_str(&off);
                                }
                                out.push(')');
                                if let Some(top) = flag_stack.last_mut() {
                                    *top = new_frame;
                                }
                                i = j + 1;
                            } else {
                                out.push_str("(?");
                                out.push_str(&on);
                                if !off.is_empty() {
                                    out.push('-');
                                    out.push_str(&off);
                                }
                                i = j;
                            }
                            continue;
                        }
                        // Single-quoted named capture `(?'name'...)`
                        b'\'' => {
                            if let Some(rel_end) = pattern[i + 3..].find('\'') {
                                let name = &pattern[i + 3..i + 3 + rel_end];
                                if !is_valid_group_name(name) {
                                    return make_err("Group name must start with a non-digit word character");
                                }
                                group_start_stack.push(out.len());
                                last_atom_start = out.len();
                                capture_count += 1;
                                max_capture_count = max_capture_count.max(capture_count);
                                has_named_caps = true;
                                if capture_names.len() < capture_count {
                                    capture_names.push(Some(name.to_owned()));
                                }
                                let entry = name_to_internal.entry(name.to_owned()).or_default();
                                let internal = if entry.is_empty() {
                                    name.to_owned()
                                } else {
                                    format!("__pdup_{}_{}", capture_count, name)
                                };
                                out.push_str("(?<");
                                out.push_str(&internal);
                                out.push('>');
                                entry.push((capture_count, internal));
                                flag_stack.push(cur);
                                group_meta_stack.push((capture_count, false));
                                i = i + 3 + rel_end + 1;
                                continue;
                            }
                        }
                        // `(?<name>...)` vs lookbehind `(?<=...)` / `(?<!...)`
                        b'<' => {
                            if i + 3 < bytes.len() && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!') {
                                needs_fancy = true;
                                needs_perl_vm = true;
                                group_start_stack.push(out.len());
                                last_atom_start = out.len();
                                out.push_str(&pattern[i..i + 4]);
                                flag_stack.push(cur);
                                group_meta_stack.push((0, false));
                                i += 4;
                                continue;
                            }
                            if let Some(rel_end) = pattern[i + 3..].find('>') {
                                let name = &pattern[i + 3..i + 3 + rel_end];
                                if !is_valid_group_name(name) {
                                    return make_err("Group name must start with a non-digit word character");
                                }
                                group_start_stack.push(out.len());
                                last_atom_start = out.len();
                                capture_count += 1;
                                max_capture_count = max_capture_count.max(capture_count);
                                has_named_caps = true;
                                if capture_names.len() < capture_count {
                                    capture_names.push(Some(name.to_owned()));
                                }
                                let entry = name_to_internal.entry(name.to_owned()).or_default();
                                let internal = if entry.is_empty() {
                                    name.to_owned()
                                } else {
                                    format!("__pdup_{}_{}", capture_count, name)
                                };
                                out.push_str("(?<");
                                out.push_str(&internal);
                                out.push('>');
                                entry.push((capture_count, internal));
                                flag_stack.push(cur);
                                group_meta_stack.push((capture_count, false));
                                i = i + 3 + rel_end + 1;
                                continue;
                            }
                        }
                        // `(?P<name>...)`, `(?P=name)`, `(?P>name)`
                        b'P' if i + 3 < bytes.len() && bytes[i + 3] == b'<' => {
                            if let Some(rel_end) = pattern[i + 4..].find('>') {
                                let name = &pattern[i + 4..i + 4 + rel_end];
                                if !is_valid_group_name(name) {
                                    return make_err("Group name must start with a non-digit word character");
                                }
                                group_start_stack.push(out.len());
                                last_atom_start = out.len();
                                capture_count += 1;
                                max_capture_count = max_capture_count.max(capture_count);
                                has_named_caps = true;
                                if capture_names.len() < capture_count {
                                    capture_names.push(Some(name.to_owned()));
                                }
                                let entry = name_to_internal.entry(name.to_owned()).or_default();
                                let internal = if entry.is_empty() {
                                    name.to_owned()
                                } else {
                                    format!("__pdup_{}_{}", capture_count, name)
                                };
                                out.push_str("(?<");
                                out.push_str(&internal);
                                out.push('>');
                                entry.push((capture_count, internal));
                                flag_stack.push(cur);
                                group_meta_stack.push((capture_count, false));
                                i = i + 4 + rel_end + 1;
                                continue;
                            }
                        }
                        b'P' if i + 3 < bytes.len() && bytes[i + 3] == b'=' => {
                            if let Some(rel_end) = pattern[i + 4..].find(')') {
                                let name = &pattern[i + 4..i + 4 + rel_end];
                                if !is_valid_group_name(name) {
                                    return make_err("Group name must start with a non-digit word character");
                                }
                                let after = i + 4 + rel_end + 1;
                                let next_dig = bytes.get(after).map(|b| b.is_ascii_digit()).unwrap_or(false);
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                emit_named_backref(&mut out, name, &name_to_internal, next_dig);
                                i = after;
                                continue;
                            }
                        }
                        b'P' if i + 3 < bytes.len() && bytes[i + 3] == b'>' => {
                            if let Some(rel_end) = pattern[i + 4..].find(')') {
                                let name = &pattern[i + 4..i + 4 + rel_end];
                                if !is_valid_group_name(name) {
                                    return make_err("Group name must start with a non-digit word character");
                                }
                                needs_fancy = true;
                                needs_perl_vm = true;
                                last_atom_start = out.len();
                                out.push_str("(?&");
                                out.push_str(name);
                                out.push(')');
                                i = i + 4 + rel_end + 1;
                                continue;
                            }
                        }
                        // Non-capturing / lookahead / atomic
                        b':' | b'=' | b'!' | b'>' => {
                            if bytes[i + 2] != b':' {
                                needs_fancy = true;
                            }
                            group_start_stack.push(out.len());
                            last_atom_start = out.len();
                            out.push_str(&pattern[i..i + 3]);
                            flag_stack.push(cur);
                            group_meta_stack.push((0, false));
                            i += 3;
                            continue;
                        }
                        // Inline flag modifier `(?[imsxadlu-]+[:)])`
                        _ => {
                            let mut j = i + 2;
                            let mut on = String::new();
                            let mut off = String::new();
                            let mut in_off = false;
                            let mut valid = false;
                            let mut a_cnt = 0u8;
                            let mut x_cnt = 0u8;
                            let mut saw_u = false;
                            let mut n_opt: Option<bool> = None;
                            let mut new_charset = cur_charset;
                            while j < bytes.len() {
                                let b = bytes[j];
                                if b == b'-' && !in_off {
                                    in_off = true;
                                    j += 1;
                                } else if matches!(b, b'i' | b'm' | b's' | b'x' | b'a' | b'd' | b'l' | b'u' | b'n' | b'c' | b'g' | b'o') {
                                    match b {
                                        b'n' => {
                                            n_opt = Some(!in_off);
                                        }
                                        b'i' | b'm' | b's' => {
                                            let ch = b as char;
                                            if in_off {
                                                if !off.contains(ch) {
                                                    off.push(ch);
                                                }
                                            } else if !on.contains(ch) {
                                                on.push(ch);
                                            }
                                        }
                                        b'x' => {
                                            if in_off {
                                                if !off.contains('x') {
                                                    off.push('x');
                                                }
                                            } else {
                                                x_cnt = x_cnt.saturating_add(1);
                                                if !on.contains('x') {
                                                    on.push('x');
                                                }
                                            }
                                        }
                                        b'a' if !in_off => {
                                            a_cnt = a_cnt.saturating_add(1);
                                            new_charset = if a_cnt >= 2 {
                                                CharsetMode::AsciiAA
                                            } else {
                                                CharsetMode::Ascii
                                            };
                                        }
                                        b'u' if !in_off => {
                                            saw_u = true;
                                            new_charset = CharsetMode::Unicode;
                                        }
                                        b'd' if !in_off => {
                                            new_charset = if !pattern.contains(r"\X") {
                                                CharsetMode::DefaultExplicit
                                            } else {
                                                CharsetMode::Default
                                            };
                                        }
                                        b'l' if !in_off => new_charset = CharsetMode::Locale,
                                        _ => {}
                                    }
                                    j += 1;
                                } else if b == b':' || b == b')' {
                                    valid = true;
                                    break;
                                } else {
                                    break;
                                }
                            }
                            if valid {
                                let eff_i = if on.contains('i') {
                                    true
                                } else if off.contains('i') {
                                    false
                                } else {
                                    cur.i
                                };
                                if new_charset == CharsetMode::AsciiAA {
                                    needs_perl_vm = true;
                                    on.push_str("aa");
                                } else if new_charset == CharsetMode::DefaultExplicit {
                                    needs_perl_vm = true;
                                    on.push('d');
                                } else if new_charset == CharsetMode::Unicode && saw_u {
                                    if eff_i || pattern.contains("(?i") {
                                        needs_perl_vm = true;
                                    }
                                    on.push('u');
                                } else if new_charset == CharsetMode::Locale
                                    && (eff_i
                                        || pattern.contains("(?i")
                                        || has_locale_sensitive
                                        || pattern.contains("[:"))
                                {
                                    needs_perl_vm = true;
                                    on.push('l');
                                } else if new_charset == CharsetMode::Ascii
                                    && (has_regex_set
                                        || has_locale_sensitive
                                        || pattern.contains("[:")
                                        || eff_i
                                        || pattern.contains("(?i"))
                                {
                                    needs_perl_vm = true;
                                    on.push('a');
                                }
                                let mut new_frame = cur;
                                new_frame.charset = new_charset;
                                if let Some(nv) = n_opt {
                                    new_frame.n = nv;
                                }
                                if on.contains('i') {
                                    new_frame.i = true;
                                } else if off.contains('i') {
                                    new_frame.i = false;
                                }
                                if on.contains('m') {
                                    new_frame.m = true;
                                } else if off.contains('m') {
                                    new_frame.m = false;
                                }
                                if on.contains('s') {
                                    new_frame.s = true;
                                } else if off.contains('s') {
                                    new_frame.s = false;
                                }
                                if on.contains('x') {
                                    new_frame.x = true;
                                    new_frame.xx = x_cnt >= 2;
                                } else if off.contains('x') {
                                    new_frame.x = false;
                                    new_frame.xx = false;
                                }
                                if bytes[j] == b':' {
                                    group_start_stack.push(out.len());
                                    last_atom_start = out.len();
                                    if on.is_empty() && off.is_empty() {
                                        out.push_str("(?:");
                                    } else {
                                        out.push_str("(?");
                                        out.push_str(&on);
                                        if !off.is_empty() {
                                            out.push('-');
                                            out.push_str(&off);
                                        }
                                        out.push(':');
                                    }
                                    flag_stack.push(new_frame);
                                    group_meta_stack.push((0, false));
                                    i = j + 1;
                                    continue;
                                } else {
                                    // `)`
                                    if !on.is_empty() || !off.is_empty() {
                                        out.push_str("(?");
                                        out.push_str(&on);
                                        if !off.is_empty() {
                                            out.push('-');
                                            out.push_str(&off);
                                        }
                                        out.push(')');
                                    }
                                    if let Some(top) = flag_stack.last_mut() {
                                        *top = new_frame;
                                    }
                                    i = j + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
                // Fallback for any other `(?...)`
                group_start_stack.push(out.len());
                last_atom_start = out.len();
                out.push_str("(?");
                flag_stack.push(cur);
                group_meta_stack.push((0, false));
                i += 2;
                continue;
            }
            // Plain capturing group `(` (becomes non-capturing under `/n` or `(?n:...)`)
            group_start_stack.push(out.len());
            last_atom_start = out.len();
            if cur.n {
                flag_stack.push(cur);
                group_meta_stack.push((0, false));
                out.push_str("(?:");
            } else {
                capture_count += 1;
                max_capture_count = max_capture_count.max(capture_count);
                if capture_names.len() < capture_count {
                    capture_names.push(None);
                }
                flag_stack.push(cur);
                group_meta_stack.push((capture_count, false));
                out.push('(');
            }
            i += 1;
            continue;
        }

        if bytes[i] == b')' {
            if let Some(&(br_depth, _, _)) = branch_reset_stack.last() {
                if br_depth == group_start_stack.len() {
                    if let Some((_, _, mx)) = branch_reset_stack.pop() {
                        capture_count = mx.max(capture_count);
                        max_capture_count = max_capture_count.max(capture_count);
                        if capture_names.len() < capture_count {
                            capture_names.resize(capture_count, None);
                        }
                    }
                }
            }
            if flag_stack.len() > 1 {
                flag_stack.pop();
            }
            let (closed_cap, closed_opt) = if group_meta_stack.len() > 1 {
                group_meta_stack.pop().unwrap_or((0, false))
            } else {
                (0, false)
            };
            last_closed_cap = closed_cap > 0;
            last_closed_had_opt_cap = closed_opt;
            last_was_quant = false;
            last_was_keep = false;
            if closed_opt {
                if let Some(parent) = group_meta_stack.last_mut() {
                    parent.1 = true;
                }
            }
            out.push(')');
            last_atom_start = group_start_stack.pop().unwrap_or(out.len());
            i += 1;
            continue;
        }

        if bytes[i] == b'|' {
            if let Some(br) = branch_reset_stack.last_mut() {
                if br.0 == group_start_stack.len() {
                    br.2 = br.2.max(capture_count);
                    capture_count = br.1;
                }
            }
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            out.push('|');
            last_atom_start = out.len();
            i += 1;
            continue;
        }

        // Quantifiers `*`, `+`, `?` (including possessive `*+`, `++`, `?+` -> `(?>...)`)
        if matches!(bytes[i], b'*' | b'+' | b'?') {
            if last_was_quant {
                return make_err("Nested quantifiers");
            }
            let q = bytes[i] as char;
            if last_was_keep && (q == '*' || q == '+') {
                return make_err("\\K+ is forbidden - matches null string many times in regex");
            }
            if (q == '?' || q == '*') && last_closed_cap {
                if let Some(parent) = group_meta_stack.last_mut() {
                    parent.1 = true;
                }
            }
            if (q == '*' || q == '+') && last_closed_had_opt_cap {
                needs_perl_vm = true;
            }
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = true;
            last_was_keep = false;
            let mut mod_pos = i + 1;
            if cur_x {
                while mod_pos < bytes.len() && bytes[mod_pos].is_ascii_whitespace() {
                    mod_pos += 1;
                }
            }
            if bytes.get(mod_pos) == Some(&b'+') && last_atom_start < out.len() {
                if out[last_atom_start..] == *"(?:)" {
                    i = mod_pos + 1;
                    continue;
                }
                let atom = out[last_atom_start..].to_owned();
                out.truncate(last_atom_start);
                out.push_str("(?>");
                out.push_str(&atom);
                out.push(q);
                out.push(')');
                needs_fancy = true;
                i = mod_pos + 1;
                continue;
            }
            if last_atom_start < out.len() && out[last_atom_start..] == *"(?:)" {
                if bytes.get(mod_pos) == Some(&b'?') {
                    i = mod_pos + 1;
                } else {
                    i += 1;
                }
                continue;
            }
            out.push(q);
            if bytes.get(mod_pos) == Some(&b'?') {
                out.push('?');
                i = mod_pos + 1;
            } else {
                i += 1;
            }
            continue;
        }

        // Bounded quantifier `{m}`, `{m,}`, `{m,n}`, `{,n}`, `{ m , n }` (including possessive `{m,n}+`)
        if bytes[i] == b'{' {
            let mut j = i + 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let d1_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let d1_end = j;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let mut has_comma = false;
            let mut d2_start = j;
            let mut d2_end = j;
            if j < bytes.len() && bytes[j] == b',' {
                has_comma = true;
                j += 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                d2_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                d2_end = j;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
            }
            let has_d1 = d1_end > d1_start;
            let has_d2 = d2_end > d2_start;
            if j < bytes.len() && bytes[j] == b'}' && (has_d1 || (has_comma && has_d2)) {
                let min_v = if has_d1 {
                    pattern[d1_start..d1_end].parse::<usize>().ok()
                } else {
                    Some(0)
                };
                let max_v = if has_d2 {
                    pattern[d2_start..d2_end].parse::<usize>().ok()
                } else if has_comma {
                    None
                } else {
                    min_v
                };
                if let Some(mn) = min_v {
                    if let Some(mx) = max_v {
                        if mn > mx {
                            // Impossible quantifier `{m,n}` with `m > n` (Perl 5.34+ RT #130561):
                            // route to MiniProg where `wrap_quant` emits Jump+body+Fail (OPFAIL)
                            // so subpattern calls `(?N)` stay callable without entering the atom.
                            needs_perl_vm = true;
                            last_closed_cap = false;
                            last_closed_had_opt_cap = false;
                            last_was_quant = true;
                            last_was_keep = false;
                            out.push_str(&pattern[i..=j]);
                            i = j + 1;
                            continue;
                        }
                        if mx > 65534 {
                            has_huge_quant = true;
                        }
                    }
                    if last_was_quant {
                        return make_err("Nested quantifiers");
                    }
                    if last_was_keep && (max_v.is_none() || max_v.unwrap_or(0) > 1) {
                        return make_err("\\K+ is forbidden - matches null string many times in regex");
                    }
                    if mn > 65534 {
                        has_huge_quant = true;
                    }
                    if mn == 0 && last_closed_cap {
                        if let Some(parent) = group_meta_stack.last_mut() {
                            parent.1 = true;
                        }
                    }
                    if max_v.map(|mx| mx > 1).unwrap_or(true) && last_closed_had_opt_cap {
                        needs_perl_vm = true;
                    }
                    last_closed_cap = false;
                    last_closed_had_opt_cap = false;
                    last_was_quant = true;
                    last_was_keep = false;
                    let norm_q = match (has_comma, max_v) {
                        (false, _) => format!("{{{}}}", mn),
                        (true, None) => format!("{{{},}}", mn),
                        (true, Some(mx)) => format!("{{{},{}}}", mn, mx),
                    };
                    let mut mod_pos = j + 1;
                    if cur_x {
                        while mod_pos < bytes.len() && bytes[mod_pos].is_ascii_whitespace() {
                            mod_pos += 1;
                        }
                    }
                    if bytes.get(mod_pos) == Some(&b'+') && last_atom_start < out.len() {
                        if out[last_atom_start..] == *"(?:)" {
                            i = mod_pos + 1;
                            continue;
                        }
                        let atom = out[last_atom_start..].to_owned();
                        out.truncate(last_atom_start);
                        out.push_str("(?>");
                        out.push_str(&atom);
                        out.push_str(&norm_q);
                        out.push(')');
                        needs_fancy = true;
                        i = mod_pos + 1;
                        continue;
                    }
                    if last_atom_start < out.len() && out[last_atom_start..] == *"(?:)" {
                        if bytes.get(mod_pos) == Some(&b'?') {
                            i = mod_pos + 1;
                        } else {
                            i = j + 1;
                        }
                        continue;
                    }
                    out.push_str(&norm_q);
                    if bytes.get(mod_pos) == Some(&b'?') {
                        out.push('?');
                        i = mod_pos + 1;
                    } else {
                        i = j + 1;
                    }
                    continue;
                }
            }
        }

        // Full multi-char Unicode casefolding under /i (e.g. `ß` <-> `ss`, `ﬁ` <-> `fi`, Greek/Armenian)
        if cur_i && ci_expand_count < 1024 {
            if let Some((exp, end_pos)) =
                try_expand_ci_multifold_seq(pattern, i, cur_charset.fold_mode(locale_is_utf8), locale_is_utf8)
            {
                last_atom_start = out.len();
                last_was_quant = false;
                last_was_keep = false;
                out.push_str(exp);
                ci_expand_count += 1;
                i = end_pos;
                continue;
            }
        }

        let Some(ch) = pattern[i..].chars().next() else { break; };
        if cur_x && !ch.is_ascii() && is_perl_x_ws(ch) {
            i += ch.len_utf8();
            continue;
        }
        if !(cur_x && is_perl_x_ws(ch)) {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            last_atom_start = out.len();
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    for &g in &referenced_backrefs {
        if g == 0 || g > max_capture_count {
            return make_err("Reference to nonexistent group");
        }
    }
    for &g in &referenced_subcalls {
        if g > max_capture_count {
            return make_err("Reference to nonexistent group");
        }
    }
    (out, capture_names, needs_fancy, needs_perl_vm, has_huge_quant)
}


// ============================================================================
// Cold Perl Unicode Property Normalization, Blocks & Numeric_Value (Unicode 13.0)
// ============================================================================

#[inline]
fn scan_braced_prop_end(pattern: &str, open_brace: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_brace + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'x' && bytes.get(i + 2) == Some(&b'{') {
                depth += 1;
                i += 3;
                continue;
            }
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

#[inline(never)]
fn unescape_prop_hex(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains(r"\x{") {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'x') && bytes.get(i + 2) == Some(&b'{') {
            if let Some(rel) = raw[i + 3..].find('}') {
                let hex = &raw[i + 3..i + 3 + rel];
                let cleaned: String = hex
                    .chars()
                    .filter(|c| !matches!(c, '_' | ' ' | '\t'))
                    .collect();
                if let Ok(cp) = u32::from_str_radix(&cleaned, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        i = i + 3 + rel + 1;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = raw[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

#[inline(never)]
fn canonicalize_prop_token(s: &str, allow_amp: bool) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b.to_ascii_lowercase() as char);
        } else if b == b'&' && allow_amp {
            out.push('&');
        } else if b.is_ascii_whitespace() || b == b'_' || b == b'-' {
            continue;
        } else {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cold]
#[inline(never)]
fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cold]
#[inline(never)]
fn parse_perl_nv(raw: &str) -> Option<(i64, i64)> {
    // Check NaN (allows loose whitespace, `_`, `-`)
    if let Some(c) = canonicalize_prop_token(raw, false) {
        if c == "nan" {
            return Some((i64::MIN, 0));
        }
    }
    let mut cleaned = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_whitespace() || b == b'_' {
            continue;
        }
        if b.is_ascii() {
            cleaned.push(b as char);
        } else {
            return None;
        }
    }
    if cleaned.is_empty() {
        return None;
    }
    if let Some(slash) = cleaned.find('/') {
        let a_s = &cleaned[..slash];
        let b_s = &cleaned[slash + 1..];
        let parse_signed = |part: &str| -> Option<i128> {
            let pb = part.as_bytes();
            let (neg, rest) = if pb.first() == Some(&b'-') {
                (true, &part[1..])
            } else if pb.first() == Some(&b'+') {
                (false, &part[1..])
            } else {
                (false, part)
            };
            if rest.is_empty() || !rest.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let v: i128 = rest.trim_start_matches('0').parse::<i128>().unwrap_or(0);
            Some(if neg { -v } else { v })
        };
        let mut a = parse_signed(a_s)?;
        let mut b = parse_signed(b_s)?;
        if b == 0 {
            return None;
        }
        if a == 0 && (a_s.starts_with('-') || b_s.starts_with('-')) {
            return None;
        }
        if b < 0 {
            a = -a;
            b = -b;
        }
        let g = gcd_u128(a.unsigned_abs(), b.unsigned_abs()) as i128;
        let num = i64::try_from(a / g).ok()?;
        let den = i64::try_from(b / g).ok()?;
        return if lookup_nv_slice(num, den).is_some() {
            Some((num, den))
        } else {
            None
        };
    }
    // Decimal or scientific notation
    let cb = cleaned.as_bytes();
    let mut idx = 0usize;
    let neg = if cb.get(idx) == Some(&b'-') {
        idx += 1;
        true
    } else if cb.get(idx) == Some(&b'+') {
        idx += 1;
        false
    } else {
        false
    };
    let int_start = idx;
    while idx < cb.len() && cb[idx].is_ascii_digit() {
        idx += 1;
    }
    let int_part = &cleaned[int_start..idx];
    let frac_part = if cb.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < cb.len() && cb[idx].is_ascii_digit() {
            idx += 1;
        }
        &cleaned[frac_start..idx]
    } else {
        ""
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    let exp: i32 = if matches!(cb.get(idx), Some(b'e') | Some(b'E')) {
        idx += 1;
        let exp_neg = if cb.get(idx) == Some(&b'-') {
            idx += 1;
            true
        } else if cb.get(idx) == Some(&b'+') {
            idx += 1;
            false
        } else {
            false
        };
        let exp_start = idx;
        while idx < cb.len() && cb[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == exp_start {
            return None;
        }
        let ev: i32 = cleaned[exp_start..idx].parse().ok()?;
        if exp_neg { -ev } else { ev }
    } else {
        0
    };
    if idx != cb.len() || exp.abs() > 30 {
        return None;
    }
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);
    let orig_scale = exp - frac_part.len() as i32;
    let sig_str = digits.trim_start_matches('0');
    let sig_figs = sig_str.len();
    // Exact rational check
    let trimmed_sig = sig_str.trim_end_matches('0');
    let tz = sig_str.len() - trimmed_sig.len();
    let trimmed_scale = orig_scale + tz as i32;
    let (exact_num, exact_den) = if trimmed_sig.is_empty() {
        if neg {
            return None;
        }
        (0i128, 1i128)
    } else if trimmed_sig.len() <= 30 {
        let base_val: i128 = trimmed_sig.parse().ok()?;
        let signed = if neg { -base_val } else { base_val };
        if trimmed_scale >= 0 && trimmed_scale <= 18 {
            let p10 = 10i128.checked_pow(trimmed_scale as u32)?;
            (signed.checked_mul(p10)?, 1i128)
        } else if trimmed_scale < 0 && trimmed_scale >= -18 {
            let p10 = 10i128.checked_pow((-trimmed_scale) as u32)?;
            (signed, p10)
        } else {
            return None;
        }
    } else {
        return None;
    };
    let g = gcd_u128(exact_num.unsigned_abs(), exact_den.unsigned_abs()) as i128;
    if let (Ok(rn), Ok(rd)) = (i64::try_from(exact_num / g), i64::try_from(exact_den / g)) {
        if lookup_nv_slice(rn, rd).is_some() {
            return Some((rn, rd));
        }
    }
    // Rounded decimal approximation for Unicode fractions (requires >= 3 sig figs)
    if sig_figs >= 3 && orig_scale <= 0 && orig_scale >= -18 && sig_str.len() <= 20 {
        let orig_val_u: i128 = sig_str.parse().ok()?;
        let orig_val = if neg { -orig_val_u } else { orig_val_u };
        let pow10 = 10i128.checked_pow((-orig_scale) as u32)?;
        let mut hit: Option<(i64, i64)> = None;
        for &(fn_, fd) in NV_FRACTIONS {
            let lhs = (fn_ as i128).checked_mul(pow10)?;
            let rhs = orig_val.checked_mul(fd as i128)?;
            let diff = (lhs - rhs).abs();
            if diff.checked_mul(2)? <= fd as i128 {
                if hit.is_some() {
                    return None; // ambiguous
                }
                hit = Some((fn_, fd));
            }
        }
        return hit;
    }
    None
}

#[derive(Clone, Copy)]
enum StandaloneUniPropKind {
    SingleRange(u32, u32),
    PackedU32(&'static [u32]),
    PackedU32Filtered {
        data: &'static [u32],
        add: &'static [u32],
        exclude: &'static [(u32, u32)],
    },
    GcMask(u32),
    Trans {
        table: &'static [u32],
        target_cls: u8,
        hangul_mode: u8,
    },
    PresentIn(u8),
    IdTypeBit(u16),
    DtNonCanonical,
    Special(MiniPropKind),
    Always,
    Never,
}

#[derive(Clone, Copy)]
pub struct StandaloneUniProp {
    kind: StandaloneUniPropKind,
    neg: bool,
}

#[inline]
fn in_packed_u32(data: &[u32], cp: u32) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut lo_idx = 0usize;
    let mut hi_idx = data.len();
    while lo_idx < hi_idx {
        let mid = lo_idx + (hi_idx - lo_idx) / 2;
        let idx = if mid > 0 && (data[mid - 1] & 0x8000_0000) != 0 {
            mid - 1
        } else {
            mid
        };
        let v = data[idx];
        let (r_lo, r_hi, next_idx) = if (v & 0x8000_0000) != 0 {
            (v & 0x7FFF_FFFF, data[idx + 1], idx + 2)
        } else {
            (v, v, idx + 1)
        };
        if cp < r_lo {
            hi_idx = idx;
        } else if cp > r_hi {
            lo_idx = next_idx;
        } else {
            return true;
        }
    }
    false
}

#[inline]
fn lookup_trans_cls(table: &[u32], cp: u32) -> Option<u8> {
    if table.is_empty() {
        return None;
    }
    let key = cp << 8;
    let idx = match table.binary_search_by(|&entry| (entry & !0xFFu32).cmp(&key)) {
        Ok(i) => i,
        Err(0) => return None,
        Err(i) => i - 1,
    };
    Some((table[idx] & 0xFF) as u8)
}

impl StandaloneUniProp {
    #[inline(never)]
    pub fn matches_cp(&self, cp: u64) -> bool {
        self.matches_cp_opt_ctx(cp, None)
    }

    #[inline(never)]
    pub fn matches_cp_ctx(&self, cp: u64, ctx: &mut MatchContext) -> bool {
        self.matches_cp_opt_ctx(cp, Some(ctx))
    }

    #[inline(never)]
    fn matches_cp_opt_ctx(&self, cp: u64, ctx: Option<&mut MatchContext>) -> bool {
        let hit = match self.kind {
            StandaloneUniPropKind::Always => true,
            StandaloneUniPropKind::Never => false,
            StandaloneUniPropKind::Special(kind) => match_mini_prop_cp(cp, kind, false, ctx),
            StandaloneUniPropKind::GcMask(mask) => {
                let cls = crate::unidata::gc_class_of_cp(cp);
                let ok = (mask & (1u32 << cls)) != 0;
                if cp > 0x10_FFFF && ok {
                    if let Some(ctx) = ctx {
                        ctx.record_non_unicode_prop_warning(cp);
                    }
                }
                ok
            }
            StandaloneUniPropKind::SingleRange(lo, hi) => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else {
                    let c = cp as u32;
                    c >= lo && c <= hi
                }
            }
            StandaloneUniPropKind::PackedU32(data) => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else {
                    in_packed_u32(data, cp as u32)
                }
            }
            StandaloneUniPropKind::PackedU32Filtered { data, add, exclude } => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else {
                    let c = cp as u32;
                    add.contains(&c)
                        || (in_packed_u32(data, c)
                            && !exclude.iter().any(|&(l, h)| c >= l && c <= h))
                }
            }
            StandaloneUniPropKind::Trans {
                table,
                target_cls,
                hangul_mode,
            } => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else {
                    let c = cp as u32;
                    if (hangul_mode == 1 && (target_cls == GCB_LV || target_cls == GCB_LVT))
                        || (hangul_mode == 2 && (target_cls == LB_H2 || target_cls == LB_H3))
                        || (hangul_mode == 3 && (target_cls == 4 || target_cls == 5))
                    {
                        if (0xAC00..=0xD7A3).contains(&c) {
                            let is_lv = (hangul_mode == 1 && target_cls == GCB_LV)
                                || (hangul_mode == 2 && target_cls == LB_H2)
                                || (hangul_mode == 3 && target_cls == 4);
                            if is_lv {
                                (c - 0xAC00) % 28 == 0
                            } else {
                                (c - 0xAC00) % 28 != 0
                            }
                        } else {
                            false
                        }
                    } else if hangul_mode != 0 && target_cls == 0 && (0xAC00..=0xD7A3).contains(&c) {
                        false
                    } else {
                        lookup_trans_cls(table, c) == Some(target_cls)
                    }
                }
            }
            StandaloneUniPropKind::PresentIn(target_age) => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else if let Some(cls) = lookup_trans_cls(&crate::unidata::AGE_TRANS[..], cp as u32) {
                    if target_age == 0 {
                        cls == 0
                    } else {
                        cls >= 1 && cls <= target_age
                    }
                } else {
                    false
                }
            }
            StandaloneUniPropKind::IdTypeBit(bit) => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else if let Some(combo) = lookup_trans_cls(&crate::unidata::ID_TYPE_TRANS[..], cp as u32) {
                    (crate::unidata::ID_TYPE_MASKS[combo as usize] & bit) != 0
                } else {
                    false
                }
            }
            StandaloneUniPropKind::DtNonCanonical => {
                if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
                    false
                } else if let Some(cls) = lookup_trans_cls(&crate::unidata::DT_TRANS[..], cp as u32) {
                    cls != 0 && cls != 12
                } else {
                    false
                }
            }
        };
        hit != self.neg
    }
}

enum UniPropSink<'a> {
    String(&'a mut String),
    Direct(Option<StandaloneUniProp>),
}

#[cold]
#[inline(never)]
fn emit_class_body(body: &str, neg: bool, in_char_class: bool, out: &mut String) {
    if neg {
        out.push_str("[^");
        out.push_str(body);
        out.push(']');
    } else if in_char_class {
        out.push_str(body);
    } else {
        out.push('[');
        out.push_str(body);
        out.push(']');
    }
}

#[cold]
#[inline(never)]
fn emit_class_body_sink(body: &str, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    match sink {
        UniPropSink::String(out) => emit_class_body(body, neg, in_char_class, out),
        UniPropSink::Direct(slot) => {
            *slot = match body {
                r"\s\S" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::Always,
                    neg,
                }),
                r"\x00-\x7F" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(0, 0x7F),
                    neg,
                }),
                "0-9" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(b'0' as u32, b'9' as u32),
                    neg,
                }),
                "A-Z" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(b'A' as u32, b'Z' as u32),
                    neg,
                }),
                "a-z" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(b'a' as u32, b'z' as u32),
                    neg,
                }),
                r"\x21-\x7E" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(0x21, 0x7E),
                    neg,
                }),
                r"\x20-\x7E" => Some(StandaloneUniProp {
                    kind: StandaloneUniPropKind::SingleRange(0x20, 0x7E),
                    neg,
                }),
                _ => None,
            };
        }
    }
}

#[cold]
#[inline(never)]
fn emit_empty_class_sink(neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    match sink {
        UniPropSink::String(out) => {
            if neg {
                emit_class_body(r"\s\S", false, in_char_class, out);
            } else {
                out.push_str(r"[^\s\S]");
            }
        }
        UniPropSink::Direct(slot) => {
            *slot = Some(StandaloneUniProp {
                kind: StandaloneUniPropKind::Never,
                neg,
            });
        }
    }
}

#[cold]
#[inline(never)]
fn emit_single_range(lo: u32, hi: u32, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    // Surrogate-only blocks (D800..=DFFF): emit sentinel-aware MiniProg property names
    // so surrogates encoded via EXT_UTF8_PREFIX match accurately in MiniProg.
    if lo >= 0xD800 && hi <= 0xDFFF {
        let pname = match (lo, hi) {
            (0xD800, 0xDB7F) => "__PerlHighSurrogates",
            (0xDB80, 0xDBFF) => "__PerlHighPuSurrogates",
            (0xDC00, 0xDFFF) => "__PerlLowSurrogates",
            (0xD800, 0xDFFF) => "__PerlSurrogate",
            _ => {
                emit_empty_class_sink(neg, in_char_class, sink);
                return;
            }
        };
        emit_prop_name(pname, neg, sink);
        return;
    }
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::SingleRange(lo, hi),
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let mut body = String::with_capacity(24);
    let push_r = |a: u32, b: u32, dst: &mut String| {
        if a == b {
            dst.push_str(&format!("\\x{{{:X}}}", a));
        } else {
            dst.push_str(&format!("\\x{{{:X}}}-\\x{{{:X}}}", a, b));
        }
    };
    if hi < 0xD800 || lo > 0xDFFF {
        push_r(lo, hi, &mut body);
    } else {
        if lo < 0xD800 {
            push_r(lo, 0xD7FF, &mut body);
        }
        if hi > 0xDFFF {
            push_r(0xE000, hi, &mut body);
        }
    }
    emit_class_body(&body, neg, in_char_class, out);
}

#[cold]
#[inline(never)]
fn emit_packed_ranges(slice: (usize, usize), neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    let data = &NV_PACKED_RANGES[slice.0..slice.0 + slice.1];
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::PackedU32(data),
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let mut body = String::with_capacity(data.len() * 8);
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        if (v & 0x8000_0000) != 0 {
            let lo = v & 0x7FFF_FFFF;
            let hi = data[k + 1];
            body.push_str(&format!("\\x{{{:X}}}-\\x{{{:X}}}", lo, hi));
            k += 2;
        } else {
            body.push_str(&format!("\\x{{{:X}}}", v));
            k += 1;
        }
    }
    emit_class_body(&body, neg, in_char_class, out);
}

#[cold]
#[inline(never)]
fn append_u32_packed_body(data: &[u32], body: &mut String) {
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        if (v & 0x8000_0000) != 0 {
            let lo = v & 0x7FFF_FFFF;
            let hi = data[k + 1];
            push_safe_cp_range(lo, hi, body);
            k += 2;
        } else {
            push_safe_cp_range(v, v, body);
            k += 1;
        }
    }
}

#[cold]
#[inline(never)]
fn append_gc_mask_body(mask: u32, body: &mut String) {
    let table = &crate::unidata::GC_TRANS[..];
    let mut run_lo: Option<u32> = None;
    let mut run_hi: u32 = 0;
    for idx in 0..table.len() {
        let cls = (table[idx] & 0xFF) as u32;
        let lo = table[idx] >> 8;
        let hi = if idx + 1 < table.len() {
            (table[idx + 1] >> 8) - 1
        } else {
            0x10_FFFF
        };
        if (mask & (1u32 << cls)) != 0 {
            if cls == 27 {
                // Cs (Surrogate) contains no Rust UTF-8 scalar values; standalone Cs is emitted
                // as `\p{__PerlSurrogate}` in `emit_gc_mask`.
                if let Some(rl) = run_lo.take() {
                    push_safe_cp_range(rl, run_hi, body);
                }
            } else if let Some(rl) = run_lo {
                if lo == run_hi + 1 {
                    run_hi = hi;
                } else {
                    push_safe_cp_range(rl, run_hi, body);
                    run_lo = Some(lo);
                    run_hi = hi;
                }
            } else {
                run_lo = Some(lo);
                run_hi = hi;
            }
        }
    }
    if let Some(rl) = run_lo {
        push_safe_cp_range(rl, run_hi, body);
    }
}

#[cold]
#[inline(never)]
fn emit_gc_mask(mask: u32, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if mask == (1u32 << 27) {
        emit_prop_name("__PerlSurrogate", neg, sink);
        return;
    }
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::GcMask(mask),
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let mut body = String::with_capacity(256);
    append_gc_mask_body(mask, &mut body);
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_script_id(sc_id: u8, is_scx: bool, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if is_scx {
        if let Some(sl) = crate::unidata::lookup_scx_override(sc_id) {
            emit_u32_packed_slice(sl, neg, in_char_class, sink);
            return;
        }
    }
    emit_trans_class(&crate::unidata::SC_TRANS[..], sc_id, 0, neg, in_char_class, sink);
}

#[cold]
#[inline(never)]
fn emit_native_prop(canon_name: &str, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) -> bool {
    match canon_name {
        "any" | "unicode" => {
            emit_prop_name("__PerlUnicodeAny", neg, sink);
            return true;
        }
        "all" => {
            emit_prop_name("__PerlAll", neg, sink);
            return true;
        }
        "ascii" => {
            emit_class_body_sink(r"\x00-\x7F", neg, in_char_class, sink);
            return true;
        }
        _ => {}
    }
    if let Some(mask) = crate::unidata::lookup_gc_mask(canon_name) {
        emit_gc_mask(mask, neg, in_char_class, sink);
        return true;
    }
    if let Some(sl) = crate::unidata::lookup_bin_prop(canon_name) {
        emit_u32_packed_slice(sl, neg, in_char_class, sink);
        return true;
    }
    if let Some(sc_id) = crate::unidata::lookup_script_id(canon_name) {
        emit_script_id(sc_id, false, neg, in_char_class, sink);
        return true;
    }
    false
}

#[cold]
#[inline(never)]
fn emit_prop_name(name: &str, neg: bool, sink: &mut UniPropSink<'_>) {
    match sink {
        UniPropSink::String(out) => {
            out.push_str(if neg { r"\P{" } else { r"\p{" });
            out.push_str(name);
            out.push('}');
        }
        UniPropSink::Direct(slot) => {
            let special = match name {
                "__PerlSurrogate" => Some(MiniPropKind::Surrogate),
                "__PerlHighSurrogates" => Some(MiniPropKind::HighSurrogates),
                "__PerlHighPuSurrogates" => Some(MiniPropKind::HighPuSurrogates),
                "__PerlLowSurrogates" => Some(MiniPropKind::LowSurrogates),
                "__PerlUnicodeAny" => Some(MiniPropKind::UnicodeAny),
                "__PerlAll" => Some(MiniPropKind::All),
                _ => None,
            };
            *slot = special.map(|k| StandaloneUniProp {
                kind: StandaloneUniPropKind::Special(k),
                neg,
            });
        }
    }
}

#[cold]
#[inline(never)]
fn push_safe_cp_range(lo: u32, hi: u32, body: &mut String) {
    if lo > hi {
        return;
    }
    let emit_pair = |a: u32, b: u32, dst: &mut String| {
        if a == b {
            dst.push_str(&format!("\\x{{{:X}}}", a));
        } else {
            dst.push_str(&format!("\\x{{{:X}}}-\\x{{{:X}}}", a, b));
        }
    };
    if hi < 0xD800 || lo > 0xDFFF {
        emit_pair(lo, hi, body);
    } else {
        if lo < 0xD800 {
            emit_pair(lo, 0xD7FF, body);
        }
        if hi > 0xDFFF {
            emit_pair(0xE000, hi, body);
        }
    }
}

#[inline(never)]
fn emit_u32_packed_slice(data: &'static [u32], neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: if data.is_empty() {
                StandaloneUniPropKind::Never
            } else {
                StandaloneUniPropKind::PackedU32(data)
            },
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let mut body = String::with_capacity(data.len() * 8);
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        if (v & 0x8000_0000) != 0 {
            let lo = v & 0x7FFF_FFFF;
            let hi = data[k + 1];
            push_safe_cp_range(lo, hi, &mut body);
            k += 2;
        } else {
            push_safe_cp_range(v, v, &mut body);
            k += 1;
        }
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_u32_packed_slice_filtered(
    data: &'static [u32],
    add: &'static [u32],
    exclude: &'static [(u32, u32)],
    neg: bool,
    in_char_class: bool,
    sink: &mut UniPropSink<'_>,
) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::PackedU32Filtered { data, add, exclude },
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let mut body = String::with_capacity(data.len() * 8 + 16);
    for &cp in add {
        push_safe_cp_range(cp, cp, &mut body);
    }
    let mut k = 0usize;
    while k < data.len() {
        let v = data[k];
        let (lo, hi) = if (v & 0x8000_0000) != 0 {
            let l = v & 0x7FFF_FFFF;
            let h = data[k + 1];
            k += 2;
            (l, h)
        } else {
            k += 1;
            (v, v)
        };
        let mut cur = lo;
        for &(ex_lo, ex_hi) in exclude {
            if ex_hi < cur || ex_lo > hi {
                continue;
            }
            if ex_lo > cur {
                push_safe_cp_range(cur, ex_lo - 1, &mut body);
            }
            if ex_hi >= hi {
                cur = hi + 1;
                break;
            }
            cur = ex_hi + 1;
        }
        if cur <= hi {
            push_safe_cp_range(cur, hi, &mut body);
        }
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_trans_class(
    table: &'static [u32],
    target_cls: u8,
    hangul_mode: u8,
    neg: bool,
    in_char_class: bool,
    sink: &mut UniPropSink<'_>,
) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::Trans {
                table,
                target_cls,
                hangul_mode,
            },
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    // hangul_mode: 0 = none, 1 = GCB (LV=12, LVT=13), 2 = LB (H2=17, H3=18), 3 = HST (LV=4, LVT=5)
    let mut body = String::with_capacity(256);
    if (hangul_mode == 1 && (target_cls == GCB_LV || target_cls == GCB_LVT))
        || (hangul_mode == 2 && (target_cls == LB_H2 || target_cls == LB_H3))
        || (hangul_mode == 3 && (target_cls == 4 || target_cls == 5))
    {
        let is_lv = (hangul_mode == 1 && target_cls == GCB_LV)
            || (hangul_mode == 2 && target_cls == LB_H2)
            || (hangul_mode == 3 && target_cls == 4);
        let mut base = 0xAC00u32;
        while base <= 0xD7A3 {
            if is_lv {
                push_safe_cp_range(base, base, &mut body);
            } else {
                push_safe_cp_range(base + 1, base + 27, &mut body);
            }
            base += 28;
        }
        emit_class_body(&body, neg, in_char_class, out);
        return;
    }
    for idx in 0..table.len() {
        let cls = (table[idx] & 0xFF) as u8;
        if cls != target_cls {
            continue;
        }
        let lo = table[idx] >> 8;
        let hi = if idx + 1 < table.len() {
            (table[idx + 1] >> 8) - 1
        } else {
            0x10_FFFF
        };
        if hangul_mode != 0 && target_cls == 0 && lo <= 0xD7A3 && hi >= 0xAC00 {
            if lo < 0xAC00 {
                push_safe_cp_range(lo, 0xABFF, &mut body);
            }
            if hi > 0xD7A3 {
                push_safe_cp_range(0xD7A4, hi, &mut body);
            }
        } else {
            push_safe_cp_range(lo, hi, &mut body);
        }
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_present_in(target_age: u8, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::PresentIn(target_age),
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let table = &crate::unidata::AGE_TRANS[..];
    let mut body = String::with_capacity(256);
    let mut run_lo: Option<u32> = None;
    let mut run_hi: u32 = 0;
    for idx in 0..table.len() {
        let cls = (table[idx] & 0xFF) as u8;
        let matches = if target_age == 0 {
            cls == 0
        } else {
            cls >= 1 && cls <= target_age
        };
        if !matches {
            continue;
        }
        let lo = table[idx] >> 8;
        let hi = if idx + 1 < table.len() {
            (table[idx + 1] >> 8) - 1
        } else {
            0x10_FFFF
        };
        if let Some(rl) = run_lo {
            if lo == run_hi + 1 {
                run_hi = hi;
            } else {
                push_safe_cp_range(rl, run_hi, &mut body);
                run_lo = Some(lo);
                run_hi = hi;
            }
        } else {
            run_lo = Some(lo);
            run_hi = hi;
        }
    }
    if let Some(rl) = run_lo {
        push_safe_cp_range(rl, run_hi, &mut body);
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_id_type_bit(bit: u16, neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::IdTypeBit(bit),
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let table = &crate::unidata::ID_TYPE_TRANS[..];
    let masks = &crate::unidata::ID_TYPE_MASKS[..];
    let mut body = String::with_capacity(256);
    let mut run_lo: Option<u32> = None;
    let mut run_hi: u32 = 0;
    for idx in 0..table.len() {
        let combo = (table[idx] & 0xFF) as usize;
        if (masks[combo] & bit) == 0 {
            continue;
        }
        let lo = table[idx] >> 8;
        let hi = if idx + 1 < table.len() {
            (table[idx + 1] >> 8) - 1
        } else {
            0x10_FFFF
        };
        if let Some(rl) = run_lo {
            if lo == run_hi + 1 {
                run_hi = hi;
            } else {
                push_safe_cp_range(rl, run_hi, &mut body);
                run_lo = Some(lo);
                run_hi = hi;
            }
        } else {
            run_lo = Some(lo);
            run_hi = hi;
        }
    }
    if let Some(rl) = run_lo {
        push_safe_cp_range(rl, run_hi, &mut body);
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[cold]
#[inline(never)]
fn emit_dt_non_canonical(neg: bool, in_char_class: bool, sink: &mut UniPropSink<'_>) {
    if let UniPropSink::Direct(slot) = sink {
        *slot = Some(StandaloneUniProp {
            kind: StandaloneUniPropKind::DtNonCanonical,
            neg,
        });
        return;
    }
    let UniPropSink::String(out) = sink else { unreachable!() };
    let table = &crate::unidata::DT_TRANS[..];
    let mut body = String::with_capacity(256);
    let mut run_lo: Option<u32> = None;
    let mut run_hi: u32 = 0;
    for idx in 0..table.len() {
        let cls = (table[idx] & 0xFF) as u8;
        // 0 = Canonical, 12 = None; everything else is Non_Canonical (compatibility decomposition)
        if cls == 0 || cls == 12 {
            continue;
        }
        let lo = table[idx] >> 8;
        let hi = if idx + 1 < table.len() {
            (table[idx + 1] >> 8) - 1
        } else {
            0x10_FFFF
        };
        if let Some(rl) = run_lo {
            if lo == run_hi + 1 {
                run_hi = hi;
            } else {
                push_safe_cp_range(rl, run_hi, &mut body);
                run_lo = Some(lo);
                run_hi = hi;
            }
        } else {
            run_lo = Some(lo);
            run_hi = hi;
        }
    }
    if let Some(rl) = run_lo {
        push_safe_cp_range(rl, run_hi, &mut body);
    }
    if body.is_empty() {
        if neg {
            emit_class_body(r"\s\S", false, in_char_class, out);
        } else {
            out.push_str(r"[^\s\S]");
        }
    } else {
        emit_class_body(&body, neg, in_char_class, out);
    }
}

#[inline(never)]
fn is_perl_rejected_contributory_prop(name: &str) -> bool {
    matches!(
        name,
        "otheralphabetic"
            | "oalpha"
            | "otherdefaultignorablecodepoint"
            | "odi"
            | "othergraphemeextend"
            | "ogrext"
            | "otheridcontinue"
            | "oidc"
            | "otheridstart"
            | "oids"
            | "otherlowercase"
            | "olower"
            | "othermath"
            | "omath"
            | "otheruppercase"
            | "oupper"
    )
}

#[cold]
#[inline(never)]
fn lookup_gcb_prop_val(vc: &str) -> Option<u8> {
    match vc {
        "xx" | "other" => Some(0),
        "cr" => Some(GCB_CR),
        "lf" => Some(GCB_LF),
        "cn" | "control" => Some(GCB_CONTROL),
        "ex" | "extend" => Some(GCB_EXTEND),
        "zwj" => Some(GCB_ZWJ),
        "ri" | "regionalindicator" => Some(GCB_RI),
        "pp" | "prepend" => Some(GCB_PREPEND),
        "sm" | "spacingmark" => Some(GCB_SPACINGMARK),
        "l" => Some(GCB_L),
        "v" => Some(GCB_V),
        "t" => Some(GCB_T),
        "lv" => Some(GCB_LV),
        "lvt" => Some(GCB_LVT),
        "eb" | "ebase" | "ebg" | "ebasegaz" | "em" | "emodifier" | "gaz" | "glueafterzwj" => {
            Some(255)
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn lookup_wb_prop_val(vc: &str) -> Option<u8> {
    match vc {
        "xx" | "other" => Some(0),
        "cr" => Some(WB_CR),
        "lf" => Some(WB_LF),
        "nl" | "newline" => Some(WB_NEWLINE),
        "extend" => Some(WB_EXTEND),
        "zwj" => Some(WB_ZWJ),
        "ri" | "regionalindicator" => Some(WB_RI),
        "fo" | "format" => Some(WB_FORMAT),
        "ka" | "katakana" => Some(WB_KATAKANA),
        "hl" | "hebrewletter" => Some(WB_HEBREW_LETTER),
        "le" | "aletter" => Some(WB_ALETTER),
        "sq" | "singlequote" => Some(WB_SINGLE_QUOTE),
        "dq" | "doublequote" => Some(WB_DOUBLE_QUOTE),
        "mb" | "midnumlet" => Some(WB_MIDNUMLET),
        "ml" | "midletter" => Some(WB_MIDLETTER),
        "mn" | "midnum" => Some(WB_MIDNUM),
        "nu" | "numeric" => Some(WB_NUMERIC),
        "ex" | "extendnumlet" => Some(WB_EXTENDNUMLET),
        "wsegspace" => Some(WB_WSEGSPACE),
        "eb" | "ebase" | "ebg" | "ebasegaz" | "em" | "emodifier" | "gaz" | "glueafterzwj" => {
            Some(255)
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn lookup_sb_prop_val(vc: &str) -> Option<u8> {
    match vc {
        "xx" | "other" => Some(0),
        "cr" => Some(SB_CR),
        "lf" => Some(SB_LF),
        "ex" | "extend" => Some(SB_EXTEND),
        "se" | "sep" => Some(SB_SEP),
        "fo" | "format" => Some(SB_FORMAT),
        "sp" => Some(SB_SP),
        "lo" | "lower" => Some(SB_LOWER),
        "up" | "upper" => Some(SB_UPPER),
        "le" | "oletter" => Some(SB_OLETTER),
        "nu" | "numeric" => Some(SB_NUMERIC),
        "at" | "aterm" => Some(SB_ATERM),
        "sc" | "scontinue" => Some(SB_SCONTINUE),
        "st" | "sterm" => Some(SB_STERM),
        "cl" | "close" => Some(SB_CLOSE),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn lookup_lb_prop_val(vc: &str) -> Option<u8> {
    match vc {
        "xx" | "unknown" => Some(LB_XX),
        "ai" | "ambiguous" => Some(LB_AI),
        "al" | "alphabetic" => Some(LB_AL),
        "b2" | "breakboth" => Some(LB_B2),
        "ba" | "breakafter" => Some(LB_BA),
        "bb" | "breakbefore" => Some(LB_BB),
        "bk" | "mandatorybreak" => Some(LB_BK),
        "cb" | "contingentbreak" => Some(LB_CB),
        "cj" | "conditionaljapanesestarter" => Some(LB_CJ),
        "cl" | "closepunctuation" => Some(LB_CL),
        "cm" | "combiningmark" => Some(LB_CM),
        "cp" | "closeparenthesis" => Some(LB_CP),
        "cr" | "carriagereturn" => Some(LB_CR),
        "eb" | "ebase" => Some(LB_EB),
        "em" | "emodifier" => Some(LB_EM),
        "ex" | "exclamation" => Some(LB_EX),
        "gl" | "glue" => Some(LB_GL),
        "h2" => Some(LB_H2),
        "h3" => Some(LB_H3),
        "hl" | "hebrewletter" => Some(LB_HL),
        "hy" | "hyphen" => Some(LB_HY),
        "id" | "ideographic" => Some(LB_ID),
        "in" | "inseparable" | "inseperable" => Some(LB_IN),
        "is" | "infixnumeric" => Some(LB_IS),
        "jl" => Some(LB_JL),
        "jt" => Some(LB_JT),
        "jv" => Some(LB_JV),
        "lf" | "linefeed" => Some(LB_LF),
        "nl" | "nextline" => Some(LB_NL),
        "ns" | "nonstarter" => Some(LB_NS),
        "nu" | "numeric" => Some(LB_NU),
        "op" | "openpunctuation" => Some(LB_OP),
        "po" | "postfixnumeric" => Some(LB_PO),
        "pr" | "prefixnumeric" => Some(LB_PR),
        "qu" | "quotation" => Some(LB_QU),
        "ri" | "regionalindicator" => Some(LB_RI),
        "sa" | "complexcontext" => Some(LB_SA),
        "sg" | "surrogate" => Some(LB_SG),
        "sp" | "space" => Some(LB_SP),
        "sy" | "breaksymbols" => Some(LB_SY),
        "wj" | "wordjoiner" => Some(LB_WJ),
        "zw" | "zwspace" => Some(LB_ZW),
        "zwj" => Some(LB_ZWJ),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn is_titlecase_prop_name(raw: &str) -> bool {
    let mut norm = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(c, ' ' | '\t' | '_' | '-') {
            continue;
        }
        norm.push(c.to_ascii_lowercase());
    }
    let rest = norm
        .strip_prefix("gc=")
        .or_else(|| norm.strip_prefix("gc:"))
        .or_else(|| norm.strip_prefix("generalcategory="))
        .or_else(|| norm.strip_prefix("generalcategory:"))
        .unwrap_or(&norm);
    let key = rest.strip_prefix("is").unwrap_or(rest);
    matches!(key, "lt" | "title" | "titlecase" | "titlecaseletter")
}

#[cold]
#[inline(never)]
fn normalize_perl_uniprop(raw: &str, is_upper_p: bool, in_char_class: bool, out: &mut String) -> bool {
    let mut sink = UniPropSink::String(out);
    normalize_perl_uniprop_sink(raw, is_upper_p, in_char_class, &mut sink)
}

#[inline(never)]
pub fn try_compile_standalone_uniprop(pattern: &str, flags: RegexFlags) -> Option<StandaloneUniProp> {
    if flags.case_insensitive || flags.is_ascii_a() || flags.is_ascii_aa() || flags.extended {
        return None;
    }
    // Strip standard Perl `qr//` wrapper `(?^:...)` / `(?^u:...)` / `(?^d:...)`
    let inner_pat = if let Some(rest) = pattern.strip_prefix("(?^") {
        let colon = rest.find(':')?;
        let fl = &rest[..colon];
        if !rest.ends_with(')') || !fl.chars().all(|c| matches!(c, 'u' | 'd' | 's' | 'm')) {
            return None;
        }
        let body = &rest[colon + 1..rest.len() - 1];
        if body.contains('(') || body.contains(')') || body.contains('|') {
            return None;
        }
        body
    } else {
        pattern
    };
    let bytes = inner_pat.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'\\' || !matches!(bytes[1], b'p' | b'P') || bytes[2] != b'{' {
        return None;
    }
    let close = scan_braced_prop_end(inner_pat, 2)?;
    if close + 1 != bytes.len() {
        return None;
    }
    let prop = &inner_pat[3..close];
    if prop == "L_" {
        return None;
    }
    let mut sink = UniPropSink::Direct(None);
    if normalize_perl_uniprop_sink(prop, bytes[1] == b'P', false, &mut sink) {
        if let UniPropSink::Direct(res) = sink {
            return res;
        }
    }
    None
}

#[inline(never)]
fn normalize_perl_uniprop_sink(
    raw: &str,
    is_upper_p: bool,
    in_char_class: bool,
    out: &mut UniPropSink<'_>,
) -> bool {
    let unescaped = unescape_prop_hex(raw);
    let s = unescaped.as_ref().trim_start_matches(|c: char| c.is_ascii_whitespace());
    if s.is_empty() {
        return false;
    }
    let (mut neg, s) = if let Some(rest) = s.strip_prefix('^') {
        (!is_upper_p, rest)
    } else {
        (is_upper_p, s)
    };
    if s.is_empty() {
        return false;
    }

    // Package-qualified Perl user-defined property (`pkg::Is*` / `pkg::In*`)
    if s.contains("::") && !s.contains('=') {
        if is_deferred_user_prop(s) {
            emit_prop_name("__PerlDeferredProp", neg, out);
            return true;
        }
        return false;
    }

    // Key=Val or Key:Val property
    if let Some(sep_pos) = s.find(|c| c == '=' || c == ':') {
        let key_raw = &s[..sep_pos];
        let mut val_raw = &s[sep_pos + 1..];
        if key_raw.is_empty() || val_raw.is_empty() {
            return false;
        }
        // Perl wildcard value: `=:\A<literal>\z:` or `=:(?aa)s:` / `=:(?-s)s:`
        let mut is_gc_s_wildcard = false;
        if val_raw.len() >= 2 && val_raw.starts_with(':') && val_raw.ends_with(':') {
            let w = &val_raw[1..val_raw.len() - 1];
            if w == "(?aa)s" || w == "(?-s)s" {
                is_gc_s_wildcard = true;
            } else if let Some(inner) = w.strip_prefix(r"\A").and_then(|x| x.strip_suffix(r"\z")) {
                if !inner.contains('\\') {
                    val_raw = inner;
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }
        let Some(key_c) = canonicalize_prop_token(key_raw, false) else {
            return false;
        };
        let key = if key_c.starts_with("is")
            && key_c.len() > 2
            && !key_c.starts_with("isis")
            && key_c.as_bytes()[2].is_ascii_alphabetic()
        {
            &key_c[2..]
        } else {
            key_c.as_str()
        };
        if is_perl_rejected_contributory_prop(key) {
            emit_prop_name("__PerlRejectedProp__", false, out);
            return true;
        }
        if is_gc_s_wildcard && matches!(key, "gc" | "generalcategory" | "category") {
            let mask = crate::unidata::lookup_gc_mask("z").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("s").unwrap_or(0);
            emit_gc_mask(mask, neg, in_char_class, out);
            return true;
        }
        match key {
            "nv" | "numericvalue" => {
                let Some((num, den)) = parse_perl_nv(val_raw) else {
                    return false;
                };
                if num == i64::MIN && den == 0 {
                    emit_packed_ranges(ALL_NV_SLICE, !neg, in_char_class, out);
                    return true;
                }
                if let Some(sl) = lookup_nv_slice(num, den) {
                    emit_packed_ranges(sl, neg, in_char_class, out);
                    return true;
                }
                return false;
            }
            "blk" | "block" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                if vc == "noblock" || vc == "nb" {
                    emit_packed_ranges(NO_BLOCK_SLICE, neg, in_char_class, out);
                    return true;
                }
                if let Some((lo, hi)) = lookup_unicode_block(&vc) {
                    emit_single_range(lo, hi, neg, in_char_class, out);
                    return true;
                }
                return false;
            }
            "gc" | "generalcategory" | "category" => {
                let Some(vc) = canonicalize_prop_token(val_raw, true) else {
                    return false;
                };
                if let Some(mask) = crate::unidata::lookup_gc_mask(&vc) {
                    emit_gc_mask(mask, neg, in_char_class, out);
                    return true;
                }
                let mut p = String::with_capacity(3 + vc.len());
                p.push_str("gc=");
                p.push_str(&vc);
                emit_prop_name(&p, neg, out);
                return true;
            }
            "sc" | "script" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                if matches!(vc.as_str(), "unknown" | "zzzz") {
                    let mask = crate::unidata::lookup_gc_mask("cn").unwrap_or(0)
                        | crate::unidata::lookup_gc_mask("co").unwrap_or(0)
                        | crate::unidata::lookup_gc_mask("cs").unwrap_or(0);
                    emit_gc_mask(mask, neg, in_char_class, out);
                    return true;
                }
                if let Some(sc_id) = crate::unidata::lookup_script_id(&vc) {
                    emit_script_id(sc_id, false, neg, in_char_class, out);
                    return true;
                }
                let mut p = String::with_capacity(3 + vc.len());
                p.push_str("sc=");
                p.push_str(&vc);
                emit_prop_name(&p, neg, out);
                return true;
            }
            "scx" | "scriptextensions" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                if matches!(vc.as_str(), "unknown" | "zzzz") {
                    let mask = crate::unidata::lookup_gc_mask("cn").unwrap_or(0)
                        | crate::unidata::lookup_gc_mask("co").unwrap_or(0)
                        | crate::unidata::lookup_gc_mask("cs").unwrap_or(0);
                    emit_gc_mask(mask, neg, in_char_class, out);
                    return true;
                }
                if let Some(sc_id) = crate::unidata::lookup_script_id(&vc) {
                    emit_script_id(sc_id, true, neg, in_char_class, out);
                    return true;
                }
                let mut p = String::with_capacity(4 + vc.len());
                p.push_str("scx=");
                p.push_str(&vc);
                emit_prop_name(&p, neg, out);
                return true;
            }
            "gcb" | "graphemeclusterbreak" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                let Some(cls) = lookup_gcb_prop_val(&vc) else {
                    return false;
                };
                if cls == 255 {
                    emit_empty_class_sink(neg, in_char_class, out);
                } else {
                    emit_trans_class(&GCB_TRANS, cls, 1, neg, in_char_class, out);
                }
                return true;
            }
            "wb" | "wordbreak" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                let Some(cls) = lookup_wb_prop_val(&vc) else {
                    return false;
                };
                if cls == 255 {
                    emit_empty_class_sink(neg, in_char_class, out);
                } else {
                    emit_trans_class(&WB_TRANS, cls, 0, neg, in_char_class, out);
                }
                return true;
            }
            "sb" | "sentencebreak" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                let Some(cls) = lookup_sb_prop_val(&vc) else {
                    return false;
                };
                emit_trans_class(&SB_TRANS, cls, 0, neg, in_char_class, out);
                return true;
            }
            "lb" | "linebreak" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                let Some(cls) = lookup_lb_prop_val(&vc) else {
                    return false;
                };
                if cls == LB_SG {
                    emit_prop_name("__PerlSurrogate", neg, out);
                } else {
                    emit_trans_class(&LB_TRANS, cls, 2, neg, in_char_class, out);
                }
                return true;
            }
            "vo" | "verticalorientation" => {
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                let cls = match vc.as_str() {
                    "r" | "rotated" => 0,
                    "tr" | "transformedrotated" => 1,
                    "tu" | "transformedupright" => 2,
                    "u" | "upright" => 3,
                    _ => return false,
                };
                emit_trans_class(&VO_TRANS, cls, 0, neg, in_char_class, out);
                return true;
            }
            _ => {
                if let Some(ext) = crate::unidata::resolve_ext_uniprop(key, val_raw) {
                    match ext {
                        Ok(crate::unidata::ExtPropSpec::Trans(tbl, cls, hm)) => {
                            emit_trans_class(tbl, cls, hm, neg, in_char_class, out);
                            return true;
                        }
                        Ok(crate::unidata::ExtPropSpec::Packed(sl, flip)) => {
                            emit_u32_packed_slice(
                                sl,
                                if flip { !neg } else { neg },
                                in_char_class,
                                out,
                            );
                            return true;
                        }
                        Ok(crate::unidata::ExtPropSpec::PresentIn(cls)) => {
                            emit_present_in(cls, neg, in_char_class, out);
                            return true;
                        }
                        Ok(crate::unidata::ExtPropSpec::IdTypeBit(bit)) => {
                            emit_id_type_bit(bit, neg, in_char_class, out);
                            return true;
                        }
                        Ok(crate::unidata::ExtPropSpec::DtNonCanonical) => {
                            emit_dt_non_canonical(neg, in_char_class, out);
                            return true;
                        }
                        Err(()) => return false,
                    }
                }
                // Binary property with =Yes/=No/=Y/=N/=True/=False/=T/=F
                let Some(vc) = canonicalize_prop_token(val_raw, false) else {
                    return false;
                };
                match vc.as_str() {
                    "y" | "yes" | "t" | "true" => {}
                    "n" | "no" | "f" | "false" => {
                        neg = !neg;
                    }
                    _ => return false,
                }
                match key {
                    "ce" | "compositionexclusion" => {
                        emit_u32_packed_slice(&CE_PACKED_RANGES, neg, in_char_class, out);
                        return true;
                    }
                    "compex" | "fullcompositionexclusion" => {
                        emit_u32_packed_slice(&COMPEX_PACKED_RANGES, neg, in_char_class, out);
                        return true;
                    }
                    "cwkcf" | "changeswhennfkccasefolded" => {
                        emit_u32_packed_slice(&CWKCF_PACKED_RANGES, neg, in_char_class, out);
                        return true;
                    }
                    _ => {
                        if let Some(sl) = crate::unidata::lookup_bin_prop(key) {
                            emit_u32_packed_slice(sl, neg, in_char_class, out);
                            return true;
                        }
                        return false;
                    }
                }
            }
        }
    }

    // Bare property name (no `=` or `:`)
    let Some(canon) = canonicalize_prop_token(s, true) else {
        return false;
    };
    // Perl internal `_Perl_IDStart` and `_Perl_IDCont` properties require a leading `_`.
    if s.trim_start_matches(|c: char| c.is_ascii_whitespace()).starts_with('_') {
        match canon.as_str() {
            "perlidstart" => {
                if let Some(sl) = crate::unidata::lookup_bin_prop("xids") {
                    emit_u32_packed_slice_filtered(
                        sl,
                        &[0x005F],
                        &[(0x2118, 0x2118), (0x212E, 0x212E)],
                        neg,
                        in_char_class,
                        out,
                    );
                    return true;
                }
            }
            "perlidcont" => {
                if let Some(sl) = crate::unidata::lookup_bin_prop("xidc") {
                    emit_u32_packed_slice_filtered(
                        sl,
                        &[],
                        &[
                            (0x00B7, 0x00B7),
                            (0x0387, 0x0387),
                            (0x1369, 0x1371),
                            (0x19DA, 0x19DA),
                            (0x2118, 0x2118),
                            (0x212E, 0x212E),
                        ],
                        neg,
                        in_char_class,
                        out,
                    );
                    return true;
                }
            }
            _ => {}
        }
    }
    // Check non-colliding bare block names BEFORE stripping `in` prefix
    // (handles blocks starting with "In", e.g. `Indic_Number_Forms`, `Indic_Siyaq_Numbers`).
    if !is_block_colliding_name(&canon) {
        if let Some((lo, hi)) = lookup_unicode_block(&canon) {
            emit_single_range(lo, hi, neg, in_char_class, out);
            return true;
        }
    }
    // `In...` prefix refers ONLY to Unicode Blocks (except known Unicode properties/scripts starting with `in`).
    if canon.starts_with("in")
        && canon.len() > 2
        && !matches!(
            canon.as_str(),
            "inherited"
                | "initialpunctuation"
                | "inscriptionalpahlavi"
                | "inscriptionalparthian"
                | "inpc"
                | "insc"
                | "indicpositionalcategory"
                | "indicsyllabiccategory"
        )
        && !canon.starts_with("is")
        && !is_block_colliding_name(&canon)
    {
        let blk = &canon[2..];
        if blk == "noblock" || blk == "nb" {
            emit_packed_ranges(NO_BLOCK_SLICE, neg, in_char_class, out);
            return true;
        }
        if let Some((lo, hi)) = lookup_unicode_block(blk) {
            emit_single_range(lo, hi, neg, in_char_class, out);
            return true;
        }
        if is_deferred_user_prop(s) {
            emit_prop_name("__PerlDeferredProp", neg, out);
            return true;
        }
        return false;
    }

    let bare = if canon.starts_with("is")
        && canon.len() > 2
        && !canon.starts_with("isis")
        && canon.as_bytes()[2].is_ascii_alphabetic()
    {
        &canon[2..]
    } else {
        canon.as_str()
    };

    if is_perl_rejected_contributory_prop(bare) {
        emit_prop_name("__PerlRejectedProp__", false, out);
        return true;
    }

    // Special Perl / POSIX / XPosix Unicode properties
    match bare {
        "l&" | "lc" | "casedletter" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("lc") {
                emit_gc_mask(m, neg, in_char_class, out);
            }
            return true;
        }
        "combiningmark" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("m") {
                emit_gc_mask(m, neg, in_char_class, out);
            }
            return true;
        }
        "cs" | "surrogate" => {
            emit_prop_name("__PerlSurrogate", neg, out);
            return true;
        }
        "unknown" | "zzzz" => {
            let mask = crate::unidata::lookup_gc_mask("cn").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("co").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("cs").unwrap_or(0);
            emit_gc_mask(mask, neg, in_char_class, out);
            return true;
        }
        "ce" | "compositionexclusion" => {
            emit_u32_packed_slice(&CE_PACKED_RANGES, neg, in_char_class, out);
            return true;
        }
        "compex" | "fullcompositionexclusion" => {
            emit_u32_packed_slice(&COMPEX_PACKED_RANGES, neg, in_char_class, out);
            return true;
        }
        "cwkcf" | "changeswhennfkccasefolded" => {
            emit_u32_packed_slice(&CWKCF_PACKED_RANGES, neg, in_char_class, out);
            return true;
        }
        "title" | "titlecase" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("lt") {
                emit_gc_mask(m, neg, in_char_class, out);
            }
            return true;
        }
        "any" | "unicode" => {
            emit_prop_name("__PerlUnicodeAny", neg, out);
            return true;
        }
        "all" => {
            emit_prop_name("__PerlAll", neg, out);
            return true;
        }
        "assigned" => {
            if let Some(m) = crate::unidata::lookup_gc_mask("assigned") {
                emit_gc_mask(m, neg, in_char_class, out);
            }
            return true;
        }
        "ascii" => {
            emit_class_body_sink(r"\x00-\x7F", neg, in_char_class, out);
            return true;
        }
        "print" | "xposixprint" => {
            let mask = crate::unidata::lookup_gc_mask("cc").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("cf").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("cn").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("zl").unwrap_or(0)
                | crate::unidata::lookup_gc_mask("zp").unwrap_or(0);
            emit_gc_mask(mask, !neg, in_char_class, out);
            return true;
        }
        "graph" | "xposixgraph" => {
            if let UniPropSink::String(s_out) = out {
                let mut body = String::with_capacity(128);
                let mask = crate::unidata::lookup_gc_mask("cc").unwrap_or(0)
                    | crate::unidata::lookup_gc_mask("cf").unwrap_or(0)
                    | crate::unidata::lookup_gc_mask("cn").unwrap_or(0)
                    | crate::unidata::lookup_gc_mask("z").unwrap_or(0);
                append_gc_mask_body(mask, &mut body);
                if let Some(a) = crate::unidata::lookup_bin_prop("whitespace") {
                    append_u32_packed_body(a, &mut body);
                }
                emit_class_body(&body, !neg, in_char_class, s_out);
            }
            return true;
        }
        "xdigit" | "xposixxdigit" => {
            emit_class_body_sink(
                r"0-9A-Fa-f\x{FF10}-\x{FF19}\x{FF21}-\x{FF26}\x{FF41}-\x{FF46}",
                neg,
                in_char_class,
                out,
            );
            return true;
        }
        "alnum" | "xposixalnum" => {
            if let UniPropSink::String(s_out) = out {
                let mut body = String::with_capacity(256);
                if let Some(a) = crate::unidata::lookup_bin_prop("alphabetic") {
                    append_u32_packed_body(a, &mut body);
                }
                if let Some(m) = crate::unidata::lookup_gc_mask("nd") {
                    append_gc_mask_body(m, &mut body);
                }
                emit_class_body(&body, neg, in_char_class, s_out);
            }
            return true;
        }
        "blank" | "xposixblank" | "horizspace" => {
            emit_class_body_sink(
                r"\x09\x20\xA0\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}",
                neg,
                in_char_class,
                out,
            );
            return true;
        }
        "vertspace" => {
            emit_class_body_sink(r"\x0A-\x0D\x85\x{2028}\x{2029}", neg, in_char_class, out);
            return true;
        }
        "xposixpunct" => {
            if let UniPropSink::String(s_out) = out {
                let mut body = String::with_capacity(256);
                if let Some(m) = crate::unidata::lookup_gc_mask("p") {
                    append_gc_mask_body(m, &mut body);
                }
                body.push_str(r"\x24\x2B\x3C-\x3E\x5E\x60\x7C\x7E");
                emit_class_body(&body, neg, in_char_class, s_out);
            }
            return true;
        }
        "xposixword" | "word" => {
            if let UniPropSink::String(s_out) = out {
                let mut body = String::with_capacity(256);
                if let Some(a) = crate::unidata::lookup_bin_prop("alphabetic") {
                    append_u32_packed_body(a, &mut body);
                }
                let mask = crate::unidata::lookup_gc_mask("m").unwrap_or(0)
                    | crate::unidata::lookup_gc_mask("nd").unwrap_or(0)
                    | crate::unidata::lookup_gc_mask("pc").unwrap_or(0);
                append_gc_mask_body(mask, &mut body);
                body.push_str(r"\x{200C}\x{200D}");
                emit_class_body(&body, neg, in_char_class, s_out);
            }
            return true;
        }
        "xposixalpha" | "alpha" => {
            emit_native_prop("alphabetic", neg, in_char_class, out);
            return true;
        }
        "xposixcntrl" | "cntrl" => {
            emit_native_prop("cc", neg, in_char_class, out);
            return true;
        }
        "xposixdigit" | "digit" => {
            emit_native_prop("nd", neg, in_char_class, out);
            return true;
        }
        "xposixlower" | "lower" => {
            emit_native_prop("lowercase", neg, in_char_class, out);
            return true;
        }
        "xposixupper" | "upper" => {
            emit_native_prop("uppercase", neg, in_char_class, out);
            return true;
        }
        "xposixspace" | "space" | "spaceperl" | "perlspace" | "xperlspace" => {
            emit_native_prop("whitespace", neg, in_char_class, out);
            return true;
        }
        "posixalnum" => {
            emit_class_body_sink("0-9A-Za-z", neg, in_char_class, out);
            return true;
        }
        "posixalpha" => {
            emit_class_body_sink("A-Za-z", neg, in_char_class, out);
            return true;
        }
        "posixblank" => {
            emit_class_body_sink(r"\x09\x20", neg, in_char_class, out);
            return true;
        }
        "posixcntrl" => {
            emit_class_body_sink(r"\x00-\x1F\x7F", neg, in_char_class, out);
            return true;
        }
        "posixdigit" => {
            emit_class_body_sink("0-9", neg, in_char_class, out);
            return true;
        }
        "posixgraph" => {
            emit_class_body_sink(r"\x21-\x7E", neg, in_char_class, out);
            return true;
        }
        "posixlower" => {
            emit_class_body_sink("a-z", neg, in_char_class, out);
            return true;
        }
        "posixprint" => {
            emit_class_body_sink(r"\x20-\x7E", neg, in_char_class, out);
            return true;
        }
        "posixpunct" => {
            emit_class_body_sink(r"\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E", neg, in_char_class, out);
            return true;
        }
        "posixspace" => {
            emit_class_body_sink(r"\x09-\x0D\x20", neg, in_char_class, out);
            return true;
        }
        "posixupper" => {
            emit_class_body_sink("A-Z", neg, in_char_class, out);
            return true;
        }
        "posixword" | "perlword" => {
            emit_class_body_sink("0-9A-Za-z_", neg, in_char_class, out);
            return true;
        }
        "posixxdigit" => {
            emit_class_body_sink("0-9A-Fa-f", neg, in_char_class, out);
            return true;
        }
        _ => {}
    }

    // Fast-path common General_Category & binary properties before touching UNICODE_BLOCKS table.
    if let Some(mask) = crate::unidata::lookup_gc_mask(bare) {
        emit_gc_mask(mask, neg, in_char_class, out);
        return true;
    }
    if let Some(sl) = crate::unidata::lookup_bin_prop(bare) {
        emit_u32_packed_slice(sl, neg, in_char_class, out);
        return true;
    }

    // Non-colliding bare Unicode Block names (e.g. `Basic_Latin`, `CJK_Unified_Ideographs`, `IPA_Ext`)
    if !is_block_colliding_name(bare) {
        if bare == "noblock" || bare == "nb" {
            emit_packed_ranges(NO_BLOCK_SLICE, neg, in_char_class, out);
            return true;
        }
        if let Some((lo, hi)) = lookup_unicode_block(bare) {
            emit_single_range(lo, hi, neg, in_char_class, out);
            return true;
        }
    }

    // Standard Unicode Script property (native Unicode 13.0):
    // In Perl 5.34.1, a bare script name (`\p{Greek}`, `\p{Syriac}`, `\p{Is_Bengali}`)
    // means `\p{Script_Extensions=...}` (scx), NOT `\p{Script=...}` (sc).
    if let Some(sc_id) = crate::unidata::lookup_script_id(bare) {
        emit_script_id(sc_id, true, neg, in_char_class, out);
        return true;
    }

    // Deferred Perl user-defined property (`Is*` / `In*`, optionally package-qualified)
    if is_deferred_user_prop(s) {
        emit_prop_name("__PerlDeferredProp", neg, out);
        return true;
    }

    // Unknown property delegated to regex-syntax so it emits the standard Perl error
    emit_prop_name(bare, neg, out);
    true
}

#[cold]
#[inline(never)]
pub fn is_deferred_user_prop(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.contains('=') || s == "Is_Is_Any" {
        return false;
    }
    let (prefix, last) = match s.rsplit_once("::") {
        Some((p, l)) => (Some(p), l),
        None => (None, s),
    };
    if let Some(pref) = prefix {
        for pkg in pref.split("::") {
            let pb = pkg.as_bytes();
            if pb.is_empty()
                || !(pb[0].is_ascii_alphabetic() || pb[0] == b'_')
                || !pb[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                return false;
            }
        }
    }
    if last == "Is_Is_Any" {
        return false;
    }
    (last.starts_with("Is") || last.starts_with("In"))
        && last.len() > 2
        && last.as_bytes().iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

static NV_PACKED_RANGES: [u32; 2289] = [
    0x80000870, 0x89F, 0x80002FE0, 0x2FEF, 0x80010200, 0x1027F, 0x800103E0, 0x103FF, 0x80010570, 0x105FF,
    0x80010780, 0x107FF, 0x800108B0, 0x108DF, 0x80010940, 0x1097F, 0x80010AA0, 0x10ABF, 0x80010BB0, 0x10BFF,
    0x80010C50, 0x10C7F, 0x80010D40, 0x10E5F, 0x80010EC0, 0x10EFF, 0x80010F70, 0x10FAF, 0x80011250, 0x1127F,
    0x80011380, 0x113FF, 0x800114E0, 0x1157F, 0x800116D0, 0x116FF, 0x80011740, 0x117FF, 0x80011850, 0x1189F,
    0x80011960, 0x1199F, 0x80011AB0, 0x11ABF, 0x80011B00, 0x11BFF, 0x80011CC0, 0x11CFF, 0x80011DB0, 0x11EDF,
    0x80011F00, 0x11FAF, 0x80012550, 0x12FFF, 0x80013440, 0x143FF, 0x80014680, 0x167FF, 0x80016A70, 0x16ACF,
    0x80016B90, 0x16E3F, 0x80016EA0, 0x16EFF, 0x80016FA0, 0x16FDF, 0x80018D90, 0x1AFFF, 0x8001B300, 0x1BBFF,
    0x8001BCB0, 0x1CFFF, 0x8001D250, 0x1D2DF, 0x8001D380, 0x1D3FF, 0x8001DAB0, 0x1DFFF, 0x8001E030, 0x1E0FF,
    0x8001E150, 0x1E2BF, 0x8001E300, 0x1E7FF, 0x8001E8E0, 0x1E8FF, 0x8001E960, 0x1EC6F, 0x8001ECC0, 0x1ECFF,
    0x8001ED50, 0x1EDFF, 0x8001EF00, 0x1EFFF, 0x8001FC00, 0x1FFFF, 0x8002A6E0, 0x2A6FF, 0x8002EBF0, 0x2F7FF,
    0x8002FA20, 0x2FFFF, 0x80031350, 0xDFFFF, 0x800E0080, 0xE00FF, 0x800E01F0, 0xEFFFF, 0x80000030, 0x39,
    0x800000B2, 0xB3, 0xB9, 0x800000BC, 0xBE, 0x80000660, 0x669, 0x800006F0, 0x6F9, 0x800007C0,
    0x7C9, 0x80000966, 0x96F, 0x800009E6, 0x9EF, 0x800009F4, 0x9F9, 0x80000A66, 0xA6F, 0x80000AE6,
    0xAEF, 0x80000B66, 0xB6F, 0x80000B72, 0xB77, 0x80000BE6, 0xBF2, 0x80000C66, 0xC6F, 0x80000C78,
    0xC7E, 0x80000CE6, 0xCEF, 0x80000D58, 0xD5E, 0x80000D66, 0xD78, 0x80000DE6, 0xDEF, 0x80000E50,
    0xE59, 0x80000ED0, 0xED9, 0x80000F20, 0xF33, 0x80001040, 0x1049, 0x80001090, 0x1099, 0x80001369,
    0x137C, 0x800016EE, 0x16F0, 0x800017E0, 0x17E9, 0x800017F0, 0x17F9, 0x80001810, 0x1819, 0x80001946,
    0x194F, 0x800019D0, 0x19DA, 0x80001A80, 0x1A89, 0x80001A90, 0x1A99, 0x80001B50, 0x1B59, 0x80001BB0,
    0x1BB9, 0x80001C40, 0x1C49, 0x80001C50, 0x1C59, 0x2070, 0x80002074, 0x2079, 0x80002080, 0x2089,
    0x80002150, 0x2182, 0x80002185, 0x2189, 0x80002460, 0x249B, 0x800024EA, 0x24FF, 0x80002776, 0x2793,
    0x2CFD, 0x3007, 0x80003021, 0x3029, 0x80003038, 0x303A, 0x80003192, 0x3195, 0x80003220, 0x3229,
    0x80003248, 0x324F, 0x80003251, 0x325F, 0x80003280, 0x3289, 0x800032B1, 0x32BF, 0x3405, 0x3483,
    0x382A, 0x3B4D, 0x4E00, 0x4E03, 0x4E07, 0x4E09, 0x4E5D, 0x4E8C, 0x4E94, 0x4E96,
    0x80004EBF, 0x4EC0, 0x4EDF, 0x4EE8, 0x4F0D, 0x4F70, 0x5104, 0x5146, 0x5169, 0x516B,
    0x516D, 0x5341, 0x80005343, 0x5345, 0x534C, 0x800053C1, 0x53C4, 0x56DB, 0x58F1, 0x58F9,
    0x5E7A, 0x80005EFE, 0x5EFF, 0x80005F0C, 0x5F0E, 0x5F10, 0x62FE, 0x634C, 0x67D2, 0x6F06,
    0x7396, 0x767E, 0x8086, 0x842C, 0x8CAE, 0x8CB3, 0x8D30, 0x9621, 0x9646, 0x964C,
    0x9678, 0x96F6, 0x8000A620, 0xA629, 0x8000A6E6, 0xA6EF, 0x8000A830, 0xA835, 0x8000A8D0, 0xA8D9,
    0x8000A900, 0xA909, 0x8000A9D0, 0xA9D9, 0x8000A9F0, 0xA9F9, 0x8000AA50, 0xAA59, 0x8000ABF0, 0xABF9,
    0xF96B, 0xF973, 0xF978, 0xF9B2, 0xF9D1, 0xF9D3, 0xF9FD, 0x8000FF10, 0xFF19, 0x80010107,
    0x10133, 0x80010140, 0x10178, 0x8001018A, 0x1018B, 0x800102E1, 0x102FB, 0x80010320, 0x10323, 0x10341,
    0x1034A, 0x800103D1, 0x103D5, 0x800104A0, 0x104A9, 0x80010858, 0x1085F, 0x80010879, 0x1087F, 0x800108A7,
    0x108AF, 0x800108FB, 0x108FF, 0x80010916, 0x1091B, 0x800109BC, 0x109BD, 0x800109C0, 0x109CF, 0x800109D2,
    0x109FF, 0x80010A40, 0x10A48, 0x80010A7D, 0x10A7E, 0x80010A9D, 0x10A9F, 0x80010AEB, 0x10AEF, 0x80010B58,
    0x10B5F, 0x80010B78, 0x10B7F, 0x80010BA9, 0x10BAF, 0x80010CFA, 0x10CFF, 0x80010D30, 0x10D39, 0x80010E60,
    0x10E7E, 0x80010F1D, 0x10F26, 0x80010F51, 0x10F54, 0x80010FC5, 0x10FCB, 0x80011052, 0x1106F, 0x800110F0,
    0x110F9, 0x80011136, 0x1113F, 0x800111D0, 0x111D9, 0x800111E1, 0x111F4, 0x800112F0, 0x112F9, 0x80011450,
    0x11459, 0x800114D0, 0x114D9, 0x80011650, 0x11659, 0x800116C0, 0x116C9, 0x80011730, 0x1173B, 0x800118E0,
    0x118F2, 0x80011950, 0x11959, 0x80011C50, 0x11C6C, 0x80011D50, 0x11D59, 0x80011DA0, 0x11DA9, 0x80011FC0,
    0x11FD4, 0x80012400, 0x1246E, 0x80016A60, 0x16A69, 0x80016B50, 0x16B59, 0x80016B5B, 0x16B61, 0x80016E80,
    0x16E96, 0x8001D2E0, 0x1D2F3, 0x8001D360, 0x1D378, 0x8001D7CE, 0x1D7FF, 0x8001E140, 0x1E149, 0x8001E2F0,
    0x1E2F9, 0x8001E8C7, 0x1E8CF, 0x8001E950, 0x1E959, 0x8001EC71, 0x1ECAB, 0x8001ECAD, 0x1ECAF, 0x8001ECB1,
    0x1ECB4, 0x8001ED01, 0x1ED2D, 0x8001ED2F, 0x1ED3D, 0x8001F100, 0x1F10C, 0x8001FBF0, 0x1FBF9, 0x20001,
    0x20064, 0x200E2, 0x20121, 0x2092A, 0x20983, 0x2098C, 0x2099C, 0x20AEA, 0x20AFD, 0x20B19,
    0x22390, 0x22998, 0x23B1B, 0x2626D, 0x2F890, 0x30, 0x660, 0x6F0, 0x7C0, 0x966,
    0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xC78, 0xCE6, 0xD66, 0xDE6,
    0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x17F0, 0x1810, 0x1946, 0x19D0,
    0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0x2070, 0x2080, 0x2189, 0x24EA,
    0x24FF, 0x3007, 0x96F6, 0xA620, 0xA6EF, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50,
    0xABF0, 0xF9B2, 0xFF10, 0x1018A, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0,
    0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50,
    0x11DA0, 0x16A60, 0x16B50, 0x16E80, 0x1D2E0, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6,
    0x1E140, 0x1E2F0, 0x1E950, 0x8001F100, 0x1F101, 0x8001F10B, 0x1F10C, 0x1FBF0, 0x31, 0xB9,
    0x661, 0x6F1, 0x7C1, 0x967, 0x9E7, 0xA67, 0xAE7, 0xB67, 0xBE7, 0xC67,
    0xC79, 0xC7C, 0xCE7, 0xD67, 0xDE7, 0xE51, 0xED1, 0xF21, 0x1041, 0x1091,
    0x1369, 0x17E1, 0x17F1, 0x1811, 0x1947, 0x19D1, 0x19DA, 0x1A81, 0x1A91, 0x1B51,
    0x1BB1, 0x1C41, 0x1C51, 0x2081, 0x8000215F, 0x2160, 0x2170, 0x2460, 0x2474, 0x2488,
    0x24F5, 0x2776, 0x2780, 0x278A, 0x3021, 0x3192, 0x3220, 0x3280, 0x4E00, 0x58F1,
    0x58F9, 0x5E7A, 0x5F0C, 0xA621, 0xA6E6, 0xA8D1, 0xA901, 0xA9D1, 0xA9F1, 0xAA51,
    0xABF1, 0xFF11, 0x10107, 0x10142, 0x80010158, 0x1015A, 0x102E1, 0x10320, 0x103D1, 0x104A1,
    0x10858, 0x10879, 0x108A7, 0x108FB, 0x10916, 0x109C0, 0x10A40, 0x10A7D, 0x10A9D, 0x10AEB,
    0x10B58, 0x10B78, 0x10BA9, 0x10CFA, 0x10D31, 0x10E60, 0x10F1D, 0x10F51, 0x10FC5, 0x11052,
    0x11067, 0x110F1, 0x11137, 0x111D1, 0x111E1, 0x112F1, 0x11451, 0x114D1, 0x11651, 0x116C1,
    0x11731, 0x118E1, 0x11951, 0x11C51, 0x11C5A, 0x11D51, 0x11DA1, 0x12415, 0x1241E, 0x1242C,
    0x12434, 0x1244F, 0x12458, 0x16A61, 0x16B51, 0x16E81, 0x16E94, 0x1D2E1, 0x1D360, 0x1D372,
    0x1D377, 0x1D7CF, 0x1D7D9, 0x1D7E3, 0x1D7ED, 0x1D7F7, 0x1E141, 0x1E2F1, 0x1E8C7, 0x1E951,
    0x1EC71, 0x1ECA3, 0x1ECB1, 0x1ED01, 0x1F102, 0x1FBF1, 0x2092A, 0x32, 0xB2, 0x662,
    0x6F2, 0x7C2, 0x968, 0x9E8, 0xA68, 0xAE8, 0xB68, 0xBE8, 0xC68, 0xC7A,
    0xC7D, 0xCE8, 0xD68, 0xDE8, 0xE52, 0xED2, 0xF22, 0x1042, 0x1092, 0x136A,
    0x17E2, 0x17F2, 0x1812, 0x1948, 0x19D2, 0x1A82, 0x1A92, 0x1B52, 0x1BB2, 0x1C42,
    0x1C52, 0x2082, 0x2161, 0x2171, 0x2461, 0x2475, 0x2489, 0x24F6, 0x2777, 0x2781,
    0x278B, 0x3022, 0x3193, 0x3221, 0x3281, 0x3483, 0x4E8C, 0x5169, 0x5F0D, 0x5F10,
    0x8CAE, 0x8CB3, 0x8D30, 0xA622, 0xA6E7, 0xA8D2, 0xA902, 0xA9D2, 0xA9F2, 0xAA52,
    0xABF2, 0xF978, 0xFF12, 0x10108, 0x8001015B, 0x1015E, 0x102E2, 0x103D2, 0x104A2, 0x10859,
    0x1087A, 0x108A8, 0x1091A, 0x109C1, 0x10A41, 0x10B59, 0x10B79, 0x10BAA, 0x10D32, 0x10E61,
    0x10F1E, 0x10FC6, 0x11053, 0x11068, 0x110F2, 0x11138, 0x111D2, 0x111E2, 0x112F2, 0x11452,
    0x114D2, 0x11652, 0x116C2, 0x11732, 0x118E2, 0x11952, 0x11C52, 0x11C5B, 0x11D52, 0x11DA2,
    0x12400, 0x12416, 0x1241F, 0x12423, 0x1242D, 0x12435, 0x1244A, 0x12450, 0x12456, 0x12459,
    0x16A62, 0x16B52, 0x16E82, 0x16E95, 0x1D2E2, 0x1D361, 0x1D373, 0x1D7D0, 0x1D7DA, 0x1D7E4,
    0x1D7EE, 0x1D7F8, 0x1E142, 0x1E2F2, 0x1E8C8, 0x1E952, 0x1EC72, 0x1ECA4, 0x1ECB2, 0x1ED02,
    0x1ED2F, 0x1F103, 0x1FBF2, 0x22390, 0x33, 0xB3, 0x663, 0x6F3, 0x7C3, 0x969,
    0x9E9, 0xA69, 0xAE9, 0xB69, 0xBE9, 0xC69, 0xC7B, 0xC7E, 0xCE9, 0xD69,
    0xDE9, 0xE53, 0xED3, 0xF23, 0x1043, 0x1093, 0x136B, 0x17E3, 0x17F3, 0x1813,
    0x1949, 0x19D3, 0x1A83, 0x1A93, 0x1B53, 0x1BB3, 0x1C43, 0x1C53, 0x2083, 0x2162,
    0x2172, 0x2462, 0x2476, 0x248A, 0x24F7, 0x2778, 0x2782, 0x278C, 0x3023, 0x3194,
    0x3222, 0x3282, 0x4E09, 0x4EE8, 0x800053C1, 0x53C4, 0x5F0E, 0xA623, 0xA6E8, 0xA8D3,
    0xA903, 0xA9D3, 0xA9F3, 0xAA53, 0xABF3, 0xF96B, 0xFF13, 0x10109, 0x102E3, 0x104A3,
    0x1085A, 0x1087B, 0x108A9, 0x1091B, 0x109C2, 0x10A42, 0x10B5A, 0x10B7A, 0x10BAB, 0x10D33,
    0x10E62, 0x10F1F, 0x10FC7, 0x11054, 0x11069, 0x110F3, 0x11139, 0x111D3, 0x111E3, 0x112F3,
    0x11453, 0x114D3, 0x11653, 0x116C3, 0x11733, 0x118E3, 0x11953, 0x11C53, 0x11C5C, 0x11D53,
    0x11DA3, 0x12401, 0x12408, 0x12417, 0x12420, 0x80012424, 0x12425, 0x8001242E, 0x1242F, 0x80012436,
    0x12437, 0x8001243A, 0x1243B, 0x1244B, 0x12451, 0x12457, 0x16A63, 0x16B53, 0x16E83, 0x16E96,
    0x1D2E3, 0x1D362, 0x1D374, 0x1D7D1, 0x1D7DB, 0x1D7E5, 0x1D7EF, 0x1D7F9, 0x1E143, 0x1E2F3,
    0x1E8C9, 0x1E953, 0x1EC73, 0x1ECA5, 0x1ED03, 0x1ED30, 0x1F104, 0x1FBF3, 0x20AFD, 0x20B19,
    0x22998, 0x23B1B, 0x34, 0x664, 0x6F4, 0x7C4, 0x96A, 0x9EA, 0xA6A, 0xAEA,
    0xB6A, 0xBEA, 0xC6A, 0xCEA, 0xD6A, 0xDEA, 0xE54, 0xED4, 0xF24, 0x1044,
    0x1094, 0x136C, 0x17E4, 0x17F4, 0x1814, 0x194A, 0x19D4, 0x1A84, 0x1A94, 0x1B54,
    0x1BB4, 0x1C44, 0x1C54, 0x2074, 0x2084, 0x2163, 0x2173, 0x2463, 0x2477, 0x248B,
    0x24F8, 0x2779, 0x2783, 0x278D, 0x3024, 0x3195, 0x3223, 0x3283, 0x4E96, 0x56DB,
    0x8086, 0xA624, 0xA6E9, 0xA8D4, 0xA904, 0xA9D4, 0xA9F4, 0xAA54, 0xABF4, 0xFF14,
    0x1010A, 0x102E4, 0x104A4, 0x1087C, 0x800108AA, 0x108AB, 0x109C3, 0x10A43, 0x10B5B, 0x10B7B,
    0x10BAC, 0x10D34, 0x10E63, 0x10F20, 0x10FC8, 0x11055, 0x1106A, 0x110F4, 0x1113A, 0x111D4,
    0x111E4, 0x112F4, 0x11454, 0x114D4, 0x11654, 0x116C4, 0x11734, 0x118E4, 0x11954, 0x11C54,
    0x11C5D, 0x11D54, 0x11DA4, 0x12402, 0x12409, 0x1240F, 0x12418, 0x12421, 0x12426, 0x12430,
    0x12438, 0x8001243C, 0x1243F, 0x1244C, 0x80012452, 0x12453, 0x12469, 0x16A64, 0x16B54, 0x16E84,
    0x1D2E4, 0x1D363, 0x1D375, 0x1D7D2, 0x1D7DC, 0x1D7E6, 0x1D7F0, 0x1D7FA, 0x1E144, 0x1E2F4,
    0x1E8CA, 0x1E954, 0x1EC74, 0x1ECA6, 0x1ED04, 0x1ED31, 0x1F105, 0x1FBF4, 0x20064, 0x200E2,
    0x2626D, 0x35, 0x665, 0x6F5, 0x7C5, 0x96B, 0x9EB, 0xA6B, 0xAEB, 0xB6B,
    0xBEB, 0xC6B, 0xCEB, 0xD6B, 0xDEB, 0xE55, 0xED5, 0xF25, 0x1045, 0x1095,
    0x136D, 0x17E5, 0x17F5, 0x1815, 0x194B, 0x19D5, 0x1A85, 0x1A95, 0x1B55, 0x1BB5,
    0x1C45, 0x1C55, 0x2075, 0x2085, 0x2164, 0x2174, 0x2464, 0x2478, 0x248C, 0x24F9,
    0x277A, 0x2784, 0x278E, 0x3025, 0x3224, 0x3284, 0x3405, 0x382A, 0x4E94, 0x4F0D,
    0xA625, 0xA6EA, 0xA8D5, 0xA905, 0xA9D5, 0xA9F5, 0xAA55, 0xABF5, 0xFF15, 0x1010B,
    0x10143, 0x10148, 0x1014F, 0x1015F, 0x10173, 0x102E5, 0x10321, 0x104A5, 0x1087D, 0x108AC,
    0x108FC, 0x109C4, 0x10AEC, 0x10CFB, 0x10D35, 0x10E64, 0x10F21, 0x11056, 0x1106B, 0x110F5,
    0x1113B, 0x111D5, 0x111E5, 0x112F5, 0x11455, 0x114D5, 0x11655, 0x116C5, 0x11735, 0x118E5,
    0x11955, 0x11C55, 0x11C5E, 0x11D55, 0x11DA5, 0x12403, 0x1240A, 0x12410, 0x12419, 0x12422,
    0x12427, 0x12431, 0x12439, 0x1244D, 0x80012454, 0x12455, 0x1246A, 0x16A65, 0x16B55, 0x16E85,
    0x1D2E5, 0x1D364, 0x1D376, 0x1D378, 0x1D7D3, 0x1D7DD, 0x1D7E7, 0x1D7F1, 0x1D7FB, 0x1E145,
    0x1E2F5, 0x1E8CB, 0x1E955, 0x1EC75, 0x1ECA7, 0x1ED05, 0x1ED32, 0x1F106, 0x1FBF5, 0x20121,
    0x36, 0x666, 0x6F6, 0x7C6, 0x96C, 0x9EC, 0xA6C, 0xAEC, 0xB6C, 0xBEC,
    0xC6C, 0xCEC, 0xD6C, 0xDEC, 0xE56, 0xED6, 0xF26, 0x1046, 0x1096, 0x136E,
    0x17E6, 0x17F6, 0x1816, 0x194C, 0x19D6, 0x1A86, 0x1A96, 0x1B56, 0x1BB6, 0x1C46,
    0x1C56, 0x2076, 0x2086, 0x2165, 0x2175, 0x2185, 0x2465, 0x2479, 0x248D, 0x24FA,
    0x277B, 0x2785, 0x278F, 0x3026, 0x3225, 0x3285, 0x516D, 0x9646, 0x9678, 0xA626,
    0xA6EB, 0xA8D6, 0xA906, 0xA9D6, 0xA9F6, 0xAA56, 0xABF6, 0xF9D1, 0xF9D3, 0xFF16,
    0x1010C, 0x102E6, 0x104A6, 0x109C5, 0x10D36, 0x10E65, 0x11057, 0x1106C, 0x110F6, 0x1113C,
    0x111D6, 0x111E6, 0x112F6, 0x11456, 0x114D6, 0x11656, 0x116C6, 0x11736, 0x118E6, 0x11956,
    0x11C56, 0x11C5F, 0x11D56, 0x11DA6, 0x12404, 0x1240B, 0x12411, 0x1241A, 0x12428, 0x12440,
    0x1244E, 0x1246B, 0x16A66, 0x16B56, 0x16E86, 0x1D2E6, 0x1D365, 0x1D7D4, 0x1D7DE, 0x1D7E8,
    0x1D7F2, 0x1D7FC, 0x1E146, 0x1E2F6, 0x1E8CC, 0x1E956, 0x1EC76, 0x1ECA8, 0x1ED06, 0x1ED33,
    0x1F107, 0x1FBF6, 0x20AEA, 0x37, 0x667, 0x6F7, 0x7C7, 0x96D, 0x9ED, 0xA6D,
    0xAED, 0xB6D, 0xBED, 0xC6D, 0xCED, 0xD6D, 0xDED, 0xE57, 0xED7, 0xF27,
    0x1047, 0x1097, 0x136F, 0x17E7, 0x17F7, 0x1817, 0x194D, 0x19D7, 0x1A87, 0x1A97,
    0x1B57, 0x1BB7, 0x1C47, 0x1C57, 0x2077, 0x2087, 0x2166, 0x2176, 0x2466, 0x247A,
    0x248E, 0x24FB, 0x277C, 0x2786, 0x2790, 0x3027, 0x3226, 0x3286, 0x3B4D, 0x4E03,
    0x67D2, 0x6F06, 0xA627, 0xA6EC, 0xA8D7, 0xA907, 0xA9D7, 0xA9F7, 0xAA57, 0xABF7,
    0xFF17, 0x1010D, 0x102E7, 0x104A7, 0x109C6, 0x10D37, 0x10E66, 0x11058, 0x1106D, 0x110F7,
    0x1113D, 0x111D7, 0x111E7, 0x112F7, 0x11457, 0x114D7, 0x11657, 0x116C7, 0x11737, 0x118E7,
    0x11957, 0x11C57, 0x11C60, 0x11D57, 0x11DA7, 0x12405, 0x1240C, 0x12412, 0x1241B, 0x12429,
    0x80012441, 0x12443, 0x1246C, 0x16A67, 0x16B57, 0x16E87, 0x1D2E7, 0x1D366, 0x1D7D5, 0x1D7DF,
    0x1D7E9, 0x1D7F3, 0x1D7FD, 0x1E147, 0x1E2F7, 0x1E8CD, 0x1E957, 0x1EC77, 0x1ECA9, 0x1ED07,
    0x1ED34, 0x1F108, 0x1FBF7, 0x20001, 0x38, 0x668, 0x6F8, 0x7C8, 0x96E, 0x9EE,
    0xA6E, 0xAEE, 0xB6E, 0xBEE, 0xC6E, 0xCEE, 0xD6E, 0xDEE, 0xE58, 0xED8,
    0xF28, 0x1048, 0x1098, 0x1370, 0x17E8, 0x17F8, 0x1818, 0x194E, 0x19D8, 0x1A88,
    0x1A98, 0x1B58, 0x1BB8, 0x1C48, 0x1C58, 0x2078, 0x2088, 0x2167, 0x2177, 0x2467,
    0x247B, 0x248F, 0x24FC, 0x277D, 0x2787, 0x2791, 0x3028, 0x3227, 0x3287, 0x516B,
    0x634C, 0xA628, 0xA6ED, 0xA8D8, 0xA908, 0xA9D8, 0xA9F8, 0xAA58, 0xABF8, 0xFF18,
    0x1010E, 0x102E8, 0x104A8, 0x109C7, 0x10D38, 0x10E67, 0x11059, 0x1106E, 0x110F8, 0x1113E,
    0x111D8, 0x111E8, 0x112F8, 0x11458, 0x114D8, 0x11658, 0x116C8, 0x11738, 0x118E8, 0x11958,
    0x11C58, 0x11C61, 0x11D58, 0x11DA8, 0x12406, 0x1240D, 0x12413, 0x1241C, 0x1242A, 0x80012444,
    0x12445, 0x1246D, 0x16A68, 0x16B58, 0x16E88, 0x1D2E8, 0x1D367, 0x1D7D6, 0x1D7E0, 0x1D7EA,
    0x1D7F4, 0x1D7FE, 0x1E148, 0x1E2F8, 0x1E8CE, 0x1E958, 0x1EC78, 0x1ECAA, 0x1ED08, 0x1ED35,
    0x1F109, 0x1FBF8, 0x39, 0x669, 0x6F9, 0x7C9, 0x96F, 0x9EF, 0xA6F, 0xAEF,
    0xB6F, 0xBEF, 0xC6F, 0xCEF, 0xD6F, 0xDEF, 0xE59, 0xED9, 0xF29, 0x1049,
    0x1099, 0x1371, 0x17E9, 0x17F9, 0x1819, 0x194F, 0x19D9, 0x1A89, 0x1A99, 0x1B59,
    0x1BB9, 0x1C49, 0x1C59, 0x2079, 0x2089, 0x2168, 0x2178, 0x2468, 0x247C, 0x2490,
    0x24FD, 0x277E, 0x2788, 0x2792, 0x3029, 0x3228, 0x3288, 0x4E5D, 0x5EFE, 0x7396,
    0xA629, 0xA6EE, 0xA8D9, 0xA909, 0xA9D9, 0xA9F9, 0xAA59, 0xABF9, 0xFF19, 0x1010F,
    0x102E9, 0x104A9, 0x109C8, 0x10D39, 0x10E68, 0x1105A, 0x1106F, 0x110F9, 0x1113F, 0x111D9,
    0x111E9, 0x112F9, 0x11459, 0x114D9, 0x11659, 0x116C9, 0x11739, 0x118E9, 0x11959, 0x11C59,
    0x11C62, 0x11D59, 0x11DA9, 0x12407, 0x1240E, 0x12414, 0x1241D, 0x1242B, 0x80012446, 0x12449,
    0x1246E, 0x16A69, 0x16B59, 0x16E89, 0x1D2E9, 0x1D368, 0x1D7D7, 0x1D7E1, 0x1D7EB, 0x1D7F5,
    0x1D7FF, 0x1E149, 0x1E2F9, 0x1E8CF, 0x1E959, 0x1EC79, 0x1ECAB, 0x1ED09, 0x1ED36, 0x1F10A,
    0x1FBF9, 0x2F890, 0xBF0, 0xD70, 0x1372, 0x2169, 0x2179, 0x2469, 0x247D, 0x2491,
    0x24FE, 0x277F, 0x2789, 0x2793, 0x3038, 0x3229, 0x3248, 0x3289, 0x4EC0, 0x5341,
    0x62FE, 0xF973, 0xF9FD, 0x10110, 0x10149, 0x10150, 0x10157, 0x80010160, 0x10164, 0x102EA,
    0x10322, 0x103D3, 0x1085B, 0x1087E, 0x108AD, 0x108FD, 0x10917, 0x109C9, 0x10A44, 0x10A9E,
    0x10AED, 0x10B5C, 0x10B7C, 0x10BAD, 0x10CFC, 0x10E69, 0x10F22, 0x10F52, 0x10FC9, 0x1105B,
    0x111EA, 0x1173A, 0x118EA, 0x11C63, 0x16B5B, 0x16E8A, 0x1D2EA, 0x1D369, 0x1EC7A, 0x1ED0A,
    0x1ED37, 0x216A, 0x217A, 0x246A, 0x247E, 0x2492, 0x24EB, 0x16E8B, 0x1D2EB, 0x216B,
    0x217B, 0x246B, 0x247F, 0x2493, 0x24EC, 0x16E8C, 0x1D2EC, 0x246C, 0x2480, 0x2494,
    0x24ED, 0x16E8D, 0x1D2ED, 0x246D, 0x2481, 0x2495, 0x24EE, 0x16E8E, 0x1D2EE, 0x246E,
    0x2482, 0x2496, 0x24EF, 0x16E8F, 0x1D2EF, 0x9F9, 0x246F, 0x2483, 0x2497, 0x24F0,
    0x16E90, 0x1D2F0, 0x16EE, 0x2470, 0x2484, 0x2498, 0x24F1, 0x16E91, 0x1D2F1, 0x16EF,
    0x2471, 0x2485, 0x2499, 0x24F2, 0x16E92, 0x1D2F2, 0x16F0, 0x2472, 0x2486, 0x249A,
    0x24F3, 0x16E93, 0x1D2F3, 0x1373, 0x2473, 0x2487, 0x249B, 0x24F4, 0x3039, 0x3249,
    0x5344, 0x5EFF, 0x10111, 0x102EB, 0x103D4, 0x1085C, 0x1087F, 0x108AE, 0x108FE, 0x10918,
    0x109CA, 0x10A45, 0x10A9F, 0x10AEE, 0x10B5D, 0x10B7D, 0x10BAE, 0x10E6A, 0x10F23, 0x10F53,
    0x10FCA, 0x1105C, 0x111EB, 0x1173B, 0x118EB, 0x11C64, 0x1D36A, 0x1EC7B, 0x1ED0B, 0x3251,
    0x3252, 0x3253, 0x3254, 0x3255, 0x3256, 0x3257, 0x3258, 0x3259, 0x1374, 0x303A,
    0x324A, 0x325A, 0x5345, 0x10112, 0x10165, 0x102EC, 0x109CB, 0x10E6B, 0x10F24, 0x1105D,
    0x111EC, 0x118EC, 0x11C65, 0x1D36B, 0x1EC7C, 0x1ED0C, 0x20983, 0x325B, 0x325C, 0x325D,
    0x325E, 0x325F, 0x32B1, 0x32B2, 0x32B3, 0x32B4, 0x1375, 0x324B, 0x32B5, 0x534C,
    0x10113, 0x102ED, 0x109CC, 0x10E6C, 0x1105E, 0x111ED, 0x118ED, 0x11C66, 0x12467, 0x1D36C,
    0x1EC7D, 0x1ED0D, 0x2098C, 0x2099C, 0x32B6, 0x32B7, 0x32B8, 0x32B9, 0x32BA, 0x32BB,
    0x32BC, 0x32BD, 0x32BE, 0x1376, 0x216C, 0x217C, 0x2186, 0x324C, 0x32BF, 0x10114,
    0x10144, 0x1014A, 0x10151, 0x80010166, 0x10169, 0x10174, 0x102EE, 0x10323, 0x109CD, 0x10A7E,
    0x10CFD, 0x10E6D, 0x1105F, 0x111EE, 0x118EE, 0x11C67, 0x12468, 0x1D36D, 0x1EC7E, 0x1ED0E,
    0x1377, 0x324D, 0x10115, 0x102EF, 0x109CE, 0x10E6E, 0x11060, 0x111EF, 0x118EF, 0x11C68,
    0x1D36E, 0x1EC7F, 0x1ED0F, 0x1378, 0x324E, 0x10116, 0x102F0, 0x109CF, 0x10E6F, 0x11061,
    0x111F0, 0x118F0, 0x11C69, 0x1D36F, 0x1EC80, 0x1ED10, 0x1379, 0x324F, 0x10117, 0x102F1,
    0x10E70, 0x11062, 0x111F1, 0x118F1, 0x11C6A, 0x1D370, 0x1EC81, 0x1ED11, 0x137A, 0x10118,
    0x102F2, 0x10341, 0x10E71, 0x11063, 0x111F2, 0x118F2, 0x11C6B, 0x1D371, 0x1EC82, 0x1ED12,
    0xBF1, 0xD71, 0x137B, 0x216D, 0x217D, 0x4F70, 0x767E, 0x964C, 0x10119, 0x1014B,
    0x10152, 0x1016A, 0x102F3, 0x103D5, 0x1085D, 0x108AF, 0x108FF, 0x10919, 0x109D2, 0x10A46,
    0x10AEF, 0x10B5E, 0x10B7E, 0x10BAF, 0x10CFE, 0x10E72, 0x10F25, 0x10F54, 0x10FCB, 0x11064,
    0x111F3, 0x11C6C, 0x16B5C, 0x1EC83, 0x1ED13, 0x1011A, 0x102F4, 0x109D3, 0x10E73, 0x1EC84,
    0x1ED14, 0x1011B, 0x1016B, 0x102F5, 0x109D4, 0x10E74, 0x1EC85, 0x1ED15, 0x1011C, 0x102F6,
    0x109D5, 0x10E75, 0x1EC86, 0x1ED16, 0x1ED38, 0x216E, 0x217E, 0x1011D, 0x10145, 0x1014C,
    0x10153, 0x8001016C, 0x10170, 0x102F7, 0x109D6, 0x10E76, 0x1EC87, 0x1ED17, 0x1011E, 0x102F8,
    0x109D7, 0x10E77, 0x1EC88, 0x1ED18, 0x1ED39, 0x1011F, 0x102F9, 0x109D8, 0x10E78, 0x1EC89,
    0x1ED19, 0x10120, 0x102FA, 0x109D9, 0x10E79, 0x1EC8A, 0x1ED1A, 0x10121, 0x102FB, 0x1034A,
    0x109DA, 0x10E7A, 0x1EC8B, 0x1ED1B, 0xBF2, 0xD72, 0x216F, 0x8000217F, 0x2180, 0x4EDF,
    0x5343, 0x9621, 0x10122, 0x1014D, 0x10154, 0x10171, 0x1085E, 0x109DB, 0x10A47, 0x10B5F,
    0x10B7F, 0x10CFF, 0x11065, 0x111F4, 0x1EC8C, 0x1ED1C, 0x10123, 0x109DC, 0x1EC8D, 0x1ED1D,
    0x1ED3A, 0x10124, 0x109DD, 0x1EC8E, 0x1ED1E, 0x10125, 0x109DE, 0x1EC8F, 0x1ED1F, 0x2181,
    0x10126, 0x10146, 0x1014E, 0x10172, 0x109DF, 0x1EC90, 0x1ED20, 0x10127, 0x109E0, 0x1EC91,
    0x1ED21, 0x10128, 0x109E1, 0x1EC92, 0x1ED22, 0x10129, 0x109E2, 0x1EC93, 0x1ED23, 0x1012A,
    0x109E3, 0x1EC94, 0x1ED24, 0x137C, 0x2182, 0x4E07, 0x842C, 0x1012B, 0x10155, 0x1085F,
    0x109E4, 0x16B5D, 0x1EC95, 0x1ECB3, 0x1ED25, 0x1ED3B, 0x1012C, 0x109E5, 0x1EC96, 0x1ED26,
    0x1012D, 0x109E6, 0x1EC97, 0x1ED27, 0x1012E, 0x109E7, 0x1EC98, 0x1ED28, 0x2187, 0x1012F,
    0x10147, 0x10156, 0x109E8, 0x1EC99, 0x1ED29, 0x10130, 0x109E9, 0x1EC9A, 0x1ED2A, 0x10131,
    0x109EA, 0x1EC9B, 0x1ED2B, 0x10132, 0x109EB, 0x1EC9C, 0x1ED2C, 0x10133, 0x109EC, 0x1EC9D,
    0x1ED2D, 0x2188, 0x109ED, 0x1EC9E, 0x1ECA0, 0x1ECB4, 0x109EE, 0x1EC9F, 0x12432, 0x109EF,
    0x109F0, 0x12433, 0x109F1, 0x109F2, 0x109F3, 0x109F4, 0x109F5, 0x16B5E, 0x1ECA1, 0x1ECA2,
    0x4EBF, 0x5104, 0x16B5F, 0x16B60, 0x5146, 0x16B61, 0xF33, 0xBD, 0xB73, 0xD74,
    0xF2A, 0x2CFD, 0xA831, 0x10141, 0x80010175, 0x10176, 0x109BD, 0x109FB, 0x10A48, 0x10E7B,
    0x10F26, 0x80011FD1, 0x11FD2, 0x12464, 0x1ECAE, 0x1ED3C, 0xF2B, 0xF2C, 0xF2D, 0xF2E,
    0xF2F, 0xF30, 0xF31, 0xF32, 0x2153, 0x109F9, 0x10E7D, 0x1245A, 0x1245D, 0x12465,
    0x2154, 0x10177, 0x109FD, 0x10E7E, 0x1245B, 0x1245E, 0x12466, 0xBC, 0x9F7, 0xB72,
    0xD73, 0xA830, 0x10140, 0x1018B, 0x109F8, 0x10E7C, 0x11FD0, 0x12460, 0x80012462, 0x12463,
    0x1ECAD, 0xBE, 0x9F8, 0xB74, 0xD75, 0xA832, 0x10178, 0x109FE, 0x11FD3, 0x1ECAF,
    0xD5E, 0x2155, 0x11FCF, 0x2156, 0x2157, 0x2158, 0x2159, 0x109F7, 0x12461, 0x1ED3D,
    0x215A, 0x109FF, 0x1245C, 0x2150, 0x9F5, 0xB76, 0xD77, 0x215B, 0xA834, 0x11FCC,
    0x1245F, 0x215C, 0x215D, 0x215E, 0x2151, 0xD5C, 0x2152, 0x11FCB, 0x109F6, 0x109FA,
    0x109FC, 0x109BC, 0x9F4, 0xB75, 0xD76, 0xA833, 0x80011FC9, 0x11FCA, 0x9F6, 0xB77,
    0xD78, 0xA835, 0x11FCE, 0xD5B, 0x11FC8, 0xD5D, 0x11FCD, 0x11FC5, 0xD59, 0x11FC4,
    0x11FC3, 0x11FC7, 0x11FC2, 0xD5A, 0x11FC6, 0xD58, 0x11FC1, 0x11FC0, 0x11FD4,
];

const NO_BLOCK_SLICE: (usize, usize) = (0, 108);
const ALL_NV_SLICE: (usize, usize) = (108, 337);

const NV_FRACTIONS: &[(i64, i64)] = &[
    (-1, 2), (1, 2), (3, 2), (5, 2), (7, 2), (9, 2),
    (11, 2), (13, 2), (15, 2), (17, 2), (1, 3), (2, 3),
    (1, 4), (3, 4), (1, 5), (2, 5), (3, 5), (4, 5),
    (1, 6), (5, 6), (1, 7), (1, 8), (3, 8), (5, 8),
    (7, 8), (1, 9), (1, 10), (1, 12), (5, 12), (7, 12),
    (11, 12), (1, 16), (3, 16), (1, 20), (3, 20), (1, 32),
    (1, 40), (1, 64), (3, 64), (1, 80), (3, 80), (1, 160),
    (1, 320),
];

#[cold]
#[inline(never)]
fn lookup_nv_slice(num: i64, den: i64) -> Option<(usize, usize)> {
    match (num, den) {
        (0, 1) => Some((445, 83)),
        (1, 1) => Some((528, 139)),
        (2, 1) => Some((667, 137)),
        (3, 1) => Some((804, 138)),
        (4, 1) => Some((942, 129)),
        (5, 1) => Some((1071, 129)),
        (6, 1) => Some((1200, 113)),
        (7, 1) => Some((1313, 111)),
        (8, 1) => Some((1424, 108)),
        (9, 1) => Some((1532, 110)),
        (10, 1) => Some((1642, 59)),
        (11, 1) => Some((1701, 8)),
        (12, 1) => Some((1709, 8)),
        (13, 1) => Some((1717, 6)),
        (14, 1) => Some((1723, 6)),
        (15, 1) => Some((1729, 6)),
        (16, 1) => Some((1735, 7)),
        (17, 1) => Some((1742, 7)),
        (18, 1) => Some((1749, 7)),
        (19, 1) => Some((1756, 7)),
        (20, 1) => Some((1763, 36)),
        (21, 1) => Some((1799, 1)),
        (22, 1) => Some((1800, 1)),
        (23, 1) => Some((1801, 1)),
        (24, 1) => Some((1802, 1)),
        (25, 1) => Some((1803, 1)),
        (26, 1) => Some((1804, 1)),
        (27, 1) => Some((1805, 1)),
        (28, 1) => Some((1806, 1)),
        (29, 1) => Some((1807, 1)),
        (30, 1) => Some((1808, 19)),
        (31, 1) => Some((1827, 1)),
        (32, 1) => Some((1828, 1)),
        (33, 1) => Some((1829, 1)),
        (34, 1) => Some((1830, 1)),
        (35, 1) => Some((1831, 1)),
        (36, 1) => Some((1832, 1)),
        (37, 1) => Some((1833, 1)),
        (38, 1) => Some((1834, 1)),
        (39, 1) => Some((1835, 1)),
        (40, 1) => Some((1836, 18)),
        (41, 1) => Some((1854, 1)),
        (42, 1) => Some((1855, 1)),
        (43, 1) => Some((1856, 1)),
        (44, 1) => Some((1857, 1)),
        (45, 1) => Some((1858, 1)),
        (46, 1) => Some((1859, 1)),
        (47, 1) => Some((1860, 1)),
        (48, 1) => Some((1861, 1)),
        (49, 1) => Some((1862, 1)),
        (50, 1) => Some((1863, 27)),
        (60, 1) => Some((1890, 13)),
        (70, 1) => Some((1903, 13)),
        (80, 1) => Some((1916, 12)),
        (90, 1) => Some((1928, 12)),
        (100, 1) => Some((1940, 35)),
        (200, 1) => Some((1975, 6)),
        (300, 1) => Some((1981, 7)),
        (400, 1) => Some((1988, 7)),
        (500, 1) => Some((1995, 13)),
        (600, 1) => Some((2008, 7)),
        (700, 1) => Some((2015, 6)),
        (800, 1) => Some((2021, 6)),
        (900, 1) => Some((2027, 7)),
        (1000, 1) => Some((2034, 22)),
        (2000, 1) => Some((2056, 5)),
        (3000, 1) => Some((2061, 4)),
        (4000, 1) => Some((2065, 4)),
        (5000, 1) => Some((2069, 8)),
        (6000, 1) => Some((2077, 4)),
        (7000, 1) => Some((2081, 4)),
        (8000, 1) => Some((2085, 4)),
        (9000, 1) => Some((2089, 4)),
        (10000, 1) => Some((2093, 13)),
        (20000, 1) => Some((2106, 4)),
        (30000, 1) => Some((2110, 4)),
        (40000, 1) => Some((2114, 4)),
        (50000, 1) => Some((2118, 7)),
        (60000, 1) => Some((2125, 4)),
        (70000, 1) => Some((2129, 4)),
        (80000, 1) => Some((2133, 4)),
        (90000, 1) => Some((2137, 4)),
        (100000, 1) => Some((2141, 5)),
        (200000, 1) => Some((2146, 2)),
        (216000, 1) => Some((2148, 1)),
        (300000, 1) => Some((2149, 1)),
        (400000, 1) => Some((2150, 1)),
        (432000, 1) => Some((2151, 1)),
        (500000, 1) => Some((2152, 1)),
        (600000, 1) => Some((2153, 1)),
        (700000, 1) => Some((2154, 1)),
        (800000, 1) => Some((2155, 1)),
        (900000, 1) => Some((2156, 1)),
        (1000000, 1) => Some((2157, 1)),
        (10000000, 1) => Some((2158, 1)),
        (20000000, 1) => Some((2159, 1)),
        (100000000, 1) => Some((2160, 3)),
        (10000000000, 1) => Some((2163, 1)),
        (1000000000000, 1) => Some((2164, 2)),
        (-1, 2) => Some((2166, 1)),
        (1, 2) => Some((2167, 19)),
        (3, 2) => Some((2186, 1)),
        (5, 2) => Some((2187, 1)),
        (7, 2) => Some((2188, 1)),
        (9, 2) => Some((2189, 1)),
        (11, 2) => Some((2190, 1)),
        (13, 2) => Some((2191, 1)),
        (15, 2) => Some((2192, 1)),
        (17, 2) => Some((2193, 1)),
        (1, 3) => Some((2194, 6)),
        (2, 3) => Some((2200, 7)),
        (1, 4) => Some((2207, 14)),
        (3, 4) => Some((2221, 9)),
        (1, 5) => Some((2230, 3)),
        (2, 5) => Some((2233, 1)),
        (3, 5) => Some((2234, 1)),
        (4, 5) => Some((2235, 1)),
        (1, 6) => Some((2236, 4)),
        (5, 6) => Some((2240, 3)),
        (1, 7) => Some((2243, 1)),
        (1, 8) => Some((2244, 7)),
        (3, 8) => Some((2251, 1)),
        (5, 8) => Some((2252, 1)),
        (7, 8) => Some((2253, 1)),
        (1, 9) => Some((2254, 1)),
        (1, 10) => Some((2255, 3)),
        (1, 12) => Some((2258, 1)),
        (5, 12) => Some((2259, 1)),
        (7, 12) => Some((2260, 1)),
        (11, 12) => Some((2261, 1)),
        (1, 16) => Some((2262, 6)),
        (3, 16) => Some((2268, 5)),
        (1, 20) => Some((2273, 2)),
        (3, 20) => Some((2275, 2)),
        (1, 32) => Some((2277, 1)),
        (1, 40) => Some((2278, 2)),
        (1, 64) => Some((2280, 1)),
        (3, 64) => Some((2281, 1)),
        (1, 80) => Some((2282, 1)),
        (3, 80) => Some((2283, 2)),
        (1, 160) => Some((2285, 2)),
        (1, 320) => Some((2287, 2)),
        _ => None,
    }
}

#[inline(never)]
fn is_block_colliding_name(canon: &str) -> bool {
    matches!(
        canon,
        "adlam"
        | "ahom"
        | "anatolianhieroglyphs"
        | "arabic"
        | "armenian"
        | "avestan"
        | "balinese"
        | "bamum"
        | "bassavah"
        | "batak"
        | "bengali"
        | "bhaiksuki"
        | "bopomofo"
        | "brahmi"
        | "braille"
        | "buginese"
        | "buhid"
        | "carian"
        | "caucasianalbanian"
        | "chakma"
        | "cham"
        | "cherokee"
        | "chorasmian"
        | "coptic"
        | "cuneiform"
        | "cyrillic"
        | "deseret"
        | "devanagari"
        | "divesakuru"
        | "dogra"
        | "duployan"
        | "egyptianhieroglyphs"
        | "elbasan"
        | "elymaic"
        | "ethiopic"
        | "georgian"
        | "glagolitic"
        | "gothic"
        | "grantha"
        | "greek"
        | "gujarati"
        | "gunjalagondi"
        | "gurmukhi"
        | "hangul"
        | "hanifirohingya"
        | "hanunoo"
        | "hatran"
        | "hebrew"
        | "hiragana"
        | "idc"
        | "imperialaramaic"
        | "inscriptionalpahlavi"
        | "inscriptionalparthian"
        | "javanese"
        | "kaithi"
        | "kannada"
        | "katakana"
        | "kayahli"
        | "kharoshthi"
        | "khitansmallscript"
        | "khmer"
        | "khojki"
        | "khudawadi"
        | "lao"
        | "lepcha"
        | "limbu"
        | "lineara"
        | "lisu"
        | "lycian"
        | "lydian"
        | "mahajani"
        | "makasar"
        | "malayalam"
        | "mandaic"
        | "manichaean"
        | "marchen"
        | "masaramgondi"
        | "medefaidrin"
        | "meeteimayek"
        | "mendekikakui"
        | "meroiticcursive"
        | "meroitichieroglyphs"
        | "miao"
        | "modi"
        | "mongolian"
        | "mro"
        | "multani"
        | "myanmar"
        | "nabataean"
        | "nandinagari"
        | "newa"
        | "newtailue"
        | "nko"
        | "nushu"
        | "nyiakengpuachuehmong"
        | "ogham"
        | "olchiki"
        | "oldhungarian"
        | "olditalic"
        | "oldnortharabian"
        | "oldpermic"
        | "oldpersian"
        | "oldsogdian"
        | "oldsoutharabian"
        | "oldturkic"
        | "oriya"
        | "osage"
        | "osmanya"
        | "pahawhhmong"
        | "palmyrene"
        | "paucinhau"
        | "phagspa"
        | "phoenician"
        | "privateuse"
        | "psalterpahlavi"
        | "punctuation"
        | "rejang"
        | "runic"
        | "samaritan"
        | "saurashtra"
        | "sharada"
        | "shavian"
        | "siddham"
        | "sinhala"
        | "sogdian"
        | "sorasompeng"
        | "soyombo"
        | "sundanese"
        | "sylotinagri"
        | "syriac"
        | "tagalog"
        | "tagbanwa"
        | "taile"
        | "taitham"
        | "taiviet"
        | "takri"
        | "tamil"
        | "tangut"
        | "telugu"
        | "thaana"
        | "thai"
        | "tibetan"
        | "tifinagh"
        | "tirhuta"
        | "ugaritic"
        | "vai"
        | "vs"
        | "wancho"
        | "warangciti"
        | "yezidi"
        | "zanabazarsquare"
    )
}

#[inline(never)]
fn lookup_unicode_block(canon: &str) -> Option<(u32, u32)> {
    match canon {
        "ascii" | "basiclatin" => Some((0x0, 0x7F)),
        "latin1" | "latin1sup" | "latin1supplement" => Some((0x80, 0xFF)),
        "latinexta" | "latinextendeda" => Some((0x100, 0x17F)),
        "latinextb" | "latinextendedb" => Some((0x180, 0x24F)),
        "ipaext" | "ipaextensions" => Some((0x250, 0x2AF)),
        "modifierletters" | "spacingmodifierletters" => Some((0x2B0, 0x2FF)),
        "combiningdiacriticalmarks" | "diacriticals" => Some((0x300, 0x36F)),
        "greek" | "greekandcoptic" => Some((0x370, 0x3FF)),
        "cyrillic" => Some((0x400, 0x4FF)),
        "cyrillicsup" | "cyrillicsupplement" | "cyrillicsupplementary" => Some((0x500, 0x52F)),
        "armenian" => Some((0x530, 0x58F)),
        "hebrew" => Some((0x590, 0x5FF)),
        "arabic" => Some((0x600, 0x6FF)),
        "syriac" => Some((0x700, 0x74F)),
        "arabicsup" | "arabicsupplement" => Some((0x750, 0x77F)),
        "thaana" => Some((0x780, 0x7BF)),
        "nko" => Some((0x7C0, 0x7FF)),
        "samaritan" => Some((0x800, 0x83F)),
        "mandaic" => Some((0x840, 0x85F)),
        "syriacsup" | "syriacsupplement" => Some((0x860, 0x86F)),
        "arabicexta" | "arabicextendeda" => Some((0x8A0, 0x8FF)),
        "devanagari" => Some((0x900, 0x97F)),
        "bengali" => Some((0x980, 0x9FF)),
        "gurmukhi" => Some((0xA00, 0xA7F)),
        "gujarati" => Some((0xA80, 0xAFF)),
        "oriya" => Some((0xB00, 0xB7F)),
        "tamil" => Some((0xB80, 0xBFF)),
        "telugu" => Some((0xC00, 0xC7F)),
        "kannada" => Some((0xC80, 0xCFF)),
        "malayalam" => Some((0xD00, 0xD7F)),
        "sinhala" => Some((0xD80, 0xDFF)),
        "thai" => Some((0xE00, 0xE7F)),
        "lao" => Some((0xE80, 0xEFF)),
        "tibetan" => Some((0xF00, 0xFFF)),
        "myanmar" => Some((0x1000, 0x109F)),
        "georgian" => Some((0x10A0, 0x10FF)),
        "hanguljamo" | "jamo" => Some((0x1100, 0x11FF)),
        "ethiopic" => Some((0x1200, 0x137F)),
        "ethiopicsup" | "ethiopicsupplement" => Some((0x1380, 0x139F)),
        "cherokee" => Some((0x13A0, 0x13FF)),
        "canadiansyllabics" | "ucas" | "unifiedcanadianaboriginalsyllabics" => Some((0x1400, 0x167F)),
        "ogham" => Some((0x1680, 0x169F)),
        "runic" => Some((0x16A0, 0x16FF)),
        "tagalog" => Some((0x1700, 0x171F)),
        "hanunoo" => Some((0x1720, 0x173F)),
        "buhid" => Some((0x1740, 0x175F)),
        "tagbanwa" => Some((0x1760, 0x177F)),
        "khmer" => Some((0x1780, 0x17FF)),
        "mongolian" => Some((0x1800, 0x18AF)),
        "ucasext" | "unifiedcanadianaboriginalsyllabicsextended" => Some((0x18B0, 0x18FF)),
        "limbu" => Some((0x1900, 0x194F)),
        "taile" => Some((0x1950, 0x197F)),
        "newtailue" => Some((0x1980, 0x19DF)),
        "khmersymbols" => Some((0x19E0, 0x19FF)),
        "buginese" => Some((0x1A00, 0x1A1F)),
        "taitham" => Some((0x1A20, 0x1AAF)),
        "combiningdiacriticalmarksextended" | "diacriticalsext" => Some((0x1AB0, 0x1AFF)),
        "balinese" => Some((0x1B00, 0x1B7F)),
        "sundanese" => Some((0x1B80, 0x1BBF)),
        "batak" => Some((0x1BC0, 0x1BFF)),
        "lepcha" => Some((0x1C00, 0x1C4F)),
        "olchiki" => Some((0x1C50, 0x1C7F)),
        "cyrillicextc" | "cyrillicextendedc" => Some((0x1C80, 0x1C8F)),
        "georgianext" | "georgianextended" => Some((0x1C90, 0x1CBF)),
        "sundanesesup" | "sundanesesupplement" => Some((0x1CC0, 0x1CCF)),
        "vedicext" | "vedicextensions" => Some((0x1CD0, 0x1CFF)),
        "phoneticext" | "phoneticextensions" => Some((0x1D00, 0x1D7F)),
        "phoneticextensionssupplement" | "phoneticextsup" => Some((0x1D80, 0x1DBF)),
        "combiningdiacriticalmarkssupplement" | "diacriticalssup" => Some((0x1DC0, 0x1DFF)),
        "latinextadditional" | "latinextendedadditional" => Some((0x1E00, 0x1EFF)),
        "greekext" | "greekextended" => Some((0x1F00, 0x1FFF)),
        "generalpunctuation" | "punctuation" => Some((0x2000, 0x206F)),
        "superandsub" | "superscriptsandsubscripts" => Some((0x2070, 0x209F)),
        "currencysymbols" => Some((0x20A0, 0x20CF)),
        "combiningdiacriticalmarksforsymbols" | "combiningmarksforsymbols" | "diacriticalsforsymbols" => Some((0x20D0, 0x20FF)),
        "letterlikesymbols" => Some((0x2100, 0x214F)),
        "numberforms" => Some((0x2150, 0x218F)),
        "arrows" => Some((0x2190, 0x21FF)),
        "mathematicaloperators" | "mathoperators" => Some((0x2200, 0x22FF)),
        "miscellaneoustechnical" | "misctechnical" => Some((0x2300, 0x23FF)),
        "controlpictures" => Some((0x2400, 0x243F)),
        "ocr" | "opticalcharacterrecognition" => Some((0x2440, 0x245F)),
        "enclosedalphanum" | "enclosedalphanumerics" => Some((0x2460, 0x24FF)),
        "boxdrawing" => Some((0x2500, 0x257F)),
        "blockelements" => Some((0x2580, 0x259F)),
        "geometricshapes" => Some((0x25A0, 0x25FF)),
        "miscellaneoussymbols" | "miscsymbols" => Some((0x2600, 0x26FF)),
        "dingbats" => Some((0x2700, 0x27BF)),
        "miscellaneousmathematicalsymbolsa" | "miscmathsymbolsa" => Some((0x27C0, 0x27EF)),
        "suparrowsa" | "supplementalarrowsa" => Some((0x27F0, 0x27FF)),
        "braille" | "braillepatterns" => Some((0x2800, 0x28FF)),
        "suparrowsb" | "supplementalarrowsb" => Some((0x2900, 0x297F)),
        "miscellaneousmathematicalsymbolsb" | "miscmathsymbolsb" => Some((0x2980, 0x29FF)),
        "supmathoperators" | "supplementalmathematicaloperators" => Some((0x2A00, 0x2AFF)),
        "miscarrows" | "miscellaneoussymbolsandarrows" => Some((0x2B00, 0x2BFF)),
        "glagolitic" => Some((0x2C00, 0x2C5F)),
        "latinextc" | "latinextendedc" => Some((0x2C60, 0x2C7F)),
        "coptic" => Some((0x2C80, 0x2CFF)),
        "georgiansup" | "georgiansupplement" => Some((0x2D00, 0x2D2F)),
        "tifinagh" => Some((0x2D30, 0x2D7F)),
        "ethiopicext" | "ethiopicextended" => Some((0x2D80, 0x2DDF)),
        "cyrillicexta" | "cyrillicextendeda" => Some((0x2DE0, 0x2DFF)),
        "supplementalpunctuation" | "suppunctuation" => Some((0x2E00, 0x2E7F)),
        "cjkradicalssup" | "cjkradicalssupplement" => Some((0x2E80, 0x2EFF)),
        "kangxi" | "kangxiradicals" => Some((0x2F00, 0x2FDF)),
        "idc" | "ideographicdescriptioncharacters" => Some((0x2FF0, 0x2FFF)),
        "cjksymbols" | "cjksymbolsandpunctuation" => Some((0x3000, 0x303F)),
        "hiragana" => Some((0x3040, 0x309F)),
        "katakana" => Some((0x30A0, 0x30FF)),
        "bopomofo" => Some((0x3100, 0x312F)),
        "compatjamo" | "hangulcompatibilityjamo" => Some((0x3130, 0x318F)),
        "kanbun" => Some((0x3190, 0x319F)),
        "bopomofoext" | "bopomofoextended" => Some((0x31A0, 0x31BF)),
        "cjkstrokes" => Some((0x31C0, 0x31EF)),
        "katakanaext" | "katakanaphoneticextensions" => Some((0x31F0, 0x31FF)),
        "enclosedcjk" | "enclosedcjklettersandmonths" => Some((0x3200, 0x32FF)),
        "cjkcompat" | "cjkcompatibility" => Some((0x3300, 0x33FF)),
        "cjkexta" | "cjkunifiedideographsextensiona" => Some((0x3400, 0x4DBF)),
        "yijing" | "yijinghexagramsymbols" => Some((0x4DC0, 0x4DFF)),
        "cjk" | "cjkunifiedideographs" => Some((0x4E00, 0x9FFF)),
        "yisyllables" => Some((0xA000, 0xA48F)),
        "yiradicals" => Some((0xA490, 0xA4CF)),
        "lisu" => Some((0xA4D0, 0xA4FF)),
        "vai" => Some((0xA500, 0xA63F)),
        "cyrillicextb" | "cyrillicextendedb" => Some((0xA640, 0xA69F)),
        "bamum" => Some((0xA6A0, 0xA6FF)),
        "modifiertoneletters" => Some((0xA700, 0xA71F)),
        "latinextd" | "latinextendedd" => Some((0xA720, 0xA7FF)),
        "sylotinagri" => Some((0xA800, 0xA82F)),
        "commonindicnumberforms" | "indicnumberforms" => Some((0xA830, 0xA83F)),
        "phagspa" => Some((0xA840, 0xA87F)),
        "saurashtra" => Some((0xA880, 0xA8DF)),
        "devanagariext" | "devanagariextended" => Some((0xA8E0, 0xA8FF)),
        "kayahli" => Some((0xA900, 0xA92F)),
        "rejang" => Some((0xA930, 0xA95F)),
        "hanguljamoextendeda" | "jamoexta" => Some((0xA960, 0xA97F)),
        "javanese" => Some((0xA980, 0xA9DF)),
        "myanmarextb" | "myanmarextendedb" => Some((0xA9E0, 0xA9FF)),
        "cham" => Some((0xAA00, 0xAA5F)),
        "myanmarexta" | "myanmarextendeda" => Some((0xAA60, 0xAA7F)),
        "taiviet" => Some((0xAA80, 0xAADF)),
        "meeteimayekext" | "meeteimayekextensions" => Some((0xAAE0, 0xAAFF)),
        "ethiopicexta" | "ethiopicextendeda" => Some((0xAB00, 0xAB2F)),
        "latinexte" | "latinextendede" => Some((0xAB30, 0xAB6F)),
        "cherokeesup" | "cherokeesupplement" => Some((0xAB70, 0xABBF)),
        "meeteimayek" => Some((0xABC0, 0xABFF)),
        "hangul" | "hangulsyllables" => Some((0xAC00, 0xD7AF)),
        "hanguljamoextendedb" | "jamoextb" => Some((0xD7B0, 0xD7FF)),
        "highsurrogates" => Some((0xD800, 0xDB7F)),
        "highprivateusesurrogates" | "highpusurrogates" => Some((0xDB80, 0xDBFF)),
        "lowsurrogates" => Some((0xDC00, 0xDFFF)),
        "privateuse" | "privateusearea" | "pua" => Some((0xE000, 0xF8FF)),
        "cjkcompatibilityideographs" | "cjkcompatideographs" => Some((0xF900, 0xFAFF)),
        "alphabeticpf" | "alphabeticpresentationforms" => Some((0xFB00, 0xFB4F)),
        "arabicpfa" | "arabicpresentationformsa" => Some((0xFB50, 0xFDFF)),
        "variationselectors" | "vs" => Some((0xFE00, 0xFE0F)),
        "verticalforms" => Some((0xFE10, 0xFE1F)),
        "combininghalfmarks" | "halfmarks" => Some((0xFE20, 0xFE2F)),
        "cjkcompatforms" | "cjkcompatibilityforms" => Some((0xFE30, 0xFE4F)),
        "smallforms" | "smallformvariants" => Some((0xFE50, 0xFE6F)),
        "arabicpfb" | "arabicpresentationformsb" => Some((0xFE70, 0xFEFF)),
        "halfandfullforms" | "halfwidthandfullwidthforms" => Some((0xFF00, 0xFFEF)),
        "specials" => Some((0xFFF0, 0xFFFF)),
        "linearbsyllabary" => Some((0x10000, 0x1007F)),
        "linearbideograms" => Some((0x10080, 0x100FF)),
        "aegeannumbers" => Some((0x10100, 0x1013F)),
        "ancientgreeknumbers" => Some((0x10140, 0x1018F)),
        "ancientsymbols" => Some((0x10190, 0x101CF)),
        "phaistos" | "phaistosdisc" => Some((0x101D0, 0x101FF)),
        "lycian" => Some((0x10280, 0x1029F)),
        "carian" => Some((0x102A0, 0x102DF)),
        "copticepactnumbers" => Some((0x102E0, 0x102FF)),
        "olditalic" => Some((0x10300, 0x1032F)),
        "gothic" => Some((0x10330, 0x1034F)),
        "oldpermic" => Some((0x10350, 0x1037F)),
        "ugaritic" => Some((0x10380, 0x1039F)),
        "oldpersian" => Some((0x103A0, 0x103DF)),
        "deseret" => Some((0x10400, 0x1044F)),
        "shavian" => Some((0x10450, 0x1047F)),
        "osmanya" => Some((0x10480, 0x104AF)),
        "osage" => Some((0x104B0, 0x104FF)),
        "elbasan" => Some((0x10500, 0x1052F)),
        "caucasianalbanian" => Some((0x10530, 0x1056F)),
        "lineara" => Some((0x10600, 0x1077F)),
        "cypriotsyllabary" => Some((0x10800, 0x1083F)),
        "imperialaramaic" => Some((0x10840, 0x1085F)),
        "palmyrene" => Some((0x10860, 0x1087F)),
        "nabataean" => Some((0x10880, 0x108AF)),
        "hatran" => Some((0x108E0, 0x108FF)),
        "phoenician" => Some((0x10900, 0x1091F)),
        "lydian" => Some((0x10920, 0x1093F)),
        "meroitichieroglyphs" => Some((0x10980, 0x1099F)),
        "meroiticcursive" => Some((0x109A0, 0x109FF)),
        "kharoshthi" => Some((0x10A00, 0x10A5F)),
        "oldsoutharabian" => Some((0x10A60, 0x10A7F)),
        "oldnortharabian" => Some((0x10A80, 0x10A9F)),
        "manichaean" => Some((0x10AC0, 0x10AFF)),
        "avestan" => Some((0x10B00, 0x10B3F)),
        "inscriptionalparthian" => Some((0x10B40, 0x10B5F)),
        "inscriptionalpahlavi" => Some((0x10B60, 0x10B7F)),
        "psalterpahlavi" => Some((0x10B80, 0x10BAF)),
        "oldturkic" => Some((0x10C00, 0x10C4F)),
        "oldhungarian" => Some((0x10C80, 0x10CFF)),
        "hanifirohingya" => Some((0x10D00, 0x10D3F)),
        "rumi" | "ruminumeralsymbols" => Some((0x10E60, 0x10E7F)),
        "yezidi" => Some((0x10E80, 0x10EBF)),
        "oldsogdian" => Some((0x10F00, 0x10F2F)),
        "sogdian" => Some((0x10F30, 0x10F6F)),
        "chorasmian" => Some((0x10FB0, 0x10FDF)),
        "elymaic" => Some((0x10FE0, 0x10FFF)),
        "brahmi" => Some((0x11000, 0x1107F)),
        "kaithi" => Some((0x11080, 0x110CF)),
        "sorasompeng" => Some((0x110D0, 0x110FF)),
        "chakma" => Some((0x11100, 0x1114F)),
        "mahajani" => Some((0x11150, 0x1117F)),
        "sharada" => Some((0x11180, 0x111DF)),
        "sinhalaarchaicnumbers" => Some((0x111E0, 0x111FF)),
        "khojki" => Some((0x11200, 0x1124F)),
        "multani" => Some((0x11280, 0x112AF)),
        "khudawadi" => Some((0x112B0, 0x112FF)),
        "grantha" => Some((0x11300, 0x1137F)),
        "newa" => Some((0x11400, 0x1147F)),
        "tirhuta" => Some((0x11480, 0x114DF)),
        "siddham" => Some((0x11580, 0x115FF)),
        "modi" => Some((0x11600, 0x1165F)),
        "mongoliansup" | "mongoliansupplement" => Some((0x11660, 0x1167F)),
        "takri" => Some((0x11680, 0x116CF)),
        "ahom" => Some((0x11700, 0x1173F)),
        "dogra" => Some((0x11800, 0x1184F)),
        "warangciti" => Some((0x118A0, 0x118FF)),
        "divesakuru" => Some((0x11900, 0x1195F)),
        "nandinagari" => Some((0x119A0, 0x119FF)),
        "zanabazarsquare" => Some((0x11A00, 0x11A4F)),
        "soyombo" => Some((0x11A50, 0x11AAF)),
        "paucinhau" => Some((0x11AC0, 0x11AFF)),
        "bhaiksuki" => Some((0x11C00, 0x11C6F)),
        "marchen" => Some((0x11C70, 0x11CBF)),
        "masaramgondi" => Some((0x11D00, 0x11D5F)),
        "gunjalagondi" => Some((0x11D60, 0x11DAF)),
        "makasar" => Some((0x11EE0, 0x11EFF)),
        "lisusup" | "lisusupplement" => Some((0x11FB0, 0x11FBF)),
        "tamilsup" | "tamilsupplement" => Some((0x11FC0, 0x11FFF)),
        "cuneiform" => Some((0x12000, 0x123FF)),
        "cuneiformnumbers" | "cuneiformnumbersandpunctuation" => Some((0x12400, 0x1247F)),
        "earlydynasticcuneiform" => Some((0x12480, 0x1254F)),
        "egyptianhieroglyphs" => Some((0x13000, 0x1342F)),
        "egyptianhieroglyphformatcontrols" => Some((0x13430, 0x1343F)),
        "anatolianhieroglyphs" => Some((0x14400, 0x1467F)),
        "bamumsup" | "bamumsupplement" => Some((0x16800, 0x16A3F)),
        "mro" => Some((0x16A40, 0x16A6F)),
        "bassavah" => Some((0x16AD0, 0x16AFF)),
        "pahawhhmong" => Some((0x16B00, 0x16B8F)),
        "medefaidrin" => Some((0x16E40, 0x16E9F)),
        "miao" => Some((0x16F00, 0x16F9F)),
        "ideographicsymbols" | "ideographicsymbolsandpunctuation" => Some((0x16FE0, 0x16FFF)),
        "tangut" => Some((0x17000, 0x187FF)),
        "tangutcomponents" => Some((0x18800, 0x18AFF)),
        "khitansmallscript" => Some((0x18B00, 0x18CFF)),
        "tangutsup" | "tangutsupplement" => Some((0x18D00, 0x18D8F)),
        "kanasup" | "kanasupplement" => Some((0x1B000, 0x1B0FF)),
        "kanaexta" | "kanaextendeda" => Some((0x1B100, 0x1B12F)),
        "smallkanaext" | "smallkanaextension" => Some((0x1B130, 0x1B16F)),
        "nushu" => Some((0x1B170, 0x1B2FF)),
        "duployan" => Some((0x1BC00, 0x1BC9F)),
        "shorthandformatcontrols" => Some((0x1BCA0, 0x1BCAF)),
        "byzantinemusic" | "byzantinemusicalsymbols" => Some((0x1D000, 0x1D0FF)),
        "music" | "musicalsymbols" => Some((0x1D100, 0x1D1FF)),
        "ancientgreekmusic" | "ancientgreekmusicalnotation" => Some((0x1D200, 0x1D24F)),
        "mayannumerals" => Some((0x1D2E0, 0x1D2FF)),
        "taixuanjing" | "taixuanjingsymbols" => Some((0x1D300, 0x1D35F)),
        "countingrod" | "countingrodnumerals" => Some((0x1D360, 0x1D37F)),
        "mathalphanum" | "mathematicalalphanumericsymbols" => Some((0x1D400, 0x1D7FF)),
        "suttonsignwriting" => Some((0x1D800, 0x1DAAF)),
        "glagoliticsup" | "glagoliticsupplement" => Some((0x1E000, 0x1E02F)),
        "nyiakengpuachuehmong" => Some((0x1E100, 0x1E14F)),
        "wancho" => Some((0x1E2C0, 0x1E2FF)),
        "mendekikakui" => Some((0x1E800, 0x1E8DF)),
        "adlam" => Some((0x1E900, 0x1E95F)),
        "indicsiyaqnumbers" => Some((0x1EC70, 0x1ECBF)),
        "ottomansiyaqnumbers" => Some((0x1ED00, 0x1ED4F)),
        "arabicmath" | "arabicmathematicalalphabeticsymbols" => Some((0x1EE00, 0x1EEFF)),
        "mahjong" | "mahjongtiles" => Some((0x1F000, 0x1F02F)),
        "domino" | "dominotiles" => Some((0x1F030, 0x1F09F)),
        "playingcards" => Some((0x1F0A0, 0x1F0FF)),
        "enclosedalphanumericsupplement" | "enclosedalphanumsup" => Some((0x1F100, 0x1F1FF)),
        "enclosedideographicsup" | "enclosedideographicsupplement" => Some((0x1F200, 0x1F2FF)),
        "miscellaneoussymbolsandpictographs" | "miscpictographs" => Some((0x1F300, 0x1F5FF)),
        "emoticons" => Some((0x1F600, 0x1F64F)),
        "ornamentaldingbats" => Some((0x1F650, 0x1F67F)),
        "transportandmap" | "transportandmapsymbols" => Some((0x1F680, 0x1F6FF)),
        "alchemical" | "alchemicalsymbols" => Some((0x1F700, 0x1F77F)),
        "geometricshapesext" | "geometricshapesextended" => Some((0x1F780, 0x1F7FF)),
        "suparrowsc" | "supplementalarrowsc" => Some((0x1F800, 0x1F8FF)),
        "supplementalsymbolsandpictographs" | "supsymbolsandpictographs" => Some((0x1F900, 0x1F9FF)),
        "chesssymbols" => Some((0x1FA00, 0x1FA6F)),
        "symbolsandpictographsexta" | "symbolsandpictographsextendeda" => Some((0x1FA70, 0x1FAFF)),
        "symbolsforlegacycomputing" => Some((0x1FB00, 0x1FBFF)),
        "cjkextb" | "cjkunifiedideographsextensionb" => Some((0x20000, 0x2A6DF)),
        "cjkextc" | "cjkunifiedideographsextensionc" => Some((0x2A700, 0x2B73F)),
        "cjkextd" | "cjkunifiedideographsextensiond" => Some((0x2B740, 0x2B81F)),
        "cjkexte" | "cjkunifiedideographsextensione" => Some((0x2B820, 0x2CEAF)),
        "cjkextf" | "cjkunifiedideographsextensionf" => Some((0x2CEB0, 0x2EBEF)),
        "cjkcompatibilityideographssupplement" | "cjkcompatideographssup" => Some((0x2F800, 0x2FA1F)),
        "cjkextg" | "cjkunifiedideographsextensiong" => Some((0x30000, 0x3134F)),
        "tags" => Some((0xE0000, 0xE007F)),
        "variationselectorssupplement" | "vssup" => Some((0xE0100, 0xE01EF)),
        "supplementaryprivateuseareaa" | "suppuaa" => Some((0xF0000, 0xFFFFF)),
        "supplementaryprivateuseareab" | "suppuab" => Some((0x100000, 0x10FFFF)),
        _ => None,
    }
}
static EXTPICT_PACKED_RANGES: [u32; 121] = [
    0xA9, 0xAE, 0x203C, 0x2049, 0x2122, 0x2139, 0x80002194, 0x2199, 0x800021A9, 0x21AA,
    0x8000231A, 0x231B, 0x2328, 0x2388, 0x23CF, 0x800023E9, 0x23F3, 0x800023F8, 0x23FA, 0x24C2,
    0x800025AA, 0x25AB, 0x25B6, 0x25C0, 0x800025FB, 0x25FE, 0x80002600, 0x2605, 0x80002607, 0x2612,
    0x80002614, 0x2685, 0x80002690, 0x2705, 0x80002708, 0x2712, 0x2714, 0x2716, 0x271D, 0x2721,
    0x2728, 0x80002733, 0x2734, 0x2744, 0x2747, 0x274C, 0x274E, 0x80002753, 0x2755, 0x2757,
    0x80002763, 0x2767, 0x80002795, 0x2797, 0x27A1, 0x27B0, 0x27BF, 0x80002934, 0x2935, 0x80002B05,
    0x2B07, 0x80002B1B, 0x2B1C, 0x2B50, 0x2B55, 0x3030, 0x303D, 0x3297, 0x3299, 0x8001F000,
    0x1F0FF, 0x8001F10D, 0x1F10F, 0x1F12F, 0x8001F16C, 0x1F171, 0x8001F17E, 0x1F17F, 0x1F18E, 0x8001F191,
    0x1F19A, 0x8001F1AD, 0x1F1E5, 0x8001F201, 0x1F20F, 0x1F21A, 0x1F22F, 0x8001F232, 0x1F23A, 0x8001F23C,
    0x1F23F, 0x8001F249, 0x1F3FA, 0x8001F400, 0x1F53D, 0x8001F546, 0x1F64F, 0x8001F680, 0x1F6FF, 0x8001F774,
    0x1F77F, 0x8001F7D5, 0x1F7FF, 0x8001F80C, 0x1F80F, 0x8001F848, 0x1F84F, 0x8001F85A, 0x1F85F, 0x8001F888,
    0x1F88F, 0x8001F8AE, 0x1F8FF, 0x8001F90C, 0x1F93A, 0x8001F93C, 0x1F945, 0x8001F947, 0x1FAFF, 0x8001FC00,
    0x1FFFD,
];

static GCB_TRANS: [u32; 855] = [
    0x3, 0xA02, 0xB03, 0xD01, 0xE03, 0x2000, 0x7F03, 0xA000, 0xAD03, 0xAE00,
    0x30004, 0x37000, 0x48304, 0x48A00, 0x59104, 0x5BE00, 0x5BF04, 0x5C000, 0x5C104, 0x5C300,
    0x5C404, 0x5C600, 0x5C704, 0x5C800, 0x60007, 0x60600, 0x61004, 0x61B00, 0x61C03, 0x61D00,
    0x64B04, 0x66000, 0x67004, 0x67100, 0x6D604, 0x6DD07, 0x6DE00, 0x6DF04, 0x6E500, 0x6E704,
    0x6E900, 0x6EA04, 0x6EE00, 0x70F07, 0x71000, 0x71104, 0x71200, 0x73004, 0x74B00, 0x7A604,
    0x7B100, 0x7EB04, 0x7F400, 0x7FD04, 0x7FE00, 0x81604, 0x81A00, 0x81B04, 0x82400, 0x82504,
    0x82800, 0x82904, 0x82E00, 0x85904, 0x85C00, 0x8D304, 0x8E207, 0x8E304, 0x90308, 0x90400,
    0x93A04, 0x93B08, 0x93C04, 0x93D00, 0x93E08, 0x94104, 0x94908, 0x94D04, 0x94E08, 0x95000,
    0x95104, 0x95800, 0x96204, 0x96400, 0x98104, 0x98208, 0x98400, 0x9BC04, 0x9BD00, 0x9BE04,
    0x9BF08, 0x9C104, 0x9C500, 0x9C708, 0x9C900, 0x9CB08, 0x9CD04, 0x9CE00, 0x9D704, 0x9D800,
    0x9E204, 0x9E400, 0x9FE04, 0x9FF00, 0xA0104, 0xA0308, 0xA0400, 0xA3C04, 0xA3D00, 0xA3E08,
    0xA4104, 0xA4300, 0xA4704, 0xA4900, 0xA4B04, 0xA4E00, 0xA5104, 0xA5200, 0xA7004, 0xA7200,
    0xA7504, 0xA7600, 0xA8104, 0xA8308, 0xA8400, 0xABC04, 0xABD00, 0xABE08, 0xAC104, 0xAC600,
    0xAC704, 0xAC908, 0xACA00, 0xACB08, 0xACD04, 0xACE00, 0xAE204, 0xAE400, 0xAFA04, 0xB0000,
    0xB0104, 0xB0208, 0xB0400, 0xB3C04, 0xB3D00, 0xB3E04, 0xB4008, 0xB4104, 0xB4500, 0xB4708,
    0xB4900, 0xB4B08, 0xB4D04, 0xB4E00, 0xB5504, 0xB5800, 0xB6204, 0xB6400, 0xB8204, 0xB8300,
    0xBBE04, 0xBBF08, 0xBC004, 0xBC108, 0xBC300, 0xBC608, 0xBC900, 0xBCA08, 0xBCD04, 0xBCE00,
    0xBD704, 0xBD800, 0xC0004, 0xC0108, 0xC0404, 0xC0500, 0xC3E04, 0xC4108, 0xC4500, 0xC4604,
    0xC4900, 0xC4A04, 0xC4E00, 0xC5504, 0xC5700, 0xC6204, 0xC6400, 0xC8104, 0xC8208, 0xC8400,
    0xCBC04, 0xCBD00, 0xCBE08, 0xCBF04, 0xCC008, 0xCC204, 0xCC308, 0xCC500, 0xCC604, 0xCC708,
    0xCC900, 0xCCA08, 0xCCC04, 0xCCE00, 0xCD504, 0xCD700, 0xCE204, 0xCE400, 0xD0004, 0xD0208,
    0xD0400, 0xD3B04, 0xD3D00, 0xD3E04, 0xD3F08, 0xD4104, 0xD4500, 0xD4608, 0xD4900, 0xD4A08,
    0xD4D04, 0xD4E07, 0xD4F00, 0xD5704, 0xD5800, 0xD6204, 0xD6400, 0xD8104, 0xD8208, 0xD8400,
    0xDCA04, 0xDCB00, 0xDCF04, 0xDD008, 0xDD204, 0xDD500, 0xDD604, 0xDD700, 0xDD808, 0xDDF04,
    0xDE000, 0xDF208, 0xDF400, 0xE3104, 0xE3200, 0xE3308, 0xE3404, 0xE3B00, 0xE4704, 0xE4F00,
    0xEB104, 0xEB200, 0xEB308, 0xEB404, 0xEBD00, 0xEC804, 0xECE00, 0xF1804, 0xF1A00, 0xF3504,
    0xF3600, 0xF3704, 0xF3800, 0xF3904, 0xF3A00, 0xF3E08, 0xF4000, 0xF7104, 0xF7F08, 0xF8004,
    0xF8500, 0xF8604, 0xF8800, 0xF8D04, 0xF9800, 0xF9904, 0xFBD00, 0xFC604, 0xFC700, 0x102D04,
    0x103108, 0x103204, 0x103800, 0x103904, 0x103B08, 0x103D04, 0x103F00, 0x105608, 0x105804, 0x105A00,
    0x105E04, 0x106100, 0x107104, 0x107500, 0x108204, 0x108300, 0x108408, 0x108504, 0x108700, 0x108D04,
    0x108E00, 0x109D04, 0x109E00, 0x110009, 0x11600A, 0x11A80B, 0x120000, 0x135D04, 0x136000, 0x171204,
    0x171500, 0x173204, 0x173500, 0x175204, 0x175400, 0x177204, 0x177400, 0x17B404, 0x17B608, 0x17B704,
    0x17BE08, 0x17C604, 0x17C708, 0x17C904, 0x17D400, 0x17DD04, 0x17DE00, 0x180B04, 0x180E03, 0x180F00,
    0x188504, 0x188700, 0x18A904, 0x18AA00, 0x192004, 0x192308, 0x192704, 0x192908, 0x192C00, 0x193008,
    0x193204, 0x193308, 0x193904, 0x193C00, 0x1A1704, 0x1A1908, 0x1A1B04, 0x1A1C00, 0x1A5508, 0x1A5604,
    0x1A5708, 0x1A5804, 0x1A5F00, 0x1A6004, 0x1A6100, 0x1A6204, 0x1A6300, 0x1A6504, 0x1A6D08, 0x1A7304,
    0x1A7D00, 0x1A7F04, 0x1A8000, 0x1AB004, 0x1AC100, 0x1B0004, 0x1B0408, 0x1B0500, 0x1B3404, 0x1B3B08,
    0x1B3C04, 0x1B3D08, 0x1B4204, 0x1B4308, 0x1B4500, 0x1B6B04, 0x1B7400, 0x1B8004, 0x1B8208, 0x1B8300,
    0x1BA108, 0x1BA204, 0x1BA608, 0x1BA804, 0x1BAA08, 0x1BAB04, 0x1BAE00, 0x1BE604, 0x1BE708, 0x1BE804,
    0x1BEA08, 0x1BED04, 0x1BEE08, 0x1BEF04, 0x1BF208, 0x1BF400, 0x1C2408, 0x1C2C04, 0x1C3408, 0x1C3604,
    0x1C3800, 0x1CD004, 0x1CD300, 0x1CD404, 0x1CE108, 0x1CE204, 0x1CE900, 0x1CED04, 0x1CEE00, 0x1CF404,
    0x1CF500, 0x1CF708, 0x1CF804, 0x1CFA00, 0x1DC004, 0x1DFA00, 0x1DFB04, 0x1E0000, 0x200B03, 0x200C04,
    0x200D05, 0x200E03, 0x201000, 0x202803, 0x202F00, 0x206003, 0x207000, 0x20D004, 0x20F100, 0x2CEF04,
    0x2CF200, 0x2D7F04, 0x2D8000, 0x2DE004, 0x2E0000, 0x302A04, 0x303000, 0x309904, 0x309B00, 0xA66F04,
    0xA67300, 0xA67404, 0xA67E00, 0xA69E04, 0xA6A000, 0xA6F004, 0xA6F200, 0xA80204, 0xA80300, 0xA80604,
    0xA80700, 0xA80B04, 0xA80C00, 0xA82308, 0xA82504, 0xA82708, 0xA82800, 0xA82C04, 0xA82D00, 0xA88008,
    0xA88200, 0xA8B408, 0xA8C404, 0xA8C600, 0xA8E004, 0xA8F200, 0xA8FF04, 0xA90000, 0xA92604, 0xA92E00,
    0xA94704, 0xA95208, 0xA95400, 0xA96009, 0xA97D00, 0xA98004, 0xA98308, 0xA98400, 0xA9B304, 0xA9B408,
    0xA9B604, 0xA9BA08, 0xA9BC04, 0xA9BE08, 0xA9C100, 0xA9E504, 0xA9E600, 0xAA2904, 0xAA2F08, 0xAA3104,
    0xAA3308, 0xAA3504, 0xAA3700, 0xAA4304, 0xAA4400, 0xAA4C04, 0xAA4D08, 0xAA4E00, 0xAA7C04, 0xAA7D00,
    0xAAB004, 0xAAB100, 0xAAB204, 0xAAB500, 0xAAB704, 0xAAB900, 0xAABE04, 0xAAC000, 0xAAC104, 0xAAC200,
    0xAAEB08, 0xAAEC04, 0xAAEE08, 0xAAF000, 0xAAF508, 0xAAF604, 0xAAF700, 0xABE308, 0xABE504, 0xABE608,
    0xABE804, 0xABE908, 0xABEB00, 0xABEC08, 0xABED04, 0xABEE00, 0xD7B00A, 0xD7C700, 0xD7CB0B, 0xD7FC00,
    0xFB1E04, 0xFB1F00, 0xFE0004, 0xFE1000, 0xFE2004, 0xFE3000, 0xFEFF03, 0xFF0000, 0xFF9E04, 0xFFA000,
    0xFFF003, 0xFFFC00, 0x101FD04, 0x101FE00, 0x102E004, 0x102E100, 0x1037604, 0x1037B00, 0x10A0104, 0x10A0400,
    0x10A0504, 0x10A0700, 0x10A0C04, 0x10A1000, 0x10A3804, 0x10A3B00, 0x10A3F04, 0x10A4000, 0x10AE504, 0x10AE700,
    0x10D2404, 0x10D2800, 0x10EAB04, 0x10EAD00, 0x10F4604, 0x10F5100, 0x1100008, 0x1100104, 0x1100208, 0x1100300,
    0x1103804, 0x1104700, 0x1107F04, 0x1108208, 0x1108300, 0x110B008, 0x110B304, 0x110B708, 0x110B904, 0x110BB00,
    0x110BD07, 0x110BE00, 0x110CD07, 0x110CE00, 0x1110004, 0x1110300, 0x1112704, 0x1112C08, 0x1112D04, 0x1113500,
    0x1114508, 0x1114700, 0x1117304, 0x1117400, 0x1118004, 0x1118208, 0x1118300, 0x111B308, 0x111B604, 0x111BF08,
    0x111C100, 0x111C207, 0x111C400, 0x111C904, 0x111CD00, 0x111CE08, 0x111CF04, 0x111D000, 0x1122C08, 0x1122F04,
    0x1123208, 0x1123404, 0x1123508, 0x1123604, 0x1123800, 0x1123E04, 0x1123F00, 0x112DF04, 0x112E008, 0x112E304,
    0x112EB00, 0x1130004, 0x1130208, 0x1130400, 0x1133B04, 0x1133D00, 0x1133E04, 0x1133F08, 0x1134004, 0x1134108,
    0x1134500, 0x1134708, 0x1134900, 0x1134B08, 0x1134E00, 0x1135704, 0x1135800, 0x1136208, 0x1136400, 0x1136604,
    0x1136D00, 0x1137004, 0x1137500, 0x1143508, 0x1143804, 0x1144008, 0x1144204, 0x1144508, 0x1144604, 0x1144700,
    0x1145E04, 0x1145F00, 0x114B004, 0x114B108, 0x114B304, 0x114B908, 0x114BA04, 0x114BB08, 0x114BD04, 0x114BE08,
    0x114BF04, 0x114C108, 0x114C204, 0x114C400, 0x115AF04, 0x115B008, 0x115B204, 0x115B600, 0x115B808, 0x115BC04,
    0x115BE08, 0x115BF04, 0x115C100, 0x115DC04, 0x115DE00, 0x1163008, 0x1163304, 0x1163B08, 0x1163D04, 0x1163E08,
    0x1163F04, 0x1164100, 0x116AB04, 0x116AC08, 0x116AD04, 0x116AE08, 0x116B004, 0x116B608, 0x116B704, 0x116B800,
    0x1171D04, 0x1172008, 0x1172204, 0x1172608, 0x1172704, 0x1172C00, 0x1182C08, 0x1182F04, 0x1183808, 0x1183904,
    0x1183B00, 0x1193004, 0x1193108, 0x1193600, 0x1193708, 0x1193900, 0x1193B04, 0x1193D08, 0x1193E04, 0x1193F07,
    0x1194008, 0x1194107, 0x1194208, 0x1194304, 0x1194400, 0x119D108, 0x119D404, 0x119D800, 0x119DA04, 0x119DC08,
    0x119E004, 0x119E100, 0x119E408, 0x119E500, 0x11A0104, 0x11A0B00, 0x11A3304, 0x11A3908, 0x11A3A07, 0x11A3B04,
    0x11A3F00, 0x11A4704, 0x11A4800, 0x11A5104, 0x11A5708, 0x11A5904, 0x11A5C00, 0x11A8407, 0x11A8A04, 0x11A9708,
    0x11A9804, 0x11A9A00, 0x11C2F08, 0x11C3004, 0x11C3700, 0x11C3804, 0x11C3E08, 0x11C3F04, 0x11C4000, 0x11C9204,
    0x11CA800, 0x11CA908, 0x11CAA04, 0x11CB108, 0x11CB204, 0x11CB408, 0x11CB504, 0x11CB700, 0x11D3104, 0x11D3700,
    0x11D3A04, 0x11D3B00, 0x11D3C04, 0x11D3E00, 0x11D3F04, 0x11D4607, 0x11D4704, 0x11D4800, 0x11D8A08, 0x11D8F00,
    0x11D9004, 0x11D9200, 0x11D9308, 0x11D9504, 0x11D9608, 0x11D9704, 0x11D9800, 0x11EF304, 0x11EF508, 0x11EF700,
    0x1343003, 0x1343900, 0x16AF004, 0x16AF500, 0x16B3004, 0x16B3700, 0x16F4F04, 0x16F5000, 0x16F5108, 0x16F8800,
    0x16F8F04, 0x16F9300, 0x16FE404, 0x16FE500, 0x16FF008, 0x16FF200, 0x1BC9D04, 0x1BC9F00, 0x1BCA003, 0x1BCA400,
    0x1D16504, 0x1D16608, 0x1D16704, 0x1D16A00, 0x1D16D08, 0x1D16E04, 0x1D17303, 0x1D17B04, 0x1D18300, 0x1D18504,
    0x1D18C00, 0x1D1AA04, 0x1D1AE00, 0x1D24204, 0x1D24500, 0x1DA0004, 0x1DA3700, 0x1DA3B04, 0x1DA6D00, 0x1DA7504,
    0x1DA7600, 0x1DA8404, 0x1DA8500, 0x1DA9B04, 0x1DAA000, 0x1DAA104, 0x1DAB000, 0x1E00004, 0x1E00700, 0x1E00804,
    0x1E01900, 0x1E01B04, 0x1E02200, 0x1E02304, 0x1E02500, 0x1E02604, 0x1E02B00, 0x1E13004, 0x1E13700, 0x1E2EC04,
    0x1E2F000, 0x1E8D004, 0x1E8D700, 0x1E94404, 0x1E94B00, 0x1F1E606, 0x1F20000, 0x1F3FB04, 0x1F40000, 0xE000003,
    0xE002004, 0xE008003, 0xE010004, 0xE01F003, 0xE100000,
];

static WB_TRANS: [u32; 1737] = [
    0x0, 0xA02, 0xB03, 0xD01, 0xE00, 0x2012, 0x2100, 0x220C, 0x2300, 0x270B,
    0x2800, 0x2C0F, 0x2D00, 0x2E0D, 0x2F00, 0x3010, 0x3A0E, 0x3B0F, 0x3C00, 0x410A,
    0x5B00, 0x5F11, 0x6000, 0x610A, 0x7B00, 0x8503, 0x8600, 0xAA0A, 0xAB00, 0xAD07,
    0xAE00, 0xB50A, 0xB600, 0xB70E, 0xB800, 0xBA0A, 0xBB00, 0xC00A, 0xD700, 0xD80A,
    0xF700, 0xF80A, 0x2D800, 0x2DE0A, 0x30004, 0x3700A, 0x37500, 0x3760A, 0x37800, 0x37A0A,
    0x37E0F, 0x37F0A, 0x38000, 0x3860A, 0x3870E, 0x3880A, 0x38B00, 0x38C0A, 0x38D00, 0x38E0A,
    0x3A200, 0x3A30A, 0x3F600, 0x3F70A, 0x48200, 0x48304, 0x48A0A, 0x53000, 0x5310A, 0x55700,
    0x5590A, 0x55D00, 0x55E0A, 0x55F0E, 0x5600A, 0x5890F, 0x58A0A, 0x58B00, 0x59104, 0x5BE00,
    0x5BF04, 0x5C000, 0x5C104, 0x5C300, 0x5C404, 0x5C600, 0x5C704, 0x5C800, 0x5D009, 0x5EB00,
    0x5EF09, 0x5F30A, 0x5F40E, 0x5F500, 0x60007, 0x60600, 0x60C0F, 0x60E00, 0x61004, 0x61B00,
    0x61C07, 0x61D00, 0x6200A, 0x64B04, 0x66010, 0x66A00, 0x66B10, 0x66C0F, 0x66D00, 0x66E0A,
    0x67004, 0x6710A, 0x6D400, 0x6D50A, 0x6D604, 0x6DD07, 0x6DE00, 0x6DF04, 0x6E50A, 0x6E704,
    0x6E900, 0x6EA04, 0x6EE0A, 0x6F010, 0x6FA0A, 0x6FD00, 0x6FF0A, 0x70000, 0x70F07, 0x7100A,
    0x71104, 0x7120A, 0x73004, 0x74B00, 0x74D0A, 0x7A604, 0x7B10A, 0x7B200, 0x7C010, 0x7CA0A,
    0x7EB04, 0x7F40A, 0x7F600, 0x7F80F, 0x7F900, 0x7FA0A, 0x7FB00, 0x7FD04, 0x7FE00, 0x8000A,
    0x81604, 0x81A0A, 0x81B04, 0x8240A, 0x82504, 0x8280A, 0x82904, 0x82E00, 0x8400A, 0x85904,
    0x85C00, 0x8600A, 0x86B00, 0x8A00A, 0x8B500, 0x8B60A, 0x8C800, 0x8D304, 0x8E207, 0x8E304,
    0x9040A, 0x93A04, 0x93D0A, 0x93E04, 0x9500A, 0x95104, 0x9580A, 0x96204, 0x96400, 0x96610,
    0x97000, 0x9710A, 0x98104, 0x98400, 0x9850A, 0x98D00, 0x98F0A, 0x99100, 0x9930A, 0x9A900,
    0x9AA0A, 0x9B100, 0x9B20A, 0x9B300, 0x9B60A, 0x9BA00, 0x9BC04, 0x9BD0A, 0x9BE04, 0x9C500,
    0x9C704, 0x9C900, 0x9CB04, 0x9CE0A, 0x9CF00, 0x9D704, 0x9D800, 0x9DC0A, 0x9DE00, 0x9DF0A,
    0x9E204, 0x9E400, 0x9E610, 0x9F00A, 0x9F200, 0x9FC0A, 0x9FD00, 0x9FE04, 0x9FF00, 0xA0104,
    0xA0400, 0xA050A, 0xA0B00, 0xA0F0A, 0xA1100, 0xA130A, 0xA2900, 0xA2A0A, 0xA3100, 0xA320A,
    0xA3400, 0xA350A, 0xA3700, 0xA380A, 0xA3A00, 0xA3C04, 0xA3D00, 0xA3E04, 0xA4300, 0xA4704,
    0xA4900, 0xA4B04, 0xA4E00, 0xA5104, 0xA5200, 0xA590A, 0xA5D00, 0xA5E0A, 0xA5F00, 0xA6610,
    0xA7004, 0xA720A, 0xA7504, 0xA7600, 0xA8104, 0xA8400, 0xA850A, 0xA8E00, 0xA8F0A, 0xA9200,
    0xA930A, 0xAA900, 0xAAA0A, 0xAB100, 0xAB20A, 0xAB400, 0xAB50A, 0xABA00, 0xABC04, 0xABD0A,
    0xABE04, 0xAC600, 0xAC704, 0xACA00, 0xACB04, 0xACE00, 0xAD00A, 0xAD100, 0xAE00A, 0xAE204,
    0xAE400, 0xAE610, 0xAF000, 0xAF90A, 0xAFA04, 0xB0000, 0xB0104, 0xB0400, 0xB050A, 0xB0D00,
    0xB0F0A, 0xB1100, 0xB130A, 0xB2900, 0xB2A0A, 0xB3100, 0xB320A, 0xB3400, 0xB350A, 0xB3A00,
    0xB3C04, 0xB3D0A, 0xB3E04, 0xB4500, 0xB4704, 0xB4900, 0xB4B04, 0xB4E00, 0xB5504, 0xB5800,
    0xB5C0A, 0xB5E00, 0xB5F0A, 0xB6204, 0xB6400, 0xB6610, 0xB7000, 0xB710A, 0xB7200, 0xB8204,
    0xB830A, 0xB8400, 0xB850A, 0xB8B00, 0xB8E0A, 0xB9100, 0xB920A, 0xB9600, 0xB990A, 0xB9B00,
    0xB9C0A, 0xB9D00, 0xB9E0A, 0xBA000, 0xBA30A, 0xBA500, 0xBA80A, 0xBAB00, 0xBAE0A, 0xBBA00,
    0xBBE04, 0xBC300, 0xBC604, 0xBC900, 0xBCA04, 0xBCE00, 0xBD00A, 0xBD100, 0xBD704, 0xBD800,
    0xBE610, 0xBF000, 0xC0004, 0xC050A, 0xC0D00, 0xC0E0A, 0xC1100, 0xC120A, 0xC2900, 0xC2A0A,
    0xC3A00, 0xC3D0A, 0xC3E04, 0xC4500, 0xC4604, 0xC4900, 0xC4A04, 0xC4E00, 0xC5504, 0xC5700,
    0xC580A, 0xC5B00, 0xC600A, 0xC6204, 0xC6400, 0xC6610, 0xC7000, 0xC800A, 0xC8104, 0xC8400,
    0xC850A, 0xC8D00, 0xC8E0A, 0xC9100, 0xC920A, 0xCA900, 0xCAA0A, 0xCB400, 0xCB50A, 0xCBA00,
    0xCBC04, 0xCBD0A, 0xCBE04, 0xCC500, 0xCC604, 0xCC900, 0xCCA04, 0xCCE00, 0xCD504, 0xCD700,
    0xCDE0A, 0xCDF00, 0xCE00A, 0xCE204, 0xCE400, 0xCE610, 0xCF000, 0xCF10A, 0xCF300, 0xD0004,
    0xD040A, 0xD0D00, 0xD0E0A, 0xD1100, 0xD120A, 0xD3B04, 0xD3D0A, 0xD3E04, 0xD4500, 0xD4604,
    0xD4900, 0xD4A04, 0xD4E0A, 0xD4F00, 0xD540A, 0xD5704, 0xD5800, 0xD5F0A, 0xD6204, 0xD6400,
    0xD6610, 0xD7000, 0xD7A0A, 0xD8000, 0xD8104, 0xD8400, 0xD850A, 0xD9700, 0xD9A0A, 0xDB200,
    0xDB30A, 0xDBC00, 0xDBD0A, 0xDBE00, 0xDC00A, 0xDC700, 0xDCA04, 0xDCB00, 0xDCF04, 0xDD500,
    0xDD604, 0xDD700, 0xDD804, 0xDE000, 0xDE610, 0xDF000, 0xDF204, 0xDF400, 0xE3104, 0xE3200,
    0xE3404, 0xE3B00, 0xE4704, 0xE4F00, 0xE5010, 0xE5A00, 0xEB104, 0xEB200, 0xEB404, 0xEBD00,
    0xEC804, 0xECE00, 0xED010, 0xEDA00, 0xF000A, 0xF0100, 0xF1804, 0xF1A00, 0xF2010, 0xF2A00,
    0xF3504, 0xF3600, 0xF3704, 0xF3800, 0xF3904, 0xF3A00, 0xF3E04, 0xF400A, 0xF4800, 0xF490A,
    0xF6D00, 0xF7104, 0xF8500, 0xF8604, 0xF880A, 0xF8D04, 0xF9800, 0xF9904, 0xFBD00, 0xFC604,
    0xFC700, 0x102B04, 0x103F00, 0x104010, 0x104A00, 0x105604, 0x105A00, 0x105E04, 0x106100, 0x106204,
    0x106500, 0x106704, 0x106E00, 0x107104, 0x107500, 0x108204, 0x108E00, 0x108F04, 0x109010, 0x109A04,
    0x109E00, 0x10A00A, 0x10C600, 0x10C70A, 0x10C800, 0x10CD0A, 0x10CE00, 0x10D00A, 0x10FB00, 0x10FC0A,
    0x124900, 0x124A0A, 0x124E00, 0x12500A, 0x125700, 0x12580A, 0x125900, 0x125A0A, 0x125E00, 0x12600A,
    0x128900, 0x128A0A, 0x128E00, 0x12900A, 0x12B100, 0x12B20A, 0x12B600, 0x12B80A, 0x12BF00, 0x12C00A,
    0x12C100, 0x12C20A, 0x12C600, 0x12C80A, 0x12D700, 0x12D80A, 0x131100, 0x13120A, 0x131600, 0x13180A,
    0x135B00, 0x135D04, 0x136000, 0x13800A, 0x139000, 0x13A00A, 0x13F600, 0x13F80A, 0x13FE00, 0x14010A,
    0x166D00, 0x166F0A, 0x168012, 0x16810A, 0x169B00, 0x16A00A, 0x16EB00, 0x16EE0A, 0x16F900, 0x17000A,
    0x170D00, 0x170E0A, 0x171204, 0x171500, 0x17200A, 0x173204, 0x173500, 0x17400A, 0x175204, 0x175400,
    0x17600A, 0x176D00, 0x176E0A, 0x177100, 0x177204, 0x177400, 0x17B404, 0x17D400, 0x17DD04, 0x17DE00,
    0x17E010, 0x17EA00, 0x180B04, 0x180E07, 0x180F00, 0x181010, 0x181A00, 0x18200A, 0x187900, 0x18800A,
    0x188504, 0x18870A, 0x18A904, 0x18AA0A, 0x18AB00, 0x18B00A, 0x18F600, 0x19000A, 0x191F00, 0x192004,
    0x192C00, 0x193004, 0x193C00, 0x194610, 0x195000, 0x19D010, 0x19DA00, 0x1A000A, 0x1A1704, 0x1A1C00,
    0x1A5504, 0x1A5F00, 0x1A6004, 0x1A7D00, 0x1A7F04, 0x1A8010, 0x1A8A00, 0x1A9010, 0x1A9A00, 0x1AB004,
    0x1AC100, 0x1B0004, 0x1B050A, 0x1B3404, 0x1B450A, 0x1B4C00, 0x1B5010, 0x1B5A00, 0x1B6B04, 0x1B7400,
    0x1B8004, 0x1B830A, 0x1BA104, 0x1BAE0A, 0x1BB010, 0x1BBA0A, 0x1BE604, 0x1BF400, 0x1C000A, 0x1C2404,
    0x1C3800, 0x1C4010, 0x1C4A00, 0x1C4D0A, 0x1C5010, 0x1C5A0A, 0x1C7E00, 0x1C800A, 0x1C8900, 0x1C900A,
    0x1CBB00, 0x1CBD0A, 0x1CC000, 0x1CD004, 0x1CD300, 0x1CD404, 0x1CE90A, 0x1CED04, 0x1CEE0A, 0x1CF404,
    0x1CF50A, 0x1CF704, 0x1CFA0A, 0x1CFB00, 0x1D000A, 0x1DC004, 0x1DFA00, 0x1DFB04, 0x1E000A, 0x1F1600,
    0x1F180A, 0x1F1E00, 0x1F200A, 0x1F4600, 0x1F480A, 0x1F4E00, 0x1F500A, 0x1F5800, 0x1F590A, 0x1F5A00,
    0x1F5B0A, 0x1F5C00, 0x1F5D0A, 0x1F5E00, 0x1F5F0A, 0x1F7E00, 0x1F800A, 0x1FB500, 0x1FB60A, 0x1FBD00,
    0x1FBE0A, 0x1FBF00, 0x1FC20A, 0x1FC500, 0x1FC60A, 0x1FCD00, 0x1FD00A, 0x1FD400, 0x1FD60A, 0x1FDC00,
    0x1FE00A, 0x1FED00, 0x1FF20A, 0x1FF500, 0x1FF60A, 0x1FFD00, 0x200012, 0x200700, 0x200812, 0x200B00,
    0x200C04, 0x200D05, 0x200E07, 0x201000, 0x20180D, 0x201A00, 0x20240D, 0x202500, 0x20270E, 0x202803,
    0x202A07, 0x202F11, 0x203000, 0x203F11, 0x204100, 0x20440F, 0x204500, 0x205411, 0x205500, 0x205F12,
    0x206007, 0x206500, 0x206607, 0x207000, 0x20710A, 0x207200, 0x207F0A, 0x208000, 0x20900A, 0x209D00,
    0x20D004, 0x20F100, 0x21020A, 0x210300, 0x21070A, 0x210800, 0x210A0A, 0x211400, 0x21150A, 0x211600,
    0x21190A, 0x211E00, 0x21240A, 0x212500, 0x21260A, 0x212700, 0x21280A, 0x212900, 0x212A0A, 0x212E00,
    0x212F0A, 0x213A00, 0x213C0A, 0x214000, 0x21450A, 0x214A00, 0x214E0A, 0x214F00, 0x21600A, 0x218900,
    0x24B60A, 0x24EA00, 0x2C000A, 0x2C2F00, 0x2C300A, 0x2C5F00, 0x2C600A, 0x2CE500, 0x2CEB0A, 0x2CEF04,
    0x2CF20A, 0x2CF400, 0x2D000A, 0x2D2600, 0x2D270A, 0x2D2800, 0x2D2D0A, 0x2D2E00, 0x2D300A, 0x2D6800,
    0x2D6F0A, 0x2D7000, 0x2D7F04, 0x2D800A, 0x2D9700, 0x2DA00A, 0x2DA700, 0x2DA80A, 0x2DAF00, 0x2DB00A,
    0x2DB700, 0x2DB80A, 0x2DBF00, 0x2DC00A, 0x2DC700, 0x2DC80A, 0x2DCF00, 0x2DD00A, 0x2DD700, 0x2DD80A,
    0x2DDF00, 0x2DE004, 0x2E0000, 0x2E2F0A, 0x2E3000, 0x300012, 0x300100, 0x30050A, 0x300600, 0x302A04,
    0x303000, 0x303108, 0x303600, 0x303B0A, 0x303D00, 0x309904, 0x309B08, 0x309D00, 0x30A008, 0x30FB00,
    0x30FC08, 0x310000, 0x31050A, 0x313000, 0x31310A, 0x318F00, 0x31A00A, 0x31C000, 0x31F008, 0x320000,
    0x32D008, 0x32FF00, 0x330008, 0x335800, 0xA0000A, 0xA48D00, 0xA4D00A, 0xA4FE00, 0xA5000A, 0xA60D00,
    0xA6100A, 0xA62010, 0xA62A0A, 0xA62C00, 0xA6400A, 0xA66F04, 0xA67300, 0xA67404, 0xA67E00, 0xA67F0A,
    0xA69E04, 0xA6A00A, 0xA6F004, 0xA6F200, 0xA7080A, 0xA7C000, 0xA7C20A, 0xA7CB00, 0xA7F50A, 0xA80204,
    0xA8030A, 0xA80604, 0xA8070A, 0xA80B04, 0xA80C0A, 0xA82304, 0xA82800, 0xA82C04, 0xA82D00, 0xA8400A,
    0xA87400, 0xA88004, 0xA8820A, 0xA8B404, 0xA8C600, 0xA8D010, 0xA8DA00, 0xA8E004, 0xA8F20A, 0xA8F800,
    0xA8FB0A, 0xA8FC00, 0xA8FD0A, 0xA8FF04, 0xA90010, 0xA90A0A, 0xA92604, 0xA92E00, 0xA9300A, 0xA94704,
    0xA95400, 0xA9600A, 0xA97D00, 0xA98004, 0xA9840A, 0xA9B304, 0xA9C100, 0xA9CF0A, 0xA9D010, 0xA9DA00,
    0xA9E504, 0xA9E600, 0xA9F010, 0xA9FA00, 0xAA000A, 0xAA2904, 0xAA3700, 0xAA400A, 0xAA4304, 0xAA440A,
    0xAA4C04, 0xAA4E00, 0xAA5010, 0xAA5A00, 0xAA7B04, 0xAA7E00, 0xAAB004, 0xAAB100, 0xAAB204, 0xAAB500,
    0xAAB704, 0xAAB900, 0xAABE04, 0xAAC000, 0xAAC104, 0xAAC200, 0xAAE00A, 0xAAEB04, 0xAAF000, 0xAAF20A,
    0xAAF504, 0xAAF700, 0xAB010A, 0xAB0700, 0xAB090A, 0xAB0F00, 0xAB110A, 0xAB1700, 0xAB200A, 0xAB2700,
    0xAB280A, 0xAB2F00, 0xAB300A, 0xAB6A00, 0xAB700A, 0xABE304, 0xABEB00, 0xABEC04, 0xABEE00, 0xABF010,
    0xABFA00, 0xAC000A, 0xD7A400, 0xD7B00A, 0xD7C700, 0xD7CB0A, 0xD7FC00, 0xFB000A, 0xFB0700, 0xFB130A,
    0xFB1800, 0xFB1D09, 0xFB1E04, 0xFB1F09, 0xFB2900, 0xFB2A09, 0xFB3700, 0xFB3809, 0xFB3D00, 0xFB3E09,
    0xFB3F00, 0xFB4009, 0xFB4200, 0xFB4309, 0xFB4500, 0xFB4609, 0xFB500A, 0xFBB200, 0xFBD30A, 0xFD3E00,
    0xFD500A, 0xFD9000, 0xFD920A, 0xFDC800, 0xFDF00A, 0xFDFC00, 0xFE0004, 0xFE100F, 0xFE1100, 0xFE130E,
    0xFE140F, 0xFE1500, 0xFE2004, 0xFE3000, 0xFE3311, 0xFE3500, 0xFE4D11, 0xFE500F, 0xFE5100, 0xFE520D,
    0xFE5300, 0xFE540F, 0xFE550E, 0xFE5600, 0xFE700A, 0xFE7500, 0xFE760A, 0xFEFD00, 0xFEFF07, 0xFF0000,
    0xFF070D, 0xFF0800, 0xFF0C0F, 0xFF0D00, 0xFF0E0D, 0xFF0F00, 0xFF1010, 0xFF1A0E, 0xFF1B0F, 0xFF1C00,
    0xFF210A, 0xFF3B00, 0xFF3F11, 0xFF4000, 0xFF410A, 0xFF5B00, 0xFF6608, 0xFF9E04, 0xFFA00A, 0xFFBF00,
    0xFFC20A, 0xFFC800, 0xFFCA0A, 0xFFD000, 0xFFD20A, 0xFFD800, 0xFFDA0A, 0xFFDD00, 0xFFF907, 0xFFFC00,
    0x100000A, 0x1000C00, 0x1000D0A, 0x1002700, 0x100280A, 0x1003B00, 0x1003C0A, 0x1003E00, 0x1003F0A, 0x1004E00,
    0x100500A, 0x1005E00, 0x100800A, 0x100FB00, 0x101400A, 0x1017500, 0x101FD04, 0x101FE00, 0x102800A, 0x1029D00,
    0x102A00A, 0x102D100, 0x102E004, 0x102E100, 0x103000A, 0x1032000, 0x1032D0A, 0x1034B00, 0x103500A, 0x1037604,
    0x1037B00, 0x103800A, 0x1039E00, 0x103A00A, 0x103C400, 0x103C80A, 0x103D000, 0x103D10A, 0x103D600, 0x104000A,
    0x1049E00, 0x104A010, 0x104AA00, 0x104B00A, 0x104D400, 0x104D80A, 0x104FC00, 0x105000A, 0x1052800, 0x105300A,
    0x1056400, 0x106000A, 0x1073700, 0x107400A, 0x1075600, 0x107600A, 0x1076800, 0x108000A, 0x1080600, 0x108080A,
    0x1080900, 0x1080A0A, 0x1083600, 0x108370A, 0x1083900, 0x1083C0A, 0x1083D00, 0x1083F0A, 0x1085600, 0x108600A,
    0x1087700, 0x108800A, 0x1089F00, 0x108E00A, 0x108F300, 0x108F40A, 0x108F600, 0x109000A, 0x1091600, 0x109200A,
    0x1093A00, 0x109800A, 0x109B800, 0x109BE0A, 0x109C000, 0x10A000A, 0x10A0104, 0x10A0400, 0x10A0504, 0x10A0700,
    0x10A0C04, 0x10A100A, 0x10A1400, 0x10A150A, 0x10A1800, 0x10A190A, 0x10A3600, 0x10A3804, 0x10A3B00, 0x10A3F04,
    0x10A4000, 0x10A600A, 0x10A7D00, 0x10A800A, 0x10A9D00, 0x10AC00A, 0x10AC800, 0x10AC90A, 0x10AE504, 0x10AE700,
    0x10B000A, 0x10B3600, 0x10B400A, 0x10B5600, 0x10B600A, 0x10B7300, 0x10B800A, 0x10B9200, 0x10C000A, 0x10C4900,
    0x10C800A, 0x10CB300, 0x10CC00A, 0x10CF300, 0x10D000A, 0x10D2404, 0x10D2800, 0x10D3010, 0x10D3A00, 0x10E800A,
    0x10EAA00, 0x10EAB04, 0x10EAD00, 0x10EB00A, 0x10EB200, 0x10F000A, 0x10F1D00, 0x10F270A, 0x10F2800, 0x10F300A,
    0x10F4604, 0x10F5100, 0x10FB00A, 0x10FC500, 0x10FE00A, 0x10FF700, 0x1100004, 0x110030A, 0x1103804, 0x1104700,
    0x1106610, 0x1107000, 0x1107F04, 0x110830A, 0x110B004, 0x110BB00, 0x110BD07, 0x110BE00, 0x110CD07, 0x110CE00,
    0x110D00A, 0x110E900, 0x110F010, 0x110FA00, 0x1110004, 0x111030A, 0x1112704, 0x1113500, 0x1113610, 0x1114000,
    0x111440A, 0x1114504, 0x111470A, 0x1114800, 0x111500A, 0x1117304, 0x1117400, 0x111760A, 0x1117700, 0x1118004,
    0x111830A, 0x111B304, 0x111C10A, 0x111C500, 0x111C904, 0x111CD00, 0x111CE04, 0x111D010, 0x111DA0A, 0x111DB00,
    0x111DC0A, 0x111DD00, 0x112000A, 0x1121200, 0x112130A, 0x1122C04, 0x1123800, 0x1123E04, 0x1123F00, 0x112800A,
    0x1128700, 0x112880A, 0x1128900, 0x1128A0A, 0x1128E00, 0x1128F0A, 0x1129E00, 0x1129F0A, 0x112A900, 0x112B00A,
    0x112DF04, 0x112EB00, 0x112F010, 0x112FA00, 0x1130004, 0x1130400, 0x113050A, 0x1130D00, 0x1130F0A, 0x1131100,
    0x113130A, 0x1132900, 0x1132A0A, 0x1133100, 0x113320A, 0x1133400, 0x113350A, 0x1133A00, 0x1133B04, 0x1133D0A,
    0x1133E04, 0x1134500, 0x1134704, 0x1134900, 0x1134B04, 0x1134E00, 0x113500A, 0x1135100, 0x1135704, 0x1135800,
    0x1135D0A, 0x1136204, 0x1136400, 0x1136604, 0x1136D00, 0x1137004, 0x1137500, 0x114000A, 0x1143504, 0x114470A,
    0x1144B00, 0x1145010, 0x1145A00, 0x1145E04, 0x1145F0A, 0x1146200, 0x114800A, 0x114B004, 0x114C40A, 0x114C600,
    0x114C70A, 0x114C800, 0x114D010, 0x114DA00, 0x115800A, 0x115AF04, 0x115B600, 0x115B804, 0x115C100, 0x115D80A,
    0x115DC04, 0x115DE00, 0x116000A, 0x1163004, 0x1164100, 0x116440A, 0x1164500, 0x1165010, 0x1165A00, 0x116800A,
    0x116AB04, 0x116B80A, 0x116B900, 0x116C010, 0x116CA00, 0x1171D04, 0x1172C00, 0x1173010, 0x1173A00, 0x118000A,
    0x1182C04, 0x1183B00, 0x118A00A, 0x118E010, 0x118EA00, 0x118FF0A, 0x1190700, 0x119090A, 0x1190A00, 0x1190C0A,
    0x1191400, 0x119150A, 0x1191700, 0x119180A, 0x1193004, 0x1193600, 0x1193704, 0x1193900, 0x1193B04, 0x1193F0A,
    0x1194004, 0x119410A, 0x1194204, 0x1194400, 0x1195010, 0x1195A00, 0x119A00A, 0x119A800, 0x119AA0A, 0x119D104,
    0x119D800, 0x119DA04, 0x119E10A, 0x119E200, 0x119E30A, 0x119E404, 0x119E500, 0x11A000A, 0x11A0104, 0x11A0B0A,
    0x11A3304, 0x11A3A0A, 0x11A3B04, 0x11A3F00, 0x11A4704, 0x11A4800, 0x11A500A, 0x11A5104, 0x11A5C0A, 0x11A8A04,
    0x11A9A00, 0x11A9D0A, 0x11A9E00, 0x11AC00A, 0x11AF900, 0x11C000A, 0x11C0900, 0x11C0A0A, 0x11C2F04, 0x11C3700,
    0x11C3804, 0x11C400A, 0x11C4100, 0x11C5010, 0x11C5A00, 0x11C720A, 0x11C9000, 0x11C9204, 0x11CA800, 0x11CA904,
    0x11CB700, 0x11D000A, 0x11D0700, 0x11D080A, 0x11D0A00, 0x11D0B0A, 0x11D3104, 0x11D3700, 0x11D3A04, 0x11D3B00,
    0x11D3C04, 0x11D3E00, 0x11D3F04, 0x11D460A, 0x11D4704, 0x11D4800, 0x11D5010, 0x11D5A00, 0x11D600A, 0x11D6600,
    0x11D670A, 0x11D6900, 0x11D6A0A, 0x11D8A04, 0x11D8F00, 0x11D9004, 0x11D9200, 0x11D9304, 0x11D980A, 0x11D9900,
    0x11DA010, 0x11DAA00, 0x11EE00A, 0x11EF304, 0x11EF700, 0x11FB00A, 0x11FB100, 0x120000A, 0x1239A00, 0x124000A,
    0x1246F00, 0x124800A, 0x1254400, 0x130000A, 0x1342F00, 0x1343007, 0x1343900, 0x144000A, 0x1464700, 0x168000A,
    0x16A3900, 0x16A400A, 0x16A5F00, 0x16A6010, 0x16A6A00, 0x16AD00A, 0x16AEE00, 0x16AF004, 0x16AF500, 0x16B000A,
    0x16B3004, 0x16B3700, 0x16B400A, 0x16B4400, 0x16B5010, 0x16B5A00, 0x16B630A, 0x16B7800, 0x16B7D0A, 0x16B9000,
    0x16E400A, 0x16E8000, 0x16F000A, 0x16F4B00, 0x16F4F04, 0x16F500A, 0x16F5104, 0x16F8800, 0x16F8F04, 0x16F930A,
    0x16FA000, 0x16FE00A, 0x16FE200, 0x16FE30A, 0x16FE404, 0x16FE500, 0x16FF004, 0x16FF200, 0x1B00008, 0x1B00100,
    0x1B16408, 0x1B16800, 0x1BC000A, 0x1BC6B00, 0x1BC700A, 0x1BC7D00, 0x1BC800A, 0x1BC8900, 0x1BC900A, 0x1BC9A00,
    0x1BC9D04, 0x1BC9F00, 0x1BCA007, 0x1BCA400, 0x1D16504, 0x1D16A00, 0x1D16D04, 0x1D17307, 0x1D17B04, 0x1D18300,
    0x1D18504, 0x1D18C00, 0x1D1AA04, 0x1D1AE00, 0x1D24204, 0x1D24500, 0x1D4000A, 0x1D45500, 0x1D4560A, 0x1D49D00,
    0x1D49E0A, 0x1D4A000, 0x1D4A20A, 0x1D4A300, 0x1D4A50A, 0x1D4A700, 0x1D4A90A, 0x1D4AD00, 0x1D4AE0A, 0x1D4BA00,
    0x1D4BB0A, 0x1D4BC00, 0x1D4BD0A, 0x1D4C400, 0x1D4C50A, 0x1D50600, 0x1D5070A, 0x1D50B00, 0x1D50D0A, 0x1D51500,
    0x1D5160A, 0x1D51D00, 0x1D51E0A, 0x1D53A00, 0x1D53B0A, 0x1D53F00, 0x1D5400A, 0x1D54500, 0x1D5460A, 0x1D54700,
    0x1D54A0A, 0x1D55100, 0x1D5520A, 0x1D6A600, 0x1D6A80A, 0x1D6C100, 0x1D6C20A, 0x1D6DB00, 0x1D6DC0A, 0x1D6FB00,
    0x1D6FC0A, 0x1D71500, 0x1D7160A, 0x1D73500, 0x1D7360A, 0x1D74F00, 0x1D7500A, 0x1D76F00, 0x1D7700A, 0x1D78900,
    0x1D78A0A, 0x1D7A900, 0x1D7AA0A, 0x1D7C300, 0x1D7C40A, 0x1D7CC00, 0x1D7CE10, 0x1D80000, 0x1DA0004, 0x1DA3700,
    0x1DA3B04, 0x1DA6D00, 0x1DA7504, 0x1DA7600, 0x1DA8404, 0x1DA8500, 0x1DA9B04, 0x1DAA000, 0x1DAA104, 0x1DAB000,
    0x1E00004, 0x1E00700, 0x1E00804, 0x1E01900, 0x1E01B04, 0x1E02200, 0x1E02304, 0x1E02500, 0x1E02604, 0x1E02B00,
    0x1E1000A, 0x1E12D00, 0x1E13004, 0x1E1370A, 0x1E13E00, 0x1E14010, 0x1E14A00, 0x1E14E0A, 0x1E14F00, 0x1E2C00A,
    0x1E2EC04, 0x1E2F010, 0x1E2FA00, 0x1E8000A, 0x1E8C500, 0x1E8D004, 0x1E8D700, 0x1E9000A, 0x1E94404, 0x1E94B0A,
    0x1E94C00, 0x1E95010, 0x1E95A00, 0x1EE000A, 0x1EE0400, 0x1EE050A, 0x1EE2000, 0x1EE210A, 0x1EE2300, 0x1EE240A,
    0x1EE2500, 0x1EE270A, 0x1EE2800, 0x1EE290A, 0x1EE3300, 0x1EE340A, 0x1EE3800, 0x1EE390A, 0x1EE3A00, 0x1EE3B0A,
    0x1EE3C00, 0x1EE420A, 0x1EE4300, 0x1EE470A, 0x1EE4800, 0x1EE490A, 0x1EE4A00, 0x1EE4B0A, 0x1EE4C00, 0x1EE4D0A,
    0x1EE5000, 0x1EE510A, 0x1EE5300, 0x1EE540A, 0x1EE5500, 0x1EE570A, 0x1EE5800, 0x1EE590A, 0x1EE5A00, 0x1EE5B0A,
    0x1EE5C00, 0x1EE5D0A, 0x1EE5E00, 0x1EE5F0A, 0x1EE6000, 0x1EE610A, 0x1EE6300, 0x1EE640A, 0x1EE6500, 0x1EE670A,
    0x1EE6B00, 0x1EE6C0A, 0x1EE7300, 0x1EE740A, 0x1EE7800, 0x1EE790A, 0x1EE7D00, 0x1EE7E0A, 0x1EE7F00, 0x1EE800A,
    0x1EE8A00, 0x1EE8B0A, 0x1EE9C00, 0x1EEA10A, 0x1EEA400, 0x1EEA50A, 0x1EEAA00, 0x1EEAB0A, 0x1EEBC00, 0x1F1300A,
    0x1F14A00, 0x1F1500A, 0x1F16A00, 0x1F1700A, 0x1F18A00, 0x1F1E606, 0x1F20000, 0x1F3FB04, 0x1F40000, 0x1FBF010,
    0x1FBFA00, 0xE000107, 0xE000200, 0xE002004, 0xE008000, 0xE010004, 0xE01F000,
];

static SB_TRANS: [u32; 3146] = [
    0x0, 0x906, 0xA02, 0xB06, 0xD01, 0xE00, 0x2006, 0x210D, 0x220E, 0x2300,
    0x270E, 0x2A00, 0x2C0C, 0x2E0B, 0x2F00, 0x300A, 0x3A0C, 0x3B00, 0x3F0D, 0x4000,
    0x4108, 0x5B0E, 0x5C00, 0x5D0E, 0x5E00, 0x6107, 0x7B0E, 0x7C00, 0x7D0E, 0x7E00,
    0x8504, 0x8600, 0xA006, 0xA100, 0xAA07, 0xAB0E, 0xAC00, 0xAD05, 0xAE00, 0xB507,
    0xB600, 0xBA07, 0xBB0E, 0xBC00, 0xC008, 0xD700, 0xD808, 0xDF07, 0xF700, 0xF807,
    0x10008, 0x10107, 0x10208, 0x10307, 0x10408, 0x10507, 0x10608, 0x10707, 0x10808, 0x10907,
    0x10A08, 0x10B07, 0x10C08, 0x10D07, 0x10E08, 0x10F07, 0x11008, 0x11107, 0x11208, 0x11307,
    0x11408, 0x11507, 0x11608, 0x11707, 0x11808, 0x11907, 0x11A08, 0x11B07, 0x11C08, 0x11D07,
    0x11E08, 0x11F07, 0x12008, 0x12107, 0x12208, 0x12307, 0x12408, 0x12507, 0x12608, 0x12707,
    0x12808, 0x12907, 0x12A08, 0x12B07, 0x12C08, 0x12D07, 0x12E08, 0x12F07, 0x13008, 0x13107,
    0x13208, 0x13307, 0x13408, 0x13507, 0x13608, 0x13707, 0x13908, 0x13A07, 0x13B08, 0x13C07,
    0x13D08, 0x13E07, 0x13F08, 0x14007, 0x14108, 0x14207, 0x14308, 0x14407, 0x14508, 0x14607,
    0x14708, 0x14807, 0x14A08, 0x14B07, 0x14C08, 0x14D07, 0x14E08, 0x14F07, 0x15008, 0x15107,
    0x15208, 0x15307, 0x15408, 0x15507, 0x15608, 0x15707, 0x15808, 0x15907, 0x15A08, 0x15B07,
    0x15C08, 0x15D07, 0x15E08, 0x15F07, 0x16008, 0x16107, 0x16208, 0x16307, 0x16408, 0x16507,
    0x16608, 0x16707, 0x16808, 0x16907, 0x16A08, 0x16B07, 0x16C08, 0x16D07, 0x16E08, 0x16F07,
    0x17008, 0x17107, 0x17208, 0x17307, 0x17408, 0x17507, 0x17608, 0x17707, 0x17808, 0x17A07,
    0x17B08, 0x17C07, 0x17D08, 0x17E07, 0x18108, 0x18307, 0x18408, 0x18507, 0x18608, 0x18807,
    0x18908, 0x18C07, 0x18E08, 0x19207, 0x19308, 0x19507, 0x19608, 0x19907, 0x19C08, 0x19E07,
    0x19F08, 0x1A107, 0x1A208, 0x1A307, 0x1A408, 0x1A507, 0x1A608, 0x1A807, 0x1A908, 0x1AA07,
    0x1AC08, 0x1AD07, 0x1AE08, 0x1B007, 0x1B108, 0x1B407, 0x1B508, 0x1B607, 0x1B708, 0x1B907,
    0x1BB09, 0x1BC08, 0x1BD07, 0x1C009, 0x1C408, 0x1C607, 0x1C708, 0x1C907, 0x1CA08, 0x1CC07,
    0x1CD08, 0x1CE07, 0x1CF08, 0x1D007, 0x1D108, 0x1D207, 0x1D308, 0x1D407, 0x1D508, 0x1D607,
    0x1D708, 0x1D807, 0x1D908, 0x1DA07, 0x1DB08, 0x1DC07, 0x1DE08, 0x1DF07, 0x1E008, 0x1E107,
    0x1E208, 0x1E307, 0x1E408, 0x1E507, 0x1E608, 0x1E707, 0x1E808, 0x1E907, 0x1EA08, 0x1EB07,
    0x1EC08, 0x1ED07, 0x1EE08, 0x1EF07, 0x1F108, 0x1F307, 0x1F408, 0x1F507, 0x1F608, 0x1F907,
    0x1FA08, 0x1FB07, 0x1FC08, 0x1FD07, 0x1FE08, 0x1FF07, 0x20008, 0x20107, 0x20208, 0x20307,
    0x20408, 0x20507, 0x20608, 0x20707, 0x20808, 0x20907, 0x20A08, 0x20B07, 0x20C08, 0x20D07,
    0x20E08, 0x20F07, 0x21008, 0x21107, 0x21208, 0x21307, 0x21408, 0x21507, 0x21608, 0x21707,
    0x21808, 0x21907, 0x21A08, 0x21B07, 0x21C08, 0x21D07, 0x21E08, 0x21F07, 0x22008, 0x22107,
    0x22208, 0x22307, 0x22408, 0x22507, 0x22608, 0x22707, 0x22808, 0x22907, 0x22A08, 0x22B07,
    0x22C08, 0x22D07, 0x22E08, 0x22F07, 0x23008, 0x23107, 0x23208, 0x23307, 0x23A08, 0x23C07,
    0x23D08, 0x23F07, 0x24108, 0x24207, 0x24308, 0x24707, 0x24808, 0x24907, 0x24A08, 0x24B07,
    0x24C08, 0x24D07, 0x24E08, 0x24F07, 0x29409, 0x29507, 0x2B909, 0x2C007, 0x2C200, 0x2C609,
    0x2D200, 0x2E007, 0x2E500, 0x2EC09, 0x2ED00, 0x2EE09, 0x2EF00, 0x30003, 0x37008, 0x37107,
    0x37208, 0x37307, 0x37409, 0x37500, 0x37608, 0x37707, 0x37800, 0x37A07, 0x37E00, 0x37F08,
    0x38000, 0x38608, 0x38700, 0x38808, 0x38B00, 0x38C08, 0x38D00, 0x38E08, 0x39007, 0x39108,
    0x3A200, 0x3A308, 0x3AC07, 0x3CF08, 0x3D007, 0x3D208, 0x3D507, 0x3D808, 0x3D907, 0x3DA08,
    0x3DB07, 0x3DC08, 0x3DD07, 0x3DE08, 0x3DF07, 0x3E008, 0x3E107, 0x3E208, 0x3E307, 0x3E408,
    0x3E507, 0x3E608, 0x3E707, 0x3E808, 0x3E907, 0x3EA08, 0x3EB07, 0x3EC08, 0x3ED07, 0x3EE08,
    0x3EF07, 0x3F408, 0x3F507, 0x3F600, 0x3F708, 0x3F807, 0x3F908, 0x3FB07, 0x3FD08, 0x43007,
    0x46008, 0x46107, 0x46208, 0x46307, 0x46408, 0x46507, 0x46608, 0x46707, 0x46808, 0x46907,
    0x46A08, 0x46B07, 0x46C08, 0x46D07, 0x46E08, 0x46F07, 0x47008, 0x47107, 0x47208, 0x47307,
    0x47408, 0x47507, 0x47608, 0x47707, 0x47808, 0x47907, 0x47A08, 0x47B07, 0x47C08, 0x47D07,
    0x47E08, 0x47F07, 0x48008, 0x48107, 0x48200, 0x48303, 0x48A08, 0x48B07, 0x48C08, 0x48D07,
    0x48E08, 0x48F07, 0x49008, 0x49107, 0x49208, 0x49307, 0x49408, 0x49507, 0x49608, 0x49707,
    0x49808, 0x49907, 0x49A08, 0x49B07, 0x49C08, 0x49D07, 0x49E08, 0x49F07, 0x4A008, 0x4A107,
    0x4A208, 0x4A307, 0x4A408, 0x4A507, 0x4A608, 0x4A707, 0x4A808, 0x4A907, 0x4AA08, 0x4AB07,
    0x4AC08, 0x4AD07, 0x4AE08, 0x4AF07, 0x4B008, 0x4B107, 0x4B208, 0x4B307, 0x4B408, 0x4B507,
    0x4B608, 0x4B707, 0x4B808, 0x4B907, 0x4BA08, 0x4BB07, 0x4BC08, 0x4BD07, 0x4BE08, 0x4BF07,
    0x4C008, 0x4C207, 0x4C308, 0x4C407, 0x4C508, 0x4C607, 0x4C708, 0x4C807, 0x4C908, 0x4CA07,
    0x4CB08, 0x4CC07, 0x4CD08, 0x4CE07, 0x4D008, 0x4D107, 0x4D208, 0x4D307, 0x4D408, 0x4D507,
    0x4D608, 0x4D707, 0x4D808, 0x4D907, 0x4DA08, 0x4DB07, 0x4DC08, 0x4DD07, 0x4DE08, 0x4DF07,
    0x4E008, 0x4E107, 0x4E208, 0x4E307, 0x4E408, 0x4E507, 0x4E608, 0x4E707, 0x4E808, 0x4E907,
    0x4EA08, 0x4EB07, 0x4EC08, 0x4ED07, 0x4EE08, 0x4EF07, 0x4F008, 0x4F107, 0x4F208, 0x4F307,
    0x4F408, 0x4F507, 0x4F608, 0x4F707, 0x4F808, 0x4F907, 0x4FA08, 0x4FB07, 0x4FC08, 0x4FD07,
    0x4FE08, 0x4FF07, 0x50008, 0x50107, 0x50208, 0x50307, 0x50408, 0x50507, 0x50608, 0x50707,
    0x50808, 0x50907, 0x50A08, 0x50B07, 0x50C08, 0x50D07, 0x50E08, 0x50F07, 0x51008, 0x51107,
    0x51208, 0x51307, 0x51408, 0x51507, 0x51608, 0x51707, 0x51808, 0x51907, 0x51A08, 0x51B07,
    0x51C08, 0x51D07, 0x51E08, 0x51F07, 0x52008, 0x52107, 0x52208, 0x52307, 0x52408, 0x52507,
    0x52608, 0x52707, 0x52808, 0x52907, 0x52A08, 0x52B07, 0x52C08, 0x52D07, 0x52E08, 0x52F07,
    0x53000, 0x53108, 0x55700, 0x55909, 0x55A00, 0x55D0C, 0x55E00, 0x56007, 0x5890D, 0x58A00,
    0x59103, 0x5BE00, 0x5BF03, 0x5C000, 0x5C103, 0x5C300, 0x5C403, 0x5C600, 0x5C703, 0x5C800,
    0x5D009, 0x5EB00, 0x5EF09, 0x5F400, 0x60005, 0x60600, 0x60C0C, 0x60E00, 0x61003, 0x61B00,
    0x61C05, 0x61D00, 0x61E0D, 0x62009, 0x64B03, 0x6600A, 0x66A00, 0x66B0A, 0x66D00, 0x66E09,
    0x67003, 0x67109, 0x6D40D, 0x6D509, 0x6D603, 0x6DD05, 0x6DE00, 0x6DF03, 0x6E509, 0x6E703,
    0x6E900, 0x6EA03, 0x6EE09, 0x6F00A, 0x6FA09, 0x6FD00, 0x6FF09, 0x7000D, 0x70300, 0x70F05,
    0x71009, 0x71103, 0x71209, 0x73003, 0x74B00, 0x74D09, 0x7A603, 0x7B109, 0x7B200, 0x7C00A,
    0x7CA09, 0x7EB03, 0x7F409, 0x7F600, 0x7F80C, 0x7F90D, 0x7FA09, 0x7FB00, 0x7FD03, 0x7FE00,
    0x80009, 0x81603, 0x81A09, 0x81B03, 0x82409, 0x82503, 0x82809, 0x82903, 0x82E00, 0x8370D,
    0x83800, 0x8390D, 0x83A00, 0x83D0D, 0x83F00, 0x84009, 0x85903, 0x85C00, 0x86009, 0x86B00,
    0x8A009, 0x8B500, 0x8B609, 0x8C800, 0x8D303, 0x8E205, 0x8E303, 0x90409, 0x93A03, 0x93D09,
    0x93E03, 0x95009, 0x95103, 0x95809, 0x96203, 0x9640D, 0x9660A, 0x97000, 0x97109, 0x98103,
    0x98400, 0x98509, 0x98D00, 0x98F09, 0x99100, 0x99309, 0x9A900, 0x9AA09, 0x9B100, 0x9B209,
    0x9B300, 0x9B609, 0x9BA00, 0x9BC03, 0x9BD09, 0x9BE03, 0x9C500, 0x9C703, 0x9C900, 0x9CB03,
    0x9CE09, 0x9CF00, 0x9D703, 0x9D800, 0x9DC09, 0x9DE00, 0x9DF09, 0x9E203, 0x9E400, 0x9E60A,
    0x9F009, 0x9F200, 0x9FC09, 0x9FD00, 0x9FE03, 0x9FF00, 0xA0103, 0xA0400, 0xA0509, 0xA0B00,
    0xA0F09, 0xA1100, 0xA1309, 0xA2900, 0xA2A09, 0xA3100, 0xA3209, 0xA3400, 0xA3509, 0xA3700,
    0xA3809, 0xA3A00, 0xA3C03, 0xA3D00, 0xA3E03, 0xA4300, 0xA4703, 0xA4900, 0xA4B03, 0xA4E00,
    0xA5103, 0xA5200, 0xA5909, 0xA5D00, 0xA5E09, 0xA5F00, 0xA660A, 0xA7003, 0xA7209, 0xA7503,
    0xA7600, 0xA8103, 0xA8400, 0xA8509, 0xA8E00, 0xA8F09, 0xA9200, 0xA9309, 0xAA900, 0xAAA09,
    0xAB100, 0xAB209, 0xAB400, 0xAB509, 0xABA00, 0xABC03, 0xABD09, 0xABE03, 0xAC600, 0xAC703,
    0xACA00, 0xACB03, 0xACE00, 0xAD009, 0xAD100, 0xAE009, 0xAE203, 0xAE400, 0xAE60A, 0xAF000,
    0xAF909, 0xAFA03, 0xB0000, 0xB0103, 0xB0400, 0xB0509, 0xB0D00, 0xB0F09, 0xB1100, 0xB1309,
    0xB2900, 0xB2A09, 0xB3100, 0xB3209, 0xB3400, 0xB3509, 0xB3A00, 0xB3C03, 0xB3D09, 0xB3E03,
    0xB4500, 0xB4703, 0xB4900, 0xB4B03, 0xB4E00, 0xB5503, 0xB5800, 0xB5C09, 0xB5E00, 0xB5F09,
    0xB6203, 0xB6400, 0xB660A, 0xB7000, 0xB7109, 0xB7200, 0xB8203, 0xB8309, 0xB8400, 0xB8509,
    0xB8B00, 0xB8E09, 0xB9100, 0xB9209, 0xB9600, 0xB9909, 0xB9B00, 0xB9C09, 0xB9D00, 0xB9E09,
    0xBA000, 0xBA309, 0xBA500, 0xBA809, 0xBAB00, 0xBAE09, 0xBBA00, 0xBBE03, 0xBC300, 0xBC603,
    0xBC900, 0xBCA03, 0xBCE00, 0xBD009, 0xBD100, 0xBD703, 0xBD800, 0xBE60A, 0xBF000, 0xC0003,
    0xC0509, 0xC0D00, 0xC0E09, 0xC1100, 0xC1209, 0xC2900, 0xC2A09, 0xC3A00, 0xC3D09, 0xC3E03,
    0xC4500, 0xC4603, 0xC4900, 0xC4A03, 0xC4E00, 0xC5503, 0xC5700, 0xC5809, 0xC5B00, 0xC6009,
    0xC6203, 0xC6400, 0xC660A, 0xC7000, 0xC8009, 0xC8103, 0xC8400, 0xC8509, 0xC8D00, 0xC8E09,
    0xC9100, 0xC9209, 0xCA900, 0xCAA09, 0xCB400, 0xCB509, 0xCBA00, 0xCBC03, 0xCBD09, 0xCBE03,
    0xCC500, 0xCC603, 0xCC900, 0xCCA03, 0xCCE00, 0xCD503, 0xCD700, 0xCDE09, 0xCDF00, 0xCE009,
    0xCE203, 0xCE400, 0xCE60A, 0xCF000, 0xCF109, 0xCF300, 0xD0003, 0xD0409, 0xD0D00, 0xD0E09,
    0xD1100, 0xD1209, 0xD3B03, 0xD3D09, 0xD3E03, 0xD4500, 0xD4603, 0xD4900, 0xD4A03, 0xD4E09,
    0xD4F00, 0xD5409, 0xD5703, 0xD5800, 0xD5F09, 0xD6203, 0xD6400, 0xD660A, 0xD7000, 0xD7A09,
    0xD8000, 0xD8103, 0xD8400, 0xD8509, 0xD9700, 0xD9A09, 0xDB200, 0xDB309, 0xDBC00, 0xDBD09,
    0xDBE00, 0xDC009, 0xDC700, 0xDCA03, 0xDCB00, 0xDCF03, 0xDD500, 0xDD603, 0xDD700, 0xDD803,
    0xDE000, 0xDE60A, 0xDF000, 0xDF203, 0xDF400, 0xE0109, 0xE3103, 0xE3209, 0xE3403, 0xE3B00,
    0xE4009, 0xE4703, 0xE4F00, 0xE500A, 0xE5A00, 0xE8109, 0xE8300, 0xE8409, 0xE8500, 0xE8609,
    0xE8B00, 0xE8C09, 0xEA400, 0xEA509, 0xEA600, 0xEA709, 0xEB103, 0xEB209, 0xEB403, 0xEBD09,
    0xEBE00, 0xEC009, 0xEC500, 0xEC609, 0xEC700, 0xEC803, 0xECE00, 0xED00A, 0xEDA00, 0xEDC09,
    0xEE000, 0xF0009, 0xF0100, 0xF1803, 0xF1A00, 0xF200A, 0xF2A00, 0xF3503, 0xF3600, 0xF3703,
    0xF3800, 0xF3903, 0xF3A0E, 0xF3E03, 0xF4009, 0xF4800, 0xF4909, 0xF6D00, 0xF7103, 0xF8500,
    0xF8603, 0xF8809, 0xF8D03, 0xF9800, 0xF9903, 0xFBD00, 0xFC603, 0xFC700, 0x100009, 0x102B03,
    0x103F09, 0x10400A, 0x104A0D, 0x104C00, 0x105009, 0x105603, 0x105A09, 0x105E03, 0x106109, 0x106203,
    0x106509, 0x106703, 0x106E09, 0x107103, 0x107509, 0x108203, 0x108E09, 0x108F03, 0x10900A, 0x109A03,
    0x109E00, 0x10A008, 0x10C600, 0x10C708, 0x10C800, 0x10CD08, 0x10CE00, 0x10D009, 0x10FB00, 0x10FC09,
    0x124900, 0x124A09, 0x124E00, 0x125009, 0x125700, 0x125809, 0x125900, 0x125A09, 0x125E00, 0x126009,
    0x128900, 0x128A09, 0x128E00, 0x129009, 0x12B100, 0x12B209, 0x12B600, 0x12B809, 0x12BF00, 0x12C009,
    0x12C100, 0x12C209, 0x12C600, 0x12C809, 0x12D700, 0x12D809, 0x131100, 0x131209, 0x131600, 0x131809,
    0x135B00, 0x135D03, 0x136000, 0x13620D, 0x136300, 0x13670D, 0x136900, 0x138009, 0x139000, 0x13A008,
    0x13F600, 0x13F807, 0x13FE00, 0x140109, 0x166D00, 0x166E0D, 0x166F09, 0x168006, 0x168109, 0x169B0E,
    0x169D00, 0x16A009, 0x16EB00, 0x16EE09, 0x16F900, 0x170009, 0x170D00, 0x170E09, 0x171203, 0x171500,
    0x172009, 0x173203, 0x17350D, 0x173700, 0x174009, 0x175203, 0x175400, 0x176009, 0x176D00, 0x176E09,
    0x177100, 0x177203, 0x177400, 0x178009, 0x17B403, 0x17D400, 0x17D709, 0x17D800, 0x17DC09, 0x17DD03,
    0x17DE00, 0x17E00A, 0x17EA00, 0x18020C, 0x18030D, 0x180400, 0x18080C, 0x18090D, 0x180A00, 0x180B03,
    0x180E05, 0x180F00, 0x18100A, 0x181A00, 0x182009, 0x187900, 0x188009, 0x188503, 0x188709, 0x18A903,
    0x18AA09, 0x18AB00, 0x18B009, 0x18F600, 0x190009, 0x191F00, 0x192003, 0x192C00, 0x193003, 0x193C00,
    0x19440D, 0x19460A, 0x195009, 0x196E00, 0x197009, 0x197500, 0x198009, 0x19AC00, 0x19B009, 0x19CA00,
    0x19D00A, 0x19DA00, 0x1A0009, 0x1A1703, 0x1A1C00, 0x1A2009, 0x1A5503, 0x1A5F00, 0x1A6003, 0x1A7D00,
    0x1A7F03, 0x1A800A, 0x1A8A00, 0x1A900A, 0x1A9A00, 0x1AA709, 0x1AA80D, 0x1AAC00, 0x1AB003, 0x1AC100,
    0x1B0003, 0x1B0509, 0x1B3403, 0x1B4509, 0x1B4C00, 0x1B500A, 0x1B5A0D, 0x1B5C00, 0x1B5E0D, 0x1B6000,
    0x1B6B03, 0x1B7400, 0x1B8003, 0x1B8309, 0x1BA103, 0x1BAE09, 0x1BB00A, 0x1BBA09, 0x1BE603, 0x1BF400,
    0x1C0009, 0x1C2403, 0x1C3800, 0x1C3B0D, 0x1C3D00, 0x1C400A, 0x1C4A00, 0x1C4D09, 0x1C500A, 0x1C5A09,
    0x1C7E0D, 0x1C8007, 0x1C8900, 0x1C9009, 0x1CBB00, 0x1CBD09, 0x1CC000, 0x1CD003, 0x1CD300, 0x1CD403,
    0x1CE909, 0x1CED03, 0x1CEE09, 0x1CF403, 0x1CF509, 0x1CF703, 0x1CFA09, 0x1CFB00, 0x1D0007, 0x1DC003,
    0x1DFA00, 0x1DFB03, 0x1E0008, 0x1E0107, 0x1E0208, 0x1E0307, 0x1E0408, 0x1E0507, 0x1E0608, 0x1E0707,
    0x1E0808, 0x1E0907, 0x1E0A08, 0x1E0B07, 0x1E0C08, 0x1E0D07, 0x1E0E08, 0x1E0F07, 0x1E1008, 0x1E1107,
    0x1E1208, 0x1E1307, 0x1E1408, 0x1E1507, 0x1E1608, 0x1E1707, 0x1E1808, 0x1E1907, 0x1E1A08, 0x1E1B07,
    0x1E1C08, 0x1E1D07, 0x1E1E08, 0x1E1F07, 0x1E2008, 0x1E2107, 0x1E2208, 0x1E2307, 0x1E2408, 0x1E2507,
    0x1E2608, 0x1E2707, 0x1E2808, 0x1E2907, 0x1E2A08, 0x1E2B07, 0x1E2C08, 0x1E2D07, 0x1E2E08, 0x1E2F07,
    0x1E3008, 0x1E3107, 0x1E3208, 0x1E3307, 0x1E3408, 0x1E3507, 0x1E3608, 0x1E3707, 0x1E3808, 0x1E3907,
    0x1E3A08, 0x1E3B07, 0x1E3C08, 0x1E3D07, 0x1E3E08, 0x1E3F07, 0x1E4008, 0x1E4107, 0x1E4208, 0x1E4307,
    0x1E4408, 0x1E4507, 0x1E4608, 0x1E4707, 0x1E4808, 0x1E4907, 0x1E4A08, 0x1E4B07, 0x1E4C08, 0x1E4D07,
    0x1E4E08, 0x1E4F07, 0x1E5008, 0x1E5107, 0x1E5208, 0x1E5307, 0x1E5408, 0x1E5507, 0x1E5608, 0x1E5707,
    0x1E5808, 0x1E5907, 0x1E5A08, 0x1E5B07, 0x1E5C08, 0x1E5D07, 0x1E5E08, 0x1E5F07, 0x1E6008, 0x1E6107,
    0x1E6208, 0x1E6307, 0x1E6408, 0x1E6507, 0x1E6608, 0x1E6707, 0x1E6808, 0x1E6907, 0x1E6A08, 0x1E6B07,
    0x1E6C08, 0x1E6D07, 0x1E6E08, 0x1E6F07, 0x1E7008, 0x1E7107, 0x1E7208, 0x1E7307, 0x1E7408, 0x1E7507,
    0x1E7608, 0x1E7707, 0x1E7808, 0x1E7907, 0x1E7A08, 0x1E7B07, 0x1E7C08, 0x1E7D07, 0x1E7E08, 0x1E7F07,
    0x1E8008, 0x1E8107, 0x1E8208, 0x1E8307, 0x1E8408, 0x1E8507, 0x1E8608, 0x1E8707, 0x1E8808, 0x1E8907,
    0x1E8A08, 0x1E8B07, 0x1E8C08, 0x1E8D07, 0x1E8E08, 0x1E8F07, 0x1E9008, 0x1E9107, 0x1E9208, 0x1E9307,
    0x1E9408, 0x1E9507, 0x1E9E08, 0x1E9F07, 0x1EA008, 0x1EA107, 0x1EA208, 0x1EA307, 0x1EA408, 0x1EA507,
    0x1EA608, 0x1EA707, 0x1EA808, 0x1EA907, 0x1EAA08, 0x1EAB07, 0x1EAC08, 0x1EAD07, 0x1EAE08, 0x1EAF07,
    0x1EB008, 0x1EB107, 0x1EB208, 0x1EB307, 0x1EB408, 0x1EB507, 0x1EB608, 0x1EB707, 0x1EB808, 0x1EB907,
    0x1EBA08, 0x1EBB07, 0x1EBC08, 0x1EBD07, 0x1EBE08, 0x1EBF07, 0x1EC008, 0x1EC107, 0x1EC208, 0x1EC307,
    0x1EC408, 0x1EC507, 0x1EC608, 0x1EC707, 0x1EC808, 0x1EC907, 0x1ECA08, 0x1ECB07, 0x1ECC08, 0x1ECD07,
    0x1ECE08, 0x1ECF07, 0x1ED008, 0x1ED107, 0x1ED208, 0x1ED307, 0x1ED408, 0x1ED507, 0x1ED608, 0x1ED707,
    0x1ED808, 0x1ED907, 0x1EDA08, 0x1EDB07, 0x1EDC08, 0x1EDD07, 0x1EDE08, 0x1EDF07, 0x1EE008, 0x1EE107,
    0x1EE208, 0x1EE307, 0x1EE408, 0x1EE507, 0x1EE608, 0x1EE707, 0x1EE808, 0x1EE907, 0x1EEA08, 0x1EEB07,
    0x1EEC08, 0x1EED07, 0x1EEE08, 0x1EEF07, 0x1EF008, 0x1EF107, 0x1EF208, 0x1EF307, 0x1EF408, 0x1EF507,
    0x1EF608, 0x1EF707, 0x1EF808, 0x1EF907, 0x1EFA08, 0x1EFB07, 0x1EFC08, 0x1EFD07, 0x1EFE08, 0x1EFF07,
    0x1F0808, 0x1F1007, 0x1F1600, 0x1F1808, 0x1F1E00, 0x1F2007, 0x1F2808, 0x1F3007, 0x1F3808, 0x1F4007,
    0x1F4600, 0x1F4808, 0x1F4E00, 0x1F5007, 0x1F5800, 0x1F5908, 0x1F5A00, 0x1F5B08, 0x1F5C00, 0x1F5D08,
    0x1F5E00, 0x1F5F08, 0x1F6007, 0x1F6808, 0x1F7007, 0x1F7E00, 0x1F8007, 0x1F8808, 0x1F9007, 0x1F9808,
    0x1FA007, 0x1FA808, 0x1FB007, 0x1FB500, 0x1FB607, 0x1FB808, 0x1FBD00, 0x1FBE07, 0x1FBF00, 0x1FC207,
    0x1FC500, 0x1FC607, 0x1FC808, 0x1FCD00, 0x1FD007, 0x1FD400, 0x1FD607, 0x1FD808, 0x1FDC00, 0x1FE007,
    0x1FE808, 0x1FED00, 0x1FF207, 0x1FF500, 0x1FF607, 0x1FF808, 0x1FFD00, 0x200006, 0x200B05, 0x200C03,
    0x200E05, 0x201000, 0x20130C, 0x201500, 0x20180E, 0x202000, 0x20240B, 0x202500, 0x202804, 0x202A05,
    0x202F06, 0x203000, 0x20390E, 0x203B00, 0x203C0D, 0x203E00, 0x20450E, 0x20470D, 0x204A00, 0x205F06,
    0x206005, 0x206500, 0x206605, 0x207000, 0x207107, 0x207200, 0x207D0E, 0x207F07, 0x208000, 0x208D0E,
    0x208F00, 0x209007, 0x209D00, 0x20D003, 0x20F100, 0x210208, 0x210300, 0x210708, 0x210800, 0x210A07,
    0x210B08, 0x210E07, 0x211008, 0x211307, 0x211400, 0x211508, 0x211600, 0x211908, 0x211E00, 0x212408,
    0x212500, 0x212608, 0x212700, 0x212808, 0x212900, 0x212A08, 0x212E00, 0x212F07, 0x213008, 0x213407,
    0x213509, 0x213907, 0x213A00, 0x213C07, 0x213E08, 0x214000, 0x214508, 0x214607, 0x214A00, 0x214E07,
    0x214F00, 0x216008, 0x217007, 0x218009, 0x218308, 0x218407, 0x218509, 0x218900, 0x23080E, 0x230C00,
    0x23290E, 0x232B00, 0x24B608, 0x24D007, 0x24EA00, 0x275B0E, 0x276100, 0x27680E, 0x277600, 0x27C50E,
    0x27C700, 0x27E60E, 0x27F000, 0x29830E, 0x299900, 0x29D80E, 0x29DC00, 0x29FC0E, 0x29FE00, 0x2C0008,
    0x2C2F00, 0x2C3007, 0x2C5F00, 0x2C6008, 0x2C6107, 0x2C6208, 0x2C6507, 0x2C6708, 0x2C6807, 0x2C6908,
    0x2C6A07, 0x2C6B08, 0x2C6C07, 0x2C6D08, 0x2C7107, 0x2C7208, 0x2C7307, 0x2C7508, 0x2C7607, 0x2C7E08,
    0x2C8107, 0x2C8208, 0x2C8307, 0x2C8408, 0x2C8507, 0x2C8608, 0x2C8707, 0x2C8808, 0x2C8907, 0x2C8A08,
    0x2C8B07, 0x2C8C08, 0x2C8D07, 0x2C8E08, 0x2C8F07, 0x2C9008, 0x2C9107, 0x2C9208, 0x2C9307, 0x2C9408,
    0x2C9507, 0x2C9608, 0x2C9707, 0x2C9808, 0x2C9907, 0x2C9A08, 0x2C9B07, 0x2C9C08, 0x2C9D07, 0x2C9E08,
    0x2C9F07, 0x2CA008, 0x2CA107, 0x2CA208, 0x2CA307, 0x2CA408, 0x2CA507, 0x2CA608, 0x2CA707, 0x2CA808,
    0x2CA907, 0x2CAA08, 0x2CAB07, 0x2CAC08, 0x2CAD07, 0x2CAE08, 0x2CAF07, 0x2CB008, 0x2CB107, 0x2CB208,
    0x2CB307, 0x2CB408, 0x2CB507, 0x2CB608, 0x2CB707, 0x2CB808, 0x2CB907, 0x2CBA08, 0x2CBB07, 0x2CBC08,
    0x2CBD07, 0x2CBE08, 0x2CBF07, 0x2CC008, 0x2CC107, 0x2CC208, 0x2CC307, 0x2CC408, 0x2CC507, 0x2CC608,
    0x2CC707, 0x2CC808, 0x2CC907, 0x2CCA08, 0x2CCB07, 0x2CCC08, 0x2CCD07, 0x2CCE08, 0x2CCF07, 0x2CD008,
    0x2CD107, 0x2CD208, 0x2CD307, 0x2CD408, 0x2CD507, 0x2CD608, 0x2CD707, 0x2CD808, 0x2CD907, 0x2CDA08,
    0x2CDB07, 0x2CDC08, 0x2CDD07, 0x2CDE08, 0x2CDF07, 0x2CE008, 0x2CE107, 0x2CE208, 0x2CE307, 0x2CE500,
    0x2CEB08, 0x2CEC07, 0x2CED08, 0x2CEE07, 0x2CEF03, 0x2CF208, 0x2CF307, 0x2CF400, 0x2D0007, 0x2D2600,
    0x2D2707, 0x2D2800, 0x2D2D07, 0x2D2E00, 0x2D3009, 0x2D6800, 0x2D6F09, 0x2D7000, 0x2D7F03, 0x2D8009,
    0x2D9700, 0x2DA009, 0x2DA700, 0x2DA809, 0x2DAF00, 0x2DB009, 0x2DB700, 0x2DB809, 0x2DBF00, 0x2DC009,
    0x2DC700, 0x2DC809, 0x2DCF00, 0x2DD009, 0x2DD700, 0x2DD809, 0x2DDF00, 0x2DE003, 0x2E000E, 0x2E0E00,
    0x2E1C0E, 0x2E1E00, 0x2E200E, 0x2E2A00, 0x2E2E0D, 0x2E2F09, 0x2E3000, 0x2E3C0D, 0x2E3D00, 0x2E420E,
    0x2E4300, 0x300006, 0x30010C, 0x30020D, 0x300300, 0x300509, 0x30080E, 0x301200, 0x30140E, 0x301C00,
    0x301D0E, 0x302000, 0x302109, 0x302A03, 0x303000, 0x303109, 0x303600, 0x303809, 0x303D00, 0x304109,
    0x309700, 0x309903, 0x309B00, 0x309D09, 0x30A000, 0x30A109, 0x30FB00, 0x30FC09, 0x310000, 0x310509,
    0x313000, 0x313109, 0x318F00, 0x31A009, 0x31C000, 0x31F009, 0x320000, 0x340009, 0x4DC000, 0x4E0009,
    0x9FFD00, 0xA00009, 0xA48D00, 0xA4D009, 0xA4FE00, 0xA4FF0D, 0xA50009, 0xA60D00, 0xA60E0D, 0xA61009,
    0xA6200A, 0xA62A09, 0xA62C00, 0xA64008, 0xA64107, 0xA64208, 0xA64307, 0xA64408, 0xA64507, 0xA64608,
    0xA64707, 0xA64808, 0xA64907, 0xA64A08, 0xA64B07, 0xA64C08, 0xA64D07, 0xA64E08, 0xA64F07, 0xA65008,
    0xA65107, 0xA65208, 0xA65307, 0xA65408, 0xA65507, 0xA65608, 0xA65707, 0xA65808, 0xA65907, 0xA65A08,
    0xA65B07, 0xA65C08, 0xA65D07, 0xA65E08, 0xA65F07, 0xA66008, 0xA66107, 0xA66208, 0xA66307, 0xA66408,
    0xA66507, 0xA66608, 0xA66707, 0xA66808, 0xA66907, 0xA66A08, 0xA66B07, 0xA66C08, 0xA66D07, 0xA66E09,
    0xA66F03, 0xA67300, 0xA67403, 0xA67E00, 0xA67F09, 0xA68008, 0xA68107, 0xA68208, 0xA68307, 0xA68408,
    0xA68507, 0xA68608, 0xA68707, 0xA68808, 0xA68907, 0xA68A08, 0xA68B07, 0xA68C08, 0xA68D07, 0xA68E08,
    0xA68F07, 0xA69008, 0xA69107, 0xA69208, 0xA69307, 0xA69408, 0xA69507, 0xA69608, 0xA69707, 0xA69808,
    0xA69907, 0xA69A08, 0xA69B07, 0xA69E03, 0xA6A009, 0xA6F003, 0xA6F200, 0xA6F30D, 0xA6F400, 0xA6F70D,
    0xA6F800, 0xA71709, 0xA72000, 0xA72208, 0xA72307, 0xA72408, 0xA72507, 0xA72608, 0xA72707, 0xA72808,
    0xA72907, 0xA72A08, 0xA72B07, 0xA72C08, 0xA72D07, 0xA72E08, 0xA72F07, 0xA73208, 0xA73307, 0xA73408,
    0xA73507, 0xA73608, 0xA73707, 0xA73808, 0xA73907, 0xA73A08, 0xA73B07, 0xA73C08, 0xA73D07, 0xA73E08,
    0xA73F07, 0xA74008, 0xA74107, 0xA74208, 0xA74307, 0xA74408, 0xA74507, 0xA74608, 0xA74707, 0xA74808,
    0xA74907, 0xA74A08, 0xA74B07, 0xA74C08, 0xA74D07, 0xA74E08, 0xA74F07, 0xA75008, 0xA75107, 0xA75208,
    0xA75307, 0xA75408, 0xA75507, 0xA75608, 0xA75707, 0xA75808, 0xA75907, 0xA75A08, 0xA75B07, 0xA75C08,
    0xA75D07, 0xA75E08, 0xA75F07, 0xA76008, 0xA76107, 0xA76208, 0xA76307, 0xA76408, 0xA76507, 0xA76608,
    0xA76707, 0xA76808, 0xA76907, 0xA76A08, 0xA76B07, 0xA76C08, 0xA76D07, 0xA76E08, 0xA76F07, 0xA77908,
    0xA77A07, 0xA77B08, 0xA77C07, 0xA77D08, 0xA77F07, 0xA78008, 0xA78107, 0xA78208, 0xA78307, 0xA78408,
    0xA78507, 0xA78608, 0xA78707, 0xA78809, 0xA78900, 0xA78B08, 0xA78C07, 0xA78D08, 0xA78E07, 0xA78F09,
    0xA79008, 0xA79107, 0xA79208, 0xA79307, 0xA79608, 0xA79707, 0xA79808, 0xA79907, 0xA79A08, 0xA79B07,
    0xA79C08, 0xA79D07, 0xA79E08, 0xA79F07, 0xA7A008, 0xA7A107, 0xA7A208, 0xA7A307, 0xA7A408, 0xA7A507,
    0xA7A608, 0xA7A707, 0xA7A808, 0xA7A907, 0xA7AA08, 0xA7AF07, 0xA7B008, 0xA7B507, 0xA7B608, 0xA7B707,
    0xA7B808, 0xA7B907, 0xA7BA08, 0xA7BB07, 0xA7BC08, 0xA7BD07, 0xA7BE08, 0xA7BF07, 0xA7C000, 0xA7C208,
    0xA7C307, 0xA7C408, 0xA7C807, 0xA7C908, 0xA7CA07, 0xA7CB00, 0xA7F508, 0xA7F607, 0xA7F709, 0xA7F807,
    0xA7FB09, 0xA80203, 0xA80309, 0xA80603, 0xA80709, 0xA80B03, 0xA80C09, 0xA82303, 0xA82800, 0xA82C03,
    0xA82D00, 0xA84009, 0xA87400, 0xA8760D, 0xA87800, 0xA88003, 0xA88209, 0xA8B403, 0xA8C600, 0xA8CE0D,
    0xA8D00A, 0xA8DA00, 0xA8E003, 0xA8F209, 0xA8F800, 0xA8FB09, 0xA8FC00, 0xA8FD09, 0xA8FF03, 0xA9000A,
    0xA90A09, 0xA92603, 0xA92E00, 0xA92F0D, 0xA93009, 0xA94703, 0xA95400, 0xA96009, 0xA97D00, 0xA98003,
    0xA98409, 0xA9B303, 0xA9C100, 0xA9C80D, 0xA9CA00, 0xA9CF09, 0xA9D00A, 0xA9DA00, 0xA9E009, 0xA9E503,
    0xA9E609, 0xA9F00A, 0xA9FA09, 0xA9FF00, 0xAA0009, 0xAA2903, 0xAA3700, 0xAA4009, 0xAA4303, 0xAA4409,
    0xAA4C03, 0xAA4E00, 0xAA500A, 0xAA5A00, 0xAA5D0D, 0xAA6009, 0xAA7700, 0xAA7A09, 0xAA7B03, 0xAA7E09,
    0xAAB003, 0xAAB109, 0xAAB203, 0xAAB509, 0xAAB703, 0xAAB909, 0xAABE03, 0xAAC009, 0xAAC103, 0xAAC209,
    0xAAC300, 0xAADB09, 0xAADE00, 0xAAE009, 0xAAEB03, 0xAAF00D, 0xAAF209, 0xAAF503, 0xAAF700, 0xAB0109,
    0xAB0700, 0xAB0909, 0xAB0F00, 0xAB1109, 0xAB1700, 0xAB2009, 0xAB2700, 0xAB2809, 0xAB2F00, 0xAB3007,
    0xAB5B00, 0xAB5C07, 0xAB6909, 0xAB6A00, 0xAB7007, 0xABC009, 0xABE303, 0xABEB0D, 0xABEC03, 0xABEE00,
    0xABF00A, 0xABFA00, 0xAC0009, 0xD7A400, 0xD7B009, 0xD7C700, 0xD7CB09, 0xD7FC00, 0xF90009, 0xFA6E00,
    0xFA7009, 0xFADA00, 0xFB0007, 0xFB0700, 0xFB1307, 0xFB1800, 0xFB1D09, 0xFB1E03, 0xFB1F09, 0xFB2900,
    0xFB2A09, 0xFB3700, 0xFB3809, 0xFB3D00, 0xFB3E09, 0xFB3F00, 0xFB4009, 0xFB4200, 0xFB4309, 0xFB4500,
    0xFB4609, 0xFBB200, 0xFBD309, 0xFD3E0E, 0xFD4000, 0xFD5009, 0xFD9000, 0xFD9209, 0xFDC800, 0xFDF009,
    0xFDFC00, 0xFE0003, 0xFE100C, 0xFE1200, 0xFE130C, 0xFE1400, 0xFE170E, 0xFE1900, 0xFE2003, 0xFE3000,
    0xFE310C, 0xFE3300, 0xFE350E, 0xFE4500, 0xFE470E, 0xFE4900, 0xFE500C, 0xFE520B, 0xFE5300, 0xFE550C,
    0xFE560D, 0xFE580C, 0xFE590E, 0xFE5F00, 0xFE630C, 0xFE6400, 0xFE7009, 0xFE7500, 0xFE7609, 0xFEFD00,
    0xFEFF05, 0xFF0000, 0xFF010D, 0xFF0200, 0xFF080E, 0xFF0A00, 0xFF0C0C, 0xFF0E0B, 0xFF0F00, 0xFF100A,
    0xFF1A0C, 0xFF1B00, 0xFF1F0D, 0xFF2000, 0xFF2108, 0xFF3B0E, 0xFF3C00, 0xFF3D0E, 0xFF3E00, 0xFF4107,
    0xFF5B0E, 0xFF5C00, 0xFF5D0E, 0xFF5E00, 0xFF5F0E, 0xFF610D, 0xFF620E, 0xFF640C, 0xFF6500, 0xFF6609,
    0xFF9E03, 0xFFA009, 0xFFBF00, 0xFFC209, 0xFFC800, 0xFFCA09, 0xFFD000, 0xFFD209, 0xFFD800, 0xFFDA09,
    0xFFDD00, 0xFFF905, 0xFFFC00, 0x1000009, 0x1000C00, 0x1000D09, 0x1002700, 0x1002809, 0x1003B00, 0x1003C09,
    0x1003E00, 0x1003F09, 0x1004E00, 0x1005009, 0x1005E00, 0x1008009, 0x100FB00, 0x1014009, 0x1017500, 0x101FD03,
    0x101FE00, 0x1028009, 0x1029D00, 0x102A009, 0x102D100, 0x102E003, 0x102E100, 0x1030009, 0x1032000, 0x1032D09,
    0x1034B00, 0x1035009, 0x1037603, 0x1037B00, 0x1038009, 0x1039E00, 0x103A009, 0x103C400, 0x103C809, 0x103D000,
    0x103D109, 0x103D600, 0x1040008, 0x1042807, 0x1045009, 0x1049E00, 0x104A00A, 0x104AA00, 0x104B008, 0x104D400,
    0x104D807, 0x104FC00, 0x1050009, 0x1052800, 0x1053009, 0x1056400, 0x1060009, 0x1073700, 0x1074009, 0x1075600,
    0x1076009, 0x1076800, 0x1080009, 0x1080600, 0x1080809, 0x1080900, 0x1080A09, 0x1083600, 0x1083709, 0x1083900,
    0x1083C09, 0x1083D00, 0x1083F09, 0x1085600, 0x1086009, 0x1087700, 0x1088009, 0x1089F00, 0x108E009, 0x108F300,
    0x108F409, 0x108F600, 0x1090009, 0x1091600, 0x1092009, 0x1093A00, 0x1098009, 0x109B800, 0x109BE09, 0x109C000,
    0x10A0009, 0x10A0103, 0x10A0400, 0x10A0503, 0x10A0700, 0x10A0C03, 0x10A1009, 0x10A1400, 0x10A1509, 0x10A1800,
    0x10A1909, 0x10A3600, 0x10A3803, 0x10A3B00, 0x10A3F03, 0x10A4000, 0x10A560D, 0x10A5800, 0x10A6009, 0x10A7D00,
    0x10A8009, 0x10A9D00, 0x10AC009, 0x10AC800, 0x10AC909, 0x10AE503, 0x10AE700, 0x10B0009, 0x10B3600, 0x10B4009,
    0x10B5600, 0x10B6009, 0x10B7300, 0x10B8009, 0x10B9200, 0x10C0009, 0x10C4900, 0x10C8008, 0x10CB300, 0x10CC007,
    0x10CF300, 0x10D0009, 0x10D2403, 0x10D2800, 0x10D300A, 0x10D3A00, 0x10E8009, 0x10EAA00, 0x10EAB03, 0x10EAD00,
    0x10EB009, 0x10EB200, 0x10F0009, 0x10F1D00, 0x10F2709, 0x10F2800, 0x10F3009, 0x10F4603, 0x10F5100, 0x10F550D,
    0x10F5A00, 0x10FB009, 0x10FC500, 0x10FE009, 0x10FF700, 0x1100003, 0x1100309, 0x1103803, 0x110470D, 0x1104900,
    0x110660A, 0x1107000, 0x1107F03, 0x1108309, 0x110B003, 0x110BB00, 0x110BD05, 0x110BE0D, 0x110C200, 0x110CD05,
    0x110CE00, 0x110D009, 0x110E900, 0x110F00A, 0x110FA00, 0x1110003, 0x1110309, 0x1112703, 0x1113500, 0x111360A,
    0x1114000, 0x111410D, 0x1114409, 0x1114503, 0x1114709, 0x1114800, 0x1115009, 0x1117303, 0x1117400, 0x1117609,
    0x1117700, 0x1118003, 0x1118309, 0x111B303, 0x111C109, 0x111C50D, 0x111C700, 0x111C903, 0x111CD0D, 0x111CE03,
    0x111D00A, 0x111DA09, 0x111DB00, 0x111DC09, 0x111DD00, 0x111DE0D, 0x111E000, 0x1120009, 0x1121200, 0x1121309,
    0x1122C03, 0x112380D, 0x1123A00, 0x1123B0D, 0x1123D00, 0x1123E03, 0x1123F00, 0x1128009, 0x1128700, 0x1128809,
    0x1128900, 0x1128A09, 0x1128E00, 0x1128F09, 0x1129E00, 0x1129F09, 0x112A90D, 0x112AA00, 0x112B009, 0x112DF03,
    0x112EB00, 0x112F00A, 0x112FA00, 0x1130003, 0x1130400, 0x1130509, 0x1130D00, 0x1130F09, 0x1131100, 0x1131309,
    0x1132900, 0x1132A09, 0x1133100, 0x1133209, 0x1133400, 0x1133509, 0x1133A00, 0x1133B03, 0x1133D09, 0x1133E03,
    0x1134500, 0x1134703, 0x1134900, 0x1134B03, 0x1134E00, 0x1135009, 0x1135100, 0x1135703, 0x1135800, 0x1135D09,
    0x1136203, 0x1136400, 0x1136603, 0x1136D00, 0x1137003, 0x1137500, 0x1140009, 0x1143503, 0x1144709, 0x1144B0D,
    0x1144D00, 0x114500A, 0x1145A00, 0x1145E03, 0x1145F09, 0x1146200, 0x1148009, 0x114B003, 0x114C409, 0x114C600,
    0x114C709, 0x114C800, 0x114D00A, 0x114DA00, 0x1158009, 0x115AF03, 0x115B600, 0x115B803, 0x115C100, 0x115C20D,
    0x115C400, 0x115C90D, 0x115D809, 0x115DC03, 0x115DE00, 0x1160009, 0x1163003, 0x116410D, 0x1164300, 0x1164409,
    0x1164500, 0x116500A, 0x1165A00, 0x1168009, 0x116AB03, 0x116B809, 0x116B900, 0x116C00A, 0x116CA00, 0x1170009,
    0x1171B00, 0x1171D03, 0x1172C00, 0x117300A, 0x1173A00, 0x1173C0D, 0x1173F00, 0x1180009, 0x1182C03, 0x1183B00,
    0x118A008, 0x118C007, 0x118E00A, 0x118EA00, 0x118FF09, 0x1190700, 0x1190909, 0x1190A00, 0x1190C09, 0x1191400,
    0x1191509, 0x1191700, 0x1191809, 0x1193003, 0x1193600, 0x1193703, 0x1193900, 0x1193B03, 0x1193F09, 0x1194003,
    0x1194109, 0x1194203, 0x119440D, 0x1194500, 0x119460D, 0x1194700, 0x119500A, 0x1195A00, 0x119A009, 0x119A800,
    0x119AA09, 0x119D103, 0x119D800, 0x119DA03, 0x119E109, 0x119E200, 0x119E309, 0x119E403, 0x119E500, 0x11A0009,
    0x11A0103, 0x11A0B09, 0x11A3303, 0x11A3A09, 0x11A3B03, 0x11A3F00, 0x11A420D, 0x11A4400, 0x11A4703, 0x11A4800,
    0x11A5009, 0x11A5103, 0x11A5C09, 0x11A8A03, 0x11A9A00, 0x11A9B0D, 0x11A9D09, 0x11A9E00, 0x11AC009, 0x11AF900,
    0x11C0009, 0x11C0900, 0x11C0A09, 0x11C2F03, 0x11C3700, 0x11C3803, 0x11C4009, 0x11C410D, 0x11C4300, 0x11C500A,
    0x11C5A00, 0x11C7209, 0x11C9000, 0x11C9203, 0x11CA800, 0x11CA903, 0x11CB700, 0x11D0009, 0x11D0700, 0x11D0809,
    0x11D0A00, 0x11D0B09, 0x11D3103, 0x11D3700, 0x11D3A03, 0x11D3B00, 0x11D3C03, 0x11D3E00, 0x11D3F03, 0x11D4609,
    0x11D4703, 0x11D4800, 0x11D500A, 0x11D5A00, 0x11D6009, 0x11D6600, 0x11D6709, 0x11D6900, 0x11D6A09, 0x11D8A03,
    0x11D8F00, 0x11D9003, 0x11D9200, 0x11D9303, 0x11D9809, 0x11D9900, 0x11DA00A, 0x11DAA00, 0x11EE009, 0x11EF303,
    0x11EF70D, 0x11EF900, 0x11FB009, 0x11FB100, 0x1200009, 0x1239A00, 0x1240009, 0x1246F00, 0x1248009, 0x1254400,
    0x1300009, 0x1342F00, 0x1343005, 0x1343900, 0x1440009, 0x1464700, 0x1680009, 0x16A3900, 0x16A4009, 0x16A5F00,
    0x16A600A, 0x16A6A00, 0x16A6E0D, 0x16A7000, 0x16AD009, 0x16AEE00, 0x16AF003, 0x16AF50D, 0x16AF600, 0x16B0009,
    0x16B3003, 0x16B370D, 0x16B3900, 0x16B4009, 0x16B440D, 0x16B4500, 0x16B500A, 0x16B5A00, 0x16B6309, 0x16B7800,
    0x16B7D09, 0x16B9000, 0x16E4008, 0x16E6007, 0x16E8000, 0x16E980D, 0x16E9900, 0x16F0009, 0x16F4B00, 0x16F4F03,
    0x16F5009, 0x16F5103, 0x16F8800, 0x16F8F03, 0x16F9309, 0x16FA000, 0x16FE009, 0x16FE200, 0x16FE309, 0x16FE403,
    0x16FE500, 0x16FF003, 0x16FF200, 0x1700009, 0x187F800, 0x1880009, 0x18CD600, 0x18D0009, 0x18D0900, 0x1B00009,
    0x1B11F00, 0x1B15009, 0x1B15300, 0x1B16409, 0x1B16800, 0x1B17009, 0x1B2FC00, 0x1BC0009, 0x1BC6B00, 0x1BC7009,
    0x1BC7D00, 0x1BC8009, 0x1BC8900, 0x1BC9009, 0x1BC9A00, 0x1BC9D03, 0x1BC9F0D, 0x1BCA005, 0x1BCA400, 0x1D16503,
    0x1D16A00, 0x1D16D03, 0x1D17305, 0x1D17B03, 0x1D18300, 0x1D18503, 0x1D18C00, 0x1D1AA03, 0x1D1AE00, 0x1D24203,
    0x1D24500, 0x1D40008, 0x1D41A07, 0x1D43408, 0x1D44E07, 0x1D45500, 0x1D45607, 0x1D46808, 0x1D48207, 0x1D49C08,
    0x1D49D00, 0x1D49E08, 0x1D4A000, 0x1D4A208, 0x1D4A300, 0x1D4A508, 0x1D4A700, 0x1D4A908, 0x1D4AD00, 0x1D4AE08,
    0x1D4B607, 0x1D4BA00, 0x1D4BB07, 0x1D4BC00, 0x1D4BD07, 0x1D4C400, 0x1D4C507, 0x1D4D008, 0x1D4EA07, 0x1D50408,
    0x1D50600, 0x1D50708, 0x1D50B00, 0x1D50D08, 0x1D51500, 0x1D51608, 0x1D51D00, 0x1D51E07, 0x1D53808, 0x1D53A00,
    0x1D53B08, 0x1D53F00, 0x1D54008, 0x1D54500, 0x1D54608, 0x1D54700, 0x1D54A08, 0x1D55100, 0x1D55207, 0x1D56C08,
    0x1D58607, 0x1D5A008, 0x1D5BA07, 0x1D5D408, 0x1D5EE07, 0x1D60808, 0x1D62207, 0x1D63C08, 0x1D65607, 0x1D67008,
    0x1D68A07, 0x1D6A600, 0x1D6A808, 0x1D6C100, 0x1D6C207, 0x1D6DB00, 0x1D6DC07, 0x1D6E208, 0x1D6FB00, 0x1D6FC07,
    0x1D71500, 0x1D71607, 0x1D71C08, 0x1D73500, 0x1D73607, 0x1D74F00, 0x1D75007, 0x1D75608, 0x1D76F00, 0x1D77007,
    0x1D78900, 0x1D78A07, 0x1D79008, 0x1D7A900, 0x1D7AA07, 0x1D7C300, 0x1D7C407, 0x1D7CA08, 0x1D7CB07, 0x1D7CC00,
    0x1D7CE0A, 0x1D80000, 0x1DA0003, 0x1DA3700, 0x1DA3B03, 0x1DA6D00, 0x1DA7503, 0x1DA7600, 0x1DA8403, 0x1DA8500,
    0x1DA880D, 0x1DA8900, 0x1DA9B03, 0x1DAA000, 0x1DAA103, 0x1DAB000, 0x1E00003, 0x1E00700, 0x1E00803, 0x1E01900,
    0x1E01B03, 0x1E02200, 0x1E02303, 0x1E02500, 0x1E02603, 0x1E02B00, 0x1E10009, 0x1E12D00, 0x1E13003, 0x1E13709,
    0x1E13E00, 0x1E1400A, 0x1E14A00, 0x1E14E09, 0x1E14F00, 0x1E2C009, 0x1E2EC03, 0x1E2F00A, 0x1E2FA00, 0x1E80009,
    0x1E8C500, 0x1E8D003, 0x1E8D700, 0x1E90008, 0x1E92207, 0x1E94403, 0x1E94B09, 0x1E94C00, 0x1E9500A, 0x1E95A00,
    0x1EE0009, 0x1EE0400, 0x1EE0509, 0x1EE2000, 0x1EE2109, 0x1EE2300, 0x1EE2409, 0x1EE2500, 0x1EE2709, 0x1EE2800,
    0x1EE2909, 0x1EE3300, 0x1EE3409, 0x1EE3800, 0x1EE3909, 0x1EE3A00, 0x1EE3B09, 0x1EE3C00, 0x1EE4209, 0x1EE4300,
    0x1EE4709, 0x1EE4800, 0x1EE4909, 0x1EE4A00, 0x1EE4B09, 0x1EE4C00, 0x1EE4D09, 0x1EE5000, 0x1EE5109, 0x1EE5300,
    0x1EE5409, 0x1EE5500, 0x1EE5709, 0x1EE5800, 0x1EE5909, 0x1EE5A00, 0x1EE5B09, 0x1EE5C00, 0x1EE5D09, 0x1EE5E00,
    0x1EE5F09, 0x1EE6000, 0x1EE6109, 0x1EE6300, 0x1EE6409, 0x1EE6500, 0x1EE6709, 0x1EE6B00, 0x1EE6C09, 0x1EE7300,
    0x1EE7409, 0x1EE7800, 0x1EE7909, 0x1EE7D00, 0x1EE7E09, 0x1EE7F00, 0x1EE8009, 0x1EE8A00, 0x1EE8B09, 0x1EE9C00,
    0x1EEA109, 0x1EEA400, 0x1EEA509, 0x1EEAA00, 0x1EEAB09, 0x1EEBC00, 0x1F13008, 0x1F14A00, 0x1F15008, 0x1F16A00,
    0x1F17008, 0x1F18A00, 0x1F6760E, 0x1F67900, 0x1FBF00A, 0x1FBFA00, 0x2000009, 0x2A6DE00, 0x2A70009, 0x2B73500,
    0x2B74009, 0x2B81E00, 0x2B82009, 0x2CEA200, 0x2CEB009, 0x2EBE100, 0x2F80009, 0x2FA1E00, 0x3000009, 0x3134B00,
    0xE000105, 0xE000200, 0xE002003, 0xE008000, 0xE010003, 0xE01F000,
];

static LB_TRANS: [u32; 2569] = [
    0xA, 0x904, 0xA1B, 0xB06, 0xD0C, 0xE0A, 0x2026, 0x210F, 0x2222, 0x2302,
    0x2421, 0x2520, 0x2602, 0x2722, 0x281F, 0x290B, 0x2A02, 0x2B21, 0x2C17, 0x2D14,
    0x2E17, 0x2F27, 0x301E, 0x3A17, 0x3C02, 0x3F0F, 0x4002, 0x5B1F, 0x5C21, 0x5D0B,
    0x5E02, 0x7B1F, 0x7C04, 0x7D09, 0x7E02, 0x7F0A, 0x851C, 0x860A, 0xA010, 0xA11F,
    0xA220, 0xA321, 0xA602, 0xA701, 0xA902, 0xAA01, 0xAB22, 0xAC02, 0xAD04, 0xAE02,
    0xB020, 0xB121, 0xB201, 0xB405, 0xB502, 0xB601, 0xBB22, 0xBC01, 0xBF1F, 0xC002,
    0xD701, 0xD802, 0xF701, 0xF802, 0x2C701, 0x2C805, 0x2C901, 0x2CC05, 0x2CD01, 0x2CE02,
    0x2D001, 0x2D102, 0x2D801, 0x2DC02, 0x2DD01, 0x2DE02, 0x2DF05, 0x2E002, 0x3000A, 0x34F10,
    0x3500A, 0x35C10, 0x3630A, 0x37002, 0x37800, 0x37A02, 0x37E17, 0x37F02, 0x38000, 0x38402,
    0x38B00, 0x38C02, 0x38D00, 0x38E02, 0x3A200, 0x3A302, 0x4830A, 0x48A02, 0x53000, 0x53102,
    0x55700, 0x55902, 0x58917, 0x58A04, 0x58B00, 0x58D02, 0x58F21, 0x59000, 0x5910A, 0x5BE04,
    0x5BF0A, 0x5C002, 0x5C10A, 0x5C302, 0x5C40A, 0x5C60F, 0x5C70A, 0x5C800, 0x5D013, 0x5EB00,
    0x5EF13, 0x5F302, 0x5F500, 0x60002, 0x60920, 0x60C17, 0x60E02, 0x6100A, 0x61B0F, 0x61C0A,
    0x61D00, 0x61E0F, 0x62002, 0x64B0A, 0x6601E, 0x66A20, 0x66B1E, 0x66D02, 0x6700A, 0x67102,
    0x6D40F, 0x6D502, 0x6D60A, 0x6DD02, 0x6DF0A, 0x6E502, 0x6E70A, 0x6E902, 0x6EA0A, 0x6EE02,
    0x6F01E, 0x6FA02, 0x70E00, 0x70F02, 0x7110A, 0x71202, 0x7300A, 0x74B00, 0x74D02, 0x7A60A,
    0x7B102, 0x7B200, 0x7C01E, 0x7CA02, 0x7EB0A, 0x7F402, 0x7F817, 0x7F90F, 0x7FA02, 0x7FB00,
    0x7FD0A, 0x7FE21, 0x80002, 0x8160A, 0x81A02, 0x81B0A, 0x82402, 0x8250A, 0x82802, 0x8290A,
    0x82E00, 0x83002, 0x83F00, 0x84002, 0x8590A, 0x85C00, 0x85E02, 0x85F00, 0x86002, 0x86B00,
    0x8A002, 0x8B500, 0x8B602, 0x8C800, 0x8D30A, 0x8E202, 0x8E30A, 0x90402, 0x93A0A, 0x93D02,
    0x93E0A, 0x95002, 0x9510A, 0x95802, 0x9620A, 0x96404, 0x9661E, 0x97002, 0x9810A, 0x98400,
    0x98502, 0x98D00, 0x98F02, 0x99100, 0x99302, 0x9A900, 0x9AA02, 0x9B100, 0x9B202, 0x9B300,
    0x9B602, 0x9BA00, 0x9BC0A, 0x9BD02, 0x9BE0A, 0x9C500, 0x9C70A, 0x9C900, 0x9CB0A, 0x9CE02,
    0x9CF00, 0x9D70A, 0x9D800, 0x9DC02, 0x9DE00, 0x9DF02, 0x9E20A, 0x9E400, 0x9E61E, 0x9F002,
    0x9F220, 0x9F402, 0x9F920, 0x9FA02, 0x9FB21, 0x9FC02, 0x9FE0A, 0x9FF00, 0xA010A, 0xA0400,
    0xA0502, 0xA0B00, 0xA0F02, 0xA1100, 0xA1302, 0xA2900, 0xA2A02, 0xA3100, 0xA3202, 0xA3400,
    0xA3502, 0xA3700, 0xA3802, 0xA3A00, 0xA3C0A, 0xA3D00, 0xA3E0A, 0xA4300, 0xA470A, 0xA4900,
    0xA4B0A, 0xA4E00, 0xA510A, 0xA5200, 0xA5902, 0xA5D00, 0xA5E02, 0xA5F00, 0xA661E, 0xA700A,
    0xA7202, 0xA750A, 0xA7602, 0xA7700, 0xA810A, 0xA8400, 0xA8502, 0xA8E00, 0xA8F02, 0xA9200,
    0xA9302, 0xAA900, 0xAAA02, 0xAB100, 0xAB202, 0xAB400, 0xAB502, 0xABA00, 0xABC0A, 0xABD02,
    0xABE0A, 0xAC600, 0xAC70A, 0xACA00, 0xACB0A, 0xACE00, 0xAD002, 0xAD100, 0xAE002, 0xAE20A,
    0xAE400, 0xAE61E, 0xAF002, 0xAF121, 0xAF200, 0xAF902, 0xAFA0A, 0xB0000, 0xB010A, 0xB0400,
    0xB0502, 0xB0D00, 0xB0F02, 0xB1100, 0xB1302, 0xB2900, 0xB2A02, 0xB3100, 0xB3202, 0xB3400,
    0xB3502, 0xB3A00, 0xB3C0A, 0xB3D02, 0xB3E0A, 0xB4500, 0xB470A, 0xB4900, 0xB4B0A, 0xB4E00,
    0xB550A, 0xB5800, 0xB5C02, 0xB5E00, 0xB5F02, 0xB620A, 0xB6400, 0xB661E, 0xB7002, 0xB7800,
    0xB820A, 0xB8302, 0xB8400, 0xB8502, 0xB8B00, 0xB8E02, 0xB9100, 0xB9202, 0xB9600, 0xB9902,
    0xB9B00, 0xB9C02, 0xB9D00, 0xB9E02, 0xBA000, 0xBA302, 0xBA500, 0xBA802, 0xBAB00, 0xBAE02,
    0xBBA00, 0xBBE0A, 0xBC300, 0xBC60A, 0xBC900, 0xBCA0A, 0xBCE00, 0xBD002, 0xBD100, 0xBD70A,
    0xBD800, 0xBE61E, 0xBF002, 0xBF921, 0xBFA02, 0xBFB00, 0xC000A, 0xC0502, 0xC0D00, 0xC0E02,
    0xC1100, 0xC1202, 0xC2900, 0xC2A02, 0xC3A00, 0xC3D02, 0xC3E0A, 0xC4500, 0xC460A, 0xC4900,
    0xC4A0A, 0xC4E00, 0xC550A, 0xC5700, 0xC5802, 0xC5B00, 0xC6002, 0xC620A, 0xC6400, 0xC661E,
    0xC7000, 0xC7705, 0xC7802, 0xC810A, 0xC8405, 0xC8502, 0xC8D00, 0xC8E02, 0xC9100, 0xC9202,
    0xCA900, 0xCAA02, 0xCB400, 0xCB502, 0xCBA00, 0xCBC0A, 0xCBD02, 0xCBE0A, 0xCC500, 0xCC60A,
    0xCC900, 0xCCA0A, 0xCCE00, 0xCD50A, 0xCD700, 0xCDE02, 0xCDF00, 0xCE002, 0xCE20A, 0xCE400,
    0xCE61E, 0xCF000, 0xCF102, 0xCF300, 0xD000A, 0xD0402, 0xD0D00, 0xD0E02, 0xD1100, 0xD1202,
    0xD3B0A, 0xD3D02, 0xD3E0A, 0xD4500, 0xD460A, 0xD4900, 0xD4A0A, 0xD4E02, 0xD5000, 0xD5402,
    0xD570A, 0xD5802, 0xD620A, 0xD6400, 0xD661E, 0xD7002, 0xD7920, 0xD7A02, 0xD8000, 0xD810A,
    0xD8400, 0xD8502, 0xD9700, 0xD9A02, 0xDB200, 0xDB302, 0xDBC00, 0xDBD02, 0xDBE00, 0xDC002,
    0xDC700, 0xDCA0A, 0xDCB00, 0xDCF0A, 0xDD500, 0xDD60A, 0xDD700, 0xDD80A, 0xDE000, 0xDE61E,
    0xDF000, 0xDF20A, 0xDF402, 0xDF500, 0xE0124, 0xE3B00, 0xE3F21, 0xE4024, 0xE4F02, 0xE501E,
    0xE5A04, 0xE5C00, 0xE8124, 0xE8300, 0xE8424, 0xE8500, 0xE8624, 0xE8B00, 0xE8C24, 0xEA400,
    0xEA524, 0xEA600, 0xEA724, 0xEBE00, 0xEC024, 0xEC500, 0xEC624, 0xEC700, 0xEC824, 0xECE00,
    0xED01E, 0xEDA00, 0xEDC24, 0xEE000, 0xF0002, 0xF0105, 0xF0502, 0xF0605, 0xF0810, 0xF0905,
    0xF0B04, 0xF0C10, 0xF0D0F, 0xF1210, 0xF1302, 0xF140F, 0xF1502, 0xF180A, 0xF1A02, 0xF201E,
    0xF2A02, 0xF3404, 0xF350A, 0xF3602, 0xF370A, 0xF3802, 0xF390A, 0xF3A1F, 0xF3B09, 0xF3C1F,
    0xF3D09, 0xF3E0A, 0xF4002, 0xF4800, 0xF4902, 0xF6D00, 0xF710A, 0xF7F04, 0xF800A, 0xF8504,
    0xF860A, 0xF8802, 0xF8D0A, 0xF9800, 0xF990A, 0xFBD00, 0xFBE04, 0xFC002, 0xFC60A, 0xFC702,
    0xFCD00, 0xFCE02, 0xFD005, 0xFD204, 0xFD305, 0xFD402, 0xFD910, 0xFDB00, 0x100024, 0x10401E,
    0x104A04, 0x104C02, 0x105024, 0x10901E, 0x109A24, 0x10A002, 0x10C600, 0x10C702, 0x10C800, 0x10CD02,
    0x10CE00, 0x10D002, 0x110018, 0x11601A, 0x11A819, 0x120002, 0x124900, 0x124A02, 0x124E00, 0x125002,
    0x125700, 0x125802, 0x125900, 0x125A02, 0x125E00, 0x126002, 0x128900, 0x128A02, 0x128E00, 0x129002,
    0x12B100, 0x12B202, 0x12B600, 0x12B802, 0x12BF00, 0x12C002, 0x12C100, 0x12C202, 0x12C600, 0x12C802,
    0x12D700, 0x12D802, 0x131100, 0x131202, 0x131600, 0x131802, 0x135B00, 0x135D0A, 0x136002, 0x136104,
    0x136202, 0x137D00, 0x138002, 0x139A00, 0x13A002, 0x13F600, 0x13F802, 0x13FE00, 0x140004, 0x140102,
    0x168004, 0x168102, 0x169B1F, 0x169C09, 0x169D00, 0x16A002, 0x16EB04, 0x16EE02, 0x16F900, 0x170002,
    0x170D00, 0x170E02, 0x17120A, 0x171500, 0x172002, 0x17320A, 0x173504, 0x173700, 0x174002, 0x17520A,
    0x175400, 0x176002, 0x176D00, 0x176E02, 0x177100, 0x17720A, 0x177400, 0x178024, 0x17D404, 0x17D61D,
    0x17D724, 0x17D804, 0x17D902, 0x17DA04, 0x17DB21, 0x17DC24, 0x17DE00, 0x17E01E, 0x17EA00, 0x17F002,
    0x17FA00, 0x180002, 0x18020F, 0x180404, 0x180605, 0x180702, 0x18080F, 0x180A02, 0x180B0A, 0x180E10,
    0x180F00, 0x18101E, 0x181A00, 0x182002, 0x187900, 0x188002, 0x18850A, 0x188702, 0x18A90A, 0x18AA02,
    0x18AB00, 0x18B002, 0x18F600, 0x190002, 0x191F00, 0x19200A, 0x192C00, 0x19300A, 0x193C00, 0x194002,
    0x194100, 0x19440F, 0x19461E, 0x195024, 0x196E00, 0x197024, 0x197500, 0x198024, 0x19AC00, 0x19B024,
    0x19CA00, 0x19D01E, 0x19DA24, 0x19DB00, 0x19DE24, 0x19E002, 0x1A170A, 0x1A1C00, 0x1A1E02, 0x1A2024,
    0x1A5F00, 0x1A6024, 0x1A7D00, 0x1A7F0A, 0x1A801E, 0x1A8A00, 0x1A901E, 0x1A9A00, 0x1AA024, 0x1AAE00,
    0x1AB00A, 0x1AC100, 0x1B000A, 0x1B0502, 0x1B340A, 0x1B4502, 0x1B4C00, 0x1B501E, 0x1B5A04, 0x1B5C02,
    0x1B5D04, 0x1B6102, 0x1B6B0A, 0x1B7402, 0x1B7D00, 0x1B800A, 0x1B8302, 0x1BA10A, 0x1BAE02, 0x1BB01E,
    0x1BBA02, 0x1BE60A, 0x1BF400, 0x1BFC02, 0x1C240A, 0x1C3800, 0x1C3B04, 0x1C401E, 0x1C4A00, 0x1C4D02,
    0x1C501E, 0x1C5A02, 0x1C7E04, 0x1C8002, 0x1C8900, 0x1C9002, 0x1CBB00, 0x1CBD02, 0x1CC800, 0x1CD00A,
    0x1CD302, 0x1CD40A, 0x1CE902, 0x1CED0A, 0x1CEE02, 0x1CF40A, 0x1CF502, 0x1CF70A, 0x1CFA02, 0x1CFB00,
    0x1D0002, 0x1DC00A, 0x1DFA00, 0x1DFB0A, 0x1E0002, 0x1F1600, 0x1F1802, 0x1F1E00, 0x1F2002, 0x1F4600,
    0x1F4802, 0x1F4E00, 0x1F5002, 0x1F5800, 0x1F5902, 0x1F5A00, 0x1F5B02, 0x1F5C00, 0x1F5D02, 0x1F5E00,
    0x1F5F02, 0x1F7E00, 0x1F8002, 0x1FB500, 0x1FB602, 0x1FC500, 0x1FC602, 0x1FD400, 0x1FD602, 0x1FDC00,
    0x1FDD02, 0x1FF000, 0x1FF202, 0x1FF500, 0x1FF602, 0x1FFD05, 0x1FFE02, 0x1FFF00, 0x200004, 0x200710,
    0x200804, 0x200B29, 0x200C0A, 0x200D2A, 0x200E0A, 0x201004, 0x201110, 0x201204, 0x201403, 0x201501,
    0x201702, 0x201822, 0x201A1F, 0x201B22, 0x201E1F, 0x201F22, 0x202001, 0x202202, 0x202416, 0x202704,
    0x202806, 0x202A0A, 0x202F10, 0x203020, 0x203802, 0x203922, 0x203B01, 0x203C1D, 0x203E02, 0x204417,
    0x20451F, 0x204609, 0x20471D, 0x204A02, 0x205604, 0x205702, 0x205804, 0x205C02, 0x205D04, 0x206028,
    0x206102, 0x206500, 0x20660A, 0x207002, 0x207200, 0x207401, 0x207502, 0x207D1F, 0x207E09, 0x207F01,
    0x208002, 0x208101, 0x208502, 0x208D1F, 0x208E09, 0x208F00, 0x209002, 0x209D00, 0x20A021, 0x20A720,
    0x20A821, 0x20B620, 0x20B721, 0x20BB20, 0x20BC21, 0x20BE20, 0x20BF21, 0x20D00A, 0x20F100, 0x210002,
    0x210320, 0x210402, 0x210501, 0x210602, 0x210920, 0x210A02, 0x211301, 0x211402, 0x211621, 0x211702,
    0x212101, 0x212302, 0x212B01, 0x212C02, 0x215401, 0x215602, 0x215B01, 0x215C02, 0x215E01, 0x215F02,
    0x216001, 0x216C02, 0x217001, 0x217A02, 0x218901, 0x218A02, 0x218C00, 0x219001, 0x219A02, 0x21D201,
    0x21D302, 0x21D401, 0x21D502, 0x220001, 0x220102, 0x220201, 0x220402, 0x220701, 0x220902, 0x220B01,
    0x220C02, 0x220F01, 0x221002, 0x221101, 0x221221, 0x221402, 0x221501, 0x221602, 0x221A01, 0x221B02,
    0x221D01, 0x222102, 0x222301, 0x222402, 0x222501, 0x222602, 0x222701, 0x222D02, 0x222E01, 0x222F02,
    0x223401, 0x223802, 0x223C01, 0x223E02, 0x224801, 0x224902, 0x224C01, 0x224D02, 0x225201, 0x225302,
    0x226001, 0x226202, 0x226401, 0x226802, 0x226A01, 0x226C02, 0x226E01, 0x227002, 0x228201, 0x228402,
    0x228601, 0x228802, 0x229501, 0x229602, 0x229901, 0x229A02, 0x22A501, 0x22A602, 0x22BF01, 0x22C002,
    0x22EF16, 0x22F002, 0x23081F, 0x230909, 0x230A1F, 0x230B09, 0x230C02, 0x231201, 0x231302, 0x231A15,
    0x231C02, 0x23291F, 0x232A09, 0x232B02, 0x23F015, 0x23F402, 0x242700, 0x244002, 0x244B00, 0x246001,
    0x24FF02, 0x250001, 0x254C02, 0x255001, 0x257502, 0x258001, 0x259002, 0x259201, 0x259602, 0x25A001,
    0x25A202, 0x25A301, 0x25AA02, 0x25B201, 0x25B402, 0x25B601, 0x25B802, 0x25BC01, 0x25BE02, 0x25C001,
    0x25C202, 0x25C601, 0x25C902, 0x25CB01, 0x25CC02, 0x25CE01, 0x25D202, 0x25E201, 0x25E602, 0x25EF01,
    0x25F002, 0x260015, 0x260402, 0x260501, 0x260702, 0x260901, 0x260A02, 0x260E01, 0x261002, 0x261415,
    0x261601, 0x261815, 0x261902, 0x261A15, 0x261D0D, 0x261E15, 0x262002, 0x263915, 0x263C02, 0x264001,
    0x264102, 0x264201, 0x264302, 0x266001, 0x266202, 0x266301, 0x266602, 0x266701, 0x266815, 0x266901,
    0x266B02, 0x266C01, 0x266E02, 0x266F01, 0x267002, 0x267F15, 0x268002, 0x269E01, 0x26A002, 0x26BD15,
    0x26C901, 0x26CD15, 0x26CE02, 0x26CF15, 0x26D201, 0x26D315, 0x26D501, 0x26D815, 0x26DA01, 0x26DC15,
    0x26DD01, 0x26DF15, 0x26E202, 0x26E301, 0x26E402, 0x26E801, 0x26EA15, 0x26EB01, 0x26F115, 0x26F601,
    0x26F715, 0x26F90D, 0x26FA15, 0x26FB01, 0x26FD15, 0x270502, 0x270815, 0x270A0D, 0x270E02, 0x275701,
    0x275802, 0x275B22, 0x276102, 0x27620F, 0x276415, 0x276502, 0x27681F, 0x276909, 0x276A1F, 0x276B09,
    0x276C1F, 0x276D09, 0x276E1F, 0x276F09, 0x27701F, 0x277109, 0x27721F, 0x277309, 0x27741F, 0x277509,
    0x277601, 0x279402, 0x27C51F, 0x27C609, 0x27C702, 0x27E61F, 0x27E709, 0x27E81F, 0x27E909, 0x27EA1F,
    0x27EB09, 0x27EC1F, 0x27ED09, 0x27EE1F, 0x27EF09, 0x27F002, 0x29831F, 0x298409, 0x29851F, 0x298609,
    0x29871F, 0x298809, 0x29891F, 0x298A09, 0x298B1F, 0x298C09, 0x298D1F, 0x298E09, 0x298F1F, 0x299009,
    0x29911F, 0x299209, 0x29931F, 0x299409, 0x29951F, 0x299609, 0x29971F, 0x299809, 0x299902, 0x29D81F,
    0x29D909, 0x29DA1F, 0x29DB09, 0x29DC02, 0x29FC1F, 0x29FD09, 0x29FE02, 0x2B5501, 0x2B5A02, 0x2B7400,
    0x2B7602, 0x2B9600, 0x2B9702, 0x2C2F00, 0x2C3002, 0x2C5F00, 0x2C6002, 0x2CEF0A, 0x2CF202, 0x2CF400,
    0x2CF90F, 0x2CFA04, 0x2CFD02, 0x2CFE0F, 0x2CFF04, 0x2D0002, 0x2D2600, 0x2D2702, 0x2D2800, 0x2D2D02,
    0x2D2E00, 0x2D3002, 0x2D6800, 0x2D6F02, 0x2D7004, 0x2D7100, 0x2D7F0A, 0x2D8002, 0x2D9700, 0x2DA002,
    0x2DA700, 0x2DA802, 0x2DAF00, 0x2DB002, 0x2DB700, 0x2DB802, 0x2DBF00, 0x2DC002, 0x2DC700, 0x2DC802,
    0x2DCF00, 0x2DD002, 0x2DD700, 0x2DD802, 0x2DDF00, 0x2DE00A, 0x2E0022, 0x2E0E04, 0x2E1602, 0x2E1704,
    0x2E181F, 0x2E1904, 0x2E1A02, 0x2E1C22, 0x2E1E02, 0x2E2022, 0x2E221F, 0x2E2309, 0x2E241F, 0x2E2509,
    0x2E261F, 0x2E2709, 0x2E281F, 0x2E2909, 0x2E2A04, 0x2E2E0F, 0x2E2F02, 0x2E3004, 0x2E3202, 0x2E3304,
    0x2E3502, 0x2E3A03, 0x2E3C04, 0x2E3F02, 0x2E4004, 0x2E421F, 0x2E4304, 0x2E4B02, 0x2E4C04, 0x2E4D02,
    0x2E4E04, 0x2E5002, 0x2E5300, 0x2E8015, 0x2E9A00, 0x2E9B15, 0x2EF400, 0x2F0015, 0x2FD600, 0x2FF015,
    0x2FFC00, 0x300004, 0x300109, 0x300315, 0x30051D, 0x300615, 0x30081F, 0x300909, 0x300A1F, 0x300B09,
    0x300C1F, 0x300D09, 0x300E1F, 0x300F09, 0x30101F, 0x301109, 0x301215, 0x30141F, 0x301509, 0x30161F,
    0x301709, 0x30181F, 0x301909, 0x301A1F, 0x301B09, 0x301C1D, 0x301D1F, 0x301E09, 0x302015, 0x302A0A,
    0x303015, 0x30350A, 0x303615, 0x303B1D, 0x303D15, 0x304000, 0x304108, 0x304215, 0x304308, 0x304415,
    0x304508, 0x304615, 0x304708, 0x304815, 0x304908, 0x304A15, 0x306308, 0x306415, 0x308308, 0x308415,
    0x308508, 0x308615, 0x308708, 0x308815, 0x308E08, 0x308F15, 0x309508, 0x309700, 0x30990A, 0x309B1D,
    0x309F15, 0x30A01D, 0x30A108, 0x30A215, 0x30A308, 0x30A415, 0x30A508, 0x30A615, 0x30A708, 0x30A815,
    0x30A908, 0x30AA15, 0x30C308, 0x30C415, 0x30E308, 0x30E415, 0x30E508, 0x30E615, 0x30E708, 0x30E815,
    0x30EE08, 0x30EF15, 0x30F508, 0x30F715, 0x30FB1D, 0x30FC08, 0x30FD1D, 0x30FF15, 0x310000, 0x310515,
    0x313000, 0x313115, 0x318F00, 0x319015, 0x31E400, 0x31F008, 0x320015, 0x321F00, 0x322015, 0x324801,
    0x325015, 0x4DC002, 0x4E0015, 0xA0151D, 0xA01615, 0xA48D00, 0xA49015, 0xA4C700, 0xA4D002, 0xA4FE04,
    0xA50002, 0xA60D04, 0xA60E0F, 0xA60F04, 0xA61002, 0xA6201E, 0xA62A02, 0xA62C00, 0xA64002, 0xA66F0A,
    0xA67302, 0xA6740A, 0xA67E02, 0xA69E0A, 0xA6A002, 0xA6F00A, 0xA6F202, 0xA6F304, 0xA6F800, 0xA70002,
    0xA7C000, 0xA7C202, 0xA7CB00, 0xA7F502, 0xA8020A, 0xA80302, 0xA8060A, 0xA80702, 0xA80B0A, 0xA80C02,
    0xA8230A, 0xA82802, 0xA82C0A, 0xA82D00, 0xA83002, 0xA83820, 0xA83902, 0xA83A00, 0xA84002, 0xA87405,
    0xA8760F, 0xA87800, 0xA8800A, 0xA88202, 0xA8B40A, 0xA8C600, 0xA8CE04, 0xA8D01E, 0xA8DA00, 0xA8E00A,
    0xA8F202, 0xA8FC05, 0xA8FD02, 0xA8FF0A, 0xA9001E, 0xA90A02, 0xA9260A, 0xA92E04, 0xA93002, 0xA9470A,
    0xA95400, 0xA95F02, 0xA96018, 0xA97D00, 0xA9800A, 0xA98402, 0xA9B30A, 0xA9C102, 0xA9C704, 0xA9CA02,
    0xA9CE00, 0xA9CF02, 0xA9D01E, 0xA9DA00, 0xA9DE02, 0xA9E024, 0xA9F01E, 0xA9FA24, 0xA9FF00, 0xAA0002,
    0xAA290A, 0xAA3700, 0xAA4002, 0xAA430A, 0xAA4402, 0xAA4C0A, 0xAA4E00, 0xAA501E, 0xAA5A00, 0xAA5C02,
    0xAA5D04, 0xAA6024, 0xAAC300, 0xAADB24, 0xAAE002, 0xAAEB0A, 0xAAF004, 0xAAF202, 0xAAF50A, 0xAAF700,
    0xAB0102, 0xAB0700, 0xAB0902, 0xAB0F00, 0xAB1102, 0xAB1700, 0xAB2002, 0xAB2700, 0xAB2802, 0xAB2F00,
    0xAB3002, 0xAB6C00, 0xAB7002, 0xABE30A, 0xABEB04, 0xABEC0A, 0xABEE00, 0xABF01E, 0xABFA00, 0xD7B01A,
    0xD7C700, 0xD7CB19, 0xD7FC00, 0xD80025, 0xE00000, 0xF90015, 0xFB0002, 0xFB0700, 0xFB1302, 0xFB1800,
    0xFB1D13, 0xFB1E0A, 0xFB1F13, 0xFB2902, 0xFB2A13, 0xFB3700, 0xFB3813, 0xFB3D00, 0xFB3E13, 0xFB3F00,
    0xFB4013, 0xFB4200, 0xFB4313, 0xFB4500, 0xFB4613, 0xFB5002, 0xFBC200, 0xFBD302, 0xFD3E09, 0xFD3F1F,
    0xFD4000, 0xFD5002, 0xFD9000, 0xFD9202, 0xFDC800, 0xFDF002, 0xFDFC20, 0xFDFD02, 0xFDFE00, 0xFE000A,
    0xFE1017, 0xFE1109, 0xFE1317, 0xFE150F, 0xFE171F, 0xFE1809, 0xFE1916, 0xFE1A00, 0xFE200A, 0xFE3015,
    0xFE351F, 0xFE3609, 0xFE371F, 0xFE3809, 0xFE391F, 0xFE3A09, 0xFE3B1F, 0xFE3C09, 0xFE3D1F, 0xFE3E09,
    0xFE3F1F, 0xFE4009, 0xFE411F, 0xFE4209, 0xFE431F, 0xFE4409, 0xFE4515, 0xFE471F, 0xFE4809, 0xFE4915,
    0xFE5009, 0xFE5115, 0xFE5209, 0xFE5300, 0xFE541D, 0xFE560F, 0xFE5815, 0xFE591F, 0xFE5A09, 0xFE5B1F,
    0xFE5C09, 0xFE5D1F, 0xFE5E09, 0xFE5F15, 0xFE6700, 0xFE6815, 0xFE6921, 0xFE6A20, 0xFE6B15, 0xFE6C00,
    0xFE7002, 0xFE7500, 0xFE7602, 0xFEFD00, 0xFEFF28, 0xFF0000, 0xFF010F, 0xFF0215, 0xFF0421, 0xFF0520,
    0xFF0615, 0xFF081F, 0xFF0909, 0xFF0A15, 0xFF0C09, 0xFF0D15, 0xFF0E09, 0xFF0F15, 0xFF1A1D, 0xFF1C15,
    0xFF1F0F, 0xFF2015, 0xFF3B1F, 0xFF3C15, 0xFF3D09, 0xFF3E15, 0xFF5B1F, 0xFF5C15, 0xFF5D09, 0xFF5E15,
    0xFF5F1F, 0xFF6009, 0xFF621F, 0xFF6309, 0xFF651D, 0xFF6615, 0xFF6708, 0xFF7115, 0xFF9E1D, 0xFFA015,
    0xFFBF00, 0xFFC215, 0xFFC800, 0xFFCA15, 0xFFD000, 0xFFD215, 0xFFD800, 0xFFDA15, 0xFFDD00, 0xFFE020,
    0xFFE121, 0xFFE215, 0xFFE521, 0xFFE700, 0xFFE802, 0xFFEF00, 0xFFF90A, 0xFFFC07, 0xFFFD01, 0xFFFE00,
    0x1000002, 0x1000C00, 0x1000D02, 0x1002700, 0x1002802, 0x1003B00, 0x1003C02, 0x1003E00, 0x1003F02, 0x1004E00,
    0x1005002, 0x1005E00, 0x1008002, 0x100FB00, 0x1010004, 0x1010300, 0x1010702, 0x1013400, 0x1013702, 0x1018F00,
    0x1019002, 0x1019D00, 0x101A002, 0x101A100, 0x101D002, 0x101FD0A, 0x101FE00, 0x1028002, 0x1029D00, 0x102A002,
    0x102D100, 0x102E00A, 0x102E102, 0x102FC00, 0x1030002, 0x1032400, 0x1032D02, 0x1034B00, 0x1035002, 0x103760A,
    0x1037B00, 0x1038002, 0x1039E00, 0x1039F04, 0x103A002, 0x103C400, 0x103C802, 0x103D004, 0x103D102, 0x103D600,
    0x1040002, 0x1049E00, 0x104A01E, 0x104AA00, 0x104B002, 0x104D400, 0x104D802, 0x104FC00, 0x1050002, 0x1052800,
    0x1053002, 0x1056400, 0x1056F02, 0x1057000, 0x1060002, 0x1073700, 0x1074002, 0x1075600, 0x1076002, 0x1076800,
    0x1080002, 0x1080600, 0x1080802, 0x1080900, 0x1080A02, 0x1083600, 0x1083702, 0x1083900, 0x1083C02, 0x1083D00,
    0x1083F02, 0x1085600, 0x1085704, 0x1085802, 0x1089F00, 0x108A702, 0x108B000, 0x108E002, 0x108F300, 0x108F402,
    0x108F600, 0x108FB02, 0x1091C00, 0x1091F04, 0x1092002, 0x1093A00, 0x1093F02, 0x1094000, 0x1098002, 0x109B800,
    0x109BC02, 0x109D000, 0x109D202, 0x10A010A, 0x10A0400, 0x10A050A, 0x10A0700, 0x10A0C0A, 0x10A1002, 0x10A1400,
    0x10A1502, 0x10A1800, 0x10A1902, 0x10A3600, 0x10A380A, 0x10A3B00, 0x10A3F0A, 0x10A4002, 0x10A4900, 0x10A5004,
    0x10A5802, 0x10A5900, 0x10A6002, 0x10AA000, 0x10AC002, 0x10AE50A, 0x10AE700, 0x10AEB02, 0x10AF004, 0x10AF616,
    0x10AF700, 0x10B0002, 0x10B3600, 0x10B3904, 0x10B4002, 0x10B5600, 0x10B5802, 0x10B7300, 0x10B7802, 0x10B9200,
    0x10B9902, 0x10B9D00, 0x10BA902, 0x10BB000, 0x10C0002, 0x10C4900, 0x10C8002, 0x10CB300, 0x10CC002, 0x10CF300,
    0x10CFA02, 0x10D240A, 0x10D2800, 0x10D301E, 0x10D3A00, 0x10E6002, 0x10E7F00, 0x10E8002, 0x10EAA00, 0x10EAB0A,
    0x10EAD04, 0x10EAE00, 0x10EB002, 0x10EB200, 0x10F0002, 0x10F2800, 0x10F3002, 0x10F460A, 0x10F5102, 0x10F5A00,
    0x10FB002, 0x10FCC00, 0x10FE002, 0x10FF700, 0x110000A, 0x1100302, 0x110380A, 0x1104704, 0x1104902, 0x1104E00,
    0x1105202, 0x110661E, 0x1107000, 0x1107F0A, 0x1108302, 0x110B00A, 0x110BB02, 0x110BE04, 0x110C200, 0x110CD02,
    0x110CE00, 0x110D002, 0x110E900, 0x110F01E, 0x110FA00, 0x111000A, 0x1110302, 0x111270A, 0x1113500, 0x111361E,
    0x1114004, 0x1114402, 0x111450A, 0x1114702, 0x1114800, 0x1115002, 0x111730A, 0x1117402, 0x1117505, 0x1117602,
    0x1117700, 0x111800A, 0x1118302, 0x111B30A, 0x111C102, 0x111C504, 0x111C702, 0x111C804, 0x111C90A, 0x111CD02,
    0x111CE0A, 0x111D01E, 0x111DA02, 0x111DB05, 0x111DC02, 0x111DD04, 0x111E000, 0x111E102, 0x111F500, 0x1120002,
    0x1121200, 0x1121302, 0x1122C0A, 0x1123804, 0x1123A02, 0x1123B04, 0x1123D02, 0x1123E0A, 0x1123F00, 0x1128002,
    0x1128700, 0x1128802, 0x1128900, 0x1128A02, 0x1128E00, 0x1128F02, 0x1129E00, 0x1129F02, 0x112A904, 0x112AA00,
    0x112B002, 0x112DF0A, 0x112EB00, 0x112F01E, 0x112FA00, 0x113000A, 0x1130400, 0x1130502, 0x1130D00, 0x1130F02,
    0x1131100, 0x1131302, 0x1132900, 0x1132A02, 0x1133100, 0x1133202, 0x1133400, 0x1133502, 0x1133A00, 0x1133B0A,
    0x1133D02, 0x1133E0A, 0x1134500, 0x113470A, 0x1134900, 0x1134B0A, 0x1134E00, 0x1135002, 0x1135100, 0x113570A,
    0x1135800, 0x1135D02, 0x113620A, 0x1136400, 0x113660A, 0x1136D00, 0x113700A, 0x1137500, 0x1140002, 0x114350A,
    0x1144702, 0x1144B04, 0x1144F02, 0x114501E, 0x1145A04, 0x1145C00, 0x1145D02, 0x1145E0A, 0x1145F02, 0x1146200,
    0x1148002, 0x114B00A, 0x114C402, 0x114C800, 0x114D01E, 0x114DA00, 0x1158002, 0x115AF0A, 0x115B600, 0x115B80A,
    0x115C105, 0x115C204, 0x115C40F, 0x115C602, 0x115C904, 0x115D802, 0x115DC0A, 0x115DE00, 0x1160002, 0x116300A,
    0x1164104, 0x1164302, 0x1164500, 0x116501E, 0x1165A00, 0x1166005, 0x1166D00, 0x1168002, 0x116AB0A, 0x116B802,
    0x116B900, 0x116C01E, 0x116CA00, 0x1170024, 0x1171B00, 0x1171D24, 0x1172C00, 0x117301E, 0x1173A24, 0x1173C04,
    0x1173F24, 0x1174000, 0x1180002, 0x1182C0A, 0x1183B02, 0x1183C00, 0x118A002, 0x118E01E, 0x118EA02, 0x118F300,
    0x118FF02, 0x1190700, 0x1190902, 0x1190A00, 0x1190C02, 0x1191400, 0x1191502, 0x1191700, 0x1191802, 0x119300A,
    0x1193600, 0x119370A, 0x1193900, 0x1193B0A, 0x1193F02, 0x119400A, 0x1194102, 0x119420A, 0x1194404, 0x1194700,
    0x119501E, 0x1195A00, 0x119A002, 0x119A800, 0x119AA02, 0x119D10A, 0x119D800, 0x119DA0A, 0x119E102, 0x119E205,
    0x119E302, 0x119E40A, 0x119E500, 0x11A0002, 0x11A010A, 0x11A0B02, 0x11A330A, 0x11A3A02, 0x11A3B0A, 0x11A3F05,
    0x11A4002, 0x11A4104, 0x11A4505, 0x11A4602, 0x11A470A, 0x11A4800, 0x11A5002, 0x11A510A, 0x11A5C02, 0x11A8A0A,
    0x11A9A04, 0x11A9D02, 0x11A9E05, 0x11AA104, 0x11AA300, 0x11AC002, 0x11AF900, 0x11C0002, 0x11C0900, 0x11C0A02,
    0x11C2F0A, 0x11C3700, 0x11C380A, 0x11C4002, 0x11C4104, 0x11C4600, 0x11C501E, 0x11C5A02, 0x11C6D00, 0x11C7005,
    0x11C710F, 0x11C7202, 0x11C9000, 0x11C920A, 0x11CA800, 0x11CA90A, 0x11CB700, 0x11D0002, 0x11D0700, 0x11D0802,
    0x11D0A00, 0x11D0B02, 0x11D310A, 0x11D3700, 0x11D3A0A, 0x11D3B00, 0x11D3C0A, 0x11D3E00, 0x11D3F0A, 0x11D4602,
    0x11D470A, 0x11D4800, 0x11D501E, 0x11D5A00, 0x11D6002, 0x11D6600, 0x11D6702, 0x11D6900, 0x11D6A02, 0x11D8A0A,
    0x11D8F00, 0x11D900A, 0x11D9200, 0x11D930A, 0x11D9802, 0x11D9900, 0x11DA01E, 0x11DAA00, 0x11EE002, 0x11EF30A,
    0x11EF702, 0x11EF900, 0x11FB002, 0x11FB100, 0x11FC002, 0x11FDD20, 0x11FE102, 0x11FF200, 0x11FFF04, 0x1200002,
    0x1239A00, 0x1240002, 0x1246F00, 0x1247004, 0x1247500, 0x1248002, 0x1254400, 0x1300002, 0x132581F, 0x1325B09,
    0x1325E02, 0x1328209, 0x1328302, 0x132861F, 0x1328709, 0x132881F, 0x1328909, 0x1328A02, 0x133791F, 0x1337A09,
    0x1337C02, 0x1342F00, 0x1343010, 0x134371F, 0x1343809, 0x1343900, 0x1440002, 0x145CE1F, 0x145CF09, 0x145D002,
    0x1464700, 0x1680002, 0x16A3900, 0x16A4002, 0x16A5F00, 0x16A601E, 0x16A6A00, 0x16A6E04, 0x16A7000, 0x16AD002,
    0x16AEE00, 0x16AF00A, 0x16AF504, 0x16AF600, 0x16B0002, 0x16B300A, 0x16B3704, 0x16B3A02, 0x16B4404, 0x16B4502,
    0x16B4600, 0x16B501E, 0x16B5A00, 0x16B5B02, 0x16B6200, 0x16B6302, 0x16B7800, 0x16B7D02, 0x16B9000, 0x16E4002,
    0x16E9704, 0x16E9902, 0x16E9B00, 0x16F0002, 0x16F4B00, 0x16F4F0A, 0x16F5002, 0x16F510A, 0x16F8800, 0x16F8F0A,
    0x16F9302, 0x16FA000, 0x16FE01D, 0x16FE410, 0x16FE500, 0x16FF00A, 0x16FF200, 0x1700015, 0x187F800, 0x1880015,
    0x18B0002, 0x18CD600, 0x18D0015, 0x18D0900, 0x1B00015, 0x1B11F00, 0x1B15008, 0x1B15300, 0x1B16408, 0x1B16800,
    0x1B17015, 0x1B2FC00, 0x1BC0002, 0x1BC6B00, 0x1BC7002, 0x1BC7D00, 0x1BC8002, 0x1BC8900, 0x1BC9002, 0x1BC9A00,
    0x1BC9C02, 0x1BC9D0A, 0x1BC9F04, 0x1BCA00A, 0x1BCA400, 0x1D00002, 0x1D0F600, 0x1D10002, 0x1D12700, 0x1D12902,
    0x1D1650A, 0x1D16A02, 0x1D16D0A, 0x1D18302, 0x1D1850A, 0x1D18C02, 0x1D1AA0A, 0x1D1AE02, 0x1D1E900, 0x1D20002,
    0x1D2420A, 0x1D24502, 0x1D24600, 0x1D2E002, 0x1D2F400, 0x1D30002, 0x1D35700, 0x1D36002, 0x1D37900, 0x1D40002,
    0x1D45500, 0x1D45602, 0x1D49D00, 0x1D49E02, 0x1D4A000, 0x1D4A202, 0x1D4A300, 0x1D4A502, 0x1D4A700, 0x1D4A902,
    0x1D4AD00, 0x1D4AE02, 0x1D4BA00, 0x1D4BB02, 0x1D4BC00, 0x1D4BD02, 0x1D4C400, 0x1D4C502, 0x1D50600, 0x1D50702,
    0x1D50B00, 0x1D50D02, 0x1D51500, 0x1D51602, 0x1D51D00, 0x1D51E02, 0x1D53A00, 0x1D53B02, 0x1D53F00, 0x1D54002,
    0x1D54500, 0x1D54602, 0x1D54700, 0x1D54A02, 0x1D55100, 0x1D55202, 0x1D6A600, 0x1D6A802, 0x1D7CC00, 0x1D7CE1E,
    0x1D80002, 0x1DA000A, 0x1DA3702, 0x1DA3B0A, 0x1DA6D02, 0x1DA750A, 0x1DA7602, 0x1DA840A, 0x1DA8502, 0x1DA8704,
    0x1DA8B02, 0x1DA8C00, 0x1DA9B0A, 0x1DAA000, 0x1DAA10A, 0x1DAB000, 0x1E0000A, 0x1E00700, 0x1E0080A, 0x1E01900,
    0x1E01B0A, 0x1E02200, 0x1E0230A, 0x1E02500, 0x1E0260A, 0x1E02B00, 0x1E10002, 0x1E12D00, 0x1E1300A, 0x1E13702,
    0x1E13E00, 0x1E1401E, 0x1E14A00, 0x1E14E02, 0x1E15000, 0x1E2C002, 0x1E2EC0A, 0x1E2F01E, 0x1E2FA00, 0x1E2FF21,
    0x1E30000, 0x1E80002, 0x1E8C500, 0x1E8C702, 0x1E8D00A, 0x1E8D700, 0x1E90002, 0x1E9440A, 0x1E94B02, 0x1E94C00,
    0x1E9501E, 0x1E95A00, 0x1E95E1F, 0x1E96000, 0x1EC7102, 0x1ECAC20, 0x1ECAD02, 0x1ECB020, 0x1ECB102, 0x1ECB500,
    0x1ED0102, 0x1ED3E00, 0x1EE0002, 0x1EE0400, 0x1EE0502, 0x1EE2000, 0x1EE2102, 0x1EE2300, 0x1EE2402, 0x1EE2500,
    0x1EE2702, 0x1EE2800, 0x1EE2902, 0x1EE3300, 0x1EE3402, 0x1EE3800, 0x1EE3902, 0x1EE3A00, 0x1EE3B02, 0x1EE3C00,
    0x1EE4202, 0x1EE4300, 0x1EE4702, 0x1EE4800, 0x1EE4902, 0x1EE4A00, 0x1EE4B02, 0x1EE4C00, 0x1EE4D02, 0x1EE5000,
    0x1EE5102, 0x1EE5300, 0x1EE5402, 0x1EE5500, 0x1EE5702, 0x1EE5800, 0x1EE5902, 0x1EE5A00, 0x1EE5B02, 0x1EE5C00,
    0x1EE5D02, 0x1EE5E00, 0x1EE5F02, 0x1EE6000, 0x1EE6102, 0x1EE6300, 0x1EE6402, 0x1EE6500, 0x1EE6702, 0x1EE6B00,
    0x1EE6C02, 0x1EE7300, 0x1EE7402, 0x1EE7800, 0x1EE7902, 0x1EE7D00, 0x1EE7E02, 0x1EE7F00, 0x1EE8002, 0x1EE8A00,
    0x1EE8B02, 0x1EE9C00, 0x1EEA102, 0x1EEA400, 0x1EEA502, 0x1EEAA00, 0x1EEAB02, 0x1EEBC00, 0x1EEF002, 0x1EEF200,
    0x1F00015, 0x1F10001, 0x1F10D15, 0x1F11001, 0x1F12E02, 0x1F13001, 0x1F16A02, 0x1F16D15, 0x1F17001, 0x1F1AD15,
    0x1F1E623, 0x1F20015, 0x1F3850D, 0x1F38615, 0x1F39C02, 0x1F39E15, 0x1F3B502, 0x1F3B715, 0x1F3BC02, 0x1F3BD15,
    0x1F3C20D, 0x1F3C515, 0x1F3C70D, 0x1F3C815, 0x1F3CA0D, 0x1F3CD15, 0x1F3FB0E, 0x1F40015, 0x1F4420D, 0x1F44415,
    0x1F4460D, 0x1F45115, 0x1F4660D, 0x1F47915, 0x1F47C0D, 0x1F47D15, 0x1F4810D, 0x1F48415, 0x1F4850D, 0x1F48815,
    0x1F48F0D, 0x1F49015, 0x1F4910D, 0x1F49215, 0x1F4A002, 0x1F4A115, 0x1F4A202, 0x1F4A315, 0x1F4A402, 0x1F4A515,
    0x1F4AA0D, 0x1F4AB15, 0x1F4AF02, 0x1F4B015, 0x1F4B102, 0x1F4B315, 0x1F50002, 0x1F50715, 0x1F51702, 0x1F52515,
    0x1F53202, 0x1F54A15, 0x1F5740D, 0x1F57615, 0x1F57A0D, 0x1F57B15, 0x1F5900D, 0x1F59115, 0x1F5950D, 0x1F59715,
    0x1F5D402, 0x1F5DC15, 0x1F5F402, 0x1F5FA15, 0x1F6450D, 0x1F64815, 0x1F64B0D, 0x1F65002, 0x1F67622, 0x1F6791D,
    0x1F67C02, 0x1F68015, 0x1F6A30D, 0x1F6A415, 0x1F6B40D, 0x1F6B715, 0x1F6C00D, 0x1F6C115, 0x1F6CC0D, 0x1F6CD15,
    0x1F70002, 0x1F77415, 0x1F78002, 0x1F7D515, 0x1F80002, 0x1F80C15, 0x1F81002, 0x1F84815, 0x1F85002, 0x1F85A15,
    0x1F86002, 0x1F88815, 0x1F89002, 0x1F8AE15, 0x1F90002, 0x1F90C0D, 0x1F90D15, 0x1F90F0D, 0x1F91015, 0x1F9180D,
    0x1F92015, 0x1F9260D, 0x1F92715, 0x1F9300D, 0x1F93A15, 0x1F93C0D, 0x1F93F15, 0x1F9770D, 0x1F97815, 0x1F9B50D,
    0x1F9B715, 0x1F9B80D, 0x1F9BA15, 0x1F9BB0D, 0x1F9BC15, 0x1F9CD0D, 0x1F9D015, 0x1F9D10D, 0x1F9DE15, 0x1FA0002,
    0x1FA5415, 0x1FB0002, 0x1FB9300, 0x1FB9402, 0x1FBCB00, 0x1FBF01E, 0x1FBFA00, 0x1FC0015, 0x1FFFE00, 0x2000015,
    0x2FFFE00, 0x3000015, 0x3FFFE00, 0xE00010A, 0xE000200, 0xE00200A, 0xE008000, 0xE01000A, 0xE01F000,
];

static LB_OPCP_FWH_RANGES: [u32; 29] = [
    0x2329, 0x3008, 0x300A, 0x300C, 0x300E, 0x3010, 0x3014, 0x3016, 0x3018, 0x301A,
    0x301D, 0xFE17, 0xFE35, 0xFE37, 0xFE39, 0xFE3B, 0xFE3D, 0xFE3F, 0xFE41, 0xFE43,
    0xFE47, 0xFE59, 0xFE5B, 0xFE5D, 0xFF08, 0xFF3B, 0xFF5B, 0xFF5F, 0xFF62,
];

static LB_EXTPICT_CN_RANGES: [u32; 68] = [
    0x8001F02C, 0x1F02F, 0x8001F094, 0x1F09F, 0x8001F0AF, 0x1F0B0, 0x1F0C0, 0x1F0D0, 0x8001F0F6, 0x1F0FF,
    0x8001F1AE, 0x1F1E5, 0x8001F203, 0x1F20F, 0x8001F23C, 0x1F23F, 0x8001F249, 0x1F24F, 0x8001F252, 0x1F25F,
    0x8001F266, 0x1F2FF, 0x8001F6D8, 0x1F6DF, 0x8001F6ED, 0x1F6EF, 0x8001F6FD, 0x1F6FF, 0x8001F774, 0x1F77F,
    0x8001F7D9, 0x1F7DF, 0x8001F7EC, 0x1F7FF, 0x8001F80C, 0x1F80F, 0x8001F848, 0x1F84F, 0x8001F85A, 0x1F85F,
    0x8001F888, 0x1F88F, 0x8001F8AE, 0x1F8AF, 0x8001F8B2, 0x1F8FF, 0x1F979, 0x1F9CC, 0x8001FA54, 0x1FA5F,
    0x8001FA6E, 0x1FA6F, 0x8001FA75, 0x1FA77, 0x8001FA7B, 0x1FA7F, 0x8001FA87, 0x1FA8F, 0x8001FAA9, 0x1FAAF,
    0x8001FAB7, 0x1FABF, 0x8001FAC3, 0x1FACF, 0x8001FAD7, 0x1FAFF, 0x8001FC00, 0x1FFFD,
];

static LB_SA_MARK_RANGES: [u32; 47] = [
    0xE31, 0x80000E34, 0xE3A, 0x80000E47, 0xE4E, 0xEB1, 0x80000EB4, 0xEBC, 0x80000EC8, 0xECD,
    0x8000102B, 0x103E, 0x80001056, 0x1059, 0x8000105E, 0x1060, 0x80001062, 0x1064, 0x80001067, 0x106D,
    0x80001071, 0x1074, 0x80001082, 0x108D, 0x108F, 0x8000109A, 0x109D, 0x800017B4, 0x17D3, 0x17DD,
    0x80001A55, 0x1A5E, 0x80001A60, 0x1A7C, 0xA9E5, 0x8000AA7B, 0xAA7D, 0xAAB0, 0x8000AAB2, 0xAAB4,
    0x8000AAB7, 0xAAB8, 0x8000AABE, 0xAABF, 0xAAC1, 0x8001171D, 0x1172B,
];

static VO_TRANS: [u32; 264] = [
    0x0, 0xA703, 0xA800, 0xA903, 0xAA00, 0xAE03, 0xAF00, 0xB103, 0xB200, 0xBC03,
    0xBF00, 0xD703, 0xD800, 0xF703, 0xF800, 0x2EA03, 0x2EC00, 0x110003, 0x120000, 0x140103,
    0x168000, 0x18B003, 0x190000, 0x201603, 0x201700, 0x202003, 0x202200, 0x203003, 0x203200, 0x203B03,
    0x203D00, 0x204203, 0x204300, 0x204703, 0x204A00, 0x205103, 0x205200, 0x206503, 0x206600, 0x20DD03,
    0x20E100, 0x20E203, 0x20E500, 0x210003, 0x210200, 0x210303, 0x210A00, 0x210F03, 0x211000, 0x211303,
    0x211500, 0x211603, 0x211800, 0x211E03, 0x212400, 0x212503, 0x212600, 0x212703, 0x212800, 0x212903,
    0x212A00, 0x212E03, 0x212F00, 0x213503, 0x214000, 0x214503, 0x214B00, 0x214C03, 0x214E00, 0x214F03,
    0x218A00, 0x218C03, 0x219000, 0x221E03, 0x221F00, 0x223403, 0x223600, 0x230003, 0x230800, 0x230C03,
    0x232000, 0x232403, 0x232901, 0x232B03, 0x232C00, 0x237D03, 0x239B00, 0x23BE03, 0x23CE00, 0x23CF03,
    0x23D000, 0x23D103, 0x23DC00, 0x23E203, 0x242300, 0x242403, 0x250000, 0x25A003, 0x261A00, 0x262003,
    0x276800, 0x277603, 0x279400, 0x2B1203, 0x2B3000, 0x2B5003, 0x2B5A00, 0x2B9703, 0x2B9800, 0x2BB803,
    0x2BD200, 0x2BD303, 0x2BEC00, 0x2BF003, 0x2C0000, 0x2E5003, 0x2E5200, 0x2E8003, 0x300102, 0x300303,
    0x300801, 0x301203, 0x301401, 0x302003, 0x303001, 0x303103, 0x304102, 0x304203, 0x304302, 0x304403,
    0x304502, 0x304603, 0x304702, 0x304803, 0x304902, 0x304A03, 0x306302, 0x306403, 0x308302, 0x308403,
    0x308502, 0x308603, 0x308702, 0x308803, 0x308E02, 0x308F03, 0x309502, 0x309703, 0x309B02, 0x309D03,
    0x30A001, 0x30A102, 0x30A203, 0x30A302, 0x30A403, 0x30A502, 0x30A603, 0x30A702, 0x30A803, 0x30A902,
    0x30AA03, 0x30C302, 0x30C403, 0x30E302, 0x30E403, 0x30E502, 0x30E603, 0x30E702, 0x30E803, 0x30EE02,
    0x30EF03, 0x30F502, 0x30F703, 0x30FC01, 0x30FD03, 0x312702, 0x312803, 0x31F002, 0x320003, 0x32FF02,
    0x335803, 0x337B02, 0x338003, 0xA4D000, 0xA96003, 0xA98000, 0xAC0003, 0xD80000, 0xE00003, 0xFB0000,
    0xFE1003, 0xFE2000, 0xFE3003, 0xFE4900, 0xFE5002, 0xFE5303, 0xFE5800, 0xFE5901, 0xFE5F03, 0xFE6300,
    0xFE6703, 0xFE7000, 0xFF0102, 0xFF0203, 0xFF0801, 0xFF0A03, 0xFF0C02, 0xFF0D00, 0xFF0E02, 0xFF0F03,
    0xFF1A01, 0xFF1C00, 0xFF1F02, 0xFF2003, 0xFF3B01, 0xFF3C03, 0xFF3D01, 0xFF3E03, 0xFF3F01, 0xFF4003,
    0xFF5B01, 0xFF6100, 0xFFE003, 0xFFE301, 0xFFE403, 0xFFE800, 0xFFF003, 0xFFF900, 0xFFFC03, 0xFFFE00,
    0x1098003, 0x109A000, 0x1158003, 0x1160000, 0x11A0003, 0x11AB000, 0x1300003, 0x1344000, 0x1440003, 0x1468000,
    0x16FE003, 0x18D9000, 0x1B00003, 0x1B30000, 0x1D00003, 0x1D20000, 0x1D2E003, 0x1D38000, 0x1D80003, 0x1DAB000,
    0x1F00003, 0x1F20002, 0x1F20203, 0x1F80000, 0x1F90003, 0x1FB0000, 0x2000003, 0x2FFFE00, 0x3000003, 0x3FFFE00,
    0xF000003, 0xFFFFE00, 0x10000003, 0x10FFFE00,
];

static CE_PACKED_RANGES: [u32; 44] = [
    0x80000958, 0x95F, 0x800009DC, 0x9DD, 0x9DF, 0xA33, 0xA36, 0x80000A59, 0xA5B, 0xA5E,
    0x80000B5C, 0xB5D, 0xF43, 0xF4D, 0xF52, 0xF57, 0xF5C, 0xF69, 0xF76, 0xF78,
    0xF93, 0xF9D, 0xFA2, 0xFA7, 0xFAC, 0xFB9, 0x2ADC, 0xFB1D, 0xFB1F, 0x8000FB2A,
    0xFB36, 0x8000FB38, 0xFB3C, 0xFB3E, 0x8000FB40, 0xFB41, 0x8000FB43, 0xFB44, 0x8000FB46, 0xFB4E,
    0x8001D15E, 0x1D164, 0x8001D1BB, 0x1D1C0,
];

static COMPEX_PACKED_RANGES: [u32; 97] = [
    0x80000340, 0x341, 0x80000343, 0x344, 0x374, 0x37E, 0x387, 0x80000958, 0x95F, 0x800009DC,
    0x9DD, 0x9DF, 0xA33, 0xA36, 0x80000A59, 0xA5B, 0xA5E, 0x80000B5C, 0xB5D, 0xF43,
    0xF4D, 0xF52, 0xF57, 0xF5C, 0xF69, 0xF73, 0x80000F75, 0xF76, 0xF78, 0xF81,
    0xF93, 0xF9D, 0xFA2, 0xFA7, 0xFAC, 0xFB9, 0x1F71, 0x1F73, 0x1F75, 0x1F77,
    0x1F79, 0x1F7B, 0x1F7D, 0x1FBB, 0x1FBE, 0x1FC9, 0x1FCB, 0x1FD3, 0x1FDB, 0x1FE3,
    0x1FEB, 0x80001FEE, 0x1FEF, 0x1FF9, 0x1FFB, 0x1FFD, 0x80002000, 0x2001, 0x2126, 0x8000212A,
    0x212B, 0x80002329, 0x232A, 0x2ADC, 0x8000F900, 0xFA0D, 0xFA10, 0xFA12, 0x8000FA15, 0xFA1E,
    0xFA20, 0xFA22, 0x8000FA25, 0xFA26, 0x8000FA2A, 0xFA6D, 0x8000FA70, 0xFAD9, 0xFB1D, 0xFB1F,
    0x8000FB2A, 0xFB36, 0x8000FB38, 0xFB3C, 0xFB3E, 0x8000FB40, 0xFB41, 0x8000FB43, 0xFB44, 0x8000FB46,
    0xFB4E, 0x8001D15E, 0x1D164, 0x8001D1BB, 0x1D1C0, 0x8002F800, 0x2FA1D,
];

static CWKCF_PACKED_RANGES: [u32; 1041] = [
    0x80000041, 0x5A, 0xA0, 0xA8, 0xAA, 0xAD, 0xAF, 0x800000B2, 0xB5, 0x800000B8,
    0xBA, 0x800000BC, 0xBE, 0x800000C0, 0xD6, 0x800000D8, 0xDF, 0x100, 0x102, 0x104,
    0x106, 0x108, 0x10A, 0x10C, 0x10E, 0x110, 0x112, 0x114, 0x116, 0x118,
    0x11A, 0x11C, 0x11E, 0x120, 0x122, 0x124, 0x126, 0x128, 0x12A, 0x12C,
    0x12E, 0x130, 0x80000132, 0x134, 0x136, 0x139, 0x13B, 0x13D, 0x8000013F, 0x141,
    0x143, 0x145, 0x147, 0x80000149, 0x14A, 0x14C, 0x14E, 0x150, 0x152, 0x154,
    0x156, 0x158, 0x15A, 0x15C, 0x15E, 0x160, 0x162, 0x164, 0x166, 0x168,
    0x16A, 0x16C, 0x16E, 0x170, 0x172, 0x174, 0x176, 0x80000178, 0x179, 0x17B,
    0x17D, 0x17F, 0x80000181, 0x182, 0x184, 0x80000186, 0x187, 0x80000189, 0x18B, 0x8000018E,
    0x191, 0x80000193, 0x194, 0x80000196, 0x198, 0x8000019C, 0x19D, 0x8000019F, 0x1A0, 0x1A2,
    0x1A4, 0x800001A6, 0x1A7, 0x1A9, 0x1AC, 0x800001AE, 0x1AF, 0x800001B1, 0x1B3, 0x1B5,
    0x800001B7, 0x1B8, 0x1BC, 0x800001C4, 0x1CD, 0x1CF, 0x1D1, 0x1D3, 0x1D5, 0x1D7,
    0x1D9, 0x1DB, 0x1DE, 0x1E0, 0x1E2, 0x1E4, 0x1E6, 0x1E8, 0x1EA, 0x1EC,
    0x1EE, 0x800001F1, 0x1F4, 0x800001F6, 0x1F8, 0x1FA, 0x1FC, 0x1FE, 0x200, 0x202,
    0x204, 0x206, 0x208, 0x20A, 0x20C, 0x20E, 0x210, 0x212, 0x214, 0x216,
    0x218, 0x21A, 0x21C, 0x21E, 0x220, 0x222, 0x224, 0x226, 0x228, 0x22A,
    0x22C, 0x22E, 0x230, 0x232, 0x8000023A, 0x23B, 0x8000023D, 0x23E, 0x241, 0x80000243,
    0x246, 0x248, 0x24A, 0x24C, 0x24E, 0x800002B0, 0x2B8, 0x800002D8, 0x2DD, 0x800002E0,
    0x2E4, 0x80000340, 0x341, 0x80000343, 0x345, 0x34F, 0x370, 0x372, 0x374, 0x376,
    0x37A, 0x8000037E, 0x37F, 0x80000384, 0x38A, 0x38C, 0x8000038E, 0x38F, 0x80000391, 0x3A1,
    0x800003A3, 0x3AB, 0x3C2, 0x800003CF, 0x3D6, 0x3D8, 0x3DA, 0x3DC, 0x3DE, 0x3E0,
    0x3E2, 0x3E4, 0x3E6, 0x3E8, 0x3EA, 0x3EC, 0x3EE, 0x800003F0, 0x3F2, 0x800003F4,
    0x3F5, 0x3F7, 0x800003F9, 0x3FA, 0x800003FD, 0x42F, 0x460, 0x462, 0x464, 0x466,
    0x468, 0x46A, 0x46C, 0x46E, 0x470, 0x472, 0x474, 0x476, 0x478, 0x47A,
    0x47C, 0x47E, 0x480, 0x48A, 0x48C, 0x48E, 0x490, 0x492, 0x494, 0x496,
    0x498, 0x49A, 0x49C, 0x49E, 0x4A0, 0x4A2, 0x4A4, 0x4A6, 0x4A8, 0x4AA,
    0x4AC, 0x4AE, 0x4B0, 0x4B2, 0x4B4, 0x4B6, 0x4B8, 0x4BA, 0x4BC, 0x4BE,
    0x800004C0, 0x4C1, 0x4C3, 0x4C5, 0x4C7, 0x4C9, 0x4CB, 0x4CD, 0x4D0, 0x4D2,
    0x4D4, 0x4D6, 0x4D8, 0x4DA, 0x4DC, 0x4DE, 0x4E0, 0x4E2, 0x4E4, 0x4E6,
    0x4E8, 0x4EA, 0x4EC, 0x4EE, 0x4F0, 0x4F2, 0x4F4, 0x4F6, 0x4F8, 0x4FA,
    0x4FC, 0x4FE, 0x500, 0x502, 0x504, 0x506, 0x508, 0x50A, 0x50C, 0x50E,
    0x510, 0x512, 0x514, 0x516, 0x518, 0x51A, 0x51C, 0x51E, 0x520, 0x522,
    0x524, 0x526, 0x528, 0x52A, 0x52C, 0x52E, 0x80000531, 0x556, 0x587, 0x61C,
    0x80000675, 0x678, 0x80000958, 0x95F, 0x800009DC, 0x9DD, 0x9DF, 0xA33, 0xA36, 0x80000A59,
    0xA5B, 0xA5E, 0x80000B5C, 0xB5D, 0xE33, 0xEB3, 0x80000EDC, 0xEDD, 0xF0C, 0xF43,
    0xF4D, 0xF52, 0xF57, 0xF5C, 0xF69, 0xF73, 0x80000F75, 0xF79, 0xF81, 0xF93,
    0xF9D, 0xFA2, 0xFA7, 0xFAC, 0xFB9, 0x800010A0, 0x10C5, 0x10C7, 0x10CD, 0x10FC,
    0x8000115F, 0x1160, 0x800013F8, 0x13FD, 0x800017B4, 0x17B5, 0x8000180B, 0x180E, 0x80001C80, 0x1C88,
    0x80001C90, 0x1CBA, 0x80001CBD, 0x1CBF, 0x80001D2C, 0x1D2E, 0x80001D30, 0x1D3A, 0x80001D3C, 0x1D4D,
    0x80001D4F, 0x1D6A, 0x1D78, 0x80001D9B, 0x1DBF, 0x1E00, 0x1E02, 0x1E04, 0x1E06, 0x1E08,
    0x1E0A, 0x1E0C, 0x1E0E, 0x1E10, 0x1E12, 0x1E14, 0x1E16, 0x1E18, 0x1E1A, 0x1E1C,
    0x1E1E, 0x1E20, 0x1E22, 0x1E24, 0x1E26, 0x1E28, 0x1E2A, 0x1E2C, 0x1E2E, 0x1E30,
    0x1E32, 0x1E34, 0x1E36, 0x1E38, 0x1E3A, 0x1E3C, 0x1E3E, 0x1E40, 0x1E42, 0x1E44,
    0x1E46, 0x1E48, 0x1E4A, 0x1E4C, 0x1E4E, 0x1E50, 0x1E52, 0x1E54, 0x1E56, 0x1E58,
    0x1E5A, 0x1E5C, 0x1E5E, 0x1E60, 0x1E62, 0x1E64, 0x1E66, 0x1E68, 0x1E6A, 0x1E6C,
    0x1E6E, 0x1E70, 0x1E72, 0x1E74, 0x1E76, 0x1E78, 0x1E7A, 0x1E7C, 0x1E7E, 0x1E80,
    0x1E82, 0x1E84, 0x1E86, 0x1E88, 0x1E8A, 0x1E8C, 0x1E8E, 0x1E90, 0x1E92, 0x1E94,
    0x80001E9A, 0x1E9B, 0x1E9E, 0x1EA0, 0x1EA2, 0x1EA4, 0x1EA6, 0x1EA8, 0x1EAA, 0x1EAC,
    0x1EAE, 0x1EB0, 0x1EB2, 0x1EB4, 0x1EB6, 0x1EB8, 0x1EBA, 0x1EBC, 0x1EBE, 0x1EC0,
    0x1EC2, 0x1EC4, 0x1EC6, 0x1EC8, 0x1ECA, 0x1ECC, 0x1ECE, 0x1ED0, 0x1ED2, 0x1ED4,
    0x1ED6, 0x1ED8, 0x1EDA, 0x1EDC, 0x1EDE, 0x1EE0, 0x1EE2, 0x1EE4, 0x1EE6, 0x1EE8,
    0x1EEA, 0x1EEC, 0x1EEE, 0x1EF0, 0x1EF2, 0x1EF4, 0x1EF6, 0x1EF8, 0x1EFA, 0x1EFC,
    0x1EFE, 0x80001F08, 0x1F0F, 0x80001F18, 0x1F1D, 0x80001F28, 0x1F2F, 0x80001F38, 0x1F3F, 0x80001F48,
    0x1F4D, 0x1F59, 0x1F5B, 0x1F5D, 0x1F5F, 0x80001F68, 0x1F6F, 0x1F71, 0x1F73, 0x1F75,
    0x1F77, 0x1F79, 0x1F7B, 0x1F7D, 0x80001F80, 0x1FAF, 0x80001FB2, 0x1FB4, 0x80001FB7, 0x1FC4,
    0x80001FC7, 0x1FCF, 0x1FD3, 0x80001FD8, 0x1FDB, 0x80001FDD, 0x1FDF, 0x1FE3, 0x80001FE8, 0x1FEF,
    0x80001FF2, 0x1FF4, 0x80001FF7, 0x1FFE, 0x80002000, 0x200F, 0x2011, 0x2017, 0x80002024, 0x2026,
    0x8000202A, 0x202F, 0x80002033, 0x2034, 0x80002036, 0x2037, 0x203C, 0x203E, 0x80002047, 0x2049,
    0x2057, 0x8000205F, 0x2071, 0x80002074, 0x208E, 0x80002090, 0x209C, 0x20A8, 0x80002100, 0x2103,
    0x80002105, 0x2107, 0x80002109, 0x2113, 0x80002115, 0x2116, 0x80002119, 0x211D, 0x80002120, 0x2122,
    0x2124, 0x2126, 0x2128, 0x8000212A, 0x212D, 0x8000212F, 0x2139, 0x8000213B, 0x2140, 0x80002145,
    0x2149, 0x80002150, 0x217F, 0x2183, 0x2189, 0x8000222C, 0x222D, 0x8000222F, 0x2230, 0x80002329,
    0x232A, 0x80002460, 0x24EA, 0x2A0C, 0x80002A74, 0x2A76, 0x2ADC, 0x80002C00, 0x2C2E, 0x2C60,
    0x80002C62, 0x2C64, 0x2C67, 0x2C69, 0x2C6B, 0x80002C6D, 0x2C70, 0x2C72, 0x2C75, 0x80002C7C,
    0x2C80, 0x2C82, 0x2C84, 0x2C86, 0x2C88, 0x2C8A, 0x2C8C, 0x2C8E, 0x2C90, 0x2C92,
    0x2C94, 0x2C96, 0x2C98, 0x2C9A, 0x2C9C, 0x2C9E, 0x2CA0, 0x2CA2, 0x2CA4, 0x2CA6,
    0x2CA8, 0x2CAA, 0x2CAC, 0x2CAE, 0x2CB0, 0x2CB2, 0x2CB4, 0x2CB6, 0x2CB8, 0x2CBA,
    0x2CBC, 0x2CBE, 0x2CC0, 0x2CC2, 0x2CC4, 0x2CC6, 0x2CC8, 0x2CCA, 0x2CCC, 0x2CCE,
    0x2CD0, 0x2CD2, 0x2CD4, 0x2CD6, 0x2CD8, 0x2CDA, 0x2CDC, 0x2CDE, 0x2CE0, 0x2CE2,
    0x2CEB, 0x2CED, 0x2CF2, 0x2D6F, 0x2E9F, 0x2EF3, 0x80002F00, 0x2FD5, 0x3000, 0x3036,
    0x80003038, 0x303A, 0x8000309B, 0x309C, 0x309F, 0x30FF, 0x80003131, 0x318E, 0x80003192, 0x319F,
    0x80003200, 0x321E, 0x80003220, 0x3247, 0x80003250, 0x327E, 0x80003280, 0x33FF, 0xA640, 0xA642,
    0xA644, 0xA646, 0xA648, 0xA64A, 0xA64C, 0xA64E, 0xA650, 0xA652, 0xA654, 0xA656,
    0xA658, 0xA65A, 0xA65C, 0xA65E, 0xA660, 0xA662, 0xA664, 0xA666, 0xA668, 0xA66A,
    0xA66C, 0xA680, 0xA682, 0xA684, 0xA686, 0xA688, 0xA68A, 0xA68C, 0xA68E, 0xA690,
    0xA692, 0xA694, 0xA696, 0xA698, 0xA69A, 0x8000A69C, 0xA69D, 0xA722, 0xA724, 0xA726,
    0xA728, 0xA72A, 0xA72C, 0xA72E, 0xA732, 0xA734, 0xA736, 0xA738, 0xA73A, 0xA73C,
    0xA73E, 0xA740, 0xA742, 0xA744, 0xA746, 0xA748, 0xA74A, 0xA74C, 0xA74E, 0xA750,
    0xA752, 0xA754, 0xA756, 0xA758, 0xA75A, 0xA75C, 0xA75E, 0xA760, 0xA762, 0xA764,
    0xA766, 0xA768, 0xA76A, 0xA76C, 0xA76E, 0xA770, 0xA779, 0xA77B, 0x8000A77D, 0xA77E,
    0xA780, 0xA782, 0xA784, 0xA786, 0xA78B, 0xA78D, 0xA790, 0xA792, 0xA796, 0xA798,
    0xA79A, 0xA79C, 0xA79E, 0xA7A0, 0xA7A2, 0xA7A4, 0xA7A6, 0xA7A8, 0x8000A7AA, 0xA7AE,
    0x8000A7B0, 0xA7B4, 0xA7B6, 0xA7B8, 0xA7BA, 0xA7BC, 0xA7BE, 0xA7C2, 0x8000A7C4, 0xA7C7,
    0xA7C9, 0xA7F5, 0x8000A7F8, 0xA7F9, 0x8000AB5C, 0xAB5F, 0xAB69, 0x8000AB70, 0xABBF, 0x8000F900,
    0xFA0D, 0xFA10, 0xFA12, 0x8000FA15, 0xFA1E, 0xFA20, 0xFA22, 0x8000FA25, 0xFA26, 0x8000FA2A,
    0xFA6D, 0x8000FA70, 0xFAD9, 0x8000FB00, 0xFB06, 0x8000FB13, 0xFB17, 0xFB1D, 0x8000FB1F, 0xFB36,
    0x8000FB38, 0xFB3C, 0xFB3E, 0x8000FB40, 0xFB41, 0x8000FB43, 0xFB44, 0x8000FB46, 0xFBB1, 0x8000FBD3,
    0xFD3D, 0x8000FD50, 0xFD8F, 0x8000FD92, 0xFDC7, 0x8000FDF0, 0xFDFC, 0x8000FE00, 0xFE19, 0x8000FE30,
    0xFE44, 0x8000FE47, 0xFE52, 0x8000FE54, 0xFE66, 0x8000FE68, 0xFE6B, 0x8000FE70, 0xFE72, 0xFE74,
    0x8000FE76, 0xFEFC, 0xFEFF, 0x8000FF01, 0xFFBE, 0x8000FFC2, 0xFFC7, 0x8000FFCA, 0xFFCF, 0x8000FFD2,
    0xFFD7, 0x8000FFDA, 0xFFDC, 0x8000FFE0, 0xFFE6, 0x8000FFE8, 0xFFEE, 0x8000FFF0, 0xFFF8, 0x80010400,
    0x10427, 0x800104B0, 0x104D3, 0x80010C80, 0x10CB2, 0x800118A0, 0x118BF, 0x80016E40, 0x16E5F, 0x8001BCA0,
    0x1BCA3, 0x8001D15E, 0x1D164, 0x8001D173, 0x1D17A, 0x8001D1BB, 0x1D1C0, 0x8001D400, 0x1D454, 0x8001D456,
    0x1D49C, 0x8001D49E, 0x1D49F, 0x1D4A2, 0x8001D4A5, 0x1D4A6, 0x8001D4A9, 0x1D4AC, 0x8001D4AE, 0x1D4B9,
    0x1D4BB, 0x8001D4BD, 0x1D4C3, 0x8001D4C5, 0x1D505, 0x8001D507, 0x1D50A, 0x8001D50D, 0x1D514, 0x8001D516,
    0x1D51C, 0x8001D51E, 0x1D539, 0x8001D53B, 0x1D53E, 0x8001D540, 0x1D544, 0x1D546, 0x8001D54A, 0x1D550,
    0x8001D552, 0x1D6A5, 0x8001D6A8, 0x1D7CB, 0x8001D7CE, 0x1D7FF, 0x8001E900, 0x1E921, 0x8001EE00, 0x1EE03,
    0x8001EE05, 0x1EE1F, 0x8001EE21, 0x1EE22, 0x1EE24, 0x1EE27, 0x8001EE29, 0x1EE32, 0x8001EE34, 0x1EE37,
    0x1EE39, 0x1EE3B, 0x1EE42, 0x1EE47, 0x1EE49, 0x1EE4B, 0x8001EE4D, 0x1EE4F, 0x8001EE51, 0x1EE52,
    0x1EE54, 0x1EE57, 0x1EE59, 0x1EE5B, 0x1EE5D, 0x1EE5F, 0x8001EE61, 0x1EE62, 0x1EE64, 0x8001EE67,
    0x1EE6A, 0x8001EE6C, 0x1EE72, 0x8001EE74, 0x1EE77, 0x8001EE79, 0x1EE7C, 0x1EE7E, 0x8001EE80, 0x1EE89,
    0x8001EE8B, 0x1EE9B, 0x8001EEA1, 0x1EEA3, 0x8001EEA5, 0x1EEA9, 0x8001EEAB, 0x1EEBB, 0x8001F100, 0x1F10A,
    0x8001F110, 0x1F12E, 0x8001F130, 0x1F14F, 0x8001F16A, 0x1F16C, 0x1F190, 0x8001F200, 0x1F202, 0x8001F210,
    0x1F23B, 0x8001F240, 0x1F248, 0x8001F250, 0x1F251, 0x8001FBF0, 0x1FBF9, 0x8002F800, 0x2FA1D, 0x800E0000,
    0xE0FFF,
];

#[cfg(test)]
mod uniprop_tests {
    use super::*;

    fn norm(pat: &str) -> String {
        let (out, _, _, _, _) = normalize_perl_regex(pat, RegexFlags::default());
        out
    }

    #[test]
    fn test_gap17_hyphen_and_is_key_val_stripping() {
        // Hyphen binary property (bare, Is_Hyphen, =Y/=N)
        let h = norm(r"\p{Hyphen}");
        assert!(h.starts_with('[') && h.contains(r"\x{2D}") && h.contains(r"\x{2010}-\x{2011}"), "got {h}");
        assert_eq!(norm(r"\p{Is_Hyphen}"), h);
        assert_eq!(norm(r"\p{Hyphen=Y}"), h);
        assert_eq!(norm(r"\p{Is_Hyphen=True}"), h);
        let hn = norm(r"\p{Hyphen=N}");
        assert!(hn.starts_with("[^") && hn.contains(r"\x{2D}"), "got {hn}");
        assert_eq!(norm(r"\p{Is_Hyphen=F}"), hn);

        // Leading Is_ stripping on key=val (GAP-17 Part B)
        assert_eq!(norm(r"\p{Is_Block=Basic_Latin}"), norm(r"\p{Block=Basic_Latin}"));
        assert_eq!(norm(r"\p{Is_Blk=Basic_Latin}"), norm(r"\p{Blk=Basic_Latin}"));
        assert_eq!(norm(r"\p{Is_Gc=Lu}"), norm(r"\p{Gc=Lu}"));
        assert_eq!(
            norm(r"\p{Is_General_Category=Uppercase_Letter}"),
            norm(r"\p{General_Category=Uppercase_Letter}")
        );
        assert_eq!(norm(r"\p{Is_Script=Latin}"), norm(r"\p{Script=Latin}"));
        assert_eq!(norm(r"\p{Is_Sc=Latin}"), norm(r"\p{Sc=Latin}"));
        assert_eq!(norm(r"\p{Is_Alphabetic=T}"), norm(r"\p{Alphabetic=T}"));
        assert_eq!(norm(r"\p{Is_Alphabetic=F}"), norm(r"\p{Alphabetic=F}"));
    }

    #[test]
    fn test_extended_unicode13_props_and_scx_bare() {
        // Bare script name == Script_Extensions (scx), NOT Script (sc)
        assert_eq!(norm(r"\p{Syriac}"), norm(r"\p{scx=Syriac}"));
        assert_ne!(norm(r"\p{Syriac}"), norm(r"\p{sc=Syriac}"));

        // Leading whitespace before ^ inside \p{...}
        assert_eq!(
            norm(r"\p{  ^  In Latin 1 Supplement  }"),
            norm(r"\P{InLatin1Supplement}")
        );

        // Age vs Present_In (In)
        assert_eq!(norm(r"\p{Age=+0_1.1}"), norm(r"\p{Age=V1_1}"));
        assert_eq!(norm(r"\p{In=1.1}"), norm(r"\p{Age=1.1}"));
        assert_ne!(norm(r"\p{In=2.0}"), norm(r"\p{Age=2.0}"));
        // Present_In=V1_1 and In=NA must be rejected (not expanded to a class)
        assert!(!norm(r"\p{In=V1_1}").starts_with('['));
        assert!(!norm(r"\p{In=NA}").starts_with('['));

        // CCC numeric and symbolic
        assert_eq!(norm(r"\p{Ccc=+0_0_230}"), norm(r"\p{Ccc=Above}"));
        assert_eq!(norm(r"\p{Ccc=_230}"), norm(r"\p{Ccc=A}"));
        assert!(!norm(r"\p{Ccc=-230}").starts_with('['));
        assert!(!norm(r"\p{Ccc=254}").starts_with('['));

        // Bidi_Class, Dt=Non_Canon, Ea, Bpt, Jg, Jt, InSC, InPC, Hst, Nt, QC, Identifier_*
        for p in [
            r"\p{BidiClass: AL}",
            r"\p{Dt=Non_Canon}",
            r"\p{Ea=Wide}",
            r"\p{Bpt=Open}",
            r"\p{Jg=Beh}",
            r"\p{Jt=D}",
            r"\p{InSC=Bindu}",
            r"\p{InPC=Top}",
            r"\p{Hst=LV}",
            r"\p{Nt=De}",
            r"\p{NFC_QC=M}",
            r"\p{NFD_QC=N}",
            r"\p{NFKC_QC=M}",
            r"\p{NFKD_QC=N}",
            r"\p{Identifier_Type=Recommended}",
            r"\p{Identifier_Status=Allowed}",
        ] {
            let expanded = norm(p);
            assert!(
                expanded.starts_with('[') && expanded.ends_with(']'),
                "expected {p} to expand to char class, got {expanded}"
            );
        }
    }

    #[test]
    fn ext_utf8_surrogates_and_above_unicode_properties() {
        let ext = |cp: u64| format!("{}{:x}{}", EXT_UTF8_PREFIX, cp, EXT_UTF8_SUFFIX);
        let run = |pat: &str, text: &str| -> bool {
            let (norm, _, _, needs_vm, _) = normalize_perl_regex(pat, RegexFlags::default());
            assert!(needs_vm, "expected {pat} to route to MiniProg (norm={norm})");
            let mini = try_compile_mini(&norm, (false, false, false, false, false), false)
                .unwrap_or_else(|| panic!("MiniProg compile failed for {pat} -> {norm}"));
            mini.find_from(text, 0, &[]).is_some()
        };

        let high = ext(0xDB7F);
        let high_pu = ext(0xDBFF);
        let low = ext(0xDFFF);
        let above = ext(0x87FFF7);
        let real_nonchar = "\u{10FFFE}";
        let max_uni = "\u{10FFFF}";

        assert!(run(r"\p{Block=High_Surrogates}", &high));
        assert!(!run(r"\P{Block=High_Surrogates}", &high));
        assert!(!run(r"\p{Block=High_Surrogates}", &high_pu));
        assert!(!run(r"\p{Block=High_Surrogates}", &low));

        assert!(run(r"\p{Block=High_Private_Use_Surrogates}", &high_pu));
        assert!(!run(r"\P{Block=High_Private_Use_Surrogates}", &high_pu));
        assert!(!run(r"\p{Block=High_Private_Use_Surrogates}", &high));

        assert!(run(r"\p{Block=Low_Surrogates}", &low));
        assert!(!run(r"\P{Block=Low_Surrogates}", &low));
        assert!(!run(r"\p{Block=Low_Surrogates}", &high_pu));

        for p in [r"\p{Surrogate}", r"\p{Cs}", r"\p{Gc=Cs}", r"\p{Lb=SG}"] {
            assert!(run(p, &low), "{p} should match 0xDFFF");
            assert!(run(p, &high), "{p} should match 0xDB7F");
            assert!(!run(p, real_nonchar), "{p} must NOT match real U+10FFFE");
            assert!(!run(p, &above), "{p} must NOT match 0x87FFF7");
        }
        assert!(!run(r"\P{Surrogate}", &low));
        assert!(run(r"\P{Surrogate}", real_nonchar));
        assert!(run(r"\P{Surrogate}", &above));

        assert!(run(r"\p{Any}", max_uni));
        assert!(run(r"\p{Any}", &low));
        assert!(!run(r"\p{Any}", &above));
        assert!(run(r"\P{Any}", &above));
        assert!(!run(r"\p{Unicode}", &above));
        assert!(run(r"\P{Unicode}", &above));
        assert!(run(r"\p{All}", &above));
        assert!(!run(r"\P{All}", &above));
        assert!(run(r"\p{All}", &low));
        assert!(run(r"\p{All}", max_uni));
    }

    #[test]
    fn perl_internal_idstart_idcont_props() {
        let norm = |p: &str| normalize_perl_regex(p, RegexFlags::default()).0;
        let ids = norm(r"\p{_Perl_IDStart}");
        let idc = norm(r"\p{_Perl_IDCont}");
        assert!(ids.starts_with('[') && ids.ends_with(']'));
        assert!(idc.starts_with('[') && idc.ends_with(']'));
        // Leading `_` is required in Perl 5.34.1 (without `_` must NOT expand to a char class)
        assert!(!norm(r"\p{Perl_IDStart}").starts_with('['));
        assert!(!norm(r"\p{Perl_IDCont}").starts_with('['));
        // Verify exact exclusions against XIDS/XIDC
        let re_ids = regex::Regex::new(&format!("^{}$", ids)).expect("test assertion");
        let re_idc = regex::Regex::new(&format!("^{}$", idc)).expect("test assertion");
        assert!(re_ids.is_match("_"));
        assert!(re_ids.is_match("\u{0100}"));
        assert!(!re_ids.is_match("\u{2118}"));
        assert!(!re_ids.is_match("\u{212E}"));
        assert!(re_idc.is_match("_"));
        assert!(re_idc.is_match("5"));
        assert!(!re_idc.is_match("\u{00B7}"));
        assert!(!re_idc.is_match("\u{0387}"));
        assert!(!re_idc.is_match("\u{1369}"));
        assert!(!re_idc.is_match("\u{19DA}"));
        assert!(!re_idc.is_match("\u{2118}"));
        assert!(!re_idc.is_match("\u{212E}"));
    }

    #[test]
    fn perl_d_charset_mode_runtime_utf8_toggle() {
        let run = |pat: &str, flags: &str, text: &str, is_utf8: bool| -> bool {
            let f = RegexFlags::from_str(flags);
            let (norm, _, _, needs_vm, _) = normalize_perl_regex(pat, f);
            assert!(needs_vm, "expected {pat}/{flags} to route to MiniProg (norm={norm})");
            let mini = try_compile_mini(
                &norm,
                (f.case_insensitive, f.multiline, f.singleline, f.extended, f.is_ascii_aa()),
                false,
            )
            .unwrap_or_else(|| panic!("MiniProg compile failed for {pat} -> {norm}"));
            let mut ctx = MatchContext::new().with_utf8(is_utf8);
            mini.find_from_with_ctx(text, 0, &[], &mut ctx).is_some()
        };

        // \w / \W / \b / \B / [_\w] / POSIX under (?d:...)
        assert!(!run(r"(?d:\w)", "", "\u{00C0}", false));
        assert!(run(r"(?d:\w)", "", "\u{00C0}", true));
        assert!(run(r"(?d:\W)", "", "\u{00C0}", false));
        assert!(!run(r"(?d:\W)", "", "\u{00C0}", true));
        assert!(!run(r"(?d:[_\w])", "", "\u{00C0}", false));
        assert!(run(r"(?d:[_\w])", "", "\u{00C0}", true));
        assert!(run(r"(?d:\xC0\bA)", "", "\u{00C0}A", false));
        assert!(!run(r"(?d:\xC0\bA)", "", "\u{00C0}A", true));
        assert!(!run(r"(?d:\s)", "", "\u{00A0}", false));
        assert!(run(r"(?d:\s)", "", "\u{00A0}", true));
        assert!(!run(r"(?d:[_[:alpha:]])", "", "\u{00E2}", false));
        assert!(run(r"(?d:[_[:alpha:]])", "", "\u{00E2}", true));
        assert!(run(r"(?d:[_[:^alpha:]])", "", "\u{00E2}", false));
        assert!(!run(r"(?d:[_[:^alpha:]])", "", "\u{00E2}", true));

        // /id case folding on Latin-1 0xC0 <-> 0xE0 and 0xDF <-> ss
        assert!(!run(r"(?d:\x{00E0})", "i", "\u{00C0}", false));
        assert!(run(r"(?d:\x{00E0})", "i", "\u{00C0}", true));
        assert!(!run(r"\x{00E0}|q", "id", "\u{00C0}", false));
        assert!(run(r"\x{00E0}|q", "id", "\u{00C0}", true));
        assert!(!run(r"(?d:^(\x{00E0})\1$)", "i", "\u{00E0}\u{00C0}", false));
        assert!(run(r"(?d:^(\x{00E0})\1$)", "i", "\u{00E0}\u{00C0}", true));
        assert!(!run(r"(?d:\xdf)", "i", "ss", false));
        assert!(run(r"(?d:\xdf)", "i", "ss", true));
        assert!(run(r"^(?d:\xdf|_)*_", "i", "\u{017F}\u{017F}_", true));
    }

    #[test]
    fn test_mini_last_closed_capture_and_regmark() {
        let run = |pat: &str, text: &str| {
            let flags = RegexFlags::default();
            let (norm, _, _, _, _) = normalize_perl_regex(pat, flags);
            let prog = try_compile_mini(&norm, (false, false, false, false, false), false)
                .unwrap_or_else(|| panic!("failed to compile mini: {pat}"));
            prog.find_from_with_error(text, 0, &[])
        };

        // Nested captures: outer closes after inner
        let (m, err) = run(r"(c(d)e)", "cde");
        let m = m.expect("test assertion");
        assert_eq!(err, None);
        assert_eq!(m.last_closed_capture, Some(0));
        assert_eq!(m.captures[0], Some((0, 3)));
        assert_eq!(m.captures[1], Some((1, 2)));

        // Nested captures ending at identical offset: outer (0) closes after inner (1)
        let (m, _) = run(r"(c(d))", "cd");
        let m = m.expect("test assertion");
        assert_eq!(m.last_closed_capture, Some(0));

        // Multiple nested children ending at outer end: outer (0) closes last
        let (m, _) = run(r"((a)(b))", "ab");
        let m = m.expect("test assertion");
        assert_eq!(m.last_closed_capture, Some(0));

        // Sibling zero-width group after non-empty group: group 1 closes after group 0
        let (m, _) = run(r"(a)()", "a");
        let m = m.expect("test assertion");
        assert_eq!(m.last_closed_capture, Some(1));

        // Alternation / optional captures
        let (m, _) = run(r"(a)|(b)", "a");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(0));
        let (m, _) = run(r"(a)|(b)", "b");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(1));
        let (m, _) = run(r"(c(d)e)(abc)?", "cde");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(0));

        // Backtracking undoes SaveEnd for $^N
        let (m, _) = run(r"^(.)(?:(..)|B)[CX]", "ABCDE");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(0));
        let (m, _) = run(r"^(.)(B)*.[CX]", "ABCDE");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(0));
        let (m, _) = run(r"^(.)(B)*.[DX]", "ABCDE");
        assert_eq!(m.expect("test assertion").last_closed_capture, Some(1));

        // (*MARK:NAME), (*:NAME), (*ACCEPT:NAME) and backtrack undo
        let (m, err) = run(r"a(*MARK:foo)b", "abc");
        assert_eq!(err, None);
        assert_eq!(m.expect("test assertion").regmark.as_deref(), Some("foo"));

        let (m, _) = run(r"a(*:bar)b", "abc");
        assert_eq!(m.expect("test assertion").regmark.as_deref(), Some("bar"));

        let (m, _) = run(r"a(?:(*MARK:foo)b|(*MARK:baz)c)", "ac");
        assert_eq!(m.expect("test assertion").regmark.as_deref(), Some("baz"));

        let (m, _) = run(r"a(?:(*MARK:foo)b|c)", "ac");
        assert_eq!(m.expect("test assertion").regmark, None);

        // (*ACCEPT:bar) inside nested open groups closes innermost -> outermost
        let (m, _) = run(r"(A(A|B(*ACCEPT:bar)|C)D)(E)", "AB");
        let m = m.expect("test assertion");
        assert_eq!(m.regmark.as_deref(), Some("bar"));
        assert_eq!(m.last_closed_capture, Some(0));
        assert_eq!(m.captures[0], Some((0, 2)));

        // Failed match preserves last reached mark as regerror
        let (m, err) = run(r"A(*FAIL:foo)[BC]", "A");
        assert!(m.is_none());
        assert_eq!(err.as_deref(), Some("foo"));

        let (m, err) = run(r"a(*MARK:m1)(?:b|c)", "ax");
        assert!(m.is_none());
        assert_eq!(err.as_deref(), Some("m1"));

        // (*COMMIT:cm) prevents retrying later positions and reports cm
        let (m, err) = run(r"a(*COMMIT:cm)b", "axab");
        assert!(m.is_none());
        assert_eq!(err.as_deref(), Some("cm"));

        // Positive vs negative lookahead mark propagation
        let (m, _) = run(r"(?=(*MARK:la)a)ab", "ab");
        assert_eq!(m.expect("test assertion").regmark.as_deref(), Some("la"));
        let (m, _) = run(r"(?!(*MARK:nla)x)ab", "ab");
        assert_eq!(m.expect("test assertion").regmark, None);

        // Subroutine call (?1): preserves REGMARK, rolls back $^N
        let (m, _) = run(r"(a(*MARK:s1)|b(*MARK:s2))(?1)", "ab");
        let m = m.expect("test assertion");
        assert_eq!(m.regmark.as_deref(), Some("s2"));
        assert_eq!(m.last_closed_capture, Some(0));
    }

    #[test]
    fn test_mini_code_eval_cond_code_and_backtrack_unwind() {
        #[derive(Default)]
        struct TestHook {
            events: Vec<String>,
            undo_marks: Vec<usize>,
            unwound: Vec<usize>,
            committed: Vec<usize>,
            cond_answers: Vec<bool>,
            err_on_idx: Option<u32>,
            postponed_err: Option<String>,
            next_val_id: usize,
            seen_caps: Vec<Vec<Option<(usize, usize)>>>,
            seen_marks: Vec<Option<String>>,
        }
        impl ReEvalHook for TestHook {
            fn eval_block(
                &mut self,
                idx: u32,
                is_postponed: bool,
                is_cond: bool,
                _text: &str,
                cur_pos: usize,
                _match_start: usize,
                captures: &[Option<(usize, usize)>],
                regmark: Option<&str>,
            ) -> Result<ReEvalStep, String> {
                self.seen_caps.push(captures.to_vec());
                self.seen_marks.push(regmark.map(|s| s.to_owned()));
                self.events.push(format!("eval:{idx}:post={is_postponed}:cond={is_cond}:pos={cur_pos}"));
                if self.err_on_idx == Some(idx) {
                    return Err(format!("die at {idx}"));
                }
                let mark = self.undo_marks.len();
                self.undo_marks.push(mark);
                if is_cond {
                    let truthy = if self.cond_answers.is_empty() {
                        true
                    } else {
                        self.cond_answers.remove(0)
                    };
                    return Ok(ReEvalStep {
                        truthy,
                        undo_mark: mark,
                        postponed_token: None,
                        new_reg_val_id: None,
                    });
                }
                self.next_val_id += 1;
                Ok(ReEvalStep {
                    truthy: true,
                    undo_mark: mark,
                    postponed_token: if is_postponed { Some(42) } else { None },
                    new_reg_val_id: Some(self.next_val_id),
                })
            }
            fn match_postponed(
                &mut self,
                token: u64,
                text: &str,
                cur_pos: usize,
                _start_byte: usize,
                _mctx: &mut MatchContext,
            ) -> Result<Option<(usize, Vec<Option<(usize, usize)>>)>, String> {
                self.events.push(format!("post:{token}:pos={cur_pos}"));
                if let Some(e) = &self.postponed_err {
                    return Err(e.clone());
                }
                if text[cur_pos..].starts_with("bc") {
                    Ok(Some((cur_pos + 2, vec![Some((cur_pos, cur_pos + 2))])))
                } else {
                    Ok(None)
                }
            }
            fn unwind_to(&mut self, undo_mark: usize) {
                self.unwound.push(undo_mark);
                self.undo_marks.truncate(undo_mark);
            }
            fn commit_mark(&mut self, undo_mark: usize) {
                self.committed.push(undo_mark);
            }
        }

        // 1. CodeEval sets last_reg_val, passes captures & regmark, and fails closed without hook
        let prog = try_compile_mini_with_sentinels("(*MARK:mk)(a)\x01REEVAL:0\x01b", (false, false, false, false, false), true)
            .expect("compile REEVAL");
        assert!(prog.has_code_eval);
        assert!(!prog.is_linear);
        assert!(!prog.can_memo_fail);
        assert!(prog.find_from("ab", 0, &[]).is_none());
        let mut h = TestHook::default();
        let (m, err) = prog.find_from_with_eval("ab", 0, &[], &mut h).expect("test assertion");
        assert_eq!(err, None);
        let m = m.expect("test assertion");
        assert_eq!(m.full_span, (0, 2));
        assert_eq!(m.last_reg_val, Some(1));
        assert_eq!(h.seen_caps[0], vec![Some((0, 1))]);
        assert_eq!(h.seen_marks[0].as_deref(), Some("mk"));
        assert_eq!(h.committed, vec![0]);

        // 2. Backtracking unwinds undo_mark and restores previous last_reg_val
        let prog_bt = try_compile_mini_with_sentinels("(?:a\x01REEVAL:0\x01x|a\x01REEVAL:1\x01b)", (false, false, false, false, false), true)
            .expect("test assertion");
        let mut h_bt = TestHook::default();
        let (m, _) = prog_bt.find_from_with_eval("ab", 0, &[], &mut h_bt).expect("test assertion");
        let m = m.expect("test assertion");
        assert_eq!(m.full_span, (0, 2));
        assert_eq!(m.last_reg_val, Some(2));
        assert_eq!(h_bt.unwound, vec![0]);

        // 3. Negative lookahead unwinds code eval when inner matches
        let prog_nla = try_compile_mini_with_sentinels("(?!(a)\x01REEVAL:0\x01)ab|ab", (false, false, false, false, false), false)
            .expect("test assertion");
        let mut h_nla = TestHook::default();
        let (m, _) = prog_nla.find_from_with_eval("ab", 0, &[], &mut h_nla).expect("test assertion");
        assert_eq!(m.expect("test assertion").full_span, (0, 2));
        assert_eq!(h_nla.unwound, vec![0]);

        // 4. CondCode: truthy -> yes branch; truthy with failing yes does NOT fall into no branch!
        let prog_cond = try_compile_mini_with_sentinels("(?(\x01RECOND:0\x01)yes|no)", (false, false, false, false, false), false)
            .expect("test assertion");
        let mut h_y = TestHook { cond_answers: vec![true], ..Default::default() };
        assert_eq!(prog_cond.find_from_with_eval("yes", 0, &[], &mut h_y).expect("test assertion").0.expect("test assertion").full_span, (0, 3));
        let mut h_n = TestHook { cond_answers: vec![false], ..Default::default() };
        assert_eq!(prog_cond.find_from_with_eval("no", 0, &[], &mut h_n).expect("test assertion").0.expect("test assertion").full_span, (0, 2));
        let mut h_no_fall = TestHook { cond_answers: vec![true, true], ..Default::default() };
        assert!(prog_cond.find_from_with_eval("no", 0, &[], &mut h_no_fall).expect("test assertion").0.is_none());
        assert!(!h_no_fall.unwound.is_empty());

        // 5. Postponed REPOST advances position and unwinds on failure
        let prog_post = try_compile_mini_with_sentinels("a\x01REPOST:0\x01d", (false, false, false, false, false), false)
            .expect("test assertion");
        let mut h_p = TestHook::default();
        assert_eq!(prog_post.find_from_with_eval("abcd", 0, &[], &mut h_p).expect("test assertion").0.expect("test assertion").full_span, (0, 4));
        let mut h_pf = TestHook::default();
        assert!(prog_post.find_from_with_eval("abcx", 0, &[], &mut h_pf).expect("test assertion").0.is_none());
        assert_eq!(h_pf.unwound, vec![0]);

        // 6. Err aborts entire search immediately (eval_block and match_postponed)
        let mut h_err = TestHook { err_on_idx: Some(0), ..Default::default() };
        assert_eq!(prog_bt.find_from_with_eval("ab", 0, &[], &mut h_err).err().as_deref(), Some("die at 0"));
        assert_eq!(h_err.events.len(), 1);
        let mut h_perr = TestHook { postponed_err: Some("post boom".to_owned()), ..Default::default() };
        assert_eq!(prog_post.find_from_with_eval("abcd", 0, &[], &mut h_perr).err().as_deref(), Some("post boom"));

        // 7. Raw (?{...}), (??{...}), (?(?{...})yes|no), (?(??{...})yes|no) populate raw_code_blocks
        let prog_raw = try_compile_mini_with_sentinels(
            r#"(?{ { a => 1 } # }
})(?(?{ 1 })x|y)(??{ "bc" })"#,
            (false, false, false, false, false),
            true,
        )
        .expect("test assertion");
        assert!(prog_raw.has_code_eval);
        assert!(!prog_raw.is_linear);
        assert_eq!(prog_raw.raw_code_blocks.len(), 3);
        assert_eq!(prog_raw.raw_code_blocks[0].1, false);
        assert_eq!(prog_raw.raw_code_blocks[0].2, false);
        assert_eq!(prog_raw.raw_code_blocks[1].1, false);
        assert_eq!(prog_raw.raw_code_blocks[1].2, true);
        assert_eq!(prog_raw.raw_code_blocks[2].1, true);
        assert_eq!(prog_raw.raw_code_blocks[2].2, false);

        // 8. 65 sibling (?{...}) blocks succeed (depth decrements per return)
        let siblings = "\x01REEVAL:0\x01".repeat(65);
        let prog_sib = try_compile_mini_with_sentinels(&siblings, (false, false, false, false, false), false).expect("test assertion");
        let mut h_sib = TestHook::default();
        assert!(prog_sib.find_from_with_eval("", 0, &[], &mut h_sib).expect("test assertion").0.is_some());
        assert_eq!(h_sib.events.len(), 65);
    }

    #[test]
    fn r25_lane3_postponed_backtrack_and_capture_isolation() {
        #[derive(Default)]
        struct MultiHook {
            alts: Vec<(usize, Vec<Option<(usize, usize)>>)>,
            unwound: Vec<usize>,
        }
        impl ReEvalHook for MultiHook {
            fn eval_block(
                &mut self,
                _idx: u32,
                is_postponed: bool,
                _is_cond: bool,
                _text: &str,
                _cur_pos: usize,
                _match_start: usize,
                _captures: &[Option<(usize, usize)>],
                _regmark: Option<&str>,
            ) -> Result<ReEvalStep, String> {
                Ok(ReEvalStep {
                    truthy: true,
                    undo_mark: 0,
                    postponed_token: if is_postponed { Some(1) } else { None },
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
                Ok(self.alts.first().cloned())
            }
            fn match_postponed_all(
                &mut self,
                _token: u64,
                _text: &str,
                _cur_pos: usize,
                _start_byte: usize,
                _mctx: &mut MatchContext,
            ) -> Result<Vec<(usize, Vec<Option<(usize, usize)>>)>, String> {
                Ok(self.alts.clone())
            }
            fn unwind_to(&mut self, undo_mark: usize) {
                self.unwound.push(undo_mark);
            }
            fn commit_mark(&mut self, _undo_mark: usize) {}
        }

        // Backtracking through postponed end positions (2 -> 1)
        let prog_bt = try_compile_mini_with_sentinels("^\x01REPOST:0\x01a", (false, false, false, false, false), false).expect("test assertion");
        let mut h_bt = MultiHook {
            alts: vec![(2, vec![]), (1, vec![])],
            unwound: Vec::new(),
        };
        let m = prog_bt.find_from_with_eval("aa", 0, &[], &mut h_bt).expect("test assertion").0.expect("test assertion");
        assert_eq!(m.full_span, (0, 2));
        assert!(h_bt.unwound.is_empty());

        // Capture isolation: sub-pattern captures must NOT overwrite outer $1/$2
        let prog_iso = try_compile_mini_with_sentinels("^(.)\x01REPOST:0\x01(.)$", (false, false, false, false, false), false).expect("test assertion");
        let mut h_iso = MultiHook {
            alts: vec![(3, vec![Some((1, 2)), Some((2, 3))])],
            unwound: Vec::new(),
        };
        let m = prog_iso.find_from_with_eval("abcd", 0, &[], &mut h_iso).expect("test assertion").0.expect("test assertion");
        assert_eq!(m.captures, vec![Some((0, 1)), Some((3, 4))]);
        assert_eq!(m.last_closed_capture, Some(1));

        // find_all_ends_anchored preserves Perl greedy order (longest first)
        let prog_ends = try_compile_mini("a+", (false, false, false, false, false), false).expect("test assertion");
        assert_eq!(prog_ends.find_all_ends_anchored("aaa", 0, &[]), vec![3, 2, 1]);
        let prog_lazy = try_compile_mini("a+?", (false, false, false, false, false), false).expect("test assertion");
        assert_eq!(prog_lazy.find_all_ends_anchored("aaa", 0, &[]), vec![1, 2, 3]);
    }

    #[test]
    fn r29_lane3_code_eval_preflight_literal_runs() {
        struct CountHook {
            calls: usize,
        }
        impl ReEvalHook for CountHook {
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
            ) -> Result<ReEvalStep, String> {
                self.calls += 1;
                Ok(ReEvalStep {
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

        let prog = try_compile_mini_with_sentinels("a\x01REEVAL:0\x01c", (false, false, false, false, false), false).expect("test assertion");
        for no_hit in ["abc", "axc", "abxc"] {
            let mut h = CountHook { calls: 0 };
            assert!(prog.find_from_with_eval(no_hit, 0, &[], &mut h).expect("test assertion").0.is_none());
            assert_eq!(h.calls, 0, "expected preflight skip on {no_hit}");
        }
        let mut h_aac = CountHook { calls: 0 };
        assert!(prog.find_from_with_eval("aac", 0, &[], &mut h_aac).expect("test assertion").0.is_some());
        assert!(h_aac.calls >= 1);
    }

    #[test]
    fn floating_g_pos_semantics() {
        let flags = (false, false, false, false, false);
        let p1 = try_compile_mini(r"^..\G", flags, false).expect("test assertion");
        assert!(p1.has_g_anchor());
        assert!(p1.find_from_with_gpos("abcde", 0, 2, &[]).0.is_some());
        assert!(p1.find_from_with_gpos("abcde", 0, 1, &[]).0.is_none());
        assert!(p1.find_from_with_gpos("abcde", 0, 3, &[]).0.is_none());

        let p2 = try_compile_mini(r"a+\G(..)", flags, false).expect("test assertion");
        let m = p2.find_from_with_gpos("aabbccddeeffgg", 0, 1, &[]).0.expect("test assertion");
        assert_eq!(m.full_span, (0, 3));
        assert_eq!(m.captures[0], Some((1, 3)));

        let p3 = try_compile_mini(r"(?=a+\G)(..)", flags, false).expect("test assertion");
        let m = p3.find_from_with_gpos("aabbccddeeffgg", 0, 1, &[]).0.expect("test assertion");
        assert_eq!(m.full_span, (0, 2));
        assert_eq!(m.captures[0], Some((0, 2)));

        let p4 = try_compile_mini(r"a(?=a+\G)(..)", flags, false).expect("test assertion");
        let m = p4.find_from_with_gpos("aabbccddeeffgg", 0, 2, &[]).0.expect("test assertion");
        assert_eq!(m.full_span, (0, 3));
        assert_eq!(m.captures[0], Some((1, 3)));

        let p5 = try_compile_mini(r"(?:\G|.)[b]", flags, false).expect("test assertion");
        let m = p5.find_from_with_gpos("ab", 0, 1, &[]).0.expect("test assertion");
        assert_eq!(m.full_span, (1, 2));

        let p6 = try_compile_mini(r"(\G|.)[ac]", flags, false).expect("test assertion");
        let m = p6.find_from_with_gpos("abc", 0, 1, &[]).0.expect("test assertion");
        assert_eq!(m.full_span, (1, 3));

        // Backwards-compatible find_from passes g_pos = start_byte (no match before start_byte)
        let p7 = try_compile_mini(r"bc|(.)\G(.)", flags, false).expect("test assertion");
        assert!(p7.find_from("abcdef", 3, &[]).is_none());
        assert!(p7.find_from_with_gpos("abcdef", 3, 0, &[]).0.is_none());
        let m7 = p7.find_from_with_gpos("abcdef", 0, 0, &[]).0.expect("test assertion");
        assert_eq!(m7.full_span, (1, 3));
    }

    #[test]
    fn r38_literal_trie_and_d_to_u_promotion() {
        // Prefix-free literal alternation (>=16 branches) compiles into LiteralTrie node.
        let alts: Vec<String> = (1000..1040).map(|n| n.to_string()).collect();
        let pat = format!("a(?:{})z", alts.join("|"));
        let prog = try_compile_mini(&pat, (false, false, false, false, false), false).expect("test assertion");
        assert!(prog.code.iter().any(|inst| matches!(inst, MiniInst::LiteralTrie(_))));
        assert!(prog.find_from("xxa1025zyy", 0, &[]).is_some());
        assert!(prog.find_from("xxa1099zyy", 0, &[]).is_none());

        // Variable-length prefix-free literal alternation (`8120..8150` + `10000..10020`).
        let mut var_alts: Vec<String> = (8120..8150).map(|n| n.to_string()).collect();
        var_alts.extend((10000..10020).map(|n| n.to_string()));
        let var_pat = format!("a(?:{})z", var_alts.join("|"));
        let var_prog = try_compile_mini(&var_pat, (false, false, false, false, false), false).expect("test assertion");
        assert!(var_prog.code.iter().any(|inst| matches!(inst, MiniInst::LiteralTrie(_))));
        assert!(var_prog.find_from("a8135z", 0, &[]).is_some());
        assert!(var_prog.find_from("a10012z", 0, &[]).is_some());
        assert!(var_prog.find_from("a813z", 0, &[]).is_none());

        // Non-prefix-free alternation falls back to ordered AltSplit (matches `ab`, not `abc`).
        let mut non_pf: Vec<String> = (100..120).map(|n| n.to_string()).collect();
        non_pf.insert(0, "ab".to_owned());
        non_pf.insert(1, "abc".to_owned());
        let npf_pat = format!("({})", non_pf.join("|"));
        let npf_prog = try_compile_mini(&npf_pat, (false, false, false, false, false), false).expect("test assertion");
        assert!(!npf_prog.code.iter().any(|inst| matches!(inst, MiniInst::LiteralTrie(_))));
        let m = npf_prog.find_from("abc", 0, &[]).expect("test assertion");
        assert_eq!(m.full_span, (0, 2));

        // `/d` -> `/u` promotion predicate.
        assert!(pattern_promotes_d_to_u(r"\xe0\pL"));
        assert!(pattern_promotes_d_to_u(r"\xe0\p{L}"));
        assert!(pattern_promotes_d_to_u(r"\PL"));
        assert!(pattern_promotes_d_to_u(r"\P{Latin}"));
        assert!(pattern_promotes_d_to_u(r"\N{U+41}\x{c1}"));
        assert!(!pattern_promotes_d_to_u(r"\xe0\\pL"));
        assert!(!pattern_promotes_d_to_u(r"\xe0\N"));
        assert!(!pattern_promotes_d_to_u(r"\x{41}\x{c1}"));

        // Inline `(?iu)` / `(?u:...)` preserve `u` in normalized output.
        let (norm_iu, _, _, _, _) = normalize_perl_regex(r"(?iu)A\x{c1}", RegexFlags::default());
        assert!(norm_iu.contains("u"), "expected 'u' in {norm_iu}");
        let (norm_pl, _, _, _, _) = normalize_perl_regex(
            r"\xe0\pL",
            RegexFlags::from_str("i"),
        );
        assert!(norm_pl.starts_with("(?iu)"), "expected (?iu) prefix in {norm_pl}");
        assert!(!norm_pl.starts_with("(?id)"), "must not emit (?id) in {norm_pl}");
    }
}

