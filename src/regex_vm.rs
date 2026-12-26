use rustc_hash::{FxHashMap, FxHashSet};

pub struct MiniMatch {
    pub full_span: (usize, usize),
    pub captures: Vec<Option<(usize, usize)>>,
    pub named: Vec<(String, Option<String>)>,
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
    Any,
    Assigned,
    Word,
    Space,
    Thai,
    Lao,
    Arabic,
    LbCr,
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

#[cold]
#[inline(never)]
fn match_unicode_script(cp: u32, kind: MiniPropKind) -> bool {
    match kind {
        MiniPropKind::Thai => matches!(cp, 0x0E01..=0x0E3A | 0x0E40..=0x0E5B),
        MiniPropKind::Lao => matches!(
            cp,
            0x0E81..=0x0E82
                | 0x0E84
                | 0x0E86..=0x0E8A
                | 0x0E8C..=0x0EA3
                | 0x0EA5
                | 0x0EA7..=0x0EBD
                | 0x0EC0..=0x0EC4
                | 0x0EC6
                | 0x0EC8..=0x0ECE
                | 0x0ED0..=0x0ED9
                | 0x0EDC..=0x0EDF
        ),
        MiniPropKind::Arabic => matches!(
            cp,
            0x0600..=0x0604
                | 0x0606..=0x060B
                | 0x060D..=0x061A
                | 0x061C..=0x061E
                | 0x0620..=0x063F
                | 0x0641..=0x064A
                | 0x0656..=0x066F
                | 0x0671..=0x06DC
                | 0x06DE..=0x06FF
                | 0x0750..=0x077F
                | 0x0870..=0x088E
                | 0x0890..=0x0891
                | 0x0898..=0x08E1
                | 0x08E3..=0x08FF
                | 0xFB50..=0xFBC2
                | 0xFBD3..=0xFD3D
                | 0xFD40..=0xFD8F
                | 0xFD92..=0xFDC7
                | 0xFDCF
                | 0xFDF0..=0xFDFF
                | 0xFE70..=0xFE74
                | 0xFE76..=0xFEFC
                | 0x10E60..=0x10E7E
                | 0x10EC2..=0x10EC4
                | 0x10EFC..=0x10EFF
                | 0x1EE00..=0x1EEBB
        ),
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
        MiniPropKind::Any => true,
        MiniPropKind::Assigned => !matches!(cp, 0xFDD0..=0xFDEF) && (cp & 0xFFFF) < 0xFFFE,
        MiniPropKind::Word => is_perl_word_char(ch) || is_unicode_mark(ch),
        MiniPropKind::Space => is_perl_space_char(ch),
        MiniPropKind::Thai | MiniPropKind::Lao | MiniPropKind::Arabic => match_unicode_script(cp, kind),
        MiniPropKind::LbCr => ch == '\r',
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
        if let Some(lc) = ch.to_lowercase().next() {
            if lc != ch && match_mini_prop_raw(lc, kind) {
                return true;
            }
        }
        if let Some(uc) = ch.to_uppercase().next() {
            if uc != ch && match_mini_prop_raw(uc, kind) {
                return true;
            }
        }
    }
    false
}

fn parse_mini_prop_name(prop: &str) -> Option<MiniPropKind> {
    let trimmed = prop.trim();
    match trimmed {
        "Lu" | "Uppercase_Letter" => Some(MiniPropKind::Lu),
        "Ll" | "Lowercase_Letter" => Some(MiniPropKind::Ll),
        "L" | "Letter" => Some(MiniPropKind::L),
        "LC" | "L&" | "L_" | "Cased_Letter" => Some(MiniPropKind::LC),
        "M" | "Mark" => Some(MiniPropKind::M),
        "Nd" | "Decimal_Number" | "Digit" | "XPosixDigit" => Some(MiniPropKind::Nd),
        "N" | "Number" => Some(MiniPropKind::N),
        "Pc" | "Connector_Punctuation" => Some(MiniPropKind::Pc),
        "P" | "Punct" | "Punctuation" | "XPosixPunct" => Some(MiniPropKind::P),
        "S" | "Symbol" => Some(MiniPropKind::S),
        "Cc" | "Control" | "Cntrl" | "XPosixCntrl" => Some(MiniPropKind::Cc),
        "Z" | "Separator" => Some(MiniPropKind::Z),
        "Zs" | "Space_Separator" => Some(MiniPropKind::Zs),
        "Zl" | "Line_Separator" => Some(MiniPropKind::Zl),
        "Zp" | "Paragraph_Separator" => Some(MiniPropKind::Zp),
        "Alphabetic" | "Alpha" | "XPosixAlpha" => Some(MiniPropKind::Alphabetic),
        "Lowercase" | "Lower" | "XPosixLower" => Some(MiniPropKind::Lowercase),
        "Uppercase" | "Upper" | "XPosixUpper" => Some(MiniPropKind::Uppercase),
        "ASCII" | "Ascii" | "Blk=ASCII" | "Block=ASCII" | "InBasicLatin" | "Block=Basic_Latin" => {
            Some(MiniPropKind::Ascii)
        }
        "Any" | "All" => Some(MiniPropKind::Any),
        "Assigned" => Some(MiniPropKind::Assigned),
        "Word" | "XPosixWord" => Some(MiniPropKind::Word),
        "Space" | "XPosixSpace" | "White_Space" | "WSpace" => Some(MiniPropKind::Space),
        "Thai" | "Script=Thai" | "sc=Thai" | "IsThai" => Some(MiniPropKind::Thai),
        "Lao" | "Script=Lao" | "sc=Lao" | "IsLao" => Some(MiniPropKind::Lao),
        "Arabic" | "Script=Arabic" | "sc=Arabic" | "IsArabic" => Some(MiniPropKind::Arabic),
        "lb=cr" | "lb=CR" | "Line_Break=CR" | "Line_Break=Carriage_Return" => {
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
}

#[inline]
fn chars_eq_ci(a: char, b: char, mode: FoldMode) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return (a as u8).eq_ignore_ascii_case(&(b as u8));
    }
    if mode == FoldMode::AsciiAA && a.is_ascii() != b.is_ascii() {
        return false;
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
    Grapheme,
    Line,
    Sentence,
    UnicodeWord,
}

#[derive(Clone)]
enum MiniClassAtom {
    Shorthand(u8),
    UnicodeProp(MiniPropKind, bool),
    Nested(Box<MiniClass>),
}

impl MiniClassAtom {
    #[inline]
    fn matches_char(&self, ch: char, ci: bool) -> bool {
        match self {
            MiniClassAtom::Shorthand(sh) => match_shorthand_char(ch, *sh),
            MiniClassAtom::UnicodeProp(kind, neg) => match_mini_prop(ch, *kind, ci) != *neg,
            MiniClassAtom::Nested(cls) => cls.matches_char(ch),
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
    fn matches_char(&self, ch: char) -> bool {
        let hit = if ch.is_ascii() {
            let b = ch as u8;
            if self.table[b as usize] {
                true
            } else if self.ci
                && self.fold_mode == FoldMode::Default
                && !self.ranges.is_empty()
                && matches!(b, b'k' | b'K' | b's' | b'S')
            {
                let target = if matches!(b, b'k' | b'K') { 0x212A } else { 0x017F };
                self.ranges.iter().any(|&(lo, hi)| target >= lo && target <= hi)
                    || self.atoms.iter().any(|a| a.matches_char(ch, self.ci))
            } else {
                self.atoms.iter().any(|a| a.matches_char(ch, self.ci))
            }
        } else {
            let cp = ch as u32;
            let in_range = self.ranges.iter().any(|&(lo, hi)| cp >= lo && cp <= hi);
            let in_ci = if !in_range && self.ci {
                let ascii_fold = self.fold_mode == FoldMode::Default
                    && ((ch == '\u{017F}'
                        && (self.table[b's' as usize] || self.table[b'S' as usize]))
                        || (ch == '\u{212A}'
                            && (self.table[b'k' as usize] || self.table[b'K' as usize])));
                ascii_fold || {
                    let lc = ch.to_lowercase().next().unwrap_or(ch) as u32;
                    let uc = ch.to_uppercase().next().unwrap_or(ch) as u32;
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
            } else {
                false
            };
            in_range || in_ci || self.atoms.iter().any(|a| a.matches_char(ch, self.ci))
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
            out.push(char::from_u32(0x1F00 + (ch as u32 - 0x1F80)).unwrap());
            out.push('\u{03B9}');
        }
        0x1F88..=0x1F8F => {
            out.push(char::from_u32(0x1F00 + (ch as u32 - 0x1F88)).unwrap());
            out.push('\u{03B9}');
        }
        0x1F90..=0x1F97 => {
            out.push(char::from_u32(0x1F20 + (ch as u32 - 0x1F90)).unwrap());
            out.push('\u{03B9}');
        }
        0x1F98..=0x1F9F => {
            out.push(char::from_u32(0x1F20 + (ch as u32 - 0x1F98)).unwrap());
            out.push('\u{03B9}');
        }
        0x1FA0..=0x1FA7 => {
            out.push(char::from_u32(0x1F60 + (ch as u32 - 0x1FA0)).unwrap());
            out.push('\u{03B9}');
        }
        0x1FA8..=0x1FAF => {
            out.push(char::from_u32(0x1F60 + (ch as u32 - 0x1FA8)).unwrap());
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
fn match_backref_ci_full(text: &str, pos: usize, sub: &str, mode: FoldMode) -> Option<usize> {
    let mut sub_folded: Vec<char> = Vec::with_capacity(sub.len());
    for sc in sub.chars() {
        match mode {
            FoldMode::AsciiAA => full_casefold_char_aa(sc, &mut sub_folded),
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

#[cold]
#[inline(never)]
fn multifold_peer_for_cp(cp: u32) -> Option<&'static str> {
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
fn multifold_expansion_for_cp_aa(cp: u32) -> Option<(&'static str, &'static str)> {
    match cp {
        0x00DF | 0x1E9E => Some(("\u{017F}\u{017F}", "(?:\u{017F}\u{017F}|\u{00DF}|\u{1E9E})")),
        0xFB05 | 0xFB06 => Some(("", "(?:\u{FB05}|\u{FB06})")),
        0x0130 | 0x0149 | 0x01F0 | 0x1E96..=0x1E9A | 0xFB00..=0xFB04 => None,
        _ => multifold_expansion_for_cp(cp),
    }
}

#[cold]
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

#[cold]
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

#[cold]
#[inline(never)]
fn try_expand_ci_multifold_seq(pattern: &str, i: usize, mode: FoldMode) -> Option<(&'static str, usize)> {
    let bytes = pattern.as_bytes();
    let (c1, e1) = parse_pat_atom_cp(pattern, i)?;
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

#[cold]
#[inline(never)]
fn try_expand_ci_multifold_class(pattern: &str, start: usize, mode: FoldMode) -> Option<(String, usize)> {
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
                if let Some(peer) = multifold_peer_for_cp(cp) {
                    normalized_body.push_str(peer);
                    added_peer = true;
                }
                if !negated {
                    let exp = match mode {
                        FoldMode::AsciiAA => multifold_expansion_for_cp_aa(cp),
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
    Union(Box<MiniSetExpr>, Box<MiniSetExpr>),
    Intersect(Box<MiniSetExpr>, Box<MiniSetExpr>),
    Sub(Box<MiniSetExpr>, Box<MiniSetExpr>),
    SymDiff(Box<MiniSetExpr>, Box<MiniSetExpr>),
}

impl MiniSetExpr {
    #[inline]
    fn matches_char(&self, ch: char) -> bool {
        match self {
            MiniSetExpr::Class(c) => c.matches_char(ch),
            MiniSetExpr::Not(e) => !e.matches_char(ch),
            MiniSetExpr::Union(a, b) => a.matches_char(ch) || b.matches_char(ch),
            MiniSetExpr::Intersect(a, b) => a.matches_char(ch) && b.matches_char(ch),
            MiniSetExpr::Sub(a, b) => a.matches_char(ch) && !b.matches_char(ch),
            MiniSetExpr::SymDiff(a, b) => a.matches_char(ch) ^ b.matches_char(ch),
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

enum MiniInst {
    Byte(u8),
    ByteCI { b: u8, fold_mode: FoldMode },
    Char(char),
    CharCI { ch: char, fold_mode: FoldMode },
    Any { dotall: bool },
    Class(Box<MiniClass>),
    SetExpr(Box<MiniSetExpr>),
    Shorthand(u8),
    UnicodeProp(MiniPropKind, bool, bool), // (kind, neg, ci)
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
    VerbThen,
    VerbSkip,
    Match,
}

pub struct MiniProg {
    code: Vec<MiniInst>,
    pub num_caps: usize,
    num_loops: usize,
    pub is_linear: bool,
    anchored_g: bool,
    anchored_start: bool,
    has_branch_reset: bool,
    can_memo_fail: bool,
    named_groups: Vec<(String, usize)>,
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
            MiniInst::CondCap { no_pc, .. } | MiniInst::CondRec { no_pc, .. } => {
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
            | MiniInst::VerbThen
            | MiniInst::VerbSkip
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
            MiniInst::Byte(_)
            | MiniInst::ByteCI { .. }
            | MiniInst::Char(_)
            | MiniInst::CharCI { .. }
            | MiniInst::Any { .. }
            | MiniInst::Class(_)
            | MiniInst::SetExpr(_)
            | MiniInst::Shorthand(_)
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
            | MiniInst::VerbThen
            | MiniInst::VerbSkip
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
    fold_mode: FoldMode,
}

struct MiniCompiler<'a> {
    pat: &'a str,
    bytes: &'a [u8],
    pos: usize,
    flag_stack: Vec<MiniFlagFrame>,
    num_caps: usize,
    num_loops: usize,
    name_to_group: FxHashMap<String, usize>,
    named_groups: Vec<(String, usize)>,
    has_branch_reset: bool,
}

impl<'a> MiniCompiler<'a> {
    fn cur_flags(&self) -> MiniFlagFrame {
        *self.flag_stack.last().unwrap_or(&MiniFlagFrame {
            ci: false,
            m: false,
            s: false,
            x: false,
            ascii_a: false,
            fold_mode: FoldMode::Default,
        })
    }

    fn skip_x_ws(&mut self) {
        loop {
            let cur = self.cur_flags();
            if !cur.x || self.pos >= self.bytes.len() {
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
            } else {
                break;
            }
        }
    }

    fn parse_alt(&mut self) -> Option<Vec<MiniInst>> {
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
        let mut out = branches.pop().unwrap();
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
        if atom.is_empty() {
            return None;
        }
        if min_rep > 32766 || max_opt.map(|m| m > 32766 || m < min_rep).unwrap_or(false) {
            return None;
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
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::P, false));
                    atoms.push(MiniClassAtom::UnicodeProp(MiniPropKind::S, false));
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_regex_set(&mut self) -> Option<MiniSetExpr> {
        // `self.pos` points right after `(?[`
        let expr = self.parse_set_expr()?;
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_set_expr(&mut self) -> Option<MiniSetExpr> {
        let mut lhs = self.parse_set_inter()?;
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
            lhs = match op {
                b'+' => MiniSetExpr::Union(Box::new(lhs), Box::new(rhs)),
                b'-' => MiniSetExpr::Sub(Box::new(lhs), Box::new(rhs)),
                b'^' => MiniSetExpr::SymDiff(Box::new(lhs), Box::new(rhs)),
                _ => unreachable!(),
            };
        }
        Some(lhs)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_set_inter(&mut self) -> Option<MiniSetExpr> {
        let mut lhs = self.parse_set_unary()?;
        loop {
            self.skip_set_ws();
            if self.bytes.get(self.pos) == Some(&b'&') {
                self.pos += 1;
                let rhs = self.parse_set_unary()?;
                lhs = MiniSetExpr::Intersect(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Some(lhs)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_set_unary(&mut self) -> Option<MiniSetExpr> {
        self.skip_set_ws();
        if self.bytes.get(self.pos) == Some(&b'!') {
            self.pos += 1;
            let inner = self.parse_set_unary()?;
            return Some(MiniSetExpr::Not(Box::new(inner)));
        }
        self.parse_set_primary()
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
                                    if a_cnt >= 2 {
                                        new_f.fold_mode = FoldMode::AsciiAA;
                                    }
                                }
                                b'u' | b'd' | b'l' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.fold_mode = FoldMode::Default;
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
        // (escaped, char)
        let mut tokens: Vec<(bool, char)> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b']' && !first {
                self.pos += 1;
                let mut ti = 0usize;
                while ti < tokens.len() {
                    if ti + 2 < tokens.len() && !tokens[ti + 1].0 && tokens[ti + 1].1 == '-' {
                        let lo = tokens[ti].1 as u32;
                        let hi = tokens[ti + 2].1 as u32;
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
                    } else {
                        let cp = tokens[ti].1 as u32;
                        if cp < 128 {
                            table[cp as usize] = true;
                        } else {
                            ranges.push((cp, cp));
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
                        atoms.push(MiniClassAtom::Shorthand(next));
                    }
                    b'p' | b'P' if self.bytes.get(self.pos) == Some(&b'{') => {
                        let rel = self.pat[self.pos + 1..].find('}')?;
                        let prop = &self.pat[self.pos + 1..self.pos + 1 + rel];
                        self.pos += 1 + rel + 1;
                        let kind = parse_mini_prop_name(prop)?;
                        atoms.push(MiniClassAtom::UnicodeProp(kind, next == b'P'));
                    }
                    b'x' | b'u' => {
                        let cp = if self.bytes.get(self.pos) == Some(&b'{') {
                            let rel = self.pat[self.pos + 1..].find('}')?;
                            let hex = &self.pat[self.pos + 1..self.pos + 1 + rel];
                            self.pos += 1 + rel + 1;
                            u32::from_str_radix(hex, 16).ok()?
                        } else if next == b'x' && self.pos + 2 <= self.bytes.len() {
                            let hex = &self.pat[self.pos..self.pos + 2];
                            self.pos += 2;
                            u32::from_str_radix(hex, 16).ok()?
                        } else {
                            return None;
                        };
                        let ch = char::from_u32(cp)?;
                        tokens.push((true, ch));
                    }
                    b'n' => tokens.push((true, '\n')),
                    b'r' => tokens.push((true, '\r')),
                    b't' => tokens.push((true, '\t')),
                    b'f' => tokens.push((true, '\x0c')),
                    b'a' => tokens.push((true, '\x07')),
                    b'e' => tokens.push((true, '\x1b')),
                    other => {
                        if other < 0x80 {
                            tokens.push((true, other as char));
                        } else {
                            self.pos -= 1;
                            let ch = self.pat[self.pos..].chars().next()?;
                            self.pos += ch.len_utf8();
                            tokens.push((true, ch));
                        }
                    }
                }
            } else {
                let ch = self.pat[self.pos..].chars().next()?;
                self.pos += ch.len_utf8();
                tokens.push((false, ch));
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
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => Some(vec![MiniInst::Shorthand(b)]),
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
                        kind: BoundaryKind::Word,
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
                let &g = self.name_to_group.get(name)?;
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
                let cp = if self.bytes.get(self.pos) == Some(&b'{') {
                    let rel = self.pat[self.pos + 1..].find('}')?;
                    let hex = &self.pat[self.pos + 1..self.pos + 1 + rel];
                    self.pos += 1 + rel + 1;
                    u32::from_str_radix(hex, 16).ok()?
                } else if b == b'x' && self.pos + 2 <= self.bytes.len() {
                    let hex = &self.pat[self.pos..self.pos + 2];
                    self.pos += 2;
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    return None;
                };
                let ch = char::from_u32(cp)?;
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_conditional(&mut self) -> Option<Vec<MiniInst>> {
        let cur = self.cur_flags();
        // `self.pos` points right after `(?(`
        if self.pos >= self.bytes.len() {
            return None;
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
        // Backtracking control verbs `(*FAIL)`, `(*F)`, `(*ACCEPT)`, `(*PRUNE)`, `(*THEN)`, `(*SKIP)`, `(*MARK:...)`, `(*:...)`
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'*' {
            let rel = self.pat[self.pos + 1..].find(')')?;
            let raw_verb = &self.pat[self.pos + 1..self.pos + 1 + rel];
            self.pos += 1 + rel + 1;
            let (verb, has_colon) = match raw_verb.find(':') {
                Some(ci) => (&raw_verb[..ci], true),
                None => (raw_verb, false),
            };
            let inst = match verb {
                "FAIL" | "F" => MiniInst::VerbFail,
                "ACCEPT" => MiniInst::VerbAccept,
                "PRUNE" | "COMMIT" => MiniInst::VerbPrune,
                "THEN" => MiniInst::VerbThen,
                "SKIP" => MiniInst::VerbSkip,
                "MARK" => return Some(Vec::new()),
                "" if has_colon => return Some(Vec::new()),
                _ => return None,
            };
            return Some(vec![inst]);
        }

        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'?' {
            self.pos += 1;
            if self.pos >= self.bytes.len() {
                return None;
            }
            match self.bytes[self.pos] {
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
                    let mut out = branches.pop().unwrap();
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
                        self.num_caps + n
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
                    self.name_to_group.insert(name.clone(), g);
                    let perl_name = strip_pdup_prefix(&name);
                    self.named_groups.push((perl_name.to_owned(), g));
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
                                    if a_cnt >= 2 {
                                        new_f.fold_mode = FoldMode::AsciiAA;
                                    }
                                }
                                b'u' | b'd' | b'l' if !in_off => {
                                    new_f.ascii_a = false;
                                    new_f.fold_mode = FoldMode::Default;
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
    let mut comp = MiniCompiler {
        pat: normalized,
        bytes: normalized.as_bytes(),
        pos: 0,
        flag_stack: vec![MiniFlagFrame {
            ci: flags.0,
            m: flags.1,
            s: flags.2,
            x: flags.3,
            ascii_a: flags.4,
            fold_mode: if flags.4 { FoldMode::AsciiAA } else { FoldMode::Default },
        }],
        num_caps: 0,
        num_loops: 0,
        name_to_group: FxHashMap::default(),
        named_groups: Vec::new(),
        has_branch_reset: false,
    };
    let mut code = comp.parse_alt()?;
    comp.skip_x_ws();
    if comp.pos != comp.bytes.len() || code.len() > 32_768 {
        return None;
    }
    code.push(MiniInst::Match);

    // Patch pass: resolve GroupEntry(g) PCs, validate Backrefs, and patch SubCall / SubCallNamed targets.
    let mut group_pcs: Vec<Option<usize>> = vec![None; comp.num_caps + 1];
    group_pcs[0] = Some(0);
    for (idx, inst) in code.iter().enumerate() {
        if let MiniInst::GroupEntry(g) = inst {
            if *g < group_pcs.len() {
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

    let can_memo_fail = !code.iter().any(|inst| {
        matches!(
            inst,
            MiniInst::Backref { .. }
                | MiniInst::CondCap { .. }
                | MiniInst::CondRec { .. }
                | MiniInst::VerbPrune
                | MiniInst::VerbThen
                | MiniInst::VerbSkip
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
        is_linear,
        anchored_g,
        anchored_start,
        has_branch_reset: comp.has_branch_reset,
        can_memo_fail,
        named_groups: comp.named_groups,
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
}

enum MiniOutcome {
    Matched(usize),
    Accepted(usize),
    Backtrack,
    Prune,
    Skip(usize),
    Then,
}

#[inline]
fn check_boundary(text: &str, hay: &[u8], pos: usize, kind: BoundaryKind) -> bool {
    match kind {
        BoundaryKind::Word | BoundaryKind::UnicodeWord => {
            if hay.is_empty() {
                return false;
            }
            if kind == BoundaryKind::UnicodeWord && (pos == 0 || pos == hay.len()) {
                return true;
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
        BoundaryKind::Grapheme => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            if hay[pos - 1] == b'\r' && hay[pos] == b'\n' {
                return false;
            }
            if let Some(next_ch) = text[pos..].chars().next() {
                if is_unicode_mark(next_ch) {
                    return false;
                }
            }
            true
        }
        BoundaryKind::Line => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            if hay[pos - 1] == b'\r' && hay[pos] == b'\n' {
                return false;
            }
            hay[pos - 1].is_ascii_whitespace()
        }
        BoundaryKind::Sentence => {
            if hay.is_empty() {
                return false;
            }
            if pos == 0 || pos == hay.len() {
                return true;
            }
            matches!(hay[pos - 1], b'.' | b'!' | b'?' | b'\n')
        }
    }
}

impl MiniProg {
    fn new_state(&self, match_start: usize) -> MiniExecState {
        MiniExecState {
            caps: vec![None; self.num_caps + 1],
            pending: vec![0; self.num_caps + 1],
            open_groups: Vec::new(),
            loop_counts: vec![0; self.num_loops],
            loop_pos: vec![usize::MAX; self.num_loops],
            call_stack: Vec::new(),
            match_start,
        }
    }

    pub fn find_from(
        &self,
        text: &str,
        start_byte: usize,
        capture_names: &[Option<String>],
    ) -> Option<MiniMatch> {
        let mut steps = 0usize;
        let mut fail_memo: FxHashSet<(u32, u32, u64)> = FxHashSet::default();
        if self.anchored_g || self.anchored_start {
            let try_pos = if self.anchored_g {
                start_byte
            } else if start_byte == 0 {
                0
            } else {
                return None;
            };
            let mut state = self.new_state(try_pos);
            match self.exec_at(text, 0, try_pos, start_byte, &mut state, &mut steps, &mut fail_memo, None, 0, 0) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    return Some(self.build_result(text, state.match_start, end_pos, &state.caps, capture_names));
                }
                _ => return None,
            }
        }

        let hay = text.as_bytes();
        let mut pos = start_byte;
        while pos <= hay.len() {
            let mut state = self.new_state(pos);
            match self.exec_at(text, 0, pos, start_byte, &mut state, &mut steps, &mut fail_memo, None, 0, 0) {
                MiniOutcome::Matched(end_pos) | MiniOutcome::Accepted(end_pos) => {
                    return Some(self.build_result(text, state.match_start, end_pos, &state.caps, capture_names));
                }
                MiniOutcome::Skip(skip_to) => {
                    if steps >= 1_000_000 || pos == hay.len() {
                        break;
                    }
                    let next_step = pos
                        + if hay[pos] < 0x80 {
                            1
                        } else {
                            text[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
                        };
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
            if steps >= 1_000_000 || pos == hay.len() {
                break;
            }
            let b = hay[pos];
            pos += if b < 0x80 {
                1
            } else {
                text[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
            };
        }
        None
    }

    fn build_result(
        &self,
        text: &str,
        start: usize,
        end: usize,
        caps: &[Option<(usize, usize)>],
        capture_names: &[Option<String>],
    ) -> MiniMatch {
        let mut captures = Vec::with_capacity(self.num_caps);
        let mut named = Vec::new();
        for i in 1..=self.num_caps {
            let sp = caps.get(i).copied().flatten();
            if !self.has_branch_reset {
                if let Some(Some(name)) = capture_names.get(i - 1) {
                    named.push((name.clone(), sp.map(|span| text[span.0..span.1].to_owned())));
                }
            }
            captures.push(sp);
        }
        if self.has_branch_reset {
            for (name, g) in &self.named_groups {
                let sp = caps.get(*g).copied().flatten();
                named.push((name.clone(), sp.map(|span| text[span.0..span.1].to_owned())));
            }
        }
        MiniMatch {
            full_span: (start, end),
            captures,
            named,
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
        steps: &mut usize,
        fail_memo: &mut FxHashSet<(u32, u32, u64)>,
        exact_end: Option<usize>,
        depth: usize,
        base_call_depth: usize,
    ) -> MiniOutcome {
        if depth > 1536 {
            return MiniOutcome::Backtrack;
        }
        let hay = text.as_bytes();
        loop {
            *steps += 1;
            if *steps > 1_000_000 || pc >= self.code.len() {
                return MiniOutcome::Backtrack;
            }
            match &self.code[pc] {
                MiniInst::Match => {
                    if state.call_stack.len() > base_call_depth
                        && state.call_stack.last().map(|f| f.group) == Some(0)
                    {
                        let frame = state.call_stack.pop().unwrap();
                        state.caps = frame.saved_caps;
                        state.pending = frame.saved_pending;
                        state.open_groups = frame.saved_open;
                        state.loop_counts = frame.saved_loop_counts;
                        state.loop_pos = frame.saved_loop_pos;
                        pc = frame.ret_pc;
                        continue;
                    }
                    if let Some(target) = exact_end {
                        return if pos == target {
                            MiniOutcome::Matched(pos)
                        } else {
                            MiniOutcome::Backtrack
                        };
                    }
                    return MiniOutcome::Matched(pos);
                }
                MiniInst::Jump(target) => {
                    pc = *target;
                }
                MiniInst::Split(a, b) => {
                    let memo_key = if self.can_memo_fail && exact_end.is_none() {
                        let sig = Self::call_stack_sig(&state.call_stack[base_call_depth..]);
                        let k = (pc as u32, pos as u32, sig);
                        if fail_memo.contains(&k) {
                            return MiniOutcome::Backtrack;
                        }
                        Some(k)
                    } else {
                        None
                    };
                    let saved = state.clone();
                    match self.exec_at(
                        text,
                        *a,
                        pos,
                        g_pos,
                        state,
                        steps,
                        fail_memo,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack => {
                            *state = saved;
                            let res = self.exec_at(
                                text,
                                *b,
                                pos,
                                g_pos,
                                state,
                                steps,
                                fail_memo,
                                exact_end,
                                depth + 1,
                                base_call_depth,
                            );
                            if matches!(res, MiniOutcome::Backtrack) {
                                if let Some(k) = memo_key {
                                    if fail_memo.len() < 65_536 {
                                        fail_memo.insert(k);
                                    }
                                }
                            }
                            return res;
                        }
                        other => return other,
                    }
                }
                MiniInst::AltSplit(a, b) => {
                    let memo_key = if self.can_memo_fail && exact_end.is_none() {
                        let sig = Self::call_stack_sig(&state.call_stack[base_call_depth..]);
                        let k = (pc as u32, pos as u32, sig);
                        if fail_memo.contains(&k) {
                            return MiniOutcome::Backtrack;
                        }
                        Some(k)
                    } else {
                        None
                    };
                    let saved = state.clone();
                    match self.exec_at(
                        text,
                        *a,
                        pos,
                        g_pos,
                        state,
                        steps,
                        fail_memo,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack | MiniOutcome::Then => {
                            *state = saved;
                            let res = self.exec_at(
                                text,
                                *b,
                                pos,
                                g_pos,
                                state,
                                steps,
                                fail_memo,
                                exact_end,
                                depth + 1,
                                base_call_depth,
                            );
                            if matches!(res, MiniOutcome::Backtrack) {
                                if let Some(k) = memo_key {
                                    if fail_memo.len() < 65_536 {
                                        fail_memo.insert(k);
                                    }
                                }
                            }
                            return res;
                        }
                        other => return other,
                    }
                }
                MiniInst::SaveStart(g) => {
                    let gi = *g;
                    if gi < state.pending.len() {
                        state.pending[gi] = pos;
                    }
                    state.open_groups.push(gi);
                    pc += 1;
                }
                MiniInst::SaveEnd(g) => {
                    let gi = *g;
                    if gi < state.caps.len() {
                        let st = state.pending[gi];
                        state.caps[gi] = Some((st, pos));
                    }
                    if let Some(p) = state.open_groups.iter().rposition(|&x| x == gi) {
                        state.open_groups.remove(p);
                    }
                    pc += 1;
                }
                MiniInst::ClearCaps(lo, hi) => {
                    let end = (*hi).min(state.caps.len().saturating_sub(1));
                    for idx in *lo..=end {
                        state.caps[idx] = None;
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
                        let frame = state.call_stack.pop().unwrap();
                        state.caps = frame.saved_caps;
                        state.pending = frame.saved_pending;
                        state.open_groups = frame.saved_open;
                        state.loop_counts = frame.saved_loop_counts;
                        state.loop_pos = frame.saved_loop_pos;
                        pc = frame.ret_pc;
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
                        return MiniOutcome::Backtrack;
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
                    };
                    state.call_stack.push(frame);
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
                        return MiniOutcome::Backtrack;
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
                    };
                    state.call_stack.push(frame);
                    pc = *target_pc;
                }
                MiniInst::LoopInit(slot) => {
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
                                for idx in lo..=end {
                                    state.caps[idx] = None;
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
                            return MiniOutcome::Backtrack;
                        }
                        Some(k)
                    } else {
                        None
                    };
                    let saved = state.clone();
                    if *lazy {
                        if count == 0 {
                            if let Some((lo, hi)) = *clear_caps {
                                let end = hi.min(state.caps.len().saturating_sub(1));
                                for idx in lo..=end {
                                    state.caps[idx] = None;
                                }
                            }
                        }
                        match self.exec_at(
                            text,
                            *exit_pc,
                            pos,
                            g_pos,
                            state,
                            steps,
                            fail_memo,
                            exact_end,
                            depth + 1,
                            base_call_depth,
                        ) {
                            MiniOutcome::Backtrack => {
                                *state = saved;
                                state.loop_counts[*slot] = count + 1;
                                state.loop_pos[*slot] = pos;
                                let res = self.exec_at(
                                    text,
                                    *body_pc,
                                    pos,
                                    g_pos,
                                    state,
                                    steps,
                                    fail_memo,
                                    exact_end,
                                    depth + 1,
                                    base_call_depth,
                                );
                                if matches!(res, MiniOutcome::Backtrack) {
                                    if let Some(k) = memo_key {
                                        if fail_memo.len() < 65_536 {
                                            fail_memo.insert(k);
                                        }
                                    }
                                }
                                return res;
                            }
                            other => return other,
                        }
                    } else {
                        state.loop_counts[*slot] = count + 1;
                        state.loop_pos[*slot] = pos;
                        match self.exec_at(
                            text,
                            *body_pc,
                            pos,
                            g_pos,
                            state,
                            steps,
                            fail_memo,
                            exact_end,
                            depth + 1,
                            base_call_depth,
                        ) {
                            MiniOutcome::Backtrack => {
                                *state = saved;
                                if count == 0 {
                                    if let Some((lo, hi)) = *clear_caps {
                                        let end = hi.min(state.caps.len().saturating_sub(1));
                                        for idx in lo..=end {
                                            state.caps[idx] = None;
                                        }
                                    }
                                }
                                let res = self.exec_at(
                                    text,
                                    *exit_pc,
                                    pos,
                                    g_pos,
                                    state,
                                    steps,
                                    fail_memo,
                                    exact_end,
                                    depth + 1,
                                    base_call_depth,
                                );
                                if matches!(res, MiniOutcome::Backtrack) {
                                    if let Some(k) = memo_key {
                                        if fail_memo.len() < 65_536 {
                                            fail_memo.insert(k);
                                        }
                                    }
                                }
                                return res;
                            }
                            other => return other,
                        }
                    }
                }
                MiniInst::Byte(b) => {
                    if pos < hay.len() && hay[pos] == *b {
                        pos += 1;
                        pc += 1;
                    } else {
                        return MiniOutcome::Backtrack;
                    }
                }
                MiniInst::ByteCI { b, fold_mode } => {
                    if pos >= hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    if hay[pos] < 0x80 {
                        if hay[pos].eq_ignore_ascii_case(b) {
                            pos += 1;
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    } else if *fold_mode == FoldMode::Default {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        if chars_eq_ci(*b as char, ch, FoldMode::Default) {
                            pos += ch.len_utf8();
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    } else {
                        return MiniOutcome::Backtrack;
                    }
                }
                MiniInst::Char(c) => {
                    let Some(ch) = text[pos..].chars().next() else {
                        return MiniOutcome::Backtrack;
                    };
                    if ch == *c {
                        pos += ch.len_utf8();
                        pc += 1;
                    } else {
                        return MiniOutcome::Backtrack;
                    }
                }
                MiniInst::CharCI { ch: target, fold_mode } => {
                    let Some(ch) = text[pos..].chars().next() else {
                        return MiniOutcome::Backtrack;
                    };
                    if chars_eq_ci(*target, ch, *fold_mode) {
                        pos += ch.len_utf8();
                        pc += 1;
                    } else {
                        return MiniOutcome::Backtrack;
                    }
                }
                MiniInst::Any { dotall } => {
                    if pos >= hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if !*dotall && b0 == b'\n' {
                        return MiniOutcome::Backtrack;
                    }
                    if b0 < 0x80 {
                        pos += 1;
                    } else {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        pos += ch.len_utf8();
                    }
                    pc += 1;
                }
                MiniInst::Class(cls) => {
                    if pos >= hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if b0 < 0x80 {
                        if cls.matches_char(b0 as char) {
                            pos += 1;
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    } else {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        if cls.matches_char(ch) {
                            pos += ch.len_utf8();
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    }
                }
                MiniInst::SetExpr(expr) => {
                    if pos >= hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if b0 < 0x80 {
                        if expr.matches_char(b0 as char) {
                            pos += 1;
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    } else {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        if expr.matches_char(ch) {
                            pos += ch.len_utf8();
                            pc += 1;
                        } else {
                            return MiniOutcome::Backtrack;
                        }
                    }
                }
                MiniInst::Shorthand(sh) => {
                    if pos >= hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    let b0 = hay[pos];
                    if b0 < 0x80 {
                        let ok = match *sh {
                            b'd' => b0.is_ascii_digit(),
                            b'D' => !b0.is_ascii_digit(),
                            b'w' => b0.is_ascii_alphanumeric() || b0 == b'_',
                            b'W' => !(b0.is_ascii_alphanumeric() || b0 == b'_'),
                            b's' => matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                            b'S' => !matches!(b0, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'),
                            _ => false,
                        };
                        if !ok {
                            return MiniOutcome::Backtrack;
                        }
                        pos += 1;
                    } else {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        if !match_shorthand_char(ch, *sh) {
                            return MiniOutcome::Backtrack;
                        }
                        pos += ch.len_utf8();
                    }
                    pc += 1;
                }
                MiniInst::UnicodeProp(kind, neg, ci) => {
                    let Some(ch) = text[pos..].chars().next() else {
                        return MiniOutcome::Backtrack;
                    };
                    let ok = match_mini_prop(ch, *kind, *ci);
                    if ok == *neg {
                        return MiniOutcome::Backtrack;
                    }
                    pos += ch.len_utf8();
                    pc += 1;
                }
                MiniInst::AnchorStart { multiline } => {
                    // Perl `/m` `^` matches at start of string OR after `\n` (NOT at EOF after trailing `\n`).
                    let ok = pos == 0
                        || (*multiline && pos > 0 && pos < hay.len() && hay[pos - 1] == b'\n');
                    if !ok {
                        return MiniOutcome::Backtrack;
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
                        return MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorAbsStart => {
                    if pos != 0 {
                        return MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorG => {
                    if pos != g_pos {
                        return MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::AnchorAbsEnd => {
                    if pos != hay.len() {
                        return MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::SetMatchStart => {
                    state.match_start = pos;
                    pc += 1;
                }
                MiniInst::Boundary { kind, negated } => {
                    let is_b = check_boundary(text, hay, pos, *kind);
                    if is_b == *negated {
                        return MiniOutcome::Backtrack;
                    }
                    pc += 1;
                }
                MiniInst::Backref {
                    group,
                    ci,
                    fold_mode,
                } => {
                    let Some((cs, ce)) = state.caps.get(*group).copied().flatten() else {
                        return MiniOutcome::Backtrack;
                    };
                    let sub = &text[cs..ce];
                    if *ci {
                        if text.is_ascii() {
                            if hay.len() - pos < sub.len()
                                || !hay[pos..pos + sub.len()].eq_ignore_ascii_case(sub.as_bytes())
                            {
                                return MiniOutcome::Backtrack;
                            }
                            pos += sub.len();
                        } else {
                            let Some(next_pos) = match_backref_ci_full(text, pos, sub, *fold_mode) else {
                                return MiniOutcome::Backtrack;
                            };
                            pos = next_pos;
                        }
                    } else {
                        if !hay[pos..].starts_with(sub.as_bytes()) {
                            return MiniOutcome::Backtrack;
                        }
                        pos += sub.len();
                    }
                    pc += 1;
                }
                MiniInst::Lookahead { neg, end_pc } => {
                    let mut tmp = state.clone();
                    let sub_base = tmp.call_stack.len();
                    let mut sub_memo = FxHashSet::default();
                    let matched = matches!(
                        self.exec_at(text, pc + 1, pos, g_pos, &mut tmp, steps, &mut sub_memo, None, depth + 1, sub_base),
                        MiniOutcome::Matched(_) | MiniOutcome::Accepted(_)
                    );
                    if *neg {
                        if matched {
                            return MiniOutcome::Backtrack;
                        }
                    } else {
                        if !matched {
                            return MiniOutcome::Backtrack;
                        }
                        state.caps = tmp.caps;
                        state.pending = tmp.pending;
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
                    if pos >= *min_len {
                        let min_start = match *max_len {
                            Some(mx) => pos.saturating_sub(mx),
                            None => 0,
                        };
                        let max_start = pos - *min_len;
                        let mut cand = min_start;
                        let mut sub_memo = FxHashSet::default();
                        while cand <= max_start {
                            if text.is_char_boundary(cand) {
                                let mut tmp = state.clone();
                                let sub_base = tmp.call_stack.len();
                                if matches!(
                                    self.exec_at(
                                        text,
                                        pc + 1,
                                        cand,
                                        g_pos,
                                        &mut tmp,
                                        steps,
                                        &mut sub_memo,
                                        Some(pos),
                                        depth + 1,
                                        sub_base,
                                    ),
                                    MiniOutcome::Matched(_) | MiniOutcome::Accepted(_)
                                ) {
                                    matched = true;
                                    if !*neg {
                                        state.caps = tmp.caps;
                                        state.pending = tmp.pending;
                                    }
                                    break;
                                }
                            }
                            cand += 1;
                        }
                    }
                    if matched == *neg {
                        return MiniOutcome::Backtrack;
                    }
                    pc = *end_pc + 1;
                }
                MiniInst::Atomic { end_pc } => {
                    let sub_base = state.call_stack.len();
                    let mut sub_memo = FxHashSet::default();
                    match self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        steps,
                        &mut sub_memo,
                        None,
                        depth + 1,
                        sub_base,
                    ) {
                        MiniOutcome::Matched(new_pos) | MiniOutcome::Accepted(new_pos) => {
                            pos = new_pos;
                            pc = *end_pc + 1;
                        }
                        other => return other,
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
                    let mut sub_memo = FxHashSet::default();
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
                                    let mut tmp = state.clone();
                                    let sub_base = tmp.call_stack.len();
                                    if matches!(
                                        self.exec_at(
                                            text,
                                            pc + 1,
                                            cand,
                                            g_pos,
                                            &mut tmp,
                                            steps,
                                            &mut sub_memo,
                                            Some(pos),
                                            depth + 1,
                                            sub_base,
                                        ),
                                        MiniOutcome::Matched(_) | MiniOutcome::Accepted(_)
                                    ) {
                                        cond_ok = true;
                                        if !*neg {
                                            state.caps = tmp.caps;
                                            state.pending = tmp.pending;
                                        }
                                        break;
                                    }
                                }
                                cand += 1;
                            }
                        }
                    } else {
                        let mut tmp = state.clone();
                        let sub_base = tmp.call_stack.len();
                        if matches!(
                            self.exec_at(
                                text,
                                pc + 1,
                                pos,
                                g_pos,
                                &mut tmp,
                                steps,
                                &mut sub_memo,
                                None,
                                depth + 1,
                                sub_base,
                            ),
                            MiniOutcome::Matched(_) | MiniOutcome::Accepted(_)
                        ) {
                            cond_ok = true;
                            if !*neg {
                                state.caps = tmp.caps;
                                state.pending = tmp.pending;
                            }
                        }
                    }
                    let branch_yes = cond_ok != *neg;
                    if branch_yes {
                        pc = *cond_end_pc + 1;
                    } else {
                        pc = *no_pc;
                    }
                }
                MiniInst::VerbFail => {
                    return MiniOutcome::Backtrack;
                }
                MiniInst::VerbAccept => {
                    if state.call_stack.len() > base_call_depth {
                        let frame = state.call_stack.pop().unwrap();
                        state.caps = frame.saved_caps;
                        state.pending = frame.saved_pending;
                        state.open_groups = frame.saved_open;
                        state.loop_counts = frame.saved_loop_counts;
                        state.loop_pos = frame.saved_loop_pos;
                        pc = frame.ret_pc;
                        continue;
                    }
                    // Close all currently open capturing groups at `pos`!
                    for &g in &state.open_groups {
                        if g < state.caps.len() {
                            state.caps[g] = Some((state.pending[g], pos));
                        }
                    }
                    return MiniOutcome::Accepted(pos);
                }
                MiniInst::VerbPrune => {
                    match self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        steps,
                        fail_memo,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack => return MiniOutcome::Prune,
                        other => return other,
                    }
                }
                MiniInst::VerbThen => {
                    match self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        steps,
                        fail_memo,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack => return MiniOutcome::Then,
                        other => return other,
                    }
                }
                MiniInst::VerbSkip => {
                    let skip_pos = pos;
                    match self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        steps,
                        fail_memo,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack => return MiniOutcome::Skip(skip_pos),
                        other => return other,
                    }
                }
            }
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
}

impl RegexFlags {
    pub fn from_str(s: &str) -> Self {
        let mut f = Self::default();
        let mut a_count = 0u8;
        let mut x_count = 0u8;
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
                }
                'g' => f.global = true,
                'c' => {
                    f.keep_pos = true;
                    f.translit_comp = true;
                }
                'o' => f.compile_once = true,
                'r' => f.non_destructive = true,
                'e' => f.eval_replace = true,
                'd' => f.translit_del = true,
                'n' => f.no_capture = true,
                'p' => f.preserve_match = true,
                '?' => f.match_once = true,
                _ => {}
            }
        }
        if a_count >= 2 {
            f.ascii_aa = true;
        }
        if x_count >= 2 {
            f.extended_xx = true;
        }
        f
    }

    #[inline]
    pub fn is_ascii_aa(&self) -> bool {
        self.ascii_aa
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
        if self.is_ascii_aa() {
            out.push_str("aa");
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
            | ((self.is_ascii_aa() as u16) << 5)
            | ((self.is_extended_xx() as u16) << 6)
            | ((self.translit_del as u16) << 7)
            | ((self.no_capture as u16) << 8)
            | ((self.preserve_match as u16) << 9)
            | ((self.match_once as u16) << 10)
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

fn emit_named_backref(
    out: &mut String,
    name: &str,
    name_to_internal: &FxHashMap<String, Vec<(usize, String)>>,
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

fn emit_numbered_backref(
    out: &mut String,
    num: usize,
    capture_names: &[Option<String>],
    name_to_internal: &FxHashMap<String, Vec<(usize, String)>>,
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

/// Expand `\d`, `\w`, `\s`, `\b` to pure ASCII character classes when compiling
/// ASCII-only `fancy_regex` patterns (avoiding `regex_syntax` Unicode table page-ins).
pub fn expand_ascii_shorthands(norm: &str) -> Option<String> {
    let bytes = norm.as_bytes();
    let mut out = String::with_capacity(norm.len() + 32);
    let mut in_class = false;
    let mut class_start = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'd' => out.push_str("0-9"),
                    b'w' => out.push_str("0-9A-Za-z_"),
                    b's' => out.push_str("\\x20\\t\\n\\r\\x0b\\x0c"),
                    b'D' | b'W' | b'S' => return None,
                    other => {
                        out.push('\\');
                        out.push(other as char);
                    }
                }
                i += 2;
                class_start = false;
                continue;
            }
            if b == b'^' && class_start {
                out.push('^');
                i += 1;
                continue;
            }
            if b == b']' && !class_start {
                in_class = false;
                out.push(']');
                i += 1;
                continue;
            }
            class_start = false;
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            class_start = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'd' => out.push_str("[0-9]"),
                b'D' => out.push_str("[^0-9]"),
                b'w' => out.push_str("[0-9A-Za-z_]"),
                b'W' => out.push_str("[^0-9A-Za-z_]"),
                b's' => out.push_str("[\\x20\\t\\n\\r\\x0b\\x0c]"),
                b'S' => out.push_str("[^\\x20\\t\\n\\r\\x0b\\x0c]"),
                other => {
                    out.push('\\');
                    out.push(other as char);
                }
            }
            i += 2;
            continue;
        }
        let ch = norm[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CharsetMode {
    Default,
    Unicode,
    Ascii,
    AsciiAA,
}

impl CharsetMode {
    #[inline]
    fn fold_mode(self) -> FoldMode {
        match self {
            CharsetMode::AsciiAA => FoldMode::AsciiAA,
            _ => FoldMode::Default,
        }
    }
}

fn expand_posix_unicode(name: &str, neg: bool) -> Option<&'static str> {
    let s = match (name, neg) {
        ("alnum", false) => r"\p{Alphabetic}\p{Nd}",
        ("alnum", true) => r"[^\p{Alphabetic}\p{Nd}]",
        ("alpha", false) => r"\p{Alphabetic}",
        ("alpha", true) => r"\P{Alphabetic}",
        ("ascii", false) => r"\p{ASCII}",
        ("ascii", true) => r"\P{ASCII}",
        ("blank", false) => r"\x09\p{Zs}",
        ("blank", true) => r"[^\x09\p{Zs}]",
        ("cntrl", false) => r"\p{Cc}",
        ("cntrl", true) => r"\P{Cc}",
        ("digit", false) => r"\p{Nd}",
        ("digit", true) => r"\P{Nd}",
        ("graph", false) => r"[^\p{C}\p{Z}\s]",
        ("graph", true) => r"[\p{C}\p{Z}\s]",
        ("lower", false) => r"\p{Lowercase}",
        ("lower", true) => r"\P{Lowercase}",
        ("print", false) => r"[^\p{C}\p{Zl}\p{Zp}]",
        ("print", true) => r"[\p{C}\p{Zl}\p{Zp}]",
        ("punct", false) => r"\p{P}\p{S}",
        ("punct", true) => r"[^\p{P}\p{S}]",
        ("space", false) => r"\s",
        ("space", true) => r"\S",
        ("upper", false) => r"\p{Uppercase}",
        ("upper", true) => r"\P{Uppercase}",
        ("word", false) => r"\p{Alphabetic}\p{M}\p{Nd}\p{Pc}\u{200C}\u{200D}",
        ("word", true) => r"[^\p{Alphabetic}\p{M}\p{Nd}\p{Pc}\u{200C}\u{200D}]",
        ("xdigit", false) => r"0-9A-Fa-f\u{FF10}-\u{FF19}\u{FF21}-\u{FF26}\u{FF41}-\u{FF46}",
        ("xdigit", true) => r"[^0-9A-Fa-f\u{FF10}-\u{FF19}\u{FF21}-\u{FF26}\u{FF41}-\u{FF46}]",
        _ => return None,
    };
    Some(s)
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            is_perl_word_char(c)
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
fn parse_n_uplus_str(raw: &str) -> Option<char> {
    let inner = raw.trim();
    let hex = inner.strip_prefix("U+")?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    char::from_u32(val)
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

pub fn normalize_perl_regex(
    pattern: &str,
    flags: RegexFlags,
) -> (String, Vec<Option<String>>, bool, bool, bool) {
    let mut prefix = String::new();
    let f = flags.flag_string();
    if !f.is_empty() {
        prefix.push_str("(?");
        prefix.push_str(&f);
        prefix.push(')');
    }

    let mut out = String::with_capacity(prefix.len() + pattern.len() + 16);
    out.push_str(&prefix);

    let mut capture_names: Vec<Option<String>> = Vec::new();
    let mut name_to_internal: FxHashMap<String, Vec<(usize, String)>> = FxHashMap::default();
    let mut capture_count = 0usize;
    let mut max_capture_count = 0usize;
    let mut has_named_caps = false;
    let mut branch_reset_stack: Vec<(usize, usize, usize)> = Vec::new();
    let mut referenced_backrefs: Vec<usize> = Vec::new();

    let init_charset = if flags.is_ascii_aa() {
        CharsetMode::AsciiAA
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
    let mut needs_perl_vm = flags.is_ascii_aa();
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
                    b'c' if i + 2 < bytes.len() => {
                        if bytes[i + 2].is_ascii() {
                            let ctrl = bytes[i + 2].to_ascii_uppercase() ^ 0x40;
                            out.push_str(&format!("\\x{{{:02X}}}", ctrl));
                            i += 3;
                        } else {
                            let ch = pattern[i + 2..].chars().next().unwrap();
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
                                if let Some(ch) = parse_n_uplus_str(raw) {
                                    out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                    i = i + 3 + rel_end + 1;
                                    class_start = false;
                                    continue;
                                }
                                return make_err("Invalid hexadecimal number");
                            }
                            return make_err("Missing right brace on \\N{}");
                        }
                        return make_err("\\N in a character class must be a named character");
                    }
                    b'p' | b'P' if bytes.get(i + 2) == Some(&b'{') => {
                        if let Some(rel_end) = pattern[i + 3..].find('}') {
                            let prop = &pattern[i + 3..i + 3 + rel_end];
                            if matches!(prop.trim(), "L_" | "L&" | "LC" | "Cased_Letter") {
                                if next == b'p' {
                                    out.push_str(r"\p{Lu}\p{Ll}\p{Lt}");
                                } else {
                                    out.push_str(r"[^\p{Lu}\p{Ll}\p{Lt}]");
                                }
                                i = i + 3 + rel_end + 1;
                                class_start = false;
                                continue;
                            }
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
                let ch = pattern[i + 1..].chars().next().unwrap();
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
                            if matches!(cur_charset, CharsetMode::Ascii | CharsetMode::AsciiAA) {
                                out.push_str(&pattern[i..end]);
                            } else if let Some(exp) = expand_posix_unicode(name, neg) {
                                if name == "ascii" && cur_i {
                                    needs_perl_vm = true;
                                }
                                out.push_str(exp);
                            } else {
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
            class_start = false;
            let ch = pattern[i..].chars().next().unwrap();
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

        if bytes[i] == b'[' {
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            last_was_quant = false;
            last_was_keep = false;
            last_atom_start = out.len();
            // Positive or negated Unicode multi-char casefold class
            if cur_i && ci_expand_count < 16 {
                if let Some((expanded, end_pos)) =
                    try_expand_ci_multifold_class(pattern, i, cur_charset.fold_mode())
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
                            if let Some(ch) = parse_n_uplus_str(raw) {
                                out.push_str(&format!("\\x{{{:X}}}", ch as u32));
                                i = i + 3 + rel_end + 1;
                                continue;
                            }
                            return make_err("Invalid hexadecimal number");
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
                    out.push_str(r"(?>\r\n|(?:(?s:.)\p{M}*))");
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
                        let ch = pattern[i + 2..].chars().next().unwrap();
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
                        let ch = pattern[i..].chars().next().unwrap();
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
                    if cur_i && ci_expand_count < 16 {
                        if let Some((exp, end_pos)) =
                            try_expand_ci_multifold_seq(pattern, i, cur_charset.fold_mode())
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
                            if cur_i
                                && cur_charset.fold_mode() == FoldMode::Default
                                && ci_expand_count < 16
                                && cp == 0xDF
                            {
                                out.push_str("(?:ss|\u{00DF}|\u{1E9E})");
                                ci_expand_count += 1;
                                i += 4;
                                continue;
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
                    if let Some(rel_end) = pattern[i + 3..].find('}') {
                        let end = i + 3 + rel_end + 1;
                        let prop = &pattern[i + 3..i + 3 + rel_end];
                        if matches!(prop.trim(), "L_" | "L&" | "LC" | "Cased_Letter") {
                            if next == b'p' {
                                out.push_str(r"[\p{Lu}\p{Ll}\p{Lt}]");
                            } else {
                                out.push_str(r"[^\p{Lu}\p{Ll}\p{Lt}]");
                            }
                        } else {
                            out.push_str(&pattern[i..end]);
                        }
                        i = end;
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
                        emit_named_backref(&mut out, name, &name_to_internal, next_dig);
                        i = after;
                        continue;
                    }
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
                _ => {
                    last_atom_start = out.len();
                    let ch = pattern[i + 1..].chars().next().unwrap();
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
                                    'u' => new_charset = CharsetMode::Unicode,
                                    'd' | 'l' => new_charset = CharsetMode::Default,
                                    _ => {}
                                }
                                j += 1;
                            }
                            if new_charset == CharsetMode::AsciiAA {
                                needs_perl_vm = true;
                                on.push_str("aa");
                            } else if new_charset == CharsetMode::Ascii && has_regex_set {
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
                                        b'u' if !in_off => new_charset = CharsetMode::Unicode,
                                        b'd' | b'l' if !in_off => new_charset = CharsetMode::Default,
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
                                if new_charset == CharsetMode::AsciiAA {
                                    needs_perl_vm = true;
                                    on.push_str("aa");
                                } else if new_charset == CharsetMode::Ascii && has_regex_set {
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
                    let (_, _, mx) = branch_reset_stack.pop().unwrap();
                    capture_count = mx.max(capture_count);
                    max_capture_count = max_capture_count.max(capture_count);
                    if capture_names.len() < capture_count {
                        capture_names.resize(capture_count, None);
                    }
                }
            }
            if flag_stack.len() > 1 {
                flag_stack.pop();
            }
            let (closed_cap, closed_opt) = if group_meta_stack.len() > 1 {
                group_meta_stack.pop().unwrap()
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
                            // Perl treats `{m,n}` with m > n (e.g. `{37,17}`) as literal text!
                            last_closed_cap = false;
                            last_closed_had_opt_cap = false;
                            last_was_quant = false;
                            last_was_keep = false;
                            out.push_str("\\{");
                            out.push_str(&pattern[i + 1..j]);
                            out.push_str("\\}");
                            i = j + 1;
                            continue;
                        }
                        if mx > 32766 {
                            has_huge_quant = true;
                        }
                    }
                    if last_was_quant {
                        return make_err("Nested quantifiers");
                    }
                    if last_was_keep && (max_v.is_none() || max_v.unwrap_or(0) > 1) {
                        return make_err("\\K+ is forbidden - matches null string many times in regex");
                    }
                    if mn > 32766 {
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
        if cur_i && ci_expand_count < 16 {
            if let Some((exp, end_pos)) =
                try_expand_ci_multifold_seq(pattern, i, cur_charset.fold_mode())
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

        let ch = pattern[i..].chars().next().unwrap();
        if !(cur_x && ch.is_ascii_whitespace()) {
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
    (out, capture_names, needs_fancy, needs_perl_vm, has_huge_quant)
}

