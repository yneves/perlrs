use rustc_hash::FxHashMap;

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
    M,
    Nd,
    Pc,
    P,
    S,
    Cc,
    Z,
    Zs,
    Zl,
    Zp,
    Alphabetic,
    Lowercase,
    Uppercase,
    Ascii,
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
fn match_mini_prop_raw(ch: char, kind: MiniPropKind) -> bool {
    let cp = ch as u32;
    match kind {
        MiniPropKind::Lu => is_unicode_lu(ch),
        MiniPropKind::Ll => is_unicode_ll(ch),
        MiniPropKind::L | MiniPropKind::Alphabetic => ch.is_alphabetic(),
        MiniPropKind::Lowercase => ch.is_lowercase(),
        MiniPropKind::Uppercase => ch.is_uppercase(),
        MiniPropKind::M => is_unicode_mark(ch),
        MiniPropKind::Nd => is_unicode_nd(ch),
        MiniPropKind::Pc => {
            ch == '_'
                || matches!(
                    cp,
                    0x203F | 0x2040 | 0x2054 | 0xFE33 | 0xFE34 | 0xFE4D..=0xFE4F | 0xFF3F
                )
        }
        MiniPropKind::Cc => ch.is_control(),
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
    }
}

#[inline]
fn match_mini_prop(ch: char, kind: MiniPropKind, ci: bool) -> bool {
    if match_mini_prop_raw(ch, kind) {
        return true;
    }
    if ci && !matches!(kind, MiniPropKind::Ascii | MiniPropKind::Cc | MiniPropKind::Z | MiniPropKind::Zs | MiniPropKind::Zl | MiniPropKind::Zp | MiniPropKind::Nd) {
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
    match prop {
        "Lu" => Some(MiniPropKind::Lu),
        "Ll" => Some(MiniPropKind::Ll),
        "L" => Some(MiniPropKind::L),
        "M" => Some(MiniPropKind::M),
        "Nd" => Some(MiniPropKind::Nd),
        "Pc" => Some(MiniPropKind::Pc),
        "P" => Some(MiniPropKind::P),
        "S" => Some(MiniPropKind::S),
        "Cc" => Some(MiniPropKind::Cc),
        "Z" => Some(MiniPropKind::Z),
        "Zs" => Some(MiniPropKind::Zs),
        "Zl" => Some(MiniPropKind::Zl),
        "Zp" => Some(MiniPropKind::Zp),
        "Alphabetic" => Some(MiniPropKind::Alphabetic),
        "Lowercase" | "Lower" => Some(MiniPropKind::Lowercase),
        "Uppercase" | "Upper" => Some(MiniPropKind::Uppercase),
        "ASCII" | "Ascii" => Some(MiniPropKind::Ascii),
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

#[inline]
fn chars_eq_ci(a: char, b: char, ascii_aa: bool) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return (a as u8).eq_ignore_ascii_case(&(b as u8));
    }
    if ascii_aa && (a.is_ascii() != b.is_ascii()) {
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
    ascii_aa: bool,
}

impl MiniClass {
    #[inline]
    fn matches_char(&self, ch: char) -> bool {
        let hit = if ch.is_ascii() {
            let b = ch as u8;
            if self.table[b as usize] {
                true
            } else if self.ci
                && !self.ascii_aa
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
                let ascii_fold = !self.ascii_aa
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
fn match_backref_ci_full(text: &str, pos: usize, sub: &str, ascii_aa: bool) -> Option<usize> {
    let mut sub_folded: Vec<char> = Vec::with_capacity(sub.len());
    for sc in sub.chars() {
        if ascii_aa {
            full_casefold_char_aa(sc, &mut sub_folded);
        } else {
            full_casefold_char(sc, &mut sub_folded);
        }
    }
    let mut cur = pos;
    let mut idx = 0usize;
    let mut tc_buf: Vec<char> = Vec::with_capacity(4);
    while idx < sub_folded.len() {
        let tc = text[cur..].chars().next()?;
        tc_buf.clear();
        if ascii_aa {
            full_casefold_char_aa(tc, &mut tc_buf);
        } else {
            full_casefold_char(tc, &mut tc_buf);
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
fn try_expand_ci_multifold_seq(pattern: &str, i: usize, ascii_aa: bool) -> Option<(&'static str, usize)> {
    let bytes = pattern.as_bytes();
    let (c1, e1) = parse_pat_atom_cp(pattern, i)?;
    if ascii_aa {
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
fn try_expand_ci_multifold_class(pattern: &str, start: usize, ascii_aa: bool) -> Option<(String, usize)> {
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
                    let exp = if ascii_aa {
                        multifold_expansion_for_cp_aa(cp)
                    } else {
                        multifold_expansion_for_cp(cp)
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
                    let exp = if ascii_aa {
                        multifold_expansion_for_cp_aa(cp)
                    } else {
                        multifold_expansion_for_cp(cp)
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
enum MiniInst {
    Byte(u8),
    ByteCI { b: u8, ascii_aa: bool },
    Char(char),
    CharCI { ch: char, ascii_aa: bool },
    Any { dotall: bool },
    Class(Box<MiniClass>),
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
    SubCallNamed { name: String, target_pc: usize },
    Backref { group: usize, ci: bool, ascii_aa: bool },
    LoopInit(usize),
    LoopStep {
        slot: usize,
        min: usize,
        max: Option<usize>,
        body_pc: usize,
        exit_pc: usize,
        lazy: bool,
        clear_caps: Option<(usize, usize)>,
    },
    Lookahead { neg: bool, end_pc: usize },
    Lookbehind {
        neg: bool,
        min_len: usize,
        max_len: Option<usize>,
        end_pc: usize,
    },
    Atomic { end_pc: usize },
    CondCap { group: usize, no_pc: usize },
    CondRec { target_group: Option<usize>, no_pc: usize },
    CondAssert {
        cond_end_pc: usize,
        neg: bool,
        is_lookbehind: bool,
        lb_min: usize,
        lb_max: Option<usize>,
        no_pc: usize,
    },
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
            MiniInst::LoopStep {
                body_pc, exit_pc, ..
            } => {
                *body_pc += delta;
                *exit_pc += delta;
            }
            MiniInst::Lookahead { end_pc, .. }
            | MiniInst::Lookbehind { end_pc, .. }
            | MiniInst::Atomic { end_pc } => {
                *end_pc += delta;
            }
            MiniInst::CondCap { no_pc, .. } | MiniInst::CondRec { no_pc, .. } => {
                *no_pc += delta;
            }
            MiniInst::CondAssert {
                cond_end_pc, no_pc, ..
            } => {
                *cond_end_pc += delta;
                *no_pc += delta;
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
            MiniInst::ByteCI { ascii_aa, .. } => {
                min_l += 1;
                let mx = if *ascii_aa { 1 } else { 3 };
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
            MiniInst::Lookahead { end_pc, .. } | MiniInst::Lookbehind { end_pc, .. } => {
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::Atomic { end_pc } => {
                let (bmin, bmax) = measure_mini_len(insts, pc + 1, (*end_pc).min(end));
                min_l += bmin;
                max_l = max_l.and_then(|m| bmax.map(|bm| m.saturating_add(bm)));
                pc = (*end_pc + 1).min(end);
            }
            MiniInst::LoopStep {
                min,
                max,
                body_pc,
                exit_pc,
                ..
            } => {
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

struct MiniCompiler<'a> {
    pat: &'a str,
    bytes: &'a [u8],
    pos: usize,
    flag_stack: Vec<(bool, bool, bool, bool, bool)>,
    num_caps: usize,
    num_loops: usize,
    name_to_group: FxHashMap<String, usize>,
}

impl<'a> MiniCompiler<'a> {
    fn cur_flags(&self) -> (bool, bool, bool, bool, bool) {
        *self
            .flag_stack
            .last()
            .unwrap_or(&(false, false, false, false, false))
    }

    fn skip_x_ws(&mut self) {
        loop {
            let (_, _, _, cur_x, _) = self.cur_flags();
            if !cur_x || self.pos >= self.bytes.len() {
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
            out.push(MiniInst::LoopStep {
                slot,
                min: min_rep,
                max: max_opt,
                body_pc: 2,
                exit_pc: 2 + n + 1,
                lazy,
                clear_caps,
            });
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
        let (cur_i, cur_m, cur_s, _, cur_aa) = self.cur_flags();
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
                            ascii_aa: cur_aa,
                        }])
                    } else {
                        Some(vec![MiniInst::Byte(ch as u8)])
                    }
                } else if cur_i {
                    Some(vec![MiniInst::CharCI {
                        ch,
                        ascii_aa: cur_aa,
                    }])
                } else {
                    Some(vec![MiniInst::Char(ch)])
                }
            }
        }
    }

    fn parse_class(&mut self) -> Option<MiniClass> {
        let (cur_i, _, _, _, cur_aa) = self.cur_flags();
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
                    ascii_aa: cur_aa,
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
                                ascii_aa: cur_aa || pname == "ascii",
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
        let (cur_i, _, _, _, cur_aa) = self.cur_flags();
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
                    ascii_aa: cur_aa,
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
                    ascii_aa: cur_aa,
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
                            ascii_aa: cur_aa,
                        }])
                    } else {
                        Some(vec![MiniInst::Byte(ch as u8)])
                    }
                } else if cur_i {
                    Some(vec![MiniInst::CharCI {
                        ch,
                        ascii_aa: cur_aa,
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
                            ascii_aa: cur_aa,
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
                            ascii_aa: cur_aa,
                        }])
                    } else {
                        Some(vec![MiniInst::Char(ch)])
                    }
                }
            }
        }
    }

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
            out.push(MiniInst::CondAssert {
                cond_end_pc,
                neg,
                is_lookbehind: is_lb,
                lb_min,
                lb_max,
                no_pc,
            });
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
        // Backtracking control verbs `(*FAIL)`, `(*F)`, `(*ACCEPT)`, `(*PRUNE)`, `(*THEN)`, `(*SKIP)`, `(*MARK:...)`
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'*' {
            let rel = self.pat[self.pos + 1..].find(')')?;
            let raw_verb = &self.pat[self.pos + 1..self.pos + 1 + rel];
            self.pos += 1 + rel + 1;
            let verb = raw_verb.split(':').next().unwrap_or(raw_verb);
            let inst = match verb {
                "FAIL" | "F" => MiniInst::VerbFail,
                "ACCEPT" => MiniInst::VerbAccept,
                "PRUNE" | "COMMIT" => MiniInst::VerbPrune,
                "THEN" => MiniInst::VerbThen,
                "SKIP" => MiniInst::VerbSkip,
                "MARK" | "" => return Some(Vec::new()),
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
                    return Some(vec![MiniInst::SubCallNamed { name, target_pc: 0 }]);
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
                        let end_pc = 1 + body.len();
                        shift_mini_pcs(&mut body, 1);
                        let mut out = Vec::with_capacity(body.len() + 2);
                        out.push(MiniInst::Lookbehind {
                            neg,
                            min_len,
                            max_len,
                            end_pc,
                        });
                        out.extend(body);
                        out.push(MiniInst::Match);
                        return Some(out);
                    }
                    let rel = self.pat[self.pos..].find('>')?;
                    let name = self.pat[self.pos..self.pos + rel].to_owned();
                    self.pos += rel + 1;
                    self.num_caps += 1;
                    let g = self.num_caps;
                    self.name_to_group.insert(name, g);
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
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'-' && !in_off {
                            in_off = true;
                            self.pos += 1;
                        } else if matches!(c, b'i' | b'm' | b's' | b'x' | b'a' | b'u' | b'd' | b'l' | b'p')
                        {
                            let val = !in_off;
                            match c {
                                b'i' => new_f.0 = val,
                                b'm' => new_f.1 = val,
                                b's' => new_f.2 = val,
                                b'x' => new_f.3 = val,
                                b'a' if !in_off => {
                                    a_cnt = a_cnt.saturating_add(1);
                                    if a_cnt >= 2 {
                                        new_f.4 = true;
                                    }
                                }
                                b'u' | b'd' | b'l' if !in_off => {
                                    new_f.4 = false;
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
        flag_stack: vec![flags],
        num_caps: 0,
        num_loops: 0,
        name_to_group: FxHashMap::default(),
    };
    let mut code = comp.parse_alt()?;
    comp.skip_x_ws();
    if comp.pos != comp.bytes.len() || code.len() > 32_768 {
        return None;
    }
    code.push(MiniInst::Match);

    // Patch pass: resolve GroupEntry(g) PCs and patch SubCall / SubCallNamed targets.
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
            MiniInst::SubCall { group, target_pc } => {
                let pc = *group_pcs.get(*group)?.as_ref()?;
                *target_pc = pc;
            }
            MiniInst::SubCallNamed { name, target_pc } => {
                let &g = comp.name_to_group.get(name.as_str())?;
                let pc = *group_pcs.get(g)?.as_ref()?;
                *target_pc = pc;
            }
            _ => {}
        }
    }

    let anchored_g = matches!(code.first(), Some(MiniInst::AnchorG));
    let anchored_start = matches!(code.first(), Some(MiniInst::AnchorAbsStart))
        || (!flags.1
            && matches!(code.first(), Some(MiniInst::AnchorStart { multiline: false })));
    Some(MiniProg {
        code,
        num_caps: comp.num_caps,
        num_loops: comp.num_loops,
        is_linear,
        anchored_g,
        anchored_start,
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
        if self.anchored_g || self.anchored_start {
            let try_pos = if self.anchored_g {
                start_byte
            } else if start_byte == 0 {
                0
            } else {
                return None;
            };
            let mut state = self.new_state(try_pos);
            match self.exec_at(text, 0, try_pos, start_byte, &mut state, &mut steps, None, 0, 0) {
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
            match self.exec_at(text, 0, pos, start_byte, &mut state, &mut steps, None, 0, 0) {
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
            if let Some(Some(name)) = capture_names.get(i - 1) {
                named.push((name.clone(), sp.map(|span| text[span.0..span.1].to_owned())));
            }
            captures.push(sp);
        }
        MiniMatch {
            full_span: (start, end),
            captures,
            named,
        }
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
        exact_end: Option<usize>,
        depth: usize,
        base_call_depth: usize,
    ) -> MiniOutcome {
        if depth > 512 {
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
                    let saved = state.clone();
                    match self.exec_at(
                        text,
                        *a,
                        pos,
                        g_pos,
                        state,
                        steps,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack => {
                            *state = saved;
                            pc = *b;
                        }
                        other => return other,
                    }
                }
                MiniInst::AltSplit(a, b) => {
                    let saved = state.clone();
                    match self.exec_at(
                        text,
                        *a,
                        pos,
                        g_pos,
                        state,
                        steps,
                        exact_end,
                        depth + 1,
                        base_call_depth,
                    ) {
                        MiniOutcome::Backtrack | MiniOutcome::Then => {
                            *state = saved;
                            pc = *b;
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
                    if state.call_stack.len() >= 64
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
                MiniInst::SubCallNamed { target_pc, .. } => {
                    // Patched during compile; find group from target_pc - 1
                    let group = match self.code.get(target_pc.saturating_sub(1)) {
                        Some(MiniInst::GroupEntry(g)) => *g,
                        _ => 0,
                    };
                    if state.call_stack.len() >= 64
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
                MiniInst::LoopStep {
                    slot,
                    min,
                    max,
                    body_pc,
                    exit_pc,
                    lazy,
                    clear_caps,
                } => {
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
                            exact_end,
                            depth + 1,
                            base_call_depth,
                        ) {
                            MiniOutcome::Backtrack => {
                                *state = saved;
                                state.loop_counts[*slot] = count + 1;
                                state.loop_pos[*slot] = pos;
                                pc = *body_pc;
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
                                pc = *exit_pc;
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
                MiniInst::ByteCI { b, ascii_aa } => {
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
                    } else if !*ascii_aa {
                        let Some(ch) = text[pos..].chars().next() else {
                            return MiniOutcome::Backtrack;
                        };
                        if chars_eq_ci(*b as char, ch, false) {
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
                MiniInst::CharCI { ch: target, ascii_aa } => {
                    let Some(ch) = text[pos..].chars().next() else {
                        return MiniOutcome::Backtrack;
                    };
                    if chars_eq_ci(*target, ch, *ascii_aa) {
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
                    ascii_aa,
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
                            let Some(next_pos) = match_backref_ci_full(text, pos, sub, *ascii_aa) else {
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
                    let matched = matches!(
                        self.exec_at(text, pc + 1, pos, g_pos, &mut tmp, steps, None, depth + 1, sub_base),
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
                MiniInst::Lookbehind {
                    neg,
                    min_len,
                    max_len,
                    end_pc,
                } => {
                    let mut matched = false;
                    if pos >= *min_len {
                        let min_start = match *max_len {
                            Some(mx) => pos.saturating_sub(mx),
                            None => 0,
                        };
                        let max_start = pos - *min_len;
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
                    match self.exec_at(
                        text,
                        pc + 1,
                        pos,
                        g_pos,
                        state,
                        steps,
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
                MiniInst::CondAssert {
                    cond_end_pc,
                    neg,
                    is_lookbehind,
                    lb_min,
                    lb_max,
                    no_pc,
                } => {
                    let mut cond_ok = false;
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
    let mut has_named_caps = false;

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
    let mut last_atom_start = out.len();
    let mut needs_fancy = false;
    let mut needs_perl_vm = flags.is_ascii_aa();
    let mut has_huge_quant = false;
    let mut in_char_class = false;
    let mut class_start = false;
    let mut ci_expand_count = 0usize;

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
            last_atom_start = out.len();
            // Positive or negated Unicode multi-char casefold class
            if cur_i && ci_expand_count < 16 {
                if let Some((expanded, end_pos)) =
                    try_expand_ci_multifold_class(pattern, i, cur_charset == CharsetMode::AsciiAA)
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
                    out.push_str("\\K");
                    needs_fancy = true;
                    needs_perl_vm = true;
                    i += 2;
                    continue;
                }
                // Perl \N (without `{...}`) matches any char except \n (even under /s)
                b'N' if bytes.get(i + 2) != Some(&b'{') => {
                    last_atom_start = out.len();
                    out.push_str("[^\\n]");
                    i += 2;
                    continue;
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
                            try_expand_ci_multifold_seq(pattern, i, cur_charset == CharsetMode::AsciiAA)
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
                                && cur_charset != CharsetMode::AsciiAA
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
                // \p{...}, \P{...}, \N{...} are single atoms; also single-letter \pL / \PL
                b'p' | b'P' | b'N' if bytes.get(i + 2) == Some(&b'{') => {
                    last_atom_start = out.len();
                    if let Some(rel_end) = pattern[i + 3..].find('}') {
                        let end = i + 3 + rel_end + 1;
                        out.push_str(&pattern[i..end]);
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
                            let inner = &pattern[i + 3..i + 3 + rel_end];
                            let after = i + 3 + rel_end + 1;
                            let next_dig = bytes.get(after).map(|b| b.is_ascii_digit()).unwrap_or(false);
                            if let Some(neg_s) = inner.strip_prefix('-') {
                                if !neg_s.is_empty() && neg_s.bytes().all(|b| b.is_ascii_digit()) {
                                    if let Ok(n) = neg_s.parse::<usize>() {
                                        if n >= 1 && n <= capture_count {
                                            emit_numbered_backref(
                                                &mut out,
                                                capture_count + 1 - n,
                                                &capture_names,
                                                &name_to_internal,
                                                next_dig,
                                            );
                                            i = after;
                                            continue;
                                        }
                                    }
                                }
                            } else if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                                if let Ok(n) = inner.parse::<usize>() {
                                    if n >= 1 {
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
                                }
                            } else if !inner.is_empty() {
                                emit_named_backref(&mut out, inner, &name_to_internal, next_dig);
                                i = after;
                                continue;
                            }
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
                            if let Ok(n) = pattern[dstart..j].parse::<usize>() {
                                let next_dig = bytes.get(j).map(|b| b.is_ascii_digit()).unwrap_or(false);
                                if neg {
                                    if n >= 1 && n <= capture_count {
                                        emit_numbered_backref(
                                            &mut out,
                                            capture_count + 1 - n,
                                            &capture_names,
                                            &name_to_internal,
                                            next_dig,
                                        );
                                        i = j;
                                        continue;
                                    }
                                } else if n >= 1 {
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
                    let close_ch = match bytes[i + 2] {
                        b'<' => '>',
                        b'\'' => '\'',
                        _ => '}',
                    };
                    if let Some(rel_end) = pattern[i + 3..].find(close_ch) {
                        let raw_name = &pattern[i + 3..i + 3 + rel_end];
                        let name = raw_name.trim();
                        let after = i + 3 + rel_end + 1;
                        let next_dig = bytes.get(after).map(|b| b.is_ascii_digit()).unwrap_or(false);
                        if !name.is_empty() {
                            emit_named_backref(&mut out, name, &name_to_internal, next_dig);
                            i = after;
                            continue;
                        }
                    }
                    out.push_str("\\k");
                    i += 2;
                    continue;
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
                        out.push('\\');
                        out.push(next as char);
                        i += 2;
                        continue;
                    }
                    // Multi-digit: if decimal <= capture_count, it's a backref; otherwise octal.
                    let dec_opt = pattern[dstart..dend].parse::<usize>().ok();
                    if let Some(g) = dec_opt {
                        if g <= capture_count {
                            needs_fancy = true;
                            needs_perl_vm = true;
                            out.push('\\');
                            out.push_str(&pattern[dstart..dend]);
                            i = dend;
                            continue;
                        }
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
                        // Inline comment `(?#...)`
                        b'#' => {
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
                                    'd' => new_charset = CharsetMode::Default,
                                    _ => {}
                                }
                                j += 1;
                            }
                            if new_charset == CharsetMode::AsciiAA {
                                needs_perl_vm = true;
                                on.push_str("aa");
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
                                if !name.is_empty()
                                    && is_ident_start(name.as_bytes()[0])
                                    && name.as_bytes()[1..].iter().all(|&b| is_ident_cont(b))
                                {
                                    group_start_stack.push(out.len());
                                    last_atom_start = out.len();
                                    capture_count += 1;
                                    has_named_caps = true;
                                    capture_names.push(Some(name.to_owned()));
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
                                if !name.is_empty()
                                    && is_ident_start(name.as_bytes()[0])
                                    && name.as_bytes()[1..].iter().all(|&b| is_ident_cont(b))
                                {
                                    group_start_stack.push(out.len());
                                    last_atom_start = out.len();
                                    capture_count += 1;
                                    has_named_caps = true;
                                    capture_names.push(Some(name.to_owned()));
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
                        }
                        // `(?P<name>...)`
                        b'P' if i + 3 < bytes.len() && bytes[i + 3] == b'<' => {
                            if let Some(rel_end) = pattern[i + 4..].find('>') {
                                let name = &pattern[i + 4..i + 4 + rel_end];
                                if !name.is_empty()
                                    && is_ident_start(name.as_bytes()[0])
                                    && name.as_bytes()[1..].iter().all(|&b| is_ident_cont(b))
                                {
                                    group_start_stack.push(out.len());
                                    last_atom_start = out.len();
                                    capture_count += 1;
                                    has_named_caps = true;
                                    capture_names.push(Some(name.to_owned()));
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
                                        b'd' if !in_off => new_charset = CharsetMode::Default,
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
                capture_names.push(None);
                flag_stack.push(cur);
                group_meta_stack.push((capture_count, false));
                out.push('(');
            }
            i += 1;
            continue;
        }

        if bytes[i] == b')' {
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
            last_closed_cap = false;
            last_closed_had_opt_cap = false;
            out.push('|');
            last_atom_start = out.len();
            i += 1;
            continue;
        }

        // Quantifiers `*`, `+`, `?` (including possessive `*+`, `++`, `?+` -> `(?>...)`)
        if matches!(bytes[i], b'*' | b'+' | b'?') {
            let q = bytes[i] as char;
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
            if bytes.get(i + 1) == Some(&b'+') && last_atom_start < out.len() {
                let atom = out[last_atom_start..].to_owned();
                out.truncate(last_atom_start);
                out.push_str("(?>");
                out.push_str(&atom);
                out.push(q);
                out.push(')');
                needs_fancy = true;
                i += 2;
                continue;
            }
            out.push(q);
            if bytes.get(i + 1) == Some(&b'?') {
                out.push('?');
                i += 2;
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
                    let norm_q = match (has_comma, max_v) {
                        (false, _) => format!("{{{}}}", mn),
                        (true, None) => format!("{{{},}}", mn),
                        (true, Some(mx)) => format!("{{{},{}}}", mn, mx),
                    };
                    if bytes.get(j + 1) == Some(&b'+') && last_atom_start < out.len() {
                        let atom = out[last_atom_start..].to_owned();
                        out.truncate(last_atom_start);
                        out.push_str("(?>");
                        out.push_str(&atom);
                        out.push_str(&norm_q);
                        out.push(')');
                        needs_fancy = true;
                        i = j + 2;
                        continue;
                    }
                    out.push_str(&norm_q);
                    if bytes.get(j + 1) == Some(&b'?') {
                        out.push('?');
                        i = j + 2;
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
                try_expand_ci_multifold_seq(pattern, i, cur_charset == CharsetMode::AsciiAA)
            {
                last_atom_start = out.len();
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
            last_atom_start = out.len();
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, capture_names, needs_fancy, needs_perl_vm, has_huge_quant)
}

