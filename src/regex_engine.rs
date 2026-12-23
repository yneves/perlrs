use std::collections::VecDeque;
use std::rc::Rc;

use rustc_hash::FxHashMap;

pub const MAX_REGEX_CACHE: usize = 4096;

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
}

impl RegexFlags {
    pub fn from_str(s: &str) -> Self {
        let mut f = Self::default();
        for ch in s.chars() {
            match ch {
                'i' => f.case_insensitive = true,
                'm' => f.multiline = true,
                's' => {
                    f.singleline = true;
                    f.translit_squash = true;
                }
                'x' => f.extended = true,
                'g' => f.global = true,
                'c' => {
                    f.keep_pos = true;
                    f.translit_comp = true;
                }
                'o' => f.compile_once = true,
                'r' => f.non_destructive = true,
                'e' => f.eval_replace = true,
                'd' => f.translit_del = true,
                _ => {}
            }
        }
        f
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
        }
        out
    }

    pub fn cache_key(&self) -> u8 {
        (self.case_insensitive as u8)
            | ((self.multiline as u8) << 1)
            | ((self.singleline as u8) << 2)
            | ((self.extended as u8) << 3)
            | ((self.global as u8) << 4)
    }
}

pub enum RegexBackend {
    /// Tier 0: Pure case-sensitive literal substring (`memchr::memmem::Finder`, zero DFA compile).
    Literal(memchr::memmem::Finder<'static>),
    /// Tier 0.5: Pure ASCII single-capture `[prefix]?(<class>+)[suffix]?` with SIMD `memmem::Finder`
    /// anchor and disjoint-boundary greedy proof (`!class[suffix[0]]` when suffix is non-empty).
    AnchoredClassCapture {
        prefix: Box<[u8]>,
        suffix: Box<[u8]>,
        finder: memchr::memmem::Finder<'static>,
        anchor_is_prefix: bool,
        class: Box<[bool; 256]>,
    },
    /// Tier 1: Linear-time DFA / SIMD engine (immune to catastrophic backtracking).
    Fast(regex::Regex),
    /// Tier 2: Full backtracking engine for backreferences, lookarounds, etc.
    Fancy(fancy_regex::Regex),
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

fn build_ascii_class(inner: &[u8]) -> Option<Box<[bool; 256]>> {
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
                for &b in b" \t\n\r\x0c" {
                    cls[b as usize] = true;
                }
            }
            b'S' => {
                for b in 0..=255u8 {
                    cls[b as usize] = !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c');
                }
            }
            _ => return None,
        }
        return Some(cls);
    }
    if inner.len() >= 3 && inner[0] == b'[' && inner[inner.len() - 1] == b']' {
        let mut body = &inner[1..inner.len() - 1];
        if body.is_empty() || body.contains(&b'\\') || body.windows(2).any(|w| w == b"[:") {
            return None;
        }
        let neg = body[0] == b'^';
        if neg {
            body = &body[1..];
            if body.is_empty() {
                return None;
            }
        }
        let mut i = 0usize;
        while i < body.len() {
            if i + 2 < body.len() && body[i + 1] == b'-' {
                let lo = body[i];
                let hi = body[i + 2];
                if lo > hi {
                    return None;
                }
                for b in lo..=hi {
                    cls[b as usize] = true;
                }
                i += 3;
            } else {
                cls[body[i] as usize] = true;
                i += 1;
            }
        }
        if neg {
            for b in 0..=255usize {
                cls[b] = !cls[b];
            }
        }
        return Some(cls);
    }
    None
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

fn extract_literal_needle(pattern: &str, flags: RegexFlags) -> Option<Box<[u8]>> {
    if flags.case_insensitive || flags.multiline || flags.singleline || flags.extended {
        return None;
    }
    if pattern.is_empty() {
        return None;
    }
    if pattern.bytes().any(|b| {
        matches!(
            b,
            b'\\' | b'.' | b'^' | b'$' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|'
        )
    }) {
        return None;
    }
    Some(pattern.as_bytes().to_vec().into_boxed_slice())
}

#[derive(Clone, Debug)]
pub struct MatchResult {
    pub full_span: (usize, usize),
    /// 1-indexed capture group spans (`captures[0]` is `$1`).
    pub captures: Vec<Option<(usize, usize)>>,
    pub named: Vec<(String, String)>,
}

impl CompiledRegex {
    pub fn compile(pattern: &str, flags: RegexFlags) -> Result<Self, String> {
        let normalized = normalize_perl_regex(pattern, flags);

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

        // Tier 1: Try linear-time `regex::Regex` first (bounded lazy DFA size for low RSS)
        let fast_res = regex::RegexBuilder::new(&normalized)
            .dfa_size_limit(64 * 1024)
            .size_limit(256 * 1024)
            .build()
            .or_else(|_| regex::Regex::new(&normalized));
        if let Ok(fast) = fast_res {
            let capture_names = fast
                .capture_names()
                .skip(1)
                .map(|n| n.map(|s| s.to_owned()))
                .collect();
            return Ok(Self {
                pattern: pattern.to_owned(),
                flags,
                backend: RegexBackend::Fast(fast),
                capture_names,
                literal_needle,
                capture_locs: std::cell::RefCell::new(None),
            });
        }

        // Tier 2: Fall back to `fancy_regex::Regex` for backreferences & lookarounds
        match fancy_regex::Regex::new(&normalized) {
            Ok(fancy) => {
                let capture_names = fancy
                    .capture_names()
                    .skip(1)
                    .map(|n| n.map(|s| s.to_owned()))
                    .collect();
                Ok(Self {
                    pattern: pattern.to_owned(),
                    flags,
                    backend: RegexBackend::Fancy(fancy),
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
                | RegexBackend::AnchoredClassCapture { .. }
                | RegexBackend::Fast(_)
        )
    }

    pub fn to_perl_string(&self) -> String {
        let pos = self.flags.flag_string();
        let neg_all = ['m', 's', 'i', 'x'];
        let mut neg = String::new();
        for c in neg_all {
            if !pos.contains(c) {
                neg.push(c);
            }
        }
        format!("(?^{}:{}{})", if pos.is_empty() { "" } else { &pos }, self.pattern, if neg.is_empty() { "" } else { "" })
    }

    pub fn find_from(&self, text: &str, start_byte: usize) -> Option<MatchResult> {
        if start_byte > text.len() {
            return None;
        }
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
            RegexBackend::Fast(re) => {
                let caps = re.captures_at(text, start_byte)?;
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let (Some(sp), Some(Some(name))) = (span, self.capture_names.get(i - 1)) {
                        named.push((name.clone(), text[sp.0..sp.1].to_owned()));
                    }
                    captures.push(span);
                }
                Some(MatchResult {
                    full_span: (m0.start(), m0.end()),
                    captures,
                    named,
                })
            }
            RegexBackend::Fancy(re) => {
                let caps = re.captures_from_pos(text, start_byte).ok()??;
                let m0 = caps.get(0)?;
                let mut captures = Vec::with_capacity(caps.len().saturating_sub(1));
                let mut named = Vec::new();
                for i in 1..caps.len() {
                    let span = caps.get(i).map(|m| (m.start(), m.end()));
                    if let (Some(sp), Some(Some(name))) = (span, self.capture_names.get(i - 1)) {
                        named.push((name.clone(), text[sp.0..sp.1].to_owned()));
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
    }

    /// Find all non-overlapping matches (for list-context `m//g`).
    pub fn find_all(&self, text: &str) -> Vec<MatchResult> {
        let mut results = Vec::new();
        let mut pos = 0;
        while let Some(m) = self.find_from(text, pos) {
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
        let mut parts = Vec::new();
        let mut pos = 0usize;
        let max_parts = if limit > 0 { limit as usize } else { usize::MAX };

        while parts.len() + 1 < max_parts {
            let Some(m) = self.find_from(text, pos) else {
                break;
            };
            if m.full_span.0 == m.full_span.1 && m.full_span.0 == pos && pos == 0 {
                // Zero-width match at start: emit empty only if splitting by empty pattern
                if self.pattern.is_empty() {
                    if let Some(ch) = text[pos..].chars().next() {
                        parts.push(ch.to_string());
                        pos += ch.len_utf8();
                        continue;
                    } else {
                        break;
                    }
                }
            }
            if self.pattern.is_empty() {
                if pos >= text.len() {
                    break;
                }
                let ch = text[pos..].chars().next().unwrap();
                parts.push(ch.to_string());
                pos += ch.len_utf8();
                continue;
            }
            parts.push(text[pos..m.full_span.0].to_owned());
            for cap in &m.captures {
                if let Some((cs, ce)) = cap {
                    parts.push(text[*cs..*ce].to_owned());
                } else {
                    parts.push(String::new());
                }
            }
            pos = if m.full_span.1 == m.full_span.0 {
                if pos >= text.len() {
                    break;
                }
                pos + text[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1)
            } else {
                m.full_span.1
            };
        }

        if self.pattern.is_empty() {
            if pos < text.len() {
                parts.push(text[pos..].to_owned());
            }
        } else if pos <= text.len() {
            parts.push(text[pos..].to_owned());
        }

        if limit == 0 {
            while parts.last().map(|s| s.is_empty()).unwrap_or(false) {
                parts.pop();
            }
        }
        parts
    }
}

/// Normalize a subset of Perl regex syntax idioms to Rust `regex` / `fancy-regex` syntax.
fn normalize_perl_regex(pattern: &str, flags: RegexFlags) -> String {
    let mut prefix = String::new();
    let f = flags.flag_string();
    if !f.is_empty() {
        prefix.push_str("(?");
        prefix.push_str(&f);
        prefix.push(')');
    }

    // Handle `(?^flags:...)` -> `(?flags-other:...)` and `\z` -> `\z`
    let mut out = String::with_capacity(prefix.len() + pattern.len());
    out.push_str(&prefix);

    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                // Perl \Z matches before optional trailing newline at end of string
                b'Z' => {
                    out.push_str("(?:\\n?\\z)");
                    i += 2;
                    continue;
                }
                _ => {
                    out.push('\\');
                    out.push(next as char);
                    i += 2;
                    continue;
                }
            }
        }
        // Handle `(?^...)` flag reset syntax introduced in Perl 5.14
        if bytes[i] == b'(' && i + 2 < bytes.len() && bytes[i + 1] == b'?' && bytes[i + 2] == b'^' {
            let mut j = i + 3;
            let mut on = String::new();
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                on.push(bytes[j] as char);
                j += 1;
            }
            let mut off = String::new();
            for c in ['i', 'm', 's', 'x'] {
                if !on.contains(c) {
                    off.push(c);
                }
            }
            out.push_str("(?");
            out.push_str(&on);
            if !off.is_empty() {
                out.push('-');
                out.push_str(&off);
            }
            i = j;
            continue;
        }
        let ch = pattern[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Bounded LRU-ish FIFO regex cache so dynamic `/$var/` loops never leak memory.
pub struct RegexCache {
    map: FxHashMap<(String, u8), Rc<CompiledRegex>>,
    order: VecDeque<(String, u8)>,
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

/// Expand a classic Perl transliteration spec (`a-z`, `\n`, `\-`, etc.) into a `Vec<char>`.
pub fn expand_tr_spec(spec: &str) -> Vec<char> {
    let mut out = Vec::new();
    let chars: Vec<char> = spec.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'f' => '\x0c',
                'b' => '\x08',
                'a' => '\x07',
                'e' => '\x1b',
                other => other,
            }
        } else {
            chars[i]
        };

        if i + 2 < chars.len() && chars[i + 1] == '-' {
            let end_c = if chars[i + 2] == '\\' && i + 3 < chars.len() {
                i += 3;
                chars[i]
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

/// Execute classic Perl `tr/SEARCH/REPLACE/cds`. Returns `(new_string, count)`.
pub fn apply_tr(input: &str, search: &str, replace: &str, flags: RegexFlags) -> (String, usize) {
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
