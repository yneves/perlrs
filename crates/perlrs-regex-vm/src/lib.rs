#![forbid(unsafe_code)]

pub mod unidata;

#[path = "../../../src/regex_vm.rs"]
pub mod regex_vm;
#[path = "../../../src/regex_engine.rs"]
pub mod regex_engine;

pub use regex_vm::{
    is_locale_utf8, is_perl_space_char, is_perl_word_char, is_unicode_ll,
    is_unicode_lu, is_unicode_nd, is_valid_posix_name, match_shorthand_char, normalize_perl_regex,
    normalize_perl_regex_with_locale, set_default_match_is_utf8, set_locale_is_utf8,
    try_compile_mini, try_compile_mini_with_locale, MatchContext, MiniMatch, MiniProg,
    RegexBudget, RegexFlags, DEFAULT_REGEX_STEP_BUDGET,
};

/// Unicode full casefolding (`fc` / `\F` per Perl 5 / Unicode CaseFolding.txt C+F).
pub fn perl_fc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    perl_fc_unicode(s)
}

#[cold]
#[inline(never)]
fn perl_fc_unicode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\u{00B5}' => out.push('\u{03BC}'),            // µ -> μ
            '\u{00DF}' | '\u{1E9E}' => out.push_str("ss"), // ß / ẞ -> ss
            '\u{0130}' => out.push_str("i\u{0307}"),       // İ -> i̇
            '\u{0149}' => out.push_str("\u{02BC}n"),       // ŉ
            '\u{017F}' => out.push('s'),                   // ſ -> s
            '\u{01F0}' => out.push_str("j\u{030C}"),       // ǰ
            '\u{0345}' => out.push('\u{03B9}'),            // combining ypogegrammeni -> ι
            '\u{0390}' => out.push_str("\u{03B9}\u{0308}\u{0301}"), // ΐ
            '\u{03B0}' => out.push_str("\u{03C5}\u{0308}\u{0301}"), // ΰ
            '\u{03C2}' => out.push('\u{03C3}'),            // ς (final sigma) -> σ
            '\u{03D0}' => out.push('\u{03B2}'),            // ϐ -> β
            '\u{03D1}' => out.push('\u{03B8}'),            // ϑ -> θ
            '\u{03D5}' => out.push('\u{03C6}'),            // ϕ -> φ
            '\u{03D6}' => out.push('\u{03C0}'),            // ϖ -> π
            '\u{03F0}' => out.push('\u{03BA}'),            // ϰ -> κ
            '\u{03F1}' => out.push('\u{03C1}'),            // ϱ -> ρ
            '\u{03F4}' => out.push('\u{03B8}'),            // ϴ -> θ
            '\u{03F5}' => out.push('\u{03B5}'),            // ϵ -> ε
            '\u{0587}' => out.push_str("\u{0565}\u{0582}"), // և -> եւ
            // Cherokee folds to uppercase per Unicode CaseFolding.txt (C)
            '\u{13A0}'..='\u{13F5}' => out.push(c),
            '\u{13F8}'..='\u{13FD}' => {
                if let Some(ch) = char::from_u32(c as u32 - 8) {
                    out.push(ch);
                }
            }
            '\u{AB70}'..='\u{ABBF}' => {
                if let Some(ch) = char::from_u32(c as u32 - 0x97D0) {
                    out.push(ch);
                }
            }
            // Historic Cyrillic lowercase variants
            '\u{1C80}' => out.push('\u{0432}'),
            '\u{1C81}' => out.push('\u{0434}'),
            '\u{1C82}' => out.push('\u{043E}'),
            '\u{1C83}' => out.push('\u{0441}'),
            '\u{1C84}' | '\u{1C85}' => out.push('\u{0442}'),
            '\u{1C86}' => out.push('\u{044A}'),
            '\u{1C87}' => out.push('\u{0463}'),
            '\u{1C88}' => out.push('\u{A64B}'),
            '\u{1E96}' => out.push_str("h\u{0331}"),       // ẖ
            '\u{1E97}' => out.push_str("t\u{0308}"),       // ẗ
            '\u{1E98}' => out.push_str("w\u{030A}"),       // ẘ
            '\u{1E99}' => out.push_str("y\u{030A}"),       // ẙ
            '\u{1E9A}' => out.push_str("a\u{02BE}"),       // ẚ
            '\u{1E9B}' => out.push('\u{1E61}'),            // ẛ -> ṡ
            '\u{1F50}' => out.push_str("\u{03C5}\u{0313}"), // ὐ
            '\u{1F52}' => out.push_str("\u{03C5}\u{0313}\u{0300}"),
            '\u{1F54}' => out.push_str("\u{03C5}\u{0313}\u{0301}"),
            '\u{1F56}' => out.push_str("\u{03C5}\u{0313}\u{0342}"),
            '\u{1F80}'..='\u{1F87}' => {
                if let Some(base) = char::from_u32(0x1F00 + (c as u32 - 0x1F80)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1F88}'..='\u{1F8F}' => {
                if let Some(base) = char::from_u32(0x1F00 + (c as u32 - 0x1F88)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1F90}'..='\u{1F97}' => {
                if let Some(base) = char::from_u32(0x1F20 + (c as u32 - 0x1F90)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1F98}'..='\u{1F9F}' => {
                if let Some(base) = char::from_u32(0x1F20 + (c as u32 - 0x1F98)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1FA0}'..='\u{1FA7}' => {
                if let Some(base) = char::from_u32(0x1F60 + (c as u32 - 0x1FA0)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1FA8}'..='\u{1FAF}' => {
                if let Some(base) = char::from_u32(0x1F60 + (c as u32 - 0x1FA8)) {
                    out.push(base);
                }
                out.push('\u{03B9}');
            }
            '\u{1FB2}' => out.push_str("\u{1F70}\u{03B9}"),
            '\u{1FB3}' | '\u{1FBC}' => out.push_str("\u{03B1}\u{03B9}"),
            '\u{1FB4}' => out.push_str("\u{03AC}\u{03B9}"),
            '\u{1FB6}' => out.push_str("\u{03B1}\u{0342}"),
            '\u{1FB7}' => out.push_str("\u{03B1}\u{0342}\u{03B9}"),
            '\u{1FBE}' => out.push('\u{03B9}'),
            '\u{1FC2}' => out.push_str("\u{1F74}\u{03B9}"),
            '\u{1FC3}' | '\u{1FCC}' => out.push_str("\u{03B7}\u{03B9}"),
            '\u{1FC4}' => out.push_str("\u{03AE}\u{03B9}"),
            '\u{1FC6}' => out.push_str("\u{03B7}\u{0342}"),
            '\u{1FC7}' => out.push_str("\u{03B7}\u{0342}\u{03B9}"),
            '\u{1FD2}' => out.push_str("\u{03B9}\u{0308}\u{0300}"),
            '\u{1FD3}' => out.push_str("\u{03B9}\u{0308}\u{0301}"),
            '\u{1FD6}' => out.push_str("\u{03B9}\u{0342}"),
            '\u{1FD7}' => out.push_str("\u{03B9}\u{0308}\u{0342}"),
            '\u{1FE2}' => out.push_str("\u{03C5}\u{0308}\u{0300}"),
            '\u{1FE3}' => out.push_str("\u{03C5}\u{0308}\u{0301}"),
            '\u{1FE4}' => out.push_str("\u{03C1}\u{0313}"),
            '\u{1FE6}' => out.push_str("\u{03C5}\u{0342}"),
            '\u{1FE7}' => out.push_str("\u{03C5}\u{0308}\u{0342}"),
            '\u{1FF2}' => out.push_str("\u{1F7C}\u{03B9}"),
            '\u{1FF3}' | '\u{1FFC}' => out.push_str("\u{03C9}\u{03B9}"),
            '\u{1FF4}' => out.push_str("\u{03CE}\u{03B9}"),
            '\u{1FF6}' => out.push_str("\u{03C9}\u{0342}"),
            '\u{1FF7}' => out.push_str("\u{03C9}\u{0342}\u{03B9}"),
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            '\u{FB13}' => out.push_str("\u{0574}\u{0576}"),
            '\u{FB14}' => out.push_str("\u{0574}\u{0565}"),
            '\u{FB15}' => out.push_str("\u{0574}\u{056B}"),
            '\u{FB16}' => out.push_str("\u{057E}\u{0576}"),
            '\u{FB17}' => out.push_str("\u{0574}\u{056D}"),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}
