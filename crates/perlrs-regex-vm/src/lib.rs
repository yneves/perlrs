pub mod unidata;

#[path = "../../../src/regex_vm.rs"]
pub mod regex_vm;
pub use regex_vm::{
    expand_ascii_shorthands, is_locale_utf8, is_perl_space_char, is_perl_word_char, is_unicode_ll,
    is_unicode_lu, is_unicode_nd, is_valid_posix_name, match_shorthand_char, normalize_perl_regex,
    set_locale_is_utf8, try_compile_mini, MiniMatch, MiniProg, RegexFlags,
};
