use rustc_hash::FxHashMap;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SymId(pub u32);

impl SymId {
    pub const MAIN: SymId = SymId(0);
    pub const UNIVERSAL: SymId = SymId(1);
    pub const DESTROY: SymId = SymId(2);
    pub const AUTOLOAD: SymId = SymId(3);
    pub const ISA: SymId = SymId(4);
    pub const IMPORT: SymId = SymId(5);
    pub const UNIMPORT: SymId = SymId(6);
    pub const UNDERSCORE: SymId = SymId(7); // _
    pub const ARGV: SymId = SymId(8);
    pub const INC: SymId = SymId(9);
    pub const ENV: SymId = SymId(10);
    pub const SIG: SymId = SymId(11);
    pub const A: SymId = SymId(12);
    pub const B: SymId = SymId(13);
    pub const STDIN: SymId = SymId(14);
    pub const STDOUT: SymId = SymId(15);
    pub const STDERR: SymId = SymId(16);
    pub const DATA: SymId = SymId(17);
    pub const EMPTY: SymId = SymId(18);
    pub const NEW: SymId = SymId(19);
    pub const SUPER: SymId = SymId(20);
    pub const EXPORT: SymId = SymId(21);
    pub const EXPORT_OK: SymId = SymId(22);
    pub const EXPORT_TAGS: SymId = SymId(23);
    pub const VERSION: SymId = SymId(24);
    pub const CAN: SymId = SymId(25);
    pub const ISA_METHOD: SymId = SymId(26);
    pub const F: SymId = SymId(27);
    pub const ARGV_OUT: SymId = SymId(28);
    pub const CORE: SymId = SymId(29);
    pub const EVAL_ERR: SymId = SymId(30); // @
    pub const OS_ERR: SymId = SymId(31); // !
    pub const CHILD_ERR: SymId = SymId(32); // ?
    pub const PID: SymId = SymId(33); // $
    pub const PROG_NAME: SymId = SymId(34); // 0
    pub const IRS: SymId = SymId(35); // /
    pub const ORS: SymId = SymId(36); // \
    pub const OFS: SymId = SymId(37); // ,
    pub const LIST_SEP: SymId = SymId(38); // "
    pub const AUTOFLUSH: SymId = SymId(39); // |
    pub const INPUT_LINE_NO: SymId = SymId(40); // .
    pub const OSNAME: SymId = SymId(41); // ^O
    pub const PERL_VER: SymId = SymId(42); // ]
    pub const PERL_V: SymId = SymId(43); // ^V
    pub const AMP: SymId = SymId(44); // &
    pub const PREMATCH: SymId = SymId(45); // `
    pub const POSTMATCH: SymId = SymId(46); // '
    pub const LAST_PAREN: SymId = SymId(47); // +
    pub const EXEC_NAME: SymId = SymId(48); // ^X
    pub const ARGV_GLOB: SymId = SymId(49); // ARGVOUT
    pub const MRO: SymId = SymId(50);
    pub const BYTES: SymId = SymId(51);
    pub const WARNINGS: SymId = SymId(52);
    pub const STRICT: SymId = SymId(53);
    pub const UTF8: SymId = SymId(54);
    pub const NEXT: SymId = SymId(55);
    pub const MAYBE_NEXT: SymId = SymId(56);
    pub const NEXT_METHOD: SymId = SymId(57);
    pub const DOES: SymId = SymId(58);
    pub const OVERLOAD: SymId = SymId(59);
    pub const PROTOTYPE: SymId = SymId(60);
    pub const MINUS: SymId = SymId(61); // -
    pub const WARNING_FLAG: SymId = SymId(62); // ^W
    pub const TIE_SCALAR: SymId = SymId(63);
    pub const TIE_ARRAY: SymId = SymId(64);
    pub const TIE_HASH: SymId = SymId(65);
    pub const TIE_HANDLE: SymId = SymId(66);
    pub const FETCH: SymId = SymId(67);
    pub const STORE: SymId = SymId(68);
    pub const FETCHSIZE: SymId = SymId(69);
    pub const STORESIZE: SymId = SymId(70);
    pub const EXISTS_METHOD: SymId = SymId(71);
    pub const DELETE_METHOD: SymId = SymId(72);
    pub const CLEAR_METHOD: SymId = SymId(73);
    pub const FIRSTKEY: SymId = SymId(74);
    pub const NEXTKEY: SymId = SymId(75);
    pub const PUSH_METHOD: SymId = SymId(76);
    pub const POP_METHOD: SymId = SymId(77);
    pub const SHIFT_METHOD: SymId = SymId(78);
    pub const UNSHIFT_METHOD: SymId = SymId(79);
    pub const SPLICE_METHOD: SymId = SymId(80);
    pub const PRINT_METHOD: SymId = SymId(81);
    pub const PRINTF_METHOD: SymId = SymId(82);
    pub const READLINE_METHOD: SymId = SymId(83);
    pub const GETC_METHOD: SymId = SymId(84);
    pub const CLOSE_METHOD: SymId = SymId(85);
    pub const FALLBACK: SymId = SymId(86);
    pub const NOMETHOD: SymId = SymId(87);
    pub const CONSTANT: SymId = SymId(88);
    pub const BASE: SymId = SymId(89);
    pub const PARENT: SymId = SymId(90);
    pub const FEATURE: SymId = SymId(91);
    pub const SCALAR_UTIL: SymId = SymId(92);
    pub const IO_SOCKET_INET: SymId = SymId(93);
    pub const IO_SOCKET_UNIX: SymId = SymId(94);
    pub const SOCKET: SymId = SymId(95);
    pub const FCNTL: SymId = SymId(96);
    pub const POSIX: SymId = SymId(97);
    pub const RE: SymId = SymId(98);
    pub const NEXT_METHOD_FULL: SymId = SymId(99);
    pub const MAYBE_NEXT_METHOD_FULL: SymId = SymId(100);

    /// Alias for `LAST_PAREN` (`"+"`, used for `%+` / `$+`).
    pub const PLUS: SymId = Self::LAST_PAREN;
}

const BUILTIN_NAMES_LEN: usize = 101;
const BUILTIN_NAMES_BLOB: &str = "mainUNIVERSALDESTROYAUTOLOADISAimportunimport_ARGVINCENVSIGabSTDINSTDOUTSTDERRDATAnewSUPEREXPORTEXPORT_OKEXPORT_TAGSVERSIONcanisaFARGVOUTCORE@!?$0/\\,\"|.^O]^V&`'+^XARGV_INTERNALmrobyteswarningsstrictutf8nextmaybe::nextmethodDOESoverloadprototype-^WTIESCALARTIEARRAYTIEHASHTIEHANDLEFETCHSTOREFETCHSIZESTORESIZEEXISTSDELETECLEARFIRSTKEYNEXTKEYPUSHPOPSHIFTUNSHIFTSPLICEPRINTPRINTFREADLINEGETCCLOSEfallbacknomethodconstantbaseparentfeatureScalar::UtilIO::Socket::INETIO::Socket::UNIXSocketFcntlPOSIXrenext::methodmaybe::next::method";
const BUILTIN_NAMES_OFFS: [u16; 102] = [0, 4, 13, 20, 28, 31, 37, 45, 46, 50, 53, 56, 59, 60, 61, 66, 72, 78, 82, 82, 85, 90, 96, 105, 116, 123, 126, 129, 130, 137, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 154, 155, 157, 158, 159, 160, 161, 163, 176, 179, 184, 192, 198, 202, 206, 217, 223, 227, 235, 244, 245, 247, 256, 264, 271, 280, 285, 290, 299, 308, 314, 320, 325, 333, 340, 344, 347, 352, 359, 365, 370, 376, 384, 388, 393, 401, 409, 417, 421, 427, 434, 446, 462, 478, 484, 489, 494, 496, 508, 527];
#[inline]
fn builtin_name(idx: usize) -> &'static str {
    &BUILTIN_NAMES_BLOB[BUILTIN_NAMES_OFFS[idx] as usize..BUILTIN_NAMES_OFFS[idx + 1] as usize]
}

#[inline]
fn lookup_builtin_sym(s: &str) -> Option<SymId> {
    Some(match s {
        "main" => SymId::MAIN,
        "UNIVERSAL" => SymId::UNIVERSAL,
        "DESTROY" => SymId::DESTROY,
        "AUTOLOAD" => SymId::AUTOLOAD,
        "ISA" => SymId::ISA,
        "import" => SymId::IMPORT,
        "unimport" => SymId::UNIMPORT,
        "_" => SymId::UNDERSCORE,
        "ARGV" => SymId::ARGV,
        "INC" => SymId::INC,
        "ENV" => SymId::ENV,
        "SIG" => SymId::SIG,
        "a" => SymId::A,
        "b" => SymId::B,
        "STDIN" => SymId::STDIN,
        "STDOUT" => SymId::STDOUT,
        "STDERR" => SymId::STDERR,
        "DATA" => SymId::DATA,
        "" => SymId::EMPTY,
        "new" => SymId::NEW,
        "SUPER" => SymId::SUPER,
        "EXPORT" => SymId::EXPORT,
        "EXPORT_OK" => SymId::EXPORT_OK,
        "EXPORT_TAGS" => SymId::EXPORT_TAGS,
        "VERSION" => SymId::VERSION,
        "can" => SymId::CAN,
        "isa" => SymId::ISA_METHOD,
        "F" => SymId::F,
        "ARGVOUT" => SymId::ARGV_OUT,
        "CORE" => SymId::CORE,
        "@" => SymId::EVAL_ERR,
        "!" => SymId::OS_ERR,
        "?" => SymId::CHILD_ERR,
        "$" => SymId::PID,
        "0" => SymId::PROG_NAME,
        "/" => SymId::IRS,
        "\\" => SymId::ORS,
        "," => SymId::OFS,
        "\"" => SymId::LIST_SEP,
        "|" => SymId::AUTOFLUSH,
        "." => SymId::INPUT_LINE_NO,
        "^O" => SymId::OSNAME,
        "]" => SymId::PERL_VER,
        "^V" => SymId::PERL_V,
        "&" => SymId::AMP,
        "`" => SymId::PREMATCH,
        "'" => SymId::POSTMATCH,
        "+" => SymId::LAST_PAREN,
        "^X" => SymId::EXEC_NAME,
        "ARGV_INTERNAL" => SymId::ARGV_GLOB,
        "mro" => SymId::MRO,
        "bytes" => SymId::BYTES,
        "warnings" => SymId::WARNINGS,
        "strict" => SymId::STRICT,
        "utf8" => SymId::UTF8,
        "next" => SymId::NEXT,
        "maybe::next" => SymId::MAYBE_NEXT,
        "method" => SymId::NEXT_METHOD,
        "DOES" => SymId::DOES,
        "overload" => SymId::OVERLOAD,
        "prototype" => SymId::PROTOTYPE,
        "-" => SymId::MINUS,
        "^W" => SymId::WARNING_FLAG,
        "TIESCALAR" => SymId::TIE_SCALAR,
        "TIEARRAY" => SymId::TIE_ARRAY,
        "TIEHASH" => SymId::TIE_HASH,
        "TIEHANDLE" => SymId::TIE_HANDLE,
        "FETCH" => SymId::FETCH,
        "STORE" => SymId::STORE,
        "FETCHSIZE" => SymId::FETCHSIZE,
        "STORESIZE" => SymId::STORESIZE,
        "EXISTS" => SymId::EXISTS_METHOD,
        "DELETE" => SymId::DELETE_METHOD,
        "CLEAR" => SymId::CLEAR_METHOD,
        "FIRSTKEY" => SymId::FIRSTKEY,
        "NEXTKEY" => SymId::NEXTKEY,
        "PUSH" => SymId::PUSH_METHOD,
        "POP" => SymId::POP_METHOD,
        "SHIFT" => SymId::SHIFT_METHOD,
        "UNSHIFT" => SymId::UNSHIFT_METHOD,
        "SPLICE" => SymId::SPLICE_METHOD,
        "PRINT" => SymId::PRINT_METHOD,
        "PRINTF" => SymId::PRINTF_METHOD,
        "READLINE" => SymId::READLINE_METHOD,
        "GETC" => SymId::GETC_METHOD,
        "CLOSE" => SymId::CLOSE_METHOD,
        "fallback" => SymId::FALLBACK,
        "nomethod" => SymId::NOMETHOD,
        "constant" => SymId::CONSTANT,
        "base" => SymId::BASE,
        "parent" => SymId::PARENT,
        "feature" => SymId::FEATURE,
        "Scalar::Util" => SymId::SCALAR_UTIL,
        "IO::Socket::INET" => SymId::IO_SOCKET_INET,
        "IO::Socket::UNIX" => SymId::IO_SOCKET_UNIX,
        "Socket" => SymId::SOCKET,
        "Fcntl" => SymId::FCNTL,
        "POSIX" => SymId::POSIX,
        "re" => SymId::RE,
        "next::method" => SymId::NEXT_METHOD_FULL,
        "maybe::next::method" => SymId::MAYBE_NEXT_METHOD_FULL,
        _ => return None,
    })
}

pub struct Interner {
    strings: Vec<String>,
    map: FxHashMap<String, SymId>,
}

impl Default for Interner {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    fn default() -> Self {
        Self::new()
    }
}

impl Interner {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn new() -> Self {
        Self {
            strings: Vec::new(),
            map: FxHashMap::default(),
        }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn intern(&mut self, s: &str) -> SymId {
        if let Some(id) = lookup_builtin_sym(s) {
            return id;
        }
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = SymId((BUILTIN_NAMES_LEN + self.strings.len()) as u32);
        let owned = s.to_owned();
        self.strings.push(owned.clone());
        self.map.insert(owned, id);
        id
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn get(&self, s: &str) -> Option<SymId> {
        if let Some(id) = lookup_builtin_sym(s) {
            return Some(id);
        }
        self.map.get(s).copied()
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn resolve(&self, id: SymId) -> &str {
        let idx = id.0 as usize;
        if idx < BUILTIN_NAMES_LEN {
            builtin_name(idx)
        } else {
            &self.strings[idx - BUILTIN_NAMES_LEN]
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn snapshot_dynamic_strings(&self) -> Vec<String> {
        self.strings.clone()
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn from_dynamic_strings(strings: Vec<String>) -> Self {
        let mut map = FxHashMap::with_capacity_and_hasher(strings.len(), Default::default());
        for (idx, s) in strings.iter().enumerate() {
            let id = SymId((BUILTIN_NAMES_LEN + idx) as u32);
            map.insert(s.clone(), id);
        }
        Self { strings, map }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn dynamic_len(&self) -> usize {
        self.strings.len()
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn dynamic_slice_from(&self, start: usize) -> Vec<String> {
        if start >= self.strings.len() {
            Vec::new()
        } else {
            self.strings[start..].to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interner_snapshot_preserves_exact_symids() {
        let mut parent = Interner::new();
        assert_eq!(parent.dynamic_len(), 0);
        assert!(parent.dynamic_slice_from(0).is_empty());

        let s1 = parent.intern("Foo::Bar");
        let s2 = parent.intern("baz_qux");
        let s3 = parent.intern("main"); // builtin
        let s4 = parent.intern("thread_worker");

        assert_eq!(s3, SymId::MAIN);
        assert_eq!(parent.dynamic_len(), 3);
        assert_eq!(
            parent.dynamic_slice_from(1),
            vec!["baz_qux".to_owned(), "thread_worker".to_owned()]
        );
        assert!(parent.dynamic_slice_from(3).is_empty());
        assert!(parent.dynamic_slice_from(99).is_empty());

        let snap = parent.snapshot_dynamic_strings();
        let mut child = Interner::from_dynamic_strings(snap);
        assert_eq!(child.dynamic_len(), 3);
        assert_eq!(child.get("Foo::Bar"), Some(s1));
        assert_eq!(child.get("baz_qux"), Some(s2));
        assert_eq!(child.get("main"), Some(SymId::MAIN));
        assert_eq!(child.get("thread_worker"), Some(s4));
        assert_eq!(child.resolve(s1), "Foo::Bar");
        assert_eq!(child.resolve(s2), "baz_qux");
        assert_eq!(child.resolve(s4), "thread_worker");

        // Re-interning existing strings returns identical SymIds; new strings append cleanly.
        assert_eq!(child.intern("baz_qux"), s2);
        let s5 = child.intern("child_only_sym");
        assert_eq!(child.dynamic_len(), 4);
        assert_eq!(child.dynamic_slice_from(3), vec!["child_only_sym".to_owned()]);
        assert_eq!(child.resolve(s5), "child_only_sym");
    }
}
