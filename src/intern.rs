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

    /// Alias for `LAST_PAREN` (`"+"`, used for `%+` / `$+`).
    pub const PLUS: SymId = Self::LAST_PAREN;
}

pub struct Interner {
    strings: Vec<String>,
    map: FxHashMap<String, SymId>,
}

impl Default for Interner {
    fn default() -> Self {
        Self::new()
    }
}

impl Interner {
    pub fn new() -> Self {
        let mut interner = Self {
            strings: Vec::with_capacity(128),
            map: FxHashMap::default(),
        };
        let builtins = [
            (SymId::MAIN, "main"),
            (SymId::UNIVERSAL, "UNIVERSAL"),
            (SymId::DESTROY, "DESTROY"),
            (SymId::AUTOLOAD, "AUTOLOAD"),
            (SymId::ISA, "ISA"),
            (SymId::IMPORT, "import"),
            (SymId::UNIMPORT, "unimport"),
            (SymId::UNDERSCORE, "_"),
            (SymId::ARGV, "ARGV"),
            (SymId::INC, "INC"),
            (SymId::ENV, "ENV"),
            (SymId::SIG, "SIG"),
            (SymId::A, "a"),
            (SymId::B, "b"),
            (SymId::STDIN, "STDIN"),
            (SymId::STDOUT, "STDOUT"),
            (SymId::STDERR, "STDERR"),
            (SymId::DATA, "DATA"),
            (SymId::EMPTY, ""),
            (SymId::NEW, "new"),
            (SymId::SUPER, "SUPER"),
            (SymId::EXPORT, "EXPORT"),
            (SymId::EXPORT_OK, "EXPORT_OK"),
            (SymId::EXPORT_TAGS, "EXPORT_TAGS"),
            (SymId::VERSION, "VERSION"),
            (SymId::CAN, "can"),
            (SymId::ISA_METHOD, "isa"),
            (SymId::F, "F"),
            (SymId::ARGV_OUT, "ARGVOUT"),
            (SymId::CORE, "CORE"),
            (SymId::EVAL_ERR, "@"),
            (SymId::OS_ERR, "!"),
            (SymId::CHILD_ERR, "?"),
            (SymId::PID, "$"),
            (SymId::PROG_NAME, "0"),
            (SymId::IRS, "/"),
            (SymId::ORS, "\\"),
            (SymId::OFS, ","),
            (SymId::LIST_SEP, "\""),
            (SymId::AUTOFLUSH, "|"),
            (SymId::INPUT_LINE_NO, "."),
            (SymId::OSNAME, "^O"),
            (SymId::PERL_VER, "]"),
            (SymId::PERL_V, "^V"),
            (SymId::AMP, "&"),
            (SymId::PREMATCH, "`"),
            (SymId::POSTMATCH, "'"),
            (SymId::LAST_PAREN, "+"),
            (SymId::EXEC_NAME, "^X"),
            (SymId::ARGV_GLOB, "ARGV_INTERNAL"),
            (SymId::MRO, "mro"),
            (SymId::BYTES, "bytes"),
            (SymId::WARNINGS, "warnings"),
            (SymId::STRICT, "strict"),
            (SymId::UTF8, "utf8"),
            (SymId::NEXT, "next"),
            (SymId::MAYBE_NEXT, "maybe::next"),
            (SymId::NEXT_METHOD, "method"),
            (SymId::DOES, "DOES"),
            (SymId::OVERLOAD, "overload"),
            (SymId::PROTOTYPE, "prototype"),
            (SymId::MINUS, "-"),
            (SymId::WARNING_FLAG, "^W"),
            (SymId::TIE_SCALAR, "TIESCALAR"),
            (SymId::TIE_ARRAY, "TIEARRAY"),
            (SymId::TIE_HASH, "TIEHASH"),
            (SymId::TIE_HANDLE, "TIEHANDLE"),
            (SymId::FETCH, "FETCH"),
            (SymId::STORE, "STORE"),
            (SymId::FETCHSIZE, "FETCHSIZE"),
            (SymId::STORESIZE, "STORESIZE"),
            (SymId::EXISTS_METHOD, "EXISTS"),
            (SymId::DELETE_METHOD, "DELETE"),
            (SymId::CLEAR_METHOD, "CLEAR"),
            (SymId::FIRSTKEY, "FIRSTKEY"),
            (SymId::NEXTKEY, "NEXTKEY"),
            (SymId::PUSH_METHOD, "PUSH"),
            (SymId::POP_METHOD, "POP"),
            (SymId::SHIFT_METHOD, "SHIFT"),
            (SymId::UNSHIFT_METHOD, "UNSHIFT"),
            (SymId::SPLICE_METHOD, "SPLICE"),
            (SymId::PRINT_METHOD, "PRINT"),
            (SymId::PRINTF_METHOD, "PRINTF"),
            (SymId::READLINE_METHOD, "READLINE"),
            (SymId::GETC_METHOD, "GETC"),
            (SymId::CLOSE_METHOD, "CLOSE"),
            (SymId::FALLBACK, "fallback"),
            (SymId::NOMETHOD, "nomethod"),
            (SymId::CONSTANT, "constant"),
            (SymId::BASE, "base"),
            (SymId::PARENT, "parent"),
            (SymId::FEATURE, "feature"),
            (SymId::SCALAR_UTIL, "Scalar::Util"),
            (SymId::IO_SOCKET_INET, "IO::Socket::INET"),
            (SymId::IO_SOCKET_UNIX, "IO::Socket::UNIX"),
            (SymId::SOCKET, "Socket"),
            (SymId::FCNTL, "Fcntl"),
            (SymId::POSIX, "POSIX"),
        ];
        for (expected, s) in builtins {
            let id = interner.intern(s);
            debug_assert_eq!(id, expected);
        }
        interner
    }

    #[inline]
    pub fn intern(&mut self, s: &str) -> SymId {
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = SymId(self.strings.len() as u32);
        let owned = s.to_owned();
        self.strings.push(owned.clone());
        self.map.insert(owned, id);
        id
    }

    #[inline]
    pub fn get(&self, s: &str) -> Option<SymId> {
        self.map.get(s).copied()
    }

    #[inline]
    pub fn resolve(&self, id: SymId) -> &str {
        &self.strings[id.0 as usize]
    }
}
