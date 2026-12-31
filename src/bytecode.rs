#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::rc::Rc;

use crate::intern::{Interner, SymId};
use crate::regex_engine::CompiledRegex;
use crate::value::Value;

pub type Reg = u16;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Context {
    Void,
    Scalar,
    List,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UpvalDesc {
    /// True if captured from immediately enclosing frame's register; false if from its upvalue array.
    pub is_local: bool,
    pub index: u16,
    /// True if the register already holds a container/cell GcId (Array/Hash/ScalarCell).
    pub is_cell: bool,
}

#[derive(Clone, Debug)]
pub struct EvalLocalDesc {
    /// 0 = Scalar (cell), 1 = Array, 2 = Hash
    pub sigil: u8,
    pub name: String,
    pub reg_or_upval: u16,
    pub is_upval: bool,
    pub global_alias: Option<(SymId, SymId)>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlobalSigil {
    Scalar,
    Array,
    Hash,
    Code,
    Glob,
}

/// Bitmasks for lexical `use warnings` / `no warnings` categories.
pub mod warn_flags {
    pub const NONE: u32 = 0;
    pub const EXITING: u32 = 1 << 0;
    pub const ONCE: u32 = 1 << 1;
    pub const UNINITIALIZED: u32 = 1 << 2;
    pub const NUMERIC: u32 = 1 << 3;
    pub const REDEFINE: u32 = 1 << 4;
    pub const PROTOTYPE: u32 = 1 << 5;
    pub const VOID: u32 = 1 << 6;
    pub const IO: u32 = 1 << 7;
    pub const SYNTAX: u32 = 1 << 8;
    pub const MISC: u32 = 1 << 9;
    pub const ILLEGALPROTO: u32 = 1 << 10;
    pub const TAINT: u32 = 1 << 11;
    pub const TAINT_OFF: u32 = 1 << 12;
    pub const UNICODE_STRINGS: u32 = 1 << 13;
    pub const MISC_OFF: u32 = 1 << 14;
    pub const LOCALE: u32 = 1 << 15;
    pub const REDEFINE_OFF: u32 = 1 << 16;
    pub const DEPRECATED: u32 = 1 << 17;
    pub const PROTOTYPE_OFF: u32 = 1 << 18;
    pub const CONST_ATTR_OFF: u32 = 1 << 19;
    pub const TRY_OFF: u32 = 1 << 20;
    pub const STRICT_REFS: u32 = 1 << 21;
    pub const UTF8: u32 = 1 << 22;
    pub const UTF8_OFF: u32 = 1 << 23;
    pub const REGEXP: u32 = 1 << 24;
    pub const AMBIGUOUS: u32 = 1 << 25;
    pub const DIGIT: u32 = 1 << 26;
    pub const REGEX_SETS_OFF: u32 = 1 << 27;
    pub const UNIPROP_WILDCARDS_OFF: u32 = 1 << 28;
    pub const IMPRECISION: u32 = 1 << 29;
    pub const IMPRECISION_OFF: u32 = 1 << 30;
    pub const SPECIAL_BITS: u32 = TAINT_OFF | UNICODE_STRINGS | MISC_OFF | LOCALE | REDEFINE_OFF | PROTOTYPE_OFF | CONST_ATTR_OFF | TRY_OFF | STRICT_REFS | UTF8_OFF | REGEX_SETS_OFF | UNIPROP_WILDCARDS_OFF | IMPRECISION_OFF;
    pub const ALL: u32 = 0xFFFF_FFFF & !SPECIAL_BITS;

    #[cold]
    #[inline(never)]
    pub fn from_category(cat: &str) -> u32 {
        match cat {
            "all" => ALL,
            "exiting" => EXITING,
            "once" => ONCE,
            "uninitialized" => UNINITIALIZED,
            "numeric" => NUMERIC,
            "redefine" => REDEFINE,
            "prototype" => PROTOTYPE,
            "void" => VOID,
            "io" => IO,
            "syntax" => SYNTAX | ILLEGALPROTO | DIGIT | AMBIGUOUS,
            "illegalproto" => ILLEGALPROTO,
            "taint" => TAINT,
            "misc" => MISC,
            "deprecated" => DEPRECATED,
            "regexp" => REGEXP,
            "ambiguous" => AMBIGUOUS,
            "digit" => DIGIT,
            "imprecision" => IMPRECISION,
            "utf8" | "non_unicode" | "surrogate" | "nonchar" => UTF8,
            "experimental" => CONST_ATTR_OFF | TRY_OFF | REGEX_SETS_OFF | UNIPROP_WILDCARDS_OFF,
            "experimental::const_attr" => CONST_ATTR_OFF,
            "experimental::try" => TRY_OFF,
            "experimental::regex_sets" => REGEX_SETS_OFF,
            "experimental::uniprop_wildcards" => UNIPROP_WILDCARDS_OFF,
            _ => 0,
        }
    }
}

/// Stable IDs for core Perl builtins dispatched via `Op::CallBuiltin`.
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuiltinId {
    Print = 0,
    Say,
    Printf,
    Sprintf,
    Open,
    Close,
    Read,
    Seek,
    Tell,
    Eof,
    Binmode,
    Select,
    Getc,
    Chomp,
    Chop,
    Length,
    Substr,
    Index,
    Rindex,
    Lc,
    Uc,
    Lcfirst,
    Ucfirst,
    Fc,
    Chr,
    Ord,
    Hex,
    Oct,
    Reverse,
    Join,
    Split,
    Quotemeta,
    Pack,
    Unpack,
    Push,
    Pop,
    Shift,
    Unshift,
    Splice,
    Scalar,
    Keys,
    Values,
    Each,
    Exists,
    Delete,
    Abs,
    Int,
    Sqrt,
    Sin,
    Cos,
    Atan2,
    Exp,
    Log,
    Rand,
    Srand,
    Defined,
    Ref,
    Bless,
    Wantarray,
    Caller,
    Die,
    Warn,
    Exit,
    Sleep,
    Time,
    Localtime,
    Gmtime,
    System,
    Exec,
    Stat,
    Lstat,
    Unlink,
    Rename,
    Mkdir,
    Rmdir,
    Chdir,
    Chmod,
    Opendir,
    Readdir,
    Closedir,
    Glob,
    Pos,
    Vec,
    Tie,
    Untie,
    Tied,
    Fork,
    Wait,
    Waitpid,
    Pipe,
    Kill,
    Alarm,
    Fileno,
    Sysread,
    Syswrite,
    Sysseek,
    Sysopen,
    Select4,
    Socket,
    Bind,
    Listen,
    Accept,
    Connect,
    Setsockopt,
    Getsockopt,
    Getsockname,
    Getpeername,
    Shutdown,
    Send,
    Recv,
    Socketpair,
    Prototype,
    Getppid,
    Flock,
    Rewinddir,
    Seekdir,
    Telldir,
    Times,
    Getlogin,
    Getpgrp,
    Setpgrp,
    Getpriority,
    Setpriority,
    Chroot,
    Crypt,
    Ioctl,
    Syscall,
    Getpwent,
    Getpwnam,
    Getpwuid,
    Setpwent,
    Endpwent,
    Getgrent,
    Getgrnam,
    Getgrgid,
    Setgrent,
    Endgrent,
    Gethostent,
    Gethostbyname,
    Gethostbyaddr,
    Sethostent,
    Endhostent,
    Getnetent,
    Getnetbyname,
    Getnetbyaddr,
    Setnetent,
    Endnetent,
    Getprotoent,
    Getprotobyname,
    Getprotobynumber,
    Setprotoent,
    Endprotoent,
    Getservent,
    Getservbyname,
    Getservbyport,
    Setservent,
    Endservent,
    Shmget,
    Shmctl,
    Shmread,
    Shmwrite,
    Semget,
    Semctl,
    Semop,
    Msgget,
    Msgctl,
    Msgsnd,
    Msgrcv,
    Format,
    Formline,
    Write,
    Dbmopen,
    Dbmclose,
    Readpipe,
    Reset,
    Study,
    Lock,
    Dump,
    Import,
    Chown,
    Fcntl,
    Link,
    Readlink,
    Symlink,
    Truncate,
    Umask,
    Utime,
}

impl BuiltinId {
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "print" => Self::Print,
            "say" => Self::Say,
            "printf" => Self::Printf,
            "sprintf" => Self::Sprintf,
            "open" => Self::Open,
            "close" => Self::Close,
            "eof" => Self::Eof,
            "chomp" => Self::Chomp,
            "chop" => Self::Chop,
            "length" => Self::Length,
            "substr" => Self::Substr,
            "index" => Self::Index,
            "rindex" => Self::Rindex,
            "lc" => Self::Lc,
            "uc" => Self::Uc,
            "lcfirst" => Self::Lcfirst,
            "ucfirst" => Self::Ucfirst,
            "chr" => Self::Chr,
            "ord" => Self::Ord,
            "reverse" => Self::Reverse,
            "join" => Self::Join,
            "split" => Self::Split,
            "push" => Self::Push,
            "pop" => Self::Pop,
            "shift" => Self::Shift,
            "unshift" => Self::Unshift,
            "scalar" => Self::Scalar,
            "keys" => Self::Keys,
            "values" => Self::Values,
            "each" => Self::Each,
            "exists" => Self::Exists,
            "delete" => Self::Delete,
            "abs" => Self::Abs,
            "int" => Self::Int,
            "sqrt" => Self::Sqrt,
            "defined" => Self::Defined,
            "ref" => Self::Ref,
            "wantarray" => Self::Wantarray,
            "die" => Self::Die,
            "warn" => Self::Warn,
            "exit" => Self::Exit,
            _ => return Self::from_name_cold(name),
        })
    }

    #[cold]
    #[inline(never)]
    fn from_name_cold(name: &str) -> Option<Self> {
        Some(match name {
            "read" => Self::Read,
            "seek" => Self::Seek,
            "tell" => Self::Tell,
            "binmode" => Self::Binmode,
            "select" => Self::Select,
            "getc" => Self::Getc,
            "fc" | "CORE::fc" => Self::Fc,
            "CORE::say" => Self::Say,
            "hex" => Self::Hex,
            "oct" => Self::Oct,
            "quotemeta" => Self::Quotemeta,
            "pack" => Self::Pack,
            "unpack" => Self::Unpack,
            "splice" => Self::Splice,
            "sin" => Self::Sin,
            "cos" => Self::Cos,
            "atan2" => Self::Atan2,
            "exp" => Self::Exp,
            "log" => Self::Log,
            "rand" => Self::Rand,
            "srand" => Self::Srand,
            "bless" => Self::Bless,
            "caller" => Self::Caller,
            "sleep" => Self::Sleep,
            "time" => Self::Time,
            "localtime" => Self::Localtime,
            "gmtime" => Self::Gmtime,
            "system" => Self::System,
            "exec" => Self::Exec,
            "stat" => Self::Stat,
            "lstat" => Self::Lstat,
            "unlink" => Self::Unlink,
            "rename" => Self::Rename,
            "mkdir" => Self::Mkdir,
            "rmdir" => Self::Rmdir,
            "chdir" => Self::Chdir,
            "chmod" => Self::Chmod,
            "opendir" => Self::Opendir,
            "readdir" => Self::Readdir,
            "closedir" => Self::Closedir,
            "glob" => Self::Glob,
            "pos" => Self::Pos,
            "vec" => Self::Vec,
            "tie" => Self::Tie,
            "untie" => Self::Untie,
            "tied" => Self::Tied,
            "fork" => Self::Fork,
            "wait" => Self::Wait,
            "waitpid" => Self::Waitpid,
            "pipe" => Self::Pipe,
            "kill" => Self::Kill,
            "alarm" => Self::Alarm,
            "fileno" => Self::Fileno,
            "sysread" => Self::Sysread,
            "syswrite" => Self::Syswrite,
            "sysseek" => Self::Sysseek,
            "sysopen" => Self::Sysopen,
            "socket" => Self::Socket,
            "bind" => Self::Bind,
            "listen" => Self::Listen,
            "accept" => Self::Accept,
            "connect" => Self::Connect,
            "setsockopt" => Self::Setsockopt,
            "getsockopt" => Self::Getsockopt,
            "getsockname" => Self::Getsockname,
            "getpeername" => Self::Getpeername,
            "shutdown" => Self::Shutdown,
            "send" => Self::Send,
            "recv" => Self::Recv,
            "socketpair" => Self::Socketpair,
            "prototype" => Self::Prototype,
            "getppid" => Self::Getppid,
            "flock" => Self::Flock,
            "rewinddir" => Self::Rewinddir,
            "seekdir" => Self::Seekdir,
            "telldir" => Self::Telldir,
            "times" => Self::Times,
            "getlogin" => Self::Getlogin,
            "getpgrp" => Self::Getpgrp,
            "setpgrp" => Self::Setpgrp,
            "getpriority" => Self::Getpriority,
            "setpriority" => Self::Setpriority,
            "chroot" => Self::Chroot,
            "crypt" => Self::Crypt,
            "ioctl" => Self::Ioctl,
            "syscall" => Self::Syscall,
            "getpwent" => Self::Getpwent,
            "getpwnam" => Self::Getpwnam,
            "getpwuid" => Self::Getpwuid,
            "setpwent" => Self::Setpwent,
            "endpwent" => Self::Endpwent,
            "getgrent" => Self::Getgrent,
            "getgrnam" => Self::Getgrnam,
            "getgrgid" => Self::Getgrgid,
            "setgrent" => Self::Setgrent,
            "endgrent" => Self::Endgrent,
            "gethostent" => Self::Gethostent,
            "gethostbyname" => Self::Gethostbyname,
            "gethostbyaddr" => Self::Gethostbyaddr,
            "sethostent" => Self::Sethostent,
            "endhostent" => Self::Endhostent,
            "getnetent" => Self::Getnetent,
            "getnetbyname" => Self::Getnetbyname,
            "getnetbyaddr" => Self::Getnetbyaddr,
            "setnetent" => Self::Setnetent,
            "endnetent" => Self::Endnetent,
            "getprotoent" => Self::Getprotoent,
            "getprotobyname" => Self::Getprotobyname,
            "getprotobynumber" => Self::Getprotobynumber,
            "setprotoent" => Self::Setprotoent,
            "endprotoent" => Self::Endprotoent,
            "getservent" => Self::Getservent,
            "getservbyname" => Self::Getservbyname,
            "getservbyport" => Self::Getservbyport,
            "setservent" => Self::Setservent,
            "endservent" => Self::Endservent,
            "shmget" => Self::Shmget,
            "shmctl" => Self::Shmctl,
            "shmread" => Self::Shmread,
            "shmwrite" => Self::Shmwrite,
            "semget" => Self::Semget,
            "semctl" => Self::Semctl,
            "semop" => Self::Semop,
            "msgget" => Self::Msgget,
            "msgctl" => Self::Msgctl,
            "msgsnd" => Self::Msgsnd,
            "msgrcv" => Self::Msgrcv,
            "format" => Self::Format,
            "formline" => Self::Formline,
            "write" => Self::Write,
            "dbmopen" => Self::Dbmopen,
            "dbmclose" => Self::Dbmclose,
            "readpipe" => Self::Readpipe,
            "reset" => Self::Reset,
            "study" => Self::Study,
            "lock" => Self::Lock,
            "dump" => Self::Dump,
            "import" => Self::Import,
            "chown" => Self::Chown,
            "fcntl" => Self::Fcntl,
            "link" => Self::Link,
            "readlink" => Self::Readlink,
            "symlink" => Self::Symlink,
            "truncate" => Self::Truncate,
            "umask" => Self::Umask,
            "utime" => Self::Utime,
            _ => return None,
        })
    }

    #[inline]
    pub fn from_u16(v: u16) -> Option<Self> {
        macro_rules! builtin_from_u16 {
            ($val:expr; $($variant:ident),+ $(,)?) => {{
                const _: fn(BuiltinId) = |b| match b {
                    $(BuiltinId::$variant => {},)+
                };
                #[allow(non_upper_case_globals)]
                mod disc {
                    use super::BuiltinId;
                    $(pub const $variant: u16 = BuiltinId::$variant as u16;)+
                }
                match $val {
                    $(disc::$variant => Some(Self::$variant),)+
                    _ => None,
                }
            }};
        }
        builtin_from_u16!(
            v;
            Print,
            Say,
            Printf,
            Sprintf,
            Open,
            Close,
            Read,
            Seek,
            Tell,
            Eof,
            Binmode,
            Select,
            Getc,
            Chomp,
            Chop,
            Length,
            Substr,
            Index,
            Rindex,
            Lc,
            Uc,
            Lcfirst,
            Ucfirst,
            Fc,
            Chr,
            Ord,
            Hex,
            Oct,
            Reverse,
            Join,
            Split,
            Quotemeta,
            Pack,
            Unpack,
            Push,
            Pop,
            Shift,
            Unshift,
            Splice,
            Scalar,
            Keys,
            Values,
            Each,
            Exists,
            Delete,
            Abs,
            Int,
            Sqrt,
            Sin,
            Cos,
            Atan2,
            Exp,
            Log,
            Rand,
            Srand,
            Defined,
            Ref,
            Bless,
            Wantarray,
            Caller,
            Die,
            Warn,
            Exit,
            Sleep,
            Time,
            Localtime,
            Gmtime,
            System,
            Exec,
            Stat,
            Lstat,
            Unlink,
            Rename,
            Mkdir,
            Rmdir,
            Chdir,
            Chmod,
            Opendir,
            Readdir,
            Closedir,
            Glob,
            Pos,
            Vec,
            Tie,
            Untie,
            Tied,
            Fork,
            Wait,
            Waitpid,
            Pipe,
            Kill,
            Alarm,
            Fileno,
            Sysread,
            Syswrite,
            Sysseek,
            Sysopen,
            Select4,
            Socket,
            Bind,
            Listen,
            Accept,
            Connect,
            Setsockopt,
            Getsockopt,
            Getsockname,
            Getpeername,
            Shutdown,
            Send,
            Recv,
            Socketpair,
            Prototype,
            Getppid,
            Flock,
            Rewinddir,
            Seekdir,
            Telldir,
            Times,
            Getlogin,
            Getpgrp,
            Setpgrp,
            Getpriority,
            Setpriority,
            Chroot,
            Crypt,
            Ioctl,
            Syscall,
            Getpwent,
            Getpwnam,
            Getpwuid,
            Setpwent,
            Endpwent,
            Getgrent,
            Getgrnam,
            Getgrgid,
            Setgrent,
            Endgrent,
            Gethostent,
            Gethostbyname,
            Gethostbyaddr,
            Sethostent,
            Endhostent,
            Getnetent,
            Getnetbyname,
            Getnetbyaddr,
            Setnetent,
            Endnetent,
            Getprotoent,
            Getprotobyname,
            Getprotobynumber,
            Setprotoent,
            Endprotoent,
            Getservent,
            Getservbyname,
            Getservbyport,
            Setservent,
            Endservent,
            Shmget,
            Shmctl,
            Shmread,
            Shmwrite,
            Semget,
            Semctl,
            Semop,
            Msgget,
            Msgctl,
            Msgsnd,
            Msgrcv,
            Format,
            Formline,
            Write,
            Dbmopen,
            Dbmclose,
            Readpipe,
            Reset,
            Study,
            Lock,
            Dump,
            Import,
            Chown,
            Fcntl,
            Link,
            Readlink,
            Symlink,
            Truncate,
            Umask,
            Utime,
        )
    }
}

/// Compact register-based bytecode instruction.
#[derive(Copy, Clone, Debug)]
pub enum Op {
    Nop,
    // Constants & moves
    LoadConst { dst: Reg, idx: u32 },
    LoadStr { dst: Reg, idx: u32 },
    LoadVStr { dst: Reg, idx: u32 },
    DebugLine { line: u32 },
    LoadUndef { dst: Reg },
    Move { dst: Reg, src: Reg },
    /// Release heap value in `reg` and reset to `undef` (scope exit / pad clearing).
    ClearReg { reg: Reg },
    /// LIFO clear of contiguous local registers `[start..start+count)` + conditional `DrainDestroys`.
    ClearRegs { start: Reg, count: u16 },
    /// Loop-iteration clear retaining unblessed uniquely-owned `Str` buffers (`cap <= 256`) for reuse.
    ClearRegsKeepStr { start: Reg, count: u16 },
    /// Drain pending deterministic `DESTROY` calls.
    DrainDestroys,

    // Cell / Upvalue ops (for captured lexicals & `\$x`)
    NewCell { dst: Reg, init: Reg },
    LoadCell { dst: Reg, cell: Reg },
    StoreCell { cell: Reg, src: Reg },
    LoadUpval { dst: Reg, idx: u16 },
    StoreUpval { idx: u16, src: Reg },
    /// Return raw `GcId` of an upvalue container (array/hash/cell) into `dst` (as `Value::from_heap`).
    GetUpvalContainer { dst: Reg, idx: u16 },

    // Global / stash ops
    LoadGlobal { dst: Reg, sigil: GlobalSigil, pkg: SymId, name: SymId },
    StoreGlobal { sigil: GlobalSigil, pkg: SymId, name: SymId, src: Reg },
    GetGlobalContainer { dst: Reg, sigil: GlobalSigil, pkg: SymId, name: SymId },
    SaveLocalGlobal { sigil: GlobalSigil, pkg: SymId, name: SymId },
    SaveLocalElem { target: Reg, key: Reg, is_hash: bool },
    /// Store current `$_` or `$_[idx]` / `@_`
    LoadArgsArray { dst: Reg },
    LoadArgElem { dst: Reg, idx: u16 },
    /// O(1) zero-alloc `shift` from current frame's `@_` (`arg_stack`).
    ShiftArg { dst: Reg },
    LoadPackage { dst: Reg },
    LoadCurrentSub { dst: Reg },
    LoadDataHandle { dst: Reg },

    // Container creation
    NewArray { dst: Reg },
    NewHash { dst: Reg },
    NewArrayFromList { dst: Reg },
    /// Fused `[ e1, e2, ... ]` allocating Array with rc=1 directly owned by Ref (zero purple root bounce!).
    NewArrayRefFromList { dst: Reg },
    /// Direct 1-element `[ val ]` arrayref bypassing `vm.list_buf` completely.
    NewArrayRef1 { dst: Reg, val: Reg },
    /// Fused `{ k => v, ... }` allocating Hash with rc=1 directly owned by Ref (zero purple root bounce!).
    NewHashRefFromList { dst: Reg },
    /// Direct 1-entry `{ small_const_key => val }` bypassing `vm.list_buf` completely.
    NewHashRef1 { dst: Reg, key_idx: u32, val: Reg },
    /// Direct 2-entry `{ k1 => v1, k2 => v2 }` bypassing `vm.list_buf` completely.
    NewHashRef2 { dst: Reg, k1_idx: u16, v1: Reg, k2_idx: u16, v2: Reg },
    /// Dynamic non-local `last`/`next`/`redo` unwinding across subroutine call frames.
    /// kind: 0 = last, 1 = next, 2 = redo.
    LoopCtlNonLocal { kind: u8, label: SymId },
    /// Wrap container/scalar `src` into a `HeapObj::Ref` stored in `dst`.
    MakeRef { dst: Reg, src: Reg },
    /// Make a ref to a scalar register (boxes into cell if needed).
    MakeScalarRef { dst: Reg, src: Reg },
    /// Dereference `src` as scalar/array/hash into `dst`.
    Deref { dst: Reg, src: Reg, sigil: GlobalSigil },
    ArrayLen { dst: Reg, arr: Reg },
    ArrayLastIdx { dst: Reg, arr: Reg },
    HashToList { arr_or_hash: Reg },
    ArrayToList { arr: Reg },
    /// Assign `vm.list_buf` contents into array/hash container `dst`.
    AssignListToArray { dst: Reg },
    AssignListToHash { dst: Reg },
    UndefHash { dst: Reg },
    /// Read item `idx` from `vm.list_buf` (or `undef` if out of bounds).
    ListBufGet { dst: Reg, idx: u16 },
    /// Read slice `vm.list_buf[from..]` into array container `dst`.
    ListBufTailToArray { dst: Reg, from: u16 },
    ListBufTailToHash { dst: Reg, from: u16 },
    ClearList,
    PushList { src: Reg },
    /// Push scalar or flattened container `src` onto `vm.list_buf`.
    PushListFlatten { src: Reg, sigil: GlobalSigil },
    PopListTo { dst: Reg },
    PopListRaw { dst: Reg },
    ListLen { dst: Reg },
    /// Build integer or string range `a..b` into `vm.list_buf`.
    BuildRangeList { lhs: Reg, rhs: Reg },

    // Indexing (reads & writes; autovivifies on write!)
    IndexGet { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    /// Direct constant-index array element load (`$a->[idx]`, `$F[idx]`) bypassing key register load.
    ArrayGetImm { dst: Reg, target: Reg, idx: u16 },
    IndexSet { target: Reg, key: Reg, val: Reg, is_hash: bool },
    /// Direct constant-index array element store (`$a->[idx] = $val`) bypassing key register load.
    ArraySetImm { target: Reg, idx: u16, val: Reg },
    /// Direct constant-key hash element store (`$h{key} = $val`, `$obj->{field} = $val`) bypassing `LoadStr`.
    HashSetConst { target: Reg, key_idx: u32, val: Reg },
    /// Single-lookup in-place hash increment/decrement (`$h{$k}++`, `$_[0]->{n}++`, `$h{$k} += k`).
    HashInc { target: Reg, key: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool },
    /// Single-lookup in-place hash add of a dynamic register value (`$h{$k} += $v`).
    HashAddVal { target: Reg, key: Reg, rhs: Reg, dst: Reg, want_val: bool },
    /// Fused constant-affix concatenation + in-place hash increment/decrement (`$h{"p$i"}++`, `$h{$i . "_k"}++`).
    HashIncConcatConst { target: Reg, str_idx: u16, src: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool, is_suffix: bool },
    /// Fused 2/3-part concat (`a . b` or `a . sep . b`) + in-place hash increment/decrement.
    HashIncConcat2 { target: Reg, a: Reg, sep_idx: u16, b: Reg, delta: i8, dst: Reg, is_post: bool, want_val: bool, magic_str: bool },
    IndexExists { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    IndexDelete { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    /// Slice `@a[...]` or `@h{...}` pushing values to `vm.list_buf`.
    SliceToList { target: Reg, is_hash: bool },

    // Arithmetic (fast unboxed 48-bit int path + float fallback)
    Add { dst: Reg, a: Reg, b: Reg },
    /// Compound `+=` addition: identical to `Add` on numbers, suppresses LHS undef warning.
    AddNoWarnLhs { dst: Reg, a: Reg, b: Reg },
    Sub { dst: Reg, a: Reg, b: Reg },
    Mul { dst: Reg, a: Reg, b: Reg },
    Div { dst: Reg, a: Reg, b: Reg },
    Mod { dst: Reg, a: Reg, b: Reg },
    AddInt { dst: Reg, a: Reg, b: Reg },
    SubInt { dst: Reg, a: Reg, b: Reg },
    MulInt { dst: Reg, a: Reg, b: Reg },
    DivInt { dst: Reg, a: Reg, b: Reg },
    ModInt { dst: Reg, a: Reg, b: Reg },
    NegInt { dst: Reg, src: Reg },
    IntCmp { dst: Reg, a: Reg, b: Reg, kind: u8 },
    MakeElemRef { dst: Reg, target: Reg, key: Reg, is_hash: bool },
    Pow { dst: Reg, a: Reg, b: Reg },
    Neg { dst: Reg, src: Reg },
    Pos { dst: Reg, src: Reg },
    /// Fast in-place increment (handles Perl magical string `'a'++ -> 'b'`).
    Inc { reg: Reg },
    Dec { reg: Reg },
    /// Add constant integer directly to register (hot loop fast path!).
    AddImm { dst: Reg, src: Reg, imm: i16 },
    /// Modulo by positive constant `1..=65535` (hot hash-key loop fast path!).
    ModImm { dst: Reg, src: Reg, imm: u16 },
    /// Fused `@arr = split(' ', $src_str)` with ASCII whitespace scan and Vec reuse.
    SplitSpaceToArray { dst_arr: Reg, src_str: Reg },
    /// Fused `@arr = split('lit', $src_str)` with memchr/memmem scan and Vec reuse.
    SplitLitToArray { dst_arr: Reg, src_str: Reg, sep_idx: u32 },

    // Strings
    Concat { dst: Reg, a: Reg, b: Reg },
    /// Constant prefix/suffix string concat (`"prefix" . $x` / `$x . "suffix"`) without `LoadStr` rc traffic.
    ConcatConst { dst: Reg, str_idx: u32, src: Reg, is_suffix: bool },
    Repeat { dst: Reg, a: Reg, b: Reg, list_ctx: bool },
    AppendStr { dst: Reg, src: Reg },

    // Comparisons
    NumEq { dst: Reg, a: Reg, b: Reg },
    NumNe { dst: Reg, a: Reg, b: Reg },
    NumLt { dst: Reg, a: Reg, b: Reg },
    NumLe { dst: Reg, a: Reg, b: Reg },
    NumGt { dst: Reg, a: Reg, b: Reg },
    NumGe { dst: Reg, a: Reg, b: Reg },
    NumCmp { dst: Reg, a: Reg, b: Reg },
    StrEq { dst: Reg, a: Reg, b: Reg },
    StrNe { dst: Reg, a: Reg, b: Reg },
    StrLt { dst: Reg, a: Reg, b: Reg },
    StrLe { dst: Reg, a: Reg, b: Reg },
    StrGt { dst: Reg, a: Reg, b: Reg },
    StrGe { dst: Reg, a: Reg, b: Reg },
    StrCmp { dst: Reg, a: Reg, b: Reg },

    // Bitwise & Logical
    BitAnd { dst: Reg, a: Reg, b: Reg },
    BitOr { dst: Reg, a: Reg, b: Reg },
    BitXor { dst: Reg, a: Reg, b: Reg },
    BitNot { dst: Reg, src: Reg },
    BitAndNum { dst: Reg, a: Reg, b: Reg },
    BitOrNum { dst: Reg, a: Reg, b: Reg },
    BitXorNum { dst: Reg, a: Reg, b: Reg },
    BitNotNum { dst: Reg, src: Reg },
    BitAndInt { dst: Reg, a: Reg, b: Reg },
    BitOrInt { dst: Reg, a: Reg, b: Reg },
    BitXorInt { dst: Reg, a: Reg, b: Reg },
    BitNotInt { dst: Reg, src: Reg },
    StrBitAnd { dst: Reg, a: Reg, b: Reg },
    StrBitOr { dst: Reg, a: Reg, b: Reg },
    StrBitXor { dst: Reg, a: Reg, b: Reg },
    StrBitNot { dst: Reg, src: Reg },
    Isa { dst: Reg, obj: Reg, class: Reg },
    Shl { dst: Reg, a: Reg, b: Reg },
    Shr { dst: Reg, a: Reg, b: Reg },
    Not { dst: Reg, src: Reg },
    IsDefined { dst: Reg, src: Reg },
    SubExists { dst: Reg, src: Reg },
    IsDefinedGlob { dst: Reg, src: Reg },
    Xor { dst: Reg, a: Reg, b: Reg },

    // Control flow
    Jump { target: u32 },
    JumpIfTrue { cond: Reg, target: u32 },
    JumpIfFalse { cond: Reg, target: u32 },
    JumpIfDefined { cond: Reg, target: u32 },
    /// General fused numeric compare-and-branch: jumps to `target` if `!(a <cmp> b)`.
    /// cmp: 0 = `<`, 1 = `<=`, 2 = `>`, 3 = `>=`, 4 = `==`, 5 = `!=`.
    JumpUnlessNumCmp { cmp: u8, a: Reg, b: Reg, target: u32 },
    /// General integer counted-loop back-edge (Lua-style `FORLOOP`):
    /// increments `regs[idx]` by `step`; jumps back to `loop_target` if still within `limit`.
    ForIntStep { idx: Reg, limit: Reg, step: i8, inclusive: bool, loop_target: u32 },
    /// Hot loop helper: `if reg < limit { reg += 1; jump back }` or similar
    ForeachIter {
        idx_reg: Reg,
        list_arr: Reg,
        item_dst: Reg,
        end_target: u32,
    },

    // Closures & Calls
    MakeClosure { dst: Reg, proto_idx: u16 },
    /// Call named sub or builtin in current package using `vm.list_buf` as args.
    CallNamed { dst: Reg, name: SymId, pkg: SymId, ctx: Context },
    /// Call code value in `callee` using `vm.list_buf` as args.
    CallValue { dst: Reg, callee: Reg, ctx: Context },
    /// Call method `method_name` on `invocant` using `vm.list_buf` as args.
    CallMethod {
        dst: Reg,
        invocant: Reg,
        method: SymId,
        super_call: bool,
        ctx: Context,
    },
    /// Call dynamic method name stored in `method_reg`.
    CallMethodDyn {
        dst: Reg,
        invocant: Reg,
        method_reg: Reg,
        ctx: Context,
    },
    /// Call builtin directly by `BuiltinId`.
    CallBuiltin {
        dst: Reg,
        id: u16,
        fh_reg: u16, // u16::MAX means none
        ctx: Context,
    },
    /// Sort `vm.list_buf` optionally using closure in `cmp_reg` (u16::MAX = default cmp).
    SortList { cmp_reg: u16, dst: Reg, ctx: Context },
    Return { src: Reg, has_val: bool, from_list: bool },

    // Regex & transliteration
    MatchRegex {
        dst: Reg,
        target: Reg,
        rx_idx: u16,
        negated: bool,
        ctx: Context,
    },
    MatchRegexDyn {
        dst: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u32,
        negated: bool,
        ctx: Context,
    },
    MakeQr { dst: Reg, rx_idx: u16 },
    MakeQrDyn { dst: Reg, pat_reg: Reg, flags_str: u32 },
    SubstRegex {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    },
    SubstRegexDyn {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    },
    SubstRegexEval {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        eval_sub_idx: u16,
        negated: bool,
        non_destructive: bool,
    },
    SubstRegexDynEval {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        eval_sub_idx: u16,
        negated: bool,
        non_destructive: bool,
    },
    Translit {
        dst: Reg,
        target_out: Reg,
        target: Reg,
        search_str: u16,
        replace_str: u16,
        flags_str: u16,
        negated: bool,
        non_destructive: bool,
    },
    LoadCapture { dst: Reg, idx: u16 },

    // File I/O, shell, eval, modules
    Readline { dst: Reg, fh_reg: u16, ctx: Context }, // u16::MAX => ARGV/<>
    Glob { dst: Reg, pat_str: u32, ctx: Context },
    Qx { dst: Reg, cmd_reg: Reg, ctx: Context },
    FileTest { dst: Reg, flag: char, operand: Reg },
    PushTry { catch_target: u32, dst: Reg, ctx: Context },
    PopTry,
    EvalString { dst: Reg, src: Reg, ctx: Context, env_idx: u16, is_bytes: bool },
    SmartMatch { dst: Reg, topic: Reg, pat: Reg },
    DoFile { dst: Reg, path_reg: Reg, ctx: Context },
    RequireModule { dst: Reg, spec_reg: Reg, is_bareword: u8 },
    UseModule {
        negated: bool,
        mod_sym: SymId,
        has_args: bool,
    },
    ApplyCaseModes { dst: Reg, count: u16 },
    PushCaseMode { mode: u8 },
    PushCaseText { src: Reg },
    ClearCaseBuf,
    JoinArrayWithListSep { dst: Reg, arr: Reg },
    ArrayPush { arr: Reg, val: Reg },
    ArrayExtendList { arr: Reg },
    SetPackage { pkg: SymId },
    /// Fast inline `bless $obj, "Pkg"` bypassing `CallBuiltin(Bless)` and stash interning.
    BlessConst { dst: Reg, obj: Reg, pkg: SymId },
    /// Byte-semantic string concat & equality for lexical `use bytes;`
    ConcatBytes { dst: Reg, a: Reg, b: Reg },
    StrEqBytes { dst: Reg, a: Reg, b: Reg },
    /// Push a non-autovivifying lvalue element alias onto `vm.list_buf` for `$_[i] = val`
    PushLvalueElem { target: Reg, key: Reg, is_hash: bool, for_sub_call: bool },
    MakeLvalueSubstr { dst: Reg, target: Reg, off: Reg, len: Reg },
    MakeLvalueVec { dst: Reg, target: Reg, off: Reg, bits: Reg },
    MakeConstRef { dst: Reg, kind: u8 },
    /// Wrap a runtime scalar `val` in a constant anonymous closure (`sub :const { ... }`).
    MakeConstClosure { dst: Reg, val: Reg },
    /// Identify winning marker capture bit in `mask`, strip synthetic marker captures from `$1..$N`/`@-`/`@+`, and store branch index in `dst_branch`.
    MatchAltMarker { dst_branch: Reg, mask: u64 },
    /// Push a `local_undo` mark onto the VM local-mark stack for normal block / `eval {}` exit.
    PushLocalMark,
    /// Restore `local_undo` entries down to the matching mark on normal block / `eval {}` exit.
    PopLocalMark,
    /// Key-value slice `%a[@i]` or `%h{@k}` pushing `(k, v)` pairs from `vm.list_buf` keys to `vm.list_buf`.
    KvSliceToList { target: Reg, is_hash: bool },
    /// Assign `vm.list_buf` values to slice `target[keys_arr]` (`@a[@i] = ...` / `@h{@k} = ...`).
    SliceAssign { dst: Reg, target: Reg, keys_arr: Reg, is_hash: bool, ctx: Context },
    /// Delete slice `target[vm.list_buf]` (`delete @h{@k}` / `delete %h{@k}` / `delete @a[@i]`).
    SliceDelete { dst: Reg, target: Reg, is_hash: bool, is_kv: bool, ctx: Context },
    /// Mark the immediately following sub/method call as expecting an lvalue return.
    SetNextCallLvalue,
    /// Load whether the current call frame expects an lvalue return (`true`/`false`).
    LoadLvalueCtx { dst: Reg },
    /// Push element references (`\$a[0], \$a[1], ...` or `\$h{$k}, ...`) for `\(@a)` / `\(values %h)`.
    PushElemRefs { src: Reg, is_hash: bool },
    /// Repeat elements currently in `vm.list_buf` `count_reg` times (for `(@list) x $n`).
    RepeatList { dst: Reg, count_reg: Reg, ctx: Context },
    /// `goto &sub` / `goto &$ref` tail-call frame replacement preserving `@_`.
    GotoSub { target_reg: Reg },
    /// Lvalue `pos($target) = $pos_reg` (returns assigned pos in `dst`).
    SetPos { dst: Reg, target: Reg, pos_reg: Reg },
    /// Read `pos($target)` into `dst`.
    GetPos { dst: Reg, target: Reg },
    /// Direct constant-key hash element load (`$h{key}`, `$obj->{field}`) bypassing `LoadStr`.
    HashGetConst { dst: Reg, target: Reg, key_idx: u32 },
    /// Fused multi-part string interpolation concatenating `regs[start..start+count]`.
    ConcatRange { dst: Reg, start: Reg, count: u16, is_bytes: bool },
    /// Fused `$dst .= "<expr>..."`: appends `regs[start..start+count]` directly onto `regs[dst]`
    /// without allocating a temporary string (emitted solely for `AssignOp::Concat`).
    AppendConcatRange { dst: Reg, start: Reg, count: u16 },
    /// Update active lexical warning bitmask for the current frame.
    SetWarnings { mask: u32 },
}

#[derive(Copy, Clone, Debug)]
pub enum LeafOp {
    HashInc { key: Value, delta: i16, is_post: bool },
    HashAddArg { key: Value },
    HashGet { key: Value },
    ArrayInc { idx: u16, delta: i16, is_post: bool },
    ArrayAddArg { idx: u16 },
    ArrayGet { idx: u16 },
    GuardArgGtZero,
    HashAddArgOffset { key: Value, offset: i16 },
    HashGetSum { k1: Value, k2: Value },
}

#[derive(Copy, Clone, Debug)]
pub struct LeafMethod {
    pub ops: [LeafOp; 4],
    pub len: u8,
}

#[derive(Copy, Clone, Debug)]
pub struct LoopEntry {
    pub label: SymId,
    pub start_ip: u32,
    pub end_ip: u32,
    pub break_ip: u32,
    pub next_ip: u32,
    pub redo_ip: u32,
}

#[derive(Clone, Debug)]
pub enum CompileHintEvent {
    PushScope,
    PopScope,
    RunBegin(usize),
    Snapshot(u32),
}

#[derive(Clone, Default)]
pub struct ConstDedup {
    pub vals: HashMap<u64, u32>,
    pub strs: HashMap<String, u32>,
}

/// `Send` snapshot of a `CompiledSub` (dropping non-`Send` `Rc<CompiledRegex>` cache entries)
/// for spawning isolated concurrent OS threads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReCodeSubDesc {
    pub func_id: u32,
    pub is_postponed: bool,
    pub is_cond: bool,
    pub raw_code: String,
}

/// Sentinel `CompiledSub::name` for inline `/(?{...})/` / `s/(?{...})//` code blocks.
/// Stored in `CompiledSub::name` (rather than adding a struct field) to preserve the
/// `CompiledSub` / `CompiledSubSnapshot` / `SnapCompiledSub` layout without breaking
/// literal constructors in `src/stdlib.rs`.
pub const RE_CODE_SUB_NAME: &str = "__re_code__";

/// Sentinel `CompiledSub::name` for `qr/(?{...})/` code blocks.
/// Unlike `RE_CODE_SUB_NAME`, `caller()` reports these as `pkg::__ANON__` while
/// `CORE::__SUB__` skips both.
pub const RE_CODE_QR_SUB_NAME: &str = "__re_code_qr__";

#[derive(Clone)]
pub struct CompiledSubSnapshot {
    pub id: u32,
    pub name: SymId,
    pub package: SymId,
    pub ops: Vec<Op>,
    pub lines: Vec<u32>,
    pub const_vals: Vec<Value>,
    pub const_strs: Vec<String>,
    pub const_str_vals: Vec<Value>,
    pub regex_specs: Vec<(String, String)>,
    pub re_code_subs: Option<Box<Vec<Vec<ReCodeSubDesc>>>>,
    pub sub_protos: Vec<u32>,
    pub upvalues: Vec<UpvalDesc>,
    pub eval_envs: Vec<Vec<EvalLocalDesc>>,
    pub loop_table: Vec<LoopEntry>,
    pub num_regs: u16,
    pub is_eval: bool,
    pub uses_match_vars: bool,
    pub leaf_method: Option<Box<LeafMethod>>,
    pub forward_method: Option<(SymId, bool)>,
    pub is_const_sub: bool,
    pub is_method: bool,
    pub file: SymId,
    pub file_ranges: Vec<(u32, String)>,
    pub hint_ranges: Vec<(u32, u32)>,
    pub proto: Option<String>,
    pub uses_warnings: bool,
    pub warnings_mask: u32,
    pub uses_utf8: bool,
    pub uses_bytes: bool,
    pub default_package: SymId,
    pub local_var_names: Option<Box<Vec<(Reg, String)>>>,
}

impl CompiledSubSnapshot {
    /// True if this sub snapshot represents an inline `/(?{...})/` / `s/(?{...})//` code block.
    #[inline]
    pub fn is_re_code_inline(&self, interner: &Interner) -> bool {
        interner.resolve(self.name) == RE_CODE_SUB_NAME
    }

    /// True if this sub snapshot represents a `qr/(?{...})/` code block.
    #[inline]
    pub fn is_re_code_qr(&self, interner: &Interner) -> bool {
        interner.resolve(self.name) == RE_CODE_QR_SUB_NAME
    }

    /// True if this sub snapshot represents any regex code block closure.
    #[inline]
    pub fn is_re_code(&self, interner: &Interner) -> bool {
        matches!(interner.resolve(self.name), RE_CODE_SUB_NAME | RE_CODE_QR_SUB_NAME)
    }
}

#[derive(Clone)]
pub struct CompiledSub {
    pub id: u32,
    pub name: SymId,
    pub package: SymId,
    pub ops: Vec<Op>,
    pub lines: Vec<u32>,
    pub const_vals: Vec<Value>,
    pub const_strs: Vec<String>,
    pub const_str_vals: Vec<Value>,
    pub const_dedup: Option<Box<ConstDedup>>,
    pub regex_specs: Vec<(String, String)>,
    pub regexes: Vec<Option<Rc<CompiledRegex>>>,
    pub re_code_subs: Option<Box<Vec<Vec<ReCodeSubDesc>>>>,
    pub sub_protos: Vec<u32>,
    pub upvalues: Vec<UpvalDesc>,
    pub eval_envs: Vec<Vec<EvalLocalDesc>>,
    pub loop_table: Vec<LoopEntry>,
    pub num_regs: u16,
    pub is_eval: bool,
    pub uses_match_vars: bool,
    pub leaf_method: Option<Box<LeafMethod>>,
    pub forward_method: Option<(SymId, bool)>,
    pub is_const_sub: bool,
    pub is_method: bool,
    pub file: SymId,
    pub file_ranges: Vec<(u32, String)>,
    pub hint_ranges: Vec<(u32, u32)>,
    pub proto: Option<String>,
    pub uses_warnings: bool,
    pub warnings_mask: u32,
    pub uses_utf8: bool,
    pub uses_bytes: bool,
    pub default_package: SymId,
    pub local_var_names: Option<Box<Vec<(Reg, String)>>>,
}

impl CompiledSub {
    pub fn new(id: u32, name: SymId, package: SymId, file: SymId) -> Self {
        Self {
            id,
            name,
            package,
            ops: Vec::new(),
            lines: Vec::new(),
            const_vals: Vec::new(),
            const_strs: Vec::new(),
            const_str_vals: Vec::new(),
            const_dedup: None,
            regex_specs: Vec::new(),
            regexes: Vec::new(),
            re_code_subs: None,
            sub_protos: Vec::new(),
            upvalues: Vec::new(),
            eval_envs: Vec::new(),
            loop_table: Vec::new(),
            num_regs: 1,
            is_eval: false,
            uses_match_vars: false,
            leaf_method: None,
            forward_method: None,
            is_const_sub: false,
            is_method: false,
            file,
            file_ranges: Vec::new(),
            hint_ranges: Vec::new(),
            proto: None,
            uses_warnings: false,
            warnings_mask: warn_flags::NONE,
            uses_utf8: false,
            uses_bytes: false,
            default_package: package,
            local_var_names: None,
        }
    }

    /// True if this compiled sub represents an inline `/(?{...})/` / `s/(?{...})//` code block.
    #[inline]
    pub fn is_re_code_inline(&self, interner: &Interner) -> bool {
        interner.resolve(self.name) == RE_CODE_SUB_NAME
    }

    /// True if this compiled sub represents a `qr/(?{...})/` code block.
    #[inline]
    pub fn is_re_code_qr(&self, interner: &Interner) -> bool {
        interner.resolve(self.name) == RE_CODE_QR_SUB_NAME
    }

    /// True if this compiled sub represents any regex code block closure.
    #[inline]
    pub fn is_re_code(&self, interner: &Interner) -> bool {
        matches!(interner.resolve(self.name), RE_CODE_SUB_NAME | RE_CODE_QR_SUB_NAME)
    }

    /// Capture a `Send` snapshot of this compiled sub for spawning an isolated
    /// concurrent OS thread (drops non-`Send` `Rc<CompiledRegex>` cache entries;
    /// the child VM lazily recompiles from `regex_specs` on demand).
    #[cold]
    #[inline(never)]
    pub fn snapshot_cold(&self) -> CompiledSubSnapshot {
        CompiledSubSnapshot {
            id: self.id,
            name: self.name,
            package: self.package,
            ops: self.ops.clone(),
            lines: self.lines.clone(),
            const_vals: self.const_vals.clone(),
            const_strs: self.const_strs.clone(),
            const_str_vals: self.const_str_vals.clone(),
            regex_specs: self.regex_specs.clone(),
            re_code_subs: self.re_code_subs.clone(),
            sub_protos: self.sub_protos.clone(),
            upvalues: self.upvalues.clone(),
            eval_envs: self.eval_envs.clone(),
            loop_table: self.loop_table.clone(),
            num_regs: self.num_regs,
            is_eval: self.is_eval,
            uses_match_vars: self.uses_match_vars,
            leaf_method: self.leaf_method.clone(),
            forward_method: self.forward_method,
            is_const_sub: self.is_const_sub,
            is_method: self.is_method,
            file: self.file,
            file_ranges: self.file_ranges.clone(),
            hint_ranges: self.hint_ranges.clone(),
            proto: self.proto.clone(),
            uses_warnings: self.uses_warnings,
            warnings_mask: self.warnings_mask,
            uses_utf8: self.uses_utf8,
            uses_bytes: self.uses_bytes,
            default_package: self.default_package,
            local_var_names: self.local_var_names.clone(),
        }
    }

    /// Reconstruct a `CompiledSub` inside a child thread VM from a `Send` snapshot.
    #[cold]
    #[inline(never)]
    pub fn from_snapshot_cold(snap: CompiledSubSnapshot) -> Self {
        let regex_len = snap.regex_specs.len();
        Self {
            id: snap.id,
            name: snap.name,
            package: snap.package,
            ops: snap.ops,
            lines: snap.lines,
            const_vals: snap.const_vals,
            const_strs: snap.const_strs,
            const_str_vals: snap.const_str_vals,
            const_dedup: None,
            regex_specs: snap.regex_specs,
            regexes: vec![None; regex_len],
            re_code_subs: snap.re_code_subs,
            sub_protos: snap.sub_protos,
            upvalues: snap.upvalues,
            eval_envs: snap.eval_envs,
            loop_table: snap.loop_table,
            num_regs: snap.num_regs,
            is_eval: snap.is_eval,
            uses_match_vars: snap.uses_match_vars,
            leaf_method: snap.leaf_method,
            forward_method: snap.forward_method,
            is_const_sub: snap.is_const_sub,
            is_method: snap.is_method,
            file: snap.file,
            file_ranges: snap.file_ranges,
            hint_ranges: snap.hint_ranges,
            proto: snap.proto,
            uses_warnings: snap.uses_warnings,
            warnings_mask: snap.warnings_mask,
            uses_utf8: snap.uses_utf8,
            uses_bytes: snap.uses_bytes,
            default_package: snap.default_package,
            local_var_names: snap.local_var_names,
        }
    }

    /// Detect 1..=4 straight-line leaf hash/array operations on `$_[0]` (or `my $self = $_[0]` / `my $self = shift`)
    /// (`HashInc`, `HashAddArg`, `HashGet`, `ArrayInc`, `ArrayGet`) for zero-frame inline dispatch.
    #[inline(never)]
    pub fn detect_leaf_method(&mut self) {
        let mut active_buf = [Op::Nop; 24];
        let mut active_len = 0usize;
        let mut has_self_arg = false;
        for &op in &self.ops {
            if matches!(op, Op::Nop | Op::DrainDestroys | Op::ClearReg { .. } | Op::ClearRegs { .. }) {
                continue;
            }
            if active_len >= 24 {
                return;
            }
            if matches!(op, Op::LoadArgElem { idx: 0, .. } | Op::ShiftArg { .. }) {
                has_self_arg = true;
            }
            active_buf[active_len] = op;
            active_len += 1;
        }
        if active_len == 0 || !has_self_arg {
            return;
        }
        self.detect_leaf_method_slow(&active_buf[..active_len]);
    }

    #[inline(never)]
    fn detect_leaf_method_slow(&mut self, active: &[Op]) {
        // Detect pure 0-arg or 1-arg forwarding method:
        //   `sub inc { $_[0]->_bump() }`
        //   `sub add { $_[0]->_add($_[1]) }` / `my ($s,$x)=@_; $s->_add($x)` / `my $s=shift; my $x=shift; $s->_add($x)`
        // Note: `compile_sub_body` compiles the tail expression in `Context::List`, so accept any `ctx` and `from_list`;
        // the VM only takes the `forward_method` shortcut when the *outer* caller has `ctx != Context::List` and matching arg count.
        {
            let mut fpos = 0usize;
            let r0_opt = match active[fpos] {
                Op::LoadArgElem { dst: r0, idx: 0 } | Op::ShiftArg { dst: r0 } => {
                    fpos += 1;
                    Some(r0)
                }
                _ => None,
            };
            if let Some(r0) = r0_opt {
                let mut f_arg1: Option<Reg> = None;
                if fpos < active.len() {
                    match active[fpos] {
                        Op::LoadArgElem { dst: r1, idx: 1 } | Op::ShiftArg { dst: r1 } if r1 != r0 => {
                            f_arg1 = Some(r1);
                            fpos += 1;
                        }
                        _ => {}
                    }
                }
                if fpos < active.len() && matches!(active[fpos], Op::ClearList) {
                    fpos += 1;
                }
                let mut pass_arg1 = false;
                if fpos < active.len() {
                    if let Op::PushList { src } = active[fpos] {
                        if let Some(a1) = f_arg1 {
                            if src == a1 {
                                pass_arg1 = true;
                                fpos += 1;
                            }
                        }
                    } else if let Op::LoadArgElem { dst: tmp, idx: 1 } = active[fpos] {
                        if f_arg1.is_none() && fpos + 1 < active.len() {
                            if let Op::PushList { src } = active[fpos + 1] {
                                if src == tmp {
                                    pass_arg1 = true;
                                    fpos += 2;
                                }
                            }
                        }
                    }
                }
                if fpos < active.len() {
                    if let Op::CallMethod { dst: r1, invocant, method, super_call: false, .. } = active[fpos] {
                        if invocant == r0 && (f_arg1.is_none() || pass_arg1) {
                            fpos += 1;
                            let mut ret_reg = r1;
                            if fpos + 1 < active.len() {
                                if let Op::Move { dst: mr, src: ms } = active[fpos] {
                                    if ms == r1 {
                                        ret_reg = mr;
                                        fpos += 1;
                                    }
                                }
                            }
                            if fpos + 1 == active.len() {
                                if let Op::Return { src, has_val, from_list } = active[fpos] {
                                    if !has_val || src == ret_reg || from_list {
                                        self.forward_method = Some((method, pass_arg1));
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut self_reg: Option<Reg> = None;
        let mut arg1_reg: Option<Reg> = None;
        let mut arg_shift: u16 = 0;
        let mut pos = 0usize;
        // Optional leading `my $self = $_[0];` or `my ($self, $x) = @_;` or `my $self = shift; [my $x = shift;]`
        match active[0] {
            Op::LoadArgElem { dst: sr, idx: 0 } if active.len() >= 2 => {
                if let Op::LoadArgElem { dst: ar, idx: 1 } = active[1] {
                    if active.len() >= 3 && ar != sr {
                        self_reg = Some(sr);
                        arg1_reg = Some(ar);
                        pos = 2;
                    }
                } else {
                    let next_consumes_directly = matches!(
                        active[1],
                        Op::LoadStr { .. } | Op::LoadConst { .. } | Op::IndexGet { .. } | Op::ArrayGetImm { .. } | Op::HashInc { .. }
                    );
                    if !next_consumes_directly || active.len() >= 3 && matches!(active[2], Op::HashInc { target, .. } if target != sr) {
                        self_reg = Some(sr);
                        pos = 1;
                    } else {
                        let is_self_alias = matches!(active[1], Op::LoadStr { .. })
                            && active.len() >= 4
                            && matches!(active[2], Op::HashInc { target, .. } | Op::IndexGet { target, .. } if target == sr)
                            && active[3..].iter().any(|op| match *op {
                                Op::HashInc { target, .. }
                                | Op::IndexGet { target, .. }
                                | Op::ArrayGetImm { target, .. }
                                | Op::IndexSet { target, .. }
                                | Op::HashSetConst { target, .. }
                                | Op::ArraySetImm { target, .. } => target == sr,
                                _ => false,
                            });
                        if is_self_alias {
                            self_reg = Some(sr);
                            pos = 1;
                        }
                    }
                }
            }
            Op::ShiftArg { dst: sr } if active.len() >= 2 => {
                self_reg = Some(sr);
                arg_shift = 1;
                pos = 1;
                if let Op::ShiftArg { dst: ar } = active[1] {
                    if active.len() >= 3 && ar != sr {
                        arg1_reg = Some(ar);
                        arg_shift = 2;
                        pos = 2;
                    }
                }
            }
            _ => {}
        }
        // Skip optional `$self` autoviv guard:
        //   `Move(tmp, sr), JumpIfDefined(tmp, _), ClearList, NewHashRefFromList|NewArrayRefFromList(tmp), Move(sr, tmp)`
        // Sound because `LeafMethod` only runs when `$self` is already a defined blessed `Ref`.
        let mut self_alias_reg: Option<Reg> = None;
        if let Some(sr) = self_reg {
            if pos + 5 <= active.len() {
                if let (
                    Op::Move { dst: t1, src: s1 },
                    Op::JumpIfDefined { cond: c1, .. },
                    Op::ClearList,
                    Op::NewHashRefFromList { dst: t2 } | Op::NewArrayRefFromList { dst: t2 },
                    Op::Move { dst: s2, src: t3 },
                ) = (active[pos], active[pos + 1], active[pos + 2], active[pos + 3], active[pos + 4])
                {
                    if s1 == sr && c1 == t1 && t2 == t1 && t3 == t1 && s2 == sr {
                        self_alias_reg = Some(t1);
                        pos += 5;
                    }
                }
            }
        }

        let is_self_op = |op: Op, t: Reg| -> bool {
            self_reg == Some(t) || matches!(op, Op::LoadArgElem { dst, idx: 0 } if dst == t)
        };
        let _ = is_self_op;

        let mut leaf_ops = [LeafOp::HashGet { key: Value::UNDEF }; 4];
        let mut leaf_len = 0usize;
        let mut last_ret_reg: Option<Reg> = None;
        let mut arg1_offset: Option<(Reg, i16)> = None;
        let want_arg1_idx = 1u16.saturating_sub(arg_shift);

        while pos < active.len() {
            let rem = &active[pos..];
            // Check trailing Return / Move+Return once at least one LeafOp was matched.
            if leaf_len > 0 {
                if rem.len() == 1 {
                    let ok = match rem[0] {
                        Op::Return { has_val: false, from_list: false, .. } => true,
                        Op::Return { src, has_val: true, from_list: false } => {
                            last_ret_reg == Some(src)
                        }
                        _ => false,
                    };
                    if ok {
                        self.leaf_method = Some(Box::new(LeafMethod {
                            ops: leaf_ops,
                            len: leaf_len as u8,
                        }));
                    }
                    return;
                }
                if rem.len() == 2 {
                    if let (
                        Op::Move { dst: mr, src: ms },
                        Op::Return { src: rs, has_val: true, from_list: false },
                    ) = (rem[0], rem[1])
                    {
                        if last_ret_reg == Some(ms) && rs == mr {
                            self.leaf_method = Some(Box::new(LeafMethod {
                                ops: leaf_ops,
                                len: leaf_len as u8,
                            }));
                            return;
                        }
                    }
                }
            }
            if leaf_len >= 4 {
                return;
            }

            // Form A-self: LoadStr(r1, kidx), HashInc(self_reg, r1, delta, r2, is_post, _)
            if self_reg.is_some() && rem.len() >= 2 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashInc { target, key, delta, dst: r2, is_post, .. },
                ) = (rem[0], rem[1])
                {
                    if Some(target) == self_reg && key == r1 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashInc { key: kv, delta: delta as i16, is_post };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 2;
                            continue;
                        }
                    }
                }
                // Form B-self: LoadStr(r1, kidx), IndexGet(r2, self_reg, r1, is_hash: true)
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::IndexGet { dst: r2, target, key, is_hash: true },
                ) = (rem[0], rem[1])
                {
                    if Some(target) == self_reg && key == r1 {
                        let is_standalone_get = rem.len() <= 4
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                        if is_standalone_get {
                            if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                                leaf_ops[leaf_len] = LeafOp::HashGet { key: kv };
                                leaf_len += 1;
                                last_ret_reg = Some(r2);
                                pos += 2;
                                continue;
                            }
                        }
                    }
                }
            }

            // Form Array-self / Array-arg0: `$self->[idx]++` / `$_[0]->[idx]++` / `+= imm` / read
            if let Some(sr) = self_reg {
                if rem.len() >= 4 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::AddImm { dst: rnew, src: asrc, imm },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && st == sr && gk == rk && asrc == rval && sv == rnew {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rnew);
                                    pos += 4;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if rem.len() >= 2 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    ) = (rem[0], rem[1])
                    {
                        let is_standalone_get = rem.len() <= 4
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                        if is_standalone_get && gt == sr && gk == rk {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if (0..=65535).contains(&iv) {
                                    leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: iv as u16 };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rval);
                                    pos += 2;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            if rem.len() >= 5 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::AddImm { dst: rnew, src: asrc, imm },
                    Op::ArraySetImm { target: st, idx: si, val: sv },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                {
                    if gt == r0 && st == r0 && gk == rk && asrc == rval && sv == rnew {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if iv == si as i64 {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                leaf_len += 1;
                                last_ret_reg = Some(rnew);
                                pos += 5;
                                continue;
                            }
                        }
                    }
                }
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::AddImm { dst: rnew, src: asrc, imm },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                {
                    if rem.len() >= 6 {
                        if let Op::ArraySetImm { target: st, idx: si, val: sv } = rem[5] {
                            if gt == r0 && st == r0b && gk == rk && asrc == rval && sv == rnew {
                                if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                    if iv == si as i64 {
                                        leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: imm, is_post: false };
                                        leaf_len += 1;
                                        last_ret_reg = Some(rnew);
                                        pos += 6;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if rem.len() >= 3 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                ) = (rem[0], rem[1], rem[2])
                {
                    let is_standalone_get = rem.len() <= 5
                        && matches!(rem.last(), Some(Op::Return { .. }))
                        && (rem.len() == 4 || matches!(rem[3], Op::Move { .. }));
                    if is_standalone_get && gt == r0 && gk == rk {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if (0..=65535).contains(&iv) {
                                leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: iv as u16 };
                                leaf_len += 1;
                                last_ret_reg = Some(rval);
                                pos += 3;
                                continue;
                            }
                        }
                    }
                }
            }
            // Handle `$_[0]->[idx]++` via ArrayGetImm (6-op PostInc) and standalone read (2-op)
            if rem.len() >= 6 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                    Op::ArraySetImm { target: st, idx: si, val: sv },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                {
                    if gt == r0 && ms == rval && ireg == rval && st == r0b && sv == rval && gi == si {
                        leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                        leaf_len += 1;
                        last_ret_reg = Some(rsaved);
                        pos += 6;
                        continue;
                    }
                }
            }
            if rem.len() >= 2 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                ) = (rem[0], rem[1])
                {
                    let is_standalone_get = rem.len() <= 4
                        && matches!(rem.last(), Some(Op::Return { .. }))
                        && (rem.len() == 3 || matches!(rem[2], Op::Move { .. }));
                    if is_standalone_get && gt == r0 {
                        leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: gi };
                        leaf_len += 1;
                        last_ret_reg = Some(rval);
                        pos += 2;
                        continue;
                    }
                }
            }
            if let Some(sr) = self_reg {
                if rem.len() >= 4 {
                    if let (
                        Op::ArrayGetImm { dst: rval, target: gt, idx: gi },
                        Op::Move { dst: rsaved, src: ms },
                        Op::Inc { reg: ireg },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && ms == rval && ireg == rval && st == sr && sv == rval && gi == si {
                            leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                            leaf_len += 1;
                            last_ret_reg = Some(rsaved);
                            pos += 4;
                            continue;
                        }
                    }
                }
                if !rem.is_empty() {
                    if let Op::ArrayGetImm { dst: rval, target: gt, idx: gi } = rem[0] {
                        let is_standalone_get = rem.len() <= 3
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 2 || matches!(rem[1], Op::Move { .. }));
                        if is_standalone_get && gt == sr {
                            leaf_ops[leaf_len] = LeafOp::ArrayGet { idx: gi };
                            leaf_len += 1;
                            last_ret_reg = Some(rval);
                            pos += 1;
                            continue;
                        }
                    }
                }
            }
            // Handle `$_[0]->[idx]++` (PostInc: `LoadArgElem, LoadConst, IndexGet, Move(saved, rval), Inc(rval), LoadArgElem, ArraySetImm/IndexSet`)
            if rem.len() >= 7 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                {
                    if gt == r0 && gk == rk && ms == rval && ireg == rval {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            let matched_set = match rem[6] {
                                Op::ArraySetImm { target: st, idx: si, val: sv } => {
                                    st == r0b && sv == rval && iv == si as i64
                                }
                                _ => false,
                            };
                            if matched_set {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: iv as u16, delta: 1, is_post: true };
                                leaf_len += 1;
                                last_ret_reg = Some(rsaved);
                                pos += 7;
                                continue;
                            }
                        }
                    }
                }
            }
            if rem.len() >= 8 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadConst { dst: rk, idx: ki },
                    Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                    Op::Move { dst: rsaved, src: ms },
                    Op::Inc { reg: ireg },
                    Op::LoadArgElem { dst: r0b, idx: 0 },
                    Op::LoadConst { dst: rk2, idx: ki2 },
                    Op::IndexSet { target: st, key: sk, val: sv, is_hash: false },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6], rem[7])
                {
                    if gt == r0 && gk == rk && ms == rval && ireg == rval && st == r0b && sk == rk2 && sv == rval && ki == ki2 {
                        if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                            if (0..=65535).contains(&iv) {
                                leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: iv as u16, delta: 1, is_post: true };
                                leaf_len += 1;
                                last_ret_reg = Some(rsaved);
                                pos += 8;
                                continue;
                            }
                        }
                    }
                }
            }
            if let Some(sr) = self_reg {
                if rem.len() >= 5 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::Move { dst: rsaved, src: ms },
                        Op::Inc { reg: ireg },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                    {
                        if gt == sr && gk == rk && ms == rval && ireg == rval && st == sr && sv == rval {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayInc { idx: si, delta: 1, is_post: true };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rsaved);
                                    pos += 5;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // Optional `if $x > 0` guard:
            //   4-op (zero-Move): LoadConst(r5, 0), NumGt(r3, arg1, r5), Move(0, r3), JumpIfFalse(r3, _)
            //   5-op (legacy):    Move(r4, arg1), LoadConst(r5, 0), NumGt(r3, r4, r5), Move(0, r3), JumpIfFalse(r3, _)
            if leaf_len == 0 && self_reg.is_some() && arg1_reg.is_some() && rem.len() >= 4 {
                let guard_step = if let (
                    Op::LoadConst { dst: r5, idx: zi },
                    Op::NumGt { dst: r3, a: ga, b: gb },
                    Op::Move { src: ms, .. },
                    Op::JumpIfFalse { cond: jc, .. },
                ) = (rem[0], rem[1], rem[2], rem[3])
                {
                    if Some(ga) == arg1_reg
                        && gb == r5
                        && ms == r3
                        && jc == r3
                        && self.const_vals.get(zi as usize).copied() == Some(Value::ZERO)
                    {
                        Some(4usize)
                    } else {
                        None
                    }
                } else if rem.len() >= 5 {
                    if let (
                        Op::Move { dst: r4, src: s4 },
                        Op::LoadConst { dst: r5, idx: zi },
                        Op::NumGt { dst: r3, a: ga, b: gb },
                        Op::Move { src: ms, .. },
                        Op::JumpIfFalse { cond: jc, .. },
                    ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                    {
                        if Some(s4) == arg1_reg
                            && ga == r4
                            && gb == r5
                            && ms == r3
                            && jc == r3
                            && self.const_vals.get(zi as usize).copied() == Some(Value::ZERO)
                        {
                            Some(5usize)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(step) = guard_step {
                    leaf_ops[leaf_len] = LeafOp::GuardArgGtZero;
                    leaf_len += 1;
                    pos += step;
                    // Skip optional 5-op autoviv guard right after `if $x > 0`
                    if pos + 5 < active.len() {
                        if let (
                            Op::Move { dst: t1, src: s1 },
                            Op::JumpIfDefined { cond: c1, .. },
                            Op::ClearList,
                            Op::NewHashRefFromList { dst: t2 },
                            Op::Move { dst: s2, src: t3 },
                        ) = (active[pos], active[pos + 1], active[pos + 2], active[pos + 3], active[pos + 4])
                        {
                            if Some(s1) == self_reg && c1 == t1 && t2 == t1 && t3 == t1 && Some(s2) == self_reg {
                                self_alias_reg = Some(t1);
                                pos += 5;
                            }
                        }
                    }
                    continue;
                }
            }
            // Optional `my $d = $x + imm;` local offset right before `HashAddVal`
            if arg1_reg.is_some() && arg1_offset.is_none() && rem.len() >= 3 {
                if let Op::AddImm { dst: d, src: s, imm } = rem[0] {
                    if Some(s) == arg1_reg {
                        arg1_offset = Some((d, imm));
                        pos += 1;
                        // Skip optional 5-op autoviv guard right after `my $d = $x + imm;`
                        if pos + 5 < active.len() {
                            if let (
                                Op::Move { dst: t1, src: s1 },
                                Op::JumpIfDefined { cond: c1, .. },
                                Op::ClearList,
                                Op::NewHashRefFromList { dst: t2 },
                                Op::Move { dst: s2, src: t3 },
                            ) = (active[pos], active[pos + 1], active[pos + 2], active[pos + 3], active[pos + 4])
                            {
                                if Some(s1) == self_reg && c1 == t1 && t2 == t1 && t3 == t1 && Some(s2) == self_reg {
                                    self_alias_reg = Some(t1);
                                    pos += 5;
                                }
                            }
                        }
                        continue;
                    }
                }
            }
            // Form HashGetSum: LoadStr(k1), IndexGet(a, sr, k1), LoadStr(k2), IndexGet(b, sr, k2), Add(dst, a, b)
            if self_reg.is_some() && rem.len() >= 5 {
                if let (
                    Op::LoadStr { dst: rk1, idx: ki1 },
                    Op::IndexGet { dst: ra, target: ta, key: ka, is_hash: true },
                    Op::LoadStr { dst: rk2, idx: ki2 },
                    Op::IndexGet { dst: rb, target: tb, key: kb, is_hash: true },
                    Op::Add { dst: rsum, a: aa, b: ab },
                ) = (rem[0], rem[1], rem[2], rem[3], rem[4])
                {
                    if (Some(ta) == self_reg || Some(ta) == self_alias_reg)
                        && (Some(tb) == self_reg || Some(tb) == self_alias_reg)
                        && ka == rk1
                        && kb == rk2
                        && ((aa == ra && ab == rb) || (aa == rb && ab == ra))
                    {
                        if let (Some(k1), Some(k2)) = (
                            self.const_strs.get(ki1 as usize).and_then(|s| Value::from_small_str(s)),
                            self.const_strs.get(ki2 as usize).and_then(|s| Value::from_small_str(s)),
                        ) {
                            leaf_ops[leaf_len] = LeafOp::HashGetSum { k1, k2 };
                            leaf_len += 1;
                            last_ret_reg = Some(rsum);
                            pos += 5;
                            continue;
                        }
                    }
                }
            }
            // Form A-add-self-reg: LoadStr(r1, kidx), HashAddVal(self_reg|self_alias_reg, r1, arg1_reg|offset_reg, r2, _)
            if self_reg.is_some() && arg1_reg.is_some() && rem.len() >= 2 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1])
                {
                    if (Some(target) == self_reg || Some(target) == self_alias_reg) && key == r1 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            if Some(rhs) == arg1_reg {
                                leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                                leaf_len += 1;
                                last_ret_reg = Some(r2);
                                pos += 2;
                                continue;
                            } else if let Some((off_r, off)) = arg1_offset {
                                if rhs == off_r {
                                    leaf_ops[leaf_len] = LeafOp::HashAddArgOffset { key: kv, offset: off };
                                    leaf_len += 1;
                                    last_ret_reg = Some(r2);
                                    pos += 2;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            // Form Array-add-self-reg: ArrayGetImm(rval, sr, gi), [Move(ra, a1),] Add(rnew, rval, ra), [5-op autoviv guard,] ArraySetImm(sr|t1, gi, rnew)
            if let (Some(sr), Some(a1)) = (self_reg, arg1_reg) {
                if rem.len() >= 3 {
                    if let Op::ArrayGetImm { dst: rval, target: gt, idx: gi } = rem[0] {
                        if gt == sr {
                            let (ra, mut next_p) = match rem[1] {
                                Op::Move { dst: mr, src: ms } if ms == a1 => (mr, 2usize),
                                _ => (a1, 1usize),
                            };
                            if next_p < rem.len() {
                                if let Op::Add { dst: rnew, a: aa, b: ab } | Op::AddNoWarnLhs { dst: rnew, a: aa, b: ab } = rem[next_p] {
                                    if (aa == rval && ab == ra) || (aa == ra && ab == rval) {
                                        next_p += 1;
                                        let mut set_alias: Option<Reg> = None;
                                        if next_p + 5 < rem.len() {
                                            if let (
                                                Op::Move { dst: t1, src: s1 },
                                                Op::JumpIfDefined { cond: c1, .. },
                                                Op::ClearList,
                                                Op::NewArrayRefFromList { dst: t2 },
                                                Op::Move { dst: s2, src: t3 },
                                            ) = (rem[next_p], rem[next_p + 1], rem[next_p + 2], rem[next_p + 3], rem[next_p + 4])
                                            {
                                                if s1 == sr && c1 == t1 && t2 == t1 && t3 == t1 && s2 == sr {
                                                    set_alias = Some(t1);
                                                    next_p += 5;
                                                }
                                            }
                                        }
                                        if next_p < rem.len() {
                                            if let Op::ArraySetImm { target: st, idx: si, val: sv } = rem[next_p] {
                                                if (st == sr || Some(st) == set_alias) && si == gi && sv == rnew {
                                                    leaf_ops[leaf_len] = LeafOp::ArrayAddArg { idx: si };
                                                    leaf_len += 1;
                                                    last_ret_reg = Some(rnew);
                                                    pos += next_p + 1;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if rem.len() >= 4 {
                    if let (
                        Op::LoadConst { dst: rk, idx: ki },
                        Op::IndexGet { dst: rval, target: gt, key: gk, is_hash: false },
                        Op::Add { dst: rnew, a: aa, b: ab } | Op::AddNoWarnLhs { dst: rnew, a: aa, b: ab },
                        Op::ArraySetImm { target: st, idx: si, val: sv },
                    ) = (rem[0], rem[1], rem[2], rem[3])
                    {
                        if gt == sr && st == sr && gk == rk && aa == rval && ab == a1 && sv == rnew {
                            if let Some(iv) = self.const_vals.get(ki as usize).and_then(|v| v.as_inline_int()) {
                                if iv == si as i64 {
                                    leaf_ops[leaf_len] = LeafOp::ArrayAddArg { idx: si };
                                    leaf_len += 1;
                                    last_ret_reg = Some(rnew);
                                    pos += 4;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            // Form A-add-self: LoadStr(r1, kidx), LoadArgElem(r3, want_arg1_idx), HashAddVal(self_reg, r1, r3, r2, _)
            if self_reg.is_some() && rem.len() >= 3 {
                if let (
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::LoadArgElem { dst: r3, idx: aidx },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1], rem[2])
                {
                    if Some(target) == self_reg && key == r1 && rhs == r3 && aidx == want_arg1_idx {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 3;
                            continue;
                        }
                    }
                }
            }

            // Form A-add: LoadArgElem(r0, 0), LoadStr(r1, kidx), LoadArgElem(r3, 1), HashAddVal(r0, r1, r3, r2, _)
            if rem.len() >= 4 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::LoadArgElem { dst: r3, idx: 1 },
                    Op::HashAddVal { target, key, rhs, dst: r2, .. },
                ) = (rem[0], rem[1], rem[2], rem[3])
                {
                    if target == r0 && key == r1 && rhs == r3 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashAddArg { key: kv };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 4;
                            continue;
                        }
                    }
                }
            }

            // Form A: LoadArgElem(r0, 0), LoadStr(r1, kidx), HashInc(r0, r1, delta, r2, is_post, _)
            if rem.len() >= 3 {
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::HashInc { target, key, delta, dst: r2, is_post, .. },
                ) = (rem[0], rem[1], rem[2])
                {
                    if target == r0 && key == r1 {
                        if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                            leaf_ops[leaf_len] = LeafOp::HashInc { key: kv, delta: delta as i16, is_post };
                            leaf_len += 1;
                            last_ret_reg = Some(r2);
                            pos += 3;
                            continue;
                        }
                    }
                }
                // Form B: LoadArgElem(r0, 0), LoadStr(r1, kidx), IndexGet(r2, r0, r1, is_hash: true)
                // Only accept as standalone HashGet if NOT immediately followed by Add/AddImm/LoadConst/LoadArgElem(..1)..IndexSet.
                if let (
                    Op::LoadArgElem { dst: r0, idx: 0 },
                    Op::LoadStr { dst: r1, idx: kidx },
                    Op::IndexGet { dst: r2, target, key, is_hash: true },
                ) = (rem[0], rem[1], rem[2])
                {
                    if target == r0 && key == r1 {
                        let is_standalone_get = rem.len() <= 5
                            && matches!(rem.last(), Some(Op::Return { .. }))
                            && (rem.len() == 4
                                || matches!(rem[3], Op::Move { .. }));
                        if is_standalone_get {
                            if let Some(kv) = self.const_strs.get(kidx as usize).and_then(|s| Value::from_small_str(s)) {
                                leaf_ops[leaf_len] = LeafOp::HashGet { key: kv };
                                leaf_len += 1;
                                last_ret_reg = Some(r2);
                                pos += 3;
                                continue;
                            }
                        }
                    }
                }
            }

            // Form C: `$_[0]->{k} += IMM` / `-= IMM` / `+= $_[1]` ending at the next `IndexSet` or `HashSetConst`.
            if let Some(set_rel) = rem.iter().position(|op| matches!(op, Op::IndexSet { is_hash: true, .. } | Op::HashSetConst { .. })) {
                if set_rel >= 2 {
                    let (st, sk, sk_const, sv) = match rem[set_rel] {
                        Op::IndexSet { target: st, key: sk, val: sv, is_hash: true } => (st, Some(sk), None, sv),
                        Op::HashSetConst { target: st, key_idx, val: sv } => (st, None, Some(key_idx), sv),
                        _ => return,
                    };
                    let head = &rem[..set_rel];
                    let match_get = |ops: &[Op], asrc: Reg| -> Option<(Value, bool)> {
                        if let Some(sk_reg) = sk {
                            find_arg0_hash_get(ops, &self.const_strs, st, sk_reg, asrc)
                        } else if let Some(kidx) = sk_const {
                            find_arg0_hash_get_const_key(ops, &self.const_strs, st, kidx, asrc)
                        } else {
                            None
                        }
                    };
                    let matched = if let Some(Op::AddImm { dst: ad, src: asrc, imm }) = head.last().copied() {
                        if ad == sv {
                            match_get(&head[..head.len() - 1], asrc)
                                .map(|(kv, _)| LeafOp::HashInc { key: kv, delta: imm, is_post: false })
                        } else {
                            None
                        }
                    } else if head.len() >= 3 {
                        if let Some(Op::Add { dst: ad, a: aa, b: ab } | Op::AddNoWarnLhs { dst: ad, a: aa, b: ab }) = head.last().copied() {
                            if ad == sv {
                                match head[head.len() - 2] {
                                    Op::LoadConst { dst: cd, idx: cidx } if cd == ab => {
                                        self.const_vals
                                            .get(cidx as usize)
                                            .and_then(|v| v.as_inline_int())
                                            .and_then(|iv| i16::try_from(iv).ok())
                                            .and_then(|d16| {
                                                match_get(&head[..head.len() - 2], aa)
                                                    .map(|(kv, _)| LeafOp::HashInc { key: kv, delta: d16, is_post: false })
                                            })
                                    }
                                    Op::LoadArgElem { dst: argd, idx } if argd == ab && idx == want_arg1_idx => {
                                        match_get(&head[..head.len() - 2], aa)
                                            .map(|(kv, _)| LeafOp::HashAddArg { key: kv })
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else if set_rel == 6 && sk_const.is_some() {
                            if let (
                                Op::LoadArgElem { dst: r0, idx: 0 },
                                Op::LoadStr { dst: r1, idx: k1 },
                                Op::IndexGet { dst: a, target: gt, key: gk, is_hash: true },
                                Op::LoadArgElem { dst: b, idx: 1 },
                                Op::Add { dst: res, a: aa, b: ab } | Op::AddNoWarnLhs { dst: res, a: aa, b: ab },
                                Op::LoadArgElem { dst: r2, idx: 0 },
                            ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5])
                            {
                                let k2 = sk_const.unwrap();
                                if gt == r0 && gk == r1 && aa == a && ab == b && st == r2 && sv == res {
                                    match (self.const_strs.get(k1 as usize), self.const_strs.get(k2 as usize)) {
                                        (Some(s1), Some(s2)) if s1 == s2 => {
                                            Value::from_small_str(s1).map(|kv| LeafOp::HashAddArg { key: kv })
                                        }
                                        _ => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else if set_rel == 7 && sk.is_some() {
                            if let (
                                Op::LoadArgElem { dst: r0, idx: 0 },
                                Op::LoadStr { dst: r1, idx: k1 },
                                Op::IndexGet { dst: a, target: gt, key: gk, is_hash: true },
                                Op::LoadArgElem { dst: b, idx: 1 },
                                Op::Add { dst: res, a: aa, b: ab } | Op::AddNoWarnLhs { dst: res, a: aa, b: ab },
                                Op::LoadArgElem { dst: r2, idx: 0 },
                                Op::LoadStr { dst: r3, idx: k2 },
                            ) = (rem[0], rem[1], rem[2], rem[3], rem[4], rem[5], rem[6])
                            {
                                let sk_reg = sk.unwrap();
                                if gt == r0 && gk == r1 && aa == a && ab == b && st == r2 && sk_reg == r3 && sv == res {
                                    match (self.const_strs.get(k1 as usize), self.const_strs.get(k2 as usize)) {
                                        (Some(s1), Some(s2)) if s1 == s2 => {
                                            Value::from_small_str(s1).map(|kv| LeafOp::HashAddArg { key: kv })
                                        }
                                        _ => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(lop) = matched {
                        leaf_ops[leaf_len] = lop;
                        leaf_len += 1;
                        last_ret_reg = Some(sv);
                        pos += set_rel + 1;
                        continue;
                    }
                }
            }
            return;
        }
    }

    pub fn add_const_val(&mut self, v: Value) -> u32 {
        debug_assert!(!v.is_heap(), "const_vals must only hold unboxed values");
        if self.const_dedup.as_ref().is_some_and(|d| !d.vals.is_empty())
            || self.const_vals.len() >= 64
        {
            return self.add_const_val_dedup_cold(v);
        }
        for (i, &existing) in self.const_vals.iter().enumerate() {
            if existing == v {
                return i as u32;
            }
        }
        let idx = self.const_vals.len() as u32;
        self.const_vals.push(v);
        idx
    }

    #[cold]
    #[inline(never)]
    fn add_const_val_dedup_cold(&mut self, v: Value) -> u32 {
        let dedup = self.const_dedup.get_or_insert_with(|| Box::new(ConstDedup::default()));
        if dedup.vals.is_empty() {
            dedup.vals.reserve(self.const_vals.len() + 16);
            for (i, &existing) in self.const_vals.iter().enumerate() {
                dedup.vals.insert(existing.to_bits(), i as u32);
            }
        }
        if let Some(&idx) = dedup.vals.get(&v.to_bits()) {
            return idx;
        }
        let idx = self.const_vals.len() as u32;
        self.const_vals.push(v);
        dedup.vals.insert(v.to_bits(), idx);
        idx
    }

    pub fn add_const_str(&mut self, s: String) -> u32 {
        if self.const_dedup.as_ref().is_some_and(|d| !d.strs.is_empty())
            || self.const_strs.len() >= 64
        {
            return self.add_const_str_dedup_cold(s);
        }
        for (i, existing) in self.const_strs.iter().enumerate() {
            if existing == &s {
                return i as u32;
            }
        }
        let idx = self.const_strs.len() as u32;
        self.const_strs.push(s);
        idx
    }

    #[cold]
    #[inline(never)]
    fn add_const_str_dedup_cold(&mut self, s: String) -> u32 {
        let dedup = self.const_dedup.get_or_insert_with(|| Box::new(ConstDedup::default()));
        if dedup.strs.is_empty() {
            dedup.strs.reserve(self.const_strs.len() + 16);
            for (i, existing) in self.const_strs.iter().enumerate() {
                dedup.strs.insert(existing.clone(), i as u32);
            }
        }
        if let Some(&idx) = dedup.strs.get(&s) {
            return idx;
        }
        let idx = self.const_strs.len() as u32;
        dedup.strs.insert(s.clone(), idx);
        self.const_strs.push(s);
        idx
    }

    #[inline(never)]
    pub fn add_regex_spec(&mut self, pattern: String, flags: String) -> u16 {
        let idx = self.regex_specs.len() as u16;
        self.regex_specs.push((pattern, flags));
        self.regexes.push(None);
        idx
    }

    /// Store compiled `(?{...})` / `(??{...})` / `(?(?{...})...)` closure descriptors
    /// for static regex `rx_idx` (`Op::MatchRegex`, `Op::MakeQr`, `Op::SubstRegex`,
    /// `Op::SubstRegexEval`). Allocates `re_code_subs` lazily so subs without code
    /// blocks keep `re_code_subs: None` with zero overhead.
    ///
    /// Invariant: each `ReCodeSubDesc::func_id` is a program-relative index into
    /// `CompiledProgram::subs` (NOT registered in `sub_protos`). The VM shifts all
    /// `desc.func_id` values by `offset` inside `install_compiled_program`.
    #[cold]
    #[inline(never)]
    pub fn set_re_code_subs(&mut self, rx_idx: u16, subs: Vec<ReCodeSubDesc>) {
        let table = self.re_code_subs.get_or_insert_with(|| Box::new(Vec::new()));
        let need = rx_idx as usize + 1;
        if table.len() < need {
            table.resize_with(need, Vec::new);
        }
        table[rx_idx as usize] = subs;
    }

    /// Register compiled `(?{...})` / `(??{...})` closure descriptors for a dynamic
    /// regex (`Op::MatchRegexDyn`, `Op::MakeQrDyn`, `Op::SubstRegexDyn`,
    /// `Op::SubstRegexDynEval`) without growing `Op` or adding fields to `CompiledSub`.
    ///
    /// Reserves a unique `rx_idx` in `regex_specs` with placeholder pattern `"\x01DYN"`
    /// (or `"\x01DYN:<01-mask>"` encoding which `Op::ConcatRange` slots are compiler-trusted
    /// regex literal segments) and the real `flags`, stores `subs` at `re_code_subs[rx_idx]`,
    /// and returns a `const_strs` index containing `"\x01RECODE:{rx_idx}:{flags}"`.
    #[cold]
    #[inline(never)]
    pub fn add_dyn_re_code_spec(&mut self, flags: String, subs: Vec<ReCodeSubDesc>) -> u32 {
        self.add_dyn_re_code_spec_with_mask(flags, subs, &[])
    }

    #[cold]
    #[inline(never)]
    pub fn add_dyn_re_code_spec_with_mask(
        &mut self,
        flags: String,
        subs: Vec<ReCodeSubDesc>,
        lit_mask: &[bool],
    ) -> u32 {
        let spec_pat = if lit_mask.is_empty() {
            "\x01DYN".to_owned()
        } else {
            let mut s = String::with_capacity(5 + lit_mask.len());
            s.push_str("\x01DYN:");
            for &is_lit in lit_mask {
                s.push(if is_lit { '1' } else { '0' });
            }
            s
        };
        let rx_idx = self.add_regex_spec(spec_pat, flags.clone());
        self.set_re_code_subs(rx_idx, subs);
        self.add_const_str(format!("\x01RECODE:{}:{}", rx_idx, flags))
    }

    pub fn emit(&mut self, op: Op, line: u32) -> usize {
        if let Op::Move { dst, src } = op {
            if dst == src {
                return self.ops.len();
            }
        }
        let idx = self.ops.len();
        self.ops.push(op);
        self.lines.push(line);
        idx
    }

    pub fn patch_jump(&mut self, idx: usize, target: u32) {
        match &mut self.ops[idx] {
            Op::Jump { target: t }
            | Op::JumpIfTrue { target: t, .. }
            | Op::JumpIfFalse { target: t, .. }
            | Op::JumpIfDefined { target: t, .. }
            | Op::JumpUnlessNumCmp { target: t, .. }
            | Op::ForIntStep { loop_target: t, .. }
            | Op::ForeachIter { end_target: t, .. }
            | Op::PushTry { catch_target: t, .. } => *t = target,
            _ => panic!("patch_jump on non-jump op at {}", idx),
        }
    }
}


impl Op {
    #[cold]
    #[inline(never)]
    pub fn mnemonic(&self) -> &'static str {
        match self {
            Op::Nop => "Nop",
            Op::LoadConst { .. } => "LoadConst",
            Op::LoadStr { .. } => "LoadStr",
            Op::LoadVStr { .. } => "LoadVStr",
            Op::DebugLine { .. } => "DebugLine",
            Op::LoadUndef { .. } => "LoadUndef",
            Op::Move { .. } => "Move",
            Op::ClearReg { .. } => "ClearReg",
            Op::ClearRegs { .. } => "ClearRegs",
            Op::ClearRegsKeepStr { .. } => "ClearRegsKeepStr",
            Op::DrainDestroys => "DrainDestroys",
            Op::NewCell { .. } => "NewCell",
            Op::LoadCell { .. } => "LoadCell",
            Op::StoreCell { .. } => "StoreCell",
            Op::LoadUpval { .. } => "LoadUpval",
            Op::StoreUpval { .. } => "StoreUpval",
            Op::GetUpvalContainer { .. } => "GetUpvalContainer",
            Op::LoadGlobal { .. } => "LoadGlobal",
            Op::StoreGlobal { .. } => "StoreGlobal",
            Op::GetGlobalContainer { .. } => "GetGlobalContainer",
            Op::SaveLocalGlobal { .. } => "SaveLocalGlobal",
            Op::SaveLocalElem { .. } => "SaveLocalElem",
            Op::LoadArgsArray { .. } => "LoadArgsArray",
            Op::LoadArgElem { .. } => "LoadArgElem",
            Op::ShiftArg { .. } => "ShiftArg",
            Op::LoadPackage { .. } => "LoadPackage",
            Op::LoadCurrentSub { .. } => "LoadCurrentSub",
            Op::LoadDataHandle { .. } => "LoadDataHandle",
            Op::NewArray { .. } => "NewArray",
            Op::NewHash { .. } => "NewHash",
            Op::NewArrayFromList { .. } => "NewArrayFromList",
            Op::NewArrayRefFromList { .. } => "NewArrayRefFromList",
            Op::NewArrayRef1 { .. } => "NewArrayRef1",
            Op::NewHashRefFromList { .. } => "NewHashRefFromList",
            Op::NewHashRef1 { .. } => "NewHashRef1",
            Op::NewHashRef2 { .. } => "NewHashRef2",
            Op::LoopCtlNonLocal { .. } => "LoopCtlNonLocal",
            Op::MakeRef { .. } => "MakeRef",
            Op::MakeScalarRef { .. } => "MakeScalarRef",
            Op::Deref { .. } => "Deref",
            Op::ArrayLen { .. } => "ArrayLen",
            Op::ArrayLastIdx { .. } => "ArrayLastIdx",
            Op::HashToList { .. } => "HashToList",
            Op::ArrayToList { .. } => "ArrayToList",
            Op::AssignListToArray { .. } => "AssignListToArray",
            Op::AssignListToHash { .. } => "AssignListToHash",
            Op::UndefHash { .. } => "UndefHash",
            Op::ListBufGet { .. } => "ListBufGet",
            Op::ListBufTailToArray { .. } => "ListBufTailToArray",
            Op::ListBufTailToHash { .. } => "ListBufTailToHash",
            Op::ClearList => "ClearList",
            Op::PushList { .. } => "PushList",
            Op::PushListFlatten { .. } => "PushListFlatten",
            Op::PopListTo { .. } => "PopListTo",
            Op::PopListRaw { .. } => "PopListRaw",
            Op::ListLen { .. } => "ListLen",
            Op::BuildRangeList { .. } => "BuildRangeList",
            Op::IndexGet { .. } => "IndexGet",
            Op::ArrayGetImm { .. } => "ArrayGetImm",
            Op::IndexSet { .. } => "IndexSet",
            Op::ArraySetImm { .. } => "ArraySetImm",
            Op::HashSetConst { .. } => "HashSetConst",
            Op::HashInc { .. } => "HashInc",
            Op::HashAddVal { .. } => "HashAddVal",
            Op::HashIncConcatConst { .. } => "HashIncConcatConst",
            Op::HashIncConcat2 { .. } => "HashIncConcat2",
            Op::IndexExists { .. } => "IndexExists",
            Op::IndexDelete { .. } => "IndexDelete",
            Op::SliceToList { .. } => "SliceToList",
            Op::Add { .. } => "Add",
            Op::AddNoWarnLhs { .. } => "AddNoWarnLhs",
            Op::Sub { .. } => "Sub",
            Op::Mul { .. } => "Mul",
            Op::Div { .. } => "Div",
            Op::Mod { .. } => "Mod",
            Op::AddInt { .. } => "AddInt",
            Op::SubInt { .. } => "SubInt",
            Op::MulInt { .. } => "MulInt",
            Op::DivInt { .. } => "DivInt",
            Op::ModInt { .. } => "ModInt",
            Op::NegInt { .. } => "NegInt",
            Op::IntCmp { .. } => "IntCmp",
            Op::MakeElemRef { .. } => "MakeElemRef",
            Op::Pow { .. } => "Pow",
            Op::Neg { .. } => "Neg",
            Op::Pos { .. } => "Pos",
            Op::Inc { .. } => "Inc",
            Op::Dec { .. } => "Dec",
            Op::AddImm { .. } => "AddImm",
            Op::ModImm { .. } => "ModImm",
            Op::SplitSpaceToArray { .. } => "SplitSpaceToArray",
            Op::SplitLitToArray { .. } => "SplitLitToArray",
            Op::Concat { .. } => "Concat",
            Op::ConcatConst { .. } => "ConcatConst",
            Op::Repeat { .. } => "Repeat",
            Op::AppendStr { .. } => "AppendStr",
            Op::NumEq { .. } => "NumEq",
            Op::NumNe { .. } => "NumNe",
            Op::NumLt { .. } => "NumLt",
            Op::NumLe { .. } => "NumLe",
            Op::NumGt { .. } => "NumGt",
            Op::NumGe { .. } => "NumGe",
            Op::NumCmp { .. } => "NumCmp",
            Op::StrEq { .. } => "StrEq",
            Op::StrNe { .. } => "StrNe",
            Op::StrLt { .. } => "StrLt",
            Op::StrLe { .. } => "StrLe",
            Op::StrGt { .. } => "StrGt",
            Op::StrGe { .. } => "StrGe",
            Op::StrCmp { .. } => "StrCmp",
            Op::BitAnd { .. } => "BitAnd",
            Op::BitOr { .. } => "BitOr",
            Op::BitXor { .. } => "BitXor",
            Op::BitNot { .. } => "BitNot",
            Op::BitAndNum { .. } => "BitAndNum",
            Op::BitOrNum { .. } => "BitOrNum",
            Op::BitXorNum { .. } => "BitXorNum",
            Op::BitNotNum { .. } => "BitNotNum",
            Op::BitAndInt { .. } => "BitAndInt",
            Op::BitOrInt { .. } => "BitOrInt",
            Op::BitXorInt { .. } => "BitXorInt",
            Op::BitNotInt { .. } => "BitNotInt",
            Op::StrBitAnd { .. } => "StrBitAnd",
            Op::StrBitOr { .. } => "StrBitOr",
            Op::StrBitXor { .. } => "StrBitXor",
            Op::StrBitNot { .. } => "StrBitNot",
            Op::Isa { .. } => "Isa",
            Op::Shl { .. } => "Shl",
            Op::Shr { .. } => "Shr",
            Op::Not { .. } => "Not",
            Op::IsDefined { .. } => "IsDefined",
            Op::SubExists { .. } => "SubExists",
            Op::IsDefinedGlob { .. } => "IsDefinedGlob",
            Op::Xor { .. } => "Xor",
            Op::Jump { .. } => "Jump",
            Op::JumpIfTrue { .. } => "JumpIfTrue",
            Op::JumpIfFalse { .. } => "JumpIfFalse",
            Op::JumpIfDefined { .. } => "JumpIfDefined",
            Op::JumpUnlessNumCmp { .. } => "JumpUnlessNumCmp",
            Op::ForIntStep { .. } => "ForIntStep",
            Op::ForeachIter { .. } => "ForeachIter",
            Op::MakeClosure { .. } => "MakeClosure",
            Op::CallNamed { .. } => "CallNamed",
            Op::CallValue { .. } => "CallValue",
            Op::CallMethod { .. } => "CallMethod",
            Op::CallMethodDyn { .. } => "CallMethodDyn",
            Op::CallBuiltin { .. } => "CallBuiltin",
            Op::SortList { .. } => "SortList",
            Op::Return { .. } => "Return",
            Op::MatchRegex { .. } => "MatchRegex",
            Op::MatchRegexDyn { .. } => "MatchRegexDyn",
            Op::MakeQr { .. } => "MakeQr",
            Op::MakeQrDyn { .. } => "MakeQrDyn",
            Op::SubstRegex { .. } => "SubstRegex",
            Op::SubstRegexDyn { .. } => "SubstRegexDyn",
            Op::SubstRegexEval { .. } => "SubstRegexEval",
            Op::SubstRegexDynEval { .. } => "SubstRegexDynEval",
            Op::Translit { .. } => "Translit",
            Op::LoadCapture { .. } => "LoadCapture",
            Op::Readline { .. } => "Readline",
            Op::Glob { .. } => "Glob",
            Op::Qx { .. } => "Qx",
            Op::FileTest { .. } => "FileTest",
            Op::PushTry { .. } => "PushTry",
            Op::PopTry => "PopTry",
            Op::EvalString { .. } => "EvalString",
            Op::SmartMatch { .. } => "SmartMatch",
            Op::DoFile { .. } => "DoFile",
            Op::RequireModule { .. } => "RequireModule",
            Op::UseModule { .. } => "UseModule",
            Op::ApplyCaseModes { .. } => "ApplyCaseModes",
            Op::PushCaseMode { .. } => "PushCaseMode",
            Op::PushCaseText { .. } => "PushCaseText",
            Op::ClearCaseBuf => "ClearCaseBuf",
            Op::JoinArrayWithListSep { .. } => "JoinArrayWithListSep",
            Op::ArrayPush { .. } => "ArrayPush",
            Op::ArrayExtendList { .. } => "ArrayExtendList",
            Op::SetPackage { .. } => "SetPackage",
            Op::BlessConst { .. } => "BlessConst",
            Op::ConcatBytes { .. } => "ConcatBytes",
            Op::StrEqBytes { .. } => "StrEqBytes",
            Op::PushLvalueElem { .. } => "PushLvalueElem",
            Op::MakeLvalueSubstr { .. } => "MakeLvalueSubstr",
            Op::MakeLvalueVec { .. } => "MakeLvalueVec",
            Op::MakeConstRef { .. } => "MakeConstRef",
            Op::MakeConstClosure { .. } => "MakeConstClosure",
            Op::MatchAltMarker { .. } => "MatchAltMarker",
            Op::PushLocalMark => "PushLocalMark",
            Op::PopLocalMark => "PopLocalMark",
            Op::KvSliceToList { .. } => "KvSliceToList",
            Op::SliceAssign { .. } => "SliceAssign",
            Op::SliceDelete { .. } => "SliceDelete",
            Op::SetNextCallLvalue => "SetNextCallLvalue",
            Op::LoadLvalueCtx { .. } => "LoadLvalueCtx",
            Op::PushElemRefs { .. } => "PushElemRefs",
            Op::RepeatList { .. } => "RepeatList",
            Op::GotoSub { .. } => "GotoSub",
            Op::SetPos { .. } => "SetPos",
            Op::GetPos { .. } => "GetPos",
            Op::HashGetConst { .. } => "HashGetConst",
            Op::ConcatRange { .. } => "ConcatRange",
            Op::AppendConcatRange { .. } => "AppendConcatRange",
            Op::SetWarnings { .. } => "SetWarnings",
        }
    }
}

#[cold]
#[inline(never)]
pub fn disassemble(sub: &CompiledSub, interner: &Interner) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== sub {}::{} (id={}, regs={}, upvals={}) ===\n",
        interner.resolve(sub.package),
        interner.resolve(sub.name),
        sub.id,
        sub.num_regs,
        sub.upvalues.len()
    ));
    for (i, op) in sub.ops.iter().enumerate() {
        let line = sub.lines.get(i).copied().unwrap_or(0);
        out.push_str(&format!("{:04}  L{:<4}  {}\n", i, line, op.mnemonic()));
    }
    out
}

/// Helper for `detect_leaf_method`: check if `ops` computes `dst_val = $_[0]->{small_const_key}`
/// matching the same target/key registers used by `IndexSet`.
#[inline(never)]
fn find_arg0_hash_get_const_key(
    ops: &[Op],
    const_strs: &[String],
    st_target: Reg,
    sk_key_idx: u32,
    val_reg: Reg,
) -> Option<(Value, bool)> {
    let sk_str = const_strs.get(sk_key_idx as usize)?.as_str();
    let (get_idx, get_op) = ops.iter().enumerate().rev().find(|(_, op)| {
        matches!(op, Op::IndexGet { dst, is_hash: true, .. } if *dst == val_reg)
    })?;
    let Op::IndexGet { target: gt, key: gk, .. } = *get_op else { return None; };
    let mut ok_arg0_get = false;
    let mut ok_arg0_set = st_target == gt;
    let mut ok_key_get = false;
    for &op in &ops[..get_idx] {
        match op {
            Op::LoadArgElem { dst, idx: 0 } if dst == gt => ok_arg0_get = true,
            Op::LoadArgElem { dst, idx: 0 } if dst == st_target => ok_arg0_set = true,
            Op::LoadStr { dst, idx } if dst == gk => {
                ok_key_get = const_strs.get(idx as usize).map(|s| s.as_str()) == Some(sk_str);
            }
            _ => {}
        }
    }
    for &op in &ops[get_idx + 1..] {
        if let Op::LoadArgElem { dst, idx: 0 } = op {
            if dst == st_target {
                ok_arg0_set = true;
            }
        }
    }
    if ok_arg0_get && ok_arg0_set && ok_key_get {
        Value::from_small_str(sk_str).map(|kv| (kv, true))
    } else {
        None
    }
}

#[inline(never)]
fn find_arg0_hash_get(
    ops: &[Op],
    const_strs: &[String],
    st_target: Reg,
    sk_key: Reg,
    val_reg: Reg,
) -> Option<(Value, bool)> {
    // Expect pattern ending with IndexGet(val_reg, r0, r_k, is_hash: true)
    // preceded by LoadArgElem(r0, 0) + LoadStr(r_k, kidx) (possibly twice: once for IndexGet, once for IndexSet).
    let (get_idx, get_op) = ops.iter().enumerate().rev().find(|(_, op)| {
        matches!(op, Op::IndexGet { dst, is_hash: true, .. } if *dst == val_reg)
    })?;
    let Op::IndexGet { target: gt, key: gk, .. } = *get_op else { return None; };
    let mut k_str: Option<&str> = None;
    let mut ok_arg0_get = false;
    let mut ok_arg0_set = st_target == gt;
    let mut ok_key_set = sk_key == gk;
    for &op in &ops[..get_idx] {
        match op {
            Op::LoadArgElem { dst, idx: 0 } if dst == gt => ok_arg0_get = true,
            Op::LoadArgElem { dst, idx: 0 } if dst == st_target => ok_arg0_set = true,
            Op::LoadStr { dst, idx } if dst == gk => {
                if let Some(s) = const_strs.get(idx as usize) {
                    k_str = Some(s.as_str());
                }
            }
            Op::LoadStr { dst, idx } if dst == sk_key => {
                if let Some(s) = const_strs.get(idx as usize) {
                    if k_str.is_none() || k_str == Some(s.as_str()) {
                        k_str = Some(s.as_str());
                        ok_key_set = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !(ok_arg0_get && ok_arg0_set && ok_key_set) {
        return None;
    }
    let kv = Value::from_small_str(k_str?)?;
    Some((kv, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_sub_snapshot_is_send_and_preserves_metadata() {
        fn assert_send<T: Send>() {}
        assert_send::<CompiledSubSnapshot>();

        let mut sub = CompiledSub::new(7, SymId::MAIN, SymId::MAIN, SymId::MAIN);
        sub.is_method = true;
        sub.is_const_sub = true;
        sub.regex_specs.push(("^foo$".to_owned(), "i".to_owned()));
        sub.regexes.push(None);
        sub.proto = Some("$@".to_owned());

        let snap = sub.snapshot_cold();
        let restored = CompiledSub::from_snapshot_cold(snap);
        assert_eq!(restored.id, 7);
        assert!(restored.is_method);
        assert!(restored.is_const_sub);
        assert_eq!(restored.regex_specs.len(), 1);
        assert_eq!(restored.regexes.len(), 1);
        assert!(restored.regexes[0].is_none());
        assert!(restored.re_code_subs.is_none());
        assert_eq!(restored.proto.as_deref(), Some("$@"));
    }

    #[test]
    fn re_code_subs_lazy_and_snapshot_roundtrip() {
        let mut sub = CompiledSub::new(3, SymId::MAIN, SymId::MAIN, SymId::EMPTY);
        assert!(sub.re_code_subs.is_none());
        let r0 = sub.add_regex_spec("a".to_owned(), String::new());
        let r1 = sub.add_regex_spec("b\x01REEVAL:0\x01".to_owned(), "g".to_owned());
        let d0 = ReCodeSubDesc { func_id: 7, is_postponed: false, is_cond: false, raw_code: "1".to_owned() };
        let d1 = ReCodeSubDesc { func_id: 8, is_postponed: true, is_cond: false, raw_code: "2".to_owned() };
        sub.set_re_code_subs(r1, vec![d0.clone(), d1.clone()]);
        let fidx = sub.add_dyn_re_code_spec("im".to_owned(), vec![d1.clone()]);
        assert_eq!(sub.const_strs[fidx as usize], "\x01RECODE:2:im");
        let snap = sub.snapshot_cold();
        let restored = CompiledSub::from_snapshot_cold(snap);
        let tbl = restored.re_code_subs.expect("re_code_subs preserved");
        assert_eq!(tbl.len(), 3);
        assert!(tbl[r0 as usize].is_empty());
        assert_eq!(tbl[r1 as usize], vec![d0, d1.clone()]);
        assert_eq!(tbl[2], vec![d1]);
    }

    #[test]
    fn op_size_stays_compact() {
        assert!(
            std::mem::size_of::<Op>() <= 16,
            "Op bloated to {} bytes",
            std::mem::size_of::<Op>()
        );
    }

    #[test]
    fn re_code_name_helpers_and_snapshot_roundtrip() {
        let mut interner = Interner::new();
        let plain = CompiledSub::new(0, SymId::EMPTY, SymId::MAIN, SymId::EMPTY);
        assert!(!plain.is_re_code(&interner));
        assert!(!plain.is_re_code_inline(&interner));
        assert!(!plain.is_re_code_qr(&interner));

        let inline_sym = interner.intern(RE_CODE_SUB_NAME);
        let inline_sub = CompiledSub::new(1, inline_sym, SymId::MAIN, SymId::EMPTY);
        let inline_snap = inline_sub.snapshot_cold();
        assert!(inline_snap.is_re_code(&interner));
        assert!(inline_snap.is_re_code_inline(&interner));
        assert!(!inline_snap.is_re_code_qr(&interner));
        let inline_restored = CompiledSub::from_snapshot_cold(inline_snap);
        assert!(inline_restored.is_re_code(&interner));
        assert!(inline_restored.is_re_code_inline(&interner));

        let qr_sym = interner.intern(RE_CODE_QR_SUB_NAME);
        let qr_sub = CompiledSub::new(2, qr_sym, SymId::MAIN, SymId::EMPTY);
        let qr_snap = qr_sub.snapshot_cold();
        assert!(qr_snap.is_re_code(&interner));
        assert!(!qr_snap.is_re_code_inline(&interner));
        assert!(qr_snap.is_re_code_qr(&interner));
        let qr_restored = CompiledSub::from_snapshot_cold(qr_snap);
        assert!(qr_restored.is_re_code(&interner));
        assert!(qr_restored.is_re_code_qr(&interner));
    }

    #[test]
    fn builtin_id_roundtrip() {
        assert_eq!(BuiltinId::from_u16(0), Some(BuiltinId::Print));
        assert_eq!(
            BuiltinId::from_u16(BuiltinId::Utime as u16),
            Some(BuiltinId::Utime)
        );
        for raw in 0..=(BuiltinId::Utime as u16) {
            let id = BuiltinId::from_u16(raw).expect("valid builtin discriminant");
            assert_eq!(id as u16, raw);
        }
        assert_eq!(BuiltinId::from_u16(BuiltinId::Utime as u16 + 1), None);
        assert_eq!(BuiltinId::from_u16(u16::MAX), None);
        assert_eq!(BuiltinId::from_name("flock"), Some(BuiltinId::Flock));
        assert_eq!(BuiltinId::from_name("fork"), Some(BuiltinId::Fork));
        assert_eq!(BuiltinId::from_name("prototype"), Some(BuiltinId::Prototype));
        assert_eq!(BuiltinId::from_name("socketpair"), Some(BuiltinId::Socketpair));
    }
}
