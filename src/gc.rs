use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::process::{Child, ChildStdin, ChildStdout};
use std::rc::Rc;
use crate::platform::PortableAtomicU64;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[cfg(not(target_arch = "wasm32"))]
use std::net::{TcpListener, TcpStream};
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::os::unix::io::AsRawFd;
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::intern::SymId;
use crate::regex_engine::{CompiledRegex, RegexFlags};
use crate::value::Value;

/// Stable index into `Heap::slots`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GcId(pub u32);

/// Bacon-Rajan cycle collector colors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GcColor {
    Black,
    Gray,
    White,
    Purple,
}

#[derive(Copy, Clone, Debug)]
pub struct ObjHeader {
    pub rc: u32,
    pub gen: u32,
    blessed_raw: u32,
    pub color: GcColor,
    pub buffered: bool,
    pub destroying: bool,
    /// Cached encoding state for `HeapObj::Str` in low 3 bits (`ASCII_STATE_MASK = 0x07`):
    /// `0` = unknown, `1` = pure ASCII, `2` = UTF-8 wide (has char > 0xFF),
    /// `3` = Latin-1 high (0x80..=0xFF only), `4` = Latin-1 high cached in TLS syswrite table.
    /// High 5 bits pack semantic Perl SV flags with ZERO memory overhead:
    /// - Bit 3 (`0x08`): `FLAG_FORMAT` (format reference target -> `reftype_str() == "FORMAT"`)
    /// - Bit 4 (`0x10`): `FLAG_LVALUE` (lvalue scalar target e.g. `\pos` -> `reftype_str() == "LVALUE"`)
    /// - Bit 5 (`0x20`): `FLAG_VSTRING` (magic v-string -> `reftype_str() == "VSTRING"`)
    /// - Bit 6 (`0x40`): `FLAG_UTF8` (explicit `SvUTF8` flag)
    /// - Bit 7 (`0x80`): `FLAG_TAINTED` (tainted SV under `-T`/`-t`)
    /// Fits in the 1-byte trailing struct padding (zero memory overhead).
    pub ascii_state: u8,
}

const _: () = assert!(std::mem::size_of::<ObjHeader>() == 16);
const _: () = assert!(std::mem::size_of::<HeapObj>() <= 32);
const _: () = assert!(std::mem::size_of::<Slot>() <= 48);
const _: () = assert!(std::mem::size_of::<Option<Slot>>() <= 48);

/// 8-byte-aligned 128-bit signed integer so `HeapObj::BigInt` stays 16 bytes
/// (preventing `i128`'s 16-byte alignment from padding `HeapObj` to 48 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PackedI128([u64; 2]);

impl PackedI128 {
    #[inline(always)]
    pub const fn new(v: i128) -> Self {
        let u = v as u128;
        Self([u as u64, (u >> 64) as u64])
    }

    #[inline(always)]
    pub const fn get(self) -> i128 {
        ((self.0[0] as u128) | ((self.0[1] as u128) << 64)) as i128
    }
}

impl From<i128> for PackedI128 {
    #[inline(always)]
    fn from(v: i128) -> Self {
        Self::new(v)
    }
}

/// 16-byte owned slice buffer of `GcId`s (`ptr` + `u32` len + `u32` cap) so
/// `HeapObj::Closure` fits cleanly inside a 32-byte `HeapObj`.
#[derive(Debug)]
pub struct CompactGcIds {
    ptr: std::ptr::NonNull<GcId>,
    len: u32,
    cap: u32,
}

impl CompactGcIds {
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::NonNull::dangling(),
            len: 0,
            cap: 0,
        }
    }

    #[inline]
    pub fn from_vec(v: Vec<GcId>) -> Self {
        assert!(
            v.len() <= u32::MAX as usize && v.capacity() <= u32::MAX as usize,
            "CompactGcIds length/capacity exceeds u32::MAX"
        );
        let mut md = std::mem::ManuallyDrop::new(v);
        let ptr = unsafe { std::ptr::NonNull::new_unchecked(md.as_mut_ptr()) };
        Self {
            ptr,
            len: md.len() as u32,
            cap: md.capacity() as u32,
        }
    }

    #[inline]
    pub fn into_vec(self) -> Vec<GcId> {
        let md = std::mem::ManuallyDrop::new(self);
        if md.cap == 0 {
            Vec::new()
        } else {
            unsafe { Vec::from_raw_parts(md.ptr.as_ptr(), md.len as usize, md.cap as usize) }
        }
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[GcId] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
        }
    }

    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [GcId] {
        if self.len == 0 {
            &mut []
        } else {
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len as usize) }
        }
    }

    #[inline]
    pub fn to_vec(&self) -> Vec<GcId> {
        self.as_slice().to_vec()
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.cap as usize
    }
}

impl Default for CompactGcIds {
    #[inline(always)]
    fn default() -> Self {
        Self::empty()
    }
}

impl Clone for CompactGcIds {
    #[inline]
    fn clone(&self) -> Self {
        if self.len == 0 {
            Self::empty()
        } else {
            Self::from_vec(self.to_vec())
        }
    }
}

impl Drop for CompactGcIds {
    #[inline]
    fn drop(&mut self) {
        if self.cap > 0 {
            unsafe {
                drop(Vec::from_raw_parts(
                    self.ptr.as_ptr(),
                    self.len as usize,
                    self.cap as usize,
                ));
            }
        }
    }
}

impl std::ops::Deref for CompactGcIds {
    type Target = [GcId];
    #[inline(always)]
    fn deref(&self) -> &[GcId] {
        self.as_slice()
    }
}

impl std::ops::DerefMut for CompactGcIds {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [GcId] {
        self.as_mut_slice()
    }
}

impl From<Vec<GcId>> for CompactGcIds {
    #[inline]
    fn from(v: Vec<GcId>) -> Self {
        Self::from_vec(v)
    }
}

impl<'a> IntoIterator for &'a CompactGcIds {
    type Item = &'a GcId;
    type IntoIter = std::slice::Iter<'a, GcId>;
    #[inline(always)]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

pub const LVALUE_LEN_NONE: i64 = i64::MIN;

#[inline(always)]
pub const fn encode_lvalue_len(len: Option<i64>) -> i64 {
    match len {
        Some(l) if l != LVALUE_LEN_NONE => l,
        Some(_) => i64::MIN + 1,
        None => LVALUE_LEN_NONE,
    }
}

#[inline(always)]
pub const fn decode_lvalue_len(raw: i64) -> Option<i64> {
    if raw == LVALUE_LEN_NONE {
        None
    } else {
        Some(raw)
    }
}

impl ObjHeader {
    pub const ASCII_STATE_MASK: u8 = 0x07;
    pub const FLAG_FORMAT: u8 = 0x08;
    pub const FLAG_LVALUE: u8 = 0x10;
    pub const FLAG_VSTRING: u8 = 0x20;
    pub const FLAG_UTF8: u8 = 0x40;
    pub const FLAG_TAINTED: u8 = 0x80;

    #[inline]
    pub const fn new(rc: u32, gen: u32) -> Self {
        Self {
            rc,
            gen,
            blessed_raw: u32::MAX,
            color: GcColor::Black,
            buffered: false,
            destroying: false,
            ascii_state: 0,
        }
    }

    #[inline]
    pub const fn ascii_state(&self) -> u8 {
        self.ascii_state & Self::ASCII_STATE_MASK
    }

    #[inline]
    pub fn set_ascii_state(&mut self, st: u8) {
        self.ascii_state = (self.ascii_state & !Self::ASCII_STATE_MASK) | (st & Self::ASCII_STATE_MASK);
    }

    #[inline]
    pub fn clear_ascii_state(&mut self) {
        self.ascii_state &= !Self::ASCII_STATE_MASK;
    }

    #[inline(never)]
    pub const fn is_format(&self) -> bool {
        (self.ascii_state & Self::FLAG_FORMAT) != 0
    }

    #[inline]
    pub fn set_format(&mut self, v: bool) {
        if v {
            self.ascii_state |= Self::FLAG_FORMAT;
        } else {
            self.ascii_state &= !Self::FLAG_FORMAT;
        }
    }

    #[inline(never)]
    pub const fn is_lvalue(&self) -> bool {
        (self.ascii_state & Self::FLAG_LVALUE) != 0
    }

    #[inline]
    pub fn set_lvalue(&mut self, v: bool) {
        if v {
            self.ascii_state |= Self::FLAG_LVALUE;
        } else {
            self.ascii_state &= !Self::FLAG_LVALUE;
        }
    }

    #[inline]
    pub const fn is_vstring(&self) -> bool {
        (self.ascii_state & Self::FLAG_VSTRING) != 0
    }

    #[inline(never)]
    pub fn set_vstring(&mut self, v: bool) {
        if v {
            self.ascii_state |= Self::FLAG_VSTRING;
        } else {
            self.ascii_state &= !Self::FLAG_VSTRING;
        }
    }

    #[inline]
    pub const fn is_utf8(&self) -> bool {
        (self.ascii_state & Self::FLAG_UTF8) != 0
    }

    #[inline]
    pub fn set_utf8(&mut self, v: bool) {
        if v {
            self.ascii_state |= Self::FLAG_UTF8;
        } else {
            self.ascii_state &= !Self::FLAG_UTF8;
        }
    }

    #[inline]
    pub const fn is_tainted(&self) -> bool {
        (self.ascii_state & Self::FLAG_TAINTED) != 0
    }

    #[inline]
    pub fn set_tainted(&mut self, v: bool) {
        if v {
            self.ascii_state |= Self::FLAG_TAINTED;
        } else {
            self.ascii_state &= !Self::FLAG_TAINTED;
        }
    }

    #[inline]
    pub const fn blessed(&self) -> Option<SymId> {
        if self.blessed_raw == u32::MAX {
            None
        } else {
            Some(SymId(self.blessed_raw))
        }
    }

    #[inline]
    pub fn set_blessed(&mut self, pkg: Option<SymId>) {
        self.blessed_raw = match pkg {
            Some(sym) => sym.0,
            None => u32::MAX,
        };
    }

    #[inline]
    pub const fn is_blessed(&self) -> bool {
        self.blessed_raw != u32::MAX
    }
}

#[derive(Debug, Default)]
pub struct GlobObj {
    pub package: SymId,
    pub name: SymId,
    pub scalar: Option<GcId>,
    pub array: Option<GcId>,
    pub hash: Option<GcId>,
    pub code: Option<Value>,
    pub io: Option<GcId>,
    pub format: Option<GcId>,
}

pub enum IoInner {
    Stdin,
    Stdout,
    Stderr,
    File(File),
    ReadBuf(BufReader<File>),
    PipeWrite(ChildStdin, Option<Child>),
    PipeRead(ChildStdout, Option<Child>),
    InMemoryRead(Cursor<Vec<u8>>),
    InMemoryWrite(Vec<u8>, Option<GcId>), // optional target scalar cell to sync on write/close
    InMemoryRw(Cursor<Vec<u8>>, Option<GcId>), // read-write in-memory scalar ref (`+<`/`+>`/`+>>`)
    DirRead(Vec<String>, usize),
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    RawFd {
        fd: i32,
        readable: bool,
        writable: bool,
        owned: bool,
    },
    #[cfg(not(target_arch = "wasm32"))]
    TcpListener(TcpListener),
    #[cfg(not(target_arch = "wasm32"))]
    TcpStream(TcpStream),
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    UnixListener(UnixListener),
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    UnixStream(UnixStream),
    Closed,
}

/// Host I/O and descriptor bridge so `IoObj` delegates stdio, raw FD I/O, dup, and signal checks cleanly.
pub trait IoHostOps {
    fn read_stdin(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn read_fd(&self, fd: i32, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write_stdout(&self, data: &[u8], flush: bool) -> std::io::Result<usize>;
    fn write_stderr(&self, data: &[u8], flush: bool) -> std::io::Result<usize>;
    fn write_fd(&self, fd: i32, data: &[u8]) -> std::io::Result<usize>;
    fn syswrite_stdout(&self, data: &[u8]) -> std::io::Result<usize>;
    fn syswrite_stderr(&self, data: &[u8]) -> std::io::Result<usize>;
    fn flush_stdout(&self) -> std::io::Result<()>;
    fn flush_stderr(&self) -> std::io::Result<()>;
    fn dup_fd(&self, fd: i32) -> std::io::Result<i32>;
    fn dup2_fd(&self, src_fd: i32, dst_fd: i32) -> std::io::Result<()>;
    fn pending_signals(&self) -> bool;
}

/// Capability-enforcing `IoHostOps` adapter backed strictly by a `SysOps` policy.
pub struct SysOpsIoHost<'a>(pub &'a dyn perlrs_sys::sysops::SysOps);

impl<'a> SysOpsIoHost<'a> {
    fn write_all_via_sysops(
        sysops: &dyn perlrs_sys::sysops::SysOps,
        fd: i32,
        data: &[u8],
    ) -> std::io::Result<usize> {
        let mut off = 0usize;
        while off < data.len() {
            match sysops.write_fd(fd, &data[off..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => off += n,
                Err(e) => {
                    let err = std::io::Error::from_raw_os_error(e.errno());
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(data.len())
    }
}

impl<'a> IoHostOps for SysOpsIoHost<'a> {
    #[inline]
    fn read_stdin(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0
            .read_fd(0, buf)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn read_fd(&self, fd: i32, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0
            .read_fd(fd, buf)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn write_stdout(&self, data: &[u8], flush: bool) -> std::io::Result<usize> {
        let written = Self::write_all_via_sysops(self.0, 1, data)?;
        if flush {
            let _ = self.flush_stdout();
        }
        Ok(written)
    }

    #[inline]
    fn write_stderr(&self, data: &[u8], flush: bool) -> std::io::Result<usize> {
        let written = Self::write_all_via_sysops(self.0, 2, data)?;
        if flush {
            let _ = self.flush_stderr();
        }
        Ok(written)
    }

    #[inline]
    fn write_fd(&self, fd: i32, data: &[u8]) -> std::io::Result<usize> {
        self.0
            .write_fd(fd, data)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn syswrite_stdout(&self, data: &[u8]) -> std::io::Result<usize> {
        self.0
            .write_fd(1, data)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn syswrite_stderr(&self, data: &[u8]) -> std::io::Result<usize> {
        self.0
            .write_fd(2, data)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn flush_stdout(&self) -> std::io::Result<()> {
        Ok(())
    }

    #[inline]
    fn flush_stderr(&self) -> std::io::Result<()> {
        Ok(())
    }

    #[inline]
    fn dup_fd(&self, fd: i32) -> std::io::Result<i32> {
        self.0
            .dup(fd)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn dup2_fd(&self, src_fd: i32, dst_fd: i32) -> std::io::Result<()> {
        self.0
            .dup2(src_fd, dst_fd)
            .map_err(|e| std::io::Error::from_raw_os_error(e.errno()))
    }

    #[inline]
    fn pending_signals(&self) -> bool {
        self.0.has_pending_signals()
    }
}

pub struct IoObj {
    pub inner: IoInner,
    pub lineno: u64,
    pub eof: bool,
    pub autoflush: bool,
    pub binmode: bool,
    pub utf8_layer: bool,
    pub crlf_layer: bool,
    pub layers: Vec<(String, Option<String>, u32)>,
    pub name: String,
    pub mode: String,
    pub pushback: String,
    pub raw_buf: Vec<u8>,
    pub raw_pos: usize,
    pub raw_is_ascii: bool,
    pub is_eof_reached: bool,
    pub had_read: bool,
    pub in_memory_dirty: bool,
    read_chunk_cap: usize,
    pub last_bad_utf8_byte: Option<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    pub pending_perms: Option<std::fs::Permissions>,
    /// Injected capability boundary for all stdio, RawFd, dup, and dup2 operations.
    /// Defaults to fail-closed `DenyAllSysOps` when unset; `Heap::alloc_io` / `Heap::set_sysops`
    /// bind every VM handle to `vm.sysops`.
    pub sysops: Option<std::sync::Arc<dyn perlrs_sys::sysops::SysOps>>,
}

impl Drop for IoObj {
    fn drop(&mut self) {
        let _ = self.close_io();
    }
}

#[inline]
fn bytes_to_string_lossy_exact(bytes: Vec<u8>, max_alloc: Option<usize>) -> Option<String> {
    match String::from_utf8(bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            let raw = e.into_bytes();
            let mut exact = 0usize;
            for chunk in raw.utf8_chunks() {
                exact = exact.saturating_add(chunk.valid().len());
                if !chunk.invalid().is_empty() {
                    exact = exact.saturating_add(3);
                }
            }
            if let Some(limit) = max_alloc {
                if raw.capacity().saturating_add(exact) > limit {
                    return None;
                }
            }
            let mut out = String::new();
            out.try_reserve_exact(exact).ok()?;
            for chunk in raw.utf8_chunks() {
                out.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    out.push('\u{FFFD}');
                }
            }
            Some(out)
        }
    }
}

#[inline]
fn trim_perlio_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// Split a PerlIO layer specification on `:` characters outside parentheses,
/// preserving nested package names like `:via(Foo::Bar)` intact.
pub fn split_perlio_layers(spec: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut depth: usize = 0;
    let mut start: usize = 0;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        let seg = trim_perlio_ascii_ws(&spec[start..=i]);
                        if !seg.is_empty() {
                            out.push(seg);
                        }
                        start = i + 1;
                    }
                }
            }
            b':' if depth == 0 => {
                let seg = trim_perlio_ascii_ws(&spec[start..i]);
                if !seg.is_empty() {
                    out.push(seg);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = trim_perlio_ascii_ws(&spec[start..]);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Returns the canonical Perl 5.34 `Encode::Encoding->name` if `lc` (already lowercased and
/// stripped of ASCII whitespace) matches one of the 125 canonical encoding names registered in
/// Perl 5.34 `Encode` (`%Encode::Encoding`, `%Encode::ExtModule`, and `Encode->encodings(":all")`).
fn canonical_perlio_encoding(lc: &str) -> Option<&'static str> {
    Some(match lc {
        "7bit-jis" => "7bit-jis",
        "adobestandardencoding" => "AdobeStandardEncoding",
        "adobesymbol" => "AdobeSymbol",
        "adobezdingbat" => "AdobeZdingbat",
        "ascii" => "ascii",
        "ascii-ctrl" => "ascii-ctrl",
        "big5-eten" => "big5-eten",
        "big5-hkscs" => "big5-hkscs",
        "cp1006" => "cp1006",
        "cp1026" => "cp1026",
        "cp1047" => "cp1047",
        "cp1250" => "cp1250",
        "cp1251" => "cp1251",
        "cp1252" => "cp1252",
        "cp1253" => "cp1253",
        "cp1254" => "cp1254",
        "cp1255" => "cp1255",
        "cp1256" => "cp1256",
        "cp1257" => "cp1257",
        "cp1258" => "cp1258",
        "cp37" => "cp37",
        "cp424" => "cp424",
        "cp437" => "cp437",
        "cp500" => "cp500",
        "cp737" => "cp737",
        "cp775" => "cp775",
        "cp850" => "cp850",
        "cp852" => "cp852",
        "cp855" => "cp855",
        "cp856" => "cp856",
        "cp857" => "cp857",
        "cp858" => "cp858",
        "cp860" => "cp860",
        "cp861" => "cp861",
        "cp862" => "cp862",
        "cp863" => "cp863",
        "cp864" => "cp864",
        "cp865" => "cp865",
        "cp866" => "cp866",
        "cp869" => "cp869",
        "cp874" => "cp874",
        "cp875" => "cp875",
        "cp932" => "cp932",
        "cp936" => "cp936",
        "cp949" => "cp949",
        "cp950" => "cp950",
        "dingbats" => "dingbats",
        "euc-cn" => "euc-cn",
        "euc-jp" => "euc-jp",
        "euc-kr" => "euc-kr",
        "gb12345-raw" => "gb12345-raw",
        "gb2312-raw" => "gb2312-raw",
        "gsm0338" => "gsm0338",
        "hp-roman8" => "hp-roman8",
        "hz" => "hz",
        "iso-2022-jp" => "iso-2022-jp",
        "iso-2022-jp-1" => "iso-2022-jp-1",
        "iso-2022-kr" => "iso-2022-kr",
        "iso-8859-1" => "iso-8859-1",
        "iso-8859-2" => "iso-8859-2",
        "iso-8859-3" => "iso-8859-3",
        "iso-8859-4" => "iso-8859-4",
        "iso-8859-5" => "iso-8859-5",
        "iso-8859-6" => "iso-8859-6",
        "iso-8859-7" => "iso-8859-7",
        "iso-8859-8" => "iso-8859-8",
        "iso-8859-9" => "iso-8859-9",
        "iso-8859-10" => "iso-8859-10",
        "iso-8859-11" => "iso-8859-11",
        "iso-8859-13" => "iso-8859-13",
        "iso-8859-14" => "iso-8859-14",
        "iso-8859-15" => "iso-8859-15",
        "iso-8859-16" => "iso-8859-16",
        "iso-ir-165" => "iso-ir-165",
        "jis0201-raw" => "jis0201-raw",
        "jis0208-raw" => "jis0208-raw",
        "jis0212-raw" => "jis0212-raw",
        "johab" => "johab",
        "koi8-f" => "koi8-f",
        "koi8-r" => "koi8-r",
        "koi8-u" => "koi8-u",
        "ksc5601-raw" => "ksc5601-raw",
        "macarabic" => "MacArabic",
        "maccentraleurroman" => "MacCentralEurRoman",
        "macchinesesimp" => "MacChineseSimp",
        "macchinesetrad" => "MacChineseTrad",
        "maccroatian" => "MacCroatian",
        "maccyrillic" => "MacCyrillic",
        "macdingbats" => "MacDingbats",
        "macfarsi" => "MacFarsi",
        "macgreek" => "MacGreek",
        "machebrew" => "MacHebrew",
        "macicelandic" => "MacIcelandic",
        "macjapanese" => "MacJapanese",
        "mackorean" => "MacKorean",
        "macroman" => "MacRoman",
        "macromanian" => "MacRomanian",
        "macrumanian" => "MacRumanian",
        "macsami" => "MacSami",
        "macsymbol" => "MacSymbol",
        "macthai" => "MacThai",
        "macturkish" => "MacTurkish",
        "macukrainian" => "MacUkrainian",
        "mime-b" => "MIME-B",
        "mime-header" => "MIME-Header",
        "mime-header-iso_2022_jp" => "MIME-Header-ISO_2022_JP",
        "mime-q" => "MIME-Q",
        "nextstep" => "nextstep",
        "null" => "null",
        "posix-bc" => "posix-bc",
        "shiftjis" => "shiftjis",
        "symbol" => "symbol",
        "ucs-2be" => "UCS-2BE",
        "ucs-2le" => "UCS-2LE",
        "unicode" => "Internal",
        "utf-16" => "UTF-16",
        "utf-16be" => "UTF-16BE",
        "utf-16le" => "UTF-16LE",
        "utf-32" => "UTF-32",
        "utf-32be" => "UTF-32BE",
        "utf-32le" => "UTF-32LE",
        "utf-7" => "UTF-7",
        "utf-8-strict" => "utf-8-strict",
        "utf8" => "utf8",
        "viscii" => "viscii",
        _ => return None,
    })
}

#[inline]
fn enc_is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn enc_word_starts_at(bytes: &[u8], idx: usize) -> bool {
    idx < bytes.len()
        && enc_is_word_byte(bytes[idx])
        && (idx == 0 || !enc_is_word_byte(bytes[idx - 1]))
}

fn enc_ends_with_word_lit(s: &str, lit: &str) -> bool {
    if let Some(prefix) = s.strip_suffix(lit) {
        prefix.is_empty() || !enc_is_word_byte(prefix.as_bytes()[prefix.len() - 1])
    } else {
        false
    }
}

fn enc_strip_word_suffix_opt_sep<'a>(s: &'a str, head: &str, tail: &str) -> bool {
    for sep in ["", "-", "_"] {
        let mut pat = String::with_capacity(head.len() + sep.len() + tail.len());
        pat.push_str(head);
        pat.push_str(sep);
        pat.push_str(tail);
        if enc_ends_with_word_lit(s, &pat) {
            return true;
        }
    }
    false
}

/// Mirrors Perl 5.34 `Encode::Alias::init_aliases` + `find_alias` with bounded recursion,
/// returning the canonical `Encode::Encoding->name`.
fn resolve_perlio_encoding_alias(lc: &str, depth: u8) -> Option<&'static str> {
    if lc.is_empty() || depth > 4 {
        return None;
    }
    if let Some(canon) = canonical_perlio_encoding(lc) {
        return Some(canon);
    }
    let bytes = lc.as_bytes();

    // UTF/UCS exact aliases
    if let Some(canon) = match lc {
        "utf7" | "utf-7" | "unicode-1-1-utf7" | "unicode-1-1-utf-7" => Some("UTF-7"),
        "ucs2le" | "ucs-2le" | "ucs2-le" | "ucs-2-le" => Some("UCS-2LE"),
        "ucs2" | "ucs-2" | "ucs2-" | "ucs-2-" | "ucs2be" | "ucs-2be" | "ucs2-be" | "ucs-2-be"
        | "iso-10646-1" => Some("UCS-2BE"),
        "ucs4" | "ucs-4" | "ucs4-" | "ucs-4-" | "utf32" | "utf-32" => Some("UTF-32"),
        "ucs4be" | "ucs-4be" | "ucs4-be" | "ucs-4-be" | "utf32be" | "utf-32be" | "utf32-be"
        | "utf-32-be" => Some("UTF-32BE"),
        "ucs4le" | "ucs-4le" | "ucs4-le" | "ucs-4-le" | "utf32le" | "utf-32le" | "utf32-le"
        | "utf-32-le" => Some("UTF-32LE"),
        "utf16" | "utf-16" => Some("UTF-16"),
        "utf16be" | "utf-16be" | "utf16-be" | "utf-16-be" => Some("UTF-16BE"),
        "utf16le" | "utf-16le" | "utf16-le" | "utf-16-le" => Some("UTF-16LE"),
        "usascii" | "us-ascii" | "c" => Some("ascii"),
        "cyrillic" => Some("iso-8859-5"),
        "arabic" => Some("iso-8859-6"),
        "greek" => Some("iso-8859-7"),
        "hebrew" => Some("iso-8859-8"),
        "thai" => Some("iso-8859-11"),
        "macintosh" => Some("MacRoman"),
        "macce" => Some("MacCentralEurRoman"),
        "gbk" => Some("cp936"),
        _ => None,
    } {
        return Some(canon);
    }

    // `qr/(?:x-)?uhc$/i` and `qr/(?:x-)?windows-949$/i` (`Encode/Alias.pm:235-236`)
    if lc.ends_with("uhc") || lc.ends_with("windows-949") {
        return Some("cp949");
    }

    // `\b(?:ISO[-_]?)?646(?:[-_]?US)?$`
    for tail in ["646", "646us", "646-us", "646_us"] {
        if enc_ends_with_word_lit(lc, tail)
            || enc_strip_word_suffix_opt_sep(lc, "iso", tail)
        {
            return Some("ascii");
        }
    }

    // `\biso[-_]?(\d+)[-_](\d+)$` -> `"iso-$1-$2"`
    for i in 0..bytes.len() {
        if enc_word_starts_at(bytes, i) && lc[i..].starts_with("iso") {
            let mut rest = &lc[i + 3..];
            if let Some(r) = rest.strip_prefix('-').or_else(|| rest.strip_prefix('_')) {
                rest = r;
            }
            let d1_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if d1_len > 0 {
                let after_d1 = &rest[d1_len..];
                if let Some(d2) = after_d1.strip_prefix('-').or_else(|| after_d1.strip_prefix('_'))
                {
                    if !d2.is_empty() && d2.bytes().all(|b| b.is_ascii_digit()) {
                        let cand = format!("iso-{}-{}", &rest[..d1_len], d2);
                        if cand != lc {
                            if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                                return Some(canon);
                            }
                        }
                    }
                }
            }
        }
    }

    // `\biso8859(\d+)$` -> `"iso-8859-$1"`
    for i in 0..bytes.len() {
        if enc_word_starts_at(bytes, i) && lc[i..].starts_with("iso8859") {
            let d = &lc[i + 7..];
            if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
                let cand = format!("iso-8859-{d}");
                if cand != lc {
                    if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                        return Some(canon);
                    }
                }
            }
        }
    }

    // `\bANSI[-_]?X3\.4[-_]?1968$`
    for s1 in ["", "-", "_"] {
        for s2 in ["", "-", "_"] {
            let pat = format!("ansi{s1}x3.4{s2}1968");
            if enc_ends_with_word_lit(lc, &pat) {
                return Some("ascii");
            }
        }
    }

    // `^(.+)\@euro$` -> `"$1"` (strip iteratively so stacked `@euro` does not exhaust depth)
    if lc.ends_with("@euro") {
        let mut trimmed = lc;
        while let Some(prefix) = trimmed.strip_suffix("@euro") {
            trimmed = prefix;
        }
        if !trimmed.is_empty() {
            if let Some(canon) = resolve_perlio_encoding_alias(trimmed, depth + 1) {
                return Some(canon);
            }
        }
    }

    // `\b(?:iso[-_]?)?latin[-_]?(\d+)$` using `@Encode::Alias::Latin2iso`
    for i in 0..bytes.len() {
        if !enc_word_starts_at(bytes, i) {
            continue;
        }
        let tail = &lc[i..];
        let after_iso = if let Some(r) = tail.strip_prefix("iso") {
            r.strip_prefix('-').or_else(|| r.strip_prefix('_')).unwrap_or(r)
        } else {
            tail
        };
        if let Some(after_lat) = after_iso.strip_prefix("latin") {
            let digits = after_lat
                .strip_prefix('-')
                .or_else(|| after_lat.strip_prefix('_'))
                .unwrap_or(after_lat);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = digits.parse::<usize>() {
                    const LATIN2ISO: [u8; 11] = [0, 1, 2, 3, 4, 9, 10, 13, 14, 15, 16];
                    if n >= 1 && n < LATIN2ISO.len() {
                        let cand = format!("iso-8859-{}", LATIN2ISO[n]);
                        if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                            return Some(canon);
                        }
                    }
                }
            }
        }
    }

    // `\bwin(latin[12]|cyrillic|baltic|greek|turkish|hebrew|arabic|vietnamese)$`
    for (w, canon) in [
        ("winlatin1", "cp1252"),
        ("winlatin2", "cp1250"),
        ("wincyrillic", "cp1251"),
        ("winbaltic", "cp1257"),
        ("wingreek", "cp1253"),
        ("winturkish", "cp1254"),
        ("winhebrew", "cp1255"),
        ("winarabic", "cp1256"),
        ("winvietnamese", "cp1258"),
    ] {
        if enc_ends_with_word_lit(lc, w) {
            return Some(canon);
        }
    }

    // `\btis-?620\b`
    for pat in ["tis620", "tis-620"] {
        for i in 0..bytes.len() {
            if enc_word_starts_at(bytes, i) && lc[i..].starts_with(pat) {
                let end = i + pat.len();
                if end == bytes.len() || !enc_is_word_byte(bytes[end]) {
                    return Some("iso-8859-11");
                }
            }
        }
    }

    // `\b(?:cp|ibm|ms|windows)[-_]?(\d{2,4})$` -> `"cp$1"` (whitespace already stripped)
    for i in 0..bytes.len() {
        if !enc_word_starts_at(bytes, i) {
            continue;
        }
        let tail = &lc[i..];
        for pfx in ["cp", "ibm", "ms", "windows"] {
            if let Some(after_pfx) = tail.strip_prefix(pfx) {
                let digits = after_pfx
                    .strip_prefix('-')
                    .or_else(|| after_pfx.strip_prefix('_'))
                    .unwrap_or(after_pfx);
                if (2..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
                    let cand = format!("cp{digits}");
                    if cand != lc {
                        if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                            return Some(canon);
                        }
                    }
                }
            }
        }
    }

    // `^(?:x[_-])?mac[_-](.*)$` -> `"mac$1"`
    {
        let after_x = lc
            .strip_prefix("x-")
            .or_else(|| lc.strip_prefix("x_"))
            .unwrap_or(lc);
        if let Some(rest) = after_x
            .strip_prefix("mac-")
            .or_else(|| after_x.strip_prefix("mac_"))
        {
            let cand = format!("mac{rest}");
            if cand != lc {
                if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                    return Some(canon);
                }
            }
        }
    }

    // `\bkoi8[-_]*([ru])$`
    for i in 0..bytes.len() {
        if enc_word_starts_at(bytes, i) && lc[i..].starts_with("koi8") {
            let rest = &lc[i + 4..];
            let trimmed = rest.trim_start_matches(['-', '_']);
            if trimmed == "r" {
                return Some("koi8-r");
            }
            if trimmed == "u" {
                return Some("koi8-u");
            }
        }
    }

    // CN / JP / KR / TW aliases (matching `unless ($Encode::ON_EBCDIC)` in `Encode/Alias.pm`)
    for i in 0..bytes.len() {
        if !enc_word_starts_at(bytes, i) {
            continue;
        }
        let tail = &lc[i..];
        if tail.len() >= 5 && tail.starts_with("euc") {
            if tail.ends_with("cn") {
                return Some("euc-cn");
            }
            if tail.ends_with("jp") {
                return Some("euc-jp");
            }
            if tail.ends_with("kr") {
                return Some("euc-kr");
            }
        }
        if tail.len() >= 5 && tail.ends_with("euc") {
            if tail.starts_with("cn") {
                return Some("euc-cn");
            }
            if tail.starts_with("jp") {
                return Some("euc-jp");
            }
            if tail.starts_with("kr") {
                return Some("euc-kr");
            }
        }
        if tail.len() >= 8 && tail.starts_with("shift") && tail.ends_with("jis") {
            return Some("shiftjis");
        }
        // `\bGB[-_]?2312(?!-?raw)` — note `gb2312_raw` (with `_` only after 2312) resolves to
        // canonical `gb2312-raw` via `Encode::Alias`'s underscore-to-hyphen rule.
        if lc.starts_with("gb2312_") && lc[7..].trim_start_matches('_') == "raw" {
            return Some("gb2312-raw");
        }
        if let Some(after_gb) = tail.strip_prefix("gb") {
            let after_sep = after_gb
                .strip_prefix('-')
                .or_else(|| after_gb.strip_prefix('_'))
                .unwrap_or(after_gb);
            if let Some(after_2312) = after_sep.strip_prefix("2312") {
                if !after_2312.starts_with("raw") && !after_2312.starts_with("-raw") {
                    return Some("euc-cn");
                }
            }
        }
    }

    if enc_ends_with_word_lit(lc, "jis") {
        return Some("7bit-jis");
    }
    if enc_ends_with_word_lit(lc, "ujis") {
        return Some("euc-jp");
    }
    if enc_ends_with_word_lit(lc, "sjis") {
        return Some("shiftjis");
    }
    if enc_ends_with_word_lit(lc, "windows-31j") {
        return Some("cp932");
    }
    if enc_ends_with_word_lit(lc, "ks_c_5601-1987") {
        return Some("cp949");
    }
    // `Encode::Alias::define_alias` unshifts rules so `big5-hkscs` (`hk-big5`/`hkscs-big5`)
    // has higher precedence than `big5-eten` (`big5`).
    if enc_ends_with_word_lit(lc, "big5hk")
        || enc_ends_with_word_lit(lc, "big5-hk")
        || enc_ends_with_word_lit(lc, "big5hkscs")
        || enc_ends_with_word_lit(lc, "big5-hkscs")
        || enc_strip_word_suffix_opt_sep(lc, "hk", "big5")
        || enc_strip_word_suffix_opt_sep(lc, "hkscs", "big5")
    {
        return Some("big5-hkscs");
    }
    if enc_ends_with_word_lit(lc, "big5")
        || enc_ends_with_word_lit(lc, "big-5")
        || enc_ends_with_word_lit(lc, "big5et")
        || enc_ends_with_word_lit(lc, "big5-et")
        || enc_ends_with_word_lit(lc, "big5eten")
        || enc_ends_with_word_lit(lc, "big5-eten")
        || enc_strip_word_suffix_opt_sep(lc, "tca", "big5")
    {
        return Some("big5-eten");
    }
    if enc_ends_with_word_lit(lc, "utf-8") || lc.contains("cp65001") {
        return Some("utf-8-strict");
    }
    if lc.contains("cp65000") {
        return Some("UTF-7");
    }

    // Final `Encode::Alias` rule: `^([^\s_]+)[\s_]+([^\s_]*)$` -> `"$1-$2"`
    // (ASCII whitespace was already removed by `getEncoding`, leaving `_+`.)
    if let Some(first_us) = lc.find('_') {
        if first_us > 0 {
            let prefix = &lc[..first_us];
            let rest = lc[first_us..].trim_start_matches('_');
            if !rest.contains('_') {
                let cand = format!("{prefix}-{rest}");
                if cand != lc {
                    if let Some(canon) = resolve_perlio_encoding_alias(&cand, depth + 1) {
                        return Some(canon);
                    }
                }
            }
        }
    }

    None
}

/// Resolves an encoding name in `:encoding(...)` to its canonical Perl 5.34
/// `Encode::Encoding->name` (`Encode::find_encoding`).
pub fn canonical_perlio_encoding_name(raw_enc: &str) -> Option<&'static str> {
    let stripped: String = raw_enc
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '\x0b')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if stripped.is_empty() {
        return None;
    }
    resolve_perlio_encoding_alias(&stripped, 0)
}

/// Validates whether an encoding name in `:encoding(...)` is recognized by Perl 5.34
/// `Encode::find_encoding` (`Encode::getEncoding` + `Encode::Alias`).
pub fn is_known_perlio_encoding(raw_enc: &str) -> bool {
    canonical_perlio_encoding_name(raw_enc).is_some()
}

impl IoObj {
    pub const PERLIO_F_OPEN: u32 = 0x0000_0200;
    pub const PERLIO_F_UTF8: u32 = 0x0000_8000;

    #[inline(never)]
    pub fn default_layers() -> Vec<(String, Option<String>, u32)> {
        vec![
            ("unix".to_owned(), None, Self::PERLIO_F_OPEN),
            ("perlio".to_owned(), None, Self::PERLIO_F_OPEN),
        ]
    }
    pub fn stdin() -> Self {
        Self {
            inner: IoInner::Stdin,
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "STDIN".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    pub fn stdout() -> Self {
        Self {
            inner: IoInner::Stdout,
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "STDOUT".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    pub fn stderr() -> Self {
        Self {
            inner: IoInner::Stderr,
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "STDERR".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    pub fn from_file(file: File, name: String, mode: String) -> Self {
        let utf8_layer = mode.contains(":utf8");
        let crlf_layer = mode.contains(":crlf");
        let binmode = mode.contains(":raw") || mode.contains(":bytes");
        Self {
            inner: IoInner::File(file),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode,
            utf8_layer,
            crlf_layer,
            layers: Vec::new(),
            name,
            mode,
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[inline(never)]
    pub fn from_in_memory_read(data: Vec<u8>) -> Self {
        Self::from_in_memory_read_at(data, 0)
    }

    #[inline(never)]
    pub fn from_in_memory_read_at(data: Vec<u8>, pos: u64) -> Self {
        let mut cursor = Cursor::new(data);
        cursor.set_position(pos);
        Self {
            inner: IoInner::InMemoryRead(cursor),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<scalar>".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[inline(never)]
    pub fn from_in_memory_write(target_cell: Option<GcId>) -> Self {
        Self {
            inner: IoInner::InMemoryWrite(Vec::new(), target_cell),
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<scalar>".to_owned(),
            mode: ">".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    pub fn from_in_memory_rw(data: Vec<u8>, pos: u64, target_cell: Option<GcId>) -> Self {
        let mut cursor = Cursor::new(data);
        cursor.set_position(pos);
        Self {
            inner: IoInner::InMemoryRw(cursor, target_cell),
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<scalar>".to_owned(),
            mode: "+<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[inline(never)]
    pub fn from_raw_fd(fd: i32, readable: bool, writable: bool) -> Self {
        let mode = match (readable, writable) {
            (true, true) => "+<",
            (false, true) => ">",
            _ => "<",
        };
        Self {
            inner: IoInner::RawFd {
                fd,
                readable,
                writable,
                owned: fd > 2,
            },
            lineno: 0,
            eof: false,
            autoflush: writable,
            binmode: false,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: format!("fd({fd})"),
            mode: mode.to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[inline(never)]
    pub fn from_raw_fd_borrowed(fd: i32, readable: bool, writable: bool) -> Self {
        let mut obj = Self::from_raw_fd(fd, readable, writable);
        if let IoInner::RawFd { ref mut owned, .. } = obj.inner {
            *owned = false;
        }
        obj
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[inline(never)]
    pub fn from_tcp_listener(listener: TcpListener) -> Self {
        Self {
            inner: IoInner::TcpListener(listener),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: true,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<tcp_listener>".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[inline(never)]
    pub fn from_tcp_stream(stream: TcpStream) -> Self {
        Self {
            inner: IoInner::TcpStream(stream),
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: true,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<tcp_stream>".to_owned(),
            mode: "+<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[inline(never)]
    pub fn from_unix_listener(listener: UnixListener) -> Self {
        Self {
            inner: IoInner::UnixListener(listener),
            lineno: 0,
            eof: false,
            autoflush: false,
            binmode: true,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<unix_listener>".to_owned(),
            mode: "<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[inline(never)]
    pub fn from_unix_stream(stream: UnixStream) -> Self {
        Self {
            inner: IoInner::UnixStream(stream),
            lineno: 0,
            eof: false,
            autoflush: true,
            binmode: true,
            utf8_layer: false,
            crlf_layer: false,
            layers: Vec::new(),
            name: "<unix_stream>".to_owned(),
            mode: "+<".to_owned(),
            pushback: String::new(),
            raw_buf: Vec::new(),
            raw_pos: 0,
            raw_is_ascii: false,
            is_eof_reached: false,
            had_read: false,
            in_memory_dirty: false,
            read_chunk_cap: 0,
            last_bad_utf8_byte: None,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    #[inline(never)]
    pub fn binmode_layer(&mut self, layer: &str) -> Result<(), (i32, String)> {
        let trimmed = trim_perlio_ascii_ws(layer);
        if trimmed.is_empty() {
            self.utf8_layer = false;
            self.crlf_layer = false;
            self.binmode = true;
            self.layers = Self::default_layers();
            return Ok(());
        }
        let mut saw_any = false;
        let mut new_layers = self.layers.clone();
        if new_layers.is_empty() {
            new_layers = Self::default_layers();
        }
        let mut new_binmode = self.binmode;
        for p in split_perlio_layers(trimmed) {
            if p.is_empty() {
                continue;
            }
            saw_any = true;
            let first = p.chars().next().unwrap_or('\0');
            if !first.is_ascii_alphabetic() && first != '_' {
                return Err((22, format!("Invalid argument in PerlIO layer \"{}\"", p)));
            }
            if p.eq_ignore_ascii_case("utf8") {
                if let Some(top) = new_layers.last_mut() {
                    top.2 |= Self::PERLIO_F_UTF8;
                }
                new_binmode = false;
            } else if p.eq_ignore_ascii_case("crlf") {
                let top_is_plain_crlf = new_layers
                    .last()
                    .is_some_and(|(n, _, f)| n == "crlf" && (*f & Self::PERLIO_F_UTF8) == 0);
                if !top_is_plain_crlf {
                    let inherit_utf8 = new_layers
                        .last()
                        .map(|(_, _, f)| *f & Self::PERLIO_F_UTF8)
                        .unwrap_or(0);
                    new_layers.push(("crlf".to_owned(), None, Self::PERLIO_F_OPEN | inherit_utf8));
                }
                new_binmode = false;
            } else if p.eq_ignore_ascii_case("raw") {
                new_layers = Self::default_layers();
                new_binmode = true;
            } else if p.eq_ignore_ascii_case("bytes") {
                if let Some(top) = new_layers.last_mut() {
                    top.2 &= !Self::PERLIO_F_UTF8;
                }
                new_binmode = true;
            } else if p.eq_ignore_ascii_case("pop") {
                if new_layers.len() > 2 {
                    new_layers.pop();
                } else if let Some(top) = new_layers.last_mut() {
                    top.2 &= !Self::PERLIO_F_UTF8;
                }
            } else if p.starts_with("encoding(")
                && p.ends_with(')')
                && !p[9..p.len() - 1].contains(')')
            {
                let raw_enc = &p[9..p.len() - 1];
                let Some(canon) = canonical_perlio_encoding_name(raw_enc) else {
                    return Err((22, format!("Cannot find encoding \"{}\"", raw_enc)));
                };
                new_layers.push((
                    "encoding".to_owned(),
                    Some(canon.to_owned()),
                    Self::PERLIO_F_OPEN | Self::PERLIO_F_UTF8,
                ));
                new_binmode = false;
            } else if p.eq_ignore_ascii_case("unix")
                || p.eq_ignore_ascii_case("stdio")
                || p.eq_ignore_ascii_case("perlio")
                || p.eq_ignore_ascii_case("mmap")
                || p.eq_ignore_ascii_case("scalar")
                || p.eq_ignore_ascii_case("win32")
                || (p.starts_with("via(") && p.ends_with(')') && !p[4..p.len() - 1].contains(')'))
            {
                // Valid standard PerlIO discipline
            } else {
                return Err((22, format!("Unknown PerlIO layer \"{}\"", p)));
            }
        }
        if !saw_any && trimmed.starts_with(':') && trimmed.len() == 1 {
            return Err((22, "Unknown PerlIO layer \"\"".to_owned()));
        }
        self.layers = new_layers;
        self.utf8_layer = self
            .layers
            .iter()
            .any(|(_, _, f)| (*f & Self::PERLIO_F_UTF8) != 0);
        self.crlf_layer = self.layers.iter().any(|(n, _, _)| n == "crlf");
        self.binmode = new_binmode;
        Ok(())
    }

    #[inline(never)]
    pub fn fileno(&self) -> Option<i32> {
        match &self.inner {
            IoInner::Stdin => Some(0),
            IoInner::Stdout => Some(1),
            IoInner::Stderr => Some(2),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::File(f) => Some(f.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::ReadBuf(r) => Some(r.get_ref().as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::PipeRead(p, _) => Some(p.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::PipeWrite(p, _) => Some(p.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd { fd, .. } => Some(*fd),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::TcpListener(l) => Some(l.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::TcpStream(s) => Some(s.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixListener(l) => Some(l.as_raw_fd()),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => Some(s.as_raw_fd()),
            IoInner::InMemoryRead(_) | IoInner::InMemoryWrite(_, _) | IoInner::InMemoryRw(_, _) => Some(-1),
            _ => None,
        }
    }

    #[inline]
    fn effective_sysops(&self) -> &dyn perlrs_sys::sysops::SysOps {
        match self.sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        }
    }

    pub fn flush_write(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            IoInner::Stdout => SysOpsIoHost(self.effective_sysops()).flush_stdout(),
            IoInner::Stderr => SysOpsIoHost(self.effective_sysops()).flush_stderr(),
            IoInner::File(f) => f.flush(),
            IoInner::PipeWrite(p, _) => p.flush(),
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => s.flush(),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => s.flush(),
            _ => Ok(()),
        }
    }

    /// Take any deferred file permission metadata so the caller / `SysOps` layer can apply it.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub fn take_pending_perms(&mut self) -> Option<std::fs::Permissions> {
        self.pending_perms.take()
    }

    /// Close the underlying handle cleanly (releasing owned FDs or reaping pipe children).
    /// Returns `Some((cell_id, buf, dirty))` when closing an `InMemoryWrite`/`InMemoryRw` bound to a scalar cell.
    pub fn close_io(&mut self) -> Option<(GcId, Vec<u8>, bool)> {
        let _ = self.flush_write();
        self.raw_buf.clear();
        self.raw_pos = 0;
        self.raw_is_ascii = false;
        self.eof = true;
        self.is_eof_reached = true;
        let dirty = self.in_memory_dirty;
        self.in_memory_dirty = false;
        let old = std::mem::replace(&mut self.inner, IoInner::Closed);
        if !matches!(
            old,
            IoInner::Closed | IoInner::InMemoryRead(_) | IoInner::InMemoryWrite(_, _) | IoInner::InMemoryRw(_, _)
        ) {
            crate::platform::notify_fd_changed();
        }
        match old {
            IoInner::InMemoryWrite(buf, Some(cell_id)) => Some((cell_id, buf, dirty)),
            IoInner::InMemoryRw(cursor, Some(cell_id)) => Some((cell_id, cursor.into_inner(), dirty)),
            IoInner::File(file) => {
                drop(file);
                None
            }
            IoInner::PipeRead(pipe, Some(mut child)) => {
                drop(pipe);
                let _ = child.wait();
                None
            }
            IoInner::PipeWrite(pipe, Some(mut child)) => {
                drop(pipe);
                let _ = child.wait();
                None
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd { fd, owned, .. } => {
                if owned && fd > 2 {
                    let _ = self.effective_sysops().close_fd(fd);
                }
                None
            }
            _ => None,
        }
    }

    /// Duplicate this handle (`>&` / `<&`) using its bound `SysOps` policy.
    #[inline(never)]
    pub fn dup_handle(&mut self, readable: bool, writable: bool) -> std::io::Result<Self> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        let mut obj = self.dup_handle_with(readable, writable, &SysOpsIoHost(policy))?;
        obj.sysops = sysops;
        Ok(obj)
    }

    /// Duplicate this handle (`>&` / `<&`) using an injected host I/O bridge.
    #[inline(never)]
    pub fn dup_handle_with(
        &mut self,
        readable: bool,
        writable: bool,
        host: &dyn IoHostOps,
    ) -> std::io::Result<Self> {
        let _ = (readable, writable, host);
        let _ = self.flush_write();
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let Some(fd) = self.fileno() {
            let new_fd = host.dup_fd(fd)?;
            let mut obj = Self::from_raw_fd(new_fd, readable, writable);
            obj.utf8_layer = self.utf8_layer;
            obj.crlf_layer = self.crlf_layer;
            obj.layers = self.layers.clone();
            obj.binmode = self.binmode;
            obj.autoflush = self.autoflush;
            obj.sysops = self.sysops.clone();
            return Ok(obj);
        }
        match &self.inner {
            IoInner::Stdin => Ok(Self::stdin()),
            IoInner::Stdout => Ok(Self::stdout()),
            IoInner::Stderr => Ok(Self::stderr()),
            IoInner::File(f) => {
                let cloned = f.try_clone()?;
                let mut obj = Self::from_file(cloned, self.name.clone(), self.mode.clone());
                obj.utf8_layer = self.utf8_layer;
                obj.binmode = self.binmode;
                obj.autoflush = self.autoflush;
                obj.sysops = self.sysops.clone();
                Ok(obj)
            }
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => Ok(Self::from_tcp_stream(s.try_clone()?)),
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpListener(l) => Ok(Self::from_tcp_listener(l.try_clone()?)),
            IoInner::InMemoryRead(c) => {
                let mut obj = Self::from_in_memory_read(c.get_ref().clone());
                obj.utf8_layer = self.utf8_layer;
                obj.binmode = self.binmode;
                obj.sysops = self.sysops.clone();
                Ok(obj)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "cannot duplicate filehandle",
            )),
        }
    }

    /// Redirect `self`'s OS file descriptor onto `src`'s OS file descriptor via `dup2`
    /// using this handle's bound `SysOps` policy.
    pub fn dup2_from(&mut self, src: &mut Self) -> std::io::Result<()> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        self.dup2_from_with(src, &SysOpsIoHost(policy))
    }

    /// Redirect `self`'s OS file descriptor onto `src`'s OS file descriptor via an injected host bridge.
    pub fn dup2_from_with(
        &mut self,
        src: &mut Self,
        host: &dyn IoHostOps,
    ) -> std::io::Result<()> {
        let _ = host;
        let _ = src.flush_write();
        let _ = self.flush_write();
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let (Some(src_fd), Some(dst_fd)) = (src.fileno(), self.fileno()) {
            if src_fd < 0 || dst_fd < 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "dup2 not supported on virtual handle",
                ));
            }
            if src_fd != dst_fd {
                host.dup2_fd(src_fd, dst_fd)?;
            }
            self.raw_buf.clear();
            self.raw_pos = 0;
            self.raw_is_ascii = false;
            self.eof = false;
            self.is_eof_reached = false;
            self.had_read = false;
            return Ok(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "dup2 not supported on this handle",
        ))
    }

    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.raw_buf.len().saturating_sub(self.raw_pos)
    }

    #[inline]
    fn read_inner_retry_with(
        inner: &mut IoInner,
        buf: &mut [u8],
        host: &dyn IoHostOps,
    ) -> std::io::Result<usize> {
        loop {
            let res = match inner {
                IoInner::Stdin => host.read_stdin(buf),
                IoInner::File(f) => f.read(buf),
                IoInner::ReadBuf(r) => r.read(buf),
                IoInner::PipeRead(p, _) => p.read(buf),
                IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => c.read(buf),
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::RawFd {
                    fd,
                    readable: true,
                    ..
                } => host.read_fd(*fd, buf),
                #[cfg(not(target_arch = "wasm32"))]
                IoInner::TcpStream(s) => s.read(buf),
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixStream(s) => s.read(buf),
                _ => return Ok(0),
            };
            match res {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    if host.pending_signals() {
                        return Err(e);
                    }
                    continue;
                }
                other => return other,
            }
        }
    }

    #[inline]
    fn read_inner_retry(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        Self::read_inner_retry_with(&mut self.inner, buf, &SysOpsIoHost(policy))
    }

    #[inline]
    fn read_inner_once_with(
        inner: &mut IoInner,
        buf: &mut [u8],
        host: &dyn IoHostOps,
    ) -> std::io::Result<usize> {
        match inner {
            IoInner::Stdin => host.read_stdin(buf),
            IoInner::File(f) => f.read(buf),
            IoInner::ReadBuf(r) => r.read(buf),
            IoInner::PipeRead(p, _) => p.read(buf),
            IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => c.read(buf),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd {
                fd,
                readable: true,
                ..
            } => host.read_fd(*fd, buf),
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => s.read(buf),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => s.read(buf),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "filehandle not open for reading",
            )),
        }
    }

    #[inline]
    fn read_inner_once(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        Self::read_inner_once_with(&mut self.inner, buf, &SysOpsIoHost(policy))
    }

    /// Current heap capacity in bytes owned by an in-memory `IoInner` buffer (0 for OS handles).
    #[inline]
    pub fn in_memory_bytes(&self) -> usize {
        match &self.inner {
            IoInner::InMemoryRead(c) => c.get_ref().capacity(),
            IoInner::InMemoryWrite(buf, _) => buf.capacity(),
            IoInner::InMemoryRw(c, _) => c.get_ref().capacity(),
            _ => 0,
        }
    }

    /// Projected byte length of an in-memory writable handle after appending `write_len` bytes.
    #[inline]
    pub fn in_memory_projected_len(&self, write_len: usize) -> Option<usize> {
        match &self.inner {
            IoInner::InMemoryWrite(buf, _) => Some(buf.len().saturating_add(write_len)),
            IoInner::InMemoryRw(c, _) => Some(
                (c.position() as usize)
                    .saturating_add(write_len)
                    .max(c.get_ref().len()),
            ),
            _ => None,
        }
    }

    /// Inspect the next read chunk on an in-memory handle without allocating.
    /// Returns `Some((raw_bytes, decoded_utf8_bytes))` for `InMemoryRead` / `InMemoryRw`.
    pub fn in_memory_peek_read_cost(
        &self,
        max_bytes: Option<usize>,
        is_char_limit: bool,
        irs: Option<&[u8]>,
    ) -> Option<(usize, usize)> {
        let mem_rem: &[u8] = match &self.inner {
            IoInner::InMemoryRead(c) => {
                let buf = c.get_ref();
                let pos = (c.position() as usize).min(buf.len());
                &buf[pos..]
            }
            IoInner::InMemoryRw(c, _) => {
                let buf = c.get_ref();
                let pos = (c.position() as usize).min(buf.len());
                &buf[pos..]
            }
            _ => return None,
        };
        let buf_rem: &[u8] = if self.raw_pos < self.raw_buf.len() {
            &self.raw_buf[self.raw_pos..]
        } else {
            &[]
        };
        let (s1, s2): (&[u8], &[u8]) = if let Some(limit) = max_bytes {
            let byte_limit = if is_char_limit && self.utf8_layer {
                limit.saturating_mul(4)
            } else {
                limit
            };
            let take1 = buf_rem.len().min(byte_limit);
            let rem_lim = byte_limit - take1;
            let take2 = mem_rem.len().min(rem_lim);
            (&buf_rem[..take1], &mem_rem[..take2])
        } else if let Some(sep) = irs {
            if sep.len() == 1 {
                let b = sep[0];
                if let Some(p) = memchr::memchr(b, buf_rem) {
                    (&buf_rem[..p + 1], &[])
                } else if let Some(p) = memchr::memchr(b, mem_rem) {
                    (buf_rem, &mem_rem[..p + 1])
                } else {
                    (buf_rem, mem_rem)
                }
            } else if sep.is_empty() {
                // Paragraph mode: skip leading '\n' bytes before locating terminating "\n\n".
                let mut skip1 = 0usize;
                while skip1 < buf_rem.len() && buf_rem[skip1] == b'\n' {
                    skip1 += 1;
                }
                let b1 = &buf_rem[skip1..];
                let b2 = if b1.is_empty() {
                    let mut skip2 = 0usize;
                    while skip2 < mem_rem.len() && mem_rem[skip2] == b'\n' {
                        skip2 += 1;
                    }
                    &mem_rem[skip2..]
                } else {
                    mem_rem
                };
                if let Some(p) = find_subslice(b1, b"\n\n") {
                    (&b1[..p + 2], &[])
                } else if let Some(p) = find_subslice(b2, b"\n\n") {
                    (b1, &b2[..p + 2])
                } else {
                    (b1, b2)
                }
            } else if let Some(p) = find_subslice(buf_rem, sep) {
                (&buf_rem[..p + sep.len()], &[])
            } else if let Some(p) = find_subslice(mem_rem, sep) {
                (buf_rem, &mem_rem[..p + sep.len()])
            } else {
                (buf_rem, mem_rem)
            }
        } else {
            (buf_rem, mem_rem)
        };
        let raw_len = s1.len().saturating_add(s2.len());
        let decoded_len = if self.utf8_layer {
            let lossy_len = |slice: &[u8]| -> usize {
                if slice.is_ascii() {
                    return slice.len();
                }
                let mut total = 0usize;
                for ch in slice.utf8_chunks() {
                    total = total.saturating_add(ch.valid().len());
                    if !ch.invalid().is_empty() {
                        total = total.saturating_add(3);
                    }
                }
                total
            };
            lossy_len(s1).saturating_add(lossy_len(s2))
        } else {
            let non_ascii = |slice: &[u8]| -> usize {
                if slice.is_ascii() {
                    0
                } else {
                    slice.iter().filter(|&&b| b >= 0x80).count()
                }
            };
            raw_len.saturating_add(non_ascii(s1).saturating_add(non_ascii(s2)))
        };
        Some((raw_len, decoded_len))
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        self.write_bytes_with(data, &SysOpsIoHost(policy))
    }

    pub fn write_bytes_with(&mut self, data: &[u8], host: &dyn IoHostOps) -> std::io::Result<usize> {
        match &mut self.inner {
            IoInner::Stdout => host.write_stdout(data, self.autoflush),
            IoInner::Stderr => host.write_stderr(data, true),
            IoInner::File(f) => {
                if self.mode == ">>" || self.mode == "+>>" {
                    let _ = f.seek(std::io::SeekFrom::End(0));
                }
                f.write_all(data)?;
                if self.autoflush {
                    f.flush()?;
                }
                Ok(data.len())
            }
            IoInner::PipeWrite(p, _) => {
                p.write_all(data)?;
                if self.autoflush {
                    p.flush()?;
                }
                Ok(data.len())
            }
            IoInner::InMemoryWrite(buf, _) => {
                buf.try_reserve(data.len()).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "Out of memory during string extend",
                    )
                })?;
                buf.extend_from_slice(data);
                self.in_memory_dirty = true;
                Ok(data.len())
            }
            IoInner::InMemoryRw(cursor, _) => {
                let end = (cursor.position() as usize).saturating_add(data.len());
                let cur_len = cursor.get_ref().len();
                if end > cur_len {
                    let extra = end - cur_len;
                    let is_sparse_seek = extra > data.len() && end > 64 * 1024;
                    let res = if is_sparse_seek {
                        cursor.get_mut().try_reserve_exact(extra)
                    } else {
                        cursor.get_mut().try_reserve(extra)
                    };
                    res.map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::OutOfMemory,
                            "Out of memory during string extend",
                        )
                    })?;
                }
                cursor.write_all(data)?;
                self.in_memory_dirty = true;
                Ok(data.len())
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd {
                fd,
                writable: true,
                ..
            } => {
                let mut off = 0usize;
                while off < data.len() {
                    match host.write_fd(*fd, &data[off..]) {
                        Ok(0) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::WriteZero,
                                "failed to write whole buffer",
                            ));
                        }
                        Ok(n) => off += n,
                        Err(err) => {
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                }
                Ok(data.len())
            }
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => {
                s.write_all(data)?;
                if self.autoflush {
                    s.flush()?;
                }
                Ok(data.len())
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => {
                s.write_all(data)?;
                if self.autoflush {
                    s.flush()?;
                }
                Ok(data.len())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "filehandle not open for writing",
            )),
        }
    }

    #[inline(never)]
    pub fn sysread_into_buf(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        self.sysread_into_buf_with(buf, &SysOpsIoHost(policy))
    }

    #[inline(never)]
    pub fn sysread_into_buf_with(
        &mut self,
        buf: &mut [u8],
        host: &dyn IoHostOps,
    ) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.raw_pos < self.raw_buf.len() {
            let avail = &self.raw_buf[self.raw_pos..];
            let take = avail.len().min(buf.len());
            buf[..take].copy_from_slice(&avail[..take]);
            self.raw_pos += take;
            if self.raw_pos == self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            return Ok(take);
        }
        let n = Self::read_inner_once_with(&mut self.inner, buf, host)?;
        if n == 0 {
            self.eof = true;
            self.is_eof_reached = true;
        }
        Ok(n)
    }

    pub fn sysread(&mut self, len: usize) -> std::io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.raw_pos < self.raw_buf.len() {
            let avail = &self.raw_buf[self.raw_pos..];
            let take = avail.len().min(len);
            let out = avail[..take].to_vec();
            self.raw_pos += take;
            if self.raw_pos == self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            return Ok(out);
        }
        const IO_READ_CHUNK: usize = 64 * 1024;
        let first_chunk = len.min(IO_READ_CHUNK);
        let mut out = Vec::new();
        out.try_reserve(first_chunk).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::OutOfMemory, "sysread allocation failed")
        })?;
        out.resize(first_chunk, 0);
        let n = self.read_inner_once(&mut out)?;
        out.truncate(n);
        if n == 0 {
            self.eof = true;
            self.is_eof_reached = true;
            return Ok(out);
        }
        let is_regular = matches!(
            self.inner,
            IoInner::File(_)
                | IoInner::ReadBuf(_)
                | IoInner::InMemoryRead(_)
                | IoInner::InMemoryRw(_, _)
        );
        if is_regular && n == first_chunk {
            let mut scratch = [0u8; 8192];
            while out.len() < len {
                let want = (len - out.len()).min(scratch.len());
                let got = self.read_inner_once(&mut scratch[..want])?;
                if got == 0 {
                    break;
                }
                out.try_reserve(got).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "sysread allocation failed",
                    )
                })?;
                out.extend_from_slice(&scratch[..got]);
            }
        }
        Ok(out)
    }

    pub fn syswrite(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let sysops = self.sysops.clone();
        let policy: &dyn perlrs_sys::sysops::SysOps = match sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        self.syswrite_with(data, &SysOpsIoHost(policy))
    }

    pub fn syswrite_with(&mut self, data: &[u8], host: &dyn IoHostOps) -> std::io::Result<usize> {
        match &mut self.inner {
            IoInner::Stdout => host.syswrite_stdout(data),
            IoInner::Stderr => host.syswrite_stderr(data),
            IoInner::File(f) => f.write(data),
            IoInner::PipeWrite(p, _) => p.write(data),
            IoInner::InMemoryWrite(buf, _) => {
                buf.try_reserve(data.len()).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "Out of memory during string extend",
                    )
                })?;
                buf.extend_from_slice(data);
                self.in_memory_dirty = true;
                Ok(data.len())
            }
            IoInner::InMemoryRw(cursor, _) => {
                let end = (cursor.position() as usize).saturating_add(data.len());
                let cur_len = cursor.get_ref().len();
                if end > cur_len {
                    let extra = end - cur_len;
                    let is_sparse_seek = extra > data.len() && end > 64 * 1024;
                    let res = if is_sparse_seek {
                        cursor.get_mut().try_reserve_exact(extra)
                    } else {
                        cursor.get_mut().try_reserve(extra)
                    };
                    res.map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::OutOfMemory,
                            "Out of memory during string extend",
                        )
                    })?;
                }
                cursor.write_all(data)?;
                self.in_memory_dirty = true;
                Ok(data.len())
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd {
                fd,
                writable: true,
                ..
            } => host.write_fd(*fd, data),
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => s.write(data),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => s.write(data),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "filehandle not open for writing",
            )),
        }
    }

    #[inline(never)]
    pub fn sysseek(&mut self, pos: i64, whence: i32) -> std::io::Result<u64> {
        let sf = match whence {
            0 => SeekFrom::Start(u64::try_from(pos).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "negative seek offset")
            })?),
            1 => SeekFrom::Current(pos),
            2 => SeekFrom::End(pos),
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid whence",
                ))
            }
        };
        self.raw_buf.clear();
        self.raw_pos = 0;
        self.raw_is_ascii = false;
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let IoInner::RawFd { fd, .. } = self.inner {
            return self
                .effective_sysops()
                .lseek_fd(fd, pos, whence)
                .map_err(std::io::Error::from);
        }
        match &mut self.inner {
            IoInner::File(f) => f.seek(sf),
            IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => c.seek(sf),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "handle is not seekable",
            )),
        }
    }

    /// Buffered Perl `seek`: repositions stream and clears PerlIO EOF state on success.
    #[inline(never)]
    pub fn seek(&mut self, pos: i64, whence: i32) -> std::io::Result<u64> {
        let adj_pos = if whence == 1 {
            pos.saturating_sub(self.buffered_len() as i64)
        } else {
            pos
        };
        let off = self.sysseek(adj_pos, whence)?;
        self.eof = false;
        self.is_eof_reached = false;
        self.had_read = false;
        Ok(off)
    }

    #[inline(never)]
    pub fn tell_pos(&mut self) -> std::io::Result<u64> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        let raw_fd_pos = if let IoInner::RawFd { fd, .. } = self.inner {
            Some(
                self.effective_sysops()
                    .lseek_fd(fd, 0, crate::platform::SEEK_CUR)
                    .map_err(std::io::Error::from)?,
            )
        } else {
            None
        };
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        let raw_fd_pos: Option<u64> = None;
        let raw = if let Some(p) = raw_fd_pos {
            p
        } else {
            match &mut self.inner {
                IoInner::File(f) => f.stream_position()?,
                IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => c.position(),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "handle is not seekable",
                    ))
                }
            }
        };
        Ok(raw.saturating_sub(self.buffered_len() as u64))
    }

    #[inline(never)]
    pub fn is_at_eof(&mut self) -> bool {
        if matches!(self.inner, IoInner::Closed) {
            return true;
        }
        if self.eof || self.is_eof_reached {
            return true;
        }
        if self.raw_pos < self.raw_buf.len() {
            return false;
        }
        match &self.inner {
            IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => {
                if (c.position() as usize) >= c.get_ref().len() {
                    self.eof = true;
                    self.is_eof_reached = true;
                    true
                } else {
                    false
                }
            }
            IoInner::DirRead(entries, idx) => *idx >= entries.len(),
            IoInner::Stdout
            | IoInner::Stderr
            | IoInner::PipeWrite(_, _)
            | IoInner::InMemoryWrite(_, _) => false,
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpListener(_) => false,
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixListener(_) => false,
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd { readable: false, .. } => false,
            _ => match self.fill_raw_buf() {
                Ok(0) => true,
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
                Err(_) => true,
            },
        }
    }

    fn read_one_raw_byte(&mut self) -> std::io::Result<Option<u8>> {
        if self.raw_pos < self.raw_buf.len() {
            let b = self.raw_buf[self.raw_pos];
            self.raw_pos += 1;
            if self.raw_pos == self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            return Ok(Some(b));
        }
        if self.is_eof_reached {
            return Ok(None);
        }
        let mut buf = vec![0u8; 4096];
        let n = self.read_inner_retry(&mut buf)?;
        if n == 0 {
            self.eof = true;
            self.is_eof_reached = true;
            return Ok(None);
        }
        let b = buf[0];
        if n > 1 {
            buf.truncate(n);
            self.raw_is_ascii = buf[1..].is_ascii();
            self.raw_buf = buf;
            self.raw_pos = 1;
        }
        Ok(Some(b))
    }

    fn peek_one_raw_byte(&mut self) -> std::io::Result<Option<u8>> {
        if self.raw_pos < self.raw_buf.len() {
            return Ok(Some(self.raw_buf[self.raw_pos]));
        }
        if self.is_eof_reached {
            return Ok(None);
        }
        let mut buf = vec![0u8; 4096];
        let n = self.read_inner_retry(&mut buf)?;
        if n == 0 {
            self.eof = true;
            self.is_eof_reached = true;
            return Ok(None);
        }
        buf.truncate(n);
        let b = buf[0];
        self.raw_is_ascii = buf.is_ascii();
        self.raw_buf = buf;
        self.raw_pos = 0;
        Ok(Some(b))
    }

    #[inline(never)]
    pub fn read_some(&mut self, max: usize) -> std::io::Result<Vec<u8>> {
        if max == 0 {
            return Ok(Vec::new());
        }
        if self.crlf_layer {
            let mut out = Vec::with_capacity(max.min(4096));
            while out.len() < max {
                let Some(b) = self.read_one_raw_byte()? else {
                    break;
                };
                if b == b'\r' {
                    if self.peek_one_raw_byte()? == Some(b'\n') {
                        let _ = self.read_one_raw_byte()?;
                        out.push(b'\n');
                    } else {
                        out.push(b'\r');
                    }
                } else {
                    out.push(b);
                }
            }
            return Ok(out);
        }
        let mut out = Vec::new();
        if self.raw_pos < self.raw_buf.len() {
            let avail = &self.raw_buf[self.raw_pos..];
            let take = avail.len().min(max);
            out.try_reserve(take).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::OutOfMemory, "read allocation failed")
            })?;
            out.extend_from_slice(&avail[..take]);
            self.raw_pos += take;
            if self.raw_pos == self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            if out.len() >= max {
                return Ok(out);
            }
        }
        let is_regular = matches!(
            self.inner,
            IoInner::File(_)
                | IoInner::ReadBuf(_)
                | IoInner::InMemoryRead(_)
                | IoInner::InMemoryRw(_, _)
        );
        if out.is_empty() {
            const IO_READ_CHUNK: usize = 64 * 1024;
            let first_chunk = max.min(IO_READ_CHUNK);
            out.try_reserve(first_chunk).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::OutOfMemory, "read allocation failed")
            })?;
            out.resize(first_chunk, 0);
            let n = self.read_inner_retry(&mut out)?;
            out.truncate(n);
            if n == 0 {
                self.eof = true;
                self.is_eof_reached = true;
                return Ok(out);
            }
            if !is_regular || out.len() >= max {
                return Ok(out);
            }
        } else if !is_regular {
            return Ok(out);
        }
        let mut scratch = [0u8; 8192];
        while out.len() < max {
            let want = (max - out.len()).min(scratch.len());
            let got = self.read_inner_retry(&mut scratch[..want])?;
            if got == 0 {
                self.is_eof_reached = true;
                break;
            }
            out.try_reserve(got).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::OutOfMemory, "read allocation failed")
            })?;
            out.extend_from_slice(&scratch[..got]);
        }
        Ok(out)
    }

    #[inline(never)]
    fn is_raw_layer(&self) -> bool {
        !self.utf8_layer
    }

    #[inline(never)]
    fn decode_bytes_vec(&mut self, bytes: Vec<u8>) -> String {
        let s = if self.is_raw_layer() {
            if bytes.is_ascii() {
                unsafe { String::from_utf8_unchecked(bytes) }
            } else {
                bytes.into_iter().map(|b| b as char).collect()
            }
        } else {
            match String::from_utf8(bytes) {
                Ok(ok_s) => ok_s,
                Err(e) => {
                    let raw = e.into_bytes();
                    let mut out = String::with_capacity(raw.len() + 16);
                    Self::push_utf8_preserving_malformed_cold(
                        &mut self.last_bad_utf8_byte,
                        &mut out,
                        &raw,
                    );
                    out
                }
            }
        };
        if self.crlf_layer && s.contains("\r\n") {
            s.replace("\r\n", "\n")
        } else {
            s
        }
    }

    #[inline(never)]
    fn decode_bytes_slice_parts(
        is_raw: bool,
        crlf_layer: bool,
        bad_utf8: &mut Option<u8>,
        slice: &[u8],
    ) -> String {
        let s = if is_raw {
            if slice.is_ascii() {
                unsafe { std::str::from_utf8_unchecked(slice) }.to_owned()
            } else {
                slice.iter().map(|&b| b as char).collect()
            }
        } else {
            match std::str::from_utf8(slice) {
                Ok(ok_s) => ok_s.to_owned(),
                Err(_) => {
                    let mut out = String::with_capacity(slice.len() + 16);
                    Self::push_utf8_preserving_malformed_cold(bad_utf8, &mut out, slice);
                    out
                }
            }
        };
        if crlf_layer && s.contains("\r\n") {
            s.replace("\r\n", "\n")
        } else {
            s
        }
    }

    #[inline]
    fn push_decoded_slice_parts(
        raw_is_ascii: bool,
        is_raw: bool,
        bad_utf8: &mut Option<u8>,
        dst: &mut String,
        slice: &[u8],
    ) {
        if raw_is_ascii {
            unsafe { dst.as_mut_vec().extend_from_slice(slice) };
        } else if is_raw {
            dst.reserve(slice.len());
            for &b in slice {
                dst.push(b as char);
            }
        } else {
            match std::str::from_utf8(slice) {
                Ok(s) => dst.push_str(s),
                Err(_) => {
                    Self::push_utf8_preserving_malformed_cold(bad_utf8, dst, slice);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn push_utf8_preserving_malformed_cold(
        bad_utf8: &mut Option<u8>,
        dst: &mut String,
        mut rest: &[u8],
    ) {
        use std::fmt::Write;
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    dst.push_str(s);
                    break;
                }
                Err(e) => {
                    let v = e.valid_up_to();
                    if v > 0 {
                        dst.push_str(unsafe { std::str::from_utf8_unchecked(&rest[..v]) });
                    }
                    let elen = e.error_len().unwrap_or(rest.len() - v).max(1);
                    for &b in &rest[v..v + elen] {
                        if bad_utf8.is_none() {
                            *bad_utf8 = Some(b);
                        }
                        let _ = write!(
                            dst,
                            "\u{10FFFE}\u{10FFFF}\u{10FFFE}{:X}\u{10FFFF}",
                            0xDC00u32 | (b as u32)
                        );
                    }
                    rest = &rest[v + elen..];
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn clone_for_snapshot_cold(&self) -> Self {
        let inner = match &self.inner {
            IoInner::Stdin => IoInner::Stdin,
            IoInner::Stdout => IoInner::Stdout,
            IoInner::Stderr => IoInner::Stderr,
            IoInner::InMemoryRead(c) => {
                let mut nc = Cursor::new(c.get_ref().clone());
                nc.set_position(c.position());
                IoInner::InMemoryRead(nc)
            }
            IoInner::InMemoryWrite(buf, cell) => IoInner::InMemoryWrite(buf.clone(), *cell),
            IoInner::InMemoryRw(c, cell) => {
                let mut nc = Cursor::new(c.get_ref().clone());
                nc.set_position(c.position());
                IoInner::InMemoryRw(nc, *cell)
            }
            IoInner::DirRead(entries, idx) => IoInner::DirRead(entries.clone(), *idx),
            IoInner::PipeRead(_, _) | IoInner::PipeWrite(_, _) | IoInner::Closed => IoInner::Closed,
            IoInner::File(f) => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    match f.try_clone() {
                        Ok(cf) => IoInner::File(cf),
                        Err(_) => IoInner::Closed,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = f;
                    IoInner::Closed
                }
            }
            IoInner::ReadBuf(r) => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    match r.get_ref().try_clone() {
                        Ok(cf) => IoInner::ReadBuf(BufReader::new(cf)),
                        Err(_) => IoInner::Closed,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = r;
                    IoInner::Closed
                }
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::RawFd {
                fd,
                readable,
                writable,
                owned,
            } => {
                if *owned && *fd > 2 {
                    match self.effective_sysops().dup(*fd) {
                        Ok(new_fd) => IoInner::RawFd {
                            fd: new_fd,
                            readable: *readable,
                            writable: *writable,
                            owned: true,
                        },
                        Err(_) => IoInner::Closed,
                    }
                } else {
                    IoInner::RawFd {
                        fd: *fd,
                        readable: *readable,
                        writable: *writable,
                        owned: false,
                    }
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpListener(l) => match l.try_clone() {
                Ok(cl) => IoInner::TcpListener(cl),
                Err(_) => IoInner::Closed,
            },
            #[cfg(not(target_arch = "wasm32"))]
            IoInner::TcpStream(s) => match s.try_clone() {
                Ok(cs) => IoInner::TcpStream(cs),
                Err(_) => IoInner::Closed,
            },
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixListener(l) => match l.try_clone() {
                Ok(cl) => IoInner::UnixListener(cl),
                Err(_) => IoInner::Closed,
            },
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            IoInner::UnixStream(s) => match s.try_clone() {
                Ok(cs) => IoInner::UnixStream(cs),
                Err(_) => IoInner::Closed,
            },
        };
        let is_closed = matches!(inner, IoInner::Closed);
        Self {
            inner,
            lineno: self.lineno,
            eof: if is_closed { true } else { self.eof },
            autoflush: self.autoflush,
            binmode: self.binmode,
            utf8_layer: self.utf8_layer,
            crlf_layer: self.crlf_layer,
            layers: self.layers.clone(),
            name: self.name.clone(),
            mode: self.mode.clone(),
            pushback: if is_closed { String::new() } else { self.pushback.clone() },
            raw_buf: if is_closed { Vec::new() } else { self.raw_buf.clone() },
            raw_pos: if is_closed { 0 } else { self.raw_pos },
            raw_is_ascii: if is_closed { false } else { self.raw_is_ascii },
            is_eof_reached: if is_closed { true } else { self.is_eof_reached },
            had_read: self.had_read,
            in_memory_dirty: self.in_memory_dirty,
            read_chunk_cap: self.read_chunk_cap,
            last_bad_utf8_byte: self.last_bad_utf8_byte,
            #[cfg(not(target_arch = "wasm32"))]
            pending_perms: None,
            sysops: None,
        }
    }

    /// Read one record delimited by `irs` (`None` = slurp mode, `Some("")` = paragraph mode).
    #[inline(never)]
    pub fn read_record(&mut self, irs: Option<&str>) -> std::io::Result<Option<String>> {
        self.read_record_capped(irs, usize::MAX)
    }

    /// Bounded record reader rejecting records exceeding `max_str_bytes` mid-read with
    /// `ErrorKind::OutOfMemory` before allocating unbounded record buffers.
    #[inline(never)]
    pub fn read_record_capped(
        &mut self,
        irs: Option<&str>,
        max_str_bytes: usize,
    ) -> std::io::Result<Option<String>> {
        self.last_bad_utf8_byte = None;
        let oom_err = || {
            std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "Out of memory during string extend",
            )
        };
        // Slurp mode ($/ = undef)
        let Some(sep) = irs else {
            let was_eof = self.eof || self.is_eof_reached;
            let mut all = Vec::new();
            if self.raw_pos < self.raw_buf.len() {
                let rem = &self.raw_buf[self.raw_pos..];
                if rem.len() > max_str_bytes {
                    return Err(oom_err());
                }
                all.extend_from_slice(rem);
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            loop {
                let chunk = self.read_some(65536)?;
                if chunk.is_empty() {
                    break;
                }
                if all.len().saturating_add(chunk.len()) > max_str_bytes {
                    return Err(oom_err());
                }
                all.extend_from_slice(&chunk);
            }
            if all.is_empty() {
                if !was_eof && !self.had_read {
                    self.had_read = true;
                    self.lineno += 1; self.had_read = true;
                    self.eof = true;
                    self.is_eof_reached = true;
                    return Ok(Some(String::new()));
                }
                self.eof = true;
                self.is_eof_reached = true;
                return Ok(None);
            }
            self.had_read = true;
            self.lineno += 1; self.had_read = true;
            self.eof = true;
            self.is_eof_reached = true;
            return Ok(Some(self.decode_bytes_vec(all)));
        };

        let sep_owned: Vec<u8>;
        let sep_bytes: &[u8] = if self.is_raw_layer()
            && !sep.is_ascii()
            && sep.chars().all(|c| (c as u32) <= 0xFF)
        {
            sep_owned = sep.chars().map(|c| c as u8).collect();
            &sep_owned
        } else {
            sep.as_bytes()
        };
        let mut out = Vec::new();

        // Fast path for the 99% case: $/ = "\n"
        if sep_bytes == b"\n" {
            if self.raw_pos < self.raw_buf.len() {
                let avail = &self.raw_buf[self.raw_pos..];
                if let Some(pos) = memchr::memchr(b'\n', avail) {
                    let take = pos + 1;
                    if take > max_str_bytes {
                        return Err(oom_err());
                    }
                    let is_raw = self.is_raw_layer();
                    let crlf_layer = self.crlf_layer;
                    let s = Self::decode_bytes_slice_parts(
                        is_raw,
                        crlf_layer,
                        &mut self.last_bad_utf8_byte,
                        &self.raw_buf[self.raw_pos..self.raw_pos + take],
                    );
                    if s.len() > max_str_bytes {
                        return Err(oom_err());
                    }
                    self.raw_pos += take;
                    if self.raw_pos == self.raw_buf.len() {
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                        self.raw_is_ascii = false;
                    }
                    self.lineno += 1; self.had_read = true;
                    return Ok(Some(s));
                }
            }
        }

        // Paragraph mode ($/ = ""): skip leading '\n', read until "\n\n", consume trailing '\n's.
        if sep_bytes.is_empty() {
            loop {
                while self.raw_pos < self.raw_buf.len() && self.raw_buf[self.raw_pos] == b'\n' {
                    self.raw_pos += 1;
                }
                if self.raw_pos < self.raw_buf.len() {
                    break;
                }
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
                if self.is_eof_reached || self.fill_raw_buf()? == 0 {
                    self.eof = true;
                    return Ok(None);
                }
            }

            let mut prev_nl = false;
            loop {
                if self.raw_pos < self.raw_buf.len() {
                    let avail = &self.raw_buf[self.raw_pos..];
                    if prev_nl && avail[0] == b'\n' {
                        if out.len().saturating_add(1) > max_str_bytes {
                            return Err(oom_err());
                        }
                        out.push(b'\n');
                        self.raw_pos += 1;
                        if self.raw_pos == self.raw_buf.len() {
                            self.raw_buf.clear();
                            self.raw_pos = 0;
                            self.raw_is_ascii = false;
                        }
                        break;
                    }
                    if let Some(pos) = memchr::memchr(b'\n', avail) {
                        if pos + 1 < avail.len() {
                            if avail[pos + 1] == b'\n' {
                                if out.len().saturating_add(pos + 2) > max_str_bytes {
                                    return Err(oom_err());
                                }
                                out.extend_from_slice(&avail[..pos + 2]);
                                self.raw_pos += pos + 2;
                                if self.raw_pos == self.raw_buf.len() {
                                    self.raw_buf.clear();
                                    self.raw_pos = 0;
                                    self.raw_is_ascii = false;
                                }
                                break;
                            } else {
                                if out.len().saturating_add(pos + 1) > max_str_bytes {
                                    return Err(oom_err());
                                }
                                out.extend_from_slice(&avail[..pos + 1]);
                                self.raw_pos += pos + 1;
                                prev_nl = false;
                                continue;
                            }
                        } else {
                            if out.len().saturating_add(avail.len()) > max_str_bytes {
                                return Err(oom_err());
                            }
                            out.extend_from_slice(avail);
                            self.raw_buf.clear();
                            self.raw_pos = 0;
                            self.raw_is_ascii = false;
                            prev_nl = true;
                        }
                    } else {
                        if out.len().saturating_add(avail.len()) > max_str_bytes {
                            return Err(oom_err());
                        }
                        out.extend_from_slice(avail);
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                        self.raw_is_ascii = false;
                        prev_nl = false;
                    }
                }
                if self.is_eof_reached || self.fill_raw_buf()? == 0 {
                    self.eof = true;
                    self.lineno += 1; self.had_read = true;
                    return Ok(Some(self.decode_bytes_vec(out)));
                }
            }

            loop {
                while self.raw_pos < self.raw_buf.len() && self.raw_buf[self.raw_pos] == b'\n' {
                    self.raw_pos += 1;
                }
                if self.raw_pos < self.raw_buf.len() {
                    break;
                }
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
                if self.is_eof_reached || self.fill_raw_buf()? == 0 {
                    break;
                }
            }

            self.lineno += 1; self.had_read = true;
            return Ok(Some(self.decode_bytes_vec(out)));
        }

        match self.read_delimited_capped(sep_bytes, max_str_bytes)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(self.decode_bytes_vec(bytes))),
        }
    }

    #[inline(never)]
    fn read_delimited_capped(
        &mut self,
        sep: &[u8],
        max_str_bytes: usize,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let mut result = Vec::new();
        let oom_err = || {
            std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "Out of memory during string extend",
            )
        };
        loop {
            if self.raw_pos < self.raw_buf.len() {
                let avail = &self.raw_buf[self.raw_pos..];
                if let Some(pos) = find_subslice(avail, sep) {
                    let take = pos + sep.len();
                    if result.len().saturating_add(take) > max_str_bytes {
                        return Err(oom_err());
                    }
                    result.extend_from_slice(&avail[..take]);
                    self.raw_pos += take;
                    if self.raw_pos == self.raw_buf.len() {
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                        self.raw_is_ascii = false;
                    }
                    self.lineno += 1; self.had_read = true;
                    return Ok(Some(result));
                }
                if result.len().saturating_add(avail.len()) > max_str_bytes {
                    return Err(oom_err());
                }
                result.extend_from_slice(avail);
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }

            if self.is_eof_reached {
                self.eof = true;
                return if result.is_empty() {
                    Ok(None)
                } else {
                    self.lineno += 1; self.had_read = true;
                    Ok(Some(result))
                };
            }

            // Read next chunk into raw_buf (adaptive: 8 KB initial -> up to 64 KB on full reads)
            let chunk_size = self.next_chunk_size();
            if self.raw_buf.len() < chunk_size {
                self.raw_buf.resize(chunk_size, 0);
            }
            let policy: &dyn perlrs_sys::sysops::SysOps = match self.sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        let n = Self::read_inner_retry_with(&mut self.inner, &mut self.raw_buf, &SysOpsIoHost(policy))?;
            if n == 0 {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
                self.is_eof_reached = true;
                self.eof = true;
                return if result.is_empty() {
                    Ok(None)
                } else {
                    self.lineno += 1; self.had_read = true;
                    Ok(Some(result))
                };
            }
            self.record_chunk_fill(n, chunk_size);
            self.raw_buf.truncate(n);
            self.raw_pos = 0;
            self.raw_is_ascii = self.raw_buf.is_ascii();
        }
    }

    #[inline]
    fn next_chunk_size(&self) -> usize {
        match &self.inner {
            IoInner::InMemoryRead(c) => c
                .get_ref()
                .len()
                .saturating_sub(c.position() as usize)
                .clamp(1, 65536),
            _ => {
                if self.read_chunk_cap == 0 {
                    8192
                } else {
                    self.read_chunk_cap
                }
            }
        }
    }

    #[inline]
    fn record_chunk_fill(&mut self, _n: usize, _chunk_size: usize) {
        if !matches!(self.inner, IoInner::InMemoryRead(_)) && self.read_chunk_cap == 0 {
            self.read_chunk_cap = 8192;
        }
    }

    /// Refill `raw_buf` adaptively when empty. Returns bytes read (`0` on EOF).
    #[inline]
    pub fn fill_raw_buf(&mut self) -> std::io::Result<usize> {
        let chunk_size = self.next_chunk_size();
        if self.raw_buf.len() < chunk_size {
            self.raw_buf.resize(chunk_size, 0);
        }
        let policy: &dyn perlrs_sys::sysops::SysOps = match self.sysops.as_deref() {
            Some(s) => s,
            None => &perlrs_sys::sysops::DenyAllSysOps,
        };
        let n = Self::read_inner_retry_with(&mut self.inner, &mut self.raw_buf, &SysOpsIoHost(policy))?;
        if n == 0 {
            self.raw_buf.clear();
            self.raw_pos = 0;
            self.raw_is_ascii = false;
            self.is_eof_reached = true;
            self.eof = true;
        } else {
            self.record_chunk_fill(n, chunk_size);
            self.raw_buf.truncate(n);
            self.raw_pos = 0;
            self.raw_is_ascii = self.raw_buf.is_ascii();
        }
        Ok(n)
    }

    /// Fast line reader for `$/ = "\n"` writing directly into a caller-reused `String`.
    /// Returns `Ok(true)` if a line was read, `Ok(false)` on EOF.
    pub fn read_line_into(&mut self, dst: &mut String) -> std::io::Result<bool> {
        self.read_line_into_capped(dst, usize::MAX)
    }

    /// Bounded line reader for `$/ = "\n"` rejecting lines exceeding `max_str_bytes` mid-read
    /// with `ErrorKind::OutOfMemory` before allocating unbounded line buffers.
    pub fn read_line_into_capped(
        &mut self,
        dst: &mut String,
        max_str_bytes: usize,
    ) -> std::io::Result<bool> {
        dst.clear();
        self.last_bad_utf8_byte = None;
        if !self.crlf_layer && self.raw_pos < self.raw_buf.len() && self.raw_is_ascii {
            let avail = &self.raw_buf[self.raw_pos..];
            if let Some(pos) = memchr::memchr(b'\n', avail) {
                let take = pos + 1;
                if take > max_str_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "Out of memory during string extend",
                    ));
                }
                // SAFETY: `self.raw_is_ascii` guarantees all bytes in `self.raw_buf` are valid UTF-8.
                dst.push_str(unsafe { std::str::from_utf8_unchecked(&avail[..take]) });
                self.raw_pos += take;
                if self.raw_pos == self.raw_buf.len() {
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                    self.raw_is_ascii = false;
                }
                self.lineno += 1;
                self.had_read = true;
                return Ok(true);
            }
        }
        self.read_line_into_slow(dst, max_str_bytes)
    }

    #[cold]
    #[inline(never)]
    fn read_line_into_slow(
        &mut self,
        dst: &mut String,
        max_str_bytes: usize,
    ) -> std::io::Result<bool> {
        let mut pending_utf8 = [0u8; 4];
        let mut pending_len = 0usize;
        loop {
            if dst.len() > max_str_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "Out of memory during string extend",
                ));
            }
            if self.raw_pos < self.raw_buf.len() {
                if pending_len > 0 {
                    let avail = &self.raw_buf[self.raw_pos..];
                    let take_more = (4 - pending_len).min(avail.len());
                    let mut combined = [0u8; 4];
                    combined[..pending_len].copy_from_slice(&pending_utf8[..pending_len]);
                    combined[pending_len..pending_len + take_more]
                        .copy_from_slice(&avail[..take_more]);
                    let comb_slice = &combined[..pending_len + take_more];
                    match std::str::from_utf8(comb_slice) {
                        Ok(s) => {
                            if let Some(first_ch) = s.chars().next() {
                                let ch_len = first_ch.len_utf8();
                                dst.push(first_ch);
                                self.raw_pos += ch_len - pending_len;
                            }
                            pending_len = 0;
                        }
                        Err(e) => {
                            if e.valid_up_to() > 0 {
                                let valid = unsafe {
                                    std::str::from_utf8_unchecked(&comb_slice[..e.valid_up_to()])
                                };
                                if let Some(first_ch) = valid.chars().next() {
                                    let ch_len = first_ch.len_utf8();
                                    dst.push(first_ch);
                                    self.raw_pos += ch_len - pending_len;
                                }
                                pending_len = 0;
                            } else if let Some(elen) = e.error_len() {
                                if self.utf8_layer && self.last_bad_utf8_byte.is_none() {
                                    self.last_bad_utf8_byte = Some(comb_slice[0]);
                                }
                                dst.push('\u{FFFD}');
                                if elen < pending_len {
                                    pending_utf8.copy_within(elen..pending_len, 0);
                                    pending_len -= elen;
                                } else {
                                    self.raw_pos += elen - pending_len;
                                    pending_len = 0;
                                }
                            } else {
                                // Still incomplete after consuming all available bytes from this tiny chunk.
                                pending_utf8[pending_len..pending_len + take_more]
                                    .copy_from_slice(&avail[..take_more]);
                                pending_len += take_more;
                                self.raw_pos += take_more;
                            }
                        }
                    }
                    if self.raw_pos >= self.raw_buf.len() {
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                        self.raw_is_ascii = false;
                        continue;
                    }
                    if pending_len > 0 {
                        continue;
                    }
                }
                let avail = &self.raw_buf[self.raw_pos..];
                if let Some(pos) = memchr::memchr(b'\n', avail) {
                    let take = pos + 1;
                    if dst.len().saturating_add(take) > max_str_bytes {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::OutOfMemory,
                            "Out of memory during string extend",
                        ));
                    }
                    let is_raw = self.is_raw_layer();
                    let raw_is_ascii = self.raw_is_ascii;
                    Self::push_decoded_slice_parts(
                        raw_is_ascii,
                        is_raw,
                        &mut self.last_bad_utf8_byte,
                        dst,
                        &self.raw_buf[self.raw_pos..self.raw_pos + take],
                    );
                    if self.crlf_layer && dst.ends_with("\r\n") {
                        dst.truncate(dst.len() - 2);
                        dst.push('\n');
                    }
                    if dst.len() > max_str_bytes {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::OutOfMemory,
                            "Out of memory during string extend",
                        ));
                    }
                    self.raw_pos += take;
                    if self.raw_pos == self.raw_buf.len() {
                        self.raw_buf.clear();
                        self.raw_pos = 0;
                        self.raw_is_ascii = false;
                    }
                    self.lineno += 1; self.had_read = true;
                    return Ok(true);
                }
                if dst.len().saturating_add(avail.len()) > max_str_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "Out of memory during string extend",
                    ));
                }
                let is_raw = self.is_raw_layer();
                let raw_is_ascii = self.raw_is_ascii;
                let utf8_layer = self.utf8_layer;
                if raw_is_ascii || is_raw {
                    Self::push_decoded_slice_parts(
                        raw_is_ascii,
                        is_raw,
                        &mut self.last_bad_utf8_byte,
                        dst,
                        &self.raw_buf[self.raw_pos..],
                    );
                } else {
                    let mut rem = &self.raw_buf[self.raw_pos..];
                    while !rem.is_empty() {
                        match std::str::from_utf8(rem) {
                            Ok(s) => {
                                dst.push_str(s);
                                break;
                            }
                            Err(e) => {
                                if e.valid_up_to() > 0 {
                                    dst.push_str(unsafe {
                                        std::str::from_utf8_unchecked(&rem[..e.valid_up_to()])
                                    });
                                }
                                match e.error_len() {
                                    Some(elen) => {
                                        if utf8_layer && self.last_bad_utf8_byte.is_none() {
                                            self.last_bad_utf8_byte = Some(rem[e.valid_up_to()]);
                                        }
                                        dst.push('\u{FFFD}');
                                        rem = &rem[e.valid_up_to() + elen..];
                                    }
                                    None => {
                                        let tail = &rem[e.valid_up_to()..];
                                        pending_len = tail.len();
                                        pending_utf8[..pending_len].copy_from_slice(tail);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if dst.len() > max_str_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "Out of memory during string extend",
                    ));
                }
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            if self.is_eof_reached || self.fill_raw_buf()? == 0 {
                if pending_len > 0 {
                    if self.utf8_layer && self.last_bad_utf8_byte.is_none() {
                        self.last_bad_utf8_byte = Some(pending_utf8[0]);
                    }
                    dst.push('\u{FFFD}');
                }
                self.eof = true;
                if dst.is_empty() {
                    return Ok(false);
                }
                self.lineno += 1; self.had_read = true;
                return Ok(true);
            }
        }
    }

    /// Read up to `max_chars` UTF-8 characters on a `:utf8` handle, returning `(text, all_valid_utf8)`.
    pub fn read_n_utf8_chars(&mut self, max_chars: usize) -> std::io::Result<Option<(String, bool)>> {
        self.last_bad_utf8_byte = None;
        if max_chars == 0 {
            return Ok(None);
        }
        let mut out = String::new();
        let mut chars_read = 0usize;
        let mut all_valid = true;
        while chars_read < max_chars {
            if self.raw_pos >= self.raw_buf.len() {
                if self.is_eof_reached {
                    break;
                }
                let chunk = self.read_some((max_chars - chars_read).saturating_mul(4).max(4096).min(65536))?;
                if chunk.is_empty() {
                    self.is_eof_reached = true;
                    break;
                }
                self.raw_is_ascii = chunk.is_ascii();
                self.raw_buf = chunk;
                self.raw_pos = 0;
            }
            let avail = &self.raw_buf[self.raw_pos..];
            let b0 = avail[0];
            let need = if b0 < 0x80 {
                1
            } else if (b0 & 0xE0) == 0xC0 {
                2
            } else if (b0 & 0xF0) == 0xE0 {
                3
            } else if (b0 & 0xF8) == 0xF0 {
                4
            } else {
                1
            };
            if avail.len() < need && !self.is_eof_reached {
                let mut rem = avail.to_vec();
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
                while rem.len() < need && !self.is_eof_reached {
                    let extra = self.read_some(4096)?;
                    if extra.is_empty() {
                        self.is_eof_reached = true;
                        break;
                    }
                    rem.extend_from_slice(&extra);
                }
                self.raw_is_ascii = rem.is_ascii();
                self.raw_buf = rem;
                self.raw_pos = 0;
            }
            let avail = &self.raw_buf[self.raw_pos..];
            let take = need.min(avail.len());
            let slice = &avail[..take];
            if let Ok(s) = std::str::from_utf8(slice) {
                out.push_str(s);
                self.raw_pos += take;
            } else {
                all_valid = false;
                if self.last_bad_utf8_byte.is_none() {
                    self.last_bad_utf8_byte = Some(slice[0]);
                }
                out.push(slice[0] as char);
                self.raw_pos += 1;
            }
            if self.raw_pos == self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
                self.raw_is_ascii = false;
            }
            chars_read += 1;
        }
        if out.is_empty() {
            self.eof = true;
            return Ok(None);
        }
        self.lineno += 1; self.had_read = true;
        Ok(Some((out, all_valid)))
    }

    /// Read up to `max_bytes` raw bytes (or `max_bytes` UTF-8 chars when `:utf8` layer is active; used for `$/ = \N`).
    pub fn read_n_bytes(&mut self, max_bytes: usize) -> std::io::Result<Option<String>> {
        self.last_bad_utf8_byte = None;
        if max_bytes == 0 {
            return Ok(None);
        }
        if self.utf8_layer {
            return self.read_n_utf8_chars(max_bytes).map(|opt| opt.map(|(s, _)| s));
        }
        let mut out = Vec::with_capacity(max_bytes.min(65536));
        if self.crlf_layer {
            let out = self.read_some(max_bytes)?;
            if out.is_empty() {
                self.eof = true;
                return Ok(None);
            }
            self.lineno += 1; self.had_read = true;
            return Ok(Some(self.decode_bytes_vec(out)));
        }
        while out.len() < max_bytes {
            if self.raw_pos < self.raw_buf.len() {
                let avail = &self.raw_buf[self.raw_pos..];
                let need = max_bytes - out.len();
                let take = avail.len().min(need);
                out.extend_from_slice(&avail[..take]);
                self.raw_pos += take;
                if self.raw_pos == self.raw_buf.len() {
                    self.raw_buf.clear();
                    self.raw_pos = 0;
                    self.raw_is_ascii = false;
                }
                continue;
            }
            if self.is_eof_reached {
                break;
            }
            let chunk = self.read_some((max_bytes - out.len()).max(4096).min(65536))?;
            if chunk.is_empty() {
                self.is_eof_reached = true;
                break;
            }
            self.raw_is_ascii = chunk.is_ascii();
            self.raw_buf = chunk;
            self.raw_pos = 0;
        }
        if out.is_empty() {
            self.eof = true;
            return Ok(None);
        }
        self.lineno += 1; self.had_read = true;
        Ok(Some(self.decode_bytes_vec(out)))
    }
}

#[inline(never)]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() == 1 {
        return memchr::memchr(needle[0], haystack);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Fast open-addressed power-of-2 hash table keyed by 64-bit `TAG_SSTR` `Value`
/// (`Value::UNDEF` marks empty slots). 1 multiply + 1 load + 1 compare per lookup!
pub struct SmallKeyMap {
    slots: Vec<(Value, Value)>,
    mask: usize,
    shift: u32,
    len: usize,
    seed: u64,
}

impl SmallKeyMap {
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            slots: Vec::new(),
            mask: 0,
            shift: 64,
            len: 0,
            seed: 0x9E37_79B9_7F4A_7C15,
        }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        let p = cap.max(8).next_power_of_two();
        Self {
            slots: vec![(Value::UNDEF, Value::UNDEF); p],
            mask: p - 1,
            shift: 64 - p.trailing_zeros(),
            len: 0,
            seed: proc_hash_seed(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        self.slots
            .capacity()
            .saturating_mul(std::mem::size_of::<(Value, Value)>())
    }

    #[inline]
    fn hash_idx(&self, k: Value) -> usize {
        let seed = self.seed;
        ((k.to_bits() ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> self.shift) as usize
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = self.slots.len() * 2;
        let new_mask = new_cap - 1;
        let new_shift = 64 - new_cap.trailing_zeros();
        let seed = self.seed;
        let mut next = vec![(Value::UNDEF, Value::UNDEF); new_cap];
        for &(k, v) in &self.slots {
            if !k.is_undef() {
                let mut i =
                    ((k.to_bits() ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> new_shift) as usize;
                while !next[i].0.is_undef() {
                    i = (i + 1) & new_mask;
                }
                next[i] = (k, v);
            }
        }
        self.slots = next;
        self.mask = new_mask;
        self.shift = new_shift;
    }

    #[inline]
    pub fn get(&self, k: &Value) -> Option<&Value> {
        let mut i = self.hash_idx(*k);
        loop {
            let entry = unsafe { self.slots.get_unchecked(i) };
            if entry.0 == *k {
                return Some(&entry.1);
            }
            if entry.0.is_undef() {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn get_mut(&mut self, k: &Value) -> Option<&mut Value> {
        let mut i = self.hash_idx(*k);
        loop {
            let slot_k = unsafe { self.slots.get_unchecked(i).0 };
            if slot_k == *k {
                return Some(unsafe { &mut self.slots.get_unchecked_mut(i).1 });
            }
            if slot_k.is_undef() {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn insert_new(&mut self, i: usize, k: Value, v: Value) {
        let need_grow = if self.mask == 7 {
            self.len >= 6
        } else {
            (self.len + 1) * 12 >= (self.mask + 1) * 7
        };
        if need_grow {
            self.grow();
            let mut j = self.hash_idx(k);
            while !unsafe { self.slots.get_unchecked(j).0.is_undef() } {
                j = (j + 1) & self.mask;
            }
            unsafe { *self.slots.get_unchecked_mut(j) = (k, v); }
        } else {
            unsafe { *self.slots.get_unchecked_mut(i) = (k, v); }
        }
        self.len += 1;
    }

    #[inline]
    pub fn insert(&mut self, k: Value, v: Value) -> Option<Value> {
        let mut i = self.hash_idx(k);
        loop {
            let entry = unsafe { self.slots.get_unchecked_mut(i) };
            if entry.0 == k {
                let old = entry.1;
                entry.1 = v;
                return Some(old);
            }
            if entry.0.is_undef() {
                self.insert_new(i, k, v);
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    /// Single-probe increment/insert for `SmallKeyMap` (ZERO redundant re-hash on insert,
    /// grow check only on new-key insertion!). Returns old inline-int `Value` on success, `Value::UNDEF` on fallback.
    #[inline]
    pub fn try_inc_int(&mut self, kv: Value, delta: i64) -> Value {
        let mut i = self.hash_idx(kv);
        loop {
            let entry = unsafe { self.slots.get_unchecked_mut(i) };
            if entry.0 == kv {
                let old = entry.1;
                if let Some(ii) = old.as_inline_int() {
                    let next = ii + delta;
                    if (crate::value::INT48_MIN..=crate::value::INT48_MAX).contains(&next) {
                        let nv = Value::from_i48_unchecked(next);
                        entry.1 = nv;
                        return old;
                    }
                    return Value::UNDEF;
                } else if old.is_undef() {
                    let nv = Value::from_i48_unchecked(delta);
                    entry.1 = nv;
                    return Value::ZERO;
                }
                return Value::UNDEF;
            }
            if entry.0.is_undef() {
                let nv = Value::from_i48_unchecked(delta);
                self.insert_new(i, kv, nv);
                return Value::ZERO;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline(never)]
    pub fn remove(&mut self, k: &Value) -> Option<Value> {
        let mut i = self.hash_idx(*k);
        loop {
            let slot_k = self.slots[i].0;
            if slot_k == *k {
                let old = self.slots[i].1;
                self.slots[i] = (Value::UNDEF, Value::UNDEF);
                self.len -= 1;
                let mut j = (i + 1) & self.mask;
                while !self.slots[j].0.is_undef() {
                    let entry = self.slots[j];
                    self.slots[j] = (Value::UNDEF, Value::UNDEF);
                    let mut p = self.hash_idx(entry.0);
                    while !self.slots[p].0.is_undef() {
                        p = (p + 1) & self.mask;
                    }
                    self.slots[p] = entry;
                    j = (j + 1) & self.mask;
                }
                return Some(old);
            }
            if slot_k.is_undef() {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (Value, Value)> + '_ {
        self.slots.iter().copied().filter(|e| !e.0.is_undef())
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = Value> + '_ {
        self.slots.iter().filter(|e| !e.0.is_undef()).map(|e| e.0)
    }

    #[inline]
    pub fn values(&self) -> impl Iterator<Item = Value> + '_ {
        self.slots.iter().filter(|e| !e.0.is_undef()).map(|e| e.1)
    }

    #[cold]
    #[inline(never)]
    pub fn pop_any_from(&mut self, cursor: &mut usize) -> Option<Value> {
        if self.len == 0 {
            return None;
        }
        let n = self.slots.len();
        if *cursor >= n {
            *cursor = 0;
        }
        for _ in 0..2 {
            while *cursor < n {
                let k = self.slots[*cursor].0;
                if !k.is_undef() {
                    return self.remove(&k);
                }
                *cursor += 1;
            }
            *cursor = 0;
        }
        None
    }

    pub fn into_values(self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.len);
        for e in self.slots {
            if !e.0.is_undef() {
                out.push(e.1);
            }
        }
        out
    }
}

pub type MedKey = [u64; 2];

/// Branchless overlapping fixed-width copy for `len <= 24` (avoids `bl _memcpy` in hot loops).
#[inline(always)]
pub unsafe fn copy_short_bytes_le24(src: *const u8, dst: *mut u8, len: usize) {
    if len >= 16 {
        let a = std::ptr::read_unaligned(src as *const u64);
        let b = std::ptr::read_unaligned(src.add(8) as *const u64);
        let c = std::ptr::read_unaligned(src.add(len - 8) as *const u64);
        std::ptr::write_unaligned(dst as *mut u64, a);
        std::ptr::write_unaligned(dst.add(8) as *mut u64, b);
        std::ptr::write_unaligned(dst.add(len - 8) as *mut u64, c);
    } else if len >= 8 {
        let a = std::ptr::read_unaligned(src as *const u64);
        let b = std::ptr::read_unaligned(src.add(len - 8) as *const u64);
        std::ptr::write_unaligned(dst as *mut u64, a);
        std::ptr::write_unaligned(dst.add(len - 8) as *mut u64, b);
    } else if len >= 4 {
        let a = std::ptr::read_unaligned(src as *const u32);
        let b = std::ptr::read_unaligned(src.add(len - 4) as *const u32);
        std::ptr::write_unaligned(dst as *mut u32, a);
        std::ptr::write_unaligned(dst.add(len - 4) as *mut u32, b);
    } else if len >= 2 {
        let a = std::ptr::read_unaligned(src as *const u16);
        let b = std::ptr::read_unaligned(src.add(len - 2) as *const u16);
        std::ptr::write_unaligned(dst as *mut u16, a);
        std::ptr::write_unaligned(dst.add(len - 2) as *mut u16, b);
    } else if len == 1 {
        *dst = *src;
    }
}

#[inline(always)]
pub fn pack_med_key(s: &str) -> Option<MedKey> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len > 15 {
        return None;
    }
    let mut buf = [0u64; 2];
    unsafe {
        let dst = buf.as_mut_ptr() as *mut u8;
        *dst = (len + 1) as u8;
        copy_short_bytes_le24(bytes.as_ptr(), dst.add(1), len);
    }
    Some(buf)
}

#[inline(always)]
fn med_key_as_str(k: &MedKey) -> &str {
    unsafe {
        let p = k.as_ptr() as *const u8;
        let len = (*p).saturating_sub(1) as usize;
        std::str::from_utf8_unchecked(std::slice::from_raw_parts(p.add(1), len))
    }
}

#[inline]
pub fn unpack_med_key(k: MedKey) -> String {
    med_key_as_str(&k).to_owned()
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MedSlot {
    key: MedKey,
    val: Value,
}

/// Fast open-addressed power-of-2 hash table keyed by inline 16-byte `MedKey` (<= 15 UTF-8 bytes;
/// `key[0] == 0` = empty). Exact 24-byte slot, zero heap `String` per key!
pub struct MedKeyMap {
    slots: Vec<MedSlot>,
    mask: usize,
    shift: u32,
    len: usize,
    seed: u64,
    last_idx: std::cell::Cell<usize>,
}

impl MedKeyMap {
    #[inline(always)]
    pub const fn empty() -> Self {
        Self {
            slots: Vec::new(),
            mask: 0,
            shift: 64,
            len: 0,
            seed: 0x9E37_79B9_7F4A_7C15,
            last_idx: std::cell::Cell::new(0),
        }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        let p = cap.max(8).next_power_of_two();
        Self {
            slots: vec![MedSlot { key: [0, 0], val: Value::UNDEF }; p],
            mask: p - 1,
            shift: 64 - p.trailing_zeros(),
            len: 0,
            seed: proc_hash_seed(),
            last_idx: std::cell::Cell::new(0),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        self.slots
            .capacity()
            .saturating_mul(std::mem::size_of::<MedSlot>())
    }

    #[inline(always)]
    fn hash_idx_key(&self, k: MedKey) -> usize {
        let seed = self.seed;
        (((k[0] ^ seed) ^ (k[1] ^ seed.rotate_left(31)).wrapping_mul(0x517c_c1b7_2722_0a95))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            >> self.shift) as usize
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = self.slots.len() * 2;
        let new_mask = new_cap - 1;
        let new_shift = 64 - new_cap.trailing_zeros();
        let seed = self.seed;
        let mut next = vec![MedSlot { key: [0, 0], val: Value::UNDEF }; new_cap];
        for &e in &self.slots {
            if e.key[0] != 0 {
                let mut i = (((e.key[0] ^ seed)
                    ^ (e.key[1] ^ seed.rotate_left(31)).wrapping_mul(0x517c_c1b7_2722_0a95))
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    >> new_shift) as usize;
                while next[i].key[0] != 0 {
                    i = (i + 1) & new_mask;
                }
                next[i] = e;
            }
        }
        self.slots = next;
        self.mask = new_mask;
        self.shift = new_shift;
        self.last_idx.set(0);
    }

    #[inline]
    pub fn get(&self, k: MedKey) -> Option<&Value> {
        let mut i = self.hash_idx_key(k);
        loop {
            let entry = unsafe { self.slots.get_unchecked(i) };
            if entry.key == k {
                self.last_idx.set(i);
                return Some(&entry.val);
            }
            if entry.key[0] == 0 {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn get_mut(&mut self, k: MedKey) -> Option<&mut Value> {
        let mru = self.last_idx.get();
        let mru_hit = unsafe { self.slots.get_unchecked(mru).key == k };
        if mru_hit {
            return Some(unsafe { &mut self.slots.get_unchecked_mut(mru).val });
        }
        let mut i = self.hash_idx_key(k);
        loop {
            let slot_k = unsafe { self.slots.get_unchecked(i).key };
            if slot_k == k {
                self.last_idx.set(i);
                return Some(unsafe { &mut self.slots.get_unchecked_mut(i).val });
            }
            if slot_k[0] == 0 {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn insert_new(&mut self, i: usize, k: MedKey, v: Value, update_mru: bool) {
        let need_grow = if self.mask == 7 {
            self.len >= 6
        } else {
            (self.len + 1) * 10 >= (self.mask + 1) * 7
        };
        if need_grow {
            self.grow();
            let mut j = self.hash_idx_key(k);
            while unsafe { self.slots.get_unchecked(j).key[0] != 0 } {
                j = (j + 1) & self.mask;
            }
            unsafe { *self.slots.get_unchecked_mut(j) = MedSlot { key: k, val: v }; }
            if update_mru {
                self.last_idx.set(j);
            }
        } else {
            unsafe { *self.slots.get_unchecked_mut(i) = MedSlot { key: k, val: v }; }
            if update_mru {
                self.last_idx.set(i);
            }
        }
        self.len += 1;
    }

    #[inline]
    pub fn insert(&mut self, k: MedKey, v: Value) -> Option<Value> {
        let mru = self.last_idx.get();
        {
            let me = unsafe { self.slots.get_unchecked_mut(mru) };
            if me.key == k {
                let old = me.val;
                me.val = v;
                return Some(old);
            }
        }
        let mut i = self.hash_idx_key(k);
        loop {
            let entry = unsafe { self.slots.get_unchecked_mut(i) };
            if entry.key == k {
                let old = entry.val;
                entry.val = v;
                self.last_idx.set(i);
                return Some(old);
            }
            if entry.key[0] == 0 {
                self.insert_new(i, k, v, true);
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub fn try_inc_int(&mut self, k: MedKey, delta: i64) -> Value {
        let mut i = self.hash_idx_key(k);
        loop {
            let entry = unsafe { self.slots.get_unchecked_mut(i) };
            if entry.key == k {
                let old = entry.val;
                if let Some(ii) = old.as_inline_int() {
                    let next = ii + delta;
                    if (crate::value::INT48_MIN..=crate::value::INT48_MAX).contains(&next) {
                        let nv = Value::from_i48_unchecked(next);
                        entry.val = nv;
                        return old;
                    }
                    return Value::UNDEF;
                } else if old.is_undef() {
                    let nv = Value::from_i48_unchecked(delta);
                    entry.val = nv;
                    return Value::ZERO;
                }
                return Value::UNDEF;
            }
            if entry.key[0] == 0 {
                let nv = Value::from_i48_unchecked(delta);
                self.insert_new(i, k, nv, false);
                return Value::ZERO;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline(never)]
    pub fn remove(&mut self, k: MedKey) -> Option<Value> {
        let mut i = self.hash_idx_key(k);
        loop {
            let slot_k = self.slots[i].key;
            if slot_k == k {
                let old = self.slots[i].val;
                self.slots[i] = MedSlot { key: [0, 0], val: Value::UNDEF };
                self.len -= 1;
                let mut j = (i + 1) & self.mask;
                while self.slots[j].key[0] != 0 {
                    let entry = self.slots[j];
                    self.slots[j] = MedSlot { key: [0, 0], val: Value::UNDEF };
                    let mut p = self.hash_idx_key(entry.key);
                    while self.slots[p].key[0] != 0 {
                        p = (p + 1) & self.mask;
                    }
                    self.slots[p] = entry;
                    j = (j + 1) & self.mask;
                }
                self.last_idx.set(0);
                return Some(old);
            }
            if slot_k[0] == 0 {
                return None;
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (MedKey, Value)> + '_ {
        self.slots
            .iter()
            .filter(|e| e.key[0] != 0)
            .map(|e| (e.key, e.val))
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = MedKey> + '_ {
        self.slots
            .iter()
            .filter(|e| e.key[0] != 0)
            .map(|e| e.key)
    }

    #[inline]
    pub fn values(&self) -> impl Iterator<Item = Value> + '_ {
        self.slots.iter().filter(|e| e.key[0] != 0).map(|e| e.val)
    }

    #[cold]
    #[inline(never)]
    pub fn pop_any_from(&mut self, cursor: &mut usize) -> Option<Value> {
        if self.len == 0 {
            return None;
        }
        let n = self.slots.len();
        if *cursor >= n {
            *cursor = 0;
        }
        for _ in 0..2 {
            while *cursor < n {
                let k = self.slots[*cursor].key;
                if k[0] != 0 {
                    return self.remove(k);
                }
                *cursor += 1;
            }
            *cursor = 0;
        }
        None
    }

    #[inline(never)]
    pub fn into_values(self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.len);
        for e in self.slots {
            if e.key[0] != 0 {
                out.push(e.val);
            }
        }
        out
    }
}

/// Fast unaligned word-at-a-time byte equality check (avoids `bl _bcmp` in hot hash loops).
#[inline(always)]
unsafe fn bytes_eq_fast(a: *const u8, b: *const u8, len: usize) -> bool {
    if len <= 24 {
        if len >= 16 {
            let d0 = std::ptr::read_unaligned(a as *const u64)
                ^ std::ptr::read_unaligned(b as *const u64);
            let d1 = std::ptr::read_unaligned(a.add(8) as *const u64)
                ^ std::ptr::read_unaligned(b.add(8) as *const u64);
            let d2 = std::ptr::read_unaligned(a.add(len - 8) as *const u64)
                ^ std::ptr::read_unaligned(b.add(len - 8) as *const u64);
            (d0 | d1 | d2) == 0
        } else if len >= 8 {
            let d0 = std::ptr::read_unaligned(a as *const u64)
                ^ std::ptr::read_unaligned(b as *const u64);
            let d1 = std::ptr::read_unaligned(a.add(len - 8) as *const u64)
                ^ std::ptr::read_unaligned(b.add(len - 8) as *const u64);
            (d0 | d1) == 0
        } else if len >= 4 {
            std::ptr::read_unaligned(a as *const u32) == std::ptr::read_unaligned(b as *const u32)
                && std::ptr::read_unaligned(a.add(len - 4) as *const u32)
                    == std::ptr::read_unaligned(b.add(len - 4) as *const u32)
        } else if len >= 2 {
            std::ptr::read_unaligned(a as *const u16) == std::ptr::read_unaligned(b as *const u16)
                && std::ptr::read_unaligned(a.add(len - 2) as *const u16)
                    == std::ptr::read_unaligned(b.add(len - 2) as *const u16)
        } else if len == 1 {
            *a == *b
        } else {
            true
        }
    } else {
        let mut off = 0usize;
        while off + 8 <= len {
            if std::ptr::read_unaligned(a.add(off) as *const u64)
                != std::ptr::read_unaligned(b.add(off) as *const u64)
            {
                return false;
            }
            off += 8;
        }
        std::ptr::read_unaligned(a.add(len - 8) as *const u64)
            == std::ptr::read_unaligned(b.add(len - 8) as *const u64)
    }
}

/// Fast unrolled CSPRNG-seeded byte hasher returning a guaranteed non-zero 64-bit hash (`h | 1`).
#[inline(always)]
fn hash_bytes_fast(b: &[u8], seed: u64) -> u64 {
    let len = b.len();
    let p = b.as_ptr();
    unsafe {
        if len <= 24 {
            if len >= 16 {
                let w0 = std::ptr::read_unaligned(p as *const u64) ^ seed;
                let w1 = std::ptr::read_unaligned(p.add(8) as *const u64) ^ seed.rotate_left(19);
                let w2 =
                    std::ptr::read_unaligned(p.add(len - 8) as *const u64) ^ seed.rotate_left(37);
                let mut h = (w0 ^ w1.rotate_left(23)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                h = (h ^ w2 ^ (len as u64)).wrapping_mul(0xff51_afd7_ed55_8ccd);
                return (h ^ (h >> 33)) | 1;
            } else if len >= 8 {
                let w0 = std::ptr::read_unaligned(p as *const u64) ^ seed;
                let w1 =
                    std::ptr::read_unaligned(p.add(len - 8) as *const u64) ^ seed.rotate_left(29);
                let mut h = (w0 ^ (len as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                h = (h ^ w1).wrapping_mul(0xff51_afd7_ed55_8ccd);
                return (h ^ (h >> 33)) | 1;
            }
            let mut h =
                ((len as u64) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517c_c1b7_2722_0a95;
            if len >= 4 {
                let w0 = std::ptr::read_unaligned(p as *const u32) as u64;
                let w1 = std::ptr::read_unaligned(p.add(len - 4) as *const u32) as u64;
                h = (h ^ w0 ^ (w1 << 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            } else {
                for i in 0..len {
                    h = (h ^ (*p.add(i) as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                }
            }
            h ^= h >> 33;
            h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
            h ^= h >> 33;
            h | 1
        } else {
            let mut h =
                ((len as u64) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517c_c1b7_2722_0a95;
            let mut off = 0usize;
            while off + 8 <= len {
                let w = std::ptr::read_unaligned(p.add(off) as *const u64);
                h = (h ^ w).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                off += 8;
            }
            if off < len {
                let w = std::ptr::read_unaligned(p.add(len - 8) as *const u64);
                h = (h ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
            }
            h ^= h >> 33;
            h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
            h ^= h >> 33;
            h | 1
        }
    }
}

#[inline(always)]
fn hash_bytes_fast32(b: &[u8], seed: u64) -> u32 {
    let h = hash_bytes_fast(b, seed);
    ((h ^ (h >> 32)) as u32) | 1
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ArenaSlot {
    hash32: u32,
    off: u32,
    val: Value,
}

#[inline(always)]
unsafe fn arena_entry_eq(arena_ptr: *const u8, off: u32, kb: &[u8]) -> bool {
    let p = arena_ptr.add(off as usize);
    let klen = kb.len();
    let tag = *p as usize;
    if klen < 255 {
        tag == klen && bytes_eq_fast(p.add(1), kb.as_ptr(), klen)
    } else {
        if tag != 255 {
            return false;
        }
        let len = std::ptr::read_unaligned(p.add(1) as *const u32) as usize;
        len == klen && bytes_eq_fast(p.add(5), kb.as_ptr(), klen)
    }
}

#[inline(always)]
unsafe fn arena_entry_parts<'a>(arena: &'a [u8], off: u32) -> (&'a str, usize) {
    let p = arena.as_ptr().add(off as usize);
    let tag = *p as usize;
    if tag < 255 {
        let s = std::str::from_utf8_unchecked(std::slice::from_raw_parts(p.add(1), tag));
        (s, 1 + tag)
    } else {
        let len = std::ptr::read_unaligned(p.add(1) as *const u32) as usize;
        let s = std::str::from_utf8_unchecked(std::slice::from_raw_parts(p.add(5), len));
        (s, 5 + len)
    }
}

/// General arena-backed open-addressed hash table for arbitrary-length UTF-8 string keys
/// (`hash32 == 0` = empty). Compact 16-byte slot, zero per-key heap `String` allocations.
pub struct ArenaStrMap {
    slots: Vec<ArenaSlot>,
    arena: Vec<u8>,
    mask: usize,
    shift: u32,
    len: usize,
    dead_bytes: usize,
    seed: u64,
}

impl ArenaStrMap {
    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        let p = cap.max(8).next_power_of_two();
        Self {
            slots: vec![ArenaSlot { hash32: 0, off: 0, val: Value::UNDEF }; p],
            arena: Vec::new(),
            mask: p - 1,
            shift: 64 - p.trailing_zeros(),
            len: 0,
            dead_bytes: 0,
            seed: proc_hash_seed(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        self.slots
            .capacity()
            .saturating_mul(std::mem::size_of::<ArenaSlot>())
            .saturating_add(self.arena.capacity())
    }

    #[inline(always)]
    fn idx(&self, h32: u32) -> usize {
        ((h32 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> self.shift) as usize
    }

    #[inline(always)]
    fn slot_eq(&self, e: ArenaSlot, h32: u32, kb: &[u8]) -> bool {
        if e.hash32 != h32 {
            return false;
        }
        unsafe { arena_entry_eq(self.arena.as_ptr(), e.off, kb) }
    }

    #[inline]
    fn alloc_key_bytes(&mut self, kb: &[u8]) -> Option<u32> {
        let extra: usize = if kb.len() < 255 { 1 } else { 5 };
        let need = extra.checked_add(kb.len())?;
        if self.arena.len().saturating_add(need) > u32::MAX as usize {
            self.compact_arena();
        }
        if self.arena.len().saturating_add(need) > u32::MAX as usize {
            return None;
        }
        if self.arena.try_reserve(need).is_err() {
            return None;
        }
        let off = self.arena.len() as u32;
        if kb.len() < 255 {
            self.arena.push(kb.len() as u8);
        } else {
            self.arena.push(255u8);
            self.arena.extend_from_slice(&(kb.len() as u32).to_le_bytes());
        }
        self.arena.extend_from_slice(kb);
        Some(off)
    }

    #[cold]
    #[inline(never)]
    fn compact_arena(&mut self) {
        let mut next = Vec::with_capacity(self.arena.len().saturating_sub(self.dead_bytes));
        for e in &mut self.slots {
            if e.hash32 != 0 {
                let start = e.off as usize;
                let total_len = unsafe {
                    let p = self.arena.as_ptr().add(start);
                    let tag = *p as usize;
                    if tag < 255 {
                        1 + tag
                    } else {
                        5 + std::ptr::read_unaligned(p.add(1) as *const u32) as usize
                    }
                };
                let new_off = next.len() as u32;
                next.extend_from_slice(&self.arena[start..start + total_len]);
                e.off = new_off;
            }
        }
        self.arena = next;
        self.dead_bytes = 0;
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = self.slots.len() * 2;
        let new_mask = new_cap - 1;
        let new_shift = 64 - new_cap.trailing_zeros();
        let mut next = vec![ArenaSlot { hash32: 0, off: 0, val: Value::UNDEF }; new_cap];
        for &e in &self.slots {
            if e.hash32 != 0 {
                let mut i = ((e.hash32 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> new_shift)
                    as usize;
                while next[i].hash32 != 0 {
                    i = (i + 1) & new_mask;
                }
                next[i] = e;
            }
        }
        self.slots = next;
        self.mask = new_mask;
        self.shift = new_shift;
        if self.dead_bytes > 0 {
            self.compact_arena();
        }
    }

    #[inline]
    pub fn get(&self, k: &str) -> Option<&Value> {
        let kb = k.as_bytes();
        let h32 = hash_bytes_fast32(kb, self.seed);
        let mut i = self.idx(h32);
        loop {
            let entry = unsafe { *self.slots.get_unchecked(i) };
            if entry.hash32 == 0 {
                return None;
            }
            if self.slot_eq(entry, h32, kb) {
                return Some(unsafe { &self.slots.get_unchecked(i).val });
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn get_mut(&mut self, k: &str) -> Option<&mut Value> {
        let kb = k.as_bytes();
        let h32 = hash_bytes_fast32(kb, self.seed);
        let mut i = self.idx(h32);
        loop {
            let entry = unsafe { *self.slots.get_unchecked(i) };
            if entry.hash32 == 0 {
                return None;
            }
            if self.slot_eq(entry, h32, kb) {
                return Some(unsafe { &mut self.slots.get_unchecked_mut(i).val });
            }
            i = (i + 1) & self.mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn insert_new(&mut self, i: usize, h32: u32, kb: &[u8], v: Value) -> bool {
        if (self.len + 1) * 4 >= (self.mask + 1) * 3 {
            self.grow();
            let Some(off) = self.alloc_key_bytes(kb) else {
                return false;
            };
            let mut j = self.idx(h32);
            while unsafe { self.slots.get_unchecked(j).hash32 != 0 } {
                j = (j + 1) & self.mask;
            }
            unsafe {
                *self.slots.get_unchecked_mut(j) = ArenaSlot { hash32: h32, off, val: v };
            }
        } else {
            let Some(off) = self.alloc_key_bytes(kb) else {
                return false;
            };
            unsafe {
                *self.slots.get_unchecked_mut(i) = ArenaSlot { hash32: h32, off, val: v };
            }
        }
        self.len += 1;
        true
    }

    #[inline]
    pub fn insert(&mut self, k: &str, v: Value) -> Option<Value> {
        let kb = k.as_bytes();
        let h32 = hash_bytes_fast32(kb, self.seed);
        let mut i = self.idx(h32);
        loop {
            let entry = unsafe { *self.slots.get_unchecked(i) };
            if entry.hash32 == 0 {
                let _ = self.insert_new(i, h32, kb, v);
                return None;
            }
            if self.slot_eq(entry, h32, kb) {
                let slot = unsafe { self.slots.get_unchecked_mut(i) };
                let old = slot.val;
                slot.val = v;
                return Some(old);
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub fn try_inc_int(&mut self, k: &str, delta: i64) -> Value {
        let kb = k.as_bytes();
        let h32 = hash_bytes_fast32(kb, self.seed);
        let mask = self.mask;
        let mut i = self.idx(h32);
        let slots_ptr = self.slots.as_mut_ptr();
        let arena_ptr = self.arena.as_ptr();
        loop {
            let slot = unsafe { &mut *slots_ptr.add(i) };
            let sh = slot.hash32;
            if sh == 0 {
                let nv = Value::from_i48_unchecked(delta);
                if self.insert_new(i, h32, kb, nv) {
                    return Value::ZERO;
                }
                return Value::UNDEF;
            }
            if sh == h32 && unsafe { arena_entry_eq(arena_ptr, slot.off, kb) } {
                let old = slot.val;
                if let Some(ii) = old.as_inline_int() {
                    let next = ii + delta;
                    if (crate::value::INT48_MIN..=crate::value::INT48_MAX).contains(&next) {
                        let nv = Value::from_i48_unchecked(next);
                        slot.val = nv;
                        return old;
                    }
                    return Value::UNDEF;
                } else if old.is_undef() {
                    let nv = Value::from_i48_unchecked(delta);
                    slot.val = nv;
                    return Value::ZERO;
                }
                return Value::UNDEF;
            }
            i = (i + 1) & mask;
        }
    }

    pub fn remove(&mut self, k: &str) -> Option<Value> {
        let kb = k.as_bytes();
        let h32 = hash_bytes_fast32(kb, self.seed);
        let mut i = self.idx(h32);
        loop {
            let entry = self.slots[i];
            if entry.hash32 == 0 {
                return None;
            }
            if self.slot_eq(entry, h32, kb) {
                let old = entry.val;
                let removed_len = unsafe { arena_entry_parts(&self.arena, entry.off).1 };
                self.slots[i] = ArenaSlot { hash32: 0, off: 0, val: Value::UNDEF };
                self.len -= 1;
                self.dead_bytes += removed_len;
                let mut j = (i + 1) & self.mask;
                while self.slots[j].hash32 != 0 {
                    let moved = self.slots[j];
                    self.slots[j] = ArenaSlot { hash32: 0, off: 0, val: Value::UNDEF };
                    let mut p = self.idx(moved.hash32);
                    while self.slots[p].hash32 != 0 {
                        p = (p + 1) & self.mask;
                    }
                    self.slots[p] = moved;
                    j = (j + 1) & self.mask;
                }
                if self.arena.len() > 4096 && self.dead_bytes * 2 >= self.arena.len() {
                    self.compact_arena();
                }
                return Some(old);
            }
            i = (i + 1) & self.mask;
        }
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&str, Value)> + '_ {
        self.slots.iter().filter(|e| e.hash32 != 0).map(|e| {
            let (s, _) = unsafe { arena_entry_parts(&self.arena, e.off) };
            (s, e.val)
        })
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &str> + '_ {
        self.slots.iter().filter(|e| e.hash32 != 0).map(|e| {
            unsafe { arena_entry_parts(&self.arena, e.off).0 }
        })
    }

    #[inline]
    pub fn values(&self) -> impl Iterator<Item = Value> + '_ {
        self.slots.iter().filter(|e| e.hash32 != 0).map(|e| e.val)
    }

    #[cold]
    #[inline(never)]
    pub fn pop_any_from(&mut self, cursor: &mut usize) -> Option<Value> {
        if self.len == 0 {
            return None;
        }
        let n = self.slots.len();
        if *cursor >= n {
            *cursor = 0;
        }
        for _ in 0..2 {
            while *cursor < n {
                if self.slots[*cursor].hash32 != 0 {
                    let k = unsafe { arena_entry_parts(&self.arena, self.slots[*cursor].off).0 }.to_owned();
                    return self.remove(&k);
                }
                *cursor += 1;
            }
            *cursor = 0;
        }
        None
    }

    pub fn into_values(self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.len);
        for e in self.slots {
            if e.hash32 != 0 {
                out.push(e.val);
            }
        }
        out
    }
}

// =========================================================================
// Global PerlHash Seed & Key Perturbation Config (PERL_HASH_SEED / PERL_PERTURB_KEYS)
// Zero overhead on hash lookups/inserts: applied only during key/value iteration.
// =========================================================================

static HASH_SEED_CONFIGURED: AtomicBool = AtomicBool::new(false);
static HASH_SEED_VAL: PortableAtomicU64 = PortableAtomicU64::new(0);
static HASH_PERTURB_MODE: AtomicU8 = AtomicU8::new(1);
static HASH_RANDOM_SALT: PortableAtomicU64 = PortableAtomicU64::new(0);
static PROC_HASH_SEED: PortableAtomicU64 = PortableAtomicU64::new(0);

#[inline(always)]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[cold]
#[inline(never)]
fn gen_hash_random_salt() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static COUNTER: PortableAtomicU64 = PortableAtomicU64::new(1);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    // Rust std `RandomState::new()` draws fresh OS CSPRNG entropy directly via
    // getrandom/SecRandomCopyBytes/arc4random without opening `/dev/urandom`.
    let rs1 = RandomState::new();
    let mut h1 = rs1.build_hasher();
    h1.write_u64(c);
    let s1 = h1.finish();
    let rs2 = RandomState::new();
    let mut h2 = rs2.build_hasher();
    h2.write_u64(s1 ^ c.rotate_left(29));
    let s2 = h2.finish();
    mix64(s1 ^ s2.rotate_left(17))
}

#[cold]
#[inline(never)]
fn init_proc_hash_seed() -> u64 {
    if !HASH_SEED_CONFIGURED.load(Ordering::Acquire) {
        ensure_hash_seed_config_cold();
    }
    let existing = PROC_HASH_SEED.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let mut candidate = gen_hash_random_salt();
    if candidate == 0 {
        candidate = 0x9E37_79B9_7F4A_7C15;
    }
    match PROC_HASH_SEED.compare_exchange(
        0,
        candidate,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => candidate,
        Err(existing) => existing,
    }
}

#[inline(always)]
fn proc_hash_seed() -> u64 {
    let s = PROC_HASH_SEED.load(Ordering::Acquire);
    if s != 0 {
        s
    } else {
        init_proc_hash_seed()
    }
}

/// Returns the active non-zero per-process hash table seed (honoring `PERL_HASH_SEED`
/// and `set_hash_seed_config`).
#[inline]
pub fn active_table_hash_seed() -> u64 {
    proc_hash_seed()
}

/// Configure global `PerlHash` key-iteration seed, table hash seed, and perturbation mode:
/// - `perturb_mode == 0`: disabled / deterministic for `seed` (`seed == 0` uses natural order)
/// - `perturb_mode == 1`: random per-run perturbation (independent of repeated `PERL_HASH_SEED`)
/// - `perturb_mode == 2`: deterministic permutation derived solely from `seed`
#[cold]
#[inline(never)]
pub fn set_hash_seed_config(seed: u64, perturb_mode: u8) {
    let mode = if perturb_mode <= 2 { perturb_mode } else { 2 };
    HASH_SEED_VAL.store(seed, Ordering::Relaxed);
    HASH_PERTURB_MODE.store(mode, Ordering::Relaxed);
    if mode == 1 {
        HASH_RANDOM_SALT.store(gen_hash_random_salt(), Ordering::Relaxed);
    } else {
        HASH_RANDOM_SALT.store(0, Ordering::Relaxed);
    }
    let table_seed = if seed != 0 || mode != 1 {
        let m = mix64(seed ^ 0x9E37_79B9_7F4A_7C15);
        if m == 0 { 1 } else { m }
    } else {
        let r = gen_hash_random_salt();
        if r == 0 { 0x9E37_79B9_7F4A_7C15 } else { r }
    };
    PROC_HASH_SEED.store(table_seed, Ordering::Release);
    HASH_SEED_CONFIGURED.store(true, Ordering::Release);
}

/// Return the active `(seed, perturb_mode)` configuration, lazily initializing from
/// `PERL_HASH_SEED` / `PERL_PERTURB_KEYS` if `set_hash_seed_config` has not been called.
#[cold]
#[inline(never)]
pub fn hash_seed_config() -> (u64, u8) {
    if !HASH_SEED_CONFIGURED.load(Ordering::Acquire) {
        ensure_hash_seed_config_cold();
    }
    (
        HASH_SEED_VAL.load(Ordering::Relaxed),
        HASH_PERTURB_MODE.load(Ordering::Relaxed),
    )
}

#[cold]
#[inline(never)]
fn ensure_hash_seed_config_cold() {
    // Never read host `std::env::var` directly from core GC (which would bypass
    // `SysOps` sandboxing). CLI startup applies `PERL_HASH_SEED` / `PERL_PERTURB_KEYS`
    // via `set_hash_seed_config` only when permitted by `cfg.sysops`.
    #[cfg(not(target_arch = "wasm32"))]
    {
        set_hash_seed_config(gen_hash_random_salt(), 1);
    }
    #[cfg(target_arch = "wasm32")]
    {
        // Derive a non-static runtime seed on wasm32 by mixing monotonic counter +
        // stack/heap addresses + SplitMix64 (hosts can also inject cryptographic
        // entropy via `wasm_seed_hash`).
        static WASM_SEED_CTR: PortableAtomicU64 = PortableAtomicU64::new(1);
        let c = WASM_SEED_CTR.fetch_add(1, Ordering::Relaxed);
        let stack_addr = (&c as *const u64) as usize as u64;
        let boxed = Box::new(c ^ stack_addr);
        let heap_addr = (&*boxed as *const u64) as usize as u64;
        let seed = mix64(
            c.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ stack_addr.rotate_left(17)
                ^ heap_addr.rotate_left(33),
        );
        set_hash_seed_config(seed, 1);
    }
}

#[inline]
fn active_iter_seed() -> Option<u64> {
    if !HASH_SEED_CONFIGURED.load(Ordering::Acquire) {
        ensure_hash_seed_config_cold();
    }
    let mode = HASH_PERTURB_MODE.load(Ordering::Relaxed);
    let seed = HASH_SEED_VAL.load(Ordering::Relaxed);
    match mode {
        0 => {
            if seed == 0 {
                None
            } else {
                Some(mix64(seed ^ 0xA076_1D64_78BD_642F))
            }
        }
        1 => {
            let salt = HASH_RANDOM_SALT.load(Ordering::Relaxed);
            Some(mix64(seed ^ salt ^ 0xE703_7ED1_A0B4_28DB))
        }
        _ => Some(mix64(seed ^ 0x8EBC_6AF0_9C88_C6E3)),
    }
}

/// Bijective traversal over `0..n` (for power-of-two `n >= 1`) with zero allocations.
#[inline]
fn for_each_bucket_idx(n: usize, iter_seed: Option<u64>, mut f: impl FnMut(usize)) {
    match iter_seed {
        None => {
            for idx in 0..n {
                f(idx);
            }
        }
        Some(seed) => {
            let mask = n - 1;
            let start = (seed as usize) & mask;
            let stride = (((seed >> 17) as usize) | 1) & mask;
            let xor_mask = ((seed >> 33) as usize) & mask;
            let mul2 = (((seed >> 49) as usize) | 1) & mask;
            let mut cur = start;
            for _ in 0..n {
                let idx = ((cur ^ xor_mask).wrapping_mul(mul2)) & mask;
                f(idx);
                cur = cur.wrapping_add(stride) & mask;
            }
        }
    }
}

/// Bijective traversal over `0..len` for `PerlHash::Small` (`len <= 4`).
#[inline]
fn for_each_small_idx(len: usize, iter_seed: Option<u64>, mut f: impl FnMut(usize)) {
    if len <= 1 {
        if len == 1 {
            f(0);
        }
        return;
    }
    let Some(seed) = iter_seed else {
        for i in 0..len {
            f(i);
        }
        return;
    };
    const PERMS2: [[u8; 2]; 2] = [[0, 1], [1, 0]];
    const PERMS3: [[u8; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    const PERMS4: [[u8; 4]; 24] = [
        [0, 1, 2, 3], [0, 1, 3, 2], [0, 2, 1, 3], [0, 2, 3, 1],
        [0, 3, 1, 2], [0, 3, 2, 1], [1, 0, 2, 3], [1, 0, 3, 2],
        [1, 2, 0, 3], [1, 2, 3, 0], [1, 3, 0, 2], [1, 3, 2, 0],
        [2, 0, 1, 3], [2, 0, 3, 1], [2, 1, 0, 3], [2, 1, 3, 0],
        [2, 3, 0, 1], [2, 3, 1, 0], [3, 0, 1, 2], [3, 0, 2, 1],
        [3, 1, 0, 2], [3, 1, 2, 0], [3, 2, 0, 1], [3, 2, 1, 0],
    ];
    match len {
        2 => {
            for &i in &PERMS2[(seed % 2) as usize] {
                f(i as usize);
            }
        }
        3 => {
            for &i in &PERMS3[(seed % 6) as usize] {
                f(i as usize);
            }
        }
        4 => {
            for &i in &PERMS4[(seed % 24) as usize] {
                f(i as usize);
            }
        }
        _ => {
            for i in 0..len {
                f(i);
            }
        }
    }
}

/// Fast 4-tier hybrid Perl hash:
/// 1. `Small`: inline 1..=3 entry flat array (zero `HashMap` alloc for tiny hashes/objects).
/// 2. `SmallKeys`: open-addressed `SmallKeyMap` keyed directly by 64-bit `TAG_SSTR` (<= 6 bytes).
/// 3. `MedKeys`: open-addressed `MedKeyMap` keyed directly by inline 16-byte `MedKey` (<= 15 bytes).
/// 4. `Map`: arena-backed open-addressed `ArenaStrMap` for arbitrary-length UTF-8 string keys.
pub enum PerlHash {
    Small {
        entries: [(Value, Value); 4],
        len: u8,
    },
    SmallKeys(SmallKeyMap),
    MedKeys(MedKeyMap),
    Map(ArenaStrMap),
}

impl Default for PerlHash {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PerlHash {
    #[inline]
    pub const fn new() -> Self {
        PerlHash::Small {
            entries: [(Value::UNDEF, Value::UNDEF); 4],
            len: 0,
        }
    }

    /// Estimated heap footprint in bytes for this `PerlHash` (boxed header + buckets + key arena).
    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<PerlHash>().saturating_add(match self {
            PerlHash::Small { .. } => 0,
            PerlHash::SmallKeys(m) => m.estimated_bytes(),
            PerlHash::MedKeys(m) => m.estimated_bytes(),
            PerlHash::Map(m) => m.estimated_bytes(),
        })
    }

    /// Conservative upper bound on additional heap bytes that inserting a key of `key_len` bytes
    /// into this hash may allocate (covering tier promotions, bucket doubling, and arena storage).
    #[inline]
    pub fn estimated_insert_growth(&self, key_len: usize) -> usize {
        let key_need = key_len.saturating_add(5);
        match self {
            PerlHash::Small { .. } => {
                if key_len > 15 {
                    8usize
                        .saturating_mul(std::mem::size_of::<ArenaSlot>())
                        .saturating_add(key_need)
                } else {
                    8usize.saturating_mul(std::mem::size_of::<MedSlot>())
                }
            }
            PerlHash::SmallKeys(m) => {
                if key_len > 15 {
                    let cap = (m.len.saturating_add(1) * 2).max(8).next_power_of_two();
                    cap.saturating_mul(std::mem::size_of::<ArenaSlot>())
                        .saturating_add(key_need)
                        .saturating_add(m.len.saturating_mul(8))
                } else if key_len > 6 {
                    let cap = (m.len.saturating_add(1) * 2).max(8).next_power_of_two();
                    cap.saturating_mul(std::mem::size_of::<MedSlot>())
                } else if (m.len + 1) * 12 >= (m.mask + 1) * 7 {
                    m.estimated_bytes()
                } else {
                    0
                }
            }
            PerlHash::MedKeys(m) => {
                if key_len > 15 {
                    let cap = (m.len.saturating_add(1) * 2).max(8).next_power_of_two();
                    cap.saturating_mul(std::mem::size_of::<ArenaSlot>())
                        .saturating_add(key_need)
                        .saturating_add(m.len.saturating_mul(16))
                } else if (m.len + 1) * 10 >= (m.mask + 1) * 7 {
                    m.estimated_bytes()
                } else {
                    0
                }
            }
            PerlHash::Map(m) => {
                let mut add = if m.arena.len().saturating_add(key_need) > m.arena.capacity() {
                    m.arena.capacity().max(key_need)
                } else {
                    key_need
                };
                if (m.len + 1) * 4 >= (m.mask + 1) * 3 {
                    add = add.saturating_add(
                        m.slots
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ArenaSlot>()),
                    );
                }
                add
            }
        }
    }

    #[inline(never)]
    pub fn bucket_stats(&self) -> (usize, usize) {
        match self {
            PerlHash::Small { len, .. } => {
                let l = *len as usize;
                if l == 0 { (0, 0) } else { (l.min(8), 8) }
            }
            PerlHash::SmallKeys(m) => {
                let total = m.slots.len().max(8);
                (m.len.min(total), total)
            }
            PerlHash::MedKeys(m) => {
                let total = m.slots.len().max(8);
                (m.len.min(total), total)
            }
            PerlHash::Map(m) => {
                let total = m.slots.len().max(8);
                (m.len.min(total), total)
            }
        }
    }

    /// Pre-allocate hash bucket array to at least `min_n` buckets (power-of-two floor, never shrinks).
    /// Used by `keys(%h) = N` (including through lvalue subroutines).
    #[cold]
    #[inline(never)]
    pub fn reserve_min_buckets(&mut self, min_n: usize) {
        if min_n == 0 {
            return;
        }
        let target = min_n.min(1 << 24).max(8).next_power_of_two();
        let cur_buckets = self.bucket_stats().1;
        if target <= cur_buckets {
            return;
        }
        let mut new_map = ArenaStrMap::with_capacity(target);
        let old = std::mem::replace(self, PerlHash::new());
        match old {
            PerlHash::Small { entries, len } => {
                for i in 0..(len as usize) {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        new_map.insert(s, entries[i].1);
                    }
                }
            }
            PerlHash::SmallKeys(sm) => {
                for (kv, v) in sm.iter() {
                    if let Some((b, l)) = kv.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        new_map.insert(s, v);
                    }
                }
            }
            PerlHash::MedKeys(mm) => {
                for (mk, v) in mm.iter() {
                    new_map.insert(med_key_as_str(&mk), v);
                }
            }
            PerlHash::Map(m) => {
                for (k, v) in m.iter() {
                    new_map.insert(k, v);
                }
            }
        }
        *self = PerlHash::Map(new_map);
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        if cap <= 4 {
            Self::new()
        } else {
            PerlHash::Map(ArenaStrMap::with_capacity(cap))
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            PerlHash::Small { len, .. } => *len as usize,
            PerlHash::SmallKeys(m) => m.len(),
            PerlHash::MedKeys(m) => m.len(),
            PerlHash::Map(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get_str(&self, key: &str) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let sstr = Value::from_small_str(key)?;
                for i in 0..n {
                    if entries[i].0 == sstr {
                        return Some(entries[i].1);
                    }
                }
                None
            }
            PerlHash::SmallKeys(m) => {
                let sstr = Value::from_small_str(key)?;
                m.get(&sstr).copied()
            }
            PerlHash::MedKeys(m) => {
                let mk = pack_med_key(key)?;
                m.get(mk).copied()
            }
            PerlHash::Map(m) => m.get(key).copied(),
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let sstr = Value::from_small_str(key)?;
                for i in 0..n {
                    if entries[i].0 == sstr {
                        return Some(&entries[i].1);
                    }
                }
                None
            }
            PerlHash::SmallKeys(m) => {
                let sstr = Value::from_small_str(key)?;
                m.get(&sstr)
            }
            PerlHash::MedKeys(m) => {
                let mk = pack_med_key(key)?;
                m.get(mk)
            }
            PerlHash::Map(m) => m.get(key),
        }
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.get_str(key).is_some()
    }

    /// Fast lookup by `Value` key when caller already has a `TAG_SSTR` or string value.
    #[inline]
    pub fn get_by_val(&self, kv: Value, key_fallback: &str) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                if kv.is_small_str() {
                    for i in 0..(*len as usize) {
                        if entries[i].0 == kv {
                            return Some(entries[i].1);
                        }
                    }
                    return None;
                }
                self.get_str(key_fallback)
            }
            PerlHash::SmallKeys(m) => {
                if kv.is_small_str() {
                    m.get(&kv).copied()
                } else {
                    let sstr = Value::from_small_str(key_fallback)?;
                    m.get(&sstr).copied()
                }
            }
            PerlHash::MedKeys(m) => {
                if let Some((b, l)) = kv.as_small_str() {
                    let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                    let mk = pack_med_key(s)?;
                    m.get(mk).copied()
                } else {
                    let mk = pack_med_key(key_fallback)?;
                    m.get(mk).copied()
                }
            }
            PerlHash::Map(m) => {
                if let Some((b, l)) = kv.as_small_str() {
                    let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                    m.get(s).copied()
                } else {
                    m.get(key_fallback).copied()
                }
            }
        }
    }

    /// Insert using a `String` key, updating existing keys in place without allocating.
    /// Returns the replaced old value (if any) for the caller to release.
    pub fn insert(&mut self, key: String, val: Value) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                if let Some(sstr) = Value::from_small_str(&key) {
                    for i in 0..n {
                        if entries[i].0 == sstr {
                            let old = entries[i].1;
                            entries[i].1 = val;
                            return Some(old);
                        }
                    }
                    if n < 4 {
                        entries[n] = (sstr, val);
                        *len = (n + 1) as u8;
                        return None;
                    }
                    // Promote Small -> SmallKeys (zero String key alloc!)
                    let mut smap = SmallKeyMap::with_capacity(8);
                    for i in 0..n {
                        smap.insert(entries[i].0, entries[i].1);
                    }
                    let old = smap.insert(sstr, val);
                    *self = PerlHash::SmallKeys(smap);
                    return old;
                }
                if let Some(mk) = pack_med_key(&key) {
                    let mut mmap = MedKeyMap::with_capacity(8);
                    for i in 0..n {
                        if let Some((b, l)) = entries[i].0.as_small_str() {
                            let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                            if let Some(emk) = pack_med_key(s) {
                                mmap.insert(emk, entries[i].1);
                            }
                        }
                    }
                    let old = mmap.insert(mk, val);
                    *self = PerlHash::MedKeys(mmap);
                    return old;
                }
                // Promote Small -> Map
                let mut map = ArenaStrMap::with_capacity(8);
                for i in 0..n {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        map.insert(s, entries[i].1);
                    }
                }
                let old = map.insert(&key, val);
                *self = PerlHash::Map(map);
                old
            }
            PerlHash::SmallKeys(sm) => {
                if let Some(sstr) = Value::from_small_str(&key) {
                    return sm.insert(sstr, val);
                }
                if let Some(mk) = pack_med_key(&key) {
                    let mut mmap = MedKeyMap::with_capacity(sm.slots.len().max((sm.len() + 4).next_power_of_two()));
                    let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                    for (kv, v) in old_sm.iter() {
                        if let Some((b, l)) = kv.as_small_str() {
                            let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                            if let Some(emk) = pack_med_key(s) {
                                mmap.insert(emk, v);
                            }
                        }
                    }
                    let old = mmap.insert(mk, val);
                    *self = PerlHash::MedKeys(mmap);
                    return old;
                }
                // Promote SmallKeys -> Map
                let mut map = ArenaStrMap::with_capacity(sm.slots.len().max(sm.len() + 4));
                let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                for (kv, v) in old_sm.iter() {
                    if let Some((b, l)) = kv.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        map.insert(s, v);
                    }
                }
                let old = map.insert(&key, val);
                *self = PerlHash::Map(map);
                old
            }
            PerlHash::MedKeys(mm) => {
                if let Some(mk) = pack_med_key(&key) {
                    return mm.insert(mk, val);
                }
                // Promote MedKeys -> Map
                let mut map = ArenaStrMap::with_capacity(mm.slots.len().max(mm.len() + 4));
                let old_mm = std::mem::replace(mm, MedKeyMap::empty());
                for (mk, v) in old_mm.iter() {
                    map.insert(med_key_as_str(&mk), v);
                }
                let old = map.insert(&key, val);
                *self = PerlHash::Map(map);
                old
            }
            PerlHash::Map(m) => m.insert(&key, val),
        }
    }

    /// Ultra-fast insert when key is already a 6-byte `TAG_SSTR` (zero byte copy, zero re-pack).
    #[inline]
    pub fn insert_small_key(&mut self, kv: Value, val: Value) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                for i in 0..n {
                    if entries[i].0 == kv {
                        let old = entries[i].1;
                        entries[i].1 = val;
                        return Some(old);
                    }
                }
                if n < 4 {
                    entries[n] = (kv, val);
                    *len = (n + 1) as u8;
                    return None;
                }
                let mut smap = SmallKeyMap::with_capacity(8);
                for i in 0..n {
                    smap.insert(entries[i].0, entries[i].1);
                }
                let old = smap.insert(kv, val);
                *self = PerlHash::SmallKeys(smap);
                old
            }
            PerlHash::SmallKeys(sm) => sm.insert(kv, val),
            PerlHash::MedKeys(mm) => {
                let (b, l) = kv.as_small_str()?;
                let k = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                let mk = pack_med_key(k)?;
                mm.insert(mk, val)
            }
            PerlHash::Map(m) => {
                let (b, l) = kv.as_small_str()?;
                let k = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                m.insert(k, val)
            }
        }
    }

    /// Fast insert taking borrowed `&str` — ZERO `String` allocation on update or <= 15B key!
    #[inline]
    pub fn insert_borrowed(&mut self, key: &str, val: Value) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                if let Some(sstr) = Value::from_small_str(key) {
                    for i in 0..n {
                        if entries[i].0 == sstr {
                            let old = entries[i].1;
                            entries[i].1 = val;
                            return Some(old);
                        }
                    }
                    if n < 4 {
                        entries[n] = (sstr, val);
                        *len = (n + 1) as u8;
                        return None;
                    }
                    let mut smap = SmallKeyMap::with_capacity(8);
                    for i in 0..n {
                        smap.insert(entries[i].0, entries[i].1);
                    }
                    let old = smap.insert(sstr, val);
                    *self = PerlHash::SmallKeys(smap);
                    return old;
                }
                if let Some(mk) = pack_med_key(key) {
                    let mut mmap = MedKeyMap::with_capacity(8);
                    for i in 0..n {
                        if let Some((b, l)) = entries[i].0.as_small_str() {
                            let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                            if let Some(emk) = pack_med_key(s) {
                                mmap.insert(emk, entries[i].1);
                            }
                        }
                    }
                    let old = mmap.insert(mk, val);
                    *self = PerlHash::MedKeys(mmap);
                    return old;
                }
                self.insert(key.to_owned(), val)
            }
            PerlHash::SmallKeys(sm) => {
                if let Some(sstr) = Value::from_small_str(key) {
                    return sm.insert(sstr, val);
                }
                self.insert(key.to_owned(), val)
            }
            PerlHash::MedKeys(mm) => {
                if let Some(mk) = pack_med_key(key) {
                    return mm.insert(mk, val);
                }
                self.insert(key.to_owned(), val)
            }
            PerlHash::Map(m) => m.insert(key, val),
        }
    }

    /// Fast lookup by already-packed `MedKey` (`<= 15` bytes).
    #[inline]
    pub fn get_med_key(&self, mk: MedKey) -> Option<Value> {
        match self {
            PerlHash::MedKeys(m) => m.get(mk).copied(),
            PerlHash::Small { .. } | PerlHash::SmallKeys(_) | PerlHash::Map(_) => {
                self.get_str(med_key_as_str(&mk))
            }
        }
    }

    /// Fast insert by already-packed `MedKey` (`<= 15` bytes).
    #[inline(always)]
    pub fn insert_med_key(&mut self, mk: MedKey, val: Value) -> Option<Value> {
        match self {
            PerlHash::MedKeys(mm) => mm.insert(mk, val),
            _ => self.insert_med_key_slow(mk, val),
        }
    }

    #[cold]
    #[inline(never)]
    fn insert_med_key_slow(&mut self, mk: MedKey, val: Value) -> Option<Value> {
        match self {
            PerlHash::MedKeys(mm) => mm.insert(mk, val),
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let mut mmap = MedKeyMap::with_capacity(8);
                for i in 0..n {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        if let Some(emk) = pack_med_key(s) {
                            mmap.insert(emk, entries[i].1);
                        }
                    }
                }
                let old = mmap.insert(mk, val);
                *self = PerlHash::MedKeys(mmap);
                old
            }
            PerlHash::SmallKeys(sm) => {
                let mut mmap = MedKeyMap::with_capacity((sm.len() + 4).next_power_of_two());
                let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                for (kv, v) in old_sm.iter() {
                    if let Some((b, l)) = kv.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        if let Some(emk) = pack_med_key(s) {
                            mmap.insert(emk, v);
                        }
                    }
                }
                let old = mmap.insert(mk, val);
                *self = PerlHash::MedKeys(mmap);
                old
            }
            PerlHash::Map(m) => m.insert(med_key_as_str(&mk), val),
        }
    }

    /// Ultra-fast single-lookup integer increment for an already-packed `MedKey` (`<= 15` bytes).
    /// Returns old inline-int `Value` on success (`Value::ZERO` if inserted/undef), or `Value::UNDEF` on fallback.
    #[inline(always)]
    pub fn try_inc_med_key(&mut self, mk: MedKey, delta: i64) -> Value {
        match self {
            PerlHash::MedKeys(mm) => mm.try_inc_int(mk, delta),
            _ => self.try_inc_med_key_slow(mk, delta),
        }
    }

    #[cold]
    #[inline(never)]
    fn try_inc_med_key_slow(&mut self, mk: MedKey, delta: i64) -> Value {
        match self {
            PerlHash::MedKeys(mm) => mm.try_inc_int(mk, delta),
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let mut mmap = MedKeyMap::with_capacity(8);
                for i in 0..n {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        if let Some(emk) = pack_med_key(s) {
                            mmap.insert(emk, entries[i].1);
                        }
                    }
                }
                let res = mmap.try_inc_int(mk, delta);
                *self = PerlHash::MedKeys(mmap);
                res
            }
            PerlHash::SmallKeys(sm) => {
                let mut mmap = MedKeyMap::with_capacity((sm.len() + 4).next_power_of_two());
                let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                for (kv, v) in old_sm.iter() {
                    if let Some((b, l)) = kv.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        if let Some(emk) = pack_med_key(s) {
                            mmap.insert(emk, v);
                        }
                    }
                }
                let res = mmap.try_inc_int(mk, delta);
                *self = PerlHash::MedKeys(mmap);
                res
            }
            PerlHash::Map(m) => m.try_inc_int(med_key_as_str(&mk), delta),
        }
    }

    /// Ultra-fast single-lookup integer increment when key is already a 6-byte `TAG_SSTR`.
    /// Returns old inline-int `Value` on success (`Value::ZERO` if inserted/undef), or `Value::UNDEF` on fallback.
    #[inline(always)]
    pub fn try_inc_small_key(&mut self, kv: Value, delta: i64) -> Value {
        match self {
            PerlHash::SmallKeys(sm) => sm.try_inc_int(kv, delta),
            _ => self.try_inc_small_key_slow(kv, delta),
        }
    }

    #[cold]
    #[inline(never)]
    fn try_inc_small_key_slow(&mut self, kv: Value, delta: i64) -> Value {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                for i in 0..n {
                    if entries[i].0 == kv {
                        let old = entries[i].1;
                        if let Some(ii) = old.as_inline_int() {
                            let next = ii + delta;
                            if (crate::value::INT48_MIN..=crate::value::INT48_MAX).contains(&next) {
                                let nv = Value::from_i48_unchecked(next);
                                entries[i].1 = nv;
                                return old;
                            }
                            return Value::UNDEF;
                        } else if old.is_undef() {
                            let nv = Value::from_i48_unchecked(delta);
                            entries[i].1 = nv;
                            return Value::ZERO;
                        }
                        return Value::UNDEF;
                    }
                }
                if n < 4 {
                    let nv = Value::from_i48_unchecked(delta);
                    entries[n] = (kv, nv);
                    *len = (n + 1) as u8;
                    return Value::ZERO;
                }
                let mut smap = SmallKeyMap::with_capacity(8);
                for i in 0..n {
                    smap.insert(entries[i].0, entries[i].1);
                }
                let nv = Value::from_i48_unchecked(delta);
                smap.insert(kv, nv);
                *self = PerlHash::SmallKeys(smap);
                Value::ZERO
            }
            PerlHash::SmallKeys(sm) => sm.try_inc_int(kv, delta),
            PerlHash::MedKeys(mm) => {
                let Some((b, l)) = kv.as_small_str() else {
                    return Value::UNDEF;
                };
                let k = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                let Some(mk) = pack_med_key(k) else {
                    return Value::UNDEF;
                };
                mm.try_inc_int(mk, delta)
            }
            PerlHash::Map(m) => {
                let Some((b, l)) = kv.as_small_str() else {
                    return Value::UNDEF;
                };
                let k = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                m.try_inc_int(k, delta)
            }
        }
    }

    /// Fast single-lookup integer increment/decrement (`$h{$k}++`, `$_[0]->{n}++`)!
    /// Returns old inline-int `Value` on success (`Value::ZERO` if inserted/undef), or `Value::UNDEF` on fallback.
    #[inline]
    pub fn try_inc_int(&mut self, key_val: Value, key_str: Option<&str>, delta: i64) -> Value {
        if key_val.is_small_str() {
            return self.try_inc_small_key(key_val, delta);
        }
        let Some(k) = key_str else {
            return Value::UNDEF;
        };
        if let Some(kv) = Value::from_small_str(k) {
            return self.try_inc_small_key(kv, delta);
        }
        if let Some(mk) = pack_med_key(k) {
            match self {
                PerlHash::MedKeys(mm) => return mm.try_inc_int(mk, delta),
                PerlHash::Small { entries, len } => {
                    let n = *len as usize;
                    let mut mmap = MedKeyMap::with_capacity(8);
                    for i in 0..n {
                        if let Some((b, l)) = entries[i].0.as_small_str() {
                            let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                            if let Some(emk) = pack_med_key(s) {
                                mmap.insert(emk, entries[i].1);
                            }
                        }
                    }
                    let res = mmap.try_inc_int(mk, delta);
                    *self = PerlHash::MedKeys(mmap);
                    return res;
                }
                PerlHash::SmallKeys(sm) => {
                    let mut mmap = MedKeyMap::with_capacity((sm.len() + 4).next_power_of_two());
                    let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                    for (kv, v) in old_sm.iter() {
                        if let Some((b, l)) = kv.as_small_str() {
                            let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                            if let Some(emk) = pack_med_key(s) {
                                mmap.insert(emk, v);
                            }
                        }
                    }
                    let res = mmap.try_inc_int(mk, delta);
                    *self = PerlHash::MedKeys(mmap);
                    return res;
                }
                PerlHash::Map(_) => {}
            }
        }
        match self {
            PerlHash::Map(m) => m.try_inc_int(k, delta),
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let mut map = ArenaStrMap::with_capacity(8);
                for i in 0..n {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        map.insert(s, entries[i].1);
                    }
                }
                let res = map.try_inc_int(k, delta);
                *self = PerlHash::Map(map);
                res
            }
            PerlHash::SmallKeys(sm) => {
                let mut map = ArenaStrMap::with_capacity(sm.len() + 4);
                let old_sm = std::mem::replace(sm, SmallKeyMap::empty());
                for (kv, v) in old_sm.iter() {
                    if let Some((b, l)) = kv.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        map.insert(s, v);
                    }
                }
                let res = map.try_inc_int(k, delta);
                *self = PerlHash::Map(map);
                res
            }
            PerlHash::MedKeys(mm) => {
                let mut map = ArenaStrMap::with_capacity(mm.len() + 4);
                let old_mm = std::mem::replace(mm, MedKeyMap::empty());
                for (mk, v) in old_mm.iter() {
                    map.insert(med_key_as_str(&mk), v);
                }
                let res = map.try_inc_int(k, delta);
                *self = PerlHash::Map(map);
                res
            }
        }
    }

    /// Fast integer increment for >15-byte string keys (skips `pack_med_key` check on `Map`).
    /// Returns old inline-int `Value` on success (`Value::ZERO` if inserted/undef), or `Value::UNDEF` on fallback.
    #[inline(always)]
    pub fn try_inc_long_str(&mut self, k: &str, delta: i64) -> Value {
        match self {
            PerlHash::Map(m) => m.try_inc_int(k, delta),
            _ => self.try_inc_long_str_slow(k, delta),
        }
    }

    #[cold]
    #[inline(never)]
    fn try_inc_long_str_slow(&mut self, k: &str, delta: i64) -> Value {
        self.try_inc_int(Value::UNDEF, Some(k), delta)
    }

    #[inline(never)]
    pub fn remove(&mut self, key: &str) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                let sstr = Value::from_small_str(key)?;
                for i in 0..n {
                    if entries[i].0 == sstr {
                        let old = entries[i].1;
                        entries[i] = entries[n - 1];
                        entries[n - 1] = (Value::UNDEF, Value::UNDEF);
                        *len = (n - 1) as u8;
                        return Some(old);
                    }
                }
                None
            }
            PerlHash::SmallKeys(sm) => {
                let sstr = Value::from_small_str(key)?;
                sm.remove(&sstr)
            }
            PerlHash::MedKeys(mm) => {
                let mk = pack_med_key(key)?;
                mm.remove(mk)
            }
            PerlHash::Map(m) => m.remove(key),
        }
    }

    #[inline(never)]
    pub fn has_any_heap_value(&self) -> bool {
        match self {
            PerlHash::Small { entries, len } => entries[..(*len as usize)].iter().any(|e| e.1.is_heap()),
            PerlHash::SmallKeys(sm) => sm.values().any(|v| v.is_heap()),
            PerlHash::MedKeys(mm) => mm.values().any(|v| v.is_heap()),
            PerlHash::Map(m) => m.values().any(|v| v.is_heap()),
        }
    }

    #[cold]
    #[inline(never)]
    pub fn pop_any_from(&mut self, cursor: &mut usize) -> Option<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                if n == 0 {
                    return None;
                }
                let old = entries[n - 1].1;
                entries[n - 1] = (Value::UNDEF, Value::UNDEF);
                *len = (n - 1) as u8;
                Some(old)
            }
            PerlHash::SmallKeys(sm) => sm.pop_any_from(cursor),
            PerlHash::MedKeys(mm) => mm.pop_any_from(cursor),
            PerlHash::Map(m) => m.pop_any_from(cursor),
        }
    }

    #[inline(never)]
    pub fn keys_vec(&self) -> Vec<String> {
        let iter_seed = active_iter_seed();
        match self {
            PerlHash::Small { entries, len } => {
                let mut out = Vec::with_capacity(*len as usize);
                for_each_small_idx(*len as usize, iter_seed, |i| {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        out.push(unsafe { std::str::from_utf8_unchecked(&b[..l]) }.to_owned());
                    }
                });
                out
            }
            PerlHash::SmallKeys(sm) => {
                let mut out = Vec::with_capacity(sm.len());
                for_each_bucket_idx(sm.slots.len(), iter_seed, |idx| {
                    let kv = sm.slots[idx].0;
                    if !kv.is_undef() {
                        if let Some((b, l)) = kv.as_small_str() {
                            out.push(unsafe { std::str::from_utf8_unchecked(&b[..l]) }.to_owned());
                        }
                    }
                });
                out
            }
            PerlHash::MedKeys(mm) => {
                let mut out = Vec::with_capacity(mm.len());
                for_each_bucket_idx(mm.slots.len(), iter_seed, |idx| {
                    let mk = mm.slots[idx].key;
                    if mk[0] != 0 {
                        out.push(unpack_med_key(mk));
                    }
                });
                out
            }
            PerlHash::Map(m) => {
                let mut out = Vec::with_capacity(m.len());
                for_each_bucket_idx(m.slots.len(), iter_seed, |idx| {
                    let e = m.slots[idx];
                    if e.hash32 != 0 {
                        let k = unsafe { arena_entry_parts(&m.arena, e.off).0 };
                        out.push(k.to_owned());
                    }
                });
                out
            }
        }
    }

    pub fn values_vec(&self) -> Vec<Value> {
        let iter_seed = active_iter_seed();
        match self {
            PerlHash::Small { entries, len } => {
                let mut out = Vec::with_capacity(*len as usize);
                for_each_small_idx(*len as usize, iter_seed, |i| {
                    out.push(entries[i].1);
                });
                out
            }
            PerlHash::SmallKeys(sm) => {
                let mut out = Vec::with_capacity(sm.len());
                for_each_bucket_idx(sm.slots.len(), iter_seed, |idx| {
                    let e = sm.slots[idx];
                    if !e.0.is_undef() {
                        out.push(e.1);
                    }
                });
                out
            }
            PerlHash::MedKeys(mm) => {
                let mut out = Vec::with_capacity(mm.len());
                for_each_bucket_idx(mm.slots.len(), iter_seed, |idx| {
                    let e = mm.slots[idx];
                    if e.key[0] != 0 {
                        out.push(e.val);
                    }
                });
                out
            }
            PerlHash::Map(m) => {
                let mut out = Vec::with_capacity(m.len());
                for_each_bucket_idx(m.slots.len(), iter_seed, |idx| {
                    let e = m.slots[idx];
                    if e.hash32 != 0 {
                        out.push(e.val);
                    }
                });
                out
            }
        }
    }

    #[inline]
    pub fn push_small_entries_to(&self, out: &mut Vec<Value>) -> bool {
        let iter_seed = active_iter_seed();
        match self {
            PerlHash::Small { entries, len } => {
                let n = *len as usize;
                out.reserve(n * 2);
                for_each_small_idx(n, iter_seed, |i| {
                    let (k, v) = entries[i];
                    if k.is_small_str() {
                        out.push(k);
                        out.push(v);
                    }
                });
                true
            }
            PerlHash::SmallKeys(sm) => {
                out.reserve(sm.len() * 2);
                for_each_bucket_idx(sm.slots.len(), iter_seed, |idx| {
                    let (kv, v) = sm.slots[idx];
                    if !kv.is_undef() && kv.is_small_str() {
                        out.push(kv);
                        out.push(v);
                    }
                });
                true
            }
            _ => false,
        }
    }

    pub fn entries_vec(&self) -> Vec<(String, Value)> {
        let iter_seed = active_iter_seed();
        match self {
            PerlHash::Small { entries, len } => {
                let mut out = Vec::with_capacity(*len as usize);
                for_each_small_idx(*len as usize, iter_seed, |i| {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        out.push((
                            unsafe { std::str::from_utf8_unchecked(&b[..l]) }.to_owned(),
                            entries[i].1,
                        ));
                    }
                });
                out
            }
            PerlHash::SmallKeys(sm) => {
                let mut out = Vec::with_capacity(sm.len());
                for_each_bucket_idx(sm.slots.len(), iter_seed, |idx| {
                    let (kv, v) = sm.slots[idx];
                    if !kv.is_undef() {
                        if let Some((b, l)) = kv.as_small_str() {
                            out.push((
                                unsafe { std::str::from_utf8_unchecked(&b[..l]) }.to_owned(),
                                v,
                            ));
                        }
                    }
                });
                out
            }
            PerlHash::MedKeys(mm) => {
                let mut out = Vec::with_capacity(mm.len());
                for_each_bucket_idx(mm.slots.len(), iter_seed, |idx| {
                    let e = mm.slots[idx];
                    if e.key[0] != 0 {
                        out.push((unpack_med_key(e.key), e.val));
                    }
                });
                out
            }
            PerlHash::Map(m) => {
                let mut out = Vec::with_capacity(m.len());
                for_each_bucket_idx(m.slots.len(), iter_seed, |idx| {
                    let e = m.slots[idx];
                    if e.hash32 != 0 {
                        let k = unsafe { arena_entry_parts(&m.arena, e.off).0 };
                        out.push((k.to_owned(), e.val));
                    }
                });
                out
            }
        }
    }

    #[inline]
    pub fn for_each_str_entry(&self, mut f: impl FnMut(&str, Value)) {
        let iter_seed = active_iter_seed();
        match self {
            PerlHash::Small { entries, len } => {
                for_each_small_idx(*len as usize, iter_seed, |i| {
                    if let Some((b, l)) = entries[i].0.as_small_str() {
                        f(unsafe { std::str::from_utf8_unchecked(&b[..l]) }, entries[i].1);
                    }
                });
            }
            PerlHash::SmallKeys(sm) => {
                for_each_bucket_idx(sm.slots.len(), iter_seed, |idx| {
                    let (kv, v) = sm.slots[idx];
                    if !kv.is_undef() {
                        if let Some((b, l)) = kv.as_small_str() {
                            f(unsafe { std::str::from_utf8_unchecked(&b[..l]) }, v);
                        }
                    }
                });
            }
            PerlHash::MedKeys(mm) => {
                for_each_bucket_idx(mm.slots.len(), iter_seed, |idx| {
                    let e = mm.slots[idx];
                    if e.key[0] != 0 {
                        f(med_key_as_str(&e.key), e.val);
                    }
                });
            }
            PerlHash::Map(m) => {
                for_each_bucket_idx(m.slots.len(), iter_seed, |idx| {
                    let e = m.slots[idx];
                    if e.hash32 != 0 {
                        let k = unsafe { arena_entry_parts(&m.arena, e.off).0 };
                        f(k, e.val);
                    }
                });
            }
        }
    }

    #[inline(never)]
    pub fn into_values_vec(self) -> Vec<Value> {
        match self {
            PerlHash::Small { entries, len } => {
                entries[..len as usize].iter().map(|e| e.1).collect()
            }
            PerlHash::SmallKeys(sm) => sm.into_values(),
            PerlHash::MedKeys(mm) => mm.into_values(),
            PerlHash::Map(m) => m.into_values(),
        }
    }

    #[inline]
    pub fn for_each_child(&self, mut f: impl FnMut(GcId)) {
        match self {
            PerlHash::Small { entries, len } => {
                for i in 0..(*len as usize) {
                    if let Some(id) = entries[i].1.as_heap() {
                        f(id);
                    }
                }
            }
            PerlHash::SmallKeys(sm) => {
                for v in sm.values() {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
            PerlHash::MedKeys(mm) => {
                for v in mm.values() {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
            PerlHash::Map(m) => {
                for v in m.values() {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
        }
    }

    pub fn from_fx_map<S>(map: HashMap<String, Value, S>) -> Self {
        if map.len() <= 4 && map.keys().all(|k| Value::from_small_str(k).is_some()) {
            let mut entries = [(Value::UNDEF, Value::UNDEF); 4];
            let mut len = 0u8;
            for (k, v) in map {
                if let Some(sk) = Value::from_small_str(&k) {
                    entries[len as usize] = (sk, v);
                    len += 1;
                }
            }
            PerlHash::Small { entries, len }
        } else {
            let mut am = ArenaStrMap::with_capacity(map.len());
            for (k, v) in map {
                am.insert(&k, v);
            }
            PerlHash::Map(am)
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn clone_cold(&self) -> Self {
        match self {
            PerlHash::Small { entries, len } => PerlHash::Small {
                entries: *entries,
                len: *len,
            },
            PerlHash::SmallKeys(m) => PerlHash::SmallKeys(SmallKeyMap {
                slots: m.slots.clone(),
                mask: m.mask,
                shift: m.shift,
                len: m.len,
                seed: m.seed,
            }),
            PerlHash::MedKeys(m) => PerlHash::MedKeys(MedKeyMap {
                slots: m.slots.clone(),
                mask: m.mask,
                shift: m.shift,
                len: m.len,
                seed: m.seed,
                last_idx: std::cell::Cell::new(m.last_idx.get()),
            }),
            PerlHash::Map(m) => PerlHash::Map(ArenaStrMap {
                slots: m.slots.clone(),
                arena: m.arena.clone(),
                mask: m.mask,
                shift: m.shift,
                len: m.len,
                dead_bytes: m.dead_bytes,
                seed: m.seed,
            }),
        }
    }
}

pub struct DualVarData {
    pub num: f64,
    pub iv: Option<i64>,
    pub str_val: String,
}

pub enum HeapObj {
    Str(String),
    DualVar(Box<DualVarData>),
    BigInt(PackedI128),
    /// Mutable cell for `\$x`, captured closure upvalues, and aliased loop vars.
    ScalarCell(Value),
    /// Strong reference to another heap object (blessing lives on the target's ObjHeader).
    Ref(GcId),
    /// Weak reference with slot generation guard to prevent ABA bugs.
    WeakRef(GcId, u32),
    Array(Vec<Value>),
    Hash(Box<PerlHash>),
    Closure {
        func_id: u32,
        upvalues: CompactGcIds,
        package: SymId,
    },
    Glob(Box<GlobObj>),
    Io(Box<IoObj>),
    Regex(Rc<CompiledRegex>),
    LvalueElem {
        container: GcId,
        key: Value,
        is_hash: bool,
    },
    LvalueSubstr {
        target: GcId,
        offset: i64,
        len: i64,
        is_vec: bool,
    },
}

impl HeapObj {
    #[inline]
    pub fn is_cycle_candidate(&self) -> bool {
        matches!(
            self,
            HeapObj::Array(_)
                | HeapObj::Hash(_)
                | HeapObj::Ref(_)
                | HeapObj::ScalarCell(_)
                | HeapObj::Closure { .. }
                | HeapObj::Glob(_)
                | HeapObj::LvalueElem { .. }
                | HeapObj::LvalueSubstr { .. }
        )
    }

    pub fn for_each_child(&self, mut f: impl FnMut(GcId)) {
        match self {
            HeapObj::ScalarCell(v) => {
                if let Some(id) = v.as_heap() {
                    f(id);
                }
            }
            HeapObj::Ref(t) => f(*t),
            HeapObj::Array(arr) => {
                for v in arr {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
            }
            HeapObj::Hash(map) => {
                map.for_each_child(f);
            }
            HeapObj::Closure { upvalues, .. } => {
                for &id in upvalues {
                    f(id);
                }
            }
            HeapObj::Glob(g) => {
                if let Some(id) = g.scalar {
                    f(id);
                }
                if let Some(id) = g.array {
                    f(id);
                }
                if let Some(id) = g.hash {
                    f(id);
                }
                if let Some(v) = g.code {
                    if let Some(id) = v.as_heap() {
                        f(id);
                    }
                }
                if let Some(id) = g.io {
                    f(id);
                }
                if let Some(id) = g.format {
                    f(id);
                }
            }
            HeapObj::Io(io) => {
                if let IoInner::InMemoryWrite(_, Some(id)) | IoInner::InMemoryRw(_, Some(id)) = io.inner {
                    f(id);
                }
            }
            HeapObj::LvalueElem { container, key, .. } => {
                f(*container);
                if let Some(id) = key.as_heap() {
                    f(id);
                }
            }
            HeapObj::LvalueSubstr { target, .. } => {
                f(*target);
            }
            HeapObj::Str(_)
            | HeapObj::DualVar(_)
            | HeapObj::BigInt(_)
            | HeapObj::WeakRef(_, _)
            | HeapObj::Regex(_) => {}
        }
    }

    pub fn reftype_str(&self) -> &'static str {
        match self {
            HeapObj::Str(_) | HeapObj::DualVar(_) | HeapObj::BigInt(_) | HeapObj::ScalarCell(_) => "SCALAR",
            HeapObj::Ref(_) | HeapObj::WeakRef(_, _) => "REF",
            HeapObj::Array(_) => "ARRAY",
            HeapObj::Hash(_) => "HASH",
            HeapObj::Closure { .. } => "CODE",
            HeapObj::Glob(_) => "GLOB",
            HeapObj::Io(_) => "IO",
            HeapObj::Regex(_) => "Regexp",
            HeapObj::LvalueElem { .. } => "SCALAR",
            HeapObj::LvalueSubstr { .. } => "LVALUE",
        }
    }
}

pub struct Slot {
    pub header: ObjHeader,
    pub obj: HeapObj,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct GcStats {
    pub total_allocs: u64,
    pub total_frees: u64,
    pub live_objects: u64,
    pub peak_live_objects: u64,
    pub cycles_collected: u64,
    pub cycle_runs: u64,
    pub destroys_run: u64,
    pub live_string_bytes: u64,
    pub live_container_bytes: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct PendingDestroy {
    pub id: GcId,
    pub cyclic: bool,
}

#[derive(Default)]
struct CycleScratch {
    ring_refs: Vec<(GcId, GcColor)>,
    ring_containers: Vec<(GcId, GcColor)>,
    ring_leaves: Vec<GcId>,
    ring_tmp: Vec<GcId>,
    gc_live_roots: Vec<GcId>,
    gc_deferred: Vec<GcId>,
    gc_stack: Vec<GcId>,
    gc_kids: Vec<GcId>,
    gc_black: Vec<GcId>,
    gc_white: Vec<GcId>,
    gc_ext: Vec<GcId>,
}

/// Slab-backed heap with immediate reference counting, Bacon-Rajan cycle collection,
/// generational weak references, and deterministic `DESTROY` scheduling.
pub struct Heap {
    slots: Vec<Option<Slot>>,
    free_list: Vec<u32>,
    generations: Vec<u32>,
    free_strings: Vec<String>,
    free_vecs: Vec<Vec<Value>>,
    free_gcid_vecs: Vec<Vec<GcId>>,
    free_hashes: Vec<Box<PerlHash>>,
    purple_roots: Vec<GcId>,
    cycle_scratch: Option<Box<CycleScratch>>,
    cycle_threshold: usize,
    dead_purple_hint: u32,
    utf8_cursor: (u32, u32, usize, usize),
    pub has_any_destroy: bool,
    pub pending_destroys: Vec<PendingDestroy>,
    pub qr_code_closures: HashMap<GcId, Vec<(GcId, bool, bool)>>,
    pub max_heap_bytes: usize,
    pub max_str_bytes: usize,
    pub teardown: bool,
    pub stats: GcStats,
    pub sysops: std::sync::Arc<dyn perlrs_sys::sysops::SysOps>,
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

impl Heap {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn new() -> Self {
        Self {
            slots: Vec::with_capacity(32),
            free_list: Vec::new(),
            generations: Vec::with_capacity(32),
            free_strings: Vec::new(),
            free_vecs: Vec::new(),
            free_gcid_vecs: Vec::new(),
            free_hashes: Vec::new(),
            purple_roots: Vec::new(),
            cycle_scratch: None,
            cycle_threshold: 8_192,
            dead_purple_hint: 0,
            utf8_cursor: (u32::MAX, 0, 0, 0),
            has_any_destroy: false,
            pending_destroys: Vec::new(),
            qr_code_closures: HashMap::new(),
            max_heap_bytes: 0,
            max_str_bytes: usize::MAX,
            teardown: false,
            stats: GcStats::default(),
            sysops: std::sync::Arc::new(perlrs_sys::sysops::DenyAllSysOps),
        }
    }

    /// Bind the heap's `SysOps` policy and propagate it to every live `IoObj` handle.
    pub fn set_sysops(&mut self, sysops: std::sync::Arc<dyn perlrs_sys::sysops::SysOps>) {
        self.sysops = sysops;
        for slot in self.slots.iter_mut().flatten() {
            if let HeapObj::Io(ref mut io) = slot.obj {
                io.sysops = Some(std::sync::Arc::clone(&self.sysops));
            }
        }
    }

    /// Estimated live heap footprint in bytes (slots + string buffers + array/hash containers).
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        (self.stats.live_objects as usize)
            .saturating_mul(std::mem::size_of::<Slot>())
            .saturating_add(self.stats.live_string_bytes as usize)
            .saturating_add(self.stats.live_container_bytes as usize)
    }

    /// Update `live_container_bytes` after an in-place container capacity change.
    #[inline]
    pub fn record_container_delta(&mut self, old_bytes: usize, new_bytes: usize) {
        if new_bytes >= old_bytes {
            self.stats.live_container_bytes = self
                .stats
                .live_container_bytes
                .saturating_add((new_bytes - old_bytes) as u64);
        } else {
            self.stats.live_container_bytes = self
                .stats
                .live_container_bytes
                .saturating_sub((old_bytes - new_bytes) as u64);
        }
    }

    /// Update `live_string_bytes` after an in-place `HeapObj::Str` capacity change.
    #[inline]
    pub fn record_string_delta(&mut self, old_bytes: usize, new_bytes: usize) {
        if new_bytes >= old_bytes {
            self.stats.live_string_bytes = self
                .stats
                .live_string_bytes
                .saturating_add((new_bytes - old_bytes) as u64);
        } else {
            self.stats.live_string_bytes = self
                .stats
                .live_string_bytes
                .saturating_sub((old_bytes - new_bytes) as u64);
        }
    }

    /// Exact resync of `live_container_bytes` across all live `Array` and `Hash` slots.
    #[cold]
    #[inline(never)]
    pub fn resync_container_bytes(&mut self) {
        let mut total = 0u64;
        for slot in self.slots.iter().flatten() {
            match &slot.obj {
                HeapObj::Array(a) => {
                    total = total.saturating_add(
                        a.capacity().saturating_mul(std::mem::size_of::<Value>()) as u64,
                    );
                }
                HeapObj::Hash(h) => {
                    total = total.saturating_add(h.estimated_bytes() as u64);
                }
                HeapObj::Io(io) => {
                    total = total.saturating_add(io.in_memory_bytes() as u64);
                }
                HeapObj::Regex(rx) => {
                    total = total.saturating_add(rx.estimated_bytes() as u64);
                }
                _ => {}
            }
        }
        self.stats.live_container_bytes = total;
    }

    /// Returns `true` if `max_heap_bytes` is non-zero and exceeded.
    #[inline]
    pub fn is_heap_limit_exceeded(&self) -> bool {
        self.max_heap_bytes != 0 && self.estimated_heap_bytes() > self.max_heap_bytes
    }

    /// Fallible allocation enforcing `max_heap_bytes` when non-zero.
    #[inline]
    pub fn try_alloc(&mut self, obj: HeapObj) -> Result<GcId, &'static str> {
        if self.max_heap_bytes != 0 {
            let add_bytes = std::mem::size_of::<Slot>().saturating_add(match &obj {
                HeapObj::Str(s) => s.capacity(),
                HeapObj::Array(a) => a.capacity().saturating_mul(std::mem::size_of::<Value>()),
                HeapObj::Hash(h) => h.estimated_bytes(),
                HeapObj::Io(io) => io.in_memory_bytes(),
                HeapObj::Regex(rx) => rx.estimated_bytes(),
                _ => 0,
            });
            if self.estimated_heap_bytes().saturating_add(add_bytes) > self.max_heap_bytes {
                return Err("Out of memory: heap byte limit exceeded");
            }
        }
        Ok(self.alloc(obj))
    }

    #[inline]
    pub fn alloc_io(&mut self, mut io: IoObj) -> GcId {
        if io.sysops.is_none() {
            io.sysops = Some(std::sync::Arc::clone(&self.sysops));
        }
        self.alloc(HeapObj::Io(Box::new(io)))
    }

    pub fn flush_all_io(&mut self) {
        for slot in self.slots.iter_mut().flatten() {
            if let HeapObj::Io(ref mut io) = slot.obj {
                let _ = io.flush_write();
            }
        }
    }

    #[inline]
    pub fn take_gcid_vec(&mut self, cap: usize) -> Vec<GcId> {
        if let Some(mut v) = self.free_gcid_vecs.pop() {
            v.clear();
            v
        } else {
            Vec::with_capacity(cap)
        }
    }

    #[inline]
    pub fn cycle_threshold(&self) -> usize {
        self.cycle_threshold
    }

    #[inline]
    pub fn alloc(&mut self, mut obj: HeapObj) -> GcId {
        match obj {
            HeapObj::Str(ref s) => {
                self.stats.live_string_bytes += s.capacity() as u64;
            }
            HeapObj::Array(ref a) => {
                self.stats.live_container_bytes = self.stats.live_container_bytes.saturating_add(
                    a.capacity().saturating_mul(std::mem::size_of::<Value>()) as u64,
                );
            }
            HeapObj::Hash(ref h) => {
                self.stats.live_container_bytes = self
                    .stats
                    .live_container_bytes
                    .saturating_add(h.estimated_bytes() as u64);
            }
            HeapObj::Io(ref mut io) => {
                self.stats.live_container_bytes = self
                    .stats
                    .live_container_bytes
                    .saturating_add(io.in_memory_bytes() as u64);
                if io.sysops.is_none() {
                    io.sysops = Some(std::sync::Arc::clone(&self.sysops));
                }
            }
            HeapObj::Regex(ref rx) => {
                self.stats.live_container_bytes = self
                    .stats
                    .live_container_bytes
                    .saturating_add(rx.estimated_bytes() as u64);
            }
            _ => {}
        }
        let id = if let Some(idx) = self.free_list.pop() {
            let gen = self.generations[idx as usize].wrapping_add(1);
            self.generations[idx as usize] = gen;
            self.slots[idx as usize] = Some(Slot {
                header: ObjHeader::new(1, gen),
                obj,
            });
            GcId(idx)
        } else {
            let idx = self.slots.len() as u32;
            self.generations.push(1);
            self.slots.push(Some(Slot {
                header: ObjHeader::new(1, 1),
                obj,
            }));
            GcId(idx)
        };
        self.stats.total_allocs += 1;
        self.stats.live_objects += 1;
        if self.stats.live_objects > self.stats.peak_live_objects {
            self.stats.peak_live_objects = self.stats.live_objects;
        }
        id
    }

    #[inline(always)]
    pub fn resolve_blessed_id_and_pkg(&self, inv: Value) -> Option<(GcId, SymId)> {
        let id = inv.as_heap()?;
        let slot = self.slots.get(id.0 as usize)?.as_ref()?;
        let tid = match slot.obj {
            HeapObj::Ref(t) => t,
            HeapObj::WeakRef(t, gen) if self.is_alive_gen(t, gen) => t,
            _ => return slot.header.blessed().map(|pkg| (id, pkg)),
        };
        let tslot = self.slots.get(tid.0 as usize)?.as_ref()?;
        tslot.header.blessed().map(|pkg| (tid, pkg))
    }

    #[inline(always)]
    pub fn get_container_mut_fast(&mut self, id: GcId) -> Option<&mut HeapObj> {
        self.slots
            .get_mut(id.0 as usize)
            .and_then(|s| s.as_mut().map(|slot| &mut slot.obj))
    }

    /// Overwrite an unshared (`rc == 1`) `HeapObj::Str` slot in-place with ASCII bytes.
    #[inline]
    pub fn reuse_ascii_str_slot(&mut self, id: GcId, bytes: &[u8]) -> bool {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            if slot.header.rc == 1 {
                if let HeapObj::Str(ref mut s) = slot.obj {
                    if self.utf8_cursor.0 == id.0 {
                        self.utf8_cursor.0 = u32::MAX;
                    }
                    let old_cap = s.capacity();
                    let v = unsafe { s.as_mut_vec() };
                    v.clear();
                    v.extend_from_slice(bytes);
                    let new_cap = v.capacity();
                    if new_cap != old_cap {
                        self.stats.live_string_bytes = self
                            .stats
                            .live_string_bytes
                            .saturating_sub(old_cap as u64)
                            + new_cap as u64;
                    }
                    slot.header.set_ascii_state(1);
                    return true;
                }
            }
        }
        false
    }

    /// Overwrite a steady-state `$_` (`rc == 2`, shared only by `dst` reg and `underscore_cell`)
    /// `HeapObj::Str` slot in-place with ASCII bytes.
    #[inline]
    pub fn reuse_underscore_ascii_fast(
        &mut self,
        dst_id: GcId,
        underscore_cell: GcId,
        bytes: &[u8],
    ) -> bool {
        if self.cell_get(underscore_cell) != Value::from_heap(dst_id) {
            return false;
        }
        if let Some(Some(slot)) = self.slots.get_mut(dst_id.0 as usize) {
            if slot.header.rc == 2 {
                if let HeapObj::Str(ref mut s) = slot.obj {
                    if self.utf8_cursor.0 == dst_id.0 {
                        self.utf8_cursor.0 = u32::MAX;
                    }
                    let old_cap = s.capacity();
                    let v = unsafe { s.as_mut_vec() };
                    v.clear();
                    v.extend_from_slice(bytes);
                    let new_cap = v.capacity();
                    if new_cap != old_cap {
                        self.stats.live_string_bytes = self
                            .stats
                            .live_string_bytes
                            .saturating_sub(old_cap as u64)
                            + new_cap as u64;
                    }
                    slot.header.set_ascii_state(1);
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub fn resolve_hash_id(&self, id: GcId) -> Option<GcId> {
        match self.slots.get(id.0 as usize)?.as_ref()? {
            Slot { obj: HeapObj::Hash(_), .. } => Some(id),
            Slot { obj: HeapObj::Ref(tid), .. } => {
                if matches!(self.slots.get(tid.0 as usize).and_then(|s| s.as_ref()), Some(Slot { obj: HeapObj::Hash(_), .. })) {
                    Some(*tid)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[inline(always)]
    pub fn resolve_hash_mut(&mut self, id: GcId) -> Option<&mut PerlHash> {
        let idx = id.0 as usize;
        let tid = match self.slots.get(idx)?.as_ref()?.obj {
            HeapObj::Hash(_) => idx,
            HeapObj::Ref(tid) => {
                let ti = tid.0 as usize;
                if ti == idx {
                    return None;
                }
                ti
            }
            _ => return None,
        };
        match self.slots.get_mut(tid)?.as_mut()?.obj {
            HeapObj::Hash(ref mut h) => Some(h),
            _ => None,
        }
    }

    /// Single-lookup zero-copy disjoint-slot hash increment for a heap `Str` key.
    /// Returns old inline-int `Value` on success (`Value::ZERO` if inserted/undef), or `Value::UNDEF` on fallback.
    #[inline]
    pub fn hash_inc_by_str_id(&mut self, hash_or_ref_id: GcId, key_str_id: GcId, delta: i64) -> Value {
        let len = self.slots.len();
        let hi = hash_or_ref_id.0 as usize;
        if hi >= len {
            return Value::UNDEF;
        }
        let Some(hs) = self.slots[hi].as_ref() else {
            return Value::UNDEF;
        };
        let tid = match hs.obj {
            HeapObj::Hash(_) => hi,
            HeapObj::Ref(t) => t.0 as usize,
            _ => return Value::UNDEF,
        };
        let ki = key_str_id.0 as usize;
        if tid == ki || tid >= len || ki >= len {
            return Value::UNDEF;
        }
        let ptr = self.slots.as_mut_ptr();
        let (Some(h_slot), Some(k_slot)) = (unsafe { (*ptr.add(tid)).as_mut() }, unsafe { (*ptr.add(ki)).as_ref() }) else {
            return Value::UNDEF;
        };
        let (HeapObj::Hash(m), HeapObj::Str(s)) = (&mut h_slot.obj, &k_slot.obj) else {
            return Value::UNDEF;
        };
        if s.len() <= 15 {
            let Some(mk) = pack_med_key(s) else {
                return Value::UNDEF;
            };
            m.try_inc_med_key(mk, delta)
        } else {
            m.try_inc_long_str(s.as_str(), delta)
        }
    }

    /// Single-lookup zero-copy disjoint-slot hash set for a heap `Str` key.
    /// Returns `Some(old_val_opt)` on success, `None` if `hash_or_ref_id` isn't a hash or `key_str_id` isn't a string.
    #[inline]
    pub fn hash_set_by_str_id(&mut self, hash_or_ref_id: GcId, key_str_id: GcId, val: Value) -> Option<Option<Value>> {
        let len = self.slots.len();
        let hi = hash_or_ref_id.0 as usize;
        if hi >= len {
            return None;
        }
        let tid = match self.slots[hi].as_ref()?.obj {
            HeapObj::Hash(_) => hi,
            HeapObj::Ref(t) => t.0 as usize,
            _ => return None,
        };
        let ki = key_str_id.0 as usize;
        if tid == ki || tid >= len || ki >= len {
            return None;
        }
        let ptr = self.slots.as_mut_ptr();
        let (h_slot, k_slot) = unsafe {
            (
                (*ptr.add(tid)).as_mut()?,
                (*ptr.add(ki)).as_ref()?,
            )
        };
        let (HeapObj::Hash(m), HeapObj::Str(s)) = (&mut h_slot.obj, &k_slot.obj) else {
            return None;
        };
        if s.len() <= 15 {
            let mk = pack_med_key(s)?;
            Some(m.insert_med_key(mk, val))
        } else {
            Some(m.insert_borrowed(s.as_str(), val))
        }
    }

    /// Single-lookup zero-copy hash lookup for a heap `Str` key.
    #[inline]
    pub fn hash_get_by_str_id(&self, hash_or_ref_id: GcId, key_str_id: GcId) -> Option<Value> {
        let len = self.slots.len();
        let hi = hash_or_ref_id.0 as usize;
        if hi >= len {
            return None;
        }
        let tid = match self.slots[hi].as_ref()?.obj {
            HeapObj::Hash(_) => hi,
            HeapObj::Ref(t) => t.0 as usize,
            _ => return None,
        };
        let ki = key_str_id.0 as usize;
        if tid >= len || ki >= len {
            return None;
        }
        let (HeapObj::Hash(m), HeapObj::Str(s)) = (
            &self.slots[tid].as_ref()?.obj,
            &self.slots[ki].as_ref()?.obj,
        ) else {
            return None;
        };
        if s.len() <= 15 {
            let mk = pack_med_key(s)?;
            Some(m.get_med_key(mk).unwrap_or(Value::UNDEF))
        } else {
            Some(m.get_str(s.as_str()).unwrap_or(Value::UNDEF))
        }
    }

    #[inline]
    pub fn alloc_str(&mut self, s: String) -> Value {
        if let Some(ss) = Value::from_small_str(&s) {
            return ss;
        }
        Value::from_heap(self.alloc(HeapObj::Str(s)))
    }

    #[inline]
    pub fn alloc_str_slice(&mut self, s: &str) -> Value {
        if let Some(ss) = Value::from_small_str(s) {
            return ss;
        }
        let owned = if let Some(mut buf) = self.free_strings.pop() {
            buf.clear();
            buf.push_str(s);
            buf
        } else {
            s.to_owned()
        };
        Value::from_heap(self.alloc(HeapObj::Str(owned)))
    }

    #[inline]
    pub fn alloc_str_val(&mut self, s: &str) -> Value {
        self.alloc_str_slice(s)
    }

    #[inline]
    pub fn alloc_ref(&mut self, target: GcId) -> Value {
        self.retain_id(target);
        Value::from_heap(self.alloc(HeapObj::Ref(target)))
    }

    /// Allocate a `{ ... }` hash owned directly by its `Ref` with `rc = 1` (zero bounce, zero false purple root!).
    #[inline]
    pub fn take_hash_box(&mut self, hash: PerlHash) -> Box<PerlHash> {
        if let Some(mut b) = self.free_hashes.pop() {
            *b = hash;
            b
        } else {
            Box::new(hash)
        }
    }

    #[inline(always)]
    fn recycle_hash_box(&mut self, mut hbox: Box<PerlHash>) {
        if self.free_hashes.len() < 4096 {
            match &mut *hbox {
                PerlHash::Small { len, .. } => *len = 0,
                other => *other = PerlHash::new(),
            }
            self.free_hashes.push(hbox);
        }
    }

    #[inline]
    pub fn alloc_hash_box(&mut self) -> GcId {
        let hbox = self
            .free_hashes
            .pop()
            .unwrap_or_else(|| Box::new(PerlHash::new()));
        self.alloc(HeapObj::Hash(hbox))
    }

    #[inline]
    pub fn alloc_hash_from(&mut self, hash: PerlHash) -> GcId {
        let hbox = self.take_hash_box(hash);
        self.alloc(HeapObj::Hash(hbox))
    }

    #[inline]
    pub fn alloc_hash_ref(&mut self, hash: PerlHash) -> Value {
        let hbox = self.take_hash_box(hash);
        if self.free_list.len() >= 2 {
            if let (Some(hidx), Some(ridx)) = (self.free_list.pop(), self.free_list.pop()) {
                let hgen = self.generations[hidx as usize].wrapping_add(1);
                self.generations[hidx as usize] = hgen;
                self.slots[hidx as usize] = Some(Slot {
                    header: ObjHeader::new(1, hgen),
                    obj: HeapObj::Hash(hbox),
                });
                let rgen = self.generations[ridx as usize].wrapping_add(1);
                self.generations[ridx as usize] = rgen;
                self.slots[ridx as usize] = Some(Slot {
                    header: ObjHeader::new(1, rgen),
                    obj: HeapObj::Ref(GcId(hidx)),
                });
                self.stats.total_allocs += 2;
                self.stats.live_objects += 2;
                if self.stats.live_objects > self.stats.peak_live_objects {
                    self.stats.peak_live_objects = self.stats.live_objects;
                }
                return Value::from_heap(GcId(ridx));
            }
        }
        let hid = self.alloc(HeapObj::Hash(hbox));
        Value::from_heap(self.alloc(HeapObj::Ref(hid)))
    }

    #[inline]
    pub fn alloc_array_ref1(&mut self, v: Value) -> Value {
        let mut vec = self.take_scratch_vec();
        vec.push(v);
        self.alloc_array_ref(vec)
    }

    #[inline]
    pub fn alloc_array_ref(&mut self, arr: Vec<Value>) -> Value {
        if self.free_list.len() >= 2 {
            if let (Some(aidx), Some(ridx)) = (self.free_list.pop(), self.free_list.pop()) {
                let agen = self.generations[aidx as usize].wrapping_add(1);
                self.generations[aidx as usize] = agen;
                self.slots[aidx as usize] = Some(Slot {
                    header: ObjHeader::new(1, agen),
                    obj: HeapObj::Array(arr),
                });
                let rgen = self.generations[ridx as usize].wrapping_add(1);
                self.generations[ridx as usize] = rgen;
                self.slots[ridx as usize] = Some(Slot {
                    header: ObjHeader::new(1, rgen),
                    obj: HeapObj::Ref(GcId(aidx)),
                });
                self.stats.total_allocs += 2;
                self.stats.live_objects += 2;
                if self.stats.live_objects > self.stats.peak_live_objects {
                    self.stats.peak_live_objects = self.stats.live_objects;
                }
                return Value::from_heap(GcId(ridx));
            }
        }
        let aid = self.alloc(HeapObj::Array(arr));
        Value::from_heap(self.alloc(HeapObj::Ref(aid)))
    }

    #[inline]
    pub fn take_scratch_str(&mut self) -> String {
        if let Some(mut s) = self.free_strings.pop() {
            s.clear();
            s
        } else {
            String::with_capacity(64)
        }
    }

    #[inline]
    pub fn take_scratch_vec(&mut self) -> Vec<Value> {
        if let Some(mut v) = self.free_vecs.pop() {
            v.clear();
            v
        } else {
            Vec::with_capacity(4)
        }
    }

    #[inline(never)]
    pub fn alloc_weak_ref(&mut self, target: GcId) -> Value {
        let gen = self.slot_gen(target);
        Value::from_heap(self.alloc(HeapObj::WeakRef(target, gen)))
    }

    #[inline]
    pub fn alloc_cell(&mut self, v: Value) -> GcId {
        self.retain(v);
        self.alloc(HeapObj::ScalarCell(v))
    }

    #[inline]
    pub fn slot_gen(&self, id: GcId) -> u32 {
        self.generations.get(id.0 as usize).copied().unwrap_or(0)
    }

    #[inline]
    pub fn is_alive_gen(&self, id: GcId, gen: u32) -> bool {
        if let Some(Some(slot)) = self.slots.get(id.0 as usize) {
            slot.header.gen == gen
        } else {
            false
        }
    }

    #[inline]
    pub fn gen_of(&self, id: GcId) -> u32 {
        self.slots
            .get(id.0 as usize)
            .and_then(|s| s.as_ref().map(|slot| slot.header.gen))
            .unwrap_or(0)
    }

    #[inline]
    pub fn get(&self, id: GcId) -> Option<&HeapObj> {
        self.slots
            .get(id.0 as usize)
            .and_then(|s| s.as_ref().map(|slot| &slot.obj))
    }

    #[inline]
    pub fn get_mut(&mut self, id: GcId) -> Option<&mut HeapObj> {
        if self.utf8_cursor.0 == id.0 {
            self.utf8_cursor.0 = u32::MAX;
        }
        self.slots.get_mut(id.0 as usize).and_then(|s| {
            s.as_mut().map(|slot| {
                slot.header.clear_ascii_state();
                &mut slot.obj
            })
        })
    }

    #[inline]
    pub fn slot(&self, id: GcId) -> Option<&Slot> {
        self.slots.get(id.0 as usize).and_then(|s| s.as_ref())
    }

    #[inline]
    pub fn slot_mut(&mut self, id: GcId) -> Option<&mut Slot> {
        if self.utf8_cursor.0 == id.0 {
            self.utf8_cursor.0 = u32::MAX;
        }
        self.slots.get_mut(id.0 as usize).and_then(|s| {
            s.as_mut().map(|slot| {
                slot.header.clear_ascii_state();
                slot
            })
        })
    }

    /// Append `tail` in-place to a `HeapObj::Str` slot while preserving its cached `ascii_state`
    /// (`1` stays `1` when appending ASCII onto an ASCII or empty string) and updating
    /// `live_string_bytes`. Returns `Some((is_ascii, new_len))`.
    #[inline]
    pub fn append_str_in_place(&mut self, id: GcId, tail: &str) -> Option<(bool, usize)> {
        if self.utf8_cursor.0 == id.0 {
            self.utf8_cursor.0 = u32::MAX;
        }
        let (oc, nc, is_ascii, new_len) = {
            let slot = self.slots.get_mut(id.0 as usize)?.as_mut()?;
            let prev = slot.header.ascii_state();
            let HeapObj::Str(ref mut s) = slot.obj else {
                return None;
            };
            let oc = s.capacity();
            let was_empty = s.is_empty();
            s.push_str(tail);
            let nc = s.capacity();
            let next_state = if prev == 1 || was_empty {
                if tail.is_ascii() { 1 } else { 0 }
            } else {
                0
            };
            slot.header.set_ascii_state(next_state);
            (oc, nc, next_state == 1, s.len())
        };
        if nc != oc {
            self.update_str_bytes(oc, nc);
        }
        Some((is_ascii, new_len))
    }

    /// Compute UTF-8 `(byte_start, byte_end)` for non-negative `start_c` and optional non-negative
    /// `len_c` on a `HeapObj::Str` slot without calling `s.chars().count()`, using a 1-slot
    /// per-id invalidated cursor cache and branchless Latin-1 stepping (`ascii_state == 3 | 4`).
    #[inline(never)]
    pub fn utf8_substr_range(
        &mut self,
        id: GcId,
        start_c: usize,
        len_c: Option<usize>,
    ) -> Option<(usize, usize)> {
        let st = self.str_encoding_state(id)?;
        let sgen = self.slot_gen(id);
        let bytes = match self.slots.get(id.0 as usize)?.as_ref()?.obj {
            HeapObj::Str(ref s) => s.as_bytes(),
            _ => return None,
        };
        let blen = bytes.len();
        if st == 1 {
            if start_c > blen {
                return None;
            }
            let bs = start_c;
            let be = match len_c {
                Some(l) => bs.saturating_add(l).min(blen),
                None => blen,
            };
            return Some((bs, be));
        }

        let (mut cur_c, mut cur_b) = if self.utf8_cursor.0 == id.0
            && self.utf8_cursor.1 == sgen
            && start_c >= self.utf8_cursor.2
            && self.utf8_cursor.3 <= blen
        {
            (self.utf8_cursor.2, self.utf8_cursor.3)
        } else {
            (0usize, 0usize)
        };

        let is_latin1 = st == 3 || st == 4;
        if is_latin1 {
            while cur_c < start_c && cur_b < blen {
                cur_b += 1 + ((bytes[cur_b] >> 7) as usize);
                cur_c += 1;
            }
            if cur_c < start_c {
                return None;
            }
            let bs = cur_b.min(blen);
            let be = match len_c {
                None => blen,
                Some(0) => bs,
                Some(l) => {
                    let target_c = cur_c.saturating_add(l);
                    while cur_c < target_c && cur_b < blen {
                        cur_b += 1 + ((bytes[cur_b] >> 7) as usize);
                        cur_c += 1;
                    }
                    cur_b.min(blen)
                }
            };
            self.utf8_cursor = (id.0, sgen, cur_c, cur_b.min(blen));
            Some((bs, be))
        } else {
            // Fall back to sentinel-aware substr when extended above-Unicode sentinels are present
            if let Ok(s_utf8) = std::str::from_utf8(bytes) {
                if s_utf8.contains("\u{10FFFE}\u{10FFFF}\u{10FFFE}") {
                    return None;
                }
            }
            #[inline(always)]
            fn utf8_width(b: u8) -> usize {
                if b < 0x80 {
                    1
                } else if b < 0xE0 {
                    2
                } else if b < 0xF0 {
                    3
                } else {
                    4
                }
            }
            while cur_c < start_c && cur_b < blen {
                cur_b += utf8_width(bytes[cur_b]);
                cur_c += 1;
            }
            if cur_c < start_c {
                return None;
            }
            let bs = cur_b.min(blen);
            let be = match len_c {
                None => blen,
                Some(0) => bs,
                Some(l) => {
                    let target_c = cur_c.saturating_add(l);
                    while cur_c < target_c && cur_b < blen {
                        cur_b += utf8_width(bytes[cur_b]);
                        cur_c += 1;
                    }
                    cur_b.min(blen)
                }
            };
            self.utf8_cursor = (id.0, sgen, cur_c, cur_b.min(blen));
            Some((bs, be))
        }
    }

    /// O(1) cached encoding state for a `HeapObj::Str` slot:
    /// `1` = pure ASCII (`s.as_bytes()` is exact raw bytes & `length == s.len()`),
    /// `2` = UTF-8 wide (contains a char `> 0xFF`, so raw wire bytes are also `s.as_bytes()`),
    /// `3` = Latin-1 high (contains `0x80..=0xFF` and no char `> 0xFF`).
    #[inline]
    pub fn str_encoding_state(&mut self, id: GcId) -> Option<u8> {
        let slot = self.slots.get_mut(id.0 as usize)?.as_mut()?;
        let st = slot.header.ascii_state();
        if st != 0 {
            return Some(st);
        }
        match &slot.obj {
            HeapObj::Str(s) => {
                let computed = if s.is_ascii() {
                    1
                } else {
                    // Single byte-level scan: UTF-8 codepoints <= 0xFF only use leading bytes
                    // < 0x80 (1-byte ASCII) or 0xC2..=0xC3 (2-byte U+0080..U+00FF).
                    // Any leading byte >= 0xC4 means a codepoint > 0xFF (UTF-8 wide).
                    let has_wide = s.as_bytes().iter().any(|&b| b >= 0xC4);
                    if has_wide { 2 } else { 3 }
                };
                slot.header.set_ascii_state(computed);
                Some(computed)
            }
            _ => None,
        }
    }

    /// Mark a verified Latin-1 high-byte `HeapObj::Str` slot (`state == 3`) as cached in the TLS
    /// raw-byte syswrite cache (`state = 4`). Any subsequent mutation via `get_mut`/`slot_mut`
    /// resets the low 5 bits back to `0`, invalidating the cache soundly while preserving high flags.
    #[inline]
    pub fn mark_str_latin1_cached(&mut self, id: GcId) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            if slot.header.ascii_state() == 3 {
                slot.header.set_ascii_state(4);
            }
        }
    }

    #[inline(never)]
    pub fn is_format(&self, id: GcId) -> bool {
        self.slot(id).is_some_and(|s| s.header.is_format())
    }

    #[inline]
    pub fn set_format(&mut self, id: GcId, v: bool) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.set_format(v);
        }
    }

    /// Allocate a `FORMAT` target slot (`ScalarCell(payload)` tagged with `ObjHeader::FLAG_FORMAT`)
    /// so `reftype_str()` returns `"FORMAT"` with zero `ObjHeader` or `HeapObj` size growth.
    #[cold]
    #[inline(never)]
    pub fn alloc_format(&mut self, payload: Value) -> GcId {
        let id = self.alloc_cell(payload);
        self.set_format(id, true);
        id
    }

    #[inline]
    pub fn is_lvalue(&self, id: GcId) -> bool {
        self.slot(id).is_some_and(|s| s.header.is_lvalue())
    }

    #[inline]
    pub fn set_lvalue(&mut self, id: GcId, v: bool) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.set_lvalue(v);
        }
    }

    /// Allocate an `LVALUE` target slot (e.g. `\pos`, `\pos($x)`) tagged with `ObjHeader::FLAG_LVALUE`
    /// so `reftype_str()` returns `"LVALUE"` with zero `ObjHeader` or `HeapObj` size growth.
    #[cold]
    #[inline(never)]
    pub fn alloc_lvalue(&mut self, target: Value) -> GcId {
        let id = self.alloc_cell(target);
        self.set_lvalue(id, true);
        id
    }

    #[inline]
    pub fn is_vstring(&self, id: GcId) -> bool {
        self.slot(id).is_some_and(|s| s.header.is_vstring())
    }

    #[inline(never)]
    pub fn set_vstring(&mut self, id: GcId, v: bool) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.set_vstring(v);
        }
    }

    #[inline(never)]
    pub fn alloc_vstring(&mut self, s: String) -> Value {
        let id = self.alloc(HeapObj::Str(s));
        self.set_vstring(id, true);
        Value::from_heap(id)
    }

    #[inline]
    pub fn is_utf8_flag(&self, id: GcId) -> bool {
        self.slot(id).is_some_and(|s| s.header.is_utf8())
    }

    #[inline]
    pub fn set_utf8_flag(&mut self, id: GcId, v: bool) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.set_utf8(v);
        }
    }

    #[inline]
    pub fn is_tainted(&self, id: GcId) -> bool {
        self.slot(id).is_some_and(|s| s.header.is_tainted())
    }

    #[inline]
    pub fn set_tainted(&mut self, id: GcId, v: bool) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.set_tainted(v);
        }
    }

    /// O(1) cached ASCII check for a `HeapObj::Str` slot (computes & caches on first access).
    #[inline]
    pub fn str_is_ascii(&mut self, id: GcId) -> Option<bool> {
        self.str_encoding_state(id).map(|st| st == 1)
    }

    #[inline]
    pub fn blessed(&self, id: GcId) -> Option<SymId> {
        self.slot(id).and_then(|s| s.header.blessed())
    }

    #[inline]
    pub fn set_blessed(&mut self, id: GcId, pkg: Option<SymId>) {
        if let Some(slot) = self.slot_mut(id) {
            slot.header.set_blessed(pkg);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn has_blessed_pkg(&self, pkg: SymId) -> bool {
        self.slots
            .iter()
            .any(|s| s.as_ref().is_some_and(|sl| sl.header.blessed() == Some(pkg)))
    }

    #[cold]
    #[inline(never)]
    pub fn rebless_all(&mut self, from: SymId, to: SymId) {
        for slot_opt in &mut self.slots {
            if let Some(slot) = slot_opt {
                if slot.header.blessed() == Some(from) {
                    slot.header.set_blessed(Some(to));
                }
            }
        }
    }

    #[inline]
    pub fn reftype_str(&self, id: GcId) -> &'static str {
        let Some(slot) = self.slot(id) else {
            return "SCALAR";
        };
        if slot.header.is_format() {
            return "FORMAT";
        }
        if slot.header.is_lvalue() {
            return "LVALUE";
        }
        match &slot.obj {
            HeapObj::ScalarCell(inner) => {
                if slot.header.is_vstring() {
                    return "VSTRING";
                }
                self.reftype_scalar_inner(*inner)
            }
            HeapObj::LvalueElem { container, key, is_hash } => {
                self.reftype_lvalue_elem_cold(*container, *key, *is_hash)
            }
            HeapObj::Str(_) if slot.header.is_vstring() => "VSTRING",
            o => o.reftype_str(),
        }
    }

    #[inline]
    fn reftype_scalar_inner(&self, inner: Value) -> &'static str {
        if let Some(inner_id) = inner.as_heap() {
            if let Some(islot) = self.slot(inner_id) {
                if islot.header.is_format() {
                    return "FORMAT";
                }
                if islot.header.is_lvalue() {
                    return "LVALUE";
                }
                if islot.header.is_vstring() {
                    return "VSTRING";
                }
                match islot.obj {
                    HeapObj::Ref(_) | HeapObj::WeakRef(_, _) => return "REF",
                    HeapObj::Glob(_) => return "GLOB",
                    HeapObj::Regex(_) => return "REGEXP",
                    HeapObj::LvalueSubstr { .. } => return "LVALUE",
                    _ => {}
                }
            }
        }
        "SCALAR"
    }

    #[cold]
    #[inline(never)]
    fn reftype_lvalue_elem_cold(&self, container: GcId, key: Value, is_hash: bool) -> &'static str {
        let elem = if is_hash {
            match self.get(container) {
                Some(HeapObj::Hash(m)) => {
                    if key.is_small_str() {
                        m.get_by_val(key, "")
                    } else if let Some(kid) = key.as_heap() {
                        match self.get(kid) {
                            Some(HeapObj::Str(s)) => m.get_str(s),
                            Some(HeapObj::DualVar(dv)) => m.get_str(&dv.str_val),
                            _ => None,
                        }
                    } else if let Some(i) = key.as_inline_int() {
                        let s = i.to_string();
                        m.get_str(&s)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        } else {
            // Array element (or AryLen sentinel when key is undef -> returns None -> "SCALAR")
            match (self.get(container), key.as_inline_int()) {
                (Some(HeapObj::Array(arr)), Some(idx)) => {
                    let u = if idx < 0 {
                        let resolved = arr.len() as i64 + idx;
                        if resolved < 0 {
                            return "SCALAR";
                        }
                        resolved as usize
                    } else {
                        idx as usize
                    };
                    arr.get(u).copied()
                }
                _ => None,
            }
        };
        let Some(v) = elem else {
            return "SCALAR";
        };
        if let Some(vid) = v.as_heap() {
            if let Some(vslot) = self.slot(vid) {
                if vslot.header.is_format() {
                    return "FORMAT";
                }
                if vslot.header.is_lvalue() {
                    return "LVALUE";
                }
                if vslot.header.is_vstring() {
                    return "VSTRING";
                }
                match vslot.obj {
                    HeapObj::ScalarCell(inner) => return self.reftype_scalar_inner(inner),
                    HeapObj::Ref(_) | HeapObj::WeakRef(_, _) => return "REF",
                    HeapObj::Glob(_) => return "GLOB",
                    HeapObj::Regex(_) => return "REGEXP",
                    HeapObj::LvalueSubstr { .. } => return "LVALUE",
                    _ => {}
                }
            }
        }
        "SCALAR"
    }

    #[inline]
    pub fn rc_of(&self, id: GcId) -> u32 {
        self.slot(id).map(|s| s.header.rc).unwrap_or(0)
    }

    #[cold]
    #[inline(never)]
    pub fn effective_refcnt(&self, id: GcId) -> u32 {
        let base_rc = self.rc_of(id);
        let mut wrappers: u32 = 0;
        let mut wrapper_rc_sum: u32 = 0;
        for slot_opt in &self.slots {
            if let Some(slot) = slot_opt {
                if let HeapObj::Ref(tid) = slot.obj {
                    if tid == id && slot.header.rc > 0 {
                        wrappers = wrappers.saturating_add(1);
                        wrapper_rc_sum = wrapper_rc_sum.saturating_add(slot.header.rc);
                    }
                }
            }
        }
        base_rc.saturating_sub(wrappers).saturating_add(wrapper_rc_sum)
    }

    /// Account for string capacity growth when mutating a `HeapObj::Str` in place.
    pub fn update_str_bytes(&mut self, old_cap: usize, new_cap: usize) {
        if new_cap >= old_cap {
            self.stats.live_string_bytes += (new_cap - old_cap) as u64;
        } else {
            self.stats.live_string_bytes = self
                .stats
                .live_string_bytes
                .saturating_sub((old_cap - new_cap) as u64);
        }
    }

    /// Update a `ScalarCell`'s contained value, retaining the new and releasing the old.
    #[inline]
    pub fn cell_set(&mut self, cell_id: GcId, new_val: Value) {
        self.retain(new_val);
        let old = if let Some(HeapObj::ScalarCell(inner)) = self.get_mut(cell_id) {
            let old = *inner;
            *inner = new_val;
            Some(old)
        } else {
            None
        };
        if let Some(old_v) = old {
            self.release(old_v);
        } else {
            self.release(new_val);
        }
    }

    #[inline]
    pub fn cell_get(&self, cell_id: GcId) -> Value {
        if let Some(HeapObj::ScalarCell(v)) = self.get(cell_id) {
            *v
        } else {
            Value::UNDEF
        }
    }

    #[inline]
    pub fn retain(&mut self, v: Value) {
        if let Some(id) = v.as_heap() {
            self.retain_id(id);
        }
    }

    #[inline]
    pub fn retain_id(&mut self, id: GcId) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            slot.header.rc = slot.header.rc.saturating_add(1);
            slot.header.color = GcColor::Black;
        }
    }

    #[inline]
    pub fn release(&mut self, v: Value) {
        if let Some(id) = v.as_heap() {
            self.release_id(id);
        }
    }

    /// Release a strong reference to `id`.
    /// Fast path handles `rc > 1` and unblessed `Str` `rc == 1` inline with zero cold-call overhead.
    #[inline]
    pub fn release_id(&mut self, id: GcId) {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            if slot.header.rc > 1 {
                slot.header.rc -= 1;
                if slot.obj.is_cycle_candidate() && slot.header.color != GcColor::Purple {
                    slot.header.color = GcColor::Purple;
                    if !slot.header.buffered {
                        slot.header.buffered = true;
                        self.push_purple_root(id);
                    }
                }
                return;
            }
            if !slot.header.is_blessed() && matches!(slot.obj, HeapObj::Str(_)) {
                if let Some(taken) = self.slots[id.0 as usize].take() {
                    if let HeapObj::Str(s) = taken.obj {
                        let cap = s.capacity();
                        self.stats.live_string_bytes = self
                            .stats
                            .live_string_bytes
                            .saturating_sub(cap as u64);
                        if cap <= 256 && self.free_strings.len() < 64 {
                            self.free_strings.push(s);
                        }
                    }
                    self.generations[id.0 as usize] =
                        self.generations[id.0 as usize].wrapping_add(1);
                    self.free_list.push(id.0);
                    self.stats.total_frees += 1;
                    self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
                    return;
                }
            }
        }
        self.release_id_slow(id);
    }

    #[inline]
    pub fn release_unless_small_str(&mut self, id: GcId) -> bool {
        if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
            if slot.header.rc > 1 {
                slot.header.rc -= 1;
                if slot.obj.is_cycle_candidate() && slot.header.color != GcColor::Purple {
                    slot.header.color = GcColor::Purple;
                    if !slot.header.buffered {
                        slot.header.buffered = true;
                        self.push_purple_root(id);
                    }
                }
                return true;
            }
            if !slot.header.is_blessed()
                && matches!(&slot.obj, HeapObj::Str(st) if st.capacity() <= 256)
            {
                return false;
            }
        }
        self.release_id(id);
        true
    }

    #[cold]
    #[inline(never)]
    fn release_qr_code_closures_cold(
        &mut self,
        cur: GcId,
        stack_buf: &mut [GcId; 64],
        sp: &mut usize,
        overflow: &mut Vec<GcId>,
    ) {
        if let Some(closures) = self.qr_code_closures.remove(&cur) {
            for (cid, _, _) in closures {
                if *sp < 64 {
                    stack_buf[*sp] = cid;
                    *sp += 1;
                } else {
                    overflow.push(cid);
                }
            }
        }
    }

    #[inline(never)]
    fn release_id_slow(&mut self, id: GcId) {
        let mut stack_buf = [GcId(0); 64];
        let mut sp = 1usize;
        stack_buf[0] = id;
        let mut overflow: Vec<GcId> = Vec::new();
        while sp > 0 || !overflow.is_empty() {
            let cur = if let Some(x) = overflow.pop() {
                x
            } else {
                sp -= 1;
                stack_buf[sp]
            };
            let action = match self.slots.get_mut(cur.0 as usize) {
                Some(Some(slot)) => {
                    if slot.header.rc == 0 {
                        continue;
                    }
                    slot.header.rc -= 1;
                    if slot.header.rc == 0 {
                        if slot.header.is_blessed() && !slot.header.destroying {
                            // Keep alive until VM runs $obj->DESTROY() deterministically.
                            slot.header.destroying = true;
                            slot.header.rc = 1;
                            slot.header.color = GcColor::Black;
                            2 // schedule destroy
                        } else {
                            1 // free now
                        }
                    } else if slot.obj.is_cycle_candidate() && slot.header.color != GcColor::Purple {
                        slot.header.color = GcColor::Purple;
                        if !slot.header.buffered {
                            slot.header.buffered = true;
                            3 // push purple
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                _ => 0,
            };

            match action {
                1 => {
                    if let Some(slot) = self.slots[cur.0 as usize].take() {
                        if slot.header.buffered {
                            self.dead_purple_hint = self.dead_purple_hint.saturating_add(1);
                        }
                        match slot.obj {
                            HeapObj::Str(s) => {
                                let cap = s.capacity();
                                self.stats.live_string_bytes = self
                                    .stats
                                    .live_string_bytes
                                    .saturating_sub(cap as u64);
                                if cap <= 256 && self.free_strings.len() < 64 {
                                    self.free_strings.push(s);
                                }
                            }
                            HeapObj::Array(mut arr) => {
                                for v in &arr {
                                    if let Some(child) = v.as_heap() {
                                        if sp < 64 {
                                            stack_buf[sp] = child;
                                            sp += 1;
                                        } else {
                                            overflow.push(child);
                                        }
                                    }
                                }
                                let cap = arr.capacity();
                                self.stats.live_container_bytes = self
                                    .stats
                                    .live_container_bytes
                                    .saturating_sub(
                                        cap.saturating_mul(std::mem::size_of::<Value>()) as u64,
                                    );
                                if cap > 0
                                    && ((cap <= 8 && self.free_vecs.len() < 256)
                                        || (cap <= 64 && self.free_vecs.len() < 16))
                                {
                                    arr.clear();
                                    self.free_vecs.push(arr);
                                }
                            }
                            HeapObj::Io(mut io) => {
                                self.stats.live_container_bytes = self
                                    .stats
                                    .live_container_bytes
                                    .saturating_sub(io.in_memory_bytes() as u64);
                                let utf8_layer = io.utf8_layer;
                                if let Some((cell_id, buf, dirty)) = io.close_io() {
                                    if dirty
                                        && !self.teardown
                                        && matches!(self.get(cell_id), Some(HeapObj::ScalarCell(_)))
                                    {
                                        let avail_budget = if self.max_heap_bytes != 0 {
                                            Some(
                                                self.max_heap_bytes
                                                    .saturating_sub(self.estimated_heap_bytes()),
                                            )
                                        } else {
                                            None
                                        };
                                        let str_limit = self.max_str_bytes;
                                        let synced_str = if utf8_layer {
                                            let limit = avail_budget
                                                .map(|b| b.min(str_limit.saturating_add(buf.capacity())))
                                                .unwrap_or(usize::MAX);
                                            let s = bytes_to_string_lossy_exact(
                                                buf,
                                                if avail_budget.is_some() || str_limit != usize::MAX {
                                                    Some(limit)
                                                } else {
                                                    None
                                                },
                                            );
                                            s.filter(|st| st.len() <= str_limit)
                                        } else if buf.is_ascii() {
                                            if buf.len() > str_limit
                                                || avail_budget.is_some_and(|lim| buf.capacity() > lim)
                                            {
                                                None
                                            } else {
                                                // SAFETY: All bytes are 7-bit ASCII (valid UTF-8).
                                                Some(unsafe { String::from_utf8_unchecked(buf) })
                                            }
                                        } else {
                                            let est_len = buf.len().saturating_add(
                                                buf.iter().filter(|&&b| b >= 0x80).count(),
                                            );
                                            if est_len > str_limit
                                                || avail_budget.is_some_and(|lim| {
                                                    buf.capacity().saturating_add(est_len) > lim
                                                })
                                            {
                                                None
                                            } else {
                                                let mut s = String::new();
                                                if s.try_reserve_exact(est_len).is_ok() {
                                                    for b in buf {
                                                        s.push(b as char);
                                                    }
                                                    Some(s)
                                                } else {
                                                    None
                                                }
                                            }
                                        };
                                        if let Some(s) = synced_str {
                                            let sv = self.alloc_str(s);
                                            self.cell_set(cell_id, sv);
                                            self.release(sv);
                                        }
                                    }
                                    if sp < 64 {
                                        stack_buf[sp] = cell_id;
                                        sp += 1;
                                    } else {
                                        overflow.push(cell_id);
                                    }
                                } else {
                                    HeapObj::Io(io).for_each_child(|child| {
                                        if sp < 64 {
                                            stack_buf[sp] = child;
                                            sp += 1;
                                        } else {
                                            overflow.push(child);
                                        }
                                    });
                                }
                            }
                            HeapObj::Regex(rx) => {
                                self.stats.live_container_bytes = self
                                    .stats
                                    .live_container_bytes
                                    .saturating_sub(rx.estimated_bytes() as u64);
                                if !self.qr_code_closures.is_empty() {
                                    self.release_qr_code_closures_cold(
                                        cur,
                                        &mut stack_buf,
                                        &mut sp,
                                        &mut overflow,
                                    );
                                }
                            }
                            HeapObj::Hash(hbox) => {
                                self.stats.live_container_bytes = self
                                    .stats
                                    .live_container_bytes
                                    .saturating_sub(hbox.estimated_bytes() as u64);
                                hbox.for_each_child(|child| {
                                    if sp < 64 {
                                        stack_buf[sp] = child;
                                        sp += 1;
                                    } else {
                                        overflow.push(child);
                                    }
                                });
                                self.recycle_hash_box(hbox);
                            }
                            other => {
                                other.for_each_child(|child| {
                                    if sp < 64 {
                                        stack_buf[sp] = child;
                                        sp += 1;
                                    } else {
                                        overflow.push(child);
                                    }
                                });
                            }
                        }
                        self.generations[cur.0 as usize] =
                            self.generations[cur.0 as usize].wrapping_add(1);
                        self.free_list.push(cur.0);
                        self.stats.total_frees += 1;
                        self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
                    }
                }
                2 => {
                    self.pending_destroys.push(PendingDestroy {
                        id: cur,
                        cyclic: false,
                    });
                }
                3 => {
                    self.push_purple_root(cur);
                }
                _ => {}
            }
        }
    }

    /// Finish destroying a blessed object after its `DESTROY` method has run.
    pub fn finish_destroy(&mut self, pending: PendingDestroy) {
        self.stats.destroys_run += 1;
        if pending.cyclic {
            // Break outgoing edges of a cyclic blessed object so the cycle collapses immediately.
            let children = if let Some(Some(slot)) = self.slots.get_mut(pending.id.0 as usize) {
                let mut kids = Vec::new();
                slot.obj.for_each_child(|c| kids.push(c));
                let old = std::mem::replace(&mut slot.obj, HeapObj::BigInt(PackedI128::new(0)));
                if let HeapObj::Str(ref s) = old {
                    self.stats.live_string_bytes = self
                        .stats
                        .live_string_bytes
                        .saturating_sub(s.capacity() as u64);
                }
                kids
            } else {
                Vec::new()
            };
            self.release_id(pending.id);
            for child in children {
                self.release_id(child);
            }
        } else {
            self.release_id(pending.id);
        }
    }

    #[inline(never)]
    fn push_purple_root(&mut self, id: GcId) {
        if self.purple_roots.len() >= 1024
            && self.purple_roots.len() > (self.stats.live_objects as usize).saturating_mul(2)
        {
            self.prune_dead_purple_roots();
        }
        self.purple_roots.push(id);
    }

    #[inline(never)]
    fn prune_dead_purple_roots(&mut self) {
        self.dead_purple_hint = 0;
        let slots = &mut self.slots;
        for &id in &self.purple_roots {
            if let Some(Some(slot)) = slots.get_mut(id.0 as usize) {
                slot.header.buffered = false;
            }
        }
        self.purple_roots.retain(|&id| {
            if let Some(Some(slot)) = slots.get_mut(id.0 as usize) {
                if slot.header.color == GcColor::Purple && !slot.header.buffered {
                    slot.header.buffered = true;
                    return true;
                }
            }
            false
        });
    }

    /// Automatically run cycle collection when live purple roots exceed threshold.
    #[inline(never)]
    pub fn maybe_collect_cycles(&mut self) -> usize {
        if self.purple_roots.len() >= self.cycle_threshold {
            // Prune freed/blackened/duplicate roots only when a meaningful fraction (>= 25%)
            // of buffered roots were freed or `purple_roots > live_objects`, so long-lived server
            // heaps avoid spurious full cycle scans while genuine cyclic graphs never thrash.
            if (self.dead_purple_hint as usize) >= (self.cycle_threshold >> 2)
                || self.purple_roots.len() > (self.stats.live_objects as usize)
            {
                self.prune_dead_purple_roots();
                if self.purple_roots.len() < self.cycle_threshold {
                    return 0;
                }
            }
            let collected = self.collect_cycles();
            // Dynamically adapt threshold to avoid thrashing while staying L2-hot.
            if self.purple_roots.is_empty() && collected == 0 {
                self.cycle_threshold = (self.cycle_threshold * 2).min(16_384);
            } else if collected > 0 {
                self.cycle_threshold = (self.cycle_threshold / 2).max(8_192);
            }
            collected
        } else {
            0
        }
    }

    #[inline(never)]
    fn take_cycle_scratch(&mut self) -> Box<CycleScratch> {
        self.cycle_scratch
            .take()
            .unwrap_or_else(|| Box::new(CycleScratch::default()))
    }

    /// Run a full Bacon-Rajan 3-phase cycle collection pass.
    /// Includes a sound 1-pass fast path for pure N-node `Ref -> (Hash|Array) -> ... -> Ref` rings.
    /// Returns the number of cyclic objects reclaimed (or scheduled for `DESTROY`).
    #[inline(never)]
    pub fn collect_cycles(&mut self) -> usize {
        self.dead_purple_hint = 0;
        if self.purple_roots.is_empty() {
            return 0;
        }
        self.stats.cycle_runs += 1;

        // Take current purple roots + lazily allocated scratch buffers (zero per-run Vec alloc!)
        let mut roots = std::mem::take(&mut self.purple_roots);
        let mut scratch = self.take_cycle_scratch();
        scratch.gc_live_roots.clear();
        scratch.gc_deferred.clear();
        scratch.gc_stack.clear();
        scratch.gc_kids.clear();
        scratch.gc_black.clear();
        scratch.gc_white.clear();
        scratch.gc_ext.clear();
        let mut fast_collected = 0usize;

        // Fast 1-pass path: pure Ref -> (Hash|Array) -> ... -> Ref rings of any length
        // and bounded small closed SCCs. Bail out to linear-time Bacon-Rajan after repeated
        // misses so large live trees/DAGs never trigger O(V^2) repeated probes.
        let mut ring_fails = 0usize;
        let mut scc_fails = 0usize;
        for &id in &roots {
            let is_purple = match self.slots.get(id.0 as usize) {
                Some(Some(s)) => s.header.color == GcColor::Purple,
                _ => false,
            };
            if !is_purple {
                if let Some(Some(s)) = self.slots.get_mut(id.0 as usize) {
                    s.header.buffered = false;
                }
                continue;
            }
            if ring_fails < 32 {
                if let Some(freed) = self.try_collect_ring(id, &mut scratch) {
                    fast_collected += freed;
                    ring_fails = 0;
                    continue;
                }
                ring_fails += 1;
            }
            if scc_fails < 16 {
                if let Some(freed) = self.try_collect_closed_scc(
                    id,
                    &mut scratch.ring_refs,
                    &mut scratch.gc_stack,
                    &mut scratch.gc_kids,
                ) {
                    fast_collected += freed;
                    scc_fails = 0;
                    continue;
                }
                scc_fails += 1;
            }
            scratch.gc_deferred.push(id);
        }

        if scratch.gc_deferred.is_empty() {
            roots.clear();
            if self.purple_roots.is_empty() {
                self.purple_roots = roots;
            }
            self.cycle_scratch = Some(scratch);
            return fast_collected;
        }

        let CycleScratch {
            gc_live_roots: live_roots,
            gc_deferred: deferred_purple,
            gc_stack: stack,
            gc_kids: kids,
            gc_black: black_stack,
            gc_white: white_set,
            ..
        } = &mut *scratch;

        // Phase 1: Mark Gray — tentatively subtract internal references in purple subgraphs.
        for &id in deferred_purple.iter() {
            let is_purple = match self.slots.get(id.0 as usize) {
                Some(Some(s)) => s.header.color == GcColor::Purple,
                _ => false,
            };
            if is_purple {
                self.mark_gray(id, stack, kids);
                live_roots.push(id);
            } else if let Some(Some(s)) = self.slots.get_mut(id.0 as usize) {
                s.header.buffered = false;
            }
        }

        // Phase 2: Scan — anything with rc > 0 after subtracting internal edges is externally live.
        for &id in live_roots.iter() {
            self.scan(id, stack, kids, black_stack);
        }

        // Phase 3: Collect White set (mark gathered white slots as Gray temporarily — O(1), zero hashing!).
        for &id in live_roots.iter() {
            if let Some(s) = self.slot_mut(id) {
                s.header.buffered = false;
            }
            self.gather_white(id, white_set, stack);
        }

        if white_set.is_empty() {
            roots.clear();
            if self.purple_roots.is_empty() {
                self.purple_roots = roots;
            }
            self.cycle_scratch = Some(scratch);
            return fast_collected;
        }

        let has_undestroyed_blessed = self.has_any_destroy
            && white_set.iter().any(|&id| {
                self.slot(id)
                    .map(|s| s.header.is_blessed() && !s.header.destroying)
                    .unwrap_or(false)
            });

        let collected_count = white_set.len();

        if !has_undestroyed_blessed {
            // Fast path: no blessed objects need DESTROY.
            // Every edge `w -> ext` from `white_set` was ALREADY decremented during `mark_gray(w)`
            // and never restored by `scan_black` (since `w` is White). Therefore surviving external
            // targets already have their exact post-collection refcount — do NOT release them again.
            for &id in white_set.iter() {
                if let Some(slot) = self.slots[id.0 as usize].take() {
                    match slot.obj {
                        HeapObj::Str(s) => {
                            let cap = s.capacity();
                            self.stats.live_string_bytes = self
                                .stats
                                .live_string_bytes
                                .saturating_sub(cap as u64);
                            if cap <= 256 && self.free_strings.len() < 64 {
                                self.free_strings.push(s);
                            }
                        }
                        HeapObj::Array(mut arr) => {
                            let cap = arr.capacity();
                            self.stats.live_container_bytes = self
                                .stats
                                .live_container_bytes
                                .saturating_sub(
                                    cap.saturating_mul(std::mem::size_of::<Value>()) as u64,
                                );
                            if cap > 0
                                && ((cap <= 8 && self.free_vecs.len() < 10_000)
                                    || (cap <= 64 && self.free_vecs.len() < 16))
                            {
                                arr.clear();
                                self.free_vecs.push(arr);
                            }
                        }
                        HeapObj::Closure { upvalues, .. } => {
                            let mut upvalues = upvalues.into_vec();
                            let cap = upvalues.capacity();
                            if cap > 0 && cap <= 8 && self.free_gcid_vecs.len() < 256 {
                                upvalues.clear();
                                self.free_gcid_vecs.push(upvalues);
                            }
                        }
                        HeapObj::Hash(hbox) => {
                            self.stats.live_container_bytes = self
                                .stats
                                .live_container_bytes
                                .saturating_sub(hbox.estimated_bytes() as u64);
                            self.recycle_hash_box(hbox);
                        }
                        HeapObj::Io(io) => {
                            self.stats.live_container_bytes = self
                                .stats
                                .live_container_bytes
                                .saturating_sub(io.in_memory_bytes() as u64);
                        }
                        HeapObj::Regex(rx) => {
                            self.stats.live_container_bytes = self
                                .stats
                                .live_container_bytes
                                .saturating_sub(rx.estimated_bytes() as u64);
                        }
                        _ => {}
                    }
                    self.generations[id.0 as usize] =
                        self.generations[id.0 as usize].wrapping_add(1);
                    self.free_list.push(id.0);
                    self.stats.total_frees += 1;
                    self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
                    self.stats.cycles_collected += 1;
                }
            }
        } else {
            // Blessed objects exist in this unreachable cycle.
            // Restore ALL outgoing refcounts (both internal white and external surviving children)
            // because `white_set` objects remain alive until `DESTROY` completes and releases them.
            let mut restore_edges = Vec::new();
            for &id in white_set.iter() {
                if let Some(Some(slot)) = self.slots.get(id.0 as usize) {
                    slot.obj.for_each_child(|child| {
                        restore_edges.push(child);
                    });
                }
            }
            for &id in white_set.iter() {
                if let Some(slot) = self.slot_mut(id) {
                    slot.header.color = GcColor::Black;
                }
            }
            for child in restore_edges {
                if let Some(slot) = self.slot_mut(child) {
                    slot.header.rc = slot.header.rc.saturating_add(1);
                }
            }
            // Schedule each undestroyed blessed object in the cycle for deterministic DESTROY.
            // Re-buffer non-blessed cycle candidates as Purple so separate unblessed cycles in the
            // same batch (e.g., self-referencing closures) are collected on the next pass.
            for &id in white_set.iter() {
                let mut action = 0u8;
                if let Some(slot) = self.slot_mut(id) {
                    if slot.header.is_blessed() && !slot.header.destroying {
                        slot.header.destroying = true;
                        slot.header.rc = slot.header.rc.saturating_add(1);
                        action = 1;
                    } else if !slot.header.is_blessed()
                        && slot.obj.is_cycle_candidate()
                        && !slot.header.buffered
                    {
                        slot.header.color = GcColor::Purple;
                        slot.header.buffered = true;
                        action = 2;
                    }
                }
                if action == 1 {
                    self.pending_destroys.push(PendingDestroy {
                        id,
                        cyclic: true,
                    });
                } else if action == 2 {
                    self.purple_roots.push(id);
                }
            }
        }

        roots.clear();
        if self.purple_roots.is_empty() {
            self.purple_roots = roots;
        }
        self.cycle_scratch = Some(scratch);
        fast_collected + collected_count
    }

    #[inline(never)]
    fn free_slot_fast(&mut self, id: GcId, is_cyclic: bool) {
        if let Some(slot) = self.slots[id.0 as usize].take() {
            match slot.obj {
                HeapObj::Str(s) => {
                    let cap = s.capacity();
                    self.stats.live_string_bytes = self
                        .stats
                        .live_string_bytes
                        .saturating_sub(cap as u64);
                    if cap <= 256 && self.free_strings.len() < 64 {
                        self.free_strings.push(s);
                    }
                }
                HeapObj::Array(mut arr) => {
                    let cap = arr.capacity();
                    self.stats.live_container_bytes = self
                        .stats
                        .live_container_bytes
                        .saturating_sub(cap.saturating_mul(std::mem::size_of::<Value>()) as u64);
                    if cap > 0
                        && ((cap <= 8 && self.free_vecs.len() < 10_000)
                            || (cap <= 64 && self.free_vecs.len() < 16))
                    {
                        arr.clear();
                        self.free_vecs.push(arr);
                    }
                }
                HeapObj::Closure { upvalues, .. } => {
                    let mut upvalues = upvalues.into_vec();
                    let cap = upvalues.capacity();
                    if cap > 0 && cap <= 8 && self.free_gcid_vecs.len() < 256 {
                        upvalues.clear();
                        self.free_gcid_vecs.push(upvalues);
                    }
                }
                HeapObj::Hash(hbox) => {
                    self.stats.live_container_bytes = self
                        .stats
                        .live_container_bytes
                        .saturating_sub(hbox.estimated_bytes() as u64);
                    self.recycle_hash_box(hbox);
                }
                HeapObj::Io(io) => {
                    self.stats.live_container_bytes = self
                        .stats
                        .live_container_bytes
                        .saturating_sub(io.in_memory_bytes() as u64);
                }
                HeapObj::Regex(rx) => {
                    self.stats.live_container_bytes = self
                        .stats
                        .live_container_bytes
                        .saturating_sub(rx.estimated_bytes() as u64);
                }
                _ => {}
            }
            self.generations[id.0 as usize] =
                self.generations[id.0 as usize].wrapping_add(1);
            self.free_list.push(id.0);
            self.stats.total_frees += 1;
            self.stats.live_objects = self.stats.live_objects.saturating_sub(1);
            if is_cyclic {
                self.stats.cycles_collected += 1;
            }
        }
    }

    /// General 1-pass L1-hot collector for arbitrary closed unreachable cyclic components
    /// (any topology, any size — e.g. doubly-linked lists, arbitrary graphs, mixed Hash/Array/Ref/Closure).
    /// Precondition: zero slots in the heap are currently `GcColor::Gray`.
    /// Returns `Some(freed)` iff the entire reachable subgraph from `r0` is unblessed (or `!has_any_destroy`)
    /// and has zero external incoming edges (`rc == 0` for every node after subtracting internal edges).
    #[inline(never)]
    fn try_collect_closed_scc(
        &mut self,
        r0: GcId,
        comp: &mut Vec<(GcId, GcColor)>,
        stack: &mut Vec<GcId>,
        kids: &mut Vec<GcId>,
    ) -> Option<usize> {
        comp.clear();
        stack.clear();
        stack.push(r0);
        let mut aborted = false;

        const MAX_FAST_SCC_NODES: usize = 64;
        while let Some(u) = stack.pop() {
            if comp.len() >= MAX_FAST_SCC_NODES {
                aborted = true;
                break;
            }
            let fast_child: Option<GcId>;
            let mut has_kids_vec = false;
            let visit = match self.slots.get_mut(u.0 as usize) {
                Some(Some(slot)) if slot.header.color != GcColor::Gray => {
                    if self.has_any_destroy && slot.header.is_blessed() {
                        aborted = true;
                        break;
                    }
                    let old_c = slot.header.color;
                    slot.header.color = GcColor::Gray;
                    comp.push((u, old_c));
                    match &slot.obj {
                        HeapObj::Ref(t) => {
                            fast_child = Some(*t);
                        }
                        HeapObj::ScalarCell(v) => {
                            fast_child = v.as_heap();
                        }
                        HeapObj::Closure { upvalues, .. } if upvalues.len() == 1 => {
                            fast_child = Some(upvalues[0]);
                        }
                        HeapObj::Closure { upvalues, .. } if upvalues.is_empty() => {
                            fast_child = None;
                        }
                        HeapObj::Closure { upvalues, .. } => {
                            kids.clear();
                            kids.extend_from_slice(upvalues);
                            fast_child = None;
                            has_kids_vec = true;
                        }
                        HeapObj::Array(arr) => {
                            kids.clear();
                            for v in arr {
                                if let Some(c) = v.as_heap() {
                                    kids.push(c);
                                }
                            }
                            fast_child = None;
                            has_kids_vec = true;
                        }
                        HeapObj::Hash(h) => match h.as_ref() {
                            PerlHash::Small { entries, len } if *len == 1 => {
                                fast_child = entries[0].1.as_heap();
                            }
                            PerlHash::Small { len, .. } if *len == 0 => {
                                fast_child = None;
                            }
                            PerlHash::Small { entries, len } => {
                                kids.clear();
                                for i in 0..(*len as usize) {
                                    if let Some(c) = entries[i].1.as_heap() {
                                        kids.push(c);
                                    }
                                }
                                fast_child = None;
                                has_kids_vec = true;
                            }
                            _ => {
                                kids.clear();
                                h.for_each_child(|c| kids.push(c));
                                fast_child = None;
                                has_kids_vec = true;
                            }
                        },
                        _ => {
                            kids.clear();
                            slot.obj.for_each_child(|c| kids.push(c));
                            fast_child = None;
                            has_kids_vec = true;
                        }
                    }
                    true
                }
                _ => {
                    fast_child = None;
                    false
                }
            };
            if !visit {
                continue;
            }
            if let Some(child) = fast_child {
                if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                    cslot.header.rc = cslot.header.rc.saturating_sub(1);
                    if cslot.header.color != GcColor::Gray {
                        stack.push(child);
                    }
                }
            } else if has_kids_vec {
                for &child in kids.iter() {
                    if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                        cslot.header.rc = cslot.header.rc.saturating_sub(1);
                        if cslot.header.color != GcColor::Gray {
                            stack.push(child);
                        }
                    }
                }
            }
        }

        let is_closed = !aborted
            && !comp.is_empty()
            && comp.iter().all(|&(u, _)| {
                matches!(
                    self.slots.get(u.0 as usize).and_then(|s| s.as_ref()),
                    Some(s) if s.header.rc == 0
                )
            });

        let result = if is_closed {
            let freed = comp.len();
            for &(u, _) in comp.iter() {
                self.free_slot_fast(u, true);
            }
            Some(freed)
        } else {
            // Exact 1-for-1 restore of decremented child refcounts and saved colors.
            for &(u, _) in comp.iter() {
                kids.clear();
                if let Some(Some(slot)) = self.slots.get(u.0 as usize) {
                    match &slot.obj {
                        HeapObj::Ref(t) => kids.push(*t),
                        HeapObj::ScalarCell(v) => {
                            if let Some(c) = v.as_heap() {
                                kids.push(c);
                            }
                        }
                        HeapObj::Closure { upvalues, .. } => kids.extend_from_slice(upvalues),
                        HeapObj::Array(arr) => {
                            for v in arr {
                                if let Some(c) = v.as_heap() {
                                    kids.push(c);
                                }
                            }
                        }
                        HeapObj::Hash(h) => {
                            if let PerlHash::Small { entries, len } = h.as_ref() {
                                for i in 0..(*len as usize) {
                                    if let Some(c) = entries[i].1.as_heap() {
                                        kids.push(c);
                                    }
                                }
                            } else {
                                h.for_each_child(|c| kids.push(c));
                            }
                        }
                        _ => slot.obj.for_each_child(|c| kids.push(c)),
                    }
                }
                for &child in kids.iter() {
                    if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                        cslot.header.rc = cslot.header.rc.saturating_add(1);
                    }
                }
            }
            for &(u, old_c) in comp.iter() {
                if let Some(Some(slot)) = self.slots.get_mut(u.0 as usize) {
                    slot.header.color = old_c;
                }
            }
            None
        };

        comp.clear();
        result
    }

    /// Uncapped O(n) 1-pass collector for pure unblessed `Ref -> (Hash|Array) -> ... -> Ref` rings.
    /// Uses `GcColor::Gray` for O(1) cycle-duplicate detection and tentative `rc -= 1` for O(1) leaf
    /// refcount checks; restores all saved colors and leaf refcounts on any early bailout.
    #[inline(never)]
    fn try_collect_ring(&mut self, r0: GcId, scratch: &mut CycleScratch) -> Option<usize> {
        // Fast O(1) 1-pass collector for pure 2-node `ScalarCell <-> Closure` self-cycles.
        if let Some(Some(s0)) = self.slots.get(r0.0 as usize) {
            if s0.header.rc == 1 && (!self.has_any_destroy || !s0.header.is_blessed()) {
                let pair: Option<(GcId, GcId)> = match &s0.obj {
                    HeapObj::ScalarCell(v) => {
                        if let Some(clo_id) = v.as_heap() {
                            if clo_id != r0 {
                                if let Some(Some(cs)) = self.slots.get(clo_id.0 as usize) {
                                    if cs.header.rc == 1
                                        && (!self.has_any_destroy || !cs.header.is_blessed())
                                        && matches!(&cs.obj, HeapObj::Closure { upvalues, .. } if upvalues.len() == 1 && upvalues[0] == r0)
                                    {
                                        Some((clo_id, r0))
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
                        }
                    }
                    HeapObj::Closure { upvalues, .. } if upvalues.len() == 1 => {
                        let cell_id = upvalues[0];
                        if cell_id != r0 {
                            if let Some(Some(cs)) = self.slots.get(cell_id.0 as usize) {
                                if cs.header.rc == 1
                                    && (!self.has_any_destroy || !cs.header.is_blessed())
                                    && matches!(cs.obj, HeapObj::ScalarCell(v) if v.as_heap() == Some(r0))
                                {
                                    Some((r0, cell_id))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some((clo_id, cell_id)) = pair {
                    if let Some(slot) = self.slots[clo_id.0 as usize].take() {
                        if let HeapObj::Closure { upvalues, .. } = slot.obj {
                            let mut upvalues = upvalues.into_vec();
                            let cap = upvalues.capacity();
                            if cap > 0 && cap <= 8 && self.free_gcid_vecs.len() < 256 {
                                upvalues.clear();
                                self.free_gcid_vecs.push(upvalues);
                            }
                        }
                    }
                    self.slots[cell_id.0 as usize] = None;
                    self.generations[clo_id.0 as usize] = self.generations[clo_id.0 as usize].wrapping_add(1);
                    self.generations[cell_id.0 as usize] = self.generations[cell_id.0 as usize].wrapping_add(1);
                    self.free_list.push(clo_id.0);
                    self.free_list.push(cell_id.0);
                    self.stats.total_frees += 2;
                    self.stats.live_objects = self.stats.live_objects.saturating_sub(2);
                    self.stats.cycles_collected += 2;
                    return Some(2);
                }
            }
        }

        // Early bailout BEFORE taking scratch Vecs: skip color save/restore if the first container
        // already has >= 2 Ref children (e.g. doubly-linked).
        if let Some(Some(s0)) = self.slots.get(r0.0 as usize) {
            if let HeapObj::Ref(h0) = s0.obj {
                if let Some(Some(hs)) = self.slots.get(h0.0 as usize) {
                    if let HeapObj::Hash(h) = &hs.obj {
                        if let PerlHash::Small { entries, len } = h.as_ref() {
                            let mut ref_cnt = 0usize;
                            for i in 0..(*len as usize) {
                                if let Some(cid) = entries[i].1.as_heap() {
                                    if matches!(self.slots.get(cid.0 as usize).and_then(|o| o.as_ref()), Some(cs) if matches!(cs.obj, HeapObj::Ref(_))) {
                                        ref_cnt += 1;
                                        if ref_cnt >= 2 {
                                            return None;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let ring_refs = &mut scratch.ring_refs;
        let ring_containers = &mut scratch.ring_containers;
        let ring_leaves = &mut scratch.ring_leaves;
        let ring_tmp = &mut scratch.ring_tmp;
        ring_refs.clear();
        ring_containers.clear();
        ring_leaves.clear();
        ring_tmp.clear();

        let restore = |slots: &mut [Option<Slot>],
                       refs: &[(GcId, GcColor)],
                       containers: &[(GcId, GcColor)],
                       leaves: &[GcId]| {
            for &(id, old_c) in refs {
                if let Some(Some(s)) = slots.get_mut(id.0 as usize) {
                    s.header.color = old_c;
                }
            }
            for &(id, old_c) in containers {
                if let Some(Some(s)) = slots.get_mut(id.0 as usize) {
                    s.header.color = old_c;
                }
            }
            for &cid in leaves {
                if let Some(Some(s)) = slots.get_mut(cid.0 as usize) {
                    s.header.rc += 1;
                }
            }
        };

        let mut cur_r = r0;
        let mut committed = false;

        loop {
            let (h, old_rc) = match self.slots.get_mut(cur_r.0 as usize).and_then(|o| o.as_mut()) {
                Some(s)
                    if s.header.rc == 1
                        && (!self.has_any_destroy || !s.header.is_blessed())
                        && s.header.color != GcColor::Gray =>
                {
                    match s.obj {
                        HeapObj::Ref(t) => {
                            let oc = s.header.color;
                            s.header.color = GcColor::Gray;
                            (t, oc)
                        }
                        _ => break,
                    }
                }
                _ => break,
            };
            ring_refs.push((cur_r, old_rc));

            let mut small_kids = [GcId(0); 4];
            let mut small_n = 0usize;
            let mut is_small_hash = false;
            let old_hc = match self.slots.get_mut(h.0 as usize).and_then(|o| o.as_mut()) {
                Some(s)
                    if s.header.rc == 1
                        && (!self.has_any_destroy || !s.header.is_blessed())
                        && s.header.color != GcColor::Gray =>
                {
                    let oc = s.header.color;
                    s.header.color = GcColor::Gray;
                    if let HeapObj::Hash(hb) = &s.obj {
                        if let PerlHash::Small { entries, len } = hb.as_ref() {
                            is_small_hash = true;
                            let n = *len as usize;
                            for i in 0..n {
                                if let Some(cid) = entries[i].1.as_heap() {
                                    small_kids[small_n] = cid;
                                    small_n += 1;
                                }
                            }
                        }
                    }
                    oc
                }
                _ => break,
            };
            ring_containers.push((h, old_hc));

            ring_tmp.clear();
            let next_r = if is_small_hash {
                let mut ref_child: Option<GcId> = None;
                let mut ok = true;
                for &cid in &small_kids[..small_n] {
                    let Some(Some(cs)) = self.slots.get(cid.0 as usize) else {
                        ok = false;
                        break;
                    };
                    if self.has_any_destroy && cs.header.is_blessed() {
                        ok = false;
                        break;
                    }
                    match cs.obj {
                        HeapObj::Ref(_)
                            if ref_child.is_none()
                                && cs.header.rc == 1
                                && (cid == r0 || cs.header.color != GcColor::Gray) =>
                        {
                            ref_child = Some(cid);
                        }
                        HeapObj::Str(_) | HeapObj::BigInt(_) if cs.header.rc >= 1 => {
                            ring_tmp.push(cid);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    break;
                }
                let Some(nr) = ref_child else {
                    break;
                };
                nr
            } else {
                let Some(Some(s)) = self.slots.get(h.0 as usize) else {
                    break;
                };
                let mut ref_child: Option<GcId> = None;
                let mut ok = true;
                let mut visit_val = |v: Value| {
                    if !ok {
                        return;
                    }
                    if let Some(cid) = v.as_heap() {
                        let Some(Some(cs)) = self.slots.get(cid.0 as usize) else {
                            ok = false;
                            return;
                        };
                        if self.has_any_destroy && cs.header.is_blessed() {
                            ok = false;
                            return;
                        }
                        match cs.obj {
                            HeapObj::Ref(_)
                                if ref_child.is_none()
                                    && cs.header.rc == 1
                                    && (cid == r0 || cs.header.color != GcColor::Gray) =>
                            {
                                ref_child = Some(cid);
                            }
                            HeapObj::Str(_) | HeapObj::BigInt(_) if cs.header.rc >= 1 => {
                                ring_tmp.push(cid);
                            }
                            _ => ok = false,
                        }
                    }
                };
                match &s.obj {
                    HeapObj::Hash(h) => match h.as_ref() {
                        PerlHash::Small { entries, len } => {
                            let n = *len as usize;
                            for i in 0..n {
                                visit_val(entries[i].1);
                            }
                        }
                        PerlHash::SmallKeys(sm) => {
                            for (_, v) in sm.iter() {
                                visit_val(v);
                            }
                        }
                        PerlHash::MedKeys(mm) => {
                            for (_, v) in mm.iter() {
                                visit_val(v);
                            }
                        }
                        PerlHash::Map(m) => {
                            for v in m.values() {
                                visit_val(v);
                            }
                        }
                    },
                    HeapObj::Array(arr) => {
                        for &v in arr {
                            visit_val(v);
                        }
                    }
                    _ => {
                        ok = false;
                    }
                }
                if !ok {
                    break;
                }
                let Some(nr) = ref_child else {
                    break;
                };
                nr
            };

            if !ring_tmp.is_empty() {
                let mut leaf_ok = true;
                for &cid in ring_tmp.iter() {
                    if let Some(Some(cs)) = self.slots.get_mut(cid.0 as usize) {
                        if cs.header.rc >= 1 {
                            cs.header.rc -= 1;
                            ring_leaves.push(cid);
                        } else {
                            leaf_ok = false;
                            break;
                        }
                    } else {
                        leaf_ok = false;
                        break;
                    }
                }
                if !leaf_ok {
                    break;
                }
            }

            if next_r == r0 {
                committed = true;
                break;
            }
            cur_r = next_r;
        }

        let result = if committed {
            let n_nodes = ring_refs.len();
            let bulk = n_nodes * 2;
            self.free_list.reserve(bulk);
            for &(r, _) in ring_refs.iter() {
                let idx = r.0 as usize;
                self.slots[idx] = None;
                self.generations[idx] = self.generations[idx].wrapping_add(1);
                self.free_list.push(r.0);
            }
            for &(h, _) in ring_containers.iter() {
                let idx = h.0 as usize;
                if let Some(slot) = self.slots[idx].take() {
                    match slot.obj {
                        HeapObj::Hash(hbox) => {
                            self.recycle_hash_box(hbox);
                        }
                        HeapObj::Array(mut arr) => {
                            let cap = arr.capacity();
                            if cap > 0
                                && ((cap <= 8 && self.free_vecs.len() < 10_000)
                                    || (cap <= 64 && self.free_vecs.len() < 16))
                            {
                                arr.clear();
                                self.free_vecs.push(arr);
                            }
                        }
                        _ => {}
                    }
                }
                self.generations[idx] = self.generations[idx].wrapping_add(1);
                self.free_list.push(h.0);
            }
            self.stats.total_frees += bulk as u64;
            self.stats.live_objects = self.stats.live_objects.saturating_sub(bulk as u64);
            self.stats.cycles_collected += bulk as u64;
            let mut freed = bulk;
            if !ring_leaves.is_empty() {
                for &cid in ring_leaves.iter() {
                    let should_free = match self.slots.get(cid.0 as usize).and_then(|o| o.as_ref()) {
                        Some(cs) => cs.header.rc == 0,
                        None => false,
                    };
                    if should_free {
                        self.free_slot_fast(cid, false);
                        freed += 1;
                    }
                }
            }
            Some(freed)
        } else {
            restore(&mut self.slots, ring_refs, ring_containers, ring_leaves);
            None
        };

        ring_refs.clear();
        ring_containers.clear();
        ring_leaves.clear();
        ring_tmp.clear();
        result
    }

    #[inline(never)]
    fn mark_gray(&mut self, root: GcId, stack: &mut Vec<GcId>, kids: &mut Vec<GcId>) {
        stack.clear();
        stack.push(root);
        while let Some(id) = stack.pop() {
            let fast_child: Option<GcId>;
            let mut has_kids_vec = false;
            let marked = match self.slots.get_mut(id.0 as usize) {
                Some(Some(slot)) if slot.header.color != GcColor::Gray => {
                    slot.header.color = GcColor::Gray;
                    match &slot.obj {
                        HeapObj::Ref(t) => {
                            fast_child = Some(*t);
                        }
                        HeapObj::ScalarCell(v) => {
                            fast_child = v.as_heap();
                        }
                        HeapObj::Closure { upvalues, .. } if upvalues.len() == 1 => {
                            fast_child = Some(upvalues[0]);
                        }
                        HeapObj::Closure { upvalues, .. } if upvalues.is_empty() => {
                            fast_child = None;
                        }
                        HeapObj::Closure { upvalues, .. } => {
                            kids.clear();
                            kids.extend_from_slice(upvalues);
                            fast_child = None;
                            has_kids_vec = true;
                        }
                        HeapObj::Array(arr) => {
                            kids.clear();
                            for v in arr {
                                if let Some(c) = v.as_heap() {
                                    kids.push(c);
                                }
                            }
                            fast_child = None;
                            has_kids_vec = true;
                        }
                        HeapObj::Hash(h) => match h.as_ref() {
                            PerlHash::Small { entries, len } if *len == 1 => {
                                fast_child = entries[0].1.as_heap();
                            }
                            PerlHash::Small { len, .. } if *len == 0 => {
                                fast_child = None;
                            }
                            PerlHash::Small { entries, len } => {
                                kids.clear();
                                for i in 0..(*len as usize) {
                                    if let Some(c) = entries[i].1.as_heap() {
                                        kids.push(c);
                                    }
                                }
                                fast_child = None;
                                has_kids_vec = true;
                            }
                            _ => {
                                kids.clear();
                                h.for_each_child(|c| kids.push(c));
                                fast_child = None;
                                has_kids_vec = true;
                            }
                        },
                        _ => {
                            kids.clear();
                            slot.obj.for_each_child(|c| kids.push(c));
                            fast_child = None;
                            has_kids_vec = true;
                        }
                    }
                    true
                }
                _ => {
                    fast_child = None;
                    false
                }
            };
            if !marked {
                continue;
            }
            if let Some(child) = fast_child {
                if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                    cslot.header.rc = cslot.header.rc.saturating_sub(1);
                    if cslot.header.color != GcColor::Gray {
                        stack.push(child);
                    }
                }
            } else if has_kids_vec {
                for &child in kids.iter() {
                    if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                        cslot.header.rc = cslot.header.rc.saturating_sub(1);
                        if cslot.header.color != GcColor::Gray {
                            stack.push(child);
                        }
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn scan(&mut self, root: GcId, stack: &mut Vec<GcId>, kids: &mut Vec<GcId>, black_stack: &mut Vec<GcId>) {
        stack.clear();
        stack.push(root);
        while let Some(id) = stack.pop() {
            let need_scan_black = match self.slots.get_mut(id.0 as usize) {
                Some(Some(slot)) if slot.header.color == GcColor::Gray => {
                    if slot.header.rc > 0 {
                        true
                    } else {
                        slot.header.color = GcColor::White;
                        match &slot.obj {
                            HeapObj::Ref(t) => stack.push(*t),
                            HeapObj::ScalarCell(v) => {
                                if let Some(c) = v.as_heap() {
                                    stack.push(c);
                                }
                            }
                            HeapObj::Closure { upvalues, .. } => stack.extend_from_slice(upvalues),
                            HeapObj::Array(arr) => {
                                for v in arr {
                                    if let Some(c) = v.as_heap() {
                                        stack.push(c);
                                    }
                                }
                            }
                            HeapObj::Hash(h) => {
                                if let PerlHash::Small { entries, len } = h.as_ref() {
                                    for i in 0..(*len as usize) {
                                        if let Some(c) = entries[i].1.as_heap() {
                                            stack.push(c);
                                        }
                                    }
                                } else {
                                    h.for_each_child(|c| stack.push(c));
                                }
                            }
                            _ => {
                                slot.obj.for_each_child(|c| stack.push(c));
                            }
                        }
                        false
                    }
                }
                _ => false,
            };
            if need_scan_black {
                self.scan_black(id, kids, black_stack);
            }
        }
    }

    #[inline(never)]
    fn scan_black(&mut self, root: GcId, kids: &mut Vec<GcId>, stack: &mut Vec<GcId>) {
        stack.clear();
        stack.push(root);
        while let Some(id) = stack.pop() {
            kids.clear();
            let ok = match self.slots.get_mut(id.0 as usize) {
                Some(Some(slot)) if slot.header.color != GcColor::Black => {
                    slot.header.color = GcColor::Black;
                    match &slot.obj {
                        HeapObj::Ref(t) => kids.push(*t),
                        HeapObj::ScalarCell(v) => {
                            if let Some(c) = v.as_heap() {
                                kids.push(c);
                            }
                        }
                        HeapObj::Closure { upvalues, .. } => kids.extend_from_slice(upvalues),
                        HeapObj::Array(arr) => {
                            for v in arr {
                                if let Some(c) = v.as_heap() {
                                    kids.push(c);
                                }
                            }
                        }
                        HeapObj::Hash(h) => {
                            if let PerlHash::Small { entries, len } = h.as_ref() {
                                for i in 0..(*len as usize) {
                                    if let Some(c) = entries[i].1.as_heap() {
                                        kids.push(c);
                                    }
                                }
                            } else {
                                h.for_each_child(|c| kids.push(c));
                            }
                        }
                        _ => slot.obj.for_each_child(|c| kids.push(c)),
                    }
                    true
                }
                _ => false,
            };
            if !ok {
                continue;
            }
            for &child in kids.iter() {
                if let Some(Some(cslot)) = self.slots.get_mut(child.0 as usize) {
                    cslot.header.rc = cslot.header.rc.saturating_add(1);
                    if cslot.header.color != GcColor::Black {
                        stack.push(child);
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn gather_white(&mut self, root: GcId, white_set: &mut Vec<GcId>, stack: &mut Vec<GcId>) {
        stack.clear();
        stack.push(root);
        while let Some(id) = stack.pop() {
            if let Some(Some(slot)) = self.slots.get_mut(id.0 as usize) {
                if slot.header.color == GcColor::White {
                    slot.header.color = GcColor::Gray;
                    white_set.push(id);
                    match &slot.obj {
                        HeapObj::Ref(t) => stack.push(*t),
                        HeapObj::ScalarCell(v) => {
                            if let Some(c) = v.as_heap() {
                                stack.push(c);
                            }
                        }
                        HeapObj::Closure { upvalues, .. } => stack.extend_from_slice(upvalues),
                        HeapObj::Array(arr) => {
                            for v in arr {
                                if let Some(c) = v.as_heap() {
                                    stack.push(c);
                                }
                            }
                        }
                        HeapObj::Hash(h) => {
                            if let PerlHash::Small { entries, len } = h.as_ref() {
                                for i in 0..(*len as usize) {
                                    if let Some(c) = entries[i].1.as_heap() {
                                        stack.push(c);
                                    }
                                }
                            } else {
                                h.for_each_child(|c| stack.push(c));
                            }
                        }
                        _ => slot.obj.for_each_child(|c| stack.push(c)),
                    }
                }
            }
        }
    }

    /// Force-reclaim any remaining non-blessed cyclic garbage at shutdown or test checkpoint.
    /// Also reports how many objects are still live.
    pub fn drain_all_cycles(&mut self) -> usize {
        let mut total = 0;
        for _ in 0..8 {
            if self.purple_roots.is_empty() {
                break;
            }
            let c = self.collect_cycles();
            if c == 0 {
                break;
            }
            total += c;
        }
        total
    }

    pub fn purple_len(&self) -> usize {
        self.purple_roots.len()
    }

    /// Capture a slot-preserving, `Send` snapshot of the entire heap for spawning an
    /// isolated concurrent OS thread (zero `GcId`/generation remapping required).
    #[cold]
    #[inline(never)]
    pub fn snapshot_cold(&self) -> HeapSnapshot {
        let mut slots = Vec::with_capacity(self.slots.len());
        for slot_opt in &self.slots {
            let snap_slot = slot_opt.as_ref().map(|slot| {
                let obj = match &slot.obj {
                    HeapObj::Str(s) => SnapObj::Str(s.clone()),
                    HeapObj::DualVar(dv) => SnapObj::DualVar {
                        num: dv.num,
                        iv: dv.iv,
                        str_val: dv.str_val.clone(),
                    },
                    HeapObj::BigInt(n) => SnapObj::BigInt(n.get()),
                    HeapObj::ScalarCell(v) => SnapObj::ScalarCell(*v),
                    HeapObj::Ref(t) => SnapObj::Ref(*t),
                    HeapObj::WeakRef(t, gen) => SnapObj::WeakRef(*t, *gen),
                    HeapObj::Array(arr) => SnapObj::Array(arr.clone()),
                    HeapObj::Hash(h) => SnapObj::Hash(h.clone_cold()),
                    HeapObj::Closure {
                        func_id,
                        upvalues,
                        package,
                    } => SnapObj::Closure {
                        func_id: *func_id,
                        upvalues: upvalues.to_vec(),
                        package: *package,
                    },
                    HeapObj::Glob(g) => SnapObj::Glob(GlobObj {
                        package: g.package,
                        name: g.name,
                        scalar: g.scalar,
                        array: g.array,
                        hash: g.hash,
                        code: g.code,
                        io: g.io,
                        format: g.format,
                    }),
                    HeapObj::Io(io) => SnapObj::Io(Box::new(io.clone_for_snapshot_cold())),
                    HeapObj::Regex(rc) => SnapObj::Regex {
                        pattern: rc.pattern.clone(),
                        flags: rc.flags,
                    },
                    HeapObj::LvalueElem {
                        container,
                        key,
                        is_hash,
                    } => SnapObj::LvalueElem {
                        container: *container,
                        key: *key,
                        is_hash: *is_hash,
                    },
                    HeapObj::LvalueSubstr {
                        target,
                        offset,
                        len,
                        is_vec,
                    } => SnapObj::LvalueSubstr {
                        target: *target,
                        offset: *offset,
                        len: decode_lvalue_len(*len),
                        is_vec: *is_vec,
                    },
                };
                SnapSlot {
                    header: slot.header,
                    obj,
                }
            });
            slots.push(snap_slot);
        }
        HeapSnapshot {
            slots,
            free_list: self.free_list.clone(),
            generations: self.generations.clone(),
            purple_roots: self.purple_roots.clone(),
            cycle_threshold: self.cycle_threshold,
            dead_purple_hint: self.dead_purple_hint,
            has_any_destroy: self.has_any_destroy,
            pending_destroys: self.pending_destroys.clone(),
            max_heap_bytes: self.max_heap_bytes,
            stats: self.stats,
        }
    }

    /// Reconstruct a `Heap` from a `Send` `HeapSnapshot`, preserving exact
    /// `(GcId, generation, refcnt, ObjHeader flags/ascii_state, blessed)` for every slot.
    #[cold]
    #[inline(never)]
    pub fn from_snapshot_cold(snap: HeapSnapshot) -> Self {
        let mut slots = Vec::with_capacity(snap.slots.len());
        let mut live_string_bytes = 0u64;
        let mut live_container_bytes = 0u64;
        for snap_opt in snap.slots {
            let slot_opt = snap_opt.map(|ss| {
                let obj = match ss.obj {
                    SnapObj::Str(s) => {
                        live_string_bytes += s.capacity() as u64;
                        HeapObj::Str(s)
                    }
                    SnapObj::DualVar { num, iv, str_val } => {
                        HeapObj::DualVar(Box::new(DualVarData { num, iv, str_val }))
                    }
                    SnapObj::BigInt(n) => HeapObj::BigInt(PackedI128::new(n)),
                    SnapObj::ScalarCell(v) => HeapObj::ScalarCell(v),
                    SnapObj::Ref(t) => HeapObj::Ref(t),
                    SnapObj::WeakRef(t, gen) => HeapObj::WeakRef(t, gen),
                    SnapObj::Array(arr) => {
                        live_container_bytes = live_container_bytes.saturating_add(
                            arr.capacity().saturating_mul(std::mem::size_of::<Value>()) as u64,
                        );
                        HeapObj::Array(arr)
                    }
                    SnapObj::Hash(h) => {
                        live_container_bytes =
                            live_container_bytes.saturating_add(h.estimated_bytes() as u64);
                        HeapObj::Hash(Box::new(h))
                    }
                    SnapObj::Closure {
                        func_id,
                        upvalues,
                        package,
                    } => HeapObj::Closure {
                        func_id,
                        upvalues: CompactGcIds::from_vec(upvalues),
                        package,
                    },
                    SnapObj::Glob(g) => HeapObj::Glob(Box::new(g)),
                    SnapObj::Io(io) => {
                        live_container_bytes = live_container_bytes
                            .saturating_add(io.in_memory_bytes() as u64);
                        HeapObj::Io(io)
                    }
                    SnapObj::Regex { pattern, flags } => {
                        let compiled = CompiledRegex::compile(&pattern, flags).unwrap_or_else(|_| {
                            CompiledRegex::compile("", RegexFlags::default())
                                .expect("empty regex must compile")
                        });
                        live_container_bytes = live_container_bytes
                            .saturating_add(compiled.estimated_bytes() as u64);
                        HeapObj::Regex(Rc::new(compiled))
                    }
                    SnapObj::LvalueElem {
                        container,
                        key,
                        is_hash,
                    } => HeapObj::LvalueElem {
                        container,
                        key,
                        is_hash,
                    },
                    SnapObj::LvalueSubstr {
                        target,
                        offset,
                        len,
                        is_vec,
                    } => HeapObj::LvalueSubstr {
                        target,
                        offset,
                        len: encode_lvalue_len(len),
                        is_vec,
                    },
                };
                Slot {
                    header: ss.header,
                    obj,
                }
            });
            slots.push(slot_opt);
        }
        let mut stats = snap.stats;
        stats.live_string_bytes = live_string_bytes;
        stats.live_container_bytes = live_container_bytes;
        Self {
            slots,
            free_list: snap.free_list,
            generations: snap.generations,
            free_strings: Vec::new(),
            free_vecs: Vec::new(),
            free_gcid_vecs: Vec::new(),
            free_hashes: Vec::new(),
            purple_roots: snap.purple_roots,
            cycle_scratch: None,
            cycle_threshold: snap.cycle_threshold,
            dead_purple_hint: snap.dead_purple_hint,
            utf8_cursor: (u32::MAX, 0, 0, 0),
            has_any_destroy: snap.has_any_destroy,
            pending_destroys: snap.pending_destroys,
            qr_code_closures: HashMap::new(),
            max_heap_bytes: snap.max_heap_bytes,
            max_str_bytes: usize::MAX,
            teardown: false,
            stats,
            sysops: std::sync::Arc::new(perlrs_sys::sysops::DenyAllSysOps),
        }
    }
}

enum SnapObj {
    Str(String),
    DualVar {
        num: f64,
        iv: Option<i64>,
        str_val: String,
    },
    BigInt(i128),
    ScalarCell(Value),
    Ref(GcId),
    WeakRef(GcId, u32),
    Array(Vec<Value>),
    Hash(PerlHash),
    Closure {
        func_id: u32,
        upvalues: Vec<GcId>,
        package: SymId,
    },
    Glob(GlobObj),
    Io(Box<IoObj>),
    Regex {
        pattern: String,
        flags: RegexFlags,
    },
    LvalueElem {
        container: GcId,
        key: Value,
        is_hash: bool,
    },
    LvalueSubstr {
        target: GcId,
        offset: i64,
        len: Option<i64>,
        is_vec: bool,
    },
}

struct SnapSlot {
    header: ObjHeader,
    obj: SnapObj,
}

/// `Send` slot-preserving snapshot of a `Heap` for spawning concurrent OS threads.
pub struct HeapSnapshot {
    slots: Vec<Option<SnapSlot>>,
    free_list: Vec<u32>,
    generations: Vec<u32>,
    purple_roots: Vec<GcId>,
    cycle_threshold: usize,
    dead_purple_hint: u32,
    has_any_destroy: bool,
    pending_destroys: Vec<PendingDestroy>,
    max_heap_bytes: usize,
    stats: GcStats,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}

    #[test]
    fn heap_snapshot_is_send_and_preserves_slots_flags_weakrefs_and_regex() {
        assert_send::<HeapSnapshot>();

        let mut heap = Heap::new();

        // Allocate & free slot 0 so we have a hole + bumped generation in `free_list`/`generations`.
        let freed_id = heap.alloc(HeapObj::Str("ephemeral_long_string_value".to_owned()));
        let freed_gen = heap.slot_gen(freed_id);
        let dead_weak_val = heap.alloc_weak_ref(freed_id);
        let dead_weak_id = dead_weak_val.as_heap().expect("dead weak heap id");
        heap.release_id(freed_id);
        assert!(!heap.is_alive_gen(freed_id, freed_gen));

        // Live string with VSTRING + UTF8 + TAINTED flags + cached ascii_state + blessed + rc=2.
        // Reuses `freed_id` with a bumped generation, keeping `dead_weak_id` dead via gen guard.
        let flagged_id = heap.alloc(HeapObj::Str("v5.40.0_long_string".to_owned()));
        assert_eq!(flagged_id, freed_id);
        heap.set_vstring(flagged_id, true);
        heap.set_utf8_flag(flagged_id, true);
        heap.set_tainted(flagged_id, true);
        heap.set_blessed(flagged_id, Some(SymId::UNIVERSAL));
        let _ = heap.str_encoding_state(flagged_id); // caches ascii_state = 1 (after set_blessed/slot_mut)
        heap.retain_id(flagged_id);
        let flagged_gen = heap.slot_gen(flagged_id);
        assert_ne!(flagged_gen, freed_gen);
        let live_weak_val = heap.alloc_weak_ref(flagged_id);
        let live_weak_id = live_weak_val.as_heap().expect("live weak heap id");

        // CompiledRegex slot.
        let mut rflags = RegexFlags::default();
        rflags.case_insensitive = true;
        let compiled = CompiledRegex::compile("hello\\s+(\\w+)", rflags).expect("compile regex");
        let re_id = heap.alloc(HeapObj::Regex(Rc::new(compiled)));

        // Multi-tier hashes (Small, SmallKeys, MedKeys, Map).
        let mut h_med = PerlHash::new();
        h_med.insert("medium_key_123".to_owned(), Value::from_i48_unchecked(42));
        let h_med_id = heap.alloc(HeapObj::Hash(Box::new(h_med)));

        let mut h_map = PerlHash::new();
        h_map.insert(
            "very_long_hash_key_exceeding_15_bytes".to_owned(),
            Value::from_i48_unchecked(99),
        );
        let h_map_id = heap.alloc(HeapObj::Hash(Box::new(h_map)));

        // IO slots: Stdin with layers, InMemoryRead with cursor, InMemoryWrite with target cell, DirRead.
        let mut io_stdin = IoObj::stdin();
        io_stdin.binmode_layer(":utf8").expect("utf8 layer");
        let io_stdin_id = heap.alloc_io(io_stdin);

        let io_mem_read = IoObj::from_in_memory_read_at(b"abcdef".to_vec(), 2);
        let io_mem_read_id = heap.alloc_io(io_mem_read);

        let cell_id = heap.alloc_cell(Value::UNDEF);
        let mut io_mem_write = IoObj::from_in_memory_write(Some(cell_id));
        io_mem_write.write_bytes(b"hello").expect("write bytes");
        let io_mem_write_id = heap.alloc_io(io_mem_write);

        let mut io_dir = IoObj::from_in_memory_read(Vec::new());
        io_dir.inner = IoInner::DirRead(vec!["a.pl".to_owned(), "b.pl".to_owned()], 1);
        let io_dir_id = heap.alloc_io(io_dir);

        // Allocate a slot and free it right before snapshotting to leave an active `None` hole.
        let hole_id = heap.alloc(HeapObj::Str("slot_hole_before_snapshot".to_owned()));
        let hole_gen = heap.slot_gen(hole_id);
        let hole_weak_val = heap.alloc_weak_ref(hole_id);
        let hole_weak_id = hole_weak_val.as_heap().expect("hole weak heap id");
        heap.release_id(hole_id);
        assert!(heap.get(hole_id).is_none());

        // Snapshot and send across a real OS thread (non-wasm) or restore directly.
        let snap = heap.snapshot_cold();
        let verify = move || {
            let mut restored = Heap::from_snapshot_cold(snap);

            // Verify reused-slot dead WeakRef remains dead due to preserved generation.
            assert!(!restored.is_alive_gen(freed_id, freed_gen));
            if let Some(HeapObj::WeakRef(tid, tgen)) = restored.get(dead_weak_id) {
                assert_eq!(*tid, freed_id);
                assert_eq!(*tgen, freed_gen);
                assert!(!restored.is_alive_gen(*tid, *tgen));
            } else {
                panic!("dead_weak_id missing");
            }

            // Verify active `None` hole stays None and its WeakRef stays dead before & after realloc.
            assert!(restored.get(hole_id).is_none());
            assert!(!restored.is_alive_gen(hole_id, hole_gen));
            if let Some(HeapObj::WeakRef(tid, tgen)) = restored.get(hole_weak_id) {
                assert_eq!(*tid, hole_id);
                assert_eq!(*tgen, hole_gen);
                assert!(!restored.is_alive_gen(*tid, *tgen));
            } else {
                panic!("hole_weak_id missing");
            }
            let reused_id = restored.alloc(HeapObj::BigInt(PackedI128::new(7)));
            assert_eq!(reused_id, hole_id);
            assert_ne!(restored.slot_gen(reused_id), hole_gen);
            assert!(!restored.is_alive_gen(hole_id, hole_gen));

            // Verify exact GcId, gen, rc, blessed, ascii_state, VSTRING/UTF8/TAINTED flags.
            let fslot = restored.slot(flagged_id).expect("flagged slot preserved");
            assert_eq!(fslot.header.gen, flagged_gen);
            assert_eq!(fslot.header.rc, 2);
            assert_eq!(fslot.header.blessed(), Some(SymId::UNIVERSAL));
            assert!(fslot.header.is_vstring());
            assert!(fslot.header.is_utf8());
            assert!(fslot.header.is_tainted());
            assert_eq!(fslot.header.ascii_state(), 1);
            assert!(matches!(&fslot.obj, HeapObj::Str(s) if s == "v5.40.0_long_string"));

            if let Some(HeapObj::WeakRef(tid, tgen)) = restored.get(live_weak_id) {
                assert_eq!(*tid, flagged_id);
                assert_eq!(*tgen, flagged_gen);
                assert!(restored.is_alive_gen(*tid, *tgen));
            } else {
                panic!("live_weak_id missing");
            }

            // Verify recompiled Regex.
            if let Some(HeapObj::Regex(rc)) = restored.get(re_id) {
                assert_eq!(rc.pattern, "hello\\s+(\\w+)");
                assert!(rc.flags.case_insensitive);
                assert!(rc.find_from("HELLO   world", 0).is_some());
            } else {
                panic!("re_id missing");
            }

            // Verify hashes.
            if let Some(HeapObj::Hash(h)) = restored.get(h_med_id) {
                assert_eq!(h.get_str("medium_key_123"), Some(Value::from_i48_unchecked(42)));
            } else {
                panic!("h_med_id missing");
            }
            if let Some(HeapObj::Hash(h)) = restored.get(h_map_id) {
                assert_eq!(
                    h.get_str("very_long_hash_key_exceeding_15_bytes"),
                    Some(Value::from_i48_unchecked(99))
                );
            } else {
                panic!("h_map_id missing");
            }

            // Verify IO clones.
            if let Some(HeapObj::Io(io)) = restored.get(io_stdin_id) {
                assert!(matches!(io.inner, IoInner::Stdin));
                assert!(io.utf8_layer);
            } else {
                panic!("io_stdin_id missing");
            }
            if let Some(HeapObj::Io(io)) = restored.get_mut(io_mem_read_id) {
                assert_eq!(io.read_record(None).expect("read_record").as_deref(), Some("cdef"));
            } else {
                panic!("io_mem_read_id missing");
            }
            if let Some(HeapObj::Io(io)) = restored.get(io_mem_write_id) {
                assert!(matches!(
                    &io.inner,
                    IoInner::InMemoryWrite(buf, Some(cid)) if buf == b"hello" && *cid == cell_id
                ));
            } else {
                panic!("io_mem_write_id missing");
            }
            if let Some(HeapObj::Io(io)) = restored.get(io_dir_id) {
                assert!(matches!(
                    &io.inner,
                    IoInner::DirRead(entries, 1) if entries == &["a.pl", "b.pl"]
                ));
            } else {
                panic!("io_dir_id missing");
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::spawn(verify).join().expect("thread join");
        #[cfg(target_arch = "wasm32")]
        verify();
    }

    #[test]
    fn io_bad_utf8_tracking_across_readline_rcatline_and_fixed_records() {
        // Tests 53 & 54 pattern: two lines with bad UTF-8 bytes 0xE4 and 0xF6, followed by clean line.
        let mut io = IoObj::from_in_memory_read(b"foo\xE4\nfoo\xF6\nvalid\n".to_vec());
        io.utf8_layer = true;

        let l1 = io.read_record(Some("\n")).expect("read l1").expect("l1 some");
        assert_eq!(l1, "foo\u{10FFFE}\u{10FFFF}\u{10FFFE}DCE4\u{10FFFF}\n");
        assert_eq!(io.last_bad_utf8_byte.take(), Some(0xE4));

        let l2 = io.read_record(Some("\n")).expect("read l2").expect("l2 some");
        assert_eq!(l2, "foo\u{10FFFE}\u{10FFFF}\u{10FFFE}DCF6\u{10FFFF}\n");
        assert_eq!(io.last_bad_utf8_byte.take(), Some(0xF6));

        let l3 = io.read_record(Some("\n")).expect("read l3").expect("l3 some");
        assert_eq!(l3, "valid\n");
        assert_eq!(io.last_bad_utf8_byte.take(), None);

        // Same via read_line_into, including stale-byte reset on clean line.
        let mut io2 = IoObj::from_in_memory_read(b"foo\xE4\nfoo\xF6\nok\n".to_vec());
        io2.utf8_layer = true;
        let mut buf = String::new();
        assert!(io2.read_line_into(&mut buf).expect("line 1"));
        assert_eq!(io2.last_bad_utf8_byte, Some(0xE4));
        assert!(io2.read_line_into(&mut buf).expect("line 2"));
        assert_eq!(io2.last_bad_utf8_byte, Some(0xF6));
        assert!(io2.read_line_into(&mut buf).expect("line 3"));
        assert_eq!(buf, "ok\n");
        assert_eq!(io2.last_bad_utf8_byte, None);

        // Test 60 pattern: fixed-record $/ = \4 on truncated UTF-8 at EOF ("foo\xEF\xAC").
        let mut io3 = IoObj::from_in_memory_read(b"foo\xEF\xAC".to_vec());
        io3.utf8_layer = true;
        let rec = io3.read_n_bytes(4).expect("rec1").expect("rec1 some");
        assert_eq!(rec.chars().count(), 4);
        assert_eq!(io3.last_bad_utf8_byte.take(), Some(0xEF));
        // Must NOT duplicate remaining bytes; only 0xAC remains, then EOF!
        let rec2 = io3.read_n_bytes(4).expect("rec2").expect("rec2 some");
        assert_eq!(rec2.chars().count(), 1);
        assert_eq!(io3.last_bad_utf8_byte.take(), Some(0xAC));
        assert_eq!(io3.read_n_bytes(4).expect("rec3"), None);

        // Valid 3-byte UTF-8 character straddling a 4096-byte buffer boundary in read_n_utf8_chars.
        let mut big = vec![b'a'; 4095];
        big.extend_from_slice("\u{FB04}z".as_bytes()); // 0xEF at index 4095, 0xAC 0x84 at 4096..4098
        let mut io4 = IoObj::from_in_memory_read(big);
        io4.utf8_layer = true;
        let (s, valid) = io4.read_n_utf8_chars(4097).expect("utf8 chars").expect("utf8 some");
        assert!(valid);
        assert_eq!(io4.last_bad_utf8_byte, None);
        assert!(s.ends_with("\u{FB04}z"));

        // read_line_into with a 2-byte UTF-8 char split across raw_buf chunk boundary right before '\n',
        // followed by invalid UTF-8 on the next line (must not consume '\n' or misfire bad byte on line 1).
        let mut io5 = IoObj::from_in_memory_read(b"\xA4\n\xF6\n".to_vec());
        io5.utf8_layer = true;
        io5.raw_buf = b"foo\xC3".to_vec();
        io5.raw_pos = 0;
        io5.raw_is_ascii = false;
        let mut line = String::new();
        assert!(io5.read_line_into(&mut line).expect("io5 line1"));
        assert_eq!(line, "foo\u{00E4}\n");
        assert_eq!(io5.last_bad_utf8_byte, None);
        assert!(io5.read_line_into(&mut line).expect("io5 line2"));
        assert_eq!(line, "\u{10FFFE}\u{10FFFF}\u{10FFFE}DCF6\u{10FFFF}\n");
        assert_eq!(io5.last_bad_utf8_byte, Some(0xF6));
    }

    #[test]
    fn io_default_raw_octet_decoding_without_binmode_and_with_crlf() {
        // Without :utf8 (even with binmode == false), valid UTF-8 sequences and invalid UTF-8
        // octets must decode as raw 1-byte Latin-1 octets (never UTF-8 decoded, never U+FFFD).
        let mut io = IoObj::from_in_memory_read(b"\xC3\xA9\xC1\n\xFF\xFE\n".to_vec());
        assert!(!io.binmode && !io.utf8_layer);
        let l1 = io.read_record(Some("\n")).expect("raw l1").expect("raw l1 some");
        assert_eq!(l1, "\u{00C3}\u{00A9}\u{00C1}\n");
        assert_eq!(io.last_bad_utf8_byte, None);
        let l2 = io.read_record(Some("\n")).expect("raw l2").expect("raw l2 some");
        assert_eq!(l2, "\u{00FF}\u{00FE}\n");
        assert_eq!(io.last_bad_utf8_byte, None);

        // Same through read_line_into (both single-chunk and split across chunk boundary).
        let mut io2 = IoObj::from_in_memory_read(b"\xA9\xC1\n".to_vec());
        io2.raw_buf = b"\xC3".to_vec();
        io2.raw_pos = 0;
        io2.raw_is_ascii = false;
        let mut line = String::new();
        assert!(io2.read_line_into(&mut line).expect("io2 line"));
        assert_eq!(line, "\u{00C3}\u{00A9}\u{00C1}\n");
        assert_eq!(io2.last_bad_utf8_byte, None);

        // :crlf without :utf8 still translates CRLF while preserving raw octets.
        let mut io3 = IoObj::from_in_memory_read(b"a\xC3\xA9\r\nb\xFF\r\n".to_vec());
        io3.binmode_layer(":crlf").expect("crlf layer");
        assert!(io3.crlf_layer && !io3.utf8_layer);
        assert_eq!(io3.read_record(Some("\n")).expect("io3 rec").as_deref(), Some("a\u{00C3}\u{00A9}\n"));
        assert!(io3.read_line_into(&mut line).expect("io3 line"));
        assert_eq!(line, "b\u{00FF}\n");
    }

    #[test]
    fn glob_format_slot_traced_and_snapshotted_and_reftypes_exact() {
        assert_eq!(std::mem::size_of::<ObjHeader>(), 16);

        let mut heap = Heap::new();

        // Format slot with payload traced by GC and preserved across snapshot_cold/from_snapshot_cold.
        let payload_str = heap.alloc_str("format_body_long_payload_12345".to_owned());
        let payload_id = payload_str.as_heap().expect("payload heap id");
        let fmt_id = heap.alloc_format(payload_str);
        heap.release(payload_str);
        assert_eq!(heap.reftype_str(fmt_id), "FORMAT");
        assert!(heap.is_format(fmt_id));
        assert_eq!(heap.rc_of(payload_id), 1);

        // Attach format to GlobObj.format and release caller's ref so only Glob owns fmt_id.
        let gid = heap.alloc(HeapObj::Glob(Box::new(GlobObj {
            package: SymId::MAIN,
            name: SymId::UNIVERSAL,
            format: Some(fmt_id),
            ..Default::default()
        })));
        assert_eq!(heap.reftype_str(gid), "GLOB");

        // LvaluePos (FLAG_LVALUE) and LvalueSubstr -> "LVALUE".
        let target_cell = heap.alloc_cell(Value::UNDEF);
        let lv_pos_id = heap.alloc_lvalue(Value::from_heap(target_cell));
        assert_eq!(heap.reftype_str(lv_pos_id), "LVALUE");
        assert!(heap.is_lvalue(lv_pos_id));

        let lv_substr_id = heap.alloc(HeapObj::LvalueSubstr {
            target: target_cell,
            offset: 0,
            len: encode_lvalue_len(Some(2)),
            is_vec: false,
        });
        assert_eq!(heap.reftype_str(lv_substr_id), "LVALUE");

        // VSTRING direct, in ScalarCell, and inside hash/array LvalueElem.
        let vs_val = heap.alloc_vstring("\x01\x02\x03".to_owned());
        let vs_id = vs_val.as_heap().expect("vs heap id");
        assert_eq!(heap.reftype_str(vs_id), "VSTRING");

        let vs_cell = heap.alloc_cell(vs_val);
        assert_eq!(heap.reftype_str(vs_cell), "VSTRING");

        let mut h = PerlHash::new();
        heap.retain(vs_val);
        h.insert("vk".to_owned(), vs_val);
        let hid = heap.alloc(HeapObj::Hash(Box::new(h)));
        let k_sstr = Value::from_small_str("vk").expect("small str key");
        heap.retain_id(hid);
        let lv_hash_vs = heap.alloc(HeapObj::LvalueElem {
            container: hid,
            key: k_sstr,
            is_hash: true,
        });
        assert_eq!(heap.reftype_str(lv_hash_vs), "VSTRING");

        // AryLen sentinel (LvalueElem with undef key) and plain array element -> "SCALAR".
        let aid = heap.alloc(HeapObj::Array(vec![Value::from_i48_unchecked(7)]));
        heap.retain_id(aid);
        let arylen_id = heap.alloc(HeapObj::LvalueElem {
            container: aid,
            key: Value::UNDEF,
            is_hash: false,
        });
        assert_eq!(heap.reftype_str(arylen_id), "SCALAR");

        // Snapshot round-trip preserves GlobObj.format, FLAG_FORMAT, FLAG_LVALUE, FLAG_VSTRING.
        let snap = heap.snapshot_cold();
        let mut restored = Heap::from_snapshot_cold(snap);
        assert_eq!(restored.reftype_str(fmt_id), "FORMAT");
        assert_eq!(restored.reftype_str(lv_pos_id), "LVALUE");
        assert_eq!(restored.reftype_str(vs_cell), "VSTRING");
        assert_eq!(restored.reftype_str(lv_hash_vs), "VSTRING");
        assert_eq!(restored.reftype_str(arylen_id), "SCALAR");
        if let Some(HeapObj::Glob(g)) = restored.get(gid) {
            assert_eq!(g.format, Some(fmt_id));
        } else {
            panic!("glob missing after snapshot");
        }

        // Releasing GlobObj cascades through GlobObj.format -> fmt_id -> payload_id!
        let fmt_gen = restored.slot_gen(fmt_id);
        let payload_gen = restored.slot_gen(payload_id);
        restored.release_id(gid);
        assert!(!restored.is_alive_gen(fmt_id, fmt_gen));
        assert!(!restored.is_alive_gen(payload_id, payload_gen));

        // Clean up remaining roots in original heap.
        heap.release_id(arylen_id);
        heap.release_id(aid);
        heap.release_id(lv_hash_vs);
        heap.release_id(hid);
        heap.release_id(vs_cell);
        heap.release(vs_val);
        heap.release_id(lv_substr_id);
        heap.release_id(lv_pos_id);
        heap.release_id(target_cell);
        heap.release_id(gid);
    }

    #[test]
    fn perl_hash_seed_and_perturb_keys_all_tiers_consistent() {
        let mut h_small = PerlHash::new();
        for (i, k) in ["a", "b", "c", "d"].iter().enumerate() {
            h_small.insert((*k).to_owned(), Value::from_i48_unchecked(i as i64));
        }
        let mut h_skeys = PerlHash::new();
        for (i, b) in (b'A'..=b'Z').enumerate() {
            h_skeys.insert((b as char).to_string(), Value::from_i48_unchecked(i as i64));
        }
        let mut h_med = PerlHash::new();
        for i in 0..20 {
            h_med.insert(format!("med_key_{:03}", i), Value::from_i48_unchecked(i));
        }
        let mut h_map = PerlHash::new();
        for i in 0..20 {
            h_map.insert(
                format!("very_long_hash_key_exceeding_15_{:03}", i),
                Value::from_i48_unchecked(i),
            );
        }

        let check_consistency = |h: &PerlHash| {
            let ks = h.keys_vec();
            let vs = h.values_vec();
            let es = h.entries_vec();
            let mut fe = Vec::new();
            h.for_each_str_entry(|k, v| fe.push((k.to_owned(), v)));
            assert_eq!(ks.len(), h.len());
            assert_eq!(vs.len(), h.len());
            assert_eq!(es.len(), h.len());
            assert_eq!(fe, es);
            for i in 0..h.len() {
                assert_eq!(es[i].0, ks[i]);
                assert_eq!(es[i].1, vs[i]);
                assert_eq!(h.get_str(&ks[i]), Some(vs[i]));
            }
        };

        // Mode 0 & Mode 2: same seed -> identical order; different seed -> different order.
        for mode in [0u8, 2u8] {
            set_hash_seed_config(0x1234_5678, mode);
            assert_eq!(hash_seed_config(), (0x1234_5678, mode));
            for h in [&h_small, &h_skeys, &h_med, &h_map] {
                check_consistency(h);
            }
            let k1 = h_skeys.keys_vec();
            let m1 = h_med.keys_vec();
            let a1 = h_map.keys_vec();

            set_hash_seed_config(0x1234_5678, mode);
            assert_eq!(h_skeys.keys_vec(), k1);
            assert_eq!(h_med.keys_vec(), m1);
            assert_eq!(h_map.keys_vec(), a1);

            set_hash_seed_config(0x8765_4321, mode);
            assert_ne!(h_skeys.keys_vec(), k1);
            assert_ne!(h_med.keys_vec(), m1);
            assert_ne!(h_map.keys_vec(), a1);
        }

        // Mode 1 (RANDOM): same seed across re-configs -> different key order.
        set_hash_seed_config(0x1234_5678, 1);
        check_consistency(&h_skeys);
        let r1 = h_skeys.keys_vec();
        let mut saw_diff = false;
        for _ in 0..5 {
            set_hash_seed_config(0x1234_5678, 1);
            if h_skeys.keys_vec() != r1 {
                saw_diff = true;
                break;
            }
        }
        assert!(saw_diff, "PERL_PERTURB_KEYS=1 must perturb order even with identical seed");

        // Restore deterministic mode for any concurrent tests.
        set_hash_seed_config(0, 0);
    }

    #[test]
    fn resolve_hash_mut_rejects_self_ref_and_heap_limit_enforces() {
        let mut heap = Heap::new();
        // Self-referential Ref slot must return None cleanly without aliasing UB.
        let dummy = heap.alloc(HeapObj::Ref(GcId(0)));
        if let Some(Some(slot)) = heap.slots.get_mut(dummy.0 as usize) {
            slot.obj = HeapObj::Ref(dummy);
        }
        assert!(heap.resolve_hash_mut(dummy).is_none());

        // Fallible heap byte limit enforcement.
        heap.max_heap_bytes = heap.estimated_heap_bytes() + 16;
        assert!(heap.try_alloc(HeapObj::Str("x".repeat(256))).is_err());
    }
}
