//! Extended Classic Perl 5 `perlfunc` implementations:
//! - Pure-Rust traditional DES `crypt(3)` (zero `-lcrypt` dependency; works on macOS/Linux/Windows/WASM)
//! - POSIX system databases (`getpw*`, `getgr*`, `gethost*`, `getnet*`, `getproto*`, `getserv*`)
//! - Unix process/OS/SysV IPC helpers (`times`, `getlogin`, `getpgrp`, `setpgrp`, `getpriority`,
//!   `setpriority`, `chroot`, `ioctl`, `syscall`, `shm*`, `sem*`, `msg*`, `abort`)
//! - Classic Perl `formline` / `format` / `write` picture formatter
//! - Pure-Rust persistent binary DBM key-value store (`dbmopen` / `dbmclose`)

use crate::sysops::{HostSysOps, HostQuery, NetQuery, ProtoQuery, ServQuery, SysOps};
use std::collections::BTreeMap;
use std::path::PathBuf;

// ============================================================================
// 1. Pure-Rust Traditional Unix DES crypt(3) (13-char output, identical to Perl 5)
// ============================================================================

const CRYPT_ITOA64: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crypt_a64_val(b: u8) -> u32 {
    match b {
        b'.' => 0,
        b'/' => 1,
        b'0'..=b'9' => (b - b'0' + 2) as u32,
        b'A'..=b'Z' => (b - b'A' + 12) as u32,
        b'a'..=b'z' => (b - b'a' + 38) as u32,
        _ => 0,
    }
}

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
    52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17,
    18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6,
        12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2,
        4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0,
        1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1,
        3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10,
        1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0,
        15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7,
        1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1,
        13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12,
        9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3,
        5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8,
        1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5,
        6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4,
        10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn des_key_schedule(key64: u64) -> [u64; 16] {
    let mut k56 = 0u64;
    for (i, &pos) in DES_PC1.iter().enumerate() {
        let bit = (key64 >> (64 - pos)) & 1;
        k56 |= bit << (55 - i);
    }
    let mut c = ((k56 >> 28) & 0x0FFF_FFFF) as u32;
    let mut d = (k56 & 0x0FFF_FFFF) as u32;
    let mut subkeys = [0u64; 16];
    for r in 0..16 {
        let s = DES_SHIFTS[r];
        c = ((c << s) | (c >> (28 - s))) & 0x0FFF_FFFF;
        d = ((d << s) | (d >> (28 - s))) & 0x0FFF_FFFF;
        let cd = ((c as u64) << 28) | (d as u64);
        let mut sk = 0u64;
        for (i, &pos) in DES_PC2.iter().enumerate() {
            let bit = (cd >> (56 - pos)) & 1;
            sk |= bit << (47 - i);
        }
        subkeys[r] = sk;
    }
    subkeys
}

#[cold]
#[inline(never)]
fn perl_first_bytes<const N: usize>(s: &str) -> ([u8; N], usize) {
    let mut out = [0u8; N];
    if s.is_ascii() {
        let bytes = s.as_bytes();
        let n = bytes.len().min(N);
        out[..n].copy_from_slice(&bytes[..n]);
        return (out, n);
    }
    let mut n = 0usize;
    for c in s.chars() {
        if n >= N {
            break;
        }
        let u = c as u32;
        if u <= 0xFF {
            out[n] = u as u8;
            n += 1;
        } else {
            let mut buf = [0u8; 4];
            for &b in c.encode_utf8(&mut buf).as_bytes() {
                if n >= N {
                    break;
                }
                out[n] = b;
                n += 1;
            }
        }
    }
    (out, n)
}

#[cold]
#[inline(never)]
pub fn perl_crypt(plaintext: &str, salt: &str) -> String {
    let (sb, slen) = perl_first_bytes::<2>(salt);
    let s0 = if slen >= 1 { sb[0] } else { b'.' };
    let s1 = if slen >= 2 { sb[1] } else { b'.' };
    let salt_bits: u32 = crypt_a64_val(s0) | (crypt_a64_val(s1) << 6);

    // Pack first 8 bytes of plaintext (low 7 bits of each byte, MSB-aligned in each octet)
    let (pb, plen) = perl_first_bytes::<8>(plaintext);
    let mut key64 = 0u64;
    for i in 0..8 {
        let b = if i < plen { pb[i] } else { 0 };
        key64 |= ((b & 0x7F) as u64) << (57 - i * 8);
    }
    let subkeys = des_key_schedule(key64);

    // Salt-modified E-expansion table: bit i of salt_bits swaps bit i with bit i+24
    let mut e_table = DES_E;
    for i in 0..12 {
        if ((salt_bits >> i) & 1) != 0 {
            e_table.swap(i, i + 24);
        }
    }

    let mut l: u32 = 0;
    let mut r: u32 = 0;
    for _ in 0..25 {
        for &sk in &subkeys {
            let mut er = 0u64;
            for (i, &pos) in e_table.iter().enumerate() {
                let bit = ((r >> (32 - pos)) & 1) as u64;
                er |= bit << (47 - i);
            }
            let x = er ^ sk;
            let mut s_out = 0u32;
            for b in 0..8 {
                let chunk = ((x >> (42 - b * 6)) & 0x3F) as usize;
                let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
                let col = (chunk >> 1) & 0x0F;
                let val = DES_S[b][row * 16 + col] as u32;
                s_out |= val << (28 - b * 4);
            }
            let mut f = 0u32;
            for (i, &pos) in DES_P.iter().enumerate() {
                let bit = (s_out >> (32 - pos)) & 1;
                f |= bit << (31 - i);
            }
            let new_r = l ^ f;
            l = r;
            r = new_r;
        }
        // Standard DES swaps L and R after round 16 before feeding into next iteration
        std::mem::swap(&mut l, &mut r);
    }

    // Final permutation FP on (L, R) — note swap already restored pre-FP order (R16 || L16)
    let pre_fp = ((l as u64) << 32) | (r as u64);
    let mut out64 = 0u64;
    for (i, &pos) in DES_FP.iter().enumerate() {
        let bit = (pre_fp >> (64 - pos)) & 1;
        out64 |= bit << (63 - i);
    }

    let mut res = String::with_capacity(13);
    res.push(s0 as char);
    res.push(s1 as char);
    for i in 0..11 {
        let shift = 58i32 - (i as i32) * 6;
        let idx = if shift >= 0 {
            ((out64 >> shift) & 0x3F) as usize
        } else {
            ((out64 << (-shift)) & 0x3F) as usize
        };
        res.push(CRYPT_ITOA64[idx] as char);
    }
    res
}

// ============================================================================
// 2. POSIX System Databases (getpw*, getgr*, gethost*, getnet*, getproto*, getserv*)
// ============================================================================

#[derive(Clone, Debug)]
pub struct PwEntry {
    pub name: String,
    pub passwd: String,
    pub uid: u32,
    pub gid: u32,
    pub quota: String,
    pub comment: String,
    pub gcos: String,
    pub dir: String,
    pub shell: String,
}

#[derive(Clone, Debug)]
pub struct GrEntry {
    pub name: String,
    pub passwd: String,
    pub gid: u32,
    pub members: String,
}

#[derive(Clone, Debug)]
pub struct HostEntry {
    pub name: String,
    pub aliases: String,
    pub addrtype: i32,
    pub length: i32,
    pub addrs: Vec<[u8; 4]>,
}

#[derive(Clone, Debug)]
pub struct NetEntry {
    pub name: String,
    pub aliases: String,
    pub addrtype: i32,
    pub net: u32,
}

#[derive(Clone, Debug)]
pub struct ProtoEntry {
    pub name: String,
    pub aliases: String,
    pub proto: i32,
}

#[derive(Clone, Debug)]
pub struct ServEntry {
    pub name: String,
    pub aliases: String,
    pub port: i32,
    pub proto: String,
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
mod unix_db {
    use super::{GrEntry, PwEntry};
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    const _: () = {
        assert!(std::mem::size_of::<libc::passwd>() > 0);
        assert!(std::mem::size_of::<libc::group>() > 0);
    };

    unsafe fn cstr_to_string(p: *const c_char) -> String {
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }

    unsafe fn pw_from_ptr(p: *mut libc::passwd) -> Option<PwEntry> {
        if p.is_null() {
            return None;
        }
        let pw = &*p;
        Some(PwEntry {
            name: cstr_to_string(pw.pw_name),
            passwd: cstr_to_string(pw.pw_passwd),
            uid: pw.pw_uid,
            gid: pw.pw_gid,
            quota: String::new(),
            comment: String::new(),
            gcos: cstr_to_string(pw.pw_gecos),
            dir: cstr_to_string(pw.pw_dir),
            shell: cstr_to_string(pw.pw_shell),
        })
    }

    unsafe fn gr_from_ptr(p: *mut libc::group) -> Option<GrEntry> {
        if p.is_null() {
            return None;
        }
        let gr = &*p;
        let mut members = Vec::new();
        if !gr.gr_mem.is_null() {
            let mut cur = gr.gr_mem;
            loop {
                let ptr = std::ptr::read_unaligned(cur);
                if ptr.is_null() {
                    break;
                }
                members.push(cstr_to_string(ptr));
                cur = cur.add(1);
            }
        }
        Some(GrEntry {
            name: cstr_to_string(gr.gr_name),
            passwd: cstr_to_string(gr.gr_passwd),
            gid: gr.gr_gid,
            members: members.join(" "),
        })
    }

    pub fn os_getpwnam(name: &str) -> Option<PwEntry> {
        let cs = CString::new(name).ok()?;
        unsafe { pw_from_ptr(libc::getpwnam(cs.as_ptr())) }
    }
    pub fn os_getpwuid(uid: u32) -> Option<PwEntry> {
        unsafe { pw_from_ptr(libc::getpwuid(uid)) }
    }
    pub fn os_getpwent() -> Option<PwEntry> {
        unsafe { pw_from_ptr(libc::getpwent()) }
    }
    pub fn os_setpwent() {
        unsafe { libc::setpwent() }
    }
    pub fn os_endpwent() {
        unsafe { libc::endpwent() }
    }
    pub fn os_getgrnam(name: &str) -> Option<GrEntry> {
        let cs = CString::new(name).ok()?;
        unsafe { gr_from_ptr(libc::getgrnam(cs.as_ptr())) }
    }
    pub fn os_getgrgid(gid: u32) -> Option<GrEntry> {
        unsafe { gr_from_ptr(libc::getgrgid(gid)) }
    }
    pub fn os_getgrent() -> Option<GrEntry> {
        unsafe { gr_from_ptr(libc::getgrent()) }
    }
    pub fn os_setgrent() {
        unsafe { libc::setgrent() }
    }
    pub fn os_endgrent() {
        unsafe { libc::endgrent() }
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
mod unix_db {
    use super::{GrEntry, PwEntry};
    pub fn os_getpwnam(_name: &str) -> Option<PwEntry> { None }
    pub fn os_getpwuid(_uid: u32) -> Option<PwEntry> { None }
    pub fn os_getpwent() -> Option<PwEntry> { None }
    pub fn os_setpwent() {}
    pub fn os_endpwent() {}
    pub fn os_getgrnam(_name: &str) -> Option<GrEntry> { None }
    pub fn os_getgrgid(_gid: u32) -> Option<GrEntry> { None }
    pub fn os_getgrent() -> Option<GrEntry> { None }
    pub fn os_setgrent() {}
    pub fn os_endgrent() {}
}

pub use unix_db::{
    os_endgrent, os_endpwent, os_getgrent, os_getgrgid, os_getgrnam, os_getpwent, os_getpwnam,
    os_getpwuid, os_setgrent, os_setpwent,
};

// Network database lookups delegated through `crate::sysops::HostSysOps`.

pub fn os_gethostent() -> Option<HostEntry> {
    HostSysOps.gethost(HostQuery::NextEnt).ok().flatten()
}
pub fn os_sethostent() {
    let _ = HostSysOps.gethost(HostQuery::SetEnt);
}
pub fn os_endhostent() {
    let _ = HostSysOps.gethost(HostQuery::EndEnt);
}
pub fn os_gethostbyname(name: &str) -> Option<HostEntry> {
    HostSysOps.gethost(HostQuery::ByName(name)).ok().flatten()
}
pub fn os_gethostbyaddr(addr: &[u8]) -> Option<HostEntry> {
    HostSysOps.gethost(HostQuery::ByAddr(addr)).ok().flatten()
}

pub fn os_getnetent() -> Option<NetEntry> {
    HostSysOps.getnet(NetQuery::NextEnt).ok().flatten()
}
pub fn os_setnetent() {
    let _ = HostSysOps.getnet(NetQuery::SetEnt);
}
pub fn os_endnetent() {
    let _ = HostSysOps.getnet(NetQuery::EndEnt);
}
pub fn os_getnetbyname(name: &str) -> Option<NetEntry> {
    HostSysOps.getnet(NetQuery::ByName(name)).ok().flatten()
}
pub fn os_getnetbyaddr(net: u32) -> Option<NetEntry> {
    HostSysOps.getnet(NetQuery::ByAddr(net)).ok().flatten()
}

pub fn os_getprotoent() -> Option<ProtoEntry> {
    HostSysOps.getproto(ProtoQuery::NextEnt).ok().flatten()
}
pub fn os_setprotoent() {
    let _ = HostSysOps.getproto(ProtoQuery::SetEnt);
}
pub fn os_endprotoent() {
    let _ = HostSysOps.getproto(ProtoQuery::EndEnt);
}
pub fn os_getprotobyname(name: &str) -> Option<ProtoEntry> {
    HostSysOps.getproto(ProtoQuery::ByName(name)).ok().flatten()
}
pub fn os_getprotobynumber(num: i32) -> Option<ProtoEntry> {
    HostSysOps.getproto(ProtoQuery::ByNumber(num)).ok().flatten()
}

pub fn os_getservent() -> Option<ServEntry> {
    HostSysOps.getserv(ServQuery::NextEnt).ok().flatten()
}
pub fn os_setservent() {
    let _ = HostSysOps.getserv(ServQuery::SetEnt);
}
pub fn os_endservent() {
    let _ = HostSysOps.getserv(ServQuery::EndEnt);
}
pub fn os_getservbyname(name: &str, proto: &str) -> Option<ServEntry> {
    HostSysOps.getserv(ServQuery::ByName(name, proto)).ok().flatten()
}
pub fn os_getservbyport(port: i32, proto: &str) -> Option<ServEntry> {
    HostSysOps.getserv(ServQuery::ByPort(port, proto)).ok().flatten()
}

// ============================================================================
// 3. Unix Process / OS / SysV IPC Syscalls (with clean non-Unix & WASM stubs)
// ============================================================================

#[cfg(all(unix, not(target_arch = "wasm32")))]
mod unix_sys {
    use crate::sysops::{HostSysOps, SysOps};
    use std::ffi::{CStr, CString};
    use std::os::raw::c_void;
    use std::path::Path;

    // Compile-time ABI layout guards on `libc` process & SysV IPC structs.
    const _: () = {
        assert!(std::mem::size_of::<libc::tms>() >= 4 * std::mem::size_of::<libc::clock_t>());
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        assert!(std::mem::size_of::<libc::shmid_ds>() > 0);
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "dragonfly",
        ))]
        assert!(std::mem::size_of::<libc::sembuf>() == 3 * std::mem::size_of::<u16>());
    };

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    extern "C" {
        fn msgget(key: libc::key_t, msgflg: libc::c_int) -> libc::c_int;
        fn msgctl(msqid: libc::c_int, cmd: libc::c_int, buf: *mut c_void) -> libc::c_int;
        fn msgsnd(
            msqid: libc::c_int,
            msgp: *const c_void,
            msgsz: libc::size_t,
            msgflg: libc::c_int,
        ) -> libc::c_int;
        fn msgrcv(
            msqid: libc::c_int,
            msgp: *mut c_void,
            msgsz: libc::size_t,
            msgtyp: libc::c_long,
            msgflg: libc::c_int,
        ) -> libc::ssize_t;
    }

    pub fn os_times() -> (f64, f64, f64, f64) {
        let mut buf: libc::tms = unsafe { std::mem::zeroed() };
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        if unsafe { libc::times(&mut buf) } == (-1isize as libc::clock_t) {
            return (0.0, 0.0, 0.0, 0.0);
        }
        (
            buf.tms_utime as f64 / ticks,
            buf.tms_stime as f64 / ticks,
            buf.tms_cutime as f64 / ticks,
            buf.tms_cstime as f64 / ticks,
        )
    }

    pub fn os_getlogin() -> Option<String> {
        let p = unsafe { libc::getlogin() };
        if p.is_null() {
            None
        } else {
            Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
        }
    }

    pub fn os_getpgrp(pid: i32) -> Result<i32, i32> {
        let rc = unsafe { libc::getpgid(pid) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    pub fn os_setpgrp(pid: i32, pgrp: i32) -> Result<(), i32> {
        if unsafe { libc::setpgid(pid, pgrp) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_getpriority(which: i32, who: u32) -> Result<i32, i32> {
        crate::platform::os_set_last_errno(0);
        let rc = unsafe { libc::getpriority(which as _, who as _) };
        let err = crate::platform::os_last_errno();
        if rc == -1 && err != 0 {
            Err(err)
        } else {
            Ok(rc)
        }
    }

    pub fn os_setpriority(which: i32, who: u32, prio: i32) -> Result<(), i32> {
        if unsafe { libc::setpriority(which as _, who as _, prio) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_chroot(path: &str) -> Result<(), i32> {
        let Ok(cs) = CString::new(path) else {
            return Err(libc::EINVAL);
        };
        if unsafe { libc::chroot(cs.as_ptr()) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_ioctl_int(fd: i32, req: usize, arg: usize) -> Result<i32, i32> {
        // Reject pointer-bearing ioctl requests (IOC_IN / IOC_OUT) when called with a raw integer
        // argument so untrusted Perl code cannot pass an integer as a kernel read/write pointer.
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        {
            const IOC_OUT: usize = 0x4000_0000;
            const IOC_IN: usize = 0x8000_0000;
            if (req & (IOC_IN | IOC_OUT)) != 0 {
                return Err(libc::EINVAL);
            }
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        )))]
        {
            let dir = (req >> 30) & 0x3;
            if dir != 0 {
                return Err(libc::EINVAL);
            }
        }
        let rc = unsafe { libc::ioctl(fd, req as _, arg) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    pub fn os_ioctl(fd: i32, req: usize, buf: &mut [u8]) -> Result<i32, i32> {
        const MAX_IOCTL_BUF: usize = 16 * 1024 * 1024;
        if buf.len() > MAX_IOCTL_BUF {
            return Err(libc::EINVAL);
        }
        // Validate encoded parameter size when ioctl request encodes read/write direction bits.
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        let encoded_size = {
            const IOC_OUT: usize = 0x4000_0000;
            const IOC_IN: usize = 0x8000_0000;
            const IOCPARM_MASK: usize = 0x1fff;
            if (req & (IOC_IN | IOC_OUT)) != 0 {
                (req >> 16) & IOCPARM_MASK
            } else {
                0
            }
        };
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        )))]
        let encoded_size = {
            let dir = (req >> 30) & 0x3;
            if dir != 0 {
                (req >> 16) & 0x3fff
            } else {
                0
            }
        };
        if encoded_size > 0 && buf.len() < encoded_size {
            return Err(libc::EINVAL);
        }
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr() as *mut c_void
        };
        let rc = unsafe { libc::ioctl(fd, req as _, ptr) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    pub fn os_chown(uid: i32, gid: i32, path: &str) -> Result<(), i32> {
        let Ok(cs) = CString::new(path) else {
            return Err(libc::EINVAL);
        };
        if unsafe { libc::chown(cs.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_fcntl_int(fd: i32, cmd: i32, arg: usize) -> Result<i32, i32> {
        // Allowlist strictly scalar-argument fcntl commands so pointer-taking
        // commands (e.g. F_GETLK, F_GETPATH) can never interpret an integer as a pointer.
        let allowed = cmd == libc::F_DUPFD
            || cmd == libc::F_DUPFD_CLOEXEC
            || cmd == libc::F_GETFD
            || cmd == libc::F_SETFD
            || cmd == libc::F_GETFL
            || cmd == libc::F_SETFL
            || cmd == libc::F_GETOWN
            || cmd == libc::F_SETOWN;
        if !allowed {
            return Err(libc::EINVAL);
        }
        let rc = unsafe { libc::fcntl(fd, cmd, arg as libc::c_int) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    pub fn os_fcntl_buf(fd: i32, cmd: i32, buf: &mut [u8]) -> Result<i32, i32> {
        // Allowlist only struct-flock commands and verify buffer length >= sizeof(libc::flock)
        // so commands like macOS F_GETPATH (which writes MAXPATHLEN=1024 bytes) can never
        // overflow the caller's heap buffer.
        let allowed = cmd == libc::F_GETLK || cmd == libc::F_SETLK || cmd == libc::F_SETLKW;
        if !allowed || buf.len() < std::mem::size_of::<libc::flock>() {
            return Err(libc::EINVAL);
        }
        let rc = unsafe { libc::fcntl(fd, cmd, buf.as_mut_ptr() as *mut c_void) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    pub fn os_link(old: &str, new: &str) -> Result<(), i32> {
        let (Ok(c1), Ok(c2)) = (CString::new(old), CString::new(new)) else {
            return Err(libc::EINVAL);
        };
        if unsafe { libc::link(c1.as_ptr(), c2.as_ptr()) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_symlink(old: &str, new: &str) -> Result<(), i32> {
        HostSysOps
            .symlink(Path::new(old), Path::new(new))
            .map_err(|e| e.errno())
    }

    pub fn os_readlink(path: &str) -> Result<String, i32> {
        HostSysOps
            .read_link(Path::new(path))
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| e.errno())
    }

    pub fn os_truncate_path(path: &str, len: u64) -> Result<(), i32> {
        HostSysOps
            .truncate_path(Path::new(path), len)
            .map_err(|e| e.errno())
    }

    pub fn os_ftruncate_fd(fd: i32, len: i64) -> Result<(), i32> {
        if unsafe { libc::ftruncate(fd, len as libc::off_t) } < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_umask(mask: Option<u32>) -> u32 {
        match mask {
            Some(m) => unsafe { libc::umask(m as libc::mode_t) as u32 },
            None => unsafe {
                let prev = libc::umask(0);
                libc::umask(prev);
                prev as u32
            },
        }
    }

    pub fn os_utime(atime: Option<f64>, mtime: Option<f64>, path: &str) -> Result<(), i32> {
        let Ok(cs) = CString::new(path) else {
            return Err(libc::EINVAL);
        };
        let to_tv = |v: f64| -> Result<libc::timeval, i32> {
            if !v.is_finite() {
                return Err(libc::EINVAL);
            }
            let sec_f = v.floor();
            let usec = ((v - sec_f) * 1_000_000.0).round().clamp(0.0, 999_999.0);
            let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
            tv.tv_sec = sec_f as crate::platform::OsTimeT;
            tv.tv_usec = usec as crate::platform::OsSusecondsT;
            Ok(tv)
        };
        let rc = match (atime, mtime) {
            (Some(a), Some(m)) => {
                let tv = [to_tv(a)?, to_tv(m)?];
                unsafe { libc::utimes(cs.as_ptr(), tv.as_ptr()) }
            }
            _ => unsafe { libc::utimes(cs.as_ptr(), std::ptr::null()) },
        };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_syscall(num: isize, args: &[usize]) -> Result<isize, i32> {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "android",
        ))]
        {
            if num < 0 || args.len() > 6 {
                return Err(libc::EINVAL);
            }
            let a = |i: usize| args.get(i).copied().unwrap_or(0);
            #[allow(deprecated)]
            let rc = unsafe {
                match args.len() {
                    0 => libc::syscall(num as _),
                    1 => libc::syscall(num as _, a(0)),
                    2 => libc::syscall(num as _, a(0), a(1)),
                    3 => libc::syscall(num as _, a(0), a(1), a(2)),
                    4 => libc::syscall(num as _, a(0), a(1), a(2), a(3)),
                    5 => libc::syscall(num as _, a(0), a(1), a(2), a(3), a(4)),
                    _ => libc::syscall(num as _, a(0), a(1), a(2), a(3), a(4), a(5)),
                }
            } as isize;
            if rc == -1 {
                Err(crate::platform::os_last_errno())
            } else {
                Ok(rc)
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "android",
        )))]
        {
            let _ = (num, args);
            Err(libc::ENOSYS)
        }
    }

    pub fn os_abort() -> ! {
        unsafe { libc::abort() }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_shmget(key: i32, size: usize, flags: i32) -> Result<i32, i32> {
        let rc = unsafe { libc::shmget(key as libc::key_t, size, flags) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_shmget(_key: i32, _size: usize, _flags: i32) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_shmctl(id: i32, cmd: i32, buf: Option<&mut [u8]>) -> Result<i32, i32> {
        let ds_sz = std::mem::size_of::<libc::shmid_ds>();
        if cmd == libc::IPC_RMID {
            let rc = unsafe { libc::shmctl(id, cmd, std::ptr::null_mut()) };
            return if rc < 0 {
                Err(crate::platform::os_last_errno())
            } else {
                Ok(rc)
            };
        }
        if cmd == libc::IPC_STAT || cmd == libc::IPC_SET {
            let Some(b) = buf else {
                return Err(libc::EINVAL);
            };
            if b.len() < ds_sz {
                return Err(libc::EINVAL);
            }
            let mut ds: libc::shmid_ds = unsafe { std::mem::zeroed() };
            if cmd == libc::IPC_SET {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        b.as_ptr(),
                        &mut ds as *mut libc::shmid_ds as *mut u8,
                        ds_sz,
                    );
                }
            }
            let rc = unsafe { libc::shmctl(id, cmd, &mut ds as *mut libc::shmid_ds) };
            if rc < 0 {
                return Err(crate::platform::os_last_errno());
            }
            if cmd == libc::IPC_STAT {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &ds as *const libc::shmid_ds as *const u8,
                        b.as_mut_ptr(),
                        ds_sz,
                    );
                }
            }
            return Ok(rc);
        }
        let ptr = match buf {
            Some(b) => {
                if b.len() < ds_sz {
                    return Err(libc::EINVAL);
                }
                b.as_mut_ptr() as *mut libc::shmid_ds
            }
            None => std::ptr::null_mut(),
        };
        let rc = unsafe { libc::shmctl(id, cmd, ptr) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_shmctl(_id: i32, _cmd: i32, _buf: Option<&mut [u8]>) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    fn os_shm_segsz(id: i32) -> Result<usize, i32> {
        let mut ds: libc::shmid_ds = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::shmctl(id, libc::IPC_STAT, &mut ds as *mut libc::shmid_ds) };
        if rc < 0 {
            return Err(crate::platform::os_last_errno());
        }
        Ok(ds.shm_segsz as usize)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_shmread(id: i32, pos: usize, size: usize) -> Result<Vec<u8>, i32> {
        if size > 16 * 1024 * 1024 {
            return Err(libc::EINVAL);
        }
        let segsz = os_shm_segsz(id)?;
        let Some(end) = pos.checked_add(size) else {
            return Err(libc::EINVAL);
        };
        if end > segsz {
            return Err(libc::EINVAL);
        }
        let p = unsafe { libc::shmat(id, std::ptr::null(), 0) };
        if (p as isize) == -1 {
            return Err(crate::platform::os_last_errno());
        }
        let mut out = vec![0u8; size];
        unsafe {
            if size > 0 {
                std::ptr::copy_nonoverlapping((p as *const u8).add(pos), out.as_mut_ptr(), size);
            }
            libc::shmdt(p);
        }
        Ok(out)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_shmread(_id: i32, _pos: usize, _size: usize) -> Result<Vec<u8>, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_shmwrite(id: i32, data: &[u8], pos: usize, size: usize) -> Result<(), i32> {
        if size > 16 * 1024 * 1024 {
            return Err(libc::EINVAL);
        }
        let segsz = os_shm_segsz(id)?;
        let Some(end) = pos.checked_add(size) else {
            return Err(libc::EINVAL);
        };
        if end > segsz {
            return Err(libc::EINVAL);
        }
        let p = unsafe { libc::shmat(id, std::ptr::null(), 0) };
        if (p as isize) == -1 {
            return Err(crate::platform::os_last_errno());
        }
        let copy_len = data.len().min(size);
        unsafe {
            let dst = (p as *mut u8).add(pos);
            if copy_len > 0 {
                std::ptr::copy_nonoverlapping(data.as_ptr(), dst, copy_len);
            }
            if copy_len < size {
                std::ptr::write_bytes(dst.add(copy_len), 0, size - copy_len);
            }
            libc::shmdt(p);
        }
        Ok(())
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_shmwrite(_id: i32, _data: &[u8], _pos: usize, _size: usize) -> Result<(), i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_semget(key: i32, nsems: i32, flags: i32) -> Result<i32, i32> {
        let rc = unsafe { libc::semget(key as libc::key_t, nsems, flags) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_semget(_key: i32, _nsems: i32, _flags: i32) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "musl")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_semid_ds_size() -> usize {
        std::mem::size_of::<libc::semid_ds>()
    }

    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "musl")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_semid_ds_size() -> usize {
        0
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "musl")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_semid_ds_nsems(buf: &[u8]) -> Option<usize> {
        let ds_size = std::mem::size_of::<libc::semid_ds>();
        if buf.len() < ds_size {
            return None;
        }
        // SAFETY: `buf.len() >= size_of::<libc::semid_ds>()`; unaligned read copies raw bytes
        // into an owned `libc::semid_ds` struct without alignment UB.
        let ds: libc::semid_ds =
            unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const libc::semid_ds) };
        let n = ds.sem_nsems as i128;
        if n < 0 {
            None
        } else {
            usize::try_from(n as u128).ok()
        }
    }

    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "musl")),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_semid_ds_nsems(_buf: &[u8]) -> Option<usize> {
        None
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_semctl(
        id: i32,
        semnum: i32,
        cmd: i32,
        val: i32,
        buf: Option<&mut [u8]>,
    ) -> Result<i32, i32> {
        if semnum < 0 {
            return Err(libc::EINVAL);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_GETNCNT_OS: i32 = libc::GETNCNT;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_GETNCNT_OS: i32 = 3;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_GETPID_OS: i32 = libc::GETPID;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_GETPID_OS: i32 = 4;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_GETVAL_OS: i32 = libc::GETVAL;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_GETVAL_OS: i32 = 5;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_GETALL_OS: i32 = libc::GETALL;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_GETALL_OS: i32 = 6;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_GETZCNT_OS: i32 = libc::GETZCNT;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_GETZCNT_OS: i32 = 7;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_SETVAL_OS: i32 = libc::SETVAL;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_SETVAL_OS: i32 = 8;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        const CMD_SETALL_OS: i32 = libc::SETALL;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        const CMD_SETALL_OS: i32 = 9;

        let rc = if cmd == libc::IPC_STAT || cmd == libc::IPC_SET {
            #[cfg(all(target_os = "linux", target_env = "musl"))]
            {
                let _ = buf;
                return Err(libc::ENOSYS);
            }
            #[cfg(not(all(target_os = "linux", target_env = "musl")))]
            {
                let ds_size = std::mem::size_of::<libc::semid_ds>();
                let Some(b) = buf else {
                    return Err(libc::EINVAL);
                };
                if b.len() < ds_size {
                    return Err(libc::EINVAL);
                }
                unsafe { libc::semctl(id, semnum, cmd, b.as_mut_ptr()) }
            }
        } else if cmd == CMD_GETALL_OS || cmd == CMD_SETALL_OS {
            #[cfg(all(target_os = "linux", target_env = "musl"))]
            {
                let _ = buf;
                return Err(libc::ENOSYS);
            }
            #[cfg(not(all(target_os = "linux", target_env = "musl")))]
            {
                let Some(b) = buf else {
                    return Err(libc::EINVAL);
                };
                // Query exact semaphore count via IPC_STAT before passing caller buffer to kernel.
                let mut ds: libc::semid_ds = unsafe { std::mem::zeroed() };
                let stat_rc =
                    unsafe { libc::semctl(id, 0, libc::IPC_STAT, &mut ds as *mut libc::semid_ds) };
                if stat_rc < 0 {
                    return Err(crate::platform::os_last_errno());
                }
                let n_raw = ds.sem_nsems as i128;
                if n_raw <= 0 {
                    return Err(libc::EINVAL);
                }
                let Ok(nsems) = usize::try_from(n_raw as u128) else {
                    return Err(libc::EINVAL);
                };
                let Some(req_bytes) = nsems.checked_mul(std::mem::size_of::<libc::c_ushort>())
                else {
                    return Err(libc::EINVAL);
                };
                if req_bytes == 0 || b.len() < req_bytes {
                    return Err(libc::EINVAL);
                }
                unsafe { libc::semctl(id, semnum, cmd, b.as_mut_ptr()) }
            }
        } else if matches!(
            cmd,
            libc::IPC_RMID
                | CMD_GETVAL_OS
                | CMD_SETVAL_OS
                | CMD_GETPID_OS
                | CMD_GETNCNT_OS
                | CMD_GETZCNT_OS
        ) {
            unsafe { libc::semctl(id, semnum, cmd, val as libc::c_int) }
        } else {
            return Err(libc::EINVAL);
        };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_semctl(
        _id: i32,
        _semnum: i32,
        _cmd: i32,
        _val: i32,
        _buf: Option<&mut [u8]>,
    ) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_semop(id: i32, ops_bytes: &mut [u8]) -> Result<(), i32> {
        let elem_sz = std::mem::size_of::<libc::sembuf>();
        let nsops = ops_bytes.len() / elem_sz;
        if nsops == 0 || nsops > 1024 {
            return Err(libc::EINVAL);
        }
        let mut sops: Vec<libc::sembuf> = vec![unsafe { std::mem::zeroed() }; nsops];
        unsafe {
            std::ptr::copy_nonoverlapping(
                ops_bytes.as_ptr(),
                sops.as_mut_ptr() as *mut u8,
                nsops * elem_sz,
            );
        }
        let rc = unsafe { libc::semop(id, sops.as_mut_ptr(), nsops) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_semop(_id: i32, _ops_bytes: &mut [u8]) -> Result<(), i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_msgget(key: i32, flags: i32) -> Result<i32, i32> {
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::msgget(key as libc::key_t, flags) };
        #[cfg(not(target_os = "linux"))]
        let rc = unsafe { msgget(key as libc::key_t, flags) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(rc)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_msgget(_key: i32, _flags: i32) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_msgctl(id: i32, cmd: i32, buf: Option<&mut [u8]>) -> Result<i32, i32> {
        #[cfg(target_os = "linux")]
        {
            let ds_sz = std::mem::size_of::<libc::msqid_ds>();
            if cmd == libc::IPC_RMID {
                let rc = unsafe { libc::msgctl(id, cmd, std::ptr::null_mut()) };
                return if rc < 0 {
                    Err(crate::platform::os_last_errno())
                } else {
                    Ok(rc)
                };
            }
            if cmd == libc::IPC_STAT || cmd == libc::IPC_SET {
                let Some(b) = buf else {
                    return Err(libc::EINVAL);
                };
                if b.len() < ds_sz {
                    return Err(libc::EINVAL);
                }
                let mut ds: libc::msqid_ds = unsafe { std::mem::zeroed() };
                if cmd == libc::IPC_SET {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            b.as_ptr(),
                            &mut ds as *mut libc::msqid_ds as *mut u8,
                            ds_sz,
                        );
                    }
                }
                let rc = unsafe { libc::msgctl(id, cmd, &mut ds as *mut libc::msqid_ds) };
                if rc < 0 {
                    return Err(crate::platform::os_last_errno());
                }
                if cmd == libc::IPC_STAT {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            &ds as *const libc::msqid_ds as *const u8,
                            b.as_mut_ptr(),
                            ds_sz,
                        );
                    }
                }
                return Ok(rc);
            }
            let ptr = match buf {
                Some(b) => {
                    if b.len() < ds_sz {
                        return Err(libc::EINVAL);
                    }
                    b.as_mut_ptr() as *mut libc::msqid_ds
                }
                None => std::ptr::null_mut(),
            };
            let rc = unsafe { libc::msgctl(id, cmd, ptr) };
            if rc < 0 {
                Err(crate::platform::os_last_errno())
            } else {
                Ok(rc)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Darwin/BSD `struct msqid_ds` is 88 bytes on 64-bit; copy through an aligned 128-byte buffer.
            const MSQID_DS_MIN_LEN: usize = 88;
            if cmd == libc::IPC_RMID {
                let rc = unsafe { msgctl(id, cmd, std::ptr::null_mut()) };
                return if rc < 0 {
                    Err(crate::platform::os_last_errno())
                } else {
                    Ok(rc)
                };
            }
            if cmd == libc::IPC_STAT || cmd == libc::IPC_SET {
                let Some(b) = buf else {
                    return Err(libc::EINVAL);
                };
                if b.len() < MSQID_DS_MIN_LEN {
                    return Err(libc::EINVAL);
                }
                let mut aligned = [0u64; 16];
                let copy_len = b.len().min(std::mem::size_of_val(&aligned));
                if cmd == libc::IPC_SET {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            b.as_ptr(),
                            aligned.as_mut_ptr() as *mut u8,
                            copy_len,
                        );
                    }
                }
                let rc = unsafe { msgctl(id, cmd, aligned.as_mut_ptr() as *mut c_void) };
                if rc < 0 {
                    return Err(crate::platform::os_last_errno());
                }
                if cmd == libc::IPC_STAT {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            aligned.as_ptr() as *const u8,
                            b.as_mut_ptr(),
                            copy_len,
                        );
                    }
                }
                return Ok(rc);
            }
            let ptr = match buf {
                Some(b) => {
                    if b.len() < MSQID_DS_MIN_LEN {
                        return Err(libc::EINVAL);
                    }
                    b.as_mut_ptr() as *mut c_void
                }
                None => std::ptr::null_mut(),
            };
            let rc = unsafe { msgctl(id, cmd, ptr) };
            if rc < 0 {
                Err(crate::platform::os_last_errno())
            } else {
                Ok(rc)
            }
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_msgctl(_id: i32, _cmd: i32, _buf: Option<&mut [u8]>) -> Result<i32, i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_msgsnd(id: i32, msg: &[u8], flags: i32) -> Result<(), i32> {
        let long_sz = std::mem::size_of::<isize>();
        if msg.len() < long_sz {
            return Err(libc::EINVAL);
        }
        let msgsz = msg.len() - long_sz;
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::msgsnd(id, msg.as_ptr() as *const c_void, msgsz, flags) };
        #[cfg(not(target_os = "linux"))]
        let rc = unsafe { msgsnd(id, msg.as_ptr() as *const c_void, msgsz, flags) };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            Ok(())
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_msgsnd(_id: i32, _msg: &[u8], _flags: i32) -> Result<(), i32> {
        Err(libc::ENOSYS)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    pub fn os_msgrcv(id: i32, size: usize, mtype: isize, flags: i32) -> Result<Vec<u8>, i32> {
        if size > 16 * 1024 * 1024 {
            return Err(libc::EINVAL);
        }
        let long_sz = std::mem::size_of::<isize>();
        let Some(total) = long_sz.checked_add(size) else {
            return Err(libc::EINVAL);
        };
        let mut buf = vec![0u8; total];
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::msgrcv(
                id,
                buf.as_mut_ptr() as *mut c_void,
                size,
                mtype as libc::c_long,
                flags,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let rc = unsafe {
            msgrcv(
                id,
                buf.as_mut_ptr() as *mut c_void,
                size,
                mtype as libc::c_long,
                flags,
            )
        };
        if rc < 0 {
            Err(crate::platform::os_last_errno())
        } else {
            buf.truncate(long_sz + rc as usize);
            Ok(buf)
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    pub fn os_msgrcv(_id: i32, _size: usize, _mtype: isize, _flags: i32) -> Result<Vec<u8>, i32> {
        Err(libc::ENOSYS)
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
mod unix_sys {
    const ENOSYS: i32 = 38;
    pub fn os_times() -> (f64, f64, f64, f64) { (0.0, 0.0, 0.0, 0.0) }
    pub fn os_getlogin() -> Option<String> { None }
    pub fn os_getpgrp(_pid: i32) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_setpgrp(_pid: i32, _pgrp: i32) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_getpriority(_which: i32, _who: u32) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_setpriority(_which: i32, _who: u32, _prio: i32) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_chroot(_path: &str) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_ioctl(_fd: i32, _req: usize, _buf: &mut [u8]) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_ioctl_int(_fd: i32, _req: usize, _arg: usize) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_chown(_uid: i32, _gid: i32, _path: &str) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_fcntl_int(_fd: i32, _cmd: i32, _arg: usize) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_fcntl_buf(_fd: i32, _cmd: i32, _buf: &mut [u8]) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_link(_old: &str, _new: &str) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_symlink(_old: &str, _new: &str) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_readlink(_path: &str) -> Result<String, i32> { Err(ENOSYS) }
    pub fn os_truncate_path(_path: &str, _len: u64) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_ftruncate_fd(_fd: i32, _len: i64) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_umask(_mask: Option<u32>) -> u32 { 0o022 }
    pub fn os_utime(_atime: Option<f64>, _mtime: Option<f64>, _path: &str) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_syscall(_num: isize, _args: &[usize]) -> Result<isize, i32> { Err(ENOSYS) }
    pub fn os_abort() -> ! { std::process::abort() }
    pub fn os_shmget(_key: i32, _size: usize, _flags: i32) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_shmctl(_id: i32, _cmd: i32, _buf: Option<&mut [u8]>) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_shmread(_id: i32, _pos: usize, _size: usize) -> Result<Vec<u8>, i32> { Err(ENOSYS) }
    pub fn os_shmwrite(_id: i32, _data: &[u8], _pos: usize, _size: usize) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_semget(_key: i32, _nsems: i32, _flags: i32) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_semid_ds_size() -> usize { 0 }
    pub fn os_semid_ds_nsems(_buf: &[u8]) -> Option<usize> { None }
    pub fn os_semctl(_id: i32, _semnum: i32, _cmd: i32, _val: i32, _buf: Option<&mut [u8]>) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_semop(_id: i32, _ops_bytes: &mut [u8]) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_msgget(_key: i32, _flags: i32) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_msgctl(_id: i32, _cmd: i32, _buf: Option<&mut [u8]>) -> Result<i32, i32> { Err(ENOSYS) }
    pub fn os_msgsnd(_id: i32, _msg: &[u8], _flags: i32) -> Result<(), i32> { Err(ENOSYS) }
    pub fn os_msgrcv(_id: i32, _size: usize, _mtype: isize, _flags: i32) -> Result<Vec<u8>, i32> { Err(ENOSYS) }
}

pub use unix_sys::{
    os_abort, os_chown, os_chroot, os_fcntl_buf, os_fcntl_int, os_ftruncate_fd, os_getlogin,
    os_getpgrp, os_getpriority, os_ioctl, os_ioctl_int, os_link, os_msgctl, os_msgget, os_msgrcv,
    os_msgsnd, os_readlink, os_semctl, os_semget, os_semid_ds_nsems, os_semid_ds_size, os_semop, os_setpgrp, os_setpriority, os_shmctl,
    os_shmget, os_shmread, os_shmwrite, os_symlink, os_syscall, os_times, os_truncate_path,
    os_umask, os_utime,
};

// ============================================================================
// 4. Classic Perl `formline` / `format` Picture Formatter
// ============================================================================

/// Formats a single Perl `formline` picture line with `values` (mutating `values` in-place
/// for `^<<<` / `^>>>` / `^|||` chop-and-fill fields), returning the formatted text to append
/// to `$^A`.
#[cold]
#[inline(never)]
pub fn format_picture(picture: &str, values: &mut [String]) -> String {
    let mut out = String::new();
    let mut val_idx = 0usize;

    for raw_line in picture.split_inclusive('\n') {
        let has_nl = raw_line.ends_with('\n');
        let line_body = if has_nl { &raw_line[..raw_line.len() - 1] } else { raw_line };
        let raw_chars: Vec<char> = line_body.chars().collect();
        let mut clean_chars = Vec::with_capacity(raw_chars.len());
        let mut repeat_until_empty = false;
        let mut suppress_if_blank = false;
        {
            let mut k = 0usize;
            while k < raw_chars.len() {
                if raw_chars[k] == '~' {
                    suppress_if_blank = true;
                    if k + 1 < raw_chars.len() && raw_chars[k + 1] == '~' {
                        repeat_until_empty = true;
                        clean_chars.push(' ');
                        clean_chars.push(' ');
                        k += 2;
                    } else {
                        clean_chars.push(' ');
                        k += 1;
                    }
                } else {
                    clean_chars.push(raw_chars[k]);
                    k += 1;
                }
            }
        }

        let start_val_idx = val_idx;
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > 4096 {
                break;
            }
            val_idx = start_val_idx;
            let mut rendered = String::new();
            let mut any_nonblank_field = false;
            let mut any_fill_field = false;
            let mut min_no_nl_len = 0usize;
            let chars = &clean_chars;
            let mut i = 0usize;
            while i < chars.len() {
                let c = chars[i];
                if c == '@' || c == '^' {
                    let is_fill = c == '^';
                    let next = chars.get(i + 1).copied();
                    if next == Some('*') {
                        if is_fill {
                            any_fill_field = true;
                            if let Some(slot) = values.get_mut(val_idx) {
                                if !slot.is_empty() {
                                    any_nonblank_field = true;
                                    if let Some(nl) = slot.find('\n') {
                                        rendered.push_str(&slot[..nl]);
                                        *slot = slot[nl + 1..].to_owned();
                                    } else {
                                        rendered.push_str(slot);
                                        slot.clear();
                                    }
                                }
                            }
                        } else {
                            let v = values.get(val_idx).cloned().unwrap_or_default();
                            if !v.is_empty() {
                                any_nonblank_field = true;
                            }
                            if let Some(stripped) = v.strip_suffix('\n') {
                                rendered.push_str(stripped);
                            } else {
                                rendered.push_str(&v);
                            }
                        }
                        val_idx += 1;
                        i += 2;
                        min_no_nl_len = rendered.len();
                        continue;
                    }
                    // Numeric field: @#, ^#, @0#, ^0#, @0.#, ^0.#, @.#, ^.#
                    let is_numeric = matches!(next, Some('#'))
                        || (next == Some('0')
                            && (chars.get(i + 2) == Some(&'#')
                                || (chars.get(i + 2) == Some(&'.')
                                    && chars.get(i + 3) == Some(&'#'))))
                        || (next == Some('.') && chars.get(i + 2) == Some(&'#'));
                    if is_numeric {
                        let start = i;
                        i += 1;
                        let zero_pad = if chars.get(i) == Some(&'0') {
                            i += 1;
                            true
                        } else {
                            false
                        };
                        let mut dot_pos = None;
                        while i < chars.len() {
                            let ch = chars[i];
                            if ch == '#' {
                                i += 1;
                            } else if ch == '.' && dot_pos.is_none() {
                                dot_pos = Some(i - start);
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        let width = i - start;
                        let raw_val = values.get(val_idx).cloned().unwrap_or_default();
                        val_idx += 1;
                        if is_fill && raw_val.is_empty() {
                            rendered.push_str(&" ".repeat(width));
                        } else {
                            any_nonblank_field = true;
                            let num = parse_perl_num_prefix(&raw_val);
                            let formatted = format_perl_numeric(num, width, dot_pos, zero_pad);
                            rendered.push_str(&formatted);
                        }
                        min_no_nl_len = rendered.len();
                        continue;
                    }
                    // Text field: @<, @>, @|, ^<, ^>, ^|, or bare @ / ^ (1-char left-justified)
                    let start = i;
                    i += 1;
                    let align = if let Some(ch @ ('<' | '>' | '|')) = next {
                        while i < chars.len() && chars[i] == ch {
                            i += 1;
                        }
                        ch
                    } else {
                        '<'
                    };
                    let base_width = i - start;
                    let has_ellipsis = i + 2 < chars.len()
                        && chars[i] == '.'
                        && chars[i + 1] == '.'
                        && chars[i + 2] == '.';
                    if has_ellipsis {
                        i += 3;
                    }
                    let total_width = if has_ellipsis { base_width + 3 } else { base_width };
                    let (raw_val, overflowed) = if is_fill {
                        any_fill_field = true;
                        if let Some(slot) = values.get_mut(val_idx) {
                            take_fill_chunk_and_advance(slot, total_width)
                        } else {
                            (String::new(), false)
                        }
                    } else {
                        let v = values.get(val_idx).cloned().unwrap_or_default();
                        let (first_line, rest_after_nl) = match v.find('\n') {
                            Some(nl) => (&v[..nl], Some(&v[nl + 1..])),
                            None => (v.as_str(), None),
                        };
                        let line: String = first_line
                            .chars()
                            .map(|ch| if ch.is_ascii_control() { ' ' } else { ch })
                            .collect();
                        let over = line.chars().count() > total_width
                            || rest_after_nl.is_some_and(|rest| !rest.trim().is_empty());
                        (line, over)
                    };
                    if if is_fill { !raw_val.trim().is_empty() } else { !raw_val.is_empty() } {
                        any_nonblank_field = true;
                    }
                    val_idx += 1;
                    let right_pad = if has_ellipsis && overflowed {
                        if align == '<' {
                            let mut s: String = raw_val.chars().take(base_width).collect();
                            s.push_str("...");
                            let len = s.chars().count();
                            let pad = total_width.saturating_sub(len);
                            rendered.push_str(&s);
                            for _ in 0..pad {
                                rendered.push(' ');
                            }
                            0
                        } else {
                            let mut cell: Vec<char> = Vec::with_capacity(total_width);
                            let clipped: Vec<char> = raw_val.chars().take(total_width).collect();
                            let pad = total_width.saturating_sub(clipped.len());
                            let left = if align == '>' { pad } else { pad / 2 };
                            let right = pad - left;
                            cell.extend(std::iter::repeat_n(' ', left));
                            cell.extend(clipped);
                            cell.extend(std::iter::repeat_n(' ', right));
                            let start_dots = cell.len().saturating_sub(3);
                            for ch in &mut cell[start_dots..] {
                                *ch = '.';
                            }
                            for ch in cell {
                                rendered.push(ch);
                            }
                            0
                        }
                    } else {
                        let display_val: String = if is_fill {
                            raw_val
                        } else {
                            raw_val.chars().take(total_width).collect()
                        };
                        let len = display_val.chars().count();
                        let pad = total_width.saturating_sub(len);
                        match align {
                            '<' => {
                                rendered.push_str(&display_val);
                                for _ in 0..pad {
                                    rendered.push(' ');
                                }
                                pad
                            }
                            '>' => {
                                for _ in 0..pad {
                                    rendered.push(' ');
                                }
                                rendered.push_str(&display_val);
                                0
                            }
                            '|' => {
                                let left = pad / 2;
                                let right = pad - left;
                                for _ in 0..left {
                                    rendered.push(' ');
                                }
                                rendered.push_str(&display_val);
                                for _ in 0..right {
                                    rendered.push(' ');
                                }
                                right
                            }
                            _ => {
                                rendered.push_str(&display_val);
                                0
                            }
                        }
                    };
                    min_no_nl_len = rendered.len().saturating_sub(right_pad);
                    continue;
                }
                rendered.push(c);
                if c != ' ' && c != '\t' {
                    min_no_nl_len = rendered.len();
                }
                i += 1;
            }

            if suppress_if_blank && !any_nonblank_field {
                break;
            }
            if has_nl {
                out.push_str(rendered.trim_end_matches([' ', '\t']));
                out.push('\n');
            } else {
                let mut end = rendered.len();
                let rb = rendered.as_bytes();
                while end > min_no_nl_len && matches!(rb[end - 1], b' ' | b'\t') {
                    end -= 1;
                }
                out.push_str(&rendered[..end]);
            }
            if !repeat_until_empty || !any_fill_field {
                break;
            }
        }
    }
    out
}

fn parse_perl_num_prefix(s: &str) -> f64 {
    let mut bytes = s.as_bytes();
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    if bytes.is_empty() {
        return 0.0;
    }
    let mut i = 0usize;
    let neg = if bytes[i] == b'-' {
        i += 1;
        true
    } else if bytes[i] == b'+' {
        i += 1;
        false
    } else {
        false
    };
    let rest = &bytes[i..];
    if rest.len() >= 3 {
        if rest[..3].eq_ignore_ascii_case(b"inf") {
            return if neg { f64::NEG_INFINITY } else { f64::INFINITY };
        }
        if rest[..3].eq_ignore_ascii_case(b"nan") {
            return f64::NAN;
        }
    }
    if rest.len() >= 4
        && (rest[..4].eq_ignore_ascii_case(b"qnan") || rest[..4].eq_ignore_ascii_case(b"snan"))
    {
        return f64::NAN;
    }
    if let Some(tail) = rest.strip_prefix(b"1.#").or_else(|| rest.strip_prefix(b"1#")) {
        if tail.len() >= 3 {
            if tail[..3].eq_ignore_ascii_case(b"inf") {
                return if neg { f64::NEG_INFINITY } else { f64::INFINITY };
            }
            if tail[..3].eq_ignore_ascii_case(b"ind") || tail[..3].eq_ignore_ascii_case(b"nan") {
                return f64::NAN;
            }
        }
        if tail.len() >= 4
            && (tail[..4].eq_ignore_ascii_case(b"qnan") || tail[..4].eq_ignore_ascii_case(b"snan"))
        {
            return f64::NAN;
        }
    }
    let start = i;
    let mut has_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if !has_digit {
        return 0.0;
    }
    let mut end = i;
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let mut j = i + 1;
        if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
            j += 1;
        }
        let exp_start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > exp_start {
            end = j;
        }
    }
    let num_str = unsafe { std::str::from_utf8_unchecked(&bytes[start..end]) };
    let val = num_str.parse::<f64>().unwrap_or(0.0);
    if neg { -val } else { val }
}

fn format_perl_numeric(num: f64, width: usize, dot_pos: Option<usize>, zero_pad: bool) -> String {
    if num.is_nan() {
        if width <= 3 {
            return "nan"[..width].to_owned();
        }
        let mut out = String::with_capacity(width);
        for _ in 0..(width - 3) {
            out.push(' ');
        }
        out.push_str("nan");
        return out;
    }
    if !num.is_finite() || num.abs() >= 1e30 {
        return "#".repeat(width);
    }
    let formatted = match dot_pos {
        Some(dp) => {
            let prec = width.saturating_sub(dp + 1);
            if prec == 0 {
                let int_w = width.saturating_sub(1);
                if zero_pad {
                    format!("{:0w$.0}.", num, w = int_w)
                } else {
                    format!("{:>w$.0}.", num, w = int_w)
                }
            } else if zero_pad {
                format!("{:0w$.p$}", num, w = width, p = prec)
            } else {
                format!("{:>w$.p$}", num, w = width, p = prec)
            }
        }
        None => {
            if zero_pad {
                format!("{:0w$.0}", num, w = width)
            } else {
                format!("{:>w$.0}", num, w = width)
            }
        }
    };
    if formatted.len() == width + 1
        && dot_pos == Some(1)
        && width >= 4
        && formatted.starts_with("-0.")
    {
        return formatted[..width].to_owned();
    }
    if formatted.len() > width {
        "#".repeat(width)
    } else {
        formatted
    }
}

fn take_fill_chunk_and_advance(slot: &mut String, width: usize) -> (String, bool) {
    if slot.is_empty() || width == 0 {
        *slot = String::new();
        return (String::new(), false);
    }
    let s = slot.as_str();
    // `\r` forces a line break in Perl 5 `^<<<` fill mode (while `\n` and other ASCII control chars fold to `' '`).
    if let Some(cr) = s.find('\r') {
        let before_cr = &s[..cr];
        if before_cr.chars().count() <= width {
            let chunk: String = before_cr
                .chars()
                .map(|c| if c.is_ascii_control() { ' ' } else { c })
                .collect::<String>()
                .trim_end_matches(' ')
                .to_owned();
            let mut rest = &s[cr + 1..];
            if let Some(after_lf) = rest.strip_prefix('\n') {
                rest = after_lf;
            }
            let new_slot = rest.trim_start_matches([' ', '\t', '\n']).to_owned();
            let has_more = !new_slot.trim().is_empty();
            *slot = new_slot;
            return (chunk, has_more);
        }
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= width {
        let chunk: String = chars
            .iter()
            .map(|&c| if c.is_ascii_control() { ' ' } else { c })
            .collect::<String>()
            .trim_end_matches(' ')
            .to_owned();
        *slot = String::new();
        return (chunk, false);
    }
    // Search backward from width for whitespace or '-' break.
    // Perl 5 allows a break character '-' at `chars[width]` itself (extending the chunk by 1 char).
    let mut break_idx = None;
    for idx in (0..=width).rev() {
        if idx > 0 && matches!(chars[idx], ' ' | '\t' | '\n' | '\r') {
            break_idx = Some((idx, idx + 1));
            break;
        }
        if chars[idx] == '-' {
            break_idx = Some((idx + 1, idx + 1));
            break;
        }
    }
    let (take_end, rest_start) = break_idx.unwrap_or((width, width));
    let chunk: String = chars[..take_end]
        .iter()
        .map(|&c| if c.is_ascii_control() { ' ' } else { c })
        .collect::<String>()
        .trim_end_matches(' ')
        .to_owned();
    let rest_str: String = chars[rest_start..].iter().collect();
    let new_slot = rest_str.trim_start_matches([' ', '\t', '\n']).to_owned();
    let has_more = !new_slot.trim().is_empty();
    *slot = new_slot;
    (chunk, has_more)
}

// ============================================================================
// 5. Pure-Rust Persistent Binary DBM Store (`dbmopen` / `dbmclose`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct DbmFile {
    pub path: PathBuf,
    pub read_only: bool,
    pub entries: BTreeMap<String, String>,
}

impl DbmFile {
    pub fn open(dbname: &str, mode: Option<u32>) -> Result<Self, i32> {
        HostSysOps.dbm_open(dbname, mode).map_err(|e| e.errno())
    }

    pub fn flush(&self) -> Result<(), i32> {
        HostSysOps.dbm_flush(self).map_err(|e| e.errno())
    }
}
