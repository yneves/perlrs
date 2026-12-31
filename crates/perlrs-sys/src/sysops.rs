//! Capability-based OS abstraction (`SysOps`) for `perlrs`.
//!
//! Three concrete policies are provided:
//! - [`HostSysOps`]: delegates to real host OS operations, net-DB files, and signal/kqueue state.
//! - [`RestrictedSysOps`]: hardened CLI policy allowing normal FS/env/net while denying
//!   privileged/raw OS escape hatches (`syscall`, `ioctl`, SysV IPC, `chroot`, `fork`,
//!   `command_spawn`, `chown`, `setpgrp`, `setpriority`) and returning catchable errors
//!   instead of terminating the process on `abort`/`exit`/`_exit`.
//! - [`DenyAllSysOps`]: pure-compute / WASM sandbox policy denying every OS capability with
//!   catchable `EPERM` errors and never touching host FS, env, net, signals, `PENDING_SIGNALS`,
//!   `KQ_CACHE`, or `NET_DBS`.

use crate::perlfunc_ext::{
    DbmFile, GrEntry, HostEntry, NetEntry, ProtoEntry, PwEntry, ServEntry,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use crate::platform::PortableAtomicU64;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub const EPERM: i32 = libc::EPERM;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
pub const EPERM: i32 = 1;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub const ENOENT: i32 = libc::ENOENT;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
pub const ENOENT: i32 = 2;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub const EIO: i32 = libc::EIO;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
pub const EIO: i32 = 5;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub const EINVAL: i32 = libc::EINVAL;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
pub const EINVAL: i32 = 22;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub const ENOSYS: i32 = libc::ENOSYS;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
pub const ENOSYS: i32 = 38;

/// Error returned by [`SysOps`] capability methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysError {
    pub errno: i32,
    pub message: String,
}

impl SysError {
    #[inline]
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }

    #[inline]
    pub fn from_errno(errno: i32) -> Self {
        Self {
            errno,
            message: crate::platform::os_strerror(errno),
        }
    }

    #[inline]
    pub fn eperm(op: &str) -> Self {
        Self {
            errno: EPERM,
            message: format!("Operation not permitted: {op}"),
        }
    }

    #[inline]
    pub fn enosys(op: &str) -> Self {
        Self {
            errno: ENOSYS,
            message: format!("Function not implemented: {op}"),
        }
    }

    #[inline]
    pub fn einval(msg: &str) -> Self {
        Self {
            errno: EINVAL,
            message: msg.to_owned(),
        }
    }

    #[inline]
    pub fn errno(&self) -> i32 {
        self.errno
    }

    #[inline]
    pub fn to_io_error(&self) -> std::io::Error {
        std::io::Error::from_raw_os_error(self.errno)
    }
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SysError {}

impl From<i32> for SysError {
    #[inline]
    fn from(errno: i32) -> Self {
        Self::from_errno(errno)
    }
}

impl From<std::io::Error> for SysError {
    #[inline]
    fn from(err: std::io::Error) -> Self {
        let errno = err.raw_os_error().unwrap_or(EIO);
        Self {
            errno,
            message: err.to_string(),
        }
    }
}

impl From<SysError> for std::io::Error {
    #[inline]
    fn from(err: SysError) -> Self {
        std::io::Error::from_raw_os_error(err.errno)
    }
}

pub type SysResult<T> = Result<T, SysError>;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub type UnixStreamHandle = std::os::unix::net::UnixStream;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[derive(Debug)]
pub struct UnixStreamHandle;

#[cfg(all(unix, not(target_arch = "wasm32")))]
pub type UnixListenerHandle = std::os::unix::net::UnixListener;
#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[derive(Debug)]
pub struct UnixListenerHandle;

#[derive(Clone, Copy, Debug, Default)]
pub struct FileOpenOptions {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub truncate: bool,
    pub create: bool,
    pub create_new: bool,
    pub mode: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StdioMode {
    #[default]
    Inherit,
    Piped,
    Null,
}

#[derive(Clone, Debug, Default)]
pub struct CommandSpawnRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env_overrides: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
}

pub enum IoctlArg<'a> {
    Int(usize),
    Buf(&'a mut [u8]),
}

pub enum ShmOp<'a> {
    Get { key: i32, size: usize, flags: i32 },
    Ctl { id: i32, cmd: i32, buf: Option<&'a mut [u8]> },
    Read { id: i32, pos: usize, size: usize },
    Write { id: i32, data: &'a [u8], pos: usize, size: usize },
}

pub enum SemOp<'a> {
    Get { key: i32, nsems: i32, flags: i32 },
    Ctl { id: i32, semnum: i32, cmd: i32, val: i32, buf: Option<&'a mut [u8]> },
    Op { id: i32, ops_bytes: &'a mut [u8] },
}

/// Returns `size_of::<libc::semid_ds>()` on supported Unix platforms (or `0` elsewhere).
#[inline]
pub fn semid_ds_size() -> usize {
    crate::perlfunc_ext::os_semid_ds_size()
}

/// Safely extracts `sem_nsems` from a `libc::semid_ds` byte slice without hardcoded offsets.
#[inline]
pub fn semid_ds_nsems(buf: &[u8]) -> Option<usize> {
    crate::perlfunc_ext::os_semid_ds_nsems(buf)
}

pub enum MsgOp<'a> {
    Get { key: i32, flags: i32 },
    Ctl { id: i32, cmd: i32, buf: Option<&'a mut [u8]> },
    Snd { id: i32, msg: &'a [u8], flags: i32 },
    Rcv { id: i32, size: usize, mtype: isize, flags: i32 },
}

#[derive(Clone, Debug)]
pub enum IpcOutput {
    Int(i32),
    Unit,
    Bytes(Vec<u8>),
}

#[derive(Clone, Copy, Debug)]
pub enum PwQuery<'a> {
    ByName(&'a str),
    ByUid(u32),
    NextEnt,
    SetEnt,
    EndEnt,
}

#[derive(Clone, Copy, Debug)]
pub enum GrQuery<'a> {
    ByName(&'a str),
    ByGid(u32),
    NextEnt,
    SetEnt,
    EndEnt,
}

#[derive(Clone, Copy, Debug)]
pub enum HostQuery<'a> {
    ByName(&'a str),
    ByAddr(&'a [u8]),
    NextEnt,
    SetEnt,
    EndEnt,
}

#[derive(Clone, Copy, Debug)]
pub enum NetQuery<'a> {
    ByName(&'a str),
    ByAddr(u32),
    NextEnt,
    SetEnt,
    EndEnt,
}

#[derive(Clone, Copy, Debug)]
pub enum ProtoQuery<'a> {
    ByName(&'a str),
    ByNumber(i32),
    NextEnt,
    SetEnt,
    EndEnt,
}

#[derive(Clone, Copy, Debug)]
pub enum ServQuery<'a> {
    ByName(&'a str, &'a str),
    ByPort(i32, &'a str),
    NextEnt,
    SetEnt,
    EndEnt,
}

/// Object-safe OS capability boundary for `perlrs` runtimes.
pub trait SysOps: Send + Sync {
    // --- Networking & DNS ---
    fn tcp_connect(&self, addr: &str) -> SysResult<TcpStream>;
    fn tcp_bind(&self, addr: &str) -> SysResult<TcpListener>;
    fn unix_connect(&self, path: &Path) -> SysResult<UnixStreamHandle>;
    fn unix_bind(&self, path: &Path) -> SysResult<UnixListenerHandle>;
    fn dns_resolve(&self, host: &str, port: u16) -> SysResult<Vec<SocketAddr>>;

    // --- Process lifecycle, threads & timing ---
    fn abort(&self) -> SysResult<()>;
    fn exit(&self, code: i32) -> SysResult<()>;
    fn _exit(&self, code: i32) -> SysResult<()>;
    fn spawn_thread(
        &self,
        name: &str,
        f: Box<dyn FnOnce() + Send + 'static>,
    ) -> SysResult<JoinHandle<()>>;
    fn sleep(&self, secs: f64) -> SysResult<f64>;
    fn fork(&self) -> SysResult<i32>;
    fn waitpid(&self, pid: i32, flags: i32) -> SysResult<(i32, i32)>;
    fn kill(&self, pid: i32, sig: i32) -> SysResult<()>;
    fn alarm(&self, secs: u32) -> SysResult<u32>;
    fn umask(&self, mask: Option<u32>) -> SysResult<u32>;
    fn command_spawn(&self, req: CommandSpawnRequest) -> SysResult<Child>;
    fn command_spawn_bytes(&self, req: CommandSpawnRequest, _raw_args: &[Vec<u8>]) -> SysResult<Child> {
        self.command_spawn(req)
    }
    fn setpgrp(&self, pid: i32, pgrp: i32) -> SysResult<()>;
    fn setpriority(&self, which: i32, who: u32, prio: i32) -> SysResult<()>;
    fn getlogin(&self) -> SysResult<Option<String>>;

    // --- Signals ---
    fn install_sig_handler(&self, sig: i32, ignore: bool, default: bool) -> SysResult<()>;
    fn take_pending_signals(&self) -> SysResult<u64>;
    fn has_pending_signals(&self) -> bool;

    // --- Environment ---
    fn env_vars(&self) -> SysResult<Vec<(String, String)>>;
    fn env_var(&self, key: &str) -> SysResult<Option<String>>;
    fn set_env_var(&self, key: &str, val: Option<&str>) -> SysResult<()>;

    // --- Filesystem & paths ---
    fn read_file(&self, path: &Path) -> SysResult<Vec<u8>>;
    fn write_file(&self, path: &Path, data: &[u8]) -> SysResult<()>;
    fn open_file(&self, path: &Path, opts: FileOpenOptions) -> SysResult<fs::File>;
    fn is_file(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn exists(&self, path: &Path) -> bool;
    fn remove_file(&self, path: &Path) -> SysResult<()>;
    fn rename(&self, from: &Path, to: &Path) -> SysResult<()>;
    fn create_dir(&self, path: &Path) -> SysResult<()>;
    fn create_dir_all(&self, path: &Path) -> SysResult<()>;
    fn remove_dir(&self, path: &Path) -> SysResult<()>;
    fn remove_dir_all(&self, path: &Path) -> SysResult<()>;
    fn read_dir(&self, path: &Path) -> SysResult<Vec<PathBuf>>;
    fn canonicalize(&self, path: &Path) -> SysResult<PathBuf>;
    fn metadata(&self, path: &Path) -> SysResult<fs::Metadata>;
    fn symlink_metadata(&self, path: &Path) -> SysResult<fs::Metadata>;
    fn current_dir(&self) -> SysResult<PathBuf>;
    fn set_current_dir(&self, path: &Path) -> SysResult<()>;
    fn current_exe(&self) -> SysResult<PathBuf>;
    fn temp_dir(&self) -> SysResult<PathBuf>;
    fn create_temp_dir(&self, prefix: &str) -> SysResult<PathBuf>;
    fn create_temp_file(&self, prefix: &str) -> SysResult<(PathBuf, fs::File)>;
    fn set_permissions(&self, path: &Path, mode: u32) -> SysResult<()>;
    fn chroot(&self, path: &Path) -> SysResult<()>;
    fn link(&self, old: &Path, new: &Path) -> SysResult<()>;
    fn symlink(&self, old: &Path, new: &Path) -> SysResult<()>;
    fn read_link(&self, path: &Path) -> SysResult<PathBuf>;
    fn chown(&self, uid: i32, gid: i32, path: &Path) -> SysResult<()>;
    fn truncate_path(&self, path: &Path, len: u64) -> SysResult<()>;
    fn utime(&self, atime: Option<f64>, mtime: Option<f64>, path: &Path) -> SysResult<()>;

    // --- Low-level file descriptors ---
    fn open_fd(&self, path: &Path, flags: i32, mode: u32) -> SysResult<i32>;
    fn close_fd(&self, fd: i32) -> SysResult<()>;
    fn read_fd(&self, fd: i32, buf: &mut [u8]) -> SysResult<usize>;
    fn write_fd(&self, fd: i32, buf: &[u8]) -> SysResult<usize>;
    fn lseek_fd(&self, fd: i32, offset: i64, whence: i32) -> SysResult<u64>;
    fn dup(&self, oldfd: i32) -> SysResult<i32>;
    fn dup2(&self, oldfd: i32, newfd: i32) -> SysResult<()>;
    fn set_nonblock(&self, fd: i32, nonblock: bool) -> SysResult<()>;
    fn set_cloexec(&self, fd: i32, cloexec: bool) -> SysResult<()>;
    fn pipe(&self) -> SysResult<(i32, i32)>;
    fn flock(&self, fd: i32, op: i32) -> SysResult<()>;
    fn select_fds(
        &self,
        nfds: i32,
        r: Option<&mut [u8]>,
        w: Option<&mut [u8]>,
        e: Option<&mut [u8]>,
        timeout_us: Option<u64>,
    ) -> SysResult<i32>;
    fn socketpair(&self, domain: i32, ty: i32, proto: i32) -> SysResult<(i32, i32)>;
    fn setsockopt_int(&self, fd: i32, level: i32, optname: i32, val: i32) -> SysResult<()>;
    fn getsockopt_int(&self, fd: i32, level: i32, optname: i32) -> SysResult<i32>;
    fn shutdown_fd(&self, fd: i32, how: i32) -> SysResult<()>;
    fn send_fd(&self, fd: i32, buf: &[u8], flags: i32) -> SysResult<usize>;
    fn recv_fd(&self, fd: i32, buf: &mut [u8], flags: i32) -> SysResult<usize>;
    fn fcntl_int(&self, fd: i32, cmd: i32, arg: usize) -> SysResult<i32>;
    fn fcntl_buf(&self, fd: i32, cmd: i32, buf: &mut [u8]) -> SysResult<i32>;
    fn ftruncate_fd(&self, fd: i32, len: i64) -> SysResult<()>;
    fn getpgrp(&self, pid: i32) -> SysResult<i32>;
    fn getpriority(&self, which: i32, who: u32) -> SysResult<i32>;
    fn getuid(&self) -> SysResult<u32>;
    fn geteuid(&self) -> SysResult<u32>;
    fn times(&self) -> SysResult<(f64, f64, f64, f64)>;

    // --- Raw OS / SysV IPC ---
    fn ioctl(&self, fd: i32, req: usize, arg: IoctlArg<'_>) -> SysResult<i32>;
    fn syscall(&self, num: isize, args: &[usize]) -> SysResult<isize>;
    fn shm_op(&self, op: ShmOp<'_>) -> SysResult<IpcOutput>;
    fn sem_op(&self, op: SemOp<'_>) -> SysResult<IpcOutput>;
    fn msg_op(&self, op: MsgOp<'_>) -> SysResult<IpcOutput>;

    // --- DBM & system/network databases ---
    fn dbm_open(&self, dbname: &str, mode: Option<u32>) -> SysResult<DbmFile>;
    fn dbm_flush(&self, db: &DbmFile) -> SysResult<()>;
    fn getpw(&self, query: PwQuery<'_>) -> SysResult<Option<PwEntry>>;
    fn getgr(&self, query: GrQuery<'_>) -> SysResult<Option<GrEntry>>;
    fn gethost(&self, query: HostQuery<'_>) -> SysResult<Option<HostEntry>>;
    fn getnet(&self, query: NetQuery<'_>) -> SysResult<Option<NetEntry>>;
    fn getproto(&self, query: ProtoQuery<'_>) -> SysResult<Option<ProtoEntry>>;
    fn getserv(&self, query: ServQuery<'_>) -> SysResult<Option<ServEntry>>;
}

// Compile-time check that `SysOps` remains object-safe.
const _: fn(&dyn SysOps) = |_| {};

// ============================================================================
// Host-only net-DB cursors & DBM codec helpers (confined to `HostSysOps`)
// ============================================================================

const DBM_MAGIC: &[u8; 4] = b"PDBM";

struct NetDbCursors {
    hosts: Option<(Vec<HostEntry>, usize)>,
    nets: Option<(Vec<NetEntry>, usize)>,
    protos: Option<(Vec<ProtoEntry>, usize)>,
    servs: Option<(Vec<ServEntry>, usize)>,
}

thread_local! {
    static NET_DBS: RefCell<NetDbCursors> = const {
        RefCell::new(NetDbCursors {
            hosts: None,
            nets: None,
            protos: None,
            servs: None,
        })
    };
}

static TEMP_COUNTER: PortableAtomicU64 = PortableAtomicU64::new(1);

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse::<u8>().ok()?;
    }
    Some(out)
}

fn parse_net_addr(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for p in parts {
        let v = p.parse::<u32>().ok()?;
        if v > 255 {
            return None;
        }
        acc = (acc << 8) | v;
    }
    Some(acc)
}

fn load_hosts() -> Vec<HostEntry> {
    let mut out = Vec::new();
    let Ok(txt) = fs::read_to_string("/etc/hosts") else {
        return out;
    };
    for line in txt.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_s) = parts.next() else { continue };
        let Some(ip) = parse_ipv4(ip_s) else { continue };
        let Some(name) = parts.next() else { continue };
        let aliases: Vec<&str> = parts.collect();
        out.push(HostEntry {
            name: name.to_owned(),
            aliases: aliases.join(" "),
            addrtype: 2, // AF_INET
            length: 4,
            addrs: vec![ip],
        });
    }
    out
}

fn load_nets() -> Vec<NetEntry> {
    let mut out = Vec::new();
    let Ok(txt) = fs::read_to_string("/etc/networks") else {
        return out;
    };
    for line in txt.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(addr_s) = parts.next() else { continue };
        let Some(net) = parse_net_addr(addr_s) else { continue };
        let aliases: Vec<&str> = parts.collect();
        out.push(NetEntry {
            name: name.to_owned(),
            aliases: aliases.join(" "),
            addrtype: 2,
            net,
        });
    }
    out
}

fn load_protos() -> Vec<ProtoEntry> {
    let mut out = Vec::new();
    let Ok(txt) = fs::read_to_string("/etc/protocols") else {
        return vec![
            ProtoEntry { name: "ip".into(), aliases: "IP".into(), proto: 0 },
            ProtoEntry { name: "icmp".into(), aliases: "ICMP".into(), proto: 1 },
            ProtoEntry { name: "tcp".into(), aliases: "TCP".into(), proto: 6 },
            ProtoEntry { name: "udp".into(), aliases: "UDP".into(), proto: 17 },
        ];
    };
    for line in txt.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(num_s) = parts.next() else { continue };
        let Ok(proto) = num_s.parse::<i32>() else { continue };
        let aliases: Vec<&str> = parts.collect();
        out.push(ProtoEntry {
            name: name.to_owned(),
            aliases: aliases.join(" "),
            proto,
        });
    }
    out
}

fn load_servs() -> Vec<ServEntry> {
    let mut out = Vec::new();
    let Ok(txt) = fs::read_to_string("/etc/services") else {
        return vec![
            ServEntry { name: "http".into(), aliases: "www www-http".into(), port: 80, proto: "tcp".into() },
            ServEntry { name: "https".into(), aliases: String::new(), port: 443, proto: "tcp".into() },
            ServEntry { name: "ssh".into(), aliases: String::new(), port: 22, proto: "tcp".into() },
            ServEntry { name: "domain".into(), aliases: String::new(), port: 53, proto: "udp".into() },
        ];
    };
    for line in txt.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(pp) = parts.next() else { continue };
        let Some((port_s, proto)) = pp.split_once('/') else { continue };
        let Ok(port) = port_s.parse::<i32>() else { continue };
        let aliases: Vec<&str> = parts.collect();
        out.push(ServEntry {
            name: name.to_owned(),
            aliases: aliases.join(" "),
            port,
            proto: proto.to_owned(),
        });
    }
    out
}

fn decode_dbm_entries(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    if bytes.len() >= 8 && &bytes[0..4] == DBM_MAGIC {
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let mut pos = 8usize;
        for _ in 0..count {
            if pos.checked_add(8).is_none_or(|p| p > bytes.len()) {
                break;
            }
            let klen =
                u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            let vlen = u32::from_le_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]) as usize;
            pos += 8;
            if pos
                .checked_add(klen)
                .and_then(|p| p.checked_add(vlen))
                .is_none_or(|end| end > bytes.len())
            {
                break;
            }
            let k = String::from_utf8_lossy(&bytes[pos..pos + klen]).into_owned();
            pos += klen;
            let v = String::from_utf8_lossy(&bytes[pos..pos + vlen]).into_owned();
            pos += vlen;
            entries.insert(k, v);
        }
    }
    entries
}

fn encode_dbm_entries(entries: &BTreeMap<String, String>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(DBM_MAGIC);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (k, v) in entries {
        buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(v.as_bytes());
    }
    buf
}

fn stdio_from_mode(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Inherit => Stdio::inherit(),
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
    }
}

fn validate_path_no_nul(path: &Path) -> SysResult<&str> {
    let s = path
        .to_str()
        .ok_or_else(|| SysError::einval("invalid UTF-8 path"))?;
    if s.as_bytes().contains(&0) {
        return Err(SysError::einval("path contains NUL byte"));
    }
    Ok(s)
}

fn sanitize_temp_prefix(prefix: &str) -> String {
    let cleaned: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "perlrs".to_owned()
    } else {
        cleaned
    }
}

/// Generate a 128-bit unpredictable hex token backed by OS CSPRNG via `RandomState::new()`.
fn random_temp_hex_128() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let a = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(a ^ seq.rotate_left(17));
    let b = h2.finish();
    format!("{a:016x}{b:016x}")
}

// ============================================================================
// 1. HostSysOps — Full Host OS Implementation
// ============================================================================

/// Full host operating system implementation of [`SysOps`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSysOps;

impl SysOps for HostSysOps {
    fn tcp_connect(&self, addr: &str) -> SysResult<TcpStream> {
        TcpStream::connect(addr).map_err(SysError::from)
    }

    fn tcp_bind(&self, addr: &str) -> SysResult<TcpListener> {
        TcpListener::bind(addr).map_err(SysError::from)
    }

    fn unix_connect(&self, path: &Path) -> SysResult<UnixStreamHandle> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            std::os::unix::net::UnixStream::connect(path).map_err(SysError::from)
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            let _ = path;
            Err(SysError::enosys("unix_connect"))
        }
    }

    fn unix_bind(&self, path: &Path) -> SysResult<UnixListenerHandle> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            std::os::unix::net::UnixListener::bind(path).map_err(SysError::from)
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            let _ = path;
            Err(SysError::enosys("unix_bind"))
        }
    }

    fn dns_resolve(&self, host: &str, port: u16) -> SysResult<Vec<SocketAddr>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::net::ToSocketAddrs;
            if host.as_bytes().contains(&0) {
                return Err(SysError::einval("host contains NUL byte"));
            }
            let iter = (host, port).to_socket_addrs().map_err(SysError::from)?;
            Ok(iter.collect())
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (host, port);
            Err(SysError::enosys("dns_resolve"))
        }
    }

    fn abort(&self) -> SysResult<()> {
        crate::perlfunc_ext::os_abort()
    }

    fn exit(&self, code: i32) -> SysResult<()> {
        std::process::exit(code)
    }

    fn _exit(&self, code: i32) -> SysResult<()> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        unsafe {
            libc::_exit(code)
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            std::process::exit(code)
        }
    }

    fn spawn_thread(
        &self,
        name: &str,
        f: Box<dyn FnOnce() + Send + 'static>,
    ) -> SysResult<JoinHandle<()>> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(f)
            .map_err(SysError::from)
    }

    fn sleep(&self, secs: f64) -> SysResult<f64> {
        Ok(crate::platform::os_sleep_interruptible(secs))
    }

    fn fork(&self) -> SysResult<i32> {
        crate::platform::os_fork().map_err(SysError::from_errno)
    }

    fn waitpid(&self, pid: i32, flags: i32) -> SysResult<(i32, i32)> {
        crate::platform::os_waitpid(pid, flags).map_err(SysError::from_errno)
    }

    fn kill(&self, pid: i32, sig: i32) -> SysResult<()> {
        crate::platform::os_kill(pid, sig).map_err(SysError::from_errno)
    }

    fn alarm(&self, secs: u32) -> SysResult<u32> {
        Ok(crate::platform::os_alarm(secs))
    }

    fn umask(&self, mask: Option<u32>) -> SysResult<u32> {
        Ok(crate::perlfunc_ext::os_umask(mask))
    }

    fn command_spawn(&self, req: CommandSpawnRequest) -> SysResult<Child> {
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args)
            .stdin(stdio_from_mode(req.stdin))
            .stdout(stdio_from_mode(req.stdout))
            .stderr(stdio_from_mode(req.stderr));
        if let Some(cwd) = &req.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &req.env_overrides {
            #[cfg(unix)]
            {
                use std::ffi::OsStr;
                use std::os::unix::ffi::OsStrExt;
                let ok = OsStr::from_bytes(k);
                match v {
                    Some(val) => {
                        cmd.env(ok, OsStr::from_bytes(val));
                    }
                    None => {
                        cmd.env_remove(ok);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let ks = String::from_utf8_lossy(k);
                match v {
                    Some(val) => {
                        cmd.env(ks.as_ref(), String::from_utf8_lossy(val).as_ref());
                    }
                    None => {
                        cmd.env_remove(ks.as_ref());
                    }
                }
            }
        }
        cmd.spawn().map_err(SysError::from)
    }

    fn command_spawn_bytes(&self, req: CommandSpawnRequest, raw_args: &[Vec<u8>]) -> SysResult<Child> {
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let mut cmd = Command::new(&req.program);
            for a in raw_args {
                cmd.arg(OsStr::from_bytes(a));
            }
            cmd.stdin(stdio_from_mode(req.stdin))
                .stdout(stdio_from_mode(req.stdout))
                .stderr(stdio_from_mode(req.stderr));
            if let Some(cwd) = &req.cwd {
                cmd.current_dir(cwd);
            }
            for (k, v) in &req.env_overrides {
                let ok = OsStr::from_bytes(k);
                match v {
                    Some(val) => {
                        cmd.env(ok, OsStr::from_bytes(val));
                    }
                    None => {
                        cmd.env_remove(ok);
                    }
                }
            }
            cmd.spawn().map_err(SysError::from)
        }
        #[cfg(not(unix))]
        {
            let _ = raw_args;
            self.command_spawn(req)
        }
    }

    fn setpgrp(&self, pid: i32, pgrp: i32) -> SysResult<()> {
        crate::perlfunc_ext::os_setpgrp(pid, pgrp).map_err(SysError::from_errno)
    }

    fn setpriority(&self, which: i32, who: u32, prio: i32) -> SysResult<()> {
        crate::perlfunc_ext::os_setpriority(which, who, prio).map_err(SysError::from_errno)
    }

    fn getlogin(&self) -> SysResult<Option<String>> {
        Ok(crate::perlfunc_ext::os_getlogin())
    }

    fn install_sig_handler(&self, sig: i32, ignore: bool, default: bool) -> SysResult<()> {
        crate::platform::os_install_sig_handler(sig, ignore, default).map_err(SysError::from_errno)
    }

    fn take_pending_signals(&self) -> SysResult<u64> {
        Ok(crate::platform::take_pending_signals())
    }

    fn has_pending_signals(&self) -> bool {
        crate::platform::has_pending_signals()
    }

    fn env_vars(&self) -> SysResult<Vec<(String, String)>> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Ok(std::env::vars_os()
                .map(|(k, v)| {
                    let ks: String = k.as_bytes().iter().map(|&b| b as char).collect();
                    let vs: String = v.as_bytes().iter().map(|&b| b as char).collect();
                    (ks, vs)
                })
                .collect())
        }
        #[cfg(not(unix))]
        {
            Ok(std::env::vars().collect())
        }
    }

    fn env_var(&self, key: &str) -> SysResult<Option<String>> {
        if key.is_empty() || key.as_bytes().contains(&0) || key.contains('=') {
            return Ok(None);
        }
        Ok(std::env::var(key).ok())
    }

    fn set_env_var(&self, key: &str, val: Option<&str>) -> SysResult<()> {
        if key.is_empty() || key.as_bytes().contains(&0) || key.contains('=') {
            return Err(SysError::einval("invalid environment variable key"));
        }
        if let Some(v) = val {
            if v.as_bytes().contains(&0) {
                return Err(SysError::einval("environment variable value contains NUL"));
            }
        }
        // Never call `std::env::set_var` / `std::env::remove_var`: mutating host `environ`
        // is Undefined Behavior in multi-threaded processes (`threads->create` or Rust
        // embedding). `%ENV` mutations remain per-VM and are forwarded to child processes
        // via `CommandSpawnRequest::env_overrides`.
        Ok(())
    }

    fn read_file(&self, path: &Path) -> SysResult<Vec<u8>> {
        fs::read(path).map_err(SysError::from)
    }

    fn write_file(&self, path: &Path, data: &[u8]) -> SysResult<()> {
        let mut f = fs::File::create(path).map_err(SysError::from)?;
        f.write_all(data).map_err(SysError::from)
    }

    fn open_file(&self, path: &Path, opts: FileOpenOptions) -> SysResult<fs::File> {
        let mut oo = fs::OpenOptions::new();
        oo.read(opts.read)
            .write(opts.write)
            .append(opts.append)
            .truncate(opts.truncate)
            .create(opts.create)
            .create_new(opts.create_new);
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let Some(m) = opts.mode {
            use std::os::unix::fs::OpenOptionsExt;
            oo.mode(m);
        }
        oo.open(path).map_err(SysError::from)
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn remove_file(&self, path: &Path) -> SysResult<()> {
        fs::remove_file(path).map_err(SysError::from)
    }

    fn rename(&self, from: &Path, to: &Path) -> SysResult<()> {
        fs::rename(from, to).map_err(SysError::from)
    }

    fn create_dir(&self, path: &Path) -> SysResult<()> {
        fs::create_dir(path).map_err(SysError::from)
    }

    fn create_dir_all(&self, path: &Path) -> SysResult<()> {
        fs::create_dir_all(path).map_err(SysError::from)
    }

    fn remove_dir(&self, path: &Path) -> SysResult<()> {
        fs::remove_dir(path).map_err(SysError::from)
    }

    fn remove_dir_all(&self, path: &Path) -> SysResult<()> {
        fs::remove_dir_all(path).map_err(SysError::from)
    }

    fn read_dir(&self, path: &Path) -> SysResult<Vec<PathBuf>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(path).map_err(SysError::from)? {
            let entry = entry.map_err(SysError::from)?;
            entries.push(entry.path());
        }
        Ok(entries)
    }

    fn canonicalize(&self, path: &Path) -> SysResult<PathBuf> {
        fs::canonicalize(path).map_err(SysError::from)
    }

    fn metadata(&self, path: &Path) -> SysResult<fs::Metadata> {
        fs::metadata(path).map_err(SysError::from)
    }

    fn symlink_metadata(&self, path: &Path) -> SysResult<fs::Metadata> {
        fs::symlink_metadata(path).map_err(SysError::from)
    }

    fn current_dir(&self) -> SysResult<PathBuf> {
        std::env::current_dir().map_err(SysError::from)
    }

    fn set_current_dir(&self, path: &Path) -> SysResult<()> {
        std::env::set_current_dir(path).map_err(SysError::from)
    }

    fn current_exe(&self) -> SysResult<PathBuf> {
        std::env::current_exe().map_err(SysError::from)
    }

    fn temp_dir(&self) -> SysResult<PathBuf> {
        Ok(std::env::temp_dir())
    }

    fn create_temp_dir(&self, prefix: &str) -> SysResult<PathBuf> {
        let base = std::env::temp_dir();
        let clean = sanitize_temp_prefix(prefix);
        for _ in 0..128 {
            let rand_hex = random_temp_hex_128();
            let candidate = base.join(format!("{clean}_{rand_hex}"));
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            let res = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&candidate)
            };
            #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
            let res = fs::create_dir(&candidate);
            match res {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SysError::from(e)),
            }
        }
        Err(SysError::new(EIO, "failed to create unique temporary directory"))
    }

    fn create_temp_file(&self, prefix: &str) -> SysResult<(PathBuf, fs::File)> {
        let base = std::env::temp_dir();
        let clean = sanitize_temp_prefix(prefix);
        for _ in 0..128 {
            let rand_hex = random_temp_hex_128();
            let candidate = base.join(format!("{clean}_{rand_hex}.tmp"));
            let mut oo = fs::OpenOptions::new();
            oo.read(true).write(true).create_new(true);
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600);
            }
            match oo.open(&candidate) {
                Ok(file) => return Ok((candidate, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SysError::from(e)),
            }
        }
        Err(SysError::new(EIO, "failed to create unique temporary file"))
    }

    fn set_permissions(&self, path: &Path, mode: u32) -> SysResult<()> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(SysError::from)
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            let mut perms = fs::metadata(path).map_err(SysError::from)?.permissions();
            perms.set_readonly((mode & 0o222) == 0);
            fs::set_permissions(path, perms).map_err(SysError::from)
        }
    }

    fn chroot(&self, path: &Path) -> SysResult<()> {
        let s = validate_path_no_nul(path)?;
        crate::perlfunc_ext::os_chroot(s).map_err(SysError::from_errno)
    }

    fn link(&self, old: &Path, new: &Path) -> SysResult<()> {
        let old_s = validate_path_no_nul(old)?;
        let new_s = validate_path_no_nul(new)?;
        crate::perlfunc_ext::os_link(old_s, new_s).map_err(SysError::from_errno)
    }

    fn symlink(&self, old: &Path, new: &Path) -> SysResult<()> {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            let old_s = validate_path_no_nul(old)?;
            let new_s = validate_path_no_nul(new)?;
            std::os::unix::fs::symlink(old_s, new_s).map_err(SysError::from)
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            let _ = (old, new);
            Err(SysError::enosys("symlink"))
        }
    }

    fn read_link(&self, path: &Path) -> SysResult<PathBuf> {
        let _ = validate_path_no_nul(path)?;
        fs::read_link(path).map_err(SysError::from)
    }

    fn chown(&self, uid: i32, gid: i32, path: &Path) -> SysResult<()> {
        let s = validate_path_no_nul(path)?;
        crate::perlfunc_ext::os_chown(uid, gid, s).map_err(SysError::from_errno)
    }

    fn truncate_path(&self, path: &Path, len: u64) -> SysResult<()> {
        let _ = validate_path_no_nul(path)?;
        let f = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(SysError::from)?;
        f.set_len(len).map_err(SysError::from)
    }

    fn utime(&self, atime: Option<f64>, mtime: Option<f64>, path: &Path) -> SysResult<()> {
        let s = validate_path_no_nul(path)?;
        crate::perlfunc_ext::os_utime(atime, mtime, s).map_err(SysError::from_errno)
    }

    fn open_fd(&self, path: &Path, flags: i32, mode: u32) -> SysResult<i32> {
        let s = validate_path_no_nul(path)?;
        crate::platform::os_open_fd(s, flags, mode).map_err(SysError::from_errno)
    }

    fn close_fd(&self, fd: i32) -> SysResult<()> {
        crate::platform::os_close_fd(fd).map_err(SysError::from_errno)
    }

    fn read_fd(&self, fd: i32, buf: &mut [u8]) -> SysResult<usize> {
        crate::platform::os_read_fd(fd, buf).map_err(SysError::from_errno)
    }

    fn write_fd(&self, fd: i32, buf: &[u8]) -> SysResult<usize> {
        crate::platform::os_write_fd(fd, buf).map_err(SysError::from_errno)
    }

    fn lseek_fd(&self, fd: i32, offset: i64, whence: i32) -> SysResult<u64> {
        crate::platform::os_lseek_fd(fd, offset, whence).map_err(SysError::from_errno)
    }

    fn dup(&self, oldfd: i32) -> SysResult<i32> {
        crate::platform::os_dup(oldfd).map_err(SysError::from_errno)
    }

    fn dup2(&self, oldfd: i32, newfd: i32) -> SysResult<()> {
        crate::platform::os_dup2(oldfd, newfd).map_err(SysError::from_errno)
    }

    fn set_nonblock(&self, fd: i32, nonblock: bool) -> SysResult<()> {
        crate::platform::os_set_nonblock(fd, nonblock).map_err(SysError::from_errno)
    }

    fn set_cloexec(&self, fd: i32, cloexec: bool) -> SysResult<()> {
        crate::platform::os_set_cloexec(fd, cloexec);
        Ok(())
    }

    fn pipe(&self) -> SysResult<(i32, i32)> {
        crate::platform::os_pipe().map_err(SysError::from_errno)
    }

    fn flock(&self, fd: i32, op: i32) -> SysResult<()> {
        crate::platform::os_flock(fd, op).map_err(SysError::from_errno)
    }

    fn select_fds(
        &self,
        nfds: i32,
        r: Option<&mut [u8]>,
        w: Option<&mut [u8]>,
        e: Option<&mut [u8]>,
        timeout_us: Option<u64>,
    ) -> SysResult<i32> {
        crate::platform::os_select(nfds, r, w, e, timeout_us).map_err(SysError::from_errno)
    }

    fn socketpair(&self, domain: i32, ty: i32, proto: i32) -> SysResult<(i32, i32)> {
        crate::platform::os_socketpair(domain, ty, proto).map_err(SysError::from_errno)
    }

    fn setsockopt_int(&self, fd: i32, level: i32, optname: i32, val: i32) -> SysResult<()> {
        crate::platform::os_setsockopt_int(fd, level, optname, val).map_err(SysError::from_errno)
    }

    fn getsockopt_int(&self, fd: i32, level: i32, optname: i32) -> SysResult<i32> {
        crate::platform::os_getsockopt_int(fd, level, optname).map_err(SysError::from_errno)
    }

    fn shutdown_fd(&self, fd: i32, how: i32) -> SysResult<()> {
        crate::platform::os_shutdown_fd(fd, how).map_err(SysError::from_errno)
    }

    fn send_fd(&self, fd: i32, buf: &[u8], flags: i32) -> SysResult<usize> {
        crate::platform::os_send_fd(fd, buf, flags).map_err(SysError::from_errno)
    }

    fn recv_fd(&self, fd: i32, buf: &mut [u8], flags: i32) -> SysResult<usize> {
        crate::platform::os_recv_fd(fd, buf, flags).map_err(SysError::from_errno)
    }

    fn fcntl_int(&self, fd: i32, cmd: i32, arg: usize) -> SysResult<i32> {
        crate::perlfunc_ext::os_fcntl_int(fd, cmd, arg).map_err(SysError::from_errno)
    }

    fn fcntl_buf(&self, fd: i32, cmd: i32, buf: &mut [u8]) -> SysResult<i32> {
        crate::perlfunc_ext::os_fcntl_buf(fd, cmd, buf).map_err(SysError::from_errno)
    }

    fn ftruncate_fd(&self, fd: i32, len: i64) -> SysResult<()> {
        crate::perlfunc_ext::os_ftruncate_fd(fd, len).map_err(SysError::from_errno)
    }

    fn getpgrp(&self, pid: i32) -> SysResult<i32> {
        crate::perlfunc_ext::os_getpgrp(pid).map_err(SysError::from_errno)
    }

    fn getpriority(&self, which: i32, who: u32) -> SysResult<i32> {
        crate::perlfunc_ext::os_getpriority(which, who).map_err(SysError::from_errno)
    }

    fn getuid(&self) -> SysResult<u32> {
        Ok(crate::platform::os_getuid())
    }

    fn geteuid(&self) -> SysResult<u32> {
        Ok(crate::platform::os_geteuid())
    }

    fn times(&self) -> SysResult<(f64, f64, f64, f64)> {
        Ok(crate::perlfunc_ext::os_times())
    }

    fn ioctl(&self, fd: i32, req: usize, arg: IoctlArg<'_>) -> SysResult<i32> {
        match arg {
            IoctlArg::Int(v) => {
                crate::perlfunc_ext::os_ioctl_int(fd, req, v).map_err(SysError::from_errno)
            }
            IoctlArg::Buf(b) => {
                crate::perlfunc_ext::os_ioctl(fd, req, b).map_err(SysError::from_errno)
            }
        }
    }

    fn syscall(&self, num: isize, args: &[usize]) -> SysResult<isize> {
        crate::perlfunc_ext::os_syscall(num, args).map_err(SysError::from_errno)
    }

    fn shm_op(&self, op: ShmOp<'_>) -> SysResult<IpcOutput> {
        match op {
            ShmOp::Get { key, size, flags } => crate::perlfunc_ext::os_shmget(key, size, flags)
                .map(IpcOutput::Int)
                .map_err(SysError::from_errno),
            ShmOp::Ctl { id, cmd, buf } => crate::perlfunc_ext::os_shmctl(id, cmd, buf)
                .map(IpcOutput::Int)
                .map_err(SysError::from_errno),
            ShmOp::Read { id, pos, size } => crate::perlfunc_ext::os_shmread(id, pos, size)
                .map(IpcOutput::Bytes)
                .map_err(SysError::from_errno),
            ShmOp::Write { id, data, pos, size } => {
                crate::perlfunc_ext::os_shmwrite(id, data, pos, size)
                    .map(|()| IpcOutput::Unit)
                    .map_err(SysError::from_errno)
            }
        }
    }

    fn sem_op(&self, op: SemOp<'_>) -> SysResult<IpcOutput> {
        match op {
            SemOp::Get { key, nsems, flags } => crate::perlfunc_ext::os_semget(key, nsems, flags)
                .map(IpcOutput::Int)
                .map_err(SysError::from_errno),
            SemOp::Ctl { id, semnum, cmd, val, buf } => {
                crate::perlfunc_ext::os_semctl(id, semnum, cmd, val, buf)
                    .map(IpcOutput::Int)
                    .map_err(SysError::from_errno)
            }
            SemOp::Op { id, ops_bytes } => crate::perlfunc_ext::os_semop(id, ops_bytes)
                .map(|()| IpcOutput::Unit)
                .map_err(SysError::from_errno),
        }
    }

    fn msg_op(&self, op: MsgOp<'_>) -> SysResult<IpcOutput> {
        match op {
            MsgOp::Get { key, flags } => crate::perlfunc_ext::os_msgget(key, flags)
                .map(IpcOutput::Int)
                .map_err(SysError::from_errno),
            MsgOp::Ctl { id, cmd, buf } => crate::perlfunc_ext::os_msgctl(id, cmd, buf)
                .map(IpcOutput::Int)
                .map_err(SysError::from_errno),
            MsgOp::Snd { id, msg, flags } => crate::perlfunc_ext::os_msgsnd(id, msg, flags)
                .map(|()| IpcOutput::Unit)
                .map_err(SysError::from_errno),
            MsgOp::Rcv { id, size, mtype, flags } => {
                crate::perlfunc_ext::os_msgrcv(id, size, mtype, flags)
                    .map(IpcOutput::Bytes)
                    .map_err(SysError::from_errno)
            }
        }
    }

    fn dbm_open(&self, dbname: &str, mode: Option<u32>) -> SysResult<DbmFile> {
        if dbname.as_bytes().contains(&0) {
            return Err(SysError::from_errno(EINVAL));
        }
        let path = PathBuf::from(format!("{dbname}.db"));
        if self.exists(&path) {
            let bytes = self.read_file(&path)?;
            let entries = decode_dbm_entries(&bytes);
            Ok(DbmFile {
                path,
                read_only: mode.is_none(),
                entries,
            })
        } else if mode.is_some() {
            let db = DbmFile {
                path,
                read_only: false,
                entries: BTreeMap::new(),
            };
            self.dbm_flush(&db)?;
            Ok(db)
        } else {
            Err(SysError::from_errno(ENOENT))
        }
    }

    fn dbm_flush(&self, db: &DbmFile) -> SysResult<()> {
        if db.read_only {
            return Ok(());
        }
        let buf = encode_dbm_entries(&db.entries);
        self.write_file(&db.path, &buf)
    }

    fn getpw(&self, query: PwQuery<'_>) -> SysResult<Option<PwEntry>> {
        Ok(match query {
            PwQuery::ByName(name) => crate::perlfunc_ext::os_getpwnam(name),
            PwQuery::ByUid(uid) => crate::perlfunc_ext::os_getpwuid(uid),
            PwQuery::NextEnt => crate::perlfunc_ext::os_getpwent(),
            PwQuery::SetEnt => {
                crate::perlfunc_ext::os_setpwent();
                None
            }
            PwQuery::EndEnt => {
                crate::perlfunc_ext::os_endpwent();
                None
            }
        })
    }

    fn getgr(&self, query: GrQuery<'_>) -> SysResult<Option<GrEntry>> {
        Ok(match query {
            GrQuery::ByName(name) => crate::perlfunc_ext::os_getgrnam(name),
            GrQuery::ByGid(gid) => crate::perlfunc_ext::os_getgrgid(gid),
            GrQuery::NextEnt => crate::perlfunc_ext::os_getgrent(),
            GrQuery::SetEnt => {
                crate::perlfunc_ext::os_setgrent();
                None
            }
            GrQuery::EndEnt => {
                crate::perlfunc_ext::os_endgrent();
                None
            }
        })
    }

    fn gethost(&self, query: HostQuery<'_>) -> SysResult<Option<HostEntry>> {
        match query {
            HostQuery::NextEnt => Ok(NET_DBS.with(|c| {
                let mut dbs = c.borrow_mut();
                let (list, idx) = dbs.hosts.get_or_insert_with(|| (load_hosts(), 0));
                if *idx < list.len() {
                    let e = list[*idx].clone();
                    *idx += 1;
                    Some(e)
                } else {
                    None
                }
            })),
            HostQuery::SetEnt => {
                NET_DBS.with(|c| c.borrow_mut().hosts = Some((load_hosts(), 0)));
                Ok(None)
            }
            HostQuery::EndEnt => {
                NET_DBS.with(|c| c.borrow_mut().hosts = None);
                Ok(None)
            }
            HostQuery::ByName(name) => {
                if name.as_bytes().contains(&0) {
                    return Ok(None);
                }
                if let Some(ip) = parse_ipv4(name) {
                    return Ok(Some(HostEntry {
                        name: name.to_owned(),
                        aliases: String::new(),
                        addrtype: 2,
                        length: 4,
                        addrs: vec![ip],
                    }));
                }
                for e in load_hosts() {
                    if e.name.eq_ignore_ascii_case(name)
                        || e.aliases
                            .split_whitespace()
                            .any(|a| a.eq_ignore_ascii_case(name))
                    {
                        return Ok(Some(e));
                    }
                }
                if let Ok(resolved) = self.dns_resolve(name, 0) {
                    let mut addrs = Vec::new();
                    for sa in resolved {
                        if let SocketAddr::V4(v4) = sa {
                            let oct = v4.ip().octets();
                            if !addrs.contains(&oct) {
                                addrs.push(oct);
                            }
                        }
                    }
                    if !addrs.is_empty() {
                        return Ok(Some(HostEntry {
                            name: name.to_owned(),
                            aliases: String::new(),
                            addrtype: 2,
                            length: 4,
                            addrs,
                        }));
                    }
                }
                Ok(None)
            }
            HostQuery::ByAddr(addr) => {
                if addr.len() != 4 {
                    return Ok(None);
                }
                let ip = [addr[0], addr[1], addr[2], addr[3]];
                for e in load_hosts() {
                    if e.addrs.contains(&ip) {
                        return Ok(Some(e));
                    }
                }
                if ip == [127, 0, 0, 1] {
                    return Ok(Some(HostEntry {
                        name: "localhost".into(),
                        aliases: String::new(),
                        addrtype: 2,
                        length: 4,
                        addrs: vec![ip],
                    }));
                }
                Ok(None)
            }
        }
    }

    fn getnet(&self, query: NetQuery<'_>) -> SysResult<Option<NetEntry>> {
        match query {
            NetQuery::NextEnt => Ok(NET_DBS.with(|c| {
                let mut dbs = c.borrow_mut();
                let (list, idx) = dbs.nets.get_or_insert_with(|| (load_nets(), 0));
                if *idx < list.len() {
                    let e = list[*idx].clone();
                    *idx += 1;
                    Some(e)
                } else {
                    None
                }
            })),
            NetQuery::SetEnt => {
                NET_DBS.with(|c| c.borrow_mut().nets = Some((load_nets(), 0)));
                Ok(None)
            }
            NetQuery::EndEnt => {
                NET_DBS.with(|c| c.borrow_mut().nets = None);
                Ok(None)
            }
            NetQuery::ByName(name) => Ok(load_nets().into_iter().find(|e| {
                e.name.eq_ignore_ascii_case(name)
                    || e.aliases
                        .split_whitespace()
                        .any(|a| a.eq_ignore_ascii_case(name))
            })),
            NetQuery::ByAddr(net) => Ok(load_nets().into_iter().find(|e| e.net == net)),
        }
    }

    fn getproto(&self, query: ProtoQuery<'_>) -> SysResult<Option<ProtoEntry>> {
        match query {
            ProtoQuery::NextEnt => Ok(NET_DBS.with(|c| {
                let mut dbs = c.borrow_mut();
                let (list, idx) = dbs.protos.get_or_insert_with(|| (load_protos(), 0));
                if *idx < list.len() {
                    let e = list[*idx].clone();
                    *idx += 1;
                    Some(e)
                } else {
                    None
                }
            })),
            ProtoQuery::SetEnt => {
                NET_DBS.with(|c| c.borrow_mut().protos = Some((load_protos(), 0)));
                Ok(None)
            }
            ProtoQuery::EndEnt => {
                NET_DBS.with(|c| c.borrow_mut().protos = None);
                Ok(None)
            }
            ProtoQuery::ByName(name) => Ok(load_protos().into_iter().find(|e| {
                e.name.eq_ignore_ascii_case(name)
                    || e.aliases
                        .split_whitespace()
                        .any(|a| a.eq_ignore_ascii_case(name))
            })),
            ProtoQuery::ByNumber(num) => Ok(load_protos().into_iter().find(|e| e.proto == num)),
        }
    }

    fn getserv(&self, query: ServQuery<'_>) -> SysResult<Option<ServEntry>> {
        match query {
            ServQuery::NextEnt => Ok(NET_DBS.with(|c| {
                let mut dbs = c.borrow_mut();
                let (list, idx) = dbs.servs.get_or_insert_with(|| (load_servs(), 0));
                if *idx < list.len() {
                    let e = list[*idx].clone();
                    *idx += 1;
                    Some(e)
                } else {
                    None
                }
            })),
            ServQuery::SetEnt => {
                NET_DBS.with(|c| c.borrow_mut().servs = Some((load_servs(), 0)));
                Ok(None)
            }
            ServQuery::EndEnt => {
                NET_DBS.with(|c| c.borrow_mut().servs = None);
                Ok(None)
            }
            ServQuery::ByName(name, proto) => Ok(load_servs().into_iter().find(|e| {
                (proto.is_empty() || e.proto.eq_ignore_ascii_case(proto))
                    && (e.name.eq_ignore_ascii_case(name)
                        || e.aliases
                            .split_whitespace()
                            .any(|a| a.eq_ignore_ascii_case(name)))
            })),
            ServQuery::ByPort(port, proto) => Ok(load_servs().into_iter().find(|e| {
                e.port == port && (proto.is_empty() || e.proto.eq_ignore_ascii_case(proto))
            })),
        }
    }
}

// ============================================================================
// 2. RestrictedSysOps — Hardened CLI Policy
// ============================================================================

/// Hardened CLI [`SysOps`] implementation:
/// - Allows normal filesystem, environment, DBM, and network operations.
/// - Denies raw `syscall`, `ioctl`, SysV IPC (`shm`/`sem`/`msg`), `chroot`, `fork`,
///   `command_spawn`, `chown`, `setpgrp`, and `setpriority`.
/// - Returns catchable `EPERM` errors instead of terminating the host process on
///   `abort`, `exit`, and `_exit`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RestrictedSysOps;

impl SysOps for RestrictedSysOps {
    fn tcp_connect(&self, addr: &str) -> SysResult<TcpStream> {
        HostSysOps.tcp_connect(addr)
    }
    fn tcp_bind(&self, addr: &str) -> SysResult<TcpListener> {
        HostSysOps.tcp_bind(addr)
    }
    fn unix_connect(&self, path: &Path) -> SysResult<UnixStreamHandle> {
        HostSysOps.unix_connect(path)
    }
    fn unix_bind(&self, path: &Path) -> SysResult<UnixListenerHandle> {
        HostSysOps.unix_bind(path)
    }
    fn dns_resolve(&self, host: &str, port: u16) -> SysResult<Vec<SocketAddr>> {
        HostSysOps.dns_resolve(host, port)
    }

    fn abort(&self) -> SysResult<()> {
        Err(SysError::eperm("abort"))
    }
    fn exit(&self, _code: i32) -> SysResult<()> {
        Err(SysError::eperm("exit"))
    }
    fn _exit(&self, _code: i32) -> SysResult<()> {
        Err(SysError::eperm("_exit"))
    }
    fn spawn_thread(
        &self,
        name: &str,
        f: Box<dyn FnOnce() + Send + 'static>,
    ) -> SysResult<JoinHandle<()>> {
        HostSysOps.spawn_thread(name, f)
    }
    fn sleep(&self, secs: f64) -> SysResult<f64> {
        HostSysOps.sleep(secs)
    }
    fn fork(&self) -> SysResult<i32> {
        Err(SysError::eperm("fork"))
    }
    fn waitpid(&self, pid: i32, flags: i32) -> SysResult<(i32, i32)> {
        HostSysOps.waitpid(pid, flags)
    }
    fn kill(&self, _pid: i32, _sig: i32) -> SysResult<()> {
        Err(SysError::eperm("kill"))
    }
    fn alarm(&self, secs: u32) -> SysResult<u32> {
        HostSysOps.alarm(secs)
    }
    fn umask(&self, mask: Option<u32>) -> SysResult<u32> {
        HostSysOps.umask(mask)
    }
    fn command_spawn(&self, _req: CommandSpawnRequest) -> SysResult<Child> {
        Err(SysError::eperm("command_spawn"))
    }
    fn setpgrp(&self, _pid: i32, _pgrp: i32) -> SysResult<()> {
        Err(SysError::eperm("setpgrp"))
    }
    fn setpriority(&self, _which: i32, _who: u32, _prio: i32) -> SysResult<()> {
        Err(SysError::eperm("setpriority"))
    }
    fn getlogin(&self) -> SysResult<Option<String>> {
        HostSysOps.getlogin()
    }

    fn install_sig_handler(&self, _sig: i32, _ignore: bool, _default: bool) -> SysResult<()> {
        Err(SysError::eperm("install_sig_handler"))
    }
    fn take_pending_signals(&self) -> SysResult<u64> {
        HostSysOps.take_pending_signals()
    }
    fn has_pending_signals(&self) -> bool {
        HostSysOps.has_pending_signals()
    }

    fn env_vars(&self) -> SysResult<Vec<(String, String)>> {
        HostSysOps.env_vars()
    }
    fn env_var(&self, key: &str) -> SysResult<Option<String>> {
        HostSysOps.env_var(key)
    }
    fn set_env_var(&self, key: &str, val: Option<&str>) -> SysResult<()> {
        HostSysOps.set_env_var(key, val)
    }

    fn read_file(&self, path: &Path) -> SysResult<Vec<u8>> {
        HostSysOps.read_file(path)
    }
    fn write_file(&self, path: &Path, data: &[u8]) -> SysResult<()> {
        HostSysOps.write_file(path, data)
    }
    fn open_file(&self, path: &Path, opts: FileOpenOptions) -> SysResult<fs::File> {
        HostSysOps.open_file(path, opts)
    }
    fn is_file(&self, path: &Path) -> bool {
        HostSysOps.is_file(path)
    }
    fn is_dir(&self, path: &Path) -> bool {
        HostSysOps.is_dir(path)
    }
    fn exists(&self, path: &Path) -> bool {
        HostSysOps.exists(path)
    }
    fn remove_file(&self, path: &Path) -> SysResult<()> {
        HostSysOps.remove_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> SysResult<()> {
        HostSysOps.rename(from, to)
    }
    fn create_dir(&self, path: &Path) -> SysResult<()> {
        HostSysOps.create_dir(path)
    }
    fn create_dir_all(&self, path: &Path) -> SysResult<()> {
        HostSysOps.create_dir_all(path)
    }
    fn remove_dir(&self, path: &Path) -> SysResult<()> {
        HostSysOps.remove_dir(path)
    }
    fn remove_dir_all(&self, path: &Path) -> SysResult<()> {
        HostSysOps.remove_dir_all(path)
    }
    fn read_dir(&self, path: &Path) -> SysResult<Vec<PathBuf>> {
        HostSysOps.read_dir(path)
    }
    fn canonicalize(&self, path: &Path) -> SysResult<PathBuf> {
        HostSysOps.canonicalize(path)
    }
    fn metadata(&self, path: &Path) -> SysResult<fs::Metadata> {
        HostSysOps.metadata(path)
    }
    fn symlink_metadata(&self, path: &Path) -> SysResult<fs::Metadata> {
        HostSysOps.symlink_metadata(path)
    }
    fn current_dir(&self) -> SysResult<PathBuf> {
        HostSysOps.current_dir()
    }
    fn set_current_dir(&self, path: &Path) -> SysResult<()> {
        HostSysOps.set_current_dir(path)
    }
    fn current_exe(&self) -> SysResult<PathBuf> {
        HostSysOps.current_exe()
    }
    fn temp_dir(&self) -> SysResult<PathBuf> {
        HostSysOps.temp_dir()
    }
    fn create_temp_dir(&self, prefix: &str) -> SysResult<PathBuf> {
        HostSysOps.create_temp_dir(prefix)
    }
    fn create_temp_file(&self, prefix: &str) -> SysResult<(PathBuf, fs::File)> {
        HostSysOps.create_temp_file(prefix)
    }
    fn set_permissions(&self, path: &Path, mode: u32) -> SysResult<()> {
        HostSysOps.set_permissions(path, mode)
    }
    fn chroot(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("chroot"))
    }
    fn link(&self, old: &Path, new: &Path) -> SysResult<()> {
        HostSysOps.link(old, new)
    }
    fn symlink(&self, old: &Path, new: &Path) -> SysResult<()> {
        HostSysOps.symlink(old, new)
    }
    fn read_link(&self, path: &Path) -> SysResult<PathBuf> {
        HostSysOps.read_link(path)
    }
    fn chown(&self, _uid: i32, _gid: i32, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("chown"))
    }
    fn truncate_path(&self, path: &Path, len: u64) -> SysResult<()> {
        HostSysOps.truncate_path(path, len)
    }
    fn utime(&self, atime: Option<f64>, mtime: Option<f64>, path: &Path) -> SysResult<()> {
        HostSysOps.utime(atime, mtime, path)
    }

    fn open_fd(&self, path: &Path, flags: i32, mode: u32) -> SysResult<i32> {
        HostSysOps.open_fd(path, flags, mode)
    }
    fn close_fd(&self, fd: i32) -> SysResult<()> {
        HostSysOps.close_fd(fd)
    }
    fn read_fd(&self, fd: i32, buf: &mut [u8]) -> SysResult<usize> {
        HostSysOps.read_fd(fd, buf)
    }
    fn write_fd(&self, fd: i32, buf: &[u8]) -> SysResult<usize> {
        HostSysOps.write_fd(fd, buf)
    }
    fn lseek_fd(&self, _fd: i32, _offset: i64, _whence: i32) -> SysResult<u64> {
        Err(SysError::eperm("lseek_fd"))
    }
    fn dup(&self, _oldfd: i32) -> SysResult<i32> {
        Err(SysError::eperm("dup"))
    }
    fn dup2(&self, _oldfd: i32, _newfd: i32) -> SysResult<()> {
        Err(SysError::eperm("dup2"))
    }
    fn set_nonblock(&self, _fd: i32, _nonblock: bool) -> SysResult<()> {
        Err(SysError::eperm("set_nonblock"))
    }
    fn set_cloexec(&self, _fd: i32, _cloexec: bool) -> SysResult<()> {
        Err(SysError::eperm("set_cloexec"))
    }
    fn pipe(&self) -> SysResult<(i32, i32)> {
        Err(SysError::eperm("pipe"))
    }
    fn flock(&self, _fd: i32, _op: i32) -> SysResult<()> {
        Err(SysError::eperm("flock"))
    }
    fn select_fds(
        &self,
        _nfds: i32,
        _r: Option<&mut [u8]>,
        _w: Option<&mut [u8]>,
        _e: Option<&mut [u8]>,
        _timeout_us: Option<u64>,
    ) -> SysResult<i32> {
        Err(SysError::eperm("select_fds"))
    }
    fn socketpair(&self, _domain: i32, _ty: i32, _proto: i32) -> SysResult<(i32, i32)> {
        Err(SysError::eperm("socketpair"))
    }
    fn setsockopt_int(&self, _fd: i32, _level: i32, _optname: i32, _val: i32) -> SysResult<()> {
        Err(SysError::eperm("setsockopt_int"))
    }
    fn getsockopt_int(&self, _fd: i32, _level: i32, _optname: i32) -> SysResult<i32> {
        Err(SysError::eperm("getsockopt_int"))
    }
    fn shutdown_fd(&self, _fd: i32, _how: i32) -> SysResult<()> {
        Err(SysError::eperm("shutdown_fd"))
    }
    fn send_fd(&self, _fd: i32, _buf: &[u8], _flags: i32) -> SysResult<usize> {
        Err(SysError::eperm("send_fd"))
    }
    fn recv_fd(&self, _fd: i32, _buf: &mut [u8], _flags: i32) -> SysResult<usize> {
        Err(SysError::eperm("recv_fd"))
    }
    fn fcntl_int(&self, _fd: i32, _cmd: i32, _arg: usize) -> SysResult<i32> {
        Err(SysError::eperm("fcntl_int"))
    }
    fn fcntl_buf(&self, _fd: i32, _cmd: i32, _buf: &mut [u8]) -> SysResult<i32> {
        Err(SysError::eperm("fcntl_buf"))
    }
    fn ftruncate_fd(&self, _fd: i32, _len: i64) -> SysResult<()> {
        Err(SysError::eperm("ftruncate_fd"))
    }
    fn getpgrp(&self, _pid: i32) -> SysResult<i32> {
        Err(SysError::eperm("getpgrp"))
    }
    fn getpriority(&self, _which: i32, _who: u32) -> SysResult<i32> {
        Err(SysError::eperm("getpriority"))
    }
    fn getuid(&self) -> SysResult<u32> {
        HostSysOps.getuid()
    }
    fn geteuid(&self) -> SysResult<u32> {
        HostSysOps.geteuid()
    }
    fn times(&self) -> SysResult<(f64, f64, f64, f64)> {
        HostSysOps.times()
    }

    fn ioctl(&self, _fd: i32, _req: usize, _arg: IoctlArg<'_>) -> SysResult<i32> {
        Err(SysError::eperm("ioctl"))
    }
    fn syscall(&self, _num: isize, _args: &[usize]) -> SysResult<isize> {
        Err(SysError::eperm("syscall"))
    }
    fn shm_op(&self, _op: ShmOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("shm_op"))
    }
    fn sem_op(&self, _op: SemOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("sem_op"))
    }
    fn msg_op(&self, _op: MsgOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("msg_op"))
    }

    fn dbm_open(&self, dbname: &str, mode: Option<u32>) -> SysResult<DbmFile> {
        HostSysOps.dbm_open(dbname, mode)
    }
    fn dbm_flush(&self, db: &DbmFile) -> SysResult<()> {
        HostSysOps.dbm_flush(db)
    }
    fn getpw(&self, query: PwQuery<'_>) -> SysResult<Option<PwEntry>> {
        HostSysOps.getpw(query)
    }
    fn getgr(&self, query: GrQuery<'_>) -> SysResult<Option<GrEntry>> {
        HostSysOps.getgr(query)
    }
    fn gethost(&self, query: HostQuery<'_>) -> SysResult<Option<HostEntry>> {
        HostSysOps.gethost(query)
    }
    fn getnet(&self, query: NetQuery<'_>) -> SysResult<Option<NetEntry>> {
        HostSysOps.getnet(query)
    }
    fn getproto(&self, query: ProtoQuery<'_>) -> SysResult<Option<ProtoEntry>> {
        HostSysOps.getproto(query)
    }
    fn getserv(&self, query: ServQuery<'_>) -> SysResult<Option<ServEntry>> {
        HostSysOps.getserv(query)
    }
}

// ============================================================================
// 3. DenyAllSysOps — Pure-Compute / WASM Sandbox Policy
// ============================================================================

/// Pure-compute / sandboxed [`SysOps`] implementation.
///
/// Denies every filesystem, environment, network, DNS, signal, thread, socket,
/// process, IPC, and FFI capability with a catchable `EPERM` error without ever
/// touching host OS APIs, `PENDING_SIGNALS`, `KQ_CACHE`, or `NET_DBS`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllSysOps;

impl SysOps for DenyAllSysOps {
    fn tcp_connect(&self, _addr: &str) -> SysResult<TcpStream> {
        Err(SysError::eperm("tcp_connect"))
    }
    fn tcp_bind(&self, _addr: &str) -> SysResult<TcpListener> {
        Err(SysError::eperm("tcp_bind"))
    }
    fn unix_connect(&self, _path: &Path) -> SysResult<UnixStreamHandle> {
        Err(SysError::eperm("unix_connect"))
    }
    fn unix_bind(&self, _path: &Path) -> SysResult<UnixListenerHandle> {
        Err(SysError::eperm("unix_bind"))
    }
    fn dns_resolve(&self, _host: &str, _port: u16) -> SysResult<Vec<SocketAddr>> {
        Err(SysError::eperm("dns_resolve"))
    }

    fn abort(&self) -> SysResult<()> {
        Err(SysError::eperm("abort"))
    }
    fn exit(&self, _code: i32) -> SysResult<()> {
        Err(SysError::eperm("exit"))
    }
    fn _exit(&self, _code: i32) -> SysResult<()> {
        Err(SysError::eperm("_exit"))
    }
    fn spawn_thread(
        &self,
        _name: &str,
        _f: Box<dyn FnOnce() + Send + 'static>,
    ) -> SysResult<JoinHandle<()>> {
        Err(SysError::eperm("spawn_thread"))
    }
    fn sleep(&self, _secs: f64) -> SysResult<f64> {
        Err(SysError::eperm("sleep"))
    }
    fn fork(&self) -> SysResult<i32> {
        Err(SysError::eperm("fork"))
    }
    fn waitpid(&self, _pid: i32, _flags: i32) -> SysResult<(i32, i32)> {
        Err(SysError::eperm("waitpid"))
    }
    fn kill(&self, _pid: i32, _sig: i32) -> SysResult<()> {
        Err(SysError::eperm("kill"))
    }
    fn alarm(&self, _secs: u32) -> SysResult<u32> {
        Err(SysError::eperm("alarm"))
    }
    fn umask(&self, _mask: Option<u32>) -> SysResult<u32> {
        Err(SysError::eperm("umask"))
    }
    fn command_spawn(&self, _req: CommandSpawnRequest) -> SysResult<Child> {
        Err(SysError::eperm("command_spawn"))
    }
    fn setpgrp(&self, _pid: i32, _pgrp: i32) -> SysResult<()> {
        Err(SysError::eperm("setpgrp"))
    }
    fn setpriority(&self, _which: i32, _who: u32, _prio: i32) -> SysResult<()> {
        Err(SysError::eperm("setpriority"))
    }
    fn getlogin(&self) -> SysResult<Option<String>> {
        Err(SysError::eperm("getlogin"))
    }

    fn install_sig_handler(&self, _sig: i32, _ignore: bool, _default: bool) -> SysResult<()> {
        Err(SysError::eperm("install_sig_handler"))
    }
    fn take_pending_signals(&self) -> SysResult<u64> {
        Err(SysError::eperm("take_pending_signals"))
    }
    fn has_pending_signals(&self) -> bool {
        false
    }

    fn env_vars(&self) -> SysResult<Vec<(String, String)>> {
        Err(SysError::eperm("env_vars"))
    }
    fn env_var(&self, _key: &str) -> SysResult<Option<String>> {
        Err(SysError::eperm("env_var"))
    }
    fn set_env_var(&self, _key: &str, _val: Option<&str>) -> SysResult<()> {
        Err(SysError::eperm("set_env_var"))
    }

    fn read_file(&self, _path: &Path) -> SysResult<Vec<u8>> {
        Err(SysError::eperm("read_file"))
    }
    fn write_file(&self, _path: &Path, _data: &[u8]) -> SysResult<()> {
        Err(SysError::eperm("write_file"))
    }
    fn open_file(&self, _path: &Path, _opts: FileOpenOptions) -> SysResult<fs::File> {
        Err(SysError::eperm("open_file"))
    }
    fn is_file(&self, _path: &Path) -> bool {
        false
    }
    fn is_dir(&self, _path: &Path) -> bool {
        false
    }
    fn exists(&self, _path: &Path) -> bool {
        false
    }
    fn remove_file(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("remove_file"))
    }
    fn rename(&self, _from: &Path, _to: &Path) -> SysResult<()> {
        Err(SysError::eperm("rename"))
    }
    fn create_dir(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("create_dir"))
    }
    fn create_dir_all(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("create_dir_all"))
    }
    fn remove_dir(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("remove_dir"))
    }
    fn remove_dir_all(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("remove_dir_all"))
    }
    fn read_dir(&self, _path: &Path) -> SysResult<Vec<PathBuf>> {
        Err(SysError::eperm("read_dir"))
    }
    fn canonicalize(&self, _path: &Path) -> SysResult<PathBuf> {
        Err(SysError::eperm("canonicalize"))
    }
    fn metadata(&self, _path: &Path) -> SysResult<fs::Metadata> {
        Err(SysError::eperm("metadata"))
    }
    fn symlink_metadata(&self, _path: &Path) -> SysResult<fs::Metadata> {
        Err(SysError::eperm("symlink_metadata"))
    }
    fn current_dir(&self) -> SysResult<PathBuf> {
        Err(SysError::eperm("current_dir"))
    }
    fn set_current_dir(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("set_current_dir"))
    }
    fn current_exe(&self) -> SysResult<PathBuf> {
        Err(SysError::eperm("current_exe"))
    }
    fn temp_dir(&self) -> SysResult<PathBuf> {
        Err(SysError::eperm("temp_dir"))
    }
    fn create_temp_dir(&self, _prefix: &str) -> SysResult<PathBuf> {
        Err(SysError::eperm("create_temp_dir"))
    }
    fn create_temp_file(&self, _prefix: &str) -> SysResult<(PathBuf, fs::File)> {
        Err(SysError::eperm("create_temp_file"))
    }
    fn set_permissions(&self, _path: &Path, _mode: u32) -> SysResult<()> {
        Err(SysError::eperm("set_permissions"))
    }
    fn chroot(&self, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("chroot"))
    }
    fn link(&self, _old: &Path, _new: &Path) -> SysResult<()> {
        Err(SysError::eperm("link"))
    }
    fn symlink(&self, _old: &Path, _new: &Path) -> SysResult<()> {
        Err(SysError::eperm("symlink"))
    }
    fn read_link(&self, _path: &Path) -> SysResult<PathBuf> {
        Err(SysError::eperm("read_link"))
    }
    fn chown(&self, _uid: i32, _gid: i32, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("chown"))
    }
    fn truncate_path(&self, _path: &Path, _len: u64) -> SysResult<()> {
        Err(SysError::eperm("truncate_path"))
    }
    fn utime(&self, _atime: Option<f64>, _mtime: Option<f64>, _path: &Path) -> SysResult<()> {
        Err(SysError::eperm("utime"))
    }

    fn open_fd(&self, _path: &Path, _flags: i32, _mode: u32) -> SysResult<i32> {
        Err(SysError::eperm("open_fd"))
    }
    fn close_fd(&self, _fd: i32) -> SysResult<()> {
        Err(SysError::eperm("close_fd"))
    }
    fn read_fd(&self, _fd: i32, _buf: &mut [u8]) -> SysResult<usize> {
        Err(SysError::eperm("read_fd"))
    }
    fn write_fd(&self, _fd: i32, _buf: &[u8]) -> SysResult<usize> {
        Err(SysError::eperm("write_fd"))
    }
    fn lseek_fd(&self, _fd: i32, _offset: i64, _whence: i32) -> SysResult<u64> {
        Err(SysError::eperm("lseek_fd"))
    }
    fn dup(&self, _oldfd: i32) -> SysResult<i32> {
        Err(SysError::eperm("dup"))
    }
    fn dup2(&self, _oldfd: i32, _newfd: i32) -> SysResult<()> {
        Err(SysError::eperm("dup2"))
    }
    fn set_nonblock(&self, _fd: i32, _nonblock: bool) -> SysResult<()> {
        Err(SysError::eperm("set_nonblock"))
    }
    fn set_cloexec(&self, _fd: i32, _cloexec: bool) -> SysResult<()> {
        Err(SysError::eperm("set_cloexec"))
    }
    fn pipe(&self) -> SysResult<(i32, i32)> {
        Err(SysError::eperm("pipe"))
    }
    fn flock(&self, _fd: i32, _op: i32) -> SysResult<()> {
        Err(SysError::eperm("flock"))
    }
    fn select_fds(
        &self,
        _nfds: i32,
        _r: Option<&mut [u8]>,
        _w: Option<&mut [u8]>,
        _e: Option<&mut [u8]>,
        _timeout_us: Option<u64>,
    ) -> SysResult<i32> {
        Err(SysError::eperm("select_fds"))
    }
    fn socketpair(&self, _domain: i32, _ty: i32, _proto: i32) -> SysResult<(i32, i32)> {
        Err(SysError::eperm("socketpair"))
    }
    fn setsockopt_int(&self, _fd: i32, _level: i32, _optname: i32, _val: i32) -> SysResult<()> {
        Err(SysError::eperm("setsockopt_int"))
    }
    fn getsockopt_int(&self, _fd: i32, _level: i32, _optname: i32) -> SysResult<i32> {
        Err(SysError::eperm("getsockopt_int"))
    }
    fn shutdown_fd(&self, _fd: i32, _how: i32) -> SysResult<()> {
        Err(SysError::eperm("shutdown_fd"))
    }
    fn send_fd(&self, _fd: i32, _buf: &[u8], _flags: i32) -> SysResult<usize> {
        Err(SysError::eperm("send_fd"))
    }
    fn recv_fd(&self, _fd: i32, _buf: &mut [u8], _flags: i32) -> SysResult<usize> {
        Err(SysError::eperm("recv_fd"))
    }
    fn fcntl_int(&self, _fd: i32, _cmd: i32, _arg: usize) -> SysResult<i32> {
        Err(SysError::eperm("fcntl_int"))
    }
    fn fcntl_buf(&self, _fd: i32, _cmd: i32, _buf: &mut [u8]) -> SysResult<i32> {
        Err(SysError::eperm("fcntl_buf"))
    }
    fn ftruncate_fd(&self, _fd: i32, _len: i64) -> SysResult<()> {
        Err(SysError::eperm("ftruncate_fd"))
    }
    fn getpgrp(&self, _pid: i32) -> SysResult<i32> {
        Err(SysError::eperm("getpgrp"))
    }
    fn getpriority(&self, _which: i32, _who: u32) -> SysResult<i32> {
        Err(SysError::eperm("getpriority"))
    }
    fn getuid(&self) -> SysResult<u32> {
        Err(SysError::eperm("getuid"))
    }
    fn geteuid(&self) -> SysResult<u32> {
        Err(SysError::eperm("geteuid"))
    }
    fn times(&self) -> SysResult<(f64, f64, f64, f64)> {
        Err(SysError::eperm("times"))
    }

    fn ioctl(&self, _fd: i32, _req: usize, _arg: IoctlArg<'_>) -> SysResult<i32> {
        Err(SysError::eperm("ioctl"))
    }
    fn syscall(&self, _num: isize, _args: &[usize]) -> SysResult<isize> {
        Err(SysError::eperm("syscall"))
    }
    fn shm_op(&self, _op: ShmOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("shm_op"))
    }
    fn sem_op(&self, _op: SemOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("sem_op"))
    }
    fn msg_op(&self, _op: MsgOp<'_>) -> SysResult<IpcOutput> {
        Err(SysError::eperm("msg_op"))
    }

    fn dbm_open(&self, _dbname: &str, _mode: Option<u32>) -> SysResult<DbmFile> {
        Err(SysError::eperm("dbm_open"))
    }
    fn dbm_flush(&self, _db: &DbmFile) -> SysResult<()> {
        Err(SysError::eperm("dbm_flush"))
    }
    fn getpw(&self, _query: PwQuery<'_>) -> SysResult<Option<PwEntry>> {
        Err(SysError::eperm("getpw"))
    }
    fn getgr(&self, _query: GrQuery<'_>) -> SysResult<Option<GrEntry>> {
        Err(SysError::eperm("getgr"))
    }
    fn gethost(&self, _query: HostQuery<'_>) -> SysResult<Option<HostEntry>> {
        Err(SysError::eperm("gethost"))
    }
    fn getnet(&self, _query: NetQuery<'_>) -> SysResult<Option<NetEntry>> {
        Err(SysError::eperm("getnet"))
    }
    fn getproto(&self, _query: ProtoQuery<'_>) -> SysResult<Option<ProtoEntry>> {
        Err(SysError::eperm("getproto"))
    }
    fn getserv(&self, _query: ServQuery<'_>) -> SysResult<Option<ServEntry>> {
        Err(SysError::eperm("getserv"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_all_blocks_everything_with_eperm() {
        let ops: &dyn SysOps = &DenyAllSysOps;
        assert_eq!(ops.abort().unwrap_err().errno(), EPERM);
        assert_eq!(ops.exit(1).unwrap_err().errno(), EPERM);
        assert_eq!(ops._exit(1).unwrap_err().errno(), EPERM);
        assert_eq!(ops.sleep(1.0).unwrap_err().errno(), EPERM);
        assert_eq!(ops.fork().unwrap_err().errno(), EPERM);
        assert_eq!(ops.kill(0, 0).unwrap_err().errno(), EPERM);
        assert_eq!(ops.alarm(0).unwrap_err().errno(), EPERM);
        assert_eq!(ops.umask(None).unwrap_err().errno(), EPERM);
        assert_eq!(ops.env_vars().unwrap_err().errno(), EPERM);
        assert_eq!(ops.set_env_var("X", Some("1")).unwrap_err().errno(), EPERM);
        assert_eq!(ops.read_file(Path::new("/etc/hosts")).unwrap_err().errno(), EPERM);
        assert_eq!(ops.tcp_connect("127.0.0.1:80").unwrap_err().errno(), EPERM);
        assert_eq!(ops.dns_resolve("localhost", 80).unwrap_err().errno(), EPERM);
        assert_eq!(ops.dbm_open("test", None).unwrap_err().errno(), EPERM);
        assert_eq!(ops.take_pending_signals().unwrap_err().errno(), EPERM);
        assert!(!ops.has_pending_signals());
        assert!(!ops.exists(Path::new("/")));
        assert!(!ops.is_dir(Path::new("/")));
        assert!(!ops.is_file(Path::new("/etc/hosts")));
    }

    #[test]
    fn restricted_denies_escape_hatches_and_allows_fs() {
        let ops: &dyn SysOps = &RestrictedSysOps;
        assert_eq!(ops.abort().unwrap_err().errno(), EPERM);
        assert_eq!(ops.exit(0).unwrap_err().errno(), EPERM);
        assert_eq!(ops._exit(0).unwrap_err().errno(), EPERM);
        assert_eq!(ops.fork().unwrap_err().errno(), EPERM);
        assert_eq!(ops.chroot(Path::new("/")).unwrap_err().errno(), EPERM);
        assert_eq!(ops.syscall(0, &[]).unwrap_err().errno(), EPERM);
        assert_eq!(ops.ioctl(0, 0, IoctlArg::Int(0)).unwrap_err().errno(), EPERM);
        assert_eq!(
            ops.shm_op(ShmOp::Get { key: 0, size: 16, flags: 0 })
                .unwrap_err()
                .errno(),
            EPERM
        );
        assert!(ops.current_dir().is_ok());
        assert!(ops.temp_dir().is_ok());
    }
}
