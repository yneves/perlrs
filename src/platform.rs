//! Platform abstractions so `perlrs` compiles cleanly on macOS, Linux, Windows, and `wasm32-unknown-unknown`.

#[cfg(not(target_arch = "wasm32"))]
mod time_imp {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[inline]
    pub fn unix_time_secs_f64() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }

    #[inline]
    pub fn unix_time_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    #[inline]
    pub fn unix_time_nanos() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }

    #[inline]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (d.as_secs() as i64, d.subsec_micros() as i64)
    }

    #[inline]
    pub fn sleep_secs(secs: f64) {
        if secs > 0.0 {
            std::thread::sleep(std::time::Duration::from_secs_f64(secs));
        }
    }

    #[inline]
    pub fn process_id() -> i64 {
        std::process::id() as i64
    }
}

#[cfg(target_arch = "wasm32")]
mod time_imp {
    #[link(wasm_import_module = "env")]
    extern "C" {
        fn perlrs_now_ms() -> f64;
    }

    #[inline]
    fn now_ms() -> f64 {
        unsafe { perlrs_now_ms() }
    }

    #[inline]
    pub fn unix_time_secs_f64() -> f64 {
        now_ms() / 1000.0
    }

    #[inline]
    pub fn unix_time_secs() -> i64 {
        (now_ms() / 1000.0).floor() as i64
    }

    #[inline]
    pub fn unix_time_nanos() -> u64 {
        let ms = now_ms();
        if ms.is_finite() && ms > 0.0 {
            (ms * 1_000_000.0) as u64
        } else {
            1
        }
    }

    #[inline]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let ms = now_ms().max(0.0);
        let secs = (ms / 1000.0).floor() as i64;
        let micros = ((ms - (secs as f64) * 1000.0) * 1000.0).floor() as i64;
        (secs, micros.clamp(0, 999_999))
    }

    #[inline]
    pub fn sleep_secs(_secs: f64) {
        // Non-blocking no-op on browser/WASM main or worker thread.
    }

    #[inline]
    pub fn process_id() -> i64 {
        1
    }
}

pub use time_imp::{
    process_id, sleep_secs, unix_time_nanos, unix_time_secs, unix_time_secs_f64,
    unix_time_secs_micros,
};

#[cfg(all(unix, not(target_arch = "wasm32")))]
mod posix_imp {
    use std::ffi::{c_char, c_void, CString};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    #[cfg(target_os = "macos")]
    mod abi {
        pub const O_RDONLY: i32 = 0x0000;
        pub const O_WRONLY: i32 = 0x0001;
        pub const O_RDWR: i32 = 0x0002;
        pub const O_NONBLOCK: i32 = 0x0004;
        pub const O_APPEND: i32 = 0x0008;
        pub const O_CREAT: i32 = 0x0200;
        pub const O_TRUNC: i32 = 0x0400;
        pub const O_EXCL: i32 = 0x0800;

        pub const F_DUPFD: i32 = 0;
        pub const F_GETFL: i32 = 3;
        pub const F_SETFL: i32 = 4;

        pub const SOL_SOCKET: i32 = 0xffff;
        pub const SO_REUSEADDR: i32 = 0x0004;

        pub const SA_RESTART: i32 = 0x0002;

        pub const SIGHUP: i32 = 1;
        pub const SIGINT: i32 = 2;
        pub const SIGQUIT: i32 = 3;
        pub const SIGILL: i32 = 4;
        pub const SIGTRAP: i32 = 5;
        pub const SIGABRT: i32 = 6;
        pub const SIGFPE: i32 = 8;
        pub const SIGKILL: i32 = 9;
        pub const SIGBUS: i32 = 10;
        pub const SIGSEGV: i32 = 11;
        pub const SIGSYS: i32 = 12;
        pub const SIGPIPE: i32 = 13;
        pub const SIGALRM: i32 = 14;
        pub const SIGTERM: i32 = 15;
        pub const SIGURG: i32 = 16;
        pub const SIGSTOP: i32 = 17;
        pub const SIGTSTP: i32 = 18;
        pub const SIGCONT: i32 = 19;
        pub const SIGCHLD: i32 = 20;
        pub const SIGTTIN: i32 = 21;
        pub const SIGTTOU: i32 = 22;
        pub const SIGIO: i32 = 23;
        pub const SIGXCPU: i32 = 24;
        pub const SIGXFSZ: i32 = 25;
        pub const SIGVTALRM: i32 = 26;
        pub const SIGPROF: i32 = 27;
        pub const SIGWINCH: i32 = 28;
        pub const SIGUSR1: i32 = 30;
        pub const SIGUSR2: i32 = 31;

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct SigAction {
            pub sa_handler: usize,
            pub sa_mask: u32,
            pub sa_flags: i32,
        }

        impl SigAction {
            pub const fn new(handler: usize, flags: i32) -> Self {
                Self {
                    sa_handler: handler,
                    sa_mask: 0,
                    sa_flags: flags,
                }
            }
        }

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct TimeVal {
            pub tv_sec: i64,
            pub tv_usec: i32,
        }

        impl TimeVal {
            pub fn from_micros(us: u64) -> Self {
                Self {
                    tv_sec: (us / 1_000_000) as i64,
                    tv_usec: (us % 1_000_000) as i32,
                }
            }
        }

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct FdSet {
            pub fds_bits: [i32; 32],
        }

        impl FdSet {
            pub const fn zeroed() -> Self {
                Self { fds_bits: [0; 32] }
            }

            #[inline]
            #[allow(dead_code)]
            pub fn set(&mut self, fd: usize) {
                if fd < 1024 {
                    self.fds_bits[fd / 32] |= 1i32 << (fd % 32);
                }
            }

            #[inline]
            #[allow(dead_code)]
            pub fn is_set(&self, fd: usize) -> bool {
                if fd < 1024 {
                    (self.fds_bits[fd / 32] & (1i32 << (fd % 32))) != 0
                } else {
                    false
                }
            }
        }

        extern "C" {
            fn __error() -> *mut i32;
        }

        #[inline]
        pub unsafe fn errno_ptr() -> *mut i32 {
            __error()
        }
    }

    #[cfg(target_os = "linux")]
    mod abi {
        pub const O_RDONLY: i32 = 0o0;
        pub const O_WRONLY: i32 = 0o1;
        pub const O_RDWR: i32 = 0o2;
        pub const O_CREAT: i32 = 0o100;
        pub const O_EXCL: i32 = 0o200;
        pub const O_TRUNC: i32 = 0o1000;
        pub const O_APPEND: i32 = 0o2000;
        pub const O_NONBLOCK: i32 = 0o4000;

        pub const F_DUPFD: i32 = 0;
        pub const F_GETFL: i32 = 3;
        pub const F_SETFL: i32 = 4;

        pub const SOL_SOCKET: i32 = 1;
        pub const SO_REUSEADDR: i32 = 2;

        pub const SA_RESTART: i32 = 0x1000_0000;

        pub const SIGHUP: i32 = 1;
        pub const SIGINT: i32 = 2;
        pub const SIGQUIT: i32 = 3;
        pub const SIGILL: i32 = 4;
        pub const SIGTRAP: i32 = 5;
        pub const SIGABRT: i32 = 6;
        pub const SIGBUS: i32 = 7;
        pub const SIGFPE: i32 = 8;
        pub const SIGKILL: i32 = 9;
        pub const SIGUSR1: i32 = 10;
        pub const SIGSEGV: i32 = 11;
        pub const SIGUSR2: i32 = 12;
        pub const SIGPIPE: i32 = 13;
        pub const SIGALRM: i32 = 14;
        pub const SIGTERM: i32 = 15;
        pub const SIGCHLD: i32 = 17;
        pub const SIGCONT: i32 = 18;
        pub const SIGSTOP: i32 = 19;
        pub const SIGTSTP: i32 = 20;
        pub const SIGTTIN: i32 = 21;
        pub const SIGTTOU: i32 = 22;
        pub const SIGURG: i32 = 23;
        pub const SIGXCPU: i32 = 24;
        pub const SIGXFSZ: i32 = 25;
        pub const SIGVTALRM: i32 = 26;
        pub const SIGPROF: i32 = 27;
        pub const SIGWINCH: i32 = 28;
        pub const SIGIO: i32 = 29;
        pub const SIGSYS: i32 = 31;

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct SigAction {
            pub sa_handler: usize,
            pub sa_mask: [u64; 16],
            pub sa_flags: i32,
            pub sa_restorer: usize,
        }

        impl SigAction {
            pub const fn new(handler: usize, flags: i32) -> Self {
                Self {
                    sa_handler: handler,
                    sa_mask: [0; 16],
                    sa_flags: flags,
                    sa_restorer: 0,
                }
            }
        }

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct TimeVal {
            pub tv_sec: isize,
            pub tv_usec: isize,
        }

        impl TimeVal {
            pub fn from_micros(us: u64) -> Self {
                Self {
                    tv_sec: (us / 1_000_000) as isize,
                    tv_usec: (us % 1_000_000) as isize,
                }
            }
        }

        const WORDS: usize = 1024 / (std::mem::size_of::<usize>() * 8);

        #[repr(C)]
        #[derive(Copy, Clone)]
        pub struct FdSet {
            pub fds_bits: [usize; WORDS],
        }

        impl FdSet {
            pub const fn zeroed() -> Self {
                Self { fds_bits: [0; WORDS] }
            }

            #[inline]
            #[allow(dead_code)]
            pub fn set(&mut self, fd: usize) {
                if fd < 1024 {
                    let bits = std::mem::size_of::<usize>() * 8;
                    self.fds_bits[fd / bits] |= 1usize << (fd % bits);
                }
            }

            #[inline]
            #[allow(dead_code)]
            pub fn is_set(&self, fd: usize) -> bool {
                if fd < 1024 {
                    let bits = std::mem::size_of::<usize>() * 8;
                    (self.fds_bits[fd / bits] & (1usize << (fd % bits))) != 0
                } else {
                    false
                }
            }
        }

        extern "C" {
            fn __errno_location() -> *mut i32;
        }

        #[inline]
        pub unsafe fn errno_ptr() -> *mut i32 {
            __errno_location()
        }
    }

    pub use self::abi::{
        F_DUPFD, F_GETFL, F_SETFL, O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR,
        O_TRUNC, O_WRONLY, SOL_SOCKET, SO_REUSEADDR,
    };

    pub const AF_UNIX: i32 = 1;
    pub const AF_INET: i32 = 2;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOCK_DGRAM: i32 = 2;
    pub const WNOHANG: i32 = 1;
    pub const SEEK_SET: i32 = 0;
    pub const SEEK_CUR: i32 = 1;
    pub const SEEK_END: i32 = 2;
    pub const SHUT_RD: i32 = 0;
    pub const SHUT_WR: i32 = 1;
    pub const SHUT_RDWR: i32 = 2;

    const SIG_DFL: usize = 0;
    const SIG_IGN: usize = 1;

    extern "C" {
        fn fork() -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn pipe(fds: *mut i32) -> i32;
        fn dup(oldfd: i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn alarm(seconds: u32) -> u32;
        fn sigaction(signum: i32, act: *const abi::SigAction, oldact: *mut abi::SigAction) -> i32;
        fn select(
            nfds: i32,
            readfds: *mut abi::FdSet,
            writefds: *mut abi::FdSet,
            exceptfds: *mut abi::FdSet,
            timeout: *mut abi::TimeVal,
        ) -> i32;
        fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn flock(fd: i32, operation: i32) -> i32;
        fn open(path: *const c_char, oflag: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
        fn close(fd: i32) -> i32;
        fn fflush(stream: *mut c_void) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
        fn shutdown(fd: i32, how: i32) -> i32;
        fn send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
        fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    }

    static PENDING_SIGNALS: AtomicU64 = AtomicU64::new(0);

    extern "C" fn rust_sig_handler(sig: i32) {
        if sig > 0 && (sig as u32) < 64 {
            PENDING_SIGNALS.fetch_or(1u64 << (sig as u32), Ordering::SeqCst);
        }
    }

    #[inline]
    pub fn os_last_errno() -> i32 {
        unsafe { *abi::errno_ptr() }
    }

    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    pub fn os_flush_stdio() {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        unsafe {
            fflush(std::ptr::null_mut());
        }
    }

    pub fn os_fork() -> Result<i32, i32> {
        os_flush_stdio();
        let pid = unsafe { fork() };
        if pid < 0 {
            Err(os_last_errno())
        } else {
            if pid == 0 {
                PENDING_SIGNALS.store(0, Ordering::SeqCst);
            }
            Ok(pid)
        }
    }

    pub fn os_waitpid(pid: i32, flags: i32) -> Result<(i32, i32), i32> {
        let mut status: i32 = 0;
        let ret = unsafe { waitpid(pid, &mut status, flags) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            Ok((ret, status))
        }
    }

    pub fn os_pipe() -> Result<(i32, i32), i32> {
        let mut fds = [0i32; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            Ok((fds[0], fds[1]))
        }
    }

    pub fn os_dup(oldfd: i32) -> Result<i32, i32> {
        let fd = unsafe { dup(oldfd) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            Ok(fd)
        }
    }

    pub fn os_dup2(oldfd: i32, newfd: i32) -> Result<(), i32> {
        if unsafe { dup2(oldfd, newfd) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_fcntl_dupfd(fd: i32, min_fd: i32) -> Result<i32, i32> {
        let ret = unsafe { fcntl(fd, F_DUPFD, min_fd) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            Ok(ret)
        }
    }

    pub fn os_flock(fd: i32, op: i32) -> Result<(), i32> {
        if unsafe { flock(fd, op) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_kill(pid: i32, sig: i32) -> Result<(), i32> {
        if unsafe { kill(pid, sig) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_alarm(secs: u32) -> u32 {
        unsafe { alarm(secs) }
    }

    pub fn os_install_sig_handler(sig: i32, ignore: bool, default: bool) -> Result<(), i32> {
        let handler = if default {
            SIG_DFL
        } else if ignore {
            SIG_IGN
        } else {
            rust_sig_handler as *const () as usize
        };
        let flags = if default || ignore || sig == abi::SIGALRM {
            0
        } else {
            abi::SA_RESTART
        };
        let act = abi::SigAction::new(handler, flags);
        if unsafe { sigaction(sig, &act, std::ptr::null_mut()) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline]
    pub fn take_pending_signals() -> u64 {
        PENDING_SIGNALS.swap(0, Ordering::SeqCst)
    }

    #[inline]
    pub fn has_pending_signals() -> bool {
        PENDING_SIGNALS.load(Ordering::Relaxed) != 0
    }

    pub fn sig_name_to_num(name: &str) -> Option<i32> {
        let trimmed = name.trim();
        if let Ok(n) = trimmed.parse::<i32>() {
            if (0..64).contains(&n) {
                return Some(n);
            }
            return None;
        }
        let s = trimmed.strip_prefix("SIG").unwrap_or(trimmed);
        Some(match s {
            "ZERO" => 0,
            "HUP" => abi::SIGHUP,
            "INT" => abi::SIGINT,
            "QUIT" => abi::SIGQUIT,
            "ILL" => abi::SIGILL,
            "TRAP" => abi::SIGTRAP,
            "ABRT" | "IOT" => abi::SIGABRT,
            "BUS" => abi::SIGBUS,
            "FPE" => abi::SIGFPE,
            "KILL" => abi::SIGKILL,
            "USR1" => abi::SIGUSR1,
            "SEGV" => abi::SIGSEGV,
            "USR2" => abi::SIGUSR2,
            "PIPE" => abi::SIGPIPE,
            "ALRM" => abi::SIGALRM,
            "TERM" => abi::SIGTERM,
            "CHLD" | "CLD" => abi::SIGCHLD,
            "CONT" => abi::SIGCONT,
            "STOP" => abi::SIGSTOP,
            "TSTP" => abi::SIGTSTP,
            "TTIN" => abi::SIGTTIN,
            "TTOU" => abi::SIGTTOU,
            "URG" => abi::SIGURG,
            "XCPU" => abi::SIGXCPU,
            "XFSZ" => abi::SIGXFSZ,
            "VTALRM" => abi::SIGVTALRM,
            "PROF" => abi::SIGPROF,
            "WINCH" => abi::SIGWINCH,
            "IO" | "POLL" => abi::SIGIO,
            "SYS" => abi::SIGSYS,
            _ => return None,
        })
    }

    pub fn sig_num_to_name(num: i32) -> Option<&'static str> {
        Some(match num {
            0 => "ZERO",
            abi::SIGHUP => "HUP",
            abi::SIGINT => "INT",
            abi::SIGQUIT => "QUIT",
            abi::SIGILL => "ILL",
            abi::SIGTRAP => "TRAP",
            abi::SIGABRT => "ABRT",
            abi::SIGBUS => "BUS",
            abi::SIGFPE => "FPE",
            abi::SIGKILL => "KILL",
            abi::SIGUSR1 => "USR1",
            abi::SIGSEGV => "SEGV",
            abi::SIGUSR2 => "USR2",
            abi::SIGPIPE => "PIPE",
            abi::SIGALRM => "ALRM",
            abi::SIGTERM => "TERM",
            abi::SIGCHLD => "CHLD",
            abi::SIGCONT => "CONT",
            abi::SIGSTOP => "STOP",
            abi::SIGTSTP => "TSTP",
            abi::SIGTTIN => "TTIN",
            abi::SIGTTOU => "TTOU",
            abi::SIGURG => "URG",
            abi::SIGXCPU => "XCPU",
            abi::SIGXFSZ => "XFSZ",
            abi::SIGVTALRM => "VTALRM",
            abi::SIGPROF => "PROF",
            abi::SIGWINCH => "WINCH",
            abi::SIGIO => "IO",
            abi::SIGSYS => "SYS",
            _ => return None,
        })
    }

    #[inline]
    fn encode_fd_set(slice: &[u8], max_fd: usize) -> abi::FdSet {
        let mut set = abi::FdSet::zeroed();
        let nbytes = max_fd.min(1024).div_ceil(8).min(slice.len());
        #[cfg(target_endian = "little")]
        {
            // SAFETY: FdSet is a plain POD array of 128 bytes of little-endian bitmask matching Perl vec(..., 1).
            let dst = unsafe {
                std::slice::from_raw_parts_mut(
                    set.fds_bits.as_mut_ptr() as *mut u8,
                    std::mem::size_of_val(&set.fds_bits),
                )
            };
            let copy_len = nbytes.min(dst.len());
            dst[..copy_len].copy_from_slice(&slice[..copy_len]);
            let rem = max_fd.min(1024) % 8;
            if rem != 0 && copy_len > 0 && copy_len == max_fd.min(1024).div_ceil(8) {
                dst[copy_len - 1] &= (1u8 << rem) - 1;
            }
            set
        }
        #[cfg(not(target_endian = "little"))]
        {
            let limit = max_fd.min(1024);
            for (bi, &b) in slice[..nbytes].iter().enumerate() {
                if b == 0 {
                    continue;
                }
                let mut m = b;
                let base = bi * 8;
                while m != 0 {
                    let tz = m.trailing_zeros() as usize;
                    let fd = base + tz;
                    if fd < limit {
                        set.set(fd);
                    }
                    m &= m - 1;
                }
            }
            set
        }
    }

    #[inline]
    fn decode_fd_set(set: &abi::FdSet, slice: &mut [u8], max_fd: usize) {
        #[cfg(target_endian = "little")]
        {
            let nbytes = max_fd.min(1024).div_ceil(8).min(slice.len());
            let src = unsafe {
                std::slice::from_raw_parts(
                    set.fds_bits.as_ptr() as *const u8,
                    std::mem::size_of_val(&set.fds_bits),
                )
            };
            let copy_len = nbytes.min(src.len());
            slice[..copy_len].copy_from_slice(&src[..copy_len]);
            if copy_len < slice.len() {
                slice[copy_len..].fill(0);
            }
        }
        #[cfg(not(target_endian = "little"))]
        {
            slice.fill(0);
            let limit = max_fd.min(1024).min(slice.len().saturating_mul(8));
            for fd in 0..limit {
                if set.is_set(fd) {
                    slice[fd / 8] |= 1u8 << (fd % 8);
                }
            }
        }
    }

    pub fn os_select(
        nfds: i32,
        mut r: Option<&mut [u8]>,
        mut w: Option<&mut [u8]>,
        mut e: Option<&mut [u8]>,
        timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        let clamped_nfds = nfds.clamp(0, 1024);
        let max_fd = clamped_nfds as usize;
        let mut r_set = r.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut w_set = w.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut e_set = e.as_ref().map(|s| encode_fd_set(s, max_fd));
        let mut tv = timeout_us.map(abi::TimeVal::from_micros);

        let r_ptr = r_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let w_ptr = w_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let e_ptr = e_set.as_mut().map_or(std::ptr::null_mut(), |s| s as *mut _);
        let tv_ptr = tv.as_mut().map_or(std::ptr::null_mut(), |t| t as *mut _);

        let ret = unsafe { select(clamped_nfds, r_ptr, w_ptr, e_ptr, tv_ptr) };
        if ret < 0 {
            return Err(os_last_errno());
        }
        if let (Some(slice), Some(set)) = (r.as_deref_mut(), r_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        if let (Some(slice), Some(set)) = (w.as_deref_mut(), w_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        if let (Some(slice), Some(set)) = (e.as_deref_mut(), e_set.as_ref()) {
            decode_fd_set(set, slice, max_fd);
        }
        Ok(ret)
    }

    pub fn os_socketpair(domain: i32, ty: i32, proto: i32) -> Result<(i32, i32), i32> {
        let mut sv = [0i32; 2];
        if unsafe { socketpair(domain, ty, proto, sv.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            Ok((sv[0], sv[1]))
        }
    }

    pub fn os_set_nonblock(fd: i32, nonblock: bool) -> Result<(), i32> {
        let flags = unsafe { fcntl(fd, F_GETFL, 0) };
        if flags < 0 {
            return Err(os_last_errno());
        }
        let new_flags = if nonblock {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        if unsafe { fcntl(fd, F_SETFL, new_flags) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_open_fd(path: &str, flags: i32, mode: u32) -> Result<i32, i32> {
        let cpath = CString::new(path).map_err(|_| 22)?;
        let fd = unsafe { open(cpath.as_ptr(), flags, mode) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            Ok(fd)
        }
    }

    pub fn os_read_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_write_fd(fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let n = unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_lseek_fd(fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        let pos = unsafe { lseek(fd, offset, whence) };
        if pos < 0 {
            Err(os_last_errno())
        } else {
            Ok(pos as u64)
        }
    }

    pub fn os_close_fd(fd: i32) -> Result<(), i32> {
        if unsafe { close(fd) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_setsockopt_int(fd: i32, level: i32, optname: i32, val: i32) -> Result<(), i32> {
        if unsafe {
            setsockopt(
                fd,
                level,
                optname,
                &val as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            )
        } < 0
        {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_getsockopt_int(fd: i32, level: i32, optname: i32) -> Result<i32, i32> {
        let mut val: i32 = 0;
        let mut len: u32 = std::mem::size_of::<i32>() as u32;
        if unsafe {
            getsockopt(
                fd,
                level,
                optname,
                &mut val as *mut i32 as *mut c_void,
                &mut len,
            )
        } < 0
        {
            Err(os_last_errno())
        } else {
            Ok(val)
        }
    }

    pub fn os_shutdown_fd(fd: i32, how: i32) -> Result<(), i32> {
        if unsafe { shutdown(fd, how) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    pub fn os_send_fd(fd: i32, buf: &[u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { send(fd, buf.as_ptr() as *const c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_recv_fd(fd: i32, buf: &mut [u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if !(secs.is_finite() && secs > 0.0) {
            return 0.0;
        }
        let target = Duration::from_secs_f64(secs);
        let chunk = Duration::from_millis(25);
        let start = Instant::now();
        loop {
            if has_pending_signals() {
                break;
            }
            let elapsed = start.elapsed();
            if elapsed >= target {
                break;
            }
            let rem = target - elapsed;
            std::thread::sleep(rem.min(chunk));
        }
        start.elapsed().as_secs_f64()
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
mod posix_imp {
    pub const O_RDONLY: i32 = 0x0000;
    pub const O_WRONLY: i32 = 0x0001;
    pub const O_RDWR: i32 = 0x0002;
    pub const O_CREAT: i32 = 0x0100;
    pub const O_EXCL: i32 = 0x0400;
    pub const O_TRUNC: i32 = 0x0200;
    pub const O_APPEND: i32 = 0x0008;
    pub const O_NONBLOCK: i32 = 0x0800;

    pub const F_DUPFD: i32 = 0;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;

    pub const AF_UNIX: i32 = 1;
    pub const AF_INET: i32 = 2;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOCK_DGRAM: i32 = 2;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_REUSEADDR: i32 = 0x0004;
    pub const WNOHANG: i32 = 1;
    pub const SEEK_SET: i32 = 0;
    pub const SEEK_CUR: i32 = 1;
    pub const SEEK_END: i32 = 2;
    pub const SHUT_RD: i32 = 0;
    pub const SHUT_WR: i32 = 1;
    pub const SHUT_RDWR: i32 = 2;

    const ENOSYS_ERR: i32 = 38;

    #[inline]
    pub fn os_last_errno() -> i32 {
        ENOSYS_ERR
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub fn os_strerror(errno: i32) -> String {
        format!("OS error {errno}")
    }

    pub fn os_flush_stdio() {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
        }
    }

    pub fn os_fork() -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_waitpid(_pid: i32, _flags: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_pipe() -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_dup(_oldfd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_dup2(_oldfd: i32, _newfd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_fcntl_dupfd(_fd: i32, _min_fd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_flock(_fd: i32, _op: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_kill(_pid: i32, _sig: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_alarm(_secs: u32) -> u32 {
        0
    }

    pub fn os_install_sig_handler(_sig: i32, _ignore: bool, _default: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline]
    pub fn take_pending_signals() -> u64 {
        0
    }

    #[inline]
    pub fn has_pending_signals() -> bool {
        false
    }

    pub fn sig_name_to_num(_name: &str) -> Option<i32> {
        None
    }

    pub fn sig_num_to_name(_num: i32) -> Option<&'static str> {
        None
    }

    pub fn os_select(
        _nfds: i32,
        _r: Option<&mut [u8]>,
        _w: Option<&mut [u8]>,
        _e: Option<&mut [u8]>,
        _timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_socketpair(_domain: i32, _ty: i32, _proto: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_set_nonblock(_fd: i32, _nonblock: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_open_fd(_path: &str, _flags: i32, _mode: u32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_read_fd(_fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_write_fd(_fd: i32, _buf: &[u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_lseek_fd(_fd: i32, _offset: i64, _whence: i32) -> Result<u64, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_close_fd(_fd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_setsockopt_int(_fd: i32, _level: i32, _optname: i32, _val: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_getsockopt_int(_fd: i32, _level: i32, _optname: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_shutdown_fd(_fd: i32, _how: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_send_fd(_fd: i32, _buf: &[u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_recv_fd(_fd: i32, _buf: &mut [u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if secs > 0.0 && secs.is_finite() {
            super::sleep_secs(secs);
            return secs;
        }
        0.0
    }
}

pub use posix_imp::{
    has_pending_signals, os_alarm, os_close_fd, os_dup, os_dup2, os_fcntl_dupfd, os_flock,
    os_flush_stdio,
    os_fork, os_getsockopt_int, os_install_sig_handler, os_kill, os_last_errno, os_lseek_fd,
    os_open_fd, os_pipe, os_read_fd, os_recv_fd, os_select, os_send_fd, os_set_nonblock,
    os_setsockopt_int, os_shutdown_fd, os_sleep_interruptible, os_socketpair, os_strerror,
    os_waitpid, os_write_fd, sig_name_to_num, sig_num_to_name, take_pending_signals, AF_INET,
    AF_UNIX, F_DUPFD, F_GETFL, F_SETFL, O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_DGRAM,
    SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR, WNOHANG,
};
