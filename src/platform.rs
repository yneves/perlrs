//! Platform abstractions so `perlrs` compiles cleanly on macOS, Linux, Windows, and `wasm32-unknown-unknown`.

#[cfg(not(target_arch = "wasm32"))]
mod time_imp {
    use std::time::{SystemTime, UNIX_EPOCH};

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs_f64() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_nanos() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (d.as_secs() as i64, d.subsec_micros() as i64)
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn sleep_secs(secs: f64) {
        if secs > 0.0 {
            if let Ok(dur) = std::time::Duration::try_from_secs_f64(secs) {
                std::thread::sleep(dur);
            } else if secs.is_sign_positive() {
                std::thread::sleep(std::time::Duration::MAX);
            }
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    fn now_ms() -> f64 {
        unsafe { perlrs_now_ms() }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs_f64() -> f64 {
        now_ms() / 1000.0
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs() -> i64 {
        (now_ms() / 1000.0).floor() as i64
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_nanos() -> u64 {
        let ms = now_ms();
        if ms.is_finite() && ms > 0.0 {
            (ms * 1_000_000.0) as u64
        } else {
            1
        }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn unix_time_secs_micros() -> (i64, i64) {
        let ms = now_ms().max(0.0);
        let secs = (ms / 1000.0).floor() as i64;
        let micros = ((ms - (secs as f64) * 1000.0) * 1000.0).floor() as i64;
        (secs, micros.clamp(0, 999_999))
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn sleep_secs(_secs: f64) {
        // Non-blocking no-op on browser/WASM main or worker thread.
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub fn from_micros(us: u64) -> Self {
                Self {
                    tv_sec: (us / 1_000_000).min(i64::MAX as u64) as i64,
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub const fn zeroed() -> Self {
                Self { fds_bits: [0; 32] }
            }

            #[inline]
            #[allow(dead_code)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub fn set(&mut self, fd: usize) {
                if fd < 1024 {
                    self.fds_bits[fd / 32] |= 1i32 << (fd % 32);
                }
            }

            #[inline]
            #[allow(dead_code)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

        #[inline(never)]
        #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub fn from_micros(us: u64) -> Self {
                Self {
                    tv_sec: (us / 1_000_000).min(isize::MAX as u64) as isize,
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
            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub const fn zeroed() -> Self {
                Self { fds_bits: [0; WORDS] }
            }

            #[inline]
            #[allow(dead_code)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            pub fn set(&mut self, fd: usize) {
                if fd < 1024 {
                    let bits = std::mem::size_of::<usize>() * 8;
                    self.fds_bits[fd / bits] |= 1usize << (fd % bits);
                }
            }

            #[inline]
            #[allow(dead_code)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

        #[inline(never)]
        #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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
        fn getuid() -> u32;
        fn geteuid() -> u32;
    }

    static PENDING_SIGNALS: AtomicU64 = AtomicU64::new(0);

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    extern "C" fn rust_sig_handler(sig: i32) {
        if sig > 0 && (sig as u32) < 64 {
            PENDING_SIGNALS.fetch_or(1u64 << (sig as u32), Ordering::SeqCst);
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_last_errno() -> i32 {
        unsafe { *abi::errno_ptr() }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_set_last_errno(e: i32) {
        unsafe {
            *abi::errno_ptr() = e;
        }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_getuid() -> u32 {
        unsafe { getuid() }
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_geteuid() -> u32 {
        unsafe { geteuid() }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_flush_stdio() {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        unsafe {
            fflush(std::ptr::null_mut());
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_waitpid(pid: i32, flags: i32) -> Result<(i32, i32), i32> {
        let mut status: i32 = 0;
        let ret = unsafe { waitpid(pid, &mut status, flags) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            Ok((ret, status))
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_pipe() -> Result<(i32, i32), i32> {
        let mut fds = [0i32; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok((fds[0], fds[1]))
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_dup(oldfd: i32) -> Result<i32, i32> {
        let fd = unsafe { dup(oldfd) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(fd)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_dup2(oldfd: i32, newfd: i32) -> Result<(), i32> {
        if unsafe { dup2(oldfd, newfd) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(())
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_set_cloexec(fd: i32, cloexec: bool) {
        const F_SETFD: i32 = 2;
        const FD_CLOEXEC: i32 = 1;
        unsafe {
            let _ = fcntl(fd, F_SETFD, if cloexec { FD_CLOEXEC } else { 0 });
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_fcntl_dupfd(fd: i32, min_fd: i32) -> Result<i32, i32> {
        let ret = unsafe { fcntl(fd, F_DUPFD, min_fd) };
        if ret < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(ret)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_flock(fd: i32, op: i32) -> Result<(), i32> {
        if unsafe { flock(fd, op) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_kill(pid: i32, sig: i32) -> Result<(), i32> {
        if unsafe { kill(pid, sig) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_alarm(secs: u32) -> u32 {
        unsafe { alarm(secs) }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn take_pending_signals() -> u64 {
        PENDING_SIGNALS.swap(0, Ordering::SeqCst)
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn has_pending_signals() -> bool {
        PENDING_SIGNALS.load(Ordering::Relaxed) != 0
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    static FD_CHANGE_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn notify_fd_changed() {
        FD_CHANGE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(target_os = "macos")]
    mod macos_kq {
        use std::cell::RefCell;
        use std::ffi::c_void;

        #[repr(C)]
        #[derive(Copy, Clone)]
        struct Kevent {
            ident: usize,
            filter: i16,
            flags: u16,
            fflags: u32,
            data: isize,
            udata: *mut c_void,
        }

        #[repr(C)]
        #[derive(Copy, Clone)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }

        const EVFILT_READ: i16 = -1;
        const EVFILT_WRITE: i16 = -2;
        const EV_ADD: u16 = 0x0001;
        const EV_DELETE: u16 = 0x0002;
        const EV_ENABLE: u16 = 0x0004;
        const EV_ERROR: u16 = 0x4000;
        const F_SETFD: i32 = 2;
        const FD_CLOEXEC: i32 = 1;
        const SO_TYPE: i32 = 0x1008;

        extern "C" {
            fn kqueue() -> i32;
            fn kevent(
                kq: i32,
                changelist: *const Kevent,
                nchanges: i32,
                eventlist: *mut Kevent,
                nevents: i32,
                timeout: *const Timespec,
            ) -> i32;
            fn close(fd: i32) -> i32;
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            fn getpid() -> i32;
        }

        struct KqCache {
            kq: i32,
            pid: i32,
            epoch: u64,
            reg_r: [u64; 8],
            reg_w: [u64; 8],
        }

        impl KqCache {
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            const fn new() -> Self {
                Self {
                    kq: -1,
                    pid: 0,
                    epoch: 0,
                    reg_r: [0; 8],
                    reg_w: [0; 8],
                }
            }

            #[inline(never)]
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            fn reset(&mut self, cur_pid: i32, cur_epoch: u64) -> bool {
                if self.kq >= 0 && self.pid == cur_pid {
                    unsafe {
                        close(self.kq);
                    }
                }
                let fd = unsafe { kqueue() };
                if fd < 0 {
                    self.kq = -1;
                    return false;
                }
                unsafe {
                    fcntl(fd, F_SETFD, FD_CLOEXEC);
                }
                self.kq = fd;
                self.pid = cur_pid;
                self.epoch = cur_epoch;
                self.reg_r = [0; 8];
                self.reg_w = [0; 8];
                true
            }
        }

        impl Drop for KqCache {
            #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
            fn drop(&mut self) {
                if self.kq >= 0 && unsafe { getpid() } == self.pid {
                    unsafe {
                        close(self.kq);
                    }
                }
            }
        }

        thread_local! {
            static KQ_CACHE: RefCell<KqCache> = const { RefCell::new(KqCache::new()) };
        }

        #[inline(never)]
        #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
        fn read_mask_words(slice: Option<&[u8]>, max_fd: usize) -> [u64; 8] {
            let mut words = [0u64; 8];
            let Some(s) = slice else {
                return words;
            };
            let nbytes = ((max_fd + 7) >> 3).min(s.len()).min(64);
            if nbytes == 0 {
                return words;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    s.as_ptr(),
                    words.as_mut_ptr() as *mut u8,
                    nbytes,
                );
            }
            let rem_bits = max_fd & 63;
            let full_words = max_fd >> 6;
            if full_words < 8 {
                if rem_bits > 0 {
                    words[full_words] &= (1u64 << rem_bits) - 1;
                    for w in &mut words[full_words + 1..] {
                        *w = 0;
                    }
                } else {
                    for w in &mut words[full_words..] {
                        *w = 0;
                    }
                }
            }
            words
        }

        #[inline(never)]
        #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
        pub fn try_select_kqueue(
            max_fd: usize,
            r: Option<&mut [u8]>,
            w: Option<&mut [u8]>,
            timeout_us: Option<u64>,
        ) -> Option<Result<i32, i32>> {
            if max_fd == 0 || max_fd > 512 {
                return None;
            }
            let req_r = read_mask_words(r.as_deref(), max_fd);
            let req_w = read_mask_words(w.as_deref(), max_fd);
            let total_filters: u32 = req_r.iter().map(|x| x.count_ones()).sum::<u32>()
                + req_w.iter().map(|x| x.count_ones()).sum::<u32>();
            if total_filters == 0 || total_filters > 128 {
                return None;
            }

            let cur_pid = unsafe { getpid() };
            let cur_epoch = super::FD_CHANGE_EPOCH.load(std::sync::atomic::Ordering::Relaxed);

            KQ_CACHE.with(|cell| {
                let mut cache = cell.borrow_mut();
                if cache.kq < 0 || cache.pid != cur_pid || cache.epoch != cur_epoch {
                    if !cache.reset(cur_pid, cur_epoch) {
                        return None;
                    }
                }

                let mut changes = [Kevent {
                    ident: 0,
                    filter: 0,
                    flags: 0,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                }; 64];
                let mut nchanges = 0usize;

                let nwords = ((max_fd + 63) >> 6).min(8);
                for wi in 0..8 {
                    let nr = if wi < nwords { req_r[wi] } else { 0 };
                    let mut diff_r = nr ^ cache.reg_r[wi];
                    while diff_r != 0 {
                        if nchanges >= changes.len() {
                            return None;
                        }
                        let bit = diff_r.trailing_zeros() as usize;
                        diff_r &= diff_r - 1;
                        let fd = (wi << 6) | bit;
                        let add = ((nr >> bit) & 1) != 0;
                        if add && super::os_getsockopt_int(fd as i32, super::SOL_SOCKET, SO_TYPE).is_err() {
                            return None;
                        }
                        changes[nchanges] = Kevent {
                            ident: fd,
                            filter: EVFILT_READ,
                            flags: if add { EV_ADD | EV_ENABLE } else { EV_DELETE },
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        nchanges += 1;
                    }
                    let nw = if wi < nwords { req_w[wi] } else { 0 };
                    let mut diff_w = nw ^ cache.reg_w[wi];
                    while diff_w != 0 {
                        if nchanges >= changes.len() {
                            return None;
                        }
                        let bit = diff_w.trailing_zeros() as usize;
                        diff_w &= diff_w - 1;
                        let fd = (wi << 6) | bit;
                        let add = ((nw >> bit) & 1) != 0;
                        if add && super::os_getsockopt_int(fd as i32, super::SOL_SOCKET, SO_TYPE).is_err() {
                            return None;
                        }
                        changes[nchanges] = Kevent {
                            ident: fd,
                            filter: EVFILT_WRITE,
                            flags: if add { EV_ADD | EV_ENABLE } else { EV_DELETE },
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        nchanges += 1;
                    }
                }

                let ts = timeout_us.map(|us| Timespec {
                    tv_sec: (us / 1_000_000).min(i64::MAX as u64) as i64,
                    tv_nsec: ((us % 1_000_000) * 1_000) as i64,
                });
                let ts_ptr = ts.as_ref().map_or(std::ptr::null(), |t| t as *const Timespec);
                let ch_ptr = if nchanges > 0 {
                    changes.as_ptr()
                } else {
                    std::ptr::null()
                };

                let mut events = [Kevent {
                    ident: 0,
                    filter: 0,
                    flags: 0,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                }; 128];

                let ret = unsafe {
                    kevent(
                        cache.kq,
                        ch_ptr,
                        nchanges as i32,
                        events.as_mut_ptr(),
                        events.len() as i32,
                        ts_ptr,
                    )
                };
                if ret < 0 {
                    let err = super::os_last_errno();
                    if nchanges > 0 {
                        // Registration state may be partially updated; force clean rebuild next call.
                        cache.epoch = 0;
                    }
                    return Some(Err(err));
                }

                let count = ret as usize;
                let mut had_err = false;
                for ev in &events[..count] {
                    if (ev.flags & EV_ERROR) != 0 && ev.data != 0 {
                        had_err = true;
                        break;
                    }
                }
                if had_err {
                    // Non-kqueueable fd or EBADF: reset cache and fall back to POSIX select(2).
                    cache.epoch = 0;
                    return None;
                }

                cache.reg_r = req_r;
                cache.reg_w = req_w;

                if let Some(rs) = r {
                    rs.fill(0);
                    if let Some(ws) = w {
                        ws.fill(0);
                        let mut nready = 0i32;
                        for ev in &events[..count] {
                            let fd = ev.ident;
                            let byte_idx = fd >> 3;
                            let bit = 1u8 << (fd & 7);
                            if ev.filter == EVFILT_READ && byte_idx < rs.len() {
                                if (rs[byte_idx] & bit) == 0 {
                                    rs[byte_idx] |= bit;
                                    nready += 1;
                                }
                            } else if ev.filter == EVFILT_WRITE && byte_idx < ws.len() {
                                if (ws[byte_idx] & bit) == 0 {
                                    ws[byte_idx] |= bit;
                                    nready += 1;
                                }
                            }
                        }
                        return Some(Ok(nready));
                    } else {
                        let mut nready = 0i32;
                        for ev in &events[..count] {
                            if ev.filter == EVFILT_READ {
                                let fd = ev.ident;
                                let byte_idx = fd >> 3;
                                let bit = 1u8 << (fd & 7);
                                if byte_idx < rs.len() && (rs[byte_idx] & bit) == 0 {
                                    rs[byte_idx] |= bit;
                                    nready += 1;
                                }
                            }
                        }
                        return Some(Ok(nready));
                    }
                } else if let Some(ws) = w {
                    ws.fill(0);
                    let mut nready = 0i32;
                    for ev in &events[..count] {
                        if ev.filter == EVFILT_WRITE {
                            let fd = ev.ident;
                            let byte_idx = fd >> 3;
                            let bit = 1u8 << (fd & 7);
                            if byte_idx < ws.len() && (ws[byte_idx] & bit) == 0 {
                                ws[byte_idx] |= bit;
                                nready += 1;
                            }
                        }
                    }
                    return Some(Ok(nready));
                }
                Some(Ok(0))
            })
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_select(
        nfds: i32,
        mut r: Option<&mut [u8]>,
        mut w: Option<&mut [u8]>,
        mut e: Option<&mut [u8]>,
        timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        let clamped_nfds = nfds.clamp(0, 1024);
        let max_fd = clamped_nfds as usize;
        #[cfg(target_os = "macos")]
        if e.is_none() && max_fd > 0 && max_fd <= 512 {
            if let Some(res) = macos_kq::try_select_kqueue(
                max_fd,
                r.as_deref_mut(),
                w.as_deref_mut(),
                timeout_us,
            ) {
                return res;
            }
        }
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

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_socketpair(domain: i32, ty: i32, proto: i32) -> Result<(i32, i32), i32> {
        let mut sv = [0i32; 2];
        if unsafe { socketpair(domain, ty, proto, sv.as_mut_ptr()) } < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok((sv[0], sv[1]))
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_open_fd(path: &str, flags: i32, mode: u32) -> Result<i32, i32> {
        let cpath = CString::new(path).map_err(|_| 22)?;
        let fd = unsafe { open(cpath.as_ptr(), flags, mode) };
        if fd < 0 {
            Err(os_last_errno())
        } else {
            notify_fd_changed();
            Ok(fd)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_read_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_write_fd(fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let n = unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_lseek_fd(fd: i32, offset: i64, whence: i32) -> Result<u64, i32> {
        let pos = unsafe { lseek(fd, offset, whence) };
        if pos < 0 {
            Err(os_last_errno())
        } else {
            Ok(pos as u64)
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_close_fd(fd: i32) -> Result<(), i32> {
        notify_fd_changed();
        if unsafe { close(fd) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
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

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_shutdown_fd(fd: i32, how: i32) -> Result<(), i32> {
        if unsafe { shutdown(fd, how) } < 0 {
            Err(os_last_errno())
        } else {
            Ok(())
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_send_fd(fd: i32, buf: &[u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { send(fd, buf.as_ptr() as *const c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_recv_fd(fd: i32, buf: &mut [u8], flags: i32) -> Result<usize, i32> {
        let n = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), flags) };
        if n < 0 {
            Err(os_last_errno())
        } else {
            Ok(n as usize)
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if !(secs.is_finite() && secs > 0.0) {
            return 0.0;
        }
        let target = Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX);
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

    #[repr(C)]
    struct CTm {
        tm_sec: i32,
        tm_min: i32,
        tm_hour: i32,
        tm_mday: i32,
        tm_mon: i32,
        tm_year: i32,
        tm_wday: i32,
        tm_yday: i32,
        tm_isdst: i32,
        tm_gmtoff: isize,
        tm_zone: *const c_char,
    }

    #[cfg(target_pointer_width = "32")]
    type CTime = i32;
    #[cfg(target_pointer_width = "64")]
    type CTime = i64;

    extern "C" {
        fn tzset();
        fn localtime_r(timep: *const CTime, result: *mut CTm) -> *mut CTm;
    }

    static TZ_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct TzGuard {
        prev: Option<std::ffi::OsString>,
        changed: bool,
    }

    impl Drop for TzGuard {
        #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
        fn drop(&mut self) {
            if self.changed {
                match self.prev.take() {
                    Some(old) => std::env::set_var("TZ", old),
                    None => std::env::remove_var("TZ"),
                }
                unsafe {
                    tzset();
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_localtime_r_with_tz(
        secs: i64,
        tz_opt: Option<&str>,
    ) -> Option<(i64, i64, i64, i64, i64, i64, i64, i64, i64)> {
        let t = CTime::try_from(secs).ok()?;
        let tz_sanitized = tz_opt.map(|tz| tz.split('\0').next().unwrap_or(""));
        let _guard = TZ_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_tz = std::env::var_os("TZ");
        let changed = prev_tz.as_deref() != tz_sanitized.map(std::ffi::OsStr::new);
        let _tz_guard = TzGuard {
            prev: prev_tz,
            changed,
        };
        if changed {
            match tz_sanitized {
                Some(tz) => std::env::set_var("TZ", tz),
                None => std::env::remove_var("TZ"),
            }
        }
        unsafe {
            tzset();
            let mut out = std::mem::zeroed::<CTm>();
            let p = localtime_r(&t as *const CTime, &mut out as *mut CTm);
            if p.is_null() {
                None
            } else {
                Some((
                    out.tm_sec as i64,
                    out.tm_min as i64,
                    out.tm_hour as i64,
                    out.tm_mday as i64,
                    out.tm_mon as i64,
                    out.tm_year as i64,
                    out.tm_wday as i64,
                    out.tm_yday as i64,
                    out.tm_isdst as i64,
                ))
            }
        }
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

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_last_errno() -> i32 {
        ENOSYS_ERR
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_set_last_errno(_e: i32) {}

    #[cfg(not(target_arch = "wasm32"))]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_strerror(errno: i32) -> String {
        let msg = std::io::Error::from_raw_os_error(errno).to_string();
        if let Some((prefix, _)) = msg.rsplit_once(" (os error ") {
            prefix.to_owned()
        } else {
            msg
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_strerror(errno: i32) -> String {
        format!("OS error {errno}")
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_flush_stdio() {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
        }
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_fork() -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_waitpid(_pid: i32, _flags: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_pipe() -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_dup(_oldfd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_dup2(_oldfd: i32, _newfd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_set_cloexec(_fd: i32, _cloexec: bool) {}

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_fcntl_dupfd(_fd: i32, _min_fd: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_flock(_fd: i32, _op: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_kill(_pid: i32, _sig: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_alarm(_secs: u32) -> u32 {
        0
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_install_sig_handler(_sig: i32, _ignore: bool, _default: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn take_pending_signals() -> u64 {
        0
    }

    #[inline]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn has_pending_signals() -> bool {
        false
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn sig_name_to_num(_name: &str) -> Option<i32> {
        None
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn sig_num_to_name(_num: i32) -> Option<&'static str> {
        None
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_select(
        _nfds: i32,
        _r: Option<&mut [u8]>,
        _w: Option<&mut [u8]>,
        _e: Option<&mut [u8]>,
        _timeout_us: Option<u64>,
    ) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_socketpair(_domain: i32, _ty: i32, _proto: i32) -> Result<(i32, i32), i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_set_nonblock(_fd: i32, _nonblock: bool) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_open_fd(_path: &str, _flags: i32, _mode: u32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_read_fd(_fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_io,regular,pure_instructions")]
    pub fn os_write_fd(_fd: i32, _buf: &[u8]) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_lseek_fd(_fd: i32, _offset: i64, _whence: i32) -> Result<u64, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_compile,regular,pure_instructions")]
    pub fn notify_fd_changed() {}

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_close_fd(_fd: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_setsockopt_int(_fd: i32, _level: i32, _optname: i32, _val: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_getsockopt_int(_fd: i32, _level: i32, _optname: i32) -> Result<i32, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_shutdown_fd(_fd: i32, _how: i32) -> Result<(), i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_send_fd(_fd: i32, _buf: &[u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_recv_fd(_fd: i32, _buf: &mut [u8], _flags: i32) -> Result<usize, i32> {
        Err(ENOSYS_ERR)
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_sleep_interruptible(secs: f64) -> f64 {
        if secs > 0.0 && secs.is_finite() {
            super::sleep_secs(secs);
            return secs;
        }
        0.0
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_getuid() -> u32 { 0 }
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_geteuid() -> u32 { 0 }
    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_sys_c,regular,pure_instructions")]
    pub fn os_localtime_r_with_tz(
        _secs: i64,
        _tz_opt: Option<&str>,
    ) -> Option<(i64, i64, i64, i64, i64, i64, i64, i64, i64)> {
        None
    }
}

pub use posix_imp::{
    has_pending_signals, notify_fd_changed, os_alarm, os_close_fd, os_dup, os_dup2, os_fcntl_dupfd, os_flock, os_set_cloexec,
    os_flush_stdio,
    os_fork, os_geteuid, os_getsockopt_int, os_getuid, os_install_sig_handler, os_kill, os_last_errno, os_localtime_r_with_tz, os_lseek_fd,
    os_open_fd, os_pipe, os_read_fd, os_recv_fd, os_select, os_send_fd, os_set_last_errno,
    os_set_nonblock,
    os_setsockopt_int, os_shutdown_fd, os_sleep_interruptible, os_socketpair, os_strerror,
    os_waitpid, os_write_fd, sig_name_to_num, sig_num_to_name, take_pending_signals, AF_INET,
    AF_UNIX, F_DUPFD, F_GETFL, F_SETFL, O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_DGRAM,
    SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR, WNOHANG,
};
