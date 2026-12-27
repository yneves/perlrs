//! Cross-platform and legacy-system portability verification tests for `perlrs`.

use std::sync::atomic::Ordering;

use perlrs::cli::execute_captured;
use perlrs_sys::platform::{
    self, perl_byteorder, perl_exe_ext, perl_osname, perl_path_sep, perl_ptrsize,
    PortableAtomicI64, PortableAtomicU64,
};

fn run_perl(code: &str) -> String {
    let args = vec!["-e".to_owned(), code.to_owned()];
    let res = execute_captured(&args, b"", Some(64 * 1024));
    assert_eq!(
        res.exit_code, 0,
        "perlrs failed (exit={}) stderr={:?}\ncode:\n{}",
        res.exit_code, res.stderr, code
    );
    res.stdout
}

#[test]
fn portable_atomics_roundtrip() {
    let u = PortableAtomicU64::new(10);
    assert_eq!(u.load(Ordering::SeqCst), 10);
    assert_eq!(u.fetch_add(5, Ordering::SeqCst), 10);
    assert_eq!(u.load(Ordering::SeqCst), 15);
    assert_eq!(
        u.compare_exchange(15, 42, Ordering::SeqCst, Ordering::SeqCst),
        Ok(15)
    );
    assert_eq!(
        u.compare_exchange(15, 99, Ordering::SeqCst, Ordering::SeqCst),
        Err(42)
    );
    u.store(1234, Ordering::SeqCst);
    assert_eq!(u.load(Ordering::SeqCst), 1234);

    let s = PortableAtomicI64::new(-5);
    assert_eq!(s.fetch_add(12, Ordering::SeqCst), -5);
    assert_eq!(s.fetch_add(1, Ordering::SeqCst), 7);
}

#[test]
fn osname_and_config_match_compiled_target() {
    let expected_os = perl_osname();
    let expected_ptr = perl_ptrsize().to_string();
    let expected_use64all = if perl_ptrsize() == 8 { "define" } else { "undef" };
    let expected_order = perl_byteorder();
    let expected_sep = perl_path_sep();
    let expected_exe = perl_exe_ext();
    let expected_arch = std::env::consts::ARCH;

    let out = run_perl(
        r#"
        use Config;
        print join("|",
            $^O,
            $Config{osname},
            $Config{archname},
            $Config{ptrsize},
            $Config{sizesize},
            $Config{longsize},
            $Config{ivsize},
            $Config{use64bitint},
            $Config{use64bitall},
            $Config{byteorder},
            $Config{path_sep},
            $Config{exe_ext},
            $Config{_exe},
        );
        "#,
    );
    let expected = format!(
        "{expected_os}|{expected_os}|{expected_arch}|{expected_ptr}|{expected_ptr}|{expected_ptr}|8|define|{expected_use64all}|{expected_order}|{expected_sep}|{expected_exe}|{expected_exe}"
    );
    assert_eq!(out, expected);
}

#[test]
fn cli_dash_v_matches_target_metadata() {
    let res = execute_captured(&["-V".to_owned()], b"", Some(64 * 1024));
    assert_eq!(res.exit_code, 0, "stderr={:?}", res.stderr);
    assert!(res.stdout.contains(&format!("osname={}", perl_osname())));
    assert!(res.stdout.contains(&format!("archname={}", std::env::consts::ARCH)));
    assert!(res.stdout.contains(&format!("ptrsize={}", perl_ptrsize())));
    assert!(res.stdout.contains(&format!("byteorder={}", perl_byteorder())));
}

#[test]
fn errno_posix_fcntl_and_sysv_match_target_platform() {
    let out = run_perl(
        r#"
        use Errno qw(ENOENT EINVAL EAGAIN EWOULDBLOCK ENOSYS);
        use POSIX ();
        use Fcntl qw(O_RDONLY O_WRONLY O_RDWR O_APPEND O_TRUNC O_CREAT);
        use IPC::SysV qw(IPC_CREAT IPC_RMID ENOSYS);
        print join(",",
            Errno::ENOENT(),
            Errno::EINVAL(),
            Errno::EAGAIN(),
            Errno::EWOULDBLOCK(),
            Errno::ENOSYS(),
            POSIX::EAGAIN(),
            POSIX::EWOULDBLOCK(),
            POSIX::ENOSYS(),
            POSIX::WNOHANG(),
            POSIX::WUNTRACED(),
            O_APPEND(),
            O_TRUNC(),
            O_CREAT(),
            IPC::SysV::ENOSYS(),
        );
        "#,
    );
    let expected = format!(
        "2,22,{eagain},{ewould},{enosys},{eagain},{ewould},{enosys},{wnohang},{wuntraced},{o_app},{o_trn},{o_crt},{enosys}",
        eagain = platform::EAGAIN,
        ewould = platform::EWOULDBLOCK,
        enosys = platform::ENOSYS,
        wnohang = platform::WNOHANG,
        wuntraced = platform::WUNTRACED,
        o_app = platform::O_APPEND,
        o_trn = platform::O_TRUNC,
        o_crt = platform::O_CREAT,
    );
    assert_eq!(out, expected);
}

#[test]
fn pack_unpack_explicit_and_native_byte_orders() {
    let out = run_perl(
        r#"
        my $be16 = unpack("H*", pack("n", 0x1234));
        my $le16 = unpack("H*", pack("v", 0x1234));
        my $be32 = unpack("H*", pack("N", 0x12345678));
        my $le32 = unpack("H*", pack("V", 0x12345678));
        my $rt_be = unpack("N", pack("N", 0xDEADBEEF));
        my $rt_le = unpack("V", pack("V", 0xDEADBEEF));
        my $rt_ne = unpack("L", pack("L", 0x12345678));
        my $rt_q_be = unpack("Q>", pack("Q>", 0x0102030405060708));
        my $rt_q_le = unpack("Q<", pack("Q<", 0x0102030405060708));
        printf "%s|%s|%s|%s|%x|%x|%x|%016x|%016x",
            $be16, $le16, $be32, $le32, $rt_be, $rt_le, $rt_ne, $rt_q_be, $rt_q_le;
        "#,
    );
    assert_eq!(
        out,
        "1234|3412|12345678|78563412|deadbeef|deadbeef|12345678|0102030405060708|0102030405060708"
    );
}

#[test]
fn pure_rust_des_crypt_works_without_libcrypt() {
    // Standard Unix DES crypt(3) test vector (identical across Linux/BSD/macOS/Windows/WASM).
    let out = run_perl(r#"print crypt("password", "ab");"#);
    assert_eq!(out, "abJnggxhB/yWI");
}

#[test]
fn file_spec_portable_basics() {
    let out = run_perl(
        r#"
        use File::Spec;
        my ($vol, $dir, $file) = File::Spec->splitpath("/var/log/messages");
        print join("|",
            File::Spec->curdir(),
            File::Spec->updir(),
            File::Spec->devnull(),
            $dir,
            $file,
        );
        "#,
    );
    let expected_devnull = if cfg!(windows) { "nul" } else { "/dev/null" };
    assert_eq!(out, format!(".|..|{expected_devnull}|/var/log/|messages"));
}

#[test]
fn stat_and_file_tests_report_timestamps_and_permissions() {
    let dir = std::env::temp_dir().join(format!(
        "perlrs_portability_stat_{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let fpath = dir.join("sample.txt");
    std::fs::write(&fpath, b"hello portable perl\n").expect("write temp file");

    let escaped = fpath.to_string_lossy().replace('\\', "\\\\").replace('\'', "\\'");
    let code = format!(
        r#"
        my $p = '{escaped}';
        my @st = stat($p);
        print join("|",
            scalar(@st),
            (-e $p ? 1 : 0),
            (-f $p ? 1 : 0),
            (-r $p ? 1 : 0),
            (-w $p ? 1 : 0),
            (-s $p),
            ($st[9] > 1_500_000_000 ? 1 : 0),
            (defined(-M $p) ? 1 : 0),
        );
        "#
    );
    let out = run_perl(&code);
    let _ = std::fs::remove_file(&fpath);
    let _ = std::fs::remove_dir(&dir);
    assert_eq!(out, "13|1|1|1|1|20|1|1");
}
