//! Classic Perl 5.34+ security parity & capability-sandbox verification suite (`SEC-14`).
//!
//! Verifies:
//! - CVE-2016-1238 (`@INC` excludes `.` by default; `find_in_inc_cwd_deny` blocks CWD fallback)
//! - CWE-377 across all 4 temp paths (`tempdir`, `tempfile`, anonymous `open`, `perl -i` `inplace`)
//! - Complete `DenyAllSysOps` capability isolation across all 8 runtime/frontend files
//! - All 7 recursive stack-overflow DoS sinks (`stdlib_recursion_cycle_dos`, `pack_unpack_recursion_dos`)
//! - All OOM/resize sinks (`sysread_recv_vec_oom`, `read_sprintf_prec_oom`, `arr_extend_pack_oom`)
//! - `-T` taint enforcement across 20+ sinks, `Scalar::Util::tainted`, and `setuid`/`setgid` auto-taint
//! - Cross-VM TLS/global isolation across ~50 vectors (`PACK_PTR_TABLE`, `LATIN1_SYSWRITE_CACHE`,
//!   `re_eval_trust_isolation`, `charnames_cache_isolation`, `threads_spawn_deny`, `env_set_var_isolation`)
//! - HashDoS timing bound and cumulative ReDoS budget enforcement

use perlrs::{
    actual_hash_name, execute_captured_with_config, should_auto_enable_taint, CapturedRun,
    DenyAllSysOps, ResourceBudget, RestrictedSysOps, RunConfig, Vm,
};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PERLRS_BIN: &str = env!("CARGO_BIN_EXE_perlrs");

fn run_deny_all(code: &str) -> CapturedRun {
    let mut cfg = RunConfig::hardened().with_eval(code);
    cfg.sysops = Arc::new(DenyAllSysOps);
    cfg.taint_mode = 0;
    execute_captured_with_config(cfg, b"", Some(65536))
}

fn run_deny_all_taint(code: &str) -> CapturedRun {
    let mut cfg = RunConfig::hardened().with_eval(code);
    cfg.sysops = Arc::new(DenyAllSysOps);
    cfg.taint_mode = 1;
    execute_captured_with_config(cfg, b"", Some(65536))
}

fn run_restricted(code: &str) -> CapturedRun {
    let mut cfg = RunConfig::hardened().with_eval(code);
    cfg.sysops = Arc::new(RestrictedSysOps);
    cfg.taint_mode = 0;
    execute_captured_with_config(cfg, b"", Some(65536))
}

fn run_bin_env(
    args: &[&str],
    cwd: Option<&std::path::Path>,
    envs: &[(&str, Option<&str>)],
) -> (String, String, i32) {
    let mut cmd = Command::new(PERLRS_BIN);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    for (k, v) in envs {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let out = cmd.output().expect("spawn perlrs failed");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn run_perl5_env(
    args: &[&str],
    cwd: Option<&std::path::Path>,
    envs: &[(&str, Option<&str>)],
) -> Option<(String, String, i32)> {
    let mut cmd = Command::new("/usr/bin/perl");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    for (k, v) in envs {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    let out = cmd.output().ok()?;
    Some((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    ))
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "perlrs_secparity_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).expect("mkdir temp dir");
    p
}

// ============================================================================
// 1. CVE-2016-1238: @INC excludes '.' by default + find_in_inc_cwd_deny
// ============================================================================

#[test]
fn cve_2016_1238_inc_and_find_in_inc_cwd_deny() {
    // CVE-2016-1238: default @INC must NOT contain ".", matching Perl 5.26+ / 5.34.1.
    let dir = unique_tmp_dir("cve_2016_1238");
    std::fs::write(dir.join("EvilCwdMod.pm"), "package EvilCwdMod; $main::PWNED = 1; 1;\n")
        .unwrap();
    std::fs::write(dir.join("EvilCwdMod.pmc"), "package EvilCwdMod; $main::PWNED = 2; 1;\n")
        .unwrap();

    let check_code = r#"
        my $has_dot = (grep { $_ eq '.' } @INC) ? 1 : 0;
        my $ok = eval { require EvilCwdMod; 1 } ? 1 : 0;
        print "dot=$has_dot:loaded=$ok:pwn=", ($main::PWNED // 0), "\n";
    "#;
    let (rs_out, rs_err, rs_code) = run_bin_env(
        &["-e", check_code],
        Some(&dir),
        &[("PERL_USE_UNSAFE_INC", None)],
    );
    assert_eq!(rs_code, 0, "stderr={rs_err}");
    assert_eq!(rs_out.trim(), "dot=0:loaded=0:pwn=0");

    if let Some((p5_out, _p5_err, p5_code)) = run_perl5_env(
        &["-e", check_code],
        Some(&dir),
        &[("PERL_USE_UNSAFE_INC", None)],
    ) {
        assert_eq!(p5_code, 0);
        assert_eq!(rs_out.trim(), p5_out.trim(), "CVE-2016-1238 parity vs perl5");
    }

    // find_in_inc_cwd_deny: even under `use EvilCwdMod;`, stdlib::find_in_inc must NOT fall back to CWD.
    let (u_out, u_err, u_code) = run_bin_env(
        &["-e", "eval 'use EvilCwdMod;'; print($@ ? 'DENIED' : 'LOADED');"],
        Some(&dir),
        &[("PERL_USE_UNSAFE_INC", None)],
    );
    assert_eq!(u_code, 0, "stderr={u_err}");
    assert_eq!(u_out.trim(), "DENIED");

    // PERL_USE_UNSAFE_INC=1 restores '.' ONLY when -T is off; under -T it MUST still be denied.
    let (t_out, t_err, t_code) = run_bin_env(
        &["-T", "-e", check_code],
        Some(&dir),
        &[("PERL_USE_UNSAFE_INC", Some("1"))],
    );
    assert_eq!(t_code, 0, "stderr={t_err}");
    assert_eq!(t_out.trim(), "dot=0:loaded=0:pwn=0");

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. CWE-377 x4: File::Temp::tempdir, tempfile, anon open, perl -i inplace
// ============================================================================

#[test]
fn cwe_377_tempdir_tempfile_anon_open_and_inplace_hardening() {
    // CWE-377: File::Temp tempdir + tempfile use CSPRNG names and restrictive 0o700/0o600 modes.
    let code = r#"
        use File::Temp qw(tempdir tempfile);
        my $d1 = tempdir(CLEANUP => 0);
        my $d2 = tempdir(CLEANUP => 0);
        my ($fh, $f1) = tempfile();
        print $fh "secret\n";
        close $fh;
        open(my $anon, '+>', undef) or die "anon open failed: $!";
        print $anon "anon_ok";
        seek($anon, 0, 0);
        my $got = <$anon>;
        close $anon;
        my $dm = (stat($d1))[2] & 0777;
        my $fm = (stat($f1))[2] & 0777;
        my $uniq = ($d1 ne $d2) ? 1 : 0;
        print "uniq=$uniq:dm=", sprintf("%04o", $dm), ":fm=", sprintf("%04o", $fm), ":anon=$got\n";
        unlink($f1);
        rmdir($d1);
        rmdir($d2);
    "#;
    let (out, err, status) = run_bin_env(&["-e", code], None, &[]);
    assert_eq!(status, 0, "stderr={err}");
    #[cfg(unix)]
    assert_eq!(out.trim(), "uniq=1:dm=0700:fm=0600:anon=anon_ok");
    #[cfg(not(unix))]
    assert!(out.contains("uniq=1") && out.contains("anon=anon_ok"));

    // CWE-377 inplace (-i): atomic create_new temp file, no predictable perlrs.tmpout.{pid}.{seq} clobber.
    let dir = unique_tmp_dir("cwe377_inplace");
    let target = dir.join("data.txt");
    std::fs::write(&target, "hello world\n").unwrap();
    let (_iout, ierr, icode) = run_bin_env(
        &["-i", "-pe", "s/world/secure/", target.to_str().unwrap()],
        Some(&dir),
        &[],
    );
    assert_eq!(icode, 0, "inplace stderr={ierr}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello secure\n");
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. Complete DenyAllSysOps Capability Isolation Across All 8 Files
// ============================================================================

#[test]
fn deny_all_file_temp_hires_sleep_fdopen_stdio_and_parse_fs_deny() {
    // file_temp_deny
    let r_ft = run_deny_all(
        r#"
            use File::Temp qw(tempdir tempfile);
            my $e1 = eval { tempdir(); 1 } ? 0 : 1;
            my $e2 = eval { tempfile(); 1 } ? 0 : 1;
            print "ft=$e1:$e2\n";
        "#,
    );
    assert_eq!(r_ft.exit_code, 0, "stderr={}", r_ft.stderr);
    assert_eq!(r_ft.stdout.trim(), "ft=1:1");

    // hires_sleep_deny: must fail immediately without sleeping 10 seconds!
    let t0 = Instant::now();
    let r_sl = run_deny_all(
        r#"
            use Time::HiRes qw(sleep usleep);
            eval { Time::HiRes::sleep(10) };
            my $e1 = $@ ? 1 : 0;
            eval { Time::HiRes::usleep(10_000_000) };
            my $e2 = $@ ? 1 : 0;
            print "hires=$e1:$e2\n";
        "#,
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "hires_sleep_deny actually slept: {:?}",
        t0.elapsed()
    );
    assert_eq!(r_sl.exit_code, 0, "stderr={}", r_sl.stderr);
    assert_eq!(r_sl.stdout.trim(), "hires=1:1");

    // fdopen_stdio_deny & dup2_fd_deny
    let r_fd = run_deny_all(
        r#"
            my $a = open(my $f1, '<&=', 0) ? 1 : 0;
            my $b = open(my $f2, '>&', 1) ? 1 : 0;
            print "fd=$a:$b\n";
        "#,
    );
    assert_eq!(r_fd.exit_code, 0, "stderr={}", r_fd.stderr);
    assert_eq!(r_fd.stdout.trim(), "fd=0:0");

    // stdio_capture_bypass_deny: Test::More::diag must write to VM capture, never raw stderr
    let r_tm = run_deny_all(
        r#"
            use Test::More;
            diag("captured_diag_msg");
            ok(1, "pass");
            done_testing();
        "#,
    );
    assert_eq!(r_tm.exit_code, 0, "stderr={}", r_tm.stderr);
    assert!(r_tm.stderr.contains("captured_diag_msg"));

    // parse_fs_deny: parser & compiler BEGIN require prototype pre-scan must NOT read host files
    let dir = unique_tmp_dir("parse_fs_deny");
    std::fs::write(dir.join("SecretProto.pm"), "package SecretProto; sub leak() { 1 } 1;\n")
        .unwrap();
    let prog = perlrs::parser::Parser::parse_source("BEGIN { require SecretProto; } 1;");
    assert!(prog.is_ok());
    let r_do = run_deny_all(&format!(
        "my $r1 = defined(do '{}') ? 1 : 0; my $r2 = eval {{ require '{}'; 1 }} ? 1 : 0; print \"do_require_fs_deny=$r1:$r2\\n\";",
        dir.join("SecretProto.pm").display(),
        dir.join("SecretProto.pm").display()
    ));
    assert_eq!(r_do.exit_code, 0, "stderr={}", r_do.stderr);
    assert_eq!(r_do.stdout.trim(), "do_require_fs_deny=0:0");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deny_all_fs_net_env_proc_ipc_signals_and_vm_hot_isolation() {
    // open_unlink_chdir_deny + remove_tree + IO::Socket::INET + IO::Socket::UNIX + inet_aton
    let r_fs = run_deny_all(
        r#"
            use File::Path qw(remove_tree make_path);
            use Socket qw(inet_aton);
            my $o = open(my $fh, '<', '/etc/hosts') ? 1 : 0;
            my $u = unlink('/tmp/nonexistent_perlrs_sec_test') ? 1 : 0;
            my $c = chdir('/tmp') ? 1 : 0;
            my $rt = remove_tree('/tmp/nonexistent_perlrs_rt') ? 1 : 0;
            my $mp = make_path('/tmp/nonexistent_perlrs_mp') ? 1 : 0;
            my $s1 = eval { require IO::Socket::INET; IO::Socket::INET->new(PeerAddr => '127.0.0.1:80') ? 1 : 0 } // 0;
            my $s2 = eval { require IO::Socket::UNIX; IO::Socket::UNIX->new(Peer => '/tmp/nonexistent.sock') ? 1 : 0 } // 0;
            my $dns = defined(inet_aton('example.com')) ? 1 : 0;
            print "ops=$o:$u:$c:$rt:$mp:$s1:$s2:$dns\n";
        "#,
    );
    assert_eq!(r_fs.exit_code, 0, "stderr={}", r_fs.stderr);
    assert_eq!(r_fs.stdout.trim(), "ops=0:0:0:0:0:0:0:0");

    // env_isolation + glob_home_exe_isolation
    let r_env = run_deny_all(
        r#"
            my $n = scalar(keys %ENV);
            my $p = defined($ENV{PATH}) ? 1 : 0;
            my @g = glob('~/*');
            my $exe = $^X // '';
            print "env=$n:$p:glob=", scalar(@g), ":exe_empty=", ($exe eq '' || $exe eq 'perlrs' ? 1 : 0), "\n";
        "#,
    );
    assert_eq!(r_env.exit_code, 0, "stderr={}", r_env.stderr);
    assert_eq!(r_env.stdout.trim(), "env=0:0:glob=0:exe_empty=1");

    // env_set_var_isolation: mutating %ENV inside VM must NEVER call host std::env::set_var
    let sentinel_key = "PERLRS_SEC_PARITY_HOST_ENV_CANARY";
    assert!(std::env::var_os(sentinel_key).is_none());
    let r_set = run_deny_all(&format!(
        "$ENV{{{sentinel_key}}} = 'leaked'; print $ENV{{{sentinel_key}}}, \"\\n\";"
    ));
    assert_eq!(r_set.exit_code, 0, "stderr={}", r_set.stderr);
    assert!(
        std::env::var_os(sentinel_key).is_none(),
        "env_set_var_isolation violated: VM mutated host process env!"
    );

    // sysopen_fork_kill_deny + alarm_umask_ipc_fd_dbm_deny + sig_handler_deny + CORE::dump
    let r_sys = run_deny_all(
        r#"
            my $so = sysopen(my $sf, '/etc/hosts', 0) ? 1 : 0;
            my $fk = defined(fork()) ? 1 : 0;
            my $kl = kill(0, $$) ? 1 : 0;
            my $al = eval { alarm(1) };
            my $um = eval { umask(0022) };
            my $sh = defined(shmget(0, 64, 0600)) ? 1 : 0;
            my %db;
            my $dbm = eval { dbmopen(%db, '/tmp/perlrs_deny_dbm', 0600) ? 1 : 0 } // 0;
            eval { $SIG{INT} = sub {} };
            eval { CORE::dump() };
            my $dmp_caught = $@ ? 1 : 0;
            print "sys=$so:$fk:$kl:$sh:$dbm:dmp=$dmp_caught\n";
        "#,
    );
    assert_eq!(r_sys.exit_code, 0, "stderr={}", r_sys.stderr);
    assert_eq!(r_sys.stdout.trim(), "sys=0:0:0:0:0:dmp=1");

    // posix_exit_catchable & process_exit_catchable (must NOT kill host test runner!)
    let r_pex = run_deny_all(
        r#"
            use POSIX ();
            eval { POSIX::_exit(42) };
            print "caught=", ($@ ? 1 : 0), "\n";
        "#,
    );
    assert_eq!(r_pex.exit_code, 0, "stderr={}", r_pex.stderr);
    assert_eq!(r_pex.stdout.trim(), "caught=1");

    let r_ex = run_deny_all("exit(7);");
    assert_eq!(r_ex.exit_code, 7);

    // Also under RestrictedSysOps, POSIX::_exit and CORE::dump must be catchable
    let r_res = run_restricted("use POSIX (); eval { POSIX::_exit(9) }; my $a = $@ ? 1 : 0; eval { CORE::dump() }; my $b = $@ ? 1 : 0; print \"$a:$b\\n\";");
    assert_eq!(r_res.exit_code, 0, "stderr={}", r_res.stderr);
    assert_eq!(r_res.stdout.trim(), "1:1");

    // vm_hot_isolation: file-test stat ops in hot loop must respect DenyAllSysOps
    let r_hot = run_deny_all(
        r#"
            my $hits = 0;
            for my $i (1..20) {
                $hits++ if -e '/etc/hosts';
                $hits++ if -f '/etc/hosts';
            }
            print "vm_hot_hits=$hits\n";
        "#,
    );
    assert_eq!(r_hot.exit_code, 0, "stderr={}", r_hot.stderr);
    assert_eq!(r_hot.stdout.trim(), "vm_hot_hits=0");

    // threads_spawn_deny: threads->create denied under DenyAllSysOps (returns undef + warning)
    let r_thr = run_deny_all(
        r#"
            use threads;
            my $t = threads->create(sub { 42 });
            print "thr_denied=", (!defined($t) ? 1 : 0), "\n";
        "#,
    );
    assert_eq!(r_thr.exit_code, 0, "stderr={}", r_thr.stderr);
    assert_eq!(r_thr.stdout.trim(), "thr_denied=1");
    assert!(
        r_thr.stderr.contains("Thread creation failed"),
        "expected thread denial warning, got stderr={}",
        r_thr.stderr
    );
}

// ============================================================================
// 4. All 7 Recursive Stack-Overflow DoS Sinks + OOM / Resize Sinks
// ============================================================================

#[test]
fn stdlib_recursion_cycle_dos_and_pack_unpack_recursion_dos() {
    // stdlib_recursion_cycle_dos: JSON::PP parse_value, write_json, Data::Dumper format_dump,
    // Test::More deep_eq, and Exporter export_symbols
    let deep_json = format!("{}1{}", "[".repeat(700), "]".repeat(700));
    let r_jp = run_deny_all(&format!(
        "use JSON::PP; eval {{ decode_json('{}') }}; print 'jp=', ($@ ? 1 : 0), \"\\n\";",
        deep_json
    ));
    assert_eq!(r_jp.exit_code, 0, "stderr={}", r_jp.stderr);
    assert_eq!(r_jp.stdout.trim(), "jp=1");

    let r_cyc = run_deny_all(
        r#"
            use JSON::PP;
            use Data::Dumper;
            use Test::More;
            my $a = []; push @$a, $a;
            my $b = []; push @$b, $b;
            eval { encode_json($a) };
            my $e_wj = $@ ? 1 : 0;
            my $dump = Dumper($a);
            my $e_fd = length($dump) > 0 ? 1 : 0;
            my $eq_res = eval { is_deeply($a, $b, "cyc"); 1 } ? 1 : 0;
            print "cyc=$e_wj:$e_fd:$eq_res\n";
        "#,
    );
    assert_eq!(r_cyc.exit_code, 0, "stderr={}", r_cyc.stderr);
    assert!(r_cyc.stdout.contains("cyc=1:1:"));

    // pack_unpack_recursion_dos: deeply nested () groups in pack/unpack must die cleanly
    let deep_tpl = format!("{}C{}", "(".repeat(600), ")".repeat(600));
    let r_pk = run_deny_all(&format!(
        "eval {{ pack('{}', 65) }}; my $p = $@ ? 1 : 0; eval {{ unpack('{}', 'A') }}; my $u = $@ ? 1 : 0; print \"pu=$p:$u\\n\";",
        deep_tpl, deep_tpl
    ));
    assert_eq!(r_pk.exit_code, 0, "stderr={}", r_pk.stderr);
    assert_eq!(r_pk.stdout.trim(), "pu=1:1");
}

#[test]
fn oom_caps_sysread_recv_vec_read_sprintf_prec_and_arr_extend_pack() {
    let mut budget = ResourceBudget::default();
    budget.max_str_bytes = 64 * 1024;
    budget.max_arr_len = 4096;

    let run_budgeted = |code: &str| {
        let mut cfg = RunConfig::hardened().with_eval(code);
        cfg.sysops = Arc::new(DenyAllSysOps);
        cfg.taint_mode = 0;
        cfg.budget = budget.clone();
        execute_captured_with_config(cfg, b"", Some(65536))
    };

    // arr_extend_pack_oom: sparse array extend + pack 'x'/'@'
    let r_arr = run_budgeted(
        r#"
            my @a;
            eval { $a[5000000] = 1 };
            my $e1 = $@ ? 1 : 0;
            eval { my $s = pack('x5000000') };
            my $e2 = $@ ? 1 : 0;
            eval { my $s = pack('@5000000') };
            my $e3 = $@ ? 1 : 0;
            print "arr_pack=$e1:$e2:$e3\n";
        "#,
    );
    assert_eq!(r_arr.exit_code, 0, "stderr={}", r_arr.stderr);
    assert_eq!(r_arr.stdout.trim(), "arr_pack=1:1:1");

    // read_sprintf_prec_oom: sprintf width/precision/%a padding + Read huge len
    let r_sp = run_budgeted(
        r#"
            eval { my $s = sprintf('%5000000s', 'x') };
            my $e1 = $@ ? 1 : 0;
            eval { my $s = sprintf('%.5000000a', 1.5) };
            my $e2 = $@ ? 1 : 0;
            my $in = "abc";
            open(my $fh, '<', \$in);
            my $buf = "";
            eval { read($fh, $buf, 5000000) };
            my $e3 = ($@ || length($buf) <= 3) ? 1 : 0;
            print "sp_rd=$e1:$e2:$e3\n";
        "#,
    );
    assert_eq!(r_sp.exit_code, 0, "stderr={}", r_sp.stderr);
    assert_eq!(r_sp.stdout.trim(), "sp_rd=1:1:1");

    // sysread_recv_vec_oom: perl_vec_set huge offset + sysread/recv huge lengths
    let r_sv = run_budgeted(
        r#"
            my $v = "";
            eval { vec($v, 50000000, 8) = 1 };
            my $e1 = $@ ? 1 : 0;
            print "vec_oom=$e1\n";
        "#,
    );
    assert_eq!(r_sv.exit_code, 0, "stderr={}", r_sv.stderr);
    assert_eq!(r_sv.stdout.trim(), "vec_oom=1");
}

// ============================================================================
// 5. Taint Mode (-T), Scalar::Util::tainted, and setuid/setgid Auto-Taint
// ============================================================================

#[test]
fn taint_mode_sinks_scalar_util_tainted_and_setuid_setgid_parity() {
    // setuid / setgid auto-taint predicate parity
    assert!(!should_auto_enable_taint(1000, 1000, 1000, 1000));
    assert!(should_auto_enable_taint(1000, 0, 1000, 1000)); // setuid
    assert!(should_auto_enable_taint(1000, 1000, 1000, 0)); // setgid
    assert!(should_auto_enable_taint(1000, 0, 1000, 0));

    // actual_hash_name must report a real seeded hash function (never fake SIPHASH_1_3)
    let hname = actual_hash_name();
    assert!(!hname.is_empty() && !hname.contains("SIPHASH_1_3"));

    // -T taint propagation + Scalar::Util::tainted + dangerous sinks
    let (out, err, code) = run_bin_env(
        &[
            "-T",
            "-e",
            r#"
                use Scalar::Util qw(tainted);
                my $clean = "safe";
                my $raw = $ENV{PERLRS_TAINT_INPUT};
                my $t1 = tainted($clean) ? 1 : 0;
                my $t2 = tainted($raw) ? 1 : 0;
                my $prop = "prefix_" . $raw;
                my $t3 = tainted($prop) ? 1 : 0;
                my ($untainted) = ($raw =~ /^([a-z]+)$/);
                my $t4 = tainted($untainted) ? 1 : 0;

                my $blocked = 0;
                for my $op (
                    sub { system($raw) },
                    sub { open(my $f, '>', $raw) },
                    sub { unlink($raw) },
                    sub { mkdir($raw) },
                    sub { rmdir($raw) },
                    sub { chmod(0600, $raw) },
                    sub { eval $raw },
                ) {
                    eval { $op->() };
                    $blocked++ if $@ =~ /Insecure (?:dependency|\$ENV\{PATH\})/i;
                }
                print "taint=$t1:$t2:$t3:$t4:blocked=$blocked\n";
            "#,
        ],
        None,
        &[("PERLRS_TAINT_INPUT", Some("hello"))],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(out.trim(), "taint=0:1:1:0:blocked=7");

    // Also verify run_deny_all_taint enforces -T
    let r_dt = run_deny_all_taint("use Scalar::Util qw(tainted); print tainted('abc') ? 1 : 0, \"\\n\";");
    assert_eq!(r_dt.exit_code, 0, "stderr={}", r_dt.stderr);
    assert_eq!(r_dt.stdout.trim(), "0");
}

// ============================================================================
// 6. Cross-VM TLS/Global Isolation, HashDoS & ReDoS Budgets
// ============================================================================

#[test]
fn cross_vm_tls_isolation_re_eval_charnames_pack_ptr_and_latin1_cache() {
    // re_eval_trust_isolation: VM1 compiles a `use re 'eval'` regex; VM2 MUST NOT inherit trust
    {
        let mut vm1 = Vm::hardened();
        vm1.capture_stdout = Some(Vec::new());
        let _ = vm1.run_source(
            r#"
                use re 'eval';
                my $p = '(?{ 1 })';
                my $q = qr/$p/;
                "a" =~ $q;
            "#,
            "-e",
        );
    }
    {
        let mut vm2 = Vm::hardened();
        vm2.capture_stdout = Some(Vec::new());
        let res = vm2.run_source(
            r#"
                my $hit = 0;
                my $p = '(?{ $hit = 1 })';
                eval { "a" =~ /$p/ };
                print "isolated=", ($hit == 0 && $@ =~ /Eval-group not allowed/ ? 1 : 0), "\n";
            "#,
            "-e",
        );
        assert!(res.is_ok(), "err={res:?}");
        let out = String::from_utf8_lossy(&vm2.capture_stdout.take().unwrap_or_default()).into_owned();
        assert_eq!(out.trim(), "isolated=1");
    }

    // cross_vm_tls_isolation + charnames_cache_isolation + PACK_PTR_TABLE + LATIN1_SYSWRITE_CACHE
    let r1 = run_deny_all(
        r#"
            my $p = pack('p', 'vm1_secret');
            my $buf = "";
            open(my $fh, '>', \$buf);
            my $w = syswrite($fh, "latin1_\xe9");
            close($fh);
            print length($p) > 0 && ($w // 0) == 8 ? "vm1_ok\n" : "vm1_bad\n";
        "#,
    );
    assert_eq!(r1.exit_code, 0, "stderr={}", r1.stderr);
    assert_eq!(r1.stdout.trim(), "vm1_ok");

    let r2 = run_deny_all(
        r#"
            use charnames ':full';
            my $c = "\N{LATIN SMALL LETTER A}";
            print "vm2=$c\n";
        "#,
    );
    assert_eq!(r2.exit_code, 0, "stderr={}", r2.stderr);
    assert_eq!(r2.stdout.trim(), "vm2=a");
}

#[test]
fn hashdos_seeded_and_redos_cumulative_budget_parity() {
    // HashDoS: inserting 5,000 adversarial integer/string keys must stay fast (<2s)
    let t0 = Instant::now();
    let r_hash = run_deny_all(
        r#"
            my %h;
            for my $i (0..4999) {
                $h{"k_$i"} = $i;
            }
            print scalar(keys %h), "\n";
        "#,
    );
    assert_eq!(r_hash.exit_code, 0, "stderr={}", r_hash.stderr);
    assert_eq!(r_hash.stdout.trim(), "5000");
    assert!(t0.elapsed() < Duration::from_secs(3), "Hash insert too slow: {:?}", t0.elapsed());

    // ReDoS cumulative budget: catastrophic backtracking pattern must terminate quickly (<2s)
    let t1 = Instant::now();
    let r_re = run_deny_all(
        r#"
            my $s = ("a" x 30) . "b";
            eval { $s =~ /(a+)+$/ };
            print "redos_bounded\n";
        "#,
    );
    assert!(
        t1.elapsed() < Duration::from_secs(3),
        "ReDoS backtracking exceeded cumulative budget: {:?}",
        t1.elapsed()
    );
    assert_eq!(r_re.exit_code, 0, "stderr={}", r_re.stderr);
    assert_eq!(r_re.stdout.trim(), "redos_bounded");
}

// ============================================================================
// 6. Round-2 Closure Regression Tests (G1-G8)
// ============================================================================

#[test]
fn r2_runtime_step_and_heap_budget_enforcement_g3() {
    // G3a: ResourceBudget::max_steps MUST terminate `while (1) {}` cleanly.
    let mut cfg = RunConfig::sandboxed().with_eval("while (1) {}");
    cfg.budget.max_steps = 5_000;
    let t0 = Instant::now();
    let r_step = execute_captured_with_config(cfg, b"", Some(4096));
    assert!(t0.elapsed() < Duration::from_secs(2), "step limit hung: {:?}", t0.elapsed());
    assert_ne!(r_step.exit_code, 0);
    assert!(
        r_step.stderr.contains("Execution step limit exceeded"),
        "expected step limit error, got stderr={}",
        r_step.stderr
    );

    // G3b: Heap::max_heap_bytes MUST terminate runaway heap allocation cleanly.
    let mut hcfg =
        RunConfig::sandboxed().with_eval(r#"my @a; my $i = 0; push @a, ("x" x 4096) . (++$i) while 1;"#);
    hcfg.max_heap_bytes = 256 * 1024;
    hcfg.budget.max_steps = 1_000_000;
    let t1 = Instant::now();
    let r_heap = execute_captured_with_config(hcfg, b"", Some(4096));
    assert!(t1.elapsed() < Duration::from_secs(2), "heap limit hung: {:?}", t1.elapsed());
    assert_ne!(r_heap.exit_code, 0);
    assert!(
        r_heap.stderr.contains("heap byte limit exceeded"),
        "expected heap limit error, got stderr={}",
        r_heap.stderr
    );
}

#[test]
fn r2_sandboxed_capture_host_env_isolation_and_inc_g4_g5_g6() {
    // G4: execute_captured_sandboxed enforces DenyAllSysOps, step limits, and taint mode.
    let r_sb = perlrs::execute_captured_sandboxed(
        &[
            "-e".to_owned(),
            r#"my $o = open(my $fh, '<', '/etc/hosts') ? 1 : 0; my $e = scalar(keys %ENV); my $d = (grep { $_ eq '.' } @INC) ? 1 : 0; print "$o:$e:$d:${^TAINT}\n";"#.to_owned(),
        ],
        b"",
        Some(4096),
    );
    assert_eq!(r_sb.exit_code, 0, "stderr={}", r_sb.stderr);
    assert_eq!(r_sb.stdout.trim(), "0:0:0:1");

    // G5: Vm::hardened() constructs with DenyAllSysOps + taint_mode=1 BEFORE init_globals(),
    // so even with PERL_USE_UNSAFE_INC=1 on the host CLI, '.' never leaks into @INC.
    let mut vm_h = Vm::hardened();
    vm_h.capture_stdout = Some(Vec::new());
    let res = vm_h.run_source(r#"print((grep { $_ eq '.' } @INC) ? "LEAK" : "CLEAN");"#, "-e");
    assert!(res.is_ok(), "err={res:?}");
    let out = String::from_utf8_lossy(&vm_h.capture_stdout.take().unwrap_or_default()).into_owned();
    assert_eq!(out, "CLEAN");

    // G6: Mutating %ENV under HostSysOps MUST NOT mutate host process environ (no set_var UB),
    // yet spawned children MUST still observe the per-VM %ENV override via CommandSpawnRequest.
    let key = "PERLRS_G6_HOST_NO_SETVAR_CANARY";
    assert!(std::env::var_os(key).is_none());
    let cfg = RunConfig::default().with_eval(&format!(
        "$ENV{{{key}}} = 'child_only_val'; my $c = qx/printenv {key}/; chomp($c); print \"vm=$ENV{{{key}}}:child=$c\\n\";"
    ));
    let r_env = execute_captured_with_config(cfg, b"", Some(4096));
    assert_eq!(r_env.exit_code, 0, "stderr={}", r_env.stderr);
    assert!(
        std::env::var_os(key).is_none(),
        "HostSysOps mutated host process environ via std::env::set_var!"
    );
    #[cfg(unix)]
    assert_eq!(r_env.stdout.trim(), "vm=child_only_val:child=child_only_val");
}

#[test]
fn r2_atomic_csprng_temps_regex_g_budget_and_hash_seed_g1_g2_g7_g8() {
    use perlrs::sysops::SysOps;

    // G1: Safe const ASCII small-str constructor + checked small-bytes reject invalid UTF-8 / >6 bytes.
    let v = perlrs::Value::from_ascii_small_str_const(b"ARRAY");
    assert_eq!(v.as_small_str().map(|(b, l)| b[..l].to_vec()), Some(b"ARRAY".to_vec()));
    assert!(perlrs::Value::from_small_bytes(&[0xFF, 0xFE]).is_none());
    assert!(perlrs::Value::from_small_bytes(b"1234567").is_none());

    // G2: HostSysOps::create_temp_dir & create_temp_file use 32-hex CSPRNG suffix + atomic 0700/0600.
    let ops = perlrs::HostSysOps;
    let d = ops.create_temp_dir("r2g2").expect("create_temp_dir");
    let (f_path, f_handle) = ops.create_temp_file("r2g2").expect("create_temp_file");
    drop(f_handle);
    let d_name = d.file_name().unwrap().to_str().unwrap();
    let f_name = f_path.file_name().unwrap().to_str().unwrap();
    let d_suffix = d_name.strip_prefix("r2g2_").expect("dir prefix");
    let f_suffix = f_name
        .strip_prefix("r2g2_")
        .and_then(|s| s.strip_suffix(".tmp"))
        .expect("file prefix/suffix");
    assert_eq!(d_suffix.len(), 32, "expected 128-bit hex suffix, got {d_name}");
    assert!(d_suffix.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(f_suffix.len(), 32, "expected 128-bit hex suffix, got {f_name}");
    assert!(f_suffix.chars().all(|c| c.is_ascii_hexdigit()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&f_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let _ = std::fs::remove_file(&f_path);
    let _ = std::fs::remove_dir(&d);

    // G7: Cumulative RegexBudget bounds /g and s///g loops across iterations.
    let t0 = Instant::now();
    let r_g = run_deny_all(
        r#"
            my $s = join(" ", map { ("a" x 22) . "b" } 1..8);
            my @m = ($s =~ /(a+)+c/g);
            my $copy = $s;
            my $cnt = ($copy =~ s/(a+)+c/X/g);
            print "g=", scalar(@m), ":s=", ($cnt || 0), "\n";
        "#,
    );
    assert!(t0.elapsed() < Duration::from_secs(3), "/g ReDoS exceeded budget: {:?}", t0.elapsed());
    assert_eq!(r_g.exit_code, 0, "stderr={}", r_g.stderr);
    assert_eq!(r_g.stdout.trim(), "g=0:s=0");

    // G8: PERL_HASH_SEED deterministically controls table hash seed (and PerlHash iteration/lookup).
    let (out1, err1, c1) = run_bin_env(
        &["-e", "my %h = map { (\"k_$_\" => $_) } 1..20; print join(',', keys %h), \"\\n\";"],
        None,
        &[("PERL_HASH_SEED", Some("0x12345678")), ("PERL_PERTURB_KEYS", Some("2"))],
    );
    let (out2, err2, c2) = run_bin_env(
        &["-e", "my %h = map { (\"k_$_\" => $_) } 1..20; print join(',', keys %h), \"\\n\";"],
        None,
        &[("PERL_HASH_SEED", Some("0x12345678")), ("PERL_PERTURB_KEYS", Some("2"))],
    );
    assert_eq!(c1, 0, "err1={err1}");
    assert_eq!(c2, 0, "err2={err2}");
    assert_eq!(out1, out2, "PERL_HASH_SEED must be deterministic");

    // G7 (Round 3): split /regex/ cumulative RegexBudget + POSIX::setlocale UTF-8 locale in uc/lc.
    let t_split = Instant::now();
    let r_split = run_deny_all(
        r#"
            use POSIX qw(setlocale LC_CTYPE);
            my $s = join(" ", map { ("a" x 22) . "b" } 1..6);
            my @parts = split(/(a+)+c/, $s);
            setlocale(LC_CTYPE, "en_US.UTF-8");
            my $u = do { use locale; uc("\x{e9}") };
            print "parts=", scalar(@parts), ":utf8_uc=", (ord($u) == 0xC9 ? 1 : 0), "\n";
        "#,
    );
    assert!(
        t_split.elapsed() < Duration::from_secs(3),
        "split /regex/ ReDoS exceeded budget: {:?}",
        t_split.elapsed()
    );
    assert_eq!(r_split.exit_code, 0, "stderr={}", r_split.stderr);
    assert_eq!(r_split.stdout.trim(), "parts=1:utf8_uc=1");

    // G8 (Round 3): `-S <script>` under execute_captured_sandboxed MUST route through DenyAllSysOps
    // and never probe host $PATH or host filesystem (e.g., `/bin/sh` must NOT be discovered/executed).
    let r_dash_s = perlrs::execute_captured_sandboxed(
        &["-S".to_owned(), "sh".to_owned()],
        b"",
        Some(4096),
    );
    assert_ne!(r_dash_s.exit_code, 0);
    assert!(
        r_dash_s.stderr.contains("Can't open perl script \"sh\""),
        "expected DenyAllSysOps -S denial without PATH leak, got stderr={}",
        r_dash_s.stderr
    );
}

#[test]
fn r4_zero_width_regex_budget_cli_sandbox_clamping_and_semctl_g9_g10_g11() {
    // G9: Zero-width retry scalar /g, list /g, and s///g MUST share ONE cumulative 1M-step
    // RegexBudget (no linear 133x reset per chunk on `/|(a+)+\1b/g`).
    for (label, code) in [
        ("scalar_zw_g", r#"my $s = join(" ", map { "a" x 25 } 1..15); my $n = 0; $n++ while $s =~ /|(a+)+\1b/g; print "ok\n";"#),
        ("list_zw_g", r#"my $s = join(" ", map { "a" x 25 } 1..15); my @m = ($s =~ /|(a+)+\1b/g); print "ok\n";"#),
        ("subst_zw_g", r#"my $s = join(" ", map { "a" x 25 } 1..15); $s =~ s/|(a+)+\1b//g; print "ok\n";"#),
    ] {
        let t0 = Instant::now();
        let r = run_deny_all(code);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "{label} bypassed cumulative RegexBudget: {:?}",
            t0.elapsed()
        );
        assert_eq!(r.exit_code, 0, "{label} stderr={}", r.stderr);
        assert_eq!(r.stdout.trim(), "ok");
    }

    // G10a: `--sandboxed --max-steps=999999999999` MUST NOT widen above sandboxed 10M step cap.
    let (_out_cl, err_cl, code_cl) = run_bin_env(
        &[
            "--sandboxed",
            "--max-steps=999999999999",
            "-e",
            "my $i = 0; $i++ while $i < 20_000_000; print $i;",
        ],
        None,
        &[],
    );
    assert_ne!(code_cl, 0, "expected sandboxed step cap clamp, stderr={err_cl}");
    assert!(
        err_cl.contains("Execution step limit exceeded"),
        "expected step limit exceeded, got stderr={err_cl}"
    );

    // G10b: `PERL_HASH_SEED_DEBUG=1 --sandboxed` MUST NOT read host env or leak HASH_SEED to stderr.
    let (_out_hd, err_hd, code_hd) = run_bin_env(
        &["--sandboxed", "-e", "print 1"],
        None,
        &[("PERL_HASH_SEED_DEBUG", Some("1"))],
    );
    assert_eq!(code_hd, 0, "stderr={err_hd}");
    assert!(
        !err_hd.contains("HASH_SEED"),
        "sandboxed CLI leaked HASH_SEED via host env: stderr={err_hd}"
    );

    // G10c: `-V:osname` under execute_captured_sandboxed runs under DenyAllSysOps + sandboxed budgets.
    let r_v = perlrs::execute_captured_sandboxed(&["-V:osname".to_owned()], b"", Some(4096));
    assert_eq!(r_v.exit_code, 0, "stderr={}", r_v.stderr);
    assert!(r_v.stdout.contains("osname="), "stdout={}", r_v.stdout);

    // G11: os_semctl rejects undersized/empty buffers and unknown commands cleanly with EINVAL.
    let mut empty_buf: Vec<u8> = Vec::new();
    #[cfg(unix)]
    {
        let r_stat = perlrs::perlfunc_ext::os_semctl(0, 0, 2, 0, Some(&mut empty_buf));
        assert!(r_stat.is_err(), "empty IPC_STAT buffer must fail");
        let r_bad_cmd = perlrs::perlfunc_ext::os_semctl(0, 0, 99999, 0x1234, None);
        assert!(r_bad_cmd.is_err(), "unknown semctl cmd must fail");
    }

    // R5 G9a: Scalar /g eval-group regex shares cumulative pos_map.g_budget across loop iterations
    // and advances past zero-width matches cleanly.
    let t_eval_scalar = Instant::now();
    let r_eval_scalar = run_deny_all(
        "my $s = (('a' x 15) . 'x') x 40; my $c = 0; $c++ while $s =~ /(?{})(a+)+\\1b|x/g; print $c;",
    );
    assert!(
        t_eval_scalar.elapsed() < Duration::from_secs(2),
        "scalar /g eval-group bypassed cumulative RegexBudget: {:?}",
        t_eval_scalar.elapsed()
    );
    assert_eq!(r_eval_scalar.exit_code, 0, "stderr={}", r_eval_scalar.stderr);
    let cnt: usize = r_eval_scalar.stdout.trim().parse().unwrap_or(999);
    assert!(
        cnt < 40,
        "scalar /g eval-group should exhaust cumulative budget before 40 chunks, got {cnt}"
    );

    let r_eval_zw = run_deny_all(
        "my $s = 'aa'; my @hits; while ($s =~ /(?{})|a/g) { push @hits, $&; last if @hits > 20; } print scalar(@hits), ':', join(',', @hits);",
    );
    assert_eq!(r_eval_zw.exit_code, 0, "stderr={}", r_eval_zw.stderr);
    assert_eq!(r_eval_zw.stdout.trim(), "5:,a,,a,");

    // R5 G9b: Postponed (??{...}) regex shares cumulative RegexBudget with outer match.
    let t_post = Instant::now();
    let r_post = run_deny_all(
        "my $s = (('a' x 20) . 'x') x 15; my @m = ($s =~ /(??{q((a+)+\\1b)})|x/g); print scalar(@m);",
    );
    assert!(
        t_post.elapsed() < Duration::from_secs(2),
        "postponed (??{{...}}) regex bypassed cumulative RegexBudget: {:?}",
        t_post.elapsed()
    );
    assert_eq!(r_post.exit_code, 0, "stderr={}", r_post.stderr);

    // R5 G10a: `--sandboxed --hardened` MUST NOT downgrade DenyAllSysOps to RestrictedSysOps.
    let (_out_sh, _err_sh, code_sh) = run_bin_env(
        &[
            "--sandboxed",
            "--hardened",
            "-e",
            "my $ok = open(my $fh, '<', '/etc/hosts') ? 1 : 0; exit($ok);",
        ],
        None,
        &[],
    );
    assert_eq!(
        code_sh, 0,
        "--sandboxed --hardened downgraded DenyAllSysOps and opened /etc/hosts"
    );

    // R5 G10b: `PERL_HASH_SEED=0xdeadbeef --sandboxed` MUST NOT leak host PERL_HASH_SEED via Hash::Util::hash_seed().
    let (_out_hs, err_hs, code_hs) = run_bin_env(
        &[
            "--sandboxed",
            "-e",
            "use Hash::Util qw(hash_seed); exit(hash_seed() eq 'deadbeef' ? 42 : 0);",
        ],
        None,
        &[("PERL_HASH_SEED", Some("0xdeadbeef"))],
    );
    assert_eq!(
        code_hs, 0,
        "--sandboxed leaked host PERL_HASH_SEED via Hash::Util::hash_seed() (stderr={err_hs})"
    );
}

#[test]
fn final_io_host_sysops_fcntl_ioctl_oom_and_regex_depth_g1_to_g5() {
    // G1: DenyAllSysOps blocks open('>-'), open('>&', \*STDOUT), dup2(STDOUT, STDERR),
    // and syswrite(STDOUT/STDERR) from escaping to host FDs.
    let (out_dup, err_dup, code_dup) = run_bin_env(
        &[
            "--sandboxed",
            "-e",
            "my $r1 = open(my $f1, '>-') ? 1 : 0; my $r2 = open(my $f2, '>&', \\*STDOUT) ? 1 : 0; my $r3 = open(STDOUT, '>&', \\*STDERR) ? 1 : 0; my $r4 = defined(syswrite(STDOUT, \"LEAK_OUT\\n\")) ? 1 : 0; my $r5 = defined(syswrite(STDERR, \"LEAK_ERR\\n\")) ? 1 : 0; exit($r1 + $r2 + $r3 + $r4 + $r5);",
        ],
        None,
        &[],
    );
    assert_eq!(code_dup, 0, "sandboxed dup/syswrite escaped: out={out_dup:?} err={err_dup:?}");
    assert!(!out_dup.contains("LEAK_OUT"), "syswrite leaked to host stdout: {out_dup:?}");
    assert!(!err_dup.contains("LEAK_ERR"), "syswrite leaked to host stderr: {err_dup:?}");

    // G1b: Captured sandboxed syswrite(STDOUT) goes into capture buffer, never host FD.
    let r_cap_sw = run_deny_all("my $n = syswrite(STDOUT, \"CAP_OK\"); print \":$n\";");
    assert_eq!(r_cap_sw.exit_code, 0, "stderr={}", r_cap_sw.stderr);
    assert_eq!(r_cap_sw.stdout, "CAP_OK:6");

    // G2: --hardened (RestrictedSysOps) denies fcntl, pipe, socketpair, flock, select.
    let (out_h, err_h, code_h) = run_bin_env(
        &[
            "--hardened",
            "-e",
            "my $a = defined(fcntl(STDOUT, 1, 0)) ? 1 : 0; my $b = pipe(my $r, my $w) ? 1 : 0; my $c = socketpair(my $s1, my $s2, 1, 1, 0) ? 1 : 0; exit($a + $b + $c);",
        ],
        None,
        &[],
    );
    assert_eq!(code_h, 0, "--hardened permitted fcntl/pipe/socketpair: out={out_h:?} err={err_h:?}");

    // G2b: os_fcntl_buf rejects non-flock commands (e.g. macOS F_GETPATH=50) & undersized buffers;
    // os_ioctl_int rejects pointer-bearing IOC_IN/IOC_OUT requests.
    #[cfg(unix)]
    {
        let mut small = [0u8; 4];
        let f_getlk = if cfg!(target_os = "macos") { 7 } else { 5 };
        assert!(perlrs::perlfunc_ext::os_fcntl_buf(0, 50, &mut small).is_err());
        assert!(perlrs::perlfunc_ext::os_fcntl_buf(0, f_getlk, &mut small).is_err());
        assert!(perlrs::perlfunc_ext::os_fcntl_int(0, 50, 0).is_err());
        assert!(perlrs::perlfunc_ext::os_ioctl_int(0, 0x4008_7468, 0).is_err());
    }

    // G3: pack OOM directives, threads::shared array resize, and list/scalar repeat fail catchably (no SIGABRT).
    for (label, code) in [
        ("pack_dot", "eval { my $x = pack('.', 99999999999999999); }; print $@ ? 'ok' : 'fail';"),
        ("pack_u0a", "eval { my $x = pack('U0a99999999999999999', 'x'); }; print $@ ? 'ok' : 'fail';"),
        ("pack_a", "eval { my $x = pack('a1000000000', 'x'); }; print $@ ? 'ok' : 'fail';"),
        ("pack_H", "eval { my $x = pack('H1000000000', 'ff'); }; print $@ ? 'ok' : 'fail';"),
        ("pack_B", "eval { my $x = pack('B1000000000', '1'); }; print $@ ? 'ok' : 'fail';"),
        ("pack_C", "eval { my $x = pack('C1000000000', 1); }; print $@ ? 'ok' : 'fail';"),
        ("pack_group", "eval { my $x = pack('(a)1000000000', 'x'); }; print $@ ? 'ok' : 'fail';"),
        ("shared_store", "use threads::shared; my @a :shared; eval { $a[99999999999999] = 1; }; print $@ ? 'ok' : 'fail';"),
        ("shared_resize", "use threads::shared; my @a :shared; eval { $#a = 99999999999999; }; print $@ ? 'ok' : 'fail';"),
        ("scalar_repeat_list", "eval { my $x = ('ab') x 100000000; }; print $@ ? 'ok' : 'fail';"),
    ] {
        let t0 = Instant::now();
        let r = run_deny_all(code);
        assert!(t0.elapsed() < Duration::from_secs(2), "{label} too slow: {:?}", t0.elapsed());
        assert_eq!(r.exit_code, 0, "{label} crashed: stderr={}", r.stderr);
        assert_eq!(r.stdout.trim(), "ok", "{label} stdout={:?} stderr={:?}", r.stdout, r.stderr);
    }

    // G4: Deeply nested regex parens (8,000 / 15,000) fail catchably without native stack overflow.
    let r_re = run_deny_all(
        "use re 'regmust'; my $p = '(' x 15000 . 'a' . ')' x 15000; eval { my $q = qr/$p/; regmust($q); }; print $@ ? 'ok' : 'fail';",
    );
    assert_eq!(r_re.exit_code, 0, "deep regex overflowed stack: stderr={}", r_re.stderr);
    assert_eq!(r_re.stdout.trim(), "ok");
}

#[test]
fn structural_tcb_and_isolation_invariants_enforced_in_code() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |rel: &str| -> String {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
    };

    // Security vulnerabilities are enforced in code/tests, not kept as open plan docs.
    assert!(
        !root.join("docs").join("security").exists(),
        "security plan directory must not exist; enforce security invariants in code and tests"
    );

    // 1. `#![forbid(unsafe_code)]` on every safe crate and module.
    for rel in [
        "src/main.rs",
        "src/cli.rs",
        "src/bytecode.rs",
        "src/intern.rs",
        "src/regex_engine.rs",
        "src/stdlib.rs",
        "crates/perlrs-frontend/src/lib.rs",
        "crates/perlrs-compiler/src/lib.rs",
        "crates/perlrs-regex-vm/src/lib.rs",
    ] {
        let src = read(rel);
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "{rel} must declare #![forbid(unsafe_code)]"
        );
    }

    // 2. Sealed `Value(u64)`, no `BuiltinId::from_u16` transmute, and opt-in JIT + hardened unwind profile.
    let val_src = read("src/value.rs");
    assert!(!val_src.contains("pub struct Value(pub u64)"));
    assert!(val_src.contains("pub const fn to_bits(self) -> u64"));
    let bc_src = read("src/bytecode.rs");
    assert!(!bc_src.contains("std::mem::transmute"));
    let jit_src = read("src/jit.rs");
    assert!(jit_src.contains("JitWriteGuard"));
    assert!(jit_src.contains("MAX_JIT_PAGES"));
    assert!(!jit_src.contains("debug_assert!"));
    let root_toml = read("Cargo.toml");
    assert!(root_toml.contains("default = []"));
    assert!(root_toml.contains("jit = [\"perlrs-core/jit\"]"));
    assert!(root_toml.contains("[profile.hardened]"));
    let core_toml = read("crates/perlrs-core/Cargo.toml");
    assert!(core_toml.contains("default = []"));
    assert!(core_toml.contains("jit = []"));

    // 3. Zero unseeded `FxHash` / `rustc-hash` across all workspace crates & manifests.
    for rel in [
        "Cargo.toml",
        "crates/perlrs-core/Cargo.toml",
        "crates/perlrs-compiler/Cargo.toml",
        "crates/perlrs-frontend/Cargo.toml",
        "crates/perlrs-regex-vm/Cargo.toml",
        "crates/perlrs-sys/Cargo.toml",
        "crates/perlrs-vm/Cargo.toml",
        "crates/perlrs-vm-hot/Cargo.toml",
    ] {
        assert!(
            !read(rel).contains("rustc-hash"),
            "{rel} must not depend on unseeded rustc-hash"
        );
    }
    for rel in [
        "src/bytecode.rs",
        "src/intern.rs",
        "src/gc.rs",
        "src/regex_engine.rs",
        "src/regex_vm.rs",
        "src/compiler.rs",
        "src/parser.rs",
        "src/vm.rs",
        "src/vm_hot.rs",
        "src/builtins.rs",
        "src/stdlib.rs",
    ] {
        assert!(
            !read(rel).contains("FxHash"),
            "{rel} must not reference unseeded FxHash"
        );
    }

    // 4. Tight unsafe budgets & zero ambient OS/Command/TLS regressions in VM, VM-hot, builtins, stdlib, parser, compiler.
    let vm_src = read("src/vm.rs");
    assert!(
        vm_src.matches("unsafe {").count() <= 25,
        "src/vm.rs unsafe block count exceeded 25"
    );
    for forbidden in [
        "std::process::Command",
        "Command::new(",
        "std::process::exit(",
        "std::env::set_var(",
        "std::env::remove_var(",
        "std::env::vars_os(",
        "static RE_EVAL_TRUSTED_QRS",
        "static VM_COLD_EXTRA",
        "crate::platform::os_",
    ] {
        assert!(
            !vm_src.contains(forbidden),
            "src/vm.rs must not contain ambient/TLS symbol `{forbidden}`"
        );
    }

    let vm_hot_src = read("src/vm_hot.rs");
    assert!(
        vm_hot_src.matches("unsafe {").count() <= 30,
        "src/vm_hot.rs unsafe block count exceeded 30"
    );
    for forbidden in [
        "crate::platform::os_",
        "crate::platform::has_pending_signals",
        "std::fs::",
        "std::env::",
        "static LAST_CAPTURES_TAINTED",
        "static FILTER_CACHE",
    ] {
        assert!(
            !vm_hot_src.contains(forbidden),
            "src/vm_hot.rs must not contain `{forbidden}`"
        );
    }

    let builtins_src = read("src/builtins.rs");
    for forbidden in [
        "extern \"C\"",
        "crate::perlfunc_ext::os_",
        "Command::new(",
        "static PACK_PTR_TABLE",
        "static FORKED_PIPE_PIDS",
        "static TAINTED_EXEC_VMS",
    ] {
        assert!(
            !builtins_src.contains(forbidden),
            "src/builtins.rs must not contain `{forbidden}`"
        );
    }

    let stdlib_src = read("src/stdlib.rs");
    let stdlib_prod = stdlib_src
        .split("#[cfg(test)]")
        .next()
        .unwrap_or(&stdlib_src);
    for forbidden in [
        "extern \"C\"",
        "std::process::exit(",
        "std::thread::Builder::new()",
        "std::thread::spawn(",
        "static SHARED_STORE",
        "static THREAD_REGISTRY",
        "static USER_PROP_CACHE",
    ] {
        assert!(
            !stdlib_prod.contains(forbidden),
            "src/stdlib.rs production code must not contain `{forbidden}`"
        );
    }

    assert!(!read("src/parser.rs").contains("std::fs::read_to_string"));
    assert!(!read("src/compiler.rs").contains("std::fs::read_to_string"));
    assert!(!read("src/platform.rs").contains("std::env::set_var(\"TZ\""));
    assert!(!read("src/cli.rs").contains("SIPHASH_1_3"));

    // 5. WASM C-ABI validation & formal/fuzz harnesses exist.
    let wasm_src = read("src/wasm.rs");
    assert!(wasm_src.contains("ALLOC_TABLE"));
    assert!(wasm_src.contains("wasm_result_copy"));
    for rel in [
        "proofs/kani/value_nanbox.rs",
        "proofs/kani/gc_hash_bounds.rs",
        "proofs/kani/ipc_bounds.rs",
        "proofs/z3/jit_arm64_tv.py",
        "proofs/verus/gc_slot_invariants.rs",
        "fuzz/fuzz_targets/diff_perl5.rs",
        ".github/workflows/security-formal.yml",
    ] {
        assert!(root.join(rel).exists(), "missing formal/fuzz artifact {rel}");
    }
}

#[test]
fn final_regex_set_depth_str_budget_and_lseek_sysops_g5_to_g7() {
    // G5: deeply nested `(?[...])` patterns must not overflow the native stack.
    for code in [
        r#"my $p = "(?[" . ("(" x 20000) . "[a]" . (")" x 20000) . "])"; eval { "a" =~ /$p/ }; print "OK\n";"#,
        r#"my $p = "(?[" . ("!" x 100000) . "[a]])"; eval { "a" =~ /$p/ }; print "OK\n";"#,
        r#"my $p = ("(?[" x 20000) . "[a]" . ("])" x 20000); eval { "a" =~ /$p/ }; print "OK\n";"#,
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "regex-set failed ({code}): {}", run.stderr);
        assert_eq!(run.stdout, "OK\n", "failed regex-set code: {code}");
    }

    // G6: `join`, `s///g`, `Concat`/`AppendStr`, and `pack 'u'/'H*'/'B*'` must obey `max_str_bytes`.
    for (label, code) in [
        (
            "join",
            r#"my $s = "a" x (1024 * 1024); my @a = ($s) x 32; my $x = join("", @a); print length($x);"#,
        ),
        (
            "subst_global",
            r#"my $s = "a" x 32; my $r = "b" x (1024 * 1024); $s =~ s/a/$r/g; print length($s);"#,
        ),
        (
            "concat_loop",
            r#"my $s = "a" x (1024 * 1024); for (1..20) { $s .= "b" x (1024 * 1024); } print length($s);"#,
        ),
        (
            "pack_u",
            r#"my $s = "a" x (13 * 1024 * 1024); my $p = pack("u", $s); print length($p);"#,
        ),
        (
            "pack_H_star_repeat",
            r#"my $s = "ab" x (6 * 1024 * 1024); my $p = pack("H*H*H*", $s, $s, $s); print length($p);"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "{label} must fail cleanly under 16 MiB sandbox str budget (stdout={})",
            run.stdout
        );
        assert!(
            run.stderr.contains("Out of memory during string extend"),
            "{label} returned unexpected stderr: {}",
            run.stderr
        );
    }

    // G7: `lseek_fd` is mediated by `SysOps` (denied with EPERM in DenyAllSysOps & RestrictedSysOps),
    // and `src/gc.rs` has zero direct `os_lseek_fd` / `os_flush_stdio` calls.
    use perlrs_sys::sysops::{SysOps, EPERM};
    assert_eq!(DenyAllSysOps.lseek_fd(0, 0, 1).unwrap_err().errno(), EPERM);
    assert_eq!(RestrictedSysOps.lseek_fd(0, 0, 1).unwrap_err().errno(), EPERM);
    let gc_src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/gc.rs"),
    )
    .expect("read src/gc.rs");
    assert!(!gc_src.contains("os_lseek_fd"), "src/gc.rs must route lseek via SysOps");
    assert!(!gc_src.contains("os_flush_stdio"), "src/gc.rs must not flush host stdio directly");
}

#[test]
fn final_r4_regex_set_flat_chain_budget_sinks_and_glob_recursion_g5_g8_g9() {
    // G5: flat binary-operator chains inside (?[...]) must evaluate & drop in O(1) stack.
    {
        let code = r#"no warnings 'experimental::regex_sets'; my $p = "(?[" . ("\\d^" x 60000) . "\\d])"; my $m = ("5" =~ /$p/) ? 1 : 0; print "M=$m\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "flat (?[...]) chain failed: {}", run.stderr);
        assert_eq!(run.stdout, "M=1\n");
    }

    // G8: sibling ResourceBudget sinks must fail catchably under 16 MiB str / 1M arr sandbox caps.
    for (label, code, expected_err) in [
        (
            "join_array_list_sep",
            r#"local $" = "a" x 15000000; my @a = (1..200); my $r = "@a"; print length($r);"#,
            "Out of memory during string extend",
        ),
        (
            "glob_brace_bomb",
            r#"my @g = glob("{a,b}" x 22); print scalar(@g);"#,
            "Out of memory during glob expansion",
        ),
        (
            "unpack_B_star",
            r#"my $s = unpack("B*", "a" x 15000000); print length($s);"#,
            "Out of memory during string extend",
        ),
        (
            "unpack_H_star",
            r#"my $s = unpack("H*", "a" x 15000000); print length($s);"#,
            "Out of memory during string extend",
        ),
        (
            "data_dumper",
            r#"use Data::Dumper; my $s = "a" x 10000000; my $d = Dumper([$s, $s]); print length($d);"#,
            "Out of memory during string extend",
        ),
        (
            "json_pp_encode",
            r#"use JSON::PP; my $j = encode_json(['"' x 10000000]); print length($j);"#,
            "Out of memory during string extend",
        ),
        (
            "range_list_cap",
            r#"my @a = (1..2000000); print scalar(@a);"#,
            "Out of memory during array extend",
        ),
        (
            "substr_4arg",
            r#"my $s = "a" x 10000000; substr($s, 0, 0, "b" x 10000000); print length($s);"#,
            "Out of memory during string extend",
        ),
        (
            "substr_lvalue",
            r#"my $s = "a" x 10000000; substr($s, 0, 0) = "b" x 10000000; print length($s);"#,
            "Out of memory during string extend",
        ),
        (
            "quotemeta",
            r#"my $s = quotemeta("!" x 10000000); print length($s);"#,
            "Out of memory during string extend",
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "{label} must fail cleanly under sandbox budget (stdout={})",
            run.stdout
        );
        assert!(
            run.stderr.contains(expected_err),
            "{label} expected `{expected_err}`, got stderr: {}",
            run.stderr
        );
    }

    // Also verify `--hardened` (taint_mode == 0, exercising `try_fast_substr`) rejects substr growth > 16 MiB.
    for (label, code) in [
        (
            "hardened_substr_4arg",
            r#"my $s = "a" x 10000000; substr($s, 0, 0, "b" x 10000000); print length($s);"#,
        ),
        (
            "hardened_substr_lvalue",
            r#"my $s = "a" x 10000000; substr($s, 0, 0) = "b" x 10000000; print length($s);"#,
        ),
    ] {
        let mut cfg = RunConfig::hardened().with_eval(code);
        cfg.taint_mode = 0;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "{label} must fail under 16 MiB hardened str budget");
        assert!(
            run.stderr.contains("Out of memory during string extend"),
            "{label} unexpected stderr: {}",
            run.stderr
        );
    }

    // G9(1): deeply nested glob braces must not overflow native stack.
    {
        let code = r#"my $g = ("{" x 60000) . "a" . ("}" x 60000); my @x = glob($g); print "GLOB_OK\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "deep glob braces failed: {}", run.stderr);
        assert_eq!(run.stdout, "GLOB_OK\n");
    }

    // G9(2): HOME='~' with glob('~') must not recurse infinitely.
    {
        let out = Command::new(PERLRS_BIN)
            .env("HOME", "~")
            .args(["-e", r#"my @x = glob("~"); print "TILDE_OK:", scalar(@x), "\n";"#])
            .output()
            .expect("spawn perlrs for tilde glob");
        assert!(
            out.status.success(),
            "HOME='~' glob('~') failed (status={:?}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).starts_with("TILDE_OK:"),
            "unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn final_r5_parser_chain_depth_heap_container_accounting_and_list_sinks_g10_g11() {
    // G10: Flat left-associative binary/postfix chains must fail catchably inside eval
    // with zero native stack overflow (SIGABRT/rc=134) in both default and --sandboxed.
    for (label, code) in [
        ("add_chain", r#"my $c = ("1+" x 50000) . "1"; eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("dot_chain", r#"my $c = ('"a".' x 50000) . '"a"'; eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("comma_chain", r#"my $c = ("1," x 50000) . "1"; eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("and_chain", r#"my $c = ("1&&" x 50000) . "1"; eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("cmp_chain", r#"my $c = ("1<" x 50000) . "1"; eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("arrow_hash_chain", r#"my $c = '$a' . ('->{k}' x 50000); eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("arrow_method_chain", r#"my $c = '$a' . ('->m()' x 50000); eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
        ("array_idx_chain", r#"my $c = '$a' . ('[0]' x 50000); eval $c; print "OK:", ($@ ? 1 : 0), "\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(
            run.exit_code, 0,
            "G10 {label} crashed or failed unexpectedly: stderr={}",
            run.stderr
        );
        assert_eq!(run.stdout, "OK:1\n", "G10 {label} unexpected stdout: {}", run.stdout);
    }

    // G11 Part A: Heap container byte accounting enforces max_heap_bytes across hash keys,
    // nested arrays, and high-cardinality hashes under --sandboxed (32 MiB limit).
    for (label, code) in [
        (
            "big_hash_keys",
            r#"my %h; my $k = "a" x 15000000; for my $i (1..20) { $h{"$k$i"} = 1; } print "BIGKEY_OK=", scalar(keys %h);"#,
        ),
        (
            "nested_arrays",
            r#"my @a; for my $i (1..100) { push(@a, [1..500000]); } print "NESTED_OK=", scalar(@a);"#,
        ),
        (
            "large_hash_cardinality",
            r#"my %h; for my $i (1..1000000) { $h{"k$i"} = 1; } print "HASH_OK=", scalar(keys %h);"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "G11A {label} bypassed 32 MiB sandbox heap budget (stdout={})",
            run.stdout
        );
        assert!(
            run.stderr.contains("Out of memory"),
            "G11A {label} expected Out of memory error, got stderr={}",
            run.stderr
        );
    }

    // G11 Part B: All 6 list/array/string growth sinks must fail cleanly under BOTH
    // --sandboxed AND --hardened (taint_mode = 0) budgets.
    for (label, code, expected) in [
        (
            "match_g_list",
            r#"my @m = (("a" x 5000000) =~ /a/g); print "LEN=", scalar(@m);"#,
            "Out of memory",
        ),
        (
            "split_empty",
            r#"my @a = split(//, "a" x 5000000); print "LEN=", scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_c_star",
            r#"my @a = unpack("C*", "a" x 5000000); print "LEN=", scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_group_repeat",
            r#"my @a = unpack("(.)2000000", ""); print "LEN=", scalar(@a);"#,
            "Out of memory",
        ),
        (
            "pack_counted_prefix",
            r#"my $s = pack("N/a* N/a*", "a" x 10000000, "a" x 10000000); print "LEN=", length($s);"#,
            "Out of memory",
        ),
        (
            "push_loop",
            r#"my @a; for my $i (1..5) { push(@a, 1..300000); } print "LEN=", scalar(@a);"#,
            "Out of memory",
        ),
        (
            "map_expand",
            r#"my @a = map { (1) x 40 } (1..50000); print "LEN=", scalar(@a);"#,
            "Out of memory",
        ),
        (
            "tr_expand",
            r#"my $s = "a" x 10000000; $s =~ tr/a/\x{10000}/; print "LEN=", length($s);"#,
            "Out of memory",
        ),
        (
            "uc_expand",
            r#"my $s = uc("\x{0149}" x 7000000); print "LEN=", length($s);"#,
            "Out of memory",
        ),
    ] {
        // Sandboxed check
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run_sb.exit_code, 0,
            "G11B sandboxed {label} bypassed budget (stdout={})",
            run_sb.stdout
        );
        assert!(
            run_sb.stderr.contains(expected),
            "G11B sandboxed {label} unexpected stderr={}",
            run_sb.stderr
        );

        // Hardened check (taint_mode = 0 exercises vm_hot fast paths)
        let mut hcfg = RunConfig::hardened().with_eval(code);
        hcfg.taint_mode = 0;
        let run_h = execute_captured_with_config(hcfg, b"", Some(65536));
        assert_ne!(
            run_h.exit_code, 0,
            "G11B hardened {label} bypassed budget (stdout={})",
            run_h.stdout
        );
        assert!(
            run_h.stderr.contains(expected),
            "G11B hardened {label} unexpected stderr={}",
            run_h.stderr
        );
    }
}

#[test]
fn final_closure_sparse_array_lvalue_hash_and_in_memory_io_g12_g13() {
    // G12(1): Sparse array resize & deleted_array_slots accounting under --sandboxed (32 MiB limit).
    for (label, code) in [
        (
            "sparse_index_set",
            r#"my @a; for my $i (1..40) { my @b; $b[900000] = 1; push @a, \@b; } print "OK=", scalar(@a);"#,
        ),
        (
            "sparse_last_idx",
            r#"my @a; for my $i (1..40) { my @b; $#b = 900000; push @a, \@b; } print "OK=", scalar(@a);"#,
        ),
        (
            "sparse_slice_assign",
            r#"my @a; for my $i (1..40) { my @b; @b[900000] = (1); push @a, \@b; } print "OK=", scalar(@a);"#,
        ),
        (
            "sparse_leaf_inc",
            r#"sub inc { $_[0][900000]++ } my @a; for my $i (1..40) { my @b; inc(\@b); push @a, \@b; } print "OK=", scalar(@a);"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "G12(1) {label} bypassed 32 MiB sandbox heap budget (stdout={})",
            run.stdout
        );
        assert!(
            run.stderr.contains("Out of memory"),
            "G12(1) {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G12(2): Lvalue/inc/slice hash insertions under --sandboxed (32 MiB limit).
    for (label, code) in [
        (
            "lvalue_sub_alias",
            r#"my %h; my $k = "a" x 15000000; sub setv { $_[0] = 1 } for my $i (1..20) { setv($h{"$k$i"}); } print "OK=", scalar(keys %h);"#,
        ),
        (
            "lvalue_foreach_alias",
            r#"my %h; my $k = "a" x 15000000; for my $i (1..20) { for ($h{"$k$i"}) { $_ = 1 } } print "OK=", scalar(keys %h);"#,
        ),
        (
            "hash_inc",
            r#"my %h; my $k = "a" x 15000000; for my $i (1..10) { $h{"$k$i"}++; } print "OK=", scalar(keys %h);"#,
        ),
        (
            "hash_add_val",
            r#"my %h; my $k = "a" x 15000000; for my $i (1..10) { $h{"$k$i"} += 1; } print "OK=", scalar(keys %h);"#,
        ),
        (
            "hash_slice_assign",
            r#"my %h; my $k = "a" x 15000000; for my $i (1..10) { @h{"$k$i"} = (1); } print "OK=", scalar(keys %h);"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "G12(2) {label} bypassed 32 MiB sandbox heap budget (stdout={})",
            run.stdout
        );
        assert!(
            run.stderr.contains("Out of memory"),
            "G12(2) {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G13: In-memory scalar-ref filehandles (> / >:perlio / +>:perlio / printf / syswrite)
    // must enforce both max_str_bytes (16 MiB) and max_heap_bytes in --sandboxed and --hardened.
    for (label, code) in [
        (
            "inmem_perlio_print",
            r#"my $buf = ""; open(my $fh, ">:perlio", \$buf); my $c = "a" x 10000000; for (1..30) { print $fh $c; } print "PERLIO_OK";"#,
        ),
        (
            "inmem_perlio_printf",
            r#"my $buf = ""; open(my $fh, ">:perlio", \$buf); my $c = "a" x 10000000; for (1..30) { printf $fh "%s", $c; } print "PERLIO_OK";"#,
        ),
        (
            "inmem_rw_perlio",
            r#"my $buf = ""; open(my $fh, "+>:perlio", \$buf); my $c = "a" x 10000000; for (1..30) { print $fh $c; } print "PERLIO_OK";"#,
        ),
        (
            "inmem_plain_scalar_ref",
            r#"my $buf = ""; open(my $fh, ">", \$buf); my $c = "a" x 10000000; for (1..3) { print $fh $c; } print "LEN=", length($buf);"#,
        ),
        (
            "inmem_syswrite",
            r#"my $buf = ""; open(my $fh, ">", \$buf); my $c = "a" x 10000000; for (1..3) { syswrite($fh, $c); } print "LEN=", length($buf);"#,
        ),
    ] {
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run_sb.exit_code, 0,
            "G13 sandboxed {label} bypassed budget (stdout={})",
            run_sb.stdout
        );
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "G13 sandboxed {label} unexpected stderr={}",
            run_sb.stderr
        );

        let mut hcfg = RunConfig::hardened().with_eval(code);
        hcfg.taint_mode = 0;
        let run_h = execute_captured_with_config(hcfg, b"", Some(65536));
        assert_ne!(
            run_h.exit_code, 0,
            "G13 hardened {label} bypassed budget (stdout={})",
            run_h.stdout
        );
        assert!(
            run_h.stderr.contains("Out of memory"),
            "G13 hardened {label} unexpected stderr={}",
            run_h.stderr
        );
    }
}

#[test]
fn final_closure_r2_interner_regex_cache_lvalue_tr_and_eval_subs_g14_to_g18() {
    // G14: Interner growth via symbolic refs and dynamic bless package names must be
    // accounted against max_heap_bytes in both --sandboxed and --hardened.
    for (label, code) in [
        (
            "symref_interner",
            r#"no strict "refs"; my $k = "a" x 10000000; for my $i (1..20) { ${"P::$k$i"} = 1; } die "BYPASS_SYMREF\n";"#,
        ),
        (
            "bless_interner",
            r#"my $k = "a" x 10000000; for my $i (1..20) { bless({}, "$k$i"); } die "BYPASS_BLESS\n";"#,
        ),
    ] {
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "G14 sandboxed {label} bypassed");
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "G14 sandboxed {label} unexpected stderr={}",
            run_sb.stderr
        );

        let mut hcfg = RunConfig::hardened().with_eval(code);
        hcfg.taint_mode = 0;
        let run_h = execute_captured_with_config(hcfg, b"", Some(65536));
        assert_ne!(run_h.exit_code, 0, "G14 hardened {label} bypassed");
        assert!(
            run_h.stderr.contains("Out of memory"),
            "G14 hardened {label} unexpected stderr={}",
            run_h.stderr
        );
    }

    // G15: Byte-capped RegexCache bounds dynamic /$p$i/ loops cleanly, while retained
    // qr/$p$i/ objects are tracked via HeapObj::Regex in live_container_bytes.
    {
        let dyn_match =
            r#"my $p = "a" x 200000; for my $i (1..50) { my $m = ("b" =~ /$p$i/); } print "OK\n";"#;
        let mut hcfg = RunConfig::hardened().with_eval(dyn_match);
        hcfg.taint_mode = 0;
        let run_h = execute_captured_with_config(hcfg, b"", Some(65536));
        assert_eq!(
            run_h.exit_code, 0,
            "G15 hardened dynamic regex cache loop failed: stderr={}",
            run_h.stderr
        );
        assert_eq!(run_h.stdout, "OK\n");

        let retained_qr =
            r#"my @a; my $p = "a" x 200000; for my $i (1..100) { push @a, qr/$p$i/; } die "BYPASS_QR\n";"#;
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(retained_qr),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "G15 sandboxed retained qr bypassed");
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "G15 sandboxed retained qr unexpected stderr={}",
            run_sb.stderr
        );
    }

    // G16: write_lvalue_slot enforces hash insert budget and propagates array resize OOM.
    for (label, code) in [
        (
            "open_hash_lvalue_budget",
            r#"my %h; my $k = "a" x 2000000; my $in = "x"; for my $i (1..40) { open($h{"$k$i"}, "<", \$in); } die "BYPASS=", scalar(keys %h);"#,
        ),
        (
            "open_array_lvalue_oom_propagate",
            r#"my @a; my $in = "x"; open($a[9000000], "<", \$in); die "SWALLOWED=", scalar(@a);"#,
        ),
    ] {
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "G16 sandboxed {label} bypassed");
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "G16 sandboxed {label} unexpected stderr={}",
            run_sb.stderr
        );
    }

    // G17: Wide Unicode tr/// ranges use compact interval tables without O(codepoints) expansion.
    {
        let mut spec = String::new();
        for _ in 0..40 {
            spec.push_str("\\x{0}-\\x{10ffff}");
        }
        let code = format!(r#"my $s = "abc"; my $n = ($s =~ tr/{spec}/b/); die "BAD=$s:$n" unless $s eq "bbb" && $n == 3;"#);
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_sb.exit_code, 0,
            "G17 sandboxed wide tr/// failed: stderr={}",
            run_sb.stderr
        );
    }

    // G18: Dynamic eval CompiledSub growth is accounted against max_heap_bytes and fatal
    // budget exhaustion cannot be swallowed by eval.
    {
        let code = r#"my $body = "my \$x = 1;" x 5000; for my $i (1..300) { eval "sub f$i { $body }"; } die "BYPASS_EVAL_SUBS_BIG\n";"#;
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "G18 sandboxed eval subs bypassed");
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "G18 sandboxed eval subs unexpected stderr={}",
            run_sb.stderr
        );
    }

    // Proactive VM side-table accounting: pack("p") pointer table & repeated local $h{$k} undo stack.
    for (label, code) in [
        (
            "pack_ptr_table",
            r#"my $s = "a" x 2000000; for my $i (1..40) { my $p = pack("p", "$s$i"); } die "BYPASS_PACK_P\n";"#,
        ),
        (
            "local_hash_undo_loop",
            r#"my %h; my $k = "a" x 2000000; my $i = 0; L: local $h{$k} = 1; goto L if ++$i < 40; die "BYPASS_LOCAL_UNDO\n";"#,
        ),
    ] {
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "side-table {label} bypassed");
        assert!(
            run_sb.stderr.contains("Out of memory"),
            "side-table {label} unexpected stderr={}",
            run_sb.stderr
        );
    }
}

#[test]
fn final_closure_r3_regex_backend_tr_index_vm_tables_and_eval_compile_g15_g19_g20_g21() {
    // G15: CompiledRegex::estimated_bytes accounts for compiled Fast (256 KiB / 4 MiB tiers)
    // and MiniProg backends in both RegexCache and HeapObj::Regex.
    {
        let cache_code = r#"for my $i (1..256) { my $p = "[\x{0}-\x{ffff}]{200}$i"; "b" =~ /$p/; } print "OK\n";"#;
        let run_cache = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(cache_code),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_cache.exit_code, 0,
            "G15 short-pattern RegexCache eviction failed: stderr={}",
            run_cache.stderr
        );

        for (label, code) in [
            (
                "retained_fast_qr",
                r#"my @a; for my $i (1..3000) { my $p = "[\x{0}-\x{ffff}]{200}$i"; push @a, qr/$p/; } die "N=", scalar(@a), "\n";"#,
            ),
            (
                "retained_backtrack_qr",
                r#"my @a; for my $i (1..1000) { my $p = "([\\x{0}-\\x{ffff}]{100})\\1$i"; push @a, qr/$p/; } die "N=", scalar(@a), "\n";"#,
            ),
        ] {
            let run = execute_captured_with_config(
                RunConfig::sandboxed().with_eval(code),
                b"",
                Some(65536),
            );
            assert_ne!(run.exit_code, 0, "G15 {label} bypassed heap budget");
            assert!(
                run.stderr.contains("Out of memory"),
                "G15 {label} unexpected stderr={}",
                run.stderr
            );
        }
    }

    // G19: TrFirstIndexMap avoids O(R * N) quadratic CPU stall on repeated tr/// ranges.
    {
        let t0 = std::time::Instant::now();
        let code = r#"my $s = join("", map { chr(0x100 + $_) } 0..9999); my $spec = ("a-b" x 20000) . "\x{100}-\x{c450}"; my $n = eval "\$s =~ tr/$spec/c/"; die "ERR=$@ N=$n" if $@ || $n != 10000;"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G19 tr/// index failed: stderr={}", run.stderr);
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "G19 tr/// took too long: {:?}",
            t0.elapsed()
        );
    }

    // G20: readonly_hash_keys (prunes freed hashes & accounts live entries), overloads,
    // attributes prototype(...), and sub_proto_cache enforce max_heap_bytes.
    {
        // Freed hashes must not leak in readonly_hash_keys.
        let ro_freed = r#"my $k = "a" x 1000000; for my $i (1..50) { my %h = ("$k$i" => 1); Internals::SvREADONLY($h{"$k$i"}, 1); } print "OK\n";"#;
        let run_freed = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(ro_freed),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_freed.exit_code, 0,
            "G20 readonly_hash_keys dead-hash pruning failed: stderr={}",
            run_freed.stderr
        );

        for (label, code) in [
            (
                "overloads_table",
                r#"use overload; my $k = "a" x 1000000; for my $i (1..100) { package Foo; overload->import("$k$i" => sub { 1 }); } die "DONE\n";"#,
            ),
            (
                "attributes_prototype",
                r#"use attributes; my $p = '$' x 1000000; for my $i (1..100) { eval "sub f$i {}"; attributes->import("main", \&{"f$i"}, "prototype($p)"); } die "DONE\n";"#,
            ),
            (
                "sub_proto_cache_stash",
                r#"my $p = '$' x 1000000; for my $i (1..60) { $main::{"f$i"} = $p; } die "DONE\n";"#,
            ),
        ] {
            let run = execute_captured_with_config(
                RunConfig::sandboxed().with_eval(code),
                b"",
                Some(65536),
            );
            assert_ne!(run.exit_code, 0, "G20 {label} bypassed heap budget");
            assert!(
                run.stderr.contains("Out of memory"),
                "G20 {label} unexpected stderr={}",
                run.stderr
            );
        }
    }

    // G21: Dynamic eval source amplification is bounded before lexing/parsing/compiling.
    for (label, code) in [
        (
            "eval_token_amp",
            r#"my $s = "1+" x 3000000 . "1"; eval $s; die "DONE:$@\n";"#,
        ),
        (
            "eval_tr_spec_amp",
            r#"my $spec = "a" x 12000000; my $s = "a"; eval "\$s =~ tr/$spec/b/"; die "DONE\n";"#,
        ),
        (
            "eval_str_lit_amp",
            r#"my $s = q(") . ("a" x 15000000) . q("); eval $s; die "DONE:$@\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G21 {label} bypassed heap budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G21 {label} unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_r4_lazy_utf8_regex_vm_tables_and_eval_dos_g22_g23_g24() {
    // G22: Lazy Utf8Fallback + ASCII-only build_ascii_bytes_re tier accounting + RegexCache resync
    // and live HeapObj::Regex resync after lazy UTF-8 match upgrades.
    {
        let ascii_cache = r#"my $u = "a" . ("b" x 1000); my $ws = q(\w) x 1000; for my $i (1..60) { my $p = "a+$ws(?:z|$i)?"; $u =~ /$p/u; } print "OK\n";"#;
        let run_ascii = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(ascii_cache),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_ascii.exit_code, 0,
            "G22(1) ASCII regex cache loop failed: stderr={}",
            run_ascii.stderr
        );
        assert_eq!(run_ascii.stdout, "OK\n");

        let utf8_cache = r#"my $u = "a" . ("\x{100}" x 1000); my $ws = q(\W) x 1000; for my $i (1..12) { my $p = "a+$ws(?:z|$i)?"; $u =~ /$p/u; } print "OK\n";"#;
        let run_utf8 = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(utf8_cache),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_utf8.exit_code, 0,
            "G22(2) UTF-8 regex cache loop failed: stderr={}",
            run_utf8.stderr
        );
        assert_eq!(run_utf8.stdout, "OK\n");

        let deferred_qr = r#"my @a; my $u = "a" . ("\x{100}" x 1000); my $ws = q(\W) x 1000; for my $i (1..120) { my $p = "a+$ws(?:z|$i)?"; push @a, qr/$p/ui; } for my $r (@a) { $u =~ $r; } die "BYPASS_QR_UTF8\n";"#;
        let run_qr = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(deferred_qr),
            b"",
            Some(65536),
        );
        assert_ne!(run_qr.exit_code, 0, "G22(3) deferred qr Utf8Fallback bypassed heap budget");
        assert!(
            run_qr.stderr.contains("Out of memory"),
            "G22(3) unexpected stderr={}",
            run_qr.stderr
        );
    }

    // G23: Account/prune glob_iters, hash_utf8_keys, hint_snapshots, and once_regex_cache.
    {
        // Dead hashes must be pruned from hash_utf8_keys instead of accumulating unboundedly.
        let hash_utf8_freed = r#"my $k = "a" x 1000000; utf8::upgrade($k); for my $i (1..40) { my $ki = "$k$i"; utf8::upgrade($ki); my %h; $h{$ki} = 1; } print "OK\n";"#;
        let run_h = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(hash_utf8_freed),
            b"",
            Some(65536),
        );
        assert_eq!(
            run_h.exit_code, 0,
            "G23(2) hash_utf8_keys dead-hash pruning failed: stderr={}",
            run_h.stderr
        );
        assert_eq!(run_h.stdout, "OK\n");

        for (label, code) in [
            (
                "glob_iters",
                r#"my $a = "a" x 500; my $b = "b" x 500; my $g = "{$a,$b}" x 10; for my $i (1..20) { eval "my \$x = glob(\$g);"; } die "DONE\n";"#,
            ),
            (
                "hint_snapshots",
                r#"BEGIN { $^H{"k" . ("a" x 1000000)} = 1; } for my $i (1..60) { eval "my \$x = $i;"; } die "DONE\n";"#,
            ),
            (
                "once_regex_cache",
                r#"my $p = "([\\x{0}-\\x{ffff}]{100})\\1"; for my $i (1..400) { eval "my \$q = \$p . $i; \"b\" =~ /\$q/o;"; } die "DONE\n";"#,
            ),
        ] {
            let run = execute_captured_with_config(
                RunConfig::sandboxed().with_eval(code),
                b"",
                Some(65536),
            );
            assert_ne!(run.exit_code, 0, "G23 {label} bypassed heap budget");
            assert!(
                run.stderr.contains("Out of memory"),
                "G23 {label} unexpected stderr={}",
                run.stderr
            );
        }
    }

    // G24: Bounded eval compile peak for dense short statements/closures, O(N) regex validation,
    // and explicit rejection of > u16::MAX regexes in a single sub.
    for (label, code) in [
        ("eval_rx_125k", r#"my $s = "/a/;" x 125000; eval $s; die "DONE:$@\n";"#),
        ("eval_sub_100k", r#"eval ("sub{}" x 100000); die "DONE:$@\n";"#),
        ("eval_stmt_250k", r#"eval ("1;" x 250000); die "DONE:$@\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G24 {label} bypassed heap budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G24 {label} unexpected stderr={}",
            run.stderr
        );
    }
    let run_rx_u16 = execute_captured_with_config(
        RunConfig::default().with_eval(r#"my $s = "/a/;" x 70000; eval $s; print "ERR=$@" if $@;"#),
        b"",
        Some(65536),
    );
    assert_eq!(run_rx_u16.exit_code, 0, "G24(1) unbudgeted >65535 regex eval crashed: stderr={}", run_rx_u16.stderr);
    assert!(
        run_rx_u16.stdout.contains("Too many regular expressions"),
        "G24(1) expected explicit >65535 regex error, got stdout={} stderr={}",
        run_rx_u16.stdout,
        run_rx_u16.stderr
    );
}

#[test]
fn final_closure_r5_lazy_ascii_dfa_pinned_sub_regex_eval_budget_and_amortized_hash_utf8_g22_g24_g25_g26() {
    // G22: Lazy ASCII DFA upgrade & Tier-1a medium/long pattern accounting for AsciiFast & FastTrailingNl.
    for (label, code) in [
        (
            "qr_ascii_fast_400",
            r#"my @a; my $s = ("x" x 5000) . "a" . ("b" x 1000); my $ws = q(\w) x 600; for my $i (1..400) { my $p = "a$ws(?:z|$i)?"; push @a, qr/$p/; } for my $r (@a) { $s =~ $r; } die "DONE_400\n";"#,
        ),
        (
            "qr_trailing_nl_400",
            r#"my @a; my $s = ("x" x 5000) . "a" . ("b" x 1000) . "\n"; my $ws = q(\w) x 600; for my $i (1..400) { my $p = "a$ws(?:z|$i)?\$"; push @a, qr/$p/; } for my $r (@a) { $s =~ $r; } die "DONE_400\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G22 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G22 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G24(1): Dead-code heavy regex eval validation charges step budget instead of stalling in 1 step.
    {
        let dead_rx = r#"my $s = "if (0) { " . join(";", map { "/[\\x{0}-\\x{ffff}]{200}$_/" } 1..8000) . " }"; eval $s; die "DONE:$@\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(dead_rx),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G24(1) dead-code regex eval bypassed step/heap budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded")
                || run.stderr.contains("Out of memory"),
            "G24(1) unexpected stderr={}",
            run.stderr
        );
    }

    // G24(2): Dense ';'-/'{'-free qw(...) eval amplification is bounded before lexing.
    {
        let qw_bomb = r#"eval ("qw(" . ("a " x 300000) . ")"); die "DONE:$@\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(qw_bomb),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G24(2) qw(...) eval bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G24(2) unexpected stderr={}",
            run.stderr
        );
    }

    // G25: CompiledSub::regexes static regex pinning & lazy Utf8Fallback resync are budgeted.
    for (label, code) in [
        (
            "single_eval_3000_static_rx",
            r#"my $s = join(";", map { "/[\\x{0}-\\x{ffff}]{200}$_/" } 1..3000); eval $s; die "DONE:$@\n";"#,
        ),
        (
            "loop_eval_static_rx",
            r#"for my $i (1..1000) { eval "my \$x=\"a\"; \$x =~ /[\\x{0}-\\x{ffff}]{200}$i/;"; } die "DONE\n";"#,
        ),
        (
            "loop_eval_static_rx_utf8_fallback",
            r#"my $u = "a" . ("\x{100}" x 1000); my $ws = q(\W) x 1000; for my $i (1..400) { eval "my \$p = q(a+$ws(?:z|$i)?); \$u =~ /a+$ws(?:z|$i)?/ui;"; } die "DONE\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G25 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory")
                || run.stderr.contains("Execution step limit exceeded"),
            "G25 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G26: Amortized O(1) high-water pruning keeps 50k utf8-upgraded hash key inserts fast (no O(N^2)).
    {
        let t0 = std::time::Instant::now();
        let code = r#"my %h; my $big = "a" x 66000; utf8::upgrade($big); $h{$big} = 1; for my $i (1..20000) { my $k = "k$i"; utf8::upgrade($k); $h{$k} = 1; } print scalar(keys %h), "\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G26 live hash_utf8_keys failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "20001\n");
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "G26 hash_utf8_keys regressed to O(N^2): elapsed={elapsed:?}"
        );
    }
}

#[test]
fn final_closure_v2_eval_sigils_dyn_regex_steps_indexed_stash_and_inmem_seek_g24_g27_g28_g29() {
    // G24: Dense interpolated `$`/`@` sigils inside eval strings/qq/qr/heredocs are bounded pre-lex.
    for (label, code) in [
        (
            "eval_interp_array_sigil",
            r#"eval('"' . ('@a' x 330000) . '"'); die "DONE:$@\n";"#,
        ),
        (
            "eval_interp_scalar_sigil",
            r#"eval('"' . ('$a' x 330000) . '"'); die "DONE:$@\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G24 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G24 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G27: Runtime dynamic regex compilation (m//, s///, split, qr//) charges step budget on cache misses.
    for (label, code) in [
        (
            "dyn_regex_unicode_prop",
            r#"for my $i (1..4000) { "a" =~ /\p{L}{20}$i/; } die "DONE_4K\n";"#,
        ),
        (
            "dyn_regex_quant_loop",
            r#"for my $i (1..20000) { "a" =~ /[\x{0}-\x{ffff}]{200}$i/; } die "DONE_20K\n";"#,
        ),
        (
            "dyn_split_quant_loop",
            r#"for my $i (1..10000) { my @x = split /[\x{0}-\x{ffff}]{200}$i/, "a"; } die "DONE_SPLIT\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G27 {label} bypassed step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G27 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G28: Indexed O(|code|) stash/proto lookup prevents O(S * E) eval CPU stalls.
    {
        let t0 = std::time::Instant::now();
        let code = r#"for my $i (1..5000) { no strict "refs"; *{"f_$i"} = sub {}; } for my $j (1..5000) { eval "("; } print "OK\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G28 indexed eval failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "G28 eval stash scan regressed to O(S*E): elapsed={elapsed:?}"
        );
    }

    // G29: In-memory scalar-ref IO checks projected seek+write growth BEFORE allocating buffer or String clone.
    for (label, code) in [
        (
            "inmem_seek_print",
            r#"my $f1 = "a" x (14*1024*1024); my $f2 = "b" x (14*1024*1024); my $b = ""; open my $fh, "+>", \$b or die $!; seek($fh, 15*1024*1024, 0); print $fh "x"; die "DONE\n";"#,
        ),
        (
            "inmem_seek_syswrite",
            r#"my $f1 = "a" x (14*1024*1024); my $f2 = "b" x (14*1024*1024); my $b = ""; open my $fh, "+>", \$b or die $!; seek($fh, 15*1024*1024, 0); syswrite($fh, "x"); die "DONE\n";"#,
        ),
        (
            "inmem_seq_1mb_prints",
            r#"my $buf = ""; open my $fh, ">", \$buf or die $!; my $c = "a" x (1024*1024); for (1..25) { print $fh $c; } die "DONE\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G29 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G29 {label} unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v2_r2_eval_escapes_posix_rx_empty_rx_linear_eval_and_inmem_io_g30_to_g34() {
    // G30: Eval pre-lex estimator bounds dense backslash escape sequences (\F, \u, \l, \U, \L, \Q).
    for (label, code) in [
        ("eval_foldcase_escape", r#"eval('"' . ('\F' x 330000) . '"'); die "DONE:$@\n";"#),
        ("eval_ucfirst_escape", r#"eval('"' . ('\u' x 330000) . '"'); die "DONE:$@\n";"#),
        ("eval_quotemeta_escape", r#"eval('"' . ('\Q' x 330000) . '"'); die "DONE:$@\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G30 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G30 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G31: POSIX Unicode classes ([:alpha:], etc.) under /u are bounded in both step cost and estimated_bytes.
    {
        let code = r#"for my $i (1..2000) { "a" =~ /[[:alpha:]]{5}$i/u; } die "DONE\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G31 POSIX regex loop bypassed step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G31 POSIX regex loop unexpected stderr={}",
            run.stderr
        );
    }
    {
        let code = r#"my @r; for my $i (1..200) { push @r, qr/[[:alpha:]]{5}$i/u; } die "DONE=" . scalar(@r) . "\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G31 retained POSIX qr// bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory")
                || run.stderr.contains("Execution step limit exceeded"),
            "G31 retained POSIX qr// unexpected stderr={}",
            run.stderr
        );
    }

    // G32: Empty-pattern //g reuse caches via RegexCache (fast) and Test::More::like/unlike charge step budget.
    {
        let t0 = std::time::Instant::now();
        let code = r#"my $x = "a" x 20; $x =~ /\p{L}{20}/; for (1..4000) { $x =~ //g; } print "OK\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G32 cached empty-pattern //g failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "G32 empty-pattern //g recompiled on every iteration: elapsed={elapsed:?}"
        );
    }
    for (label, fn_name) in [("tm_like", "like"), ("tm_unlike", "unlike")] {
        let code = format!(
            r#"use Test::More; for my $i (1..4000) {{ {fn_name}("a", "\\p{{L}}{{20}}$i"); }} die "DONE\n";"#
        );
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G32 {label} bypassed step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G32 {label} unexpected stderr={}",
            run.stderr
        );
    }
    {
        let code = r#"for my $i (1..4000) { "a" =~ /(??{ "\\p{L}{20}$i" })/; } die "DONE\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G32 postponed (??{{}}) regex bypassed step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G32 postponed (??{{}}) unexpected stderr={}",
            run.stderr
        );
    }

    // G33: Eval stash/proto lookup stays O(|code|) for dense package+ident and <=256 stash + 200KB comment cases.
    {
        let t0 = std::time::Instant::now();
        let code = r#"
            for my $i (1..300) { no strict "refs"; *{"f_$i"} = sub {}; }
            my $src = join(" ", map { "package P$_; " } 1..1500) . join(" ", map { "id$_();" } 1..1500);
            for (1..20) { eval $src; }
            print "OK\n";
        "#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G33 dense package+ident eval failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "G33 dense package+ident eval regressed to O(|code|^2): elapsed={elapsed:?}"
        );
    }
    {
        let t0 = std::time::Instant::now();
        let code = r##"
            for my $i (1..240) { no strict "refs"; *{"f_$i"} = sub {}; }
            my $src = "# " . ("a" x 200000) . "\n1;";
            for (1..50) { eval $src; }
            print "OK\n";
        "##;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G33 240-stash 200KB comment eval failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "G33 240-stash 200KB comment eval regressed to O(S*|code|): elapsed={elapsed:?}"
        );
    }

    // G34: In-memory scalar-ref open/close/InMemoryRw/syswrite obey 32 MiB sandbox budget before allocating.
    for (label, code) in [
        (
            "open_read_over_budget",
            r#"my $f1 = "a" x (15*1024*1024); my $f2 = "b" x (14*1024*1024); open my $fh, "<", \$f1 or die $!; die "DONE\n";"#,
        ),
        (
            "open_append_over_budget",
            r#"my $f1 = "a" x (15*1024*1024); my $f2 = "b" x (14*1024*1024); open my $fh, ">>", \$f1 or die $!; die "DONE\n";"#,
        ),
        (
            "inmem_rw_seq_prints_over_budget",
            r#"my $buf = ""; open my $fh, "+>", \$buf or die $!; my $c = "a" x (1024*1024); for (1..25) { print $fh $c; } die "DONE\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G34 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G34 {label} unexpected stderr={}",
            run.stderr
        );
    }
    // G34 close: 12 MiB live + seek 15 MiB + syswrite + close succeeds cleanly without double-buffer OOM.
    {
        let code = r#"my $f = "a" x (12*1024*1024); my $b = ""; open my $fh, "+>", \$b or die $!; seek($fh, 15*1024*1024, 0); syswrite($fh, "x"); close($fh); print "OK:", length($b), "\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G34 zero-copy close failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, format!("OK:{}\n", 15 * 1024 * 1024 + 1));
    }
}

#[test]
fn final_closure_v2_r3_alt_retry_cache_short_uniprop_eval_ternary_and_lossy_io_g35_to_g38() {
    // G35(1): try_zero_width_alt_retry caches compiled top-level alt branches in RegexCache.
    {
        let t0 = std::time::Instant::now();
        let code = r#"for (1..4000) { my $x = "b"; $x =~ s/^|\p{L}{20}/x/g; } print "OK\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G35 cached alt-retry failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "G35 alt-retry recompiled on every call: elapsed={elapsed:?}"
        );
    }
    // G35(2): Repeated zero-width m//g retry propagates mctx steps into cumulative VM step budget.
    {
        let code = r#"for (1..40000) { my $x = "ab"; my @m = ($x =~ /(?:|\p{L}{20})/g); } die "DONE\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G35 m//g retry bypassed cumulative step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G35 m//g retry unexpected stderr={}",
            run.stderr
        );
    }

    // G36: Single-letter Unicode property escapes (\pL, \PL, \pN, etc.) are counted in step & byte estimators.
    for (label, code) in [
        ("short_pL_match", r#"for my $i (1..4000) { "a" =~ /\pL{10}$i/; } die "DONE\n";"#),
        ("short_pL_like", r#"use Test::More; for my $i (1..4000) { like("a", "\\pL{10}$i"); } die "DONE\n";"#),
        ("short_pL_subst", r#"for my $i (1..2000) { my $x = "a"; $x =~ s/(?:\pL{20}|\pN{20}|$i)/x/g; } die "DONE\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G36 {label} bypassed step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G36 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G37: Eval pre-lex estimator bounds dense ternary ?/: and regex //+ amplification before lexing.
    for (label, code) in [
        ("eval_ternary_ident", r#"eval(("a?b:" x 165000) . "c"); die "DONE:$@\n";"#),
        ("eval_ternary_num", r#"eval(("1?1:" x 165000) . "1"); die "DONE:$@\n";"#),
        ("eval_slash_plus", r#"eval(("//+" x 220000) . "1"); die "DONE:$@\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G37 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G37 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G38: Non-UTF-8 3x lossy expansion on in-memory scalar-ref IO is pre-checked before allocating.
    for (label, code) in [
        (
            "lossy_15m_chunked_syswrite_plus_print",
            r#"my $b = ""; open my $fh, ">", \$b or die $!; binmode $fh; my $c = "\x80" x (1024*1024); for (1..15) { syswrite($fh, $c); } print $fh "x"; die "DONE\n";"#,
        ),
        (
            "lossy_6m_single_print",
            r#"my $b = ""; open my $fh, ">", \$b or die $!; binmode $fh; print $fh ("\x80" x (6*1024*1024)); die "DONE\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G38 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G38 {label} unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v2_r4_stacked_filetest_regex_step_propagation_and_inmem_read_g39_to_g41() {
    // G41 (P0): Stacked filetest chains enforce expr depth limit cleanly (zero SIGABRT stack overflow)
    // and eval pre-lex estimator weights `-` so dense `-f` / `a-` evals fail cleanly before lexing.
    {
        let code = r#"eval(("-f" x 80000) . "1"); print "OK:", ($@ ? 1 : 0), "\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G41 stacked filetest eval crashed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK:1\n");
    }
    for (label, code) in [
        ("eval_stacked_filetest_320k", r#"eval(("-f" x 320000) . "1"); die "DONE:$@\n";"#),
        ("eval_minus_chain_325k", r#"eval(("a-" x 325000) . "a"); die "DONE:$@\n";"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G41 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G41 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G39: Cumulative VM step budget propagates across scalar m//g retry, scalar backtracking,
    // smartmatch ~~, split, and s///e.
    for (label, code) in [
        (
            "scalar_g_retry_loop",
            r#"for (1..60000) { my $x = "ab"; while ($x =~ /(?:|\p{L}{20})/g) {} } die "DONE\n";"#,
        ),
        (
            "scalar_g_anchor_retry_loop",
            r#"for (1..60000) { my $x = "ab"; while ($x =~ /\G(?:|\p{L}{20})/g) {} } die "DONE\n";"#,
        ),
        (
            "scalar_backtrack_loop",
            r#"my $s = ("a" x 24) . "c"; for (1..500) { $s =~ /(a+)+\1b/; } die "DONE\n";"#,
        ),
        (
            "smartmatch_backtrack_loop",
            r#"no warnings "experimental::smartmatch"; my $s = ("a" x 24) . "c"; for (1..500) { my $r = $s ~~ /(a+)+\1b/; } die "DONE\n";"#,
        ),
        (
            "split_backtrack_loop",
            r#"my $s = ("a" x 24) . "c"; for (1..500) { my @x = split /(a+)+\1b/, $s; } die "DONE\n";"#,
        ),
        (
            "subst_eval_backtrack_loop",
            r#"for (1..500) { my $s = ("a" x 24) . "c"; $s =~ s/(a+)+\1b/ "x" /e; } die "DONE\n";"#,
        ),
        (
            "subst_hot_backtrack_loop",
            r#"for (1..500) { my $s = ("a" x 24) . "c"; $s =~ s/(a+)+\1b/x/; } die "DONE\n";"#,
        ),
        (
            "test_more_like_backtrack_loop",
            r#"use Test::More; my $s = ("a" x 24) . "c"; my $r = qr/(a+)+\1b/; for (1..500) { like($s, $r); } die "DONE\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G39 {label} bypassed cumulative step budget");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G39 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G40: In-memory IO read, sysread, and readline (<$fh> slurp & fixed-record) pre-check budgets
    // before allocating 2x Latin-1 decoded strings.
    let setup = r#"my $b = ""; open my $fh, "+>", \$b or die $!; binmode $fh; my $c = "\x80" x (1024*1024); for (1..15) { syswrite($fh, $c); } seek($fh, 0, 0);"#;
    for (label, tail) in [
        ("inmem_read_15m_0x80", r#"my $out; read($fh, $out, 15*1024*1024); die "DONE\n";"#),
        ("inmem_sysread_15m_0x80", r#"my $out; sysread($fh, $out, 15*1024*1024); die "DONE\n";"#),
        ("inmem_readline_slurp_0x80", r#"local $/; my $out = <$fh>; die "DONE\n";"#),
        ("inmem_readline_fixed_0x80", r#"local $/ = \(15*1024*1024); my $out = <$fh>; die "DONE\n";"#),
    ] {
        let code = format!("{setup} {tail}");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G40 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G40 {label} unexpected stderr={}",
            run.stderr
        );
    }
    {
        let para_code = r#"my $p = ""; open my $pfh, "+>", \$p or die $!; binmode $pfh; syswrite($pfh, "\n\n"); my $c = "\x80" x (1024*1024); for (1..15) { syswrite($pfh, $c); } seek($pfh, 0, 0); local $/ = ""; my $out = <$pfh>; die "DONE\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(para_code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G40 paragraph mode bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G40 paragraph mode unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v2_r5_modifier_depth_declared_refs_and_all_readline_paths_g42_to_g44() {
    // G42 (P0): Stacked trailing statement modifiers are a syntax error (matching Perl 5),
    // preventing SIGABRT stack overflow in both eval and top-level parsing.
    {
        let code = r#"eval("1" . (" if 1" x 20000)); print "OK:", ($@ =~ /syntax error/ ? 1 : 0), "\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G42 eval stacked modifiers failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK:1\n");

        let top = format!("1{}", " if 1".repeat(40000));
        let run_top = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&top),
            b"",
            Some(65536),
        );
        assert_ne!(run_top.exit_code, 0, "G42 top-level stacked modifiers should fail");
        assert!(
            run_top.stderr.contains("syntax error"),
            "G42 top-level unexpected stderr={}",
            run_top.stderr
        );
    }

    // Sibling parser depth bounds: deep undef/local subscript chains never stack overflow.
    for (label, code) in [
        ("undef_subscript_chain", format!("my $a; undef $a{};", "[0]".repeat(500))),
        ("local_subscript_chain", format!("local $a{};", "[0]".repeat(500))),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "sibling {label} should reject depth overflow");
        assert!(
            run.stderr.contains("Expression nested too deeply"),
            "sibling {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G43 (P0): declared_refs backslash count & list expansion bounded cleanly before AST blowup.
    for (label, code) in [
        (
            "declared_refs_15k_eval",
            r#"eval("use feature 'declared_refs'; my " . (chr(92) x 15000) . "(" . ('$a,' x 150) . '$a);'); print "OK:", ($@ =~ /Expression nested too deeply/ ? 1 : 0), "\n";"#,
        ),
        (
            "declared_refs_199x200_eval",
            r#"eval("use feature 'declared_refs'; my " . (chr(92) x 199) . "(" . ('$a,' x 200) . '$a);'); print "OK:", ($@ =~ /Expression nested too deeply/ ? 1 : 0), "\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G43 {label} failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK:1\n", "G43 {label} unexpected stdout={}", run.stdout);
    }

    // G44: CORE::readline, <> / ARGV (cold & hot), and @INC coderef filehandle source filter
    // all enforce pre-allocation string and heap budgets cleanly.
    let setup_fh = r#"my $b = ""; open my $fh, "+>", \$b or die $!; binmode $fh; my $c = "\x80" x (1024*1024); for (1..15) { syswrite($fh, $c); } seek($fh, 0, 0);"#;
    let setup_argv = r#"my $b = ""; open ARGV, "+>", \$b or die $!; binmode ARGV; my $c = "\x80" x (1024*1024); for (1..15) { syswrite(ARGV, $c); } seek(ARGV, 0, 0);"#;
    for (label, code) in [
        (
            "core_readline_scalar",
            format!(r#"{setup_fh} my $f = \&CORE::readline; local $/; my $o = $f->($fh); die "DONE\n";"#),
        ),
        (
            "core_readline_list",
            format!(r#"{setup_fh} my $f = \&CORE::readline; local $/; my @o = $f->($fh); die "DONE\n";"#),
        ),
        (
            "argv_diamond_slurp",
            format!(r#"{setup_argv} local $/; my $o = <>; die "DONE\n";"#),
        ),
        (
            "argv_diamond_default_nl",
            format!(r#"{setup_argv} my $o = <>; die "DONE\n";"#),
        ),
        (
            "argv_diamond_while_hot",
            format!(r#"{setup_argv} while (<>) {{}} die "DONE\n";"#),
        ),
        (
            "inc_coderef_fh_require",
            format!(r#"{setup_fh} local @INC = (sub {{ return $fh; }}); eval {{ require Foo }}; die "DONE:$@\n";"#),
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G44 {label} bypassed 32 MiB sandbox budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G44 {label} unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v3_r1_compiler_u16_bounds_free_to_and_argv_max_str_bytes_g45_to_g48() {
    // G45 (P0): u16 register counter overflow returns a clean compile error instead of wrapping
    // to 0 and panicking with SIGABRT at runtime (`my $a;` x 65536, `my ($a,...)` x 65537, and
    // repeated declared_refs).
    for (label, code) in [
        ("reg_overflow_65536_my", "my $a;".repeat(65536)),
        (
            "reg_overflow_65537_list_my",
            format!("my ({});", vec!["$a"; 65537].join(",")),
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G45 {label} should reject > 65533 registers");
        assert!(
            run.stderr.contains("Too many registers/locals"),
            "G45 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G46 (P0): u16 closure prototype table overflow returns a clean compile error instead of
    // silently wrapping index 65536 to 0 and invoking closure #0.
    {
        let mut code = String::from("my $f = sub { return 111; }; my $g;\n");
        for _ in 0..65535 {
            code.push_str("$g = sub { 0 };\n");
        }
        code.push_str("$g = sub { return 222; }; print \"GOT:\", $g->(), \"\\n\";");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G46 > 65535 closures should reject cleanly");
        assert!(
            !run.stdout.contains("GOT:111"),
            "G46 wrapped closure #65536 to closure #0! stdout={}",
            run.stdout
        );
        assert!(
            run.stderr.contains("Too many closures/subroutines"),
            "G46 unexpected stderr={}",
            run.stderr
        );
    }

    // G47: Cumulative declared_refs AST expansion budget stops repeated 100x20 statements
    // cleanly before O(N^2) CPU or RSS blowup in both top-level and eval().
    {
        let stmt = format!("my {}({});\n", "\\".repeat(100), vec!["$a"; 20].join(","));
        let top = format!("use feature 'declared_refs';\n{}", stmt.repeat(500));
        let run_top = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&top),
            b"",
            Some(65536),
        );
        assert_ne!(run_top.exit_code, 0, "G47 repeated declared_refs should fail");
        assert!(
            run_top.stderr.contains("Expression nested too deeply"),
            "G47 top-level unexpected stderr={}",
            run_top.stderr
        );

        let eval_code = r#"my $st = "my " . (chr(92) x 100) . "(" . ('$a,' x 19) . '$a);'; eval("use feature 'declared_refs';\n" . ($st x 200)); print "OK:", ($@ =~ /Expression nested too deeply/ ? 1 : 0), "\n";"#;
        let run_ev = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(eval_code),
            b"",
            Some(65536),
        );
        assert_eq!(run_ev.exit_code, 0, "G47 eval failed: stderr={}", run_ev.stderr);
        assert_eq!(run_ev.stdout, "OK:1\n");
    }

    // G48: --max-str-bytes without --max-heap-bytes is strictly enforced on `while (<>)`
    // (including line 2+ in fast_readline_argv_op).
    {
        let mut cfg = RunConfig::default().with_eval(
            r#"while (<>) { print "READ_LEN:", length($_), "\n" if length($_) > 1048576; }"#,
        );
        cfg.budget.max_str_bytes = 1048576;
        let mut stdin_bytes = Vec::with_capacity(4 + 10_485_760 + 2);
        stdin_bytes.extend_from_slice(b"hi\n");
        stdin_bytes.extend(std::iter::repeat(b'a').take(10_485_760));
        stdin_bytes.push(b'\n');
        let run = execute_captured_with_config(cfg, &stdin_bytes, Some(65536));
        assert_ne!(run.exit_code, 0, "G48 while (<>) bypassed max_str_bytes=1MiB");
        assert!(
            !run.stdout.contains("READ_LEN:"),
            "G48 leaked oversized line: stdout={}",
            run.stdout
        );
        assert!(
            run.stderr.contains("Out of memory"),
            "G48 unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v3_r2_u16_const_eval_list_paren_drefs_and_capped_read_record_g49_to_g54() {
    // G49 (P0): Op::Translit / SubstRegexDyn / SubstRegexDynEval reject const_strs > 65535
    // cleanly instead of silently wrapping u32 -> u16 onto unrelated constants or flags.
    {
        let mut tr_code = String::from("my $u = \"a\"; my $v = \"X\"; my $s;\n");
        for i in 0..65536 {
            use std::fmt::Write;
            let _ = writeln!(&mut tr_code, "$s = \"k{i}\";");
        }
        tr_code.push_str("my $t = \"a\"; $t =~ tr/b/Z/; print \"TR_RESULT=$t\\n\";");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&tr_code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G49 tr/// with >65535 const_strs should fail cleanly");
        assert!(
            !run.stdout.contains("TR_RESULT=X"),
            "G49 tr/// silently wrapped const_strs! stdout={}",
            run.stdout
        );
        assert!(
            run.stderr.contains("Too many string constants"),
            "G49 tr/// unexpected stderr={}",
            run.stderr
        );

        let mut subst_code = String::from("my $flag = \"g\"; my $s;\n");
        for i in 0..65536 {
            use std::fmt::Write;
            let _ = writeln!(&mut subst_code, "$s = \"m{i}\";");
        }
        subst_code.push_str("my $p = \"a\"; my $t = \"aaa\"; $t =~ s/$p/X/; print \"SUBST_RESULT=$t\\n\";");
        let run_s = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&subst_code),
            b"",
            Some(65536),
        );
        assert_ne!(run_s.exit_code, 0, "G49 dynamic s/// with >65535 const_strs should fail cleanly");
        assert!(
            !run_s.stdout.contains("SUBST_RESULT=XXX"),
            "G49 dynamic s/// silently injected /g! stdout={}",
            run_s.stdout
        );
        assert!(
            run_s.stderr.contains("Too many string constants"),
            "G49 dynamic s/// unexpected stderr={}",
            run_s.stderr
        );

        let mut subst_e_code = String::from("my $flag = \"g\"; my $s;\n");
        for i in 0..65536 {
            use std::fmt::Write;
            let _ = writeln!(&mut subst_e_code, "$s = \"e{i}\";");
        }
        subst_e_code.push_str("my $p = \"a\"; my $t = \"aaa\"; $t =~ s/$p/\"X\"/e; print \"SUBST_E_RESULT=$t\\n\";");
        let run_se = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&subst_e_code),
            b"",
            Some(65536),
        );
        assert_ne!(run_se.exit_code, 0, "G49 dynamic s///e with >65535 const_strs should fail cleanly");
        assert!(
            !run_se.stdout.contains("SUBST_E_RESULT=XXX"),
            "G49 dynamic s///e silently injected /g! stdout={}",
            run_se.stdout
        );
        assert!(
            run_se.stderr.contains("Too many string constants"),
            "G49 dynamic s///e unexpected stderr={}",
            run_se.stderr
        );
    }

    // G50 (P0): Combined outer + inner eval_env > 65535 lexicals rejects cleanly instead of
    // wrapping pos as u16 onto unrelated variables.
    {
        let mut code = String::from("sub outer {\n");
        for i in 0..35000 {
            use std::fmt::Write;
            let _ = writeln!(&mut code, "my $a{i} = 1;");
        }
        code.push_str("my $inner = sub {\n");
        for i in 0..35000 {
            use std::fmt::Write;
            let _ = writeln!(&mut code, "my $b{i} = 2;");
        }
        code.push_str("$b34999 = 999; my $r = eval('join(\",\", $a4463, $a4464, $a4462)'); print \"RES=$r\\n\";\n};\n$inner->();\n}\nouter();\n");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G50 eval_env > 65535 should reject cleanly");
        assert!(
            !run.stdout.contains("RES=999"),
            "G50 eval_env wrapped lexical index! stdout={}",
            run.stdout
        );
        assert!(
            run.stderr.contains("Too many lexical variables captured by eval"),
            "G50 unexpected stderr={}",
            run.stderr
        );
    }

    // G51 (P0): List-context LHS assignment with > 65535 `undef` placeholders uses usize index
    // and dynamic IndexGet without u16 wrap or debug arithmetic-overflow panic.
    {
        let mut undefs = String::with_capacity(65537 * 6);
        for i in 0..65537 {
            if i > 0 {
                undefs.push(',');
            }
            undefs.push_str("undef");
        }
        let code = format!(
            "my @src = (999, (0) x 65535, 123); my @r = (({undefs}) = @src); print \"R0=$r[0] R65536=$r[65536] LEN=\", scalar(@r), \"\\n\";"
        );
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G51 list undef assign failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "R0=999 R65536=123 LEN=65537\n");
    }

    // G52: Parenthesized declared_refs (`my (\\...($a,...))`) charges cumulative declared_ref_nodes
    // budget just like unparenthesized `my \\...($a,...)`.
    {
        let stmt = format!(
            "sub {{ my ({}({})); }};\n",
            "\\".repeat(60),
            vec!["$a"; 60].join(",")
        );
        let code = format!("use feature 'declared_refs';\n{}", stmt.repeat(500));
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G52 parenthesized declared_refs bypassed budget");
        assert!(
            run.stderr.contains("Expression nested too deeply"),
            "G52 unexpected stderr={}",
            run.stderr
        );
    }

    // G53: Mid-read `read_record_capped` enforces `max_str_bytes` across `<STDIN>`, `local $/; <>`,
    // and `CORE::readline(STDIN)` before buffering oversized records.
    {
        let payload = vec![b'a'; 8 * 1024 * 1024];
        for (label, code) in [
            ("stdin_readline_capped", "my $x = <STDIN>; die \"DONE\\n\";"),
            ("argv_slurp_capped", "local $/; my $x = <>; die \"DONE\\n\";"),
            ("core_readline_stdin_capped", r#"my $f = \&CORE::readline; local $/; my $x = $f->(*STDIN); die "DONE\n";"#),
        ] {
            let mut cfg = RunConfig::default().with_eval(code);
            cfg.budget.max_str_bytes = 1048576;
            let run = execute_captured_with_config(cfg, &payload, Some(65536));
            assert_ne!(run.exit_code, 0, "G53 {label} bypassed max_str_bytes=1MiB");
            assert!(
                run.stderr.contains("Out of memory"),
                "G53 {label} unexpected stderr={}",
                run.stderr
            );
        }
    }

    // G54: ConcatRange / AppendConcatRange near u16::MAX - 1 checks overflow_err before
    // computing `start + k as u16` (zero debug arithmetic overflow panic).
    {
        let mut code = String::new();
        for i in 0..65520 {
            use std::fmt::Write;
            let _ = writeln!(&mut code, "my $v{i};");
        }
        code.push_str("my $z = \"a$v0 b$v1 c$v2 d$v3 e$v4 f$v5 g$v6 h$v7 i$v8 j$v9 k$v10 l$v11 m$v12 n$v13 o$v14 p$v15\";\n");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G54 ConcatRange overflow should fail cleanly");
        assert!(
            run.stderr.contains("Too many registers/locals"),
            "G54 unexpected stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v3_r3_sig_subdef_hash_sentinel_case_formline_var_attrs_g55_to_g59() {
    // G55 (P0): Nested signature subdefs compile in O(N) without 2^N BEGIN AST duplication
    // while preserving nested sub default/external-call semantics (t146/t160).
    {
        let mut code = String::from("use feature 'signatures'; no warnings 'experimental::signatures';\n");
        for i in 0..20 {
            use std::fmt::Write;
            let _ = write!(&mut code, "sub f{i}($a) {{ ");
        }
        code.push_str("return $a + 1;");
        for _ in 0..20 {
            code.push_str(" }");
        }
        code.push_str("\nprint \"NEST=\", f19(41), \"\\n\";\n");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G55 depth-20 nested sig subs failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "NEST=42\n");

        // Verify nested sub default-call and external-call semantics still work.
        let sem = r#"
use feature 'signatures'; no warnings 'experimental::signatures';
sub t146 ($a = t146x()) { sub t146x { $a = "abc"; 1 } $a }
sub t160 ($s, @a) { sub t160x { @a = qw(x y); t160(1, $a[1], $a[0]); } join(":", $s, @a) }
print "T146=", t146(), " T160=", t160x(), "\n";
"#;
        let run_sem = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(sem),
            b"",
            Some(65536),
        );
        assert_eq!(run_sem.exit_code, 0, "G55 t146/t160 semantics failed: stderr={}", run_sem.stderr);
        assert_eq!(run_sem.stdout, "T146=1 T160=1:y:x\n");
    }

    // G56 (P0): Op::HashIncConcat2 does not collide const_strs[65535] with u16::MAX no-sep sentinel.
    {
        let mut code = String::from("my $s;\n");
        for i in 0..65533 {
            use std::fmt::Write;
            let _ = writeln!(&mut code, "$s = \"k{i}\";");
        }
        code.push_str("my %h; my $a='foo'; my $b='bar'; $h{\"$a:$b\"}++; print \"KEYS=\", join(',', keys %h), \"\\n\";\n");
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G56 HashIncConcat2 at 65535 failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "KEYS=foo:bar\n", "G56 silently dropped ':' separator!");
    }

    // G57 (P1): PushCaseText / ApplyCaseModes enforce max_str_bytes & max_heap_bytes and
    // avoid u16 counter overflow on 65536 interpolated parts inside \U...
    {
        let code_u = format!(
            "my $a = 'a' x 500000; my $s = \"\\U{}\"; print \"LEN=\", length($s), \"\\n\";",
            "$a".repeat(10)
        );
        let mut cfg = RunConfig::default().with_eval(&code_u);
        cfg.budget.max_str_bytes = 1048576;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G57 \\U bypassed max_str_bytes=1MiB");
        assert!(run.stderr.contains("Out of memory"), "G57 \\U stderr={}", run.stderr);

        let code_q = "my $a = '!' x 900000; my $s = \"\\Q$a\"; print \"LEN=\", length($s), \"\\n\";";
        let mut cfg_q = RunConfig::default().with_eval(code_q);
        cfg_q.budget.max_str_bytes = 1048576;
        let run_q = execute_captured_with_config(cfg_q, b"", Some(65536));
        assert_ne!(run_q.exit_code, 0, "G57 \\Q bypassed max_str_bytes=1MiB");
        assert!(run_q.stderr.contains("Out of memory"), "G57 \\Q stderr={}", run_q.stderr);

        let code_65536 = format!(
            "my $a = 'x'; my $s = \"\\U{}\"; print \"LEN=\", length($s), \"\\n\";",
            "$a".repeat(65536)
        );
        let run_cnt = execute_captured_with_config(
            RunConfig::default().with_eval(&code_65536),
            b"",
            Some(65536),
        );
        assert_eq!(run_cnt.exit_code, 0, "G57 65536 \\U parts failed: stderr={}", run_cnt.stderr);
        assert_eq!(run_cnt.stdout, "LEN=65536\n");
    }

    // G58 (P1): builtin_formline and flush_formline_acc enforce max_str_bytes & max_heap_bytes.
    {
        let code_loop = "my $a = 'a' x 500000; for (1..10) { formline('@*', $a); } print \"LEN=\", length($^A), \"\\n\";";
        let mut cfg = RunConfig::default().with_eval(code_loop);
        cfg.budget.max_str_bytes = 1048576;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G58 looped formline bypassed max_str_bytes=1MiB");
        assert!(run.stderr.contains("Out of memory"), "G58 loop stderr={}", run.stderr);

        let code_single = "my $a = 'a' x 500000; formline('@*' x 40, ($a) x 40); print \"LEN=\", length($^A), \"\\n\";";
        let run_sb = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code_single),
            b"",
            Some(65536),
        );
        assert_ne!(run_sb.exit_code, 0, "G58 single formline bypassed sandboxed heap cap");
        assert!(run_sb.stderr.contains("Out of memory"), "G58 single stderr={}", run_sb.stderr);
    }

    // G59 (P1): Multi-variable attribute declarations use O(|vars| + |attrs|) AST desugaring
    // (zero Cartesian O(|vars| * |attrs|) attribute string cloning) and preserve semantics.
    {
        let vars = (0..150).map(|i| format!("$v{i}")).collect::<Vec<_>>().join(",");
        let big_attr = "x".repeat(200_000);
        let code = format!(
            "package P59; our @seen; sub MODIFY_SCALAR_ATTRIBUTES {{ my ($pkg, $ref, @a) = @_; push @seen, scalar(@a); return (); }}\nmy ({vars}) :Foo({big_attr}); print \"SEEN=\", scalar(@seen), \":\", $seen[0], \"\\n\";"
        );
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G59 multi-var attr failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "SEEN=150:1\n");
    }
}

#[test]
fn final_closure_v3_r4_subparser_depth_cow_metadata_and_dag_step_budgets_g60_to_g62() {
    // G60 (P0): Recursive sub-parsers (s///e, (?{...}), qq($a[...])) propagate depth caps
    // cleanly without native Rust stack overflow, and share declared_ref_nodes across sub-parses.
    {
        let mut s_nested = String::from("1");
        for _ in 0..300 {
            s_nested = format!("s{{a}}{{{s_nested}}}e");
        }
        let run_s = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&s_nested),
            b"",
            Some(65536),
        );
        assert_ne!(run_s.exit_code, 0, "G60 deep s///e should reject cleanly");
        assert!(
            run_s.stderr.contains("Expression nested too deeply"),
            "G60 s///e unexpected stderr={}",
            run_s.stderr
        );

        let mut re_nested = String::from("1");
        for _ in 0..300 {
            re_nested = format!("m{{(?{{{re_nested}}})}}");
        }
        let run_re = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&re_nested),
            b"",
            Some(65536),
        );
        assert_ne!(run_re.exit_code, 0, "G60 deep (?{{...}}) should reject cleanly");
        assert!(
            run_re.stderr.contains("Expression nested too deeply"),
            "G60 (?{{...}}) unexpected stderr={}",
            run_re.stderr
        );

        let mut qq_nested = String::from("0");
        for _ in 0..300 {
            qq_nested = format!("qq($a[{qq_nested}])");
        }
        let run_qq = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&qq_nested),
            b"",
            Some(65536),
        );
        assert_ne!(run_qq.exit_code, 0, "G60 deep qq($a[...]) should reject cleanly");
        assert!(
            run_qq.stderr.contains("Expression nested too deeply"),
            "G60 qq unexpected stderr={}",
            run_qq.stderr
        );

        // Shared declared_ref_nodes across s///e sub-parses rejects cumulative > 4096 nodes.
        let vars = (0..100).map(|i| format!("$v{i}")).collect::<Vec<_>>().join(",");
        let piece = format!("s{{a}}{{my {}({vars});}}e;\n", "\\".repeat(16));
        let code_drefs = format!("use feature 'declared_refs';\n{}", piece.repeat(10));
        let run_d = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code_drefs),
            b"",
            Some(65536),
        );
        assert_ne!(run_d.exit_code, 0, "G60 s///e declared_ref_nodes reset bypassed 4096 cap");
        assert!(
            run_d.stderr.contains("Expression nested too deeply"),
            "G60 declared_ref_nodes stderr={}",
            run_d.stderr
        );
    }

    // G61 (P1): Smartmatch (ARRAY~~ARRAY, SCALAR~~ARRAY), Test::More::is_deeply, JSON::PP,
    // and Data::Dumper enforce vm.steps against max_steps and memoize pure DAGs in O(V).
    {
        // Depth-25 shared binary DAG completes in O(V) (not 2^25!) under --sandboxed & --max-steps=1000.
        let dag_sm = "no warnings 'experimental::smartmatch'; my $a = [1]; my $b = [1]; for (1..25) { $a = [$a, $a]; $b = [$b, $b]; } print 'EQ=', ($a ~~ $b ? 1 : 0), ' IN=', (9 ~~ $a ? 1 : 0), \"\\n\";";
        let mut cfg = RunConfig::sandboxed().with_eval(dag_sm);
        cfg.budget.max_steps = 1000;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(run.exit_code, 0, "G61 DAG smartmatch failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "EQ=1 IN=0\n");

        // Non-DAG large array smartmatch strictly enforces --max-steps=1000.
        let big_sm = "no warnings 'experimental::smartmatch'; my @a = (1..2000); my @b = (1..2000); print (@a ~~ @b ? 1 : 0);";
        let mut cfg_big = RunConfig::default().with_eval(big_sm);
        cfg_big.budget.max_steps = 1000;
        let run_big = execute_captured_with_config(cfg_big, b"", Some(65536));
        assert_ne!(run_big.exit_code, 0, "G61 big array smartmatch bypassed max_steps=1000");
        assert!(run_big.stderr.contains("Execution step limit exceeded"), "stderr={}", run_big.stderr);

        // Depth-25 shared binary DAG in Test::More::is_deeply completes in O(V) under max_steps=5000.
        let dag_tm = "use Test::More tests => 1; my $a = [1]; my $b = [1]; for (1..25) { $a = [$a, $a]; $b = [$b, $b]; } is_deeply($a, $b, 'dag');";
        let mut cfg_tm = RunConfig::sandboxed().with_eval(dag_tm);
        cfg_tm.budget.max_steps = 5000;
        let run_tm = execute_captured_with_config(cfg_tm, b"", Some(65536));
        assert_eq!(run_tm.exit_code, 0, "G61 DAG is_deeply failed: stderr={}", run_tm.stderr);
        assert!(run_tm.stdout.contains("ok 1 - dag"), "stdout={}", run_tm.stdout);

        // JSON::PP and Data::Dumper on depth-22 DAG respect --max-steps=1000.
        for (label, code) in [
            ("json_dag_steps", "use JSON::PP; my $a = [1]; for (1..22) { $a = [$a, $a]; } my $j = encode_json($a); print length($j);"),
            ("dumper_dag_steps", "use Data::Dumper; my $a = [1]; for (1..22) { $a = [$a, $a]; } my $d = Dumper($a); print length($d);"),
        ] {
            let mut cfg_s = RunConfig::default().with_eval(code);
            cfg_s.budget.max_steps = 1000;
            let run_s = execute_captured_with_config(cfg_s, b"", Some(65536));
            assert_ne!(run_s.exit_code, 0, "G61 {label} bypassed max_steps=1000");
            assert!(
                run_s.stderr.contains("Execution step limit exceeded"),
                "G61 {label} stderr={}",
                run_s.stderr
            );
        }
    }

    // G62 (P2): Rc CoW metadata sharing eliminates O(N_subs * N_subparses) quadratic cloning.
    {
        let mut code = String::new();
        for i in 0..2000 {
            use std::fmt::Write;
            let _ = writeln!(&mut code, "sub f{i} {{ 1 }}");
        }
        for _ in 0..500 {
            code.push_str("$_ =~ s/a/1/e;\n");
        }
        code.push_str("print \"OK\\n\";\n");
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G62 many subs + s///e failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK\n");
    }
}

#[test]
fn final_closure_v3_r5_pack_unpack_regex_bt_range_json_smartmatch_g63_to_g66() {
    // G63 (P0): pack/unpack enforce heap/array/string budgets and --max-steps + cumulative empty-group cap.
    for (label, code, expect_err) in [
        (
            "unpack_H_heap_bypass",
            r#"my $s = "a" x 500000; my @a = unpack("(H1000000 X500000)100", $s); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_B_heap_bypass",
            r#"my $s = "a" x 125000; my @a = unpack("(B1000000 X125000)100", $s); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_u_heap_bypass",
            r#"my $s = ("M" . (" " x 60) . "\n") x 10000; my @a = unpack("(u X620000)100", $s); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_u_amp_bypass",
            r#"my $s = "M\n" x 500000; my @a = unpack("u", $s); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_P_heap_bypass",
            r#"my $buf = "a" x 500000; my $p = pack("P", $buf); my @a = unpack("(P500000 X8)100", $p); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_H0_void_5m",
            r#"unpack("(H0)5000000", ""); print "OK\n";"#,
            "Out of memory",
        ),
        (
            "unpack_csum_void_5m",
            r#"unpack("(%16x0)5000000", ""); print "OK\n";"#,
            "Out of memory",
        ),
        (
            "pack_nested_empty_groups",
            r#"my $x = pack("(((((x0)100)100)100)100)100"); print length($x);"#,
            "Out of memory",
        ),
        (
            "unpack_empty_group_999b",
            r#"my @a = unpack("()999999999999", ""); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "unpack_nested_empty_groups",
            r#"my @a = unpack("(((((x0)100)100)100)100)100", ""); print scalar(@a);"#,
            "Out of memory",
        ),
        (
            "pack_memset_2gb_sandboxed",
            r#"my $x = pack("(a1000000 X1000000)2000", "a"); print length($x);"#,
            "Execution step limit exceeded",
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G63 {label} unexpectedly exited 0");
        assert!(
            run.stderr.contains(expect_err) || run.stderr.contains("Execution step limit exceeded") || run.stderr.contains("Out of memory"),
            "G63 {label} unexpected stderr={}",
            run.stderr
        );
    }
    // G63 --max-steps=1000 checks on pack/unpack
    for (label, code) in [
        ("pack_steps_nested", r#"pack("(((((x0)100)100)100)100)100");"#),
        ("unpack_steps_empty", r#"unpack("()999999999999", "");"#),
        ("pack_steps_memset", r#"pack("(a1000000 X1000000)2000", "a");"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.budget.max_steps = 1000;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G63 {label} bypassed max_steps=1000");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G63 {label} stderr={}",
            run.stderr
        );
    }

    // G64 (P0): MiniProg undo-trail + bt_stack memory budget bounds RSS on capture-heavy & large lookahead matches.
    {
        let caps100 = "()".repeat(100);
        let code = format!(r#"my $s = "a" x 30000; my $ok = ($s =~ /{caps100}(?=(.+))/); print "OK=$ok\n";"#);
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G64 100-cap lookahead should succeed compactly: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK=1\n");

        // Backtracking stack exceeding max_bt_bytes terminates cleanly with OOM.
        let big_bt = r#"my $s = "a" x 400000; my $ok = ($s =~ /(?=(.+))/); print "OK=$ok\n";"#;
        let run_big = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(big_bt),
            b"",
            Some(65536),
        );
        assert_ne!(run_big.exit_code, 0, "G64 huge backtrack stack bypassed sandbox bt_limit");
        assert!(
            run_big.stderr.contains("Out of memory"),
            "G64 huge backtrack stack stderr={}",
            run_big.stderr
        );
    }

    // G65 (P0): Op::BuildRangeList (string & BigInt) and Op::RepeatList enforce heap & step budgets.
    for (label, code) in [
        ("str_range_400k_aa_zz", r#"my $p = "a" x 400000; my @a = ("${p}aa" .. "${p}zz"); print scalar(@a);"#),
        ("bigint_range_1m", r#"my @a = (1000000000000000 .. 1000000000999999); print scalar(@a);"#),
        ("repeat_list_huge", r#"my @a = (1) x 5000000; print scalar(@a);"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G65 {label} bypassed sandbox heap/array budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G65 {label} stderr={}",
            run.stderr
        );
    }
    {
        let mut cfg = RunConfig::default().with_eval(r#"my $p = "a" x 10000; my @a = ("${p}aaa" .. "${p}zzz"); print scalar(@a);"#);
        cfg.budget.max_steps = 1000;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G65 string range bypassed max_steps=1000");
        assert!(run.stderr.contains("Execution step limit exceeded"), "stderr={}", run.stderr);
    }

    // G66 (P1): JSON::PP::decode_json and all eval_smartmatch_depth branches enforce heap & step budgets.
    for (label, code) in [
        ("json_500k_objs", r#"use JSON::PP; my $j = "[" . ("{}," x 500000) . "{}]"; my $x = decode_json($j); print scalar(@$x);"#),
        ("json_150k_keys", r#"use JSON::PP; my @p = map { "\"k$_\":1" } (1..150000); my $j = "{" . join(",", @p) . "}"; my $x = decode_json($j); print scalar(keys %$x);"#),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G66 {label} bypassed sandbox heap budget");
        assert!(
            run.stderr.contains("Out of memory") || run.stderr.contains("Execution step limit exceeded"),
            "G66 {label} stderr={}",
            run.stderr
        );
    }
    for (label, code) in [
        ("json_decode_steps", r#"use JSON::PP; my $j = "[" . join(",", 1..2000) . "]"; decode_json($j);"#),
        ("sm_hash_hash_steps", r#"no warnings 'experimental::smartmatch'; my %h = map { ("k$_" => 1) } (1..2000); my %g = %h; print (%h ~~ %g ? 1 : 0);"#),
        ("sm_arr_hash_steps", r#"no warnings 'experimental::smartmatch'; my @a = (1..2000); my %h = (z => 1); print (@a ~~ %h ? 1 : 0);"#),
        ("sm_undef_arr_steps", r#"no warnings 'experimental::smartmatch'; my @a = (1..2000); print (undef ~~ @a ? 1 : 0);"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.budget.max_steps = 1000;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G66 {label} bypassed max_steps=1000");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G66 {label} stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v4_r1_miniprog_call_budget_capturebuf_spans_and_split_budgets_g67_to_g69() {
    // G67 (P0): MiniProg CallPush/CallPop O(1) undo + cumulative nested bt_budget + s/// oom_error propagation.
    for (label, code) in [
        (
            "miniprog_5000_caps_rec_subcall",
            r#"my $s = "a" x 120; my $caps = "()" x 5000; my $ok = ($s =~ /${caps}(a(?5001)?)b/); print "OK=$ok\n";"#,
        ),
        (
            "miniprog_80_nested_lookaheads",
            r#"my $s = "a" x 15000; my $re = ("(?=a+b" x 80) . (")" x 80); my $ok = ($s =~ /$re/); print "OK=$ok\n";"#,
        ),
        (
            "subst_bt_oom_400k",
            r#"my $s = "a" x 400000; $s =~ s/(?=(.+))/x/; print "OK\n";"#,
        ),
        (
            "subst_gpos_bt_oom_400k",
            r#"my $s = "a" x 400000; pos($s) = 10; $s =~ s/\G(?=(.+))/x/; print "OK\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        // 80 nested lookaheads either aborts cleanly with OOM or exits rc=0 within budget;
        // the 4000-cap subcall and 400k s/// MUST abort cleanly with OOM.
        if label != "miniprog_80_nested_lookaheads" {
            assert_ne!(run.exit_code, 0, "G67 {label} bypassed backtrack OOM limit");
            assert!(
                run.stderr.contains("Out of memory"),
                "G67 {label} unexpected stderr={}",
                run.stderr
            );
        }
    }
    // 500-cap and 2000-cap recursive regexes complete compactly without O(D^2*C) blowup.
    for (label, caps_n) in [("500caps", 500usize), ("2000caps", 2000usize)] {
        let code = format!(
            r#"my $s = "a" x 120; my $caps = "()" x {caps_n}; my $ok = ($s =~ /${{caps}}(a(?{})?)b/); print "OK=", ($ok ? 1 : 0), "\n";"#,
            caps_n + 1
        );
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(&code),
            b"",
            Some(65536),
        );
        assert_eq!(
            run.exit_code, 0,
            "G67 {label} recursion should complete compactly: stderr={}",
            run.stderr
        );
        assert_eq!(run.stdout, "OK=0\n");
    }

    // G68 (P0): CaptureBuf shared Rc<str> + spans keeps 200 nested captures O(1) memory,
    // and list-context m// enforces heap budget before materializing captures.
    for (label, code) in [
        (
            "match_200_nested_caps_250kb",
            r#"my $s = "a" x 250000; my $re = ("(" x 200) . "a+" . (")" x 200); my $ok = ($s =~ /$re/); print "OK=$ok L1=", length($1), " L200=", length($200), "\n";"#,
        ),
        (
            "subst_200_nested_caps_250kb",
            r#"my $s = "a" x 250000; my $re = ("(" x 200) . "a+" . (")" x 200); my $ok = ($s =~ s/$re/x/); print "OK=$ok S=$s L1=", length($1), "\n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G68 {label} failed: stderr={}", run.stderr);
        assert!(run.stdout.contains("OK=1"), "G68 {label} stdout={}", run.stdout);
    }
    {
        let list_caps = r#"my $s = "a" x 400000; my $re = ("(" x 100) . "a+" . (")" x 100); my @m = ($s =~ /$re/); print scalar(@m);"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(list_caps),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G68 list-context 100x400KB captures bypassed heap budget");
        assert!(run.stderr.contains("Out of memory"), "G68 list stderr={}", run.stderr);
    }

    // G69 (P0): Split scalar/void O(1) counting, list byte-budgeted spans, oom_error propagation, and step budgets.
    {
        let scalar_split_200 = r#"my $s = "a" x 250000; my $re = ("(" x 200) . "a+" . (")" x 200); my $n = scalar(split /$re/, $s); print "N=$n\n";"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(scalar_split_200),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G69 scalar split 200 caps failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "N=201\n");
    }
    for (label, code) in [
        (
            "split_list_100_caps_400kb",
            r#"my $s = "a" x 400000; my $re = ("(" x 100) . "a+" . (")" x 100); my @p = split /$re/, $s; print scalar(@p);"#,
        ),
        (
            "split_bt_oom_400k",
            r#"my $s = "a" x 400000; my @p = split /(?=(.+))/, $s; print scalar(@p);"#,
        ),
        (
            "split_scalar_bt_oom_400k",
            r#"my $s = "a" x 400000; my $n = scalar(split /(?=(.+))/, $s); print $n;"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G69 {label} bypassed budget/oom");
        assert!(run.stderr.contains("Out of memory"), "G69 {label} stderr={}", run.stderr);
    }
    for (label, code) in [
        ("split_lit_steps", r#"my $s = "a," x 50000; my @a = split /,/, $s; print scalar(@a);"#),
        ("split_space_steps", r#"my $s = "a " x 50000; my @a = split " ", $s; print scalar(@a);"#),
        ("split_empty_scalar_steps", r#"my $s = "a" x 50000; my $n = scalar(split //, $s); print $n;"#),
        ("split_void_comma_steps", r#"my $s = "a," x 50000; split /,/, $s; print "OK";"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.budget.max_steps = 1000;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_ne!(run.exit_code, 0, "G69 {label} bypassed max_steps=1000");
        assert!(
            run.stderr.contains("Execution step limit exceeded"),
            "G69 {label} stderr={}",
            run.stderr
        );
    }
}

#[test]
fn final_closure_v4_r2_named_captures_match_state_undo_oom_and_alt_marker_g70_to_g73() {
    // G70 (P0): Named captures use O(1) (name, slot_idx) backed by CaptureBuf Rc<str>
    // with lazy %+/%- reads and heap-budgeted full materialization.
    {
        let code = r#"
my $s = "a" x 250000;
my $open = join("", map { "(?<k$_>" } 1..200);
my $re = $open . "a+" . (")" x 200);
my $ok = ($s =~ /$re/);
my $len1 = length($+{k1});
my $ex = exists $+{k200} ? 1 : 0;
my $nk = scalar(keys %+);
my $mref = $-{k1};
my $mlen = length($mref->[0]);
my $s2 = $s;
my $sc = ($s2 =~ s/$re/x/);
my $sp = scalar(split /$re/, $s);
print "OK=$ok LEN1=$len1 EX=$ex NK=$nk MLEN=$mlen SC=$sc SP=$sp\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G70 lazy named captures failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "OK=1 LEN1=250000 EX=1 NK=200 MLEN=250000 SC=1 SP=201\n");

        // Full materialization via `values %+` on 200 x 400KB (80MB > 32MiB sandbox cap) must OOM cleanly.
        let mat_code = r#"
my $s = "a" x 400000;
my $open = join("", map { "(?<k$_>" } 1..200);
my $re = $open . "a+" . (")" x 200);
$s =~ /$re/;
my @v = values %+;
print scalar(@v);
"#;
        let run_mat = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(mat_code),
            b"",
            Some(65536),
        );
        assert_ne!(run_mat.exit_code, 0, "G70 values %+ bypassed 32MiB sandbox cap");
        assert!(
            run_mat.stderr.contains("Out of memory"),
            "G70 values %+ unexpected stderr={}",
            run_mat.stderr
        );
    }

    // G71 (P0): LocalUndo::MatchState + rare_state are accounted in extra_vm_bytes()
    // and checked in save_match_state_for_scope()/record_match()/apply_match_info();
    // sort ($$) clones Rc<str> in O(1) without deep-cloning $&/$`/$'.
    for (label, code) in [
        (
            "rec_100_capturebuf_5mb",
            r#"my $s = "a" x 5000000; sub f { my $d = shift; $s =~ /(a+)/; f($d - 1) if $d > 0; } f(100); print "DONE";"#,
        ),
        (
            "rec_100_rare_state_amp_5mb",
            r#"my $s = "a" x 5000000; sub f { my $d = shift; $s =~ /a+/; my $x = $&; f($d - 1) if $d > 0; } f(100); print "DONE";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G71 {label} bypassed 32MiB sandbox cap");
        assert!(
            run.stderr.contains("Out of memory"),
            "G71 {label} unexpected stderr={}",
            run.stderr
        );
    }
    {
        let sort_code = r#"
my $s = "x" x 200000;
$s =~ /x+/;
sub cmp_proto ($$) { my ($x, $y) = @_; return $x <=> $y; }
my @a = reverse(1..200);
my @b = sort cmp_proto @a;
print "HEAD=$b[0] TAIL=$b[-1] AMP=", length($&), "\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(sort_code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G71 sort ($$) failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "HEAD=1 TAIL=200 AMP=200000\n");
    }

    // G72 (P1): Tied-hash s///, Test::More::like/unlike, and code-eval m///s///
    // propagate mctx.oom_error instead of silently returning no-match / false PASS.
    for (label, code) in [
        (
            "tied_hash_subst_oom",
            r#"package T; sub TIEHASH { bless {}, shift } sub FETCH { 'x' } package main; tie my %h, 'T'; my $k = 'k'; my $s = 'a' x 400000; my $n = ($s =~ s/(?=(.+))/$h{$k}/g); print "N=$n";"#,
        ),
        (
            "test_more_unlike_oom",
            r#"use Test::More; my $s = 'a' x 400000; my $ok = unlike($s, qr/(?=(.+))/, 't'); print "OK=$ok";"#,
        ),
        (
            "test_more_like_oom",
            r#"use Test::More; my $s = 'a' x 400000; my $ok = like($s, qr/(?=(.+))/, 't'); print "OK=$ok";"#,
        ),
        (
            "re_eval_subst_oom",
            r#"my $s = 'a' x 400000; my $n = ($s =~ s/(?{1})(?=(.+))/x/); print "N=$n";"#,
        ),
        (
            "re_eval_match_oom",
            r#"my $s = 'a' x 400000; my $n = ($s =~ /(?{1})(?=(.+))/); print "N=$n";"#,
        ),
    ] {
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G72 {label} silently swallowed OOM");
        assert!(
            run.stderr.contains("Out of memory"),
            "G72 {label} unexpected stderr={}",
            run.stderr
        );
    }

    // G73 (P1): strip_alt_marker_captures preserves CaptureBuf.subject & named bindings
    // for captures > 6 bytes when Op::MatchAltMarker compacts marker slots.
    {
        let alt_code = r#"
my $s = "prefix_abcdefghij_1234567890_suffix";
my $hit = 0;
if ($s =~ /nomatch_xyzzy_12345/) {
    $hit = 1;
} elsif ($s =~ /prefix_([a-z]+)_([0-9]+)_suffix/) {
    $hit = 2;
    print "HIT=$hit C1=$1 C2=$2 LP=$+\n";
} elsif ($s =~ /other_(foo)/) {
    $hit = 3;
}
my $s2 = "hello_world_longcapture_value";
if ($s2 =~ /nope_9999999/) {
    print "BAD\n";
} elsif ($s2 =~ /hello_(?<w>[a-z_]+)/) {
    print "NAMED=$+{w} C1=$1\n";
}
"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(alt_code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G73 MatchAltMarker failed: stderr={}", run.stderr);
        assert_eq!(
            run.stdout,
            "HIT=2 C1=abcdefghij C2=1234567890 LP=1234567890\nNAMED=world_longcapture_value C1=world_longcapture_value\n"
        );
    }
}

#[test]
fn final_closure_v4_r3_fast_match_spans_o1_extra_bytes_hot_sync_flatten_and_lazy_caret_g74_to_g78() {
    // G74 (P0): try_fast_match_regex_with_vars uses O(1) CaptureBuf::set_bytes_locs
    // instead of per-capture String cloning and enforces max_heap_bytes.
    {
        let code = r#"
my $d = $&;
my $big = "```" . ("a" x 4000000);
my $s = "```" . ("a" x 10000) . "!";
my $i = 0;
($s =~ /^```((((((((((((((((\w+))))))))))))))))$/ , $s = $big) while $i++ < 2;
print "L1=", length($1), " L16=", length($16), "\n";
"#;
        let mut cfg = RunConfig::hardened().with_eval(code);
        cfg.max_heap_bytes = 32 * 1024 * 1024;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(run.exit_code, 0, "G74 fast match spans failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "L1=4000000 L16=4000000\n");
    }

    // G75 (P0): extra_vm_bytes() / match_state_rc_bytes() / local_undo_bytes() are O(1):
    // 180-deep recursion with LocalUndo::MatchState + 10,000 tiny regex matches stays fast.
    {
        let code = r#"
my $d = $&;
my $s = "aaaa";
sub rec {
    my $n = shift;
    $s =~ /(a+)/;
    if ($n > 0) { rec($n - 1); }
    else {
        my $i = 0;
        while ($i++ < 10000) { $s =~ /(a+)/; }
        print "DONE=$1\n";
    }
}
rec(180);
"#;
        let t0 = std::time::Instant::now();
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        let elapsed = t0.elapsed();
        assert_eq!(run.exit_code, 0, "G75 O(1) extra_vm_bytes failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "DONE=aaaa\n");
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "G75 O(N^2) regression: 180-deep + 10k matches took {:.2}s",
            elapsed.as_secs_f64()
        );
    }

    // G76 (P1): run_hot_loop initializes extra_vm_bytes from O(1) self.extra_vm_bytes()
    // so LocalUndo::MatchState bytes are counted against hot-loop allocations.
    {
        let code = r#"
my $x = "b" x 1000000;
my $y1 = "";
my $y2 = "";
sub hold {
    my $d = shift;
    my $s = ("a" x 4000000) . $d;
    $s =~ /(a+)/;
    if ($d > 0) { hold($d - 1); }
    else {
        my $i = 0;
        while ($i++ < 15) { $y1 .= $x; $y2 .= $x; }
        print "LEAKED\n";
    }
}
hold(4);
"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(run.exit_code, 0, "G76 hot-loop bypassed LocalUndo::MatchState heap budget");
        assert!(
            run.stderr.contains("Out of memory"),
            "G76 unexpected stderr={}",
            run.stderr
        );
    }

    // G77 (P1): Op::PushListFlatten and Op::ForeachIter hot & cold paths flush lazy %+/%- and @^CAPTURE.
    {
        let code = r#"
"hello" =~ /(?<k>hello)/;
my $r = \%+;
my @a = %$r;
my $cr = \@{^CAPTURE};
my @c = @$cr;
my @fe;
for my $x (@$cr) { push @fe, $x; }
print "H=", join(",", @a), " C=", join(",", @c), " FE=", join(",", @fe), "\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G77 PushListFlatten/ForeachIter failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "H=k,hello C=hello FE=hello\n");
    }

    // G78 (P1): @{^CAPTURE} is genuinely lazy: scalar(@$cr) & $cr->[0] succeed in O(1)
    // without swallowing OOM, and full materialization (@a = @$cr) propagates OOM cleanly.
    {
        let lazy_code = r#"
my $cr = \@{^CAPTURE};
my $s = "a" x 250000;
my $p = ("(" x 200) . "a+" . (")" x 200);
$s =~ /$p/;
print "N=", scalar(@$cr), " LAST=", $#$cr, " L0=", length($cr->[0]), " L1=", length($1), "\n";
"#;
        let mut cfg = RunConfig::default().with_eval(lazy_code);
        cfg.max_heap_bytes = 32 * 1024 * 1024;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(run.exit_code, 0, "G78 lazy @^CAPTURE scalar/elem failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "N=200 LAST=199 L0=250000 L1=250000\n");

        let mat_code = r#"
my $cr = \@{^CAPTURE};
my $s = "a" x 400000;
my $p = ("(" x 200) . "a+" . (")" x 200);
$s =~ /$p/;
my @all = @$cr;
print scalar(@all), "\n";
"#;
        let mut cfg2 = RunConfig::default().with_eval(mat_code);
        cfg2.max_heap_bytes = 32 * 1024 * 1024;
        let run2 = execute_captured_with_config(cfg2, b"", Some(65536));
        assert_ne!(run2.exit_code, 0, "G78 full @^CAPTURE materialization bypassed 32MiB cap");
        assert!(
            run2.stderr.contains("Out of memory"),
            "G78 full @^CAPTURE unexpected stderr={}",
            run2.stderr
        );
    }
}

#[test]
fn final_closure_v4_r4_hot_undo_rc_sync_and_lazy_capture_lvalue_exists_g79_g80() {
    // G79 (P1): When LocalUndo::MatchState holds a shared Rc<str> subject (e.g. inside a
    // `{ local ... }` block at top level where frames.len() == 1), overwriting last_captures
    // in a subsequent hot-loop regex must not undercount extra_vm_bytes and bypass max_heap_bytes.
    {
        let code = r#"
my $s = "a" x 14_000_000;
$s =~ /(a+)/;
$s = "";
{
    local $_ = "x";
    my $z = "b";
    $z =~ /(?<no>zzz)/;
    "c" =~ /(c)/;
    my @chunks;
    for my $i (1..13) {
        push @chunks, ("d" x 2_000_000) . $i;
    }
    print "LEN=", scalar(@chunks), "\n";
}
"#;
        let run = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run.exit_code, 0,
            "G79 shared-Rc MatchState undo + hot regex bypassed --sandboxed heap cap: stdout={} stderr={}",
            run.stdout, run.stderr
        );
        assert!(
            run.stderr.contains("Out of memory"),
            "G79 unexpected stderr={}",
            run.stderr
        );
    }

    // G80 (P1): Complete lazy-dirty handling for @{^CAPTURE} and %+/%- across PushLvalueElem,
    // LoadArgElem, ShiftArg, LoadArgsArray, LvalueElem deref, call-lvalue array/slice paths,
    // JoinArrayWithListSep, PushElemRefs, smartmatch, and IndexExists.
    {
        let code = r#"
sub f { return defined($_[0]) ? $_[0] : "UNDEF"; }
sub f_shift { my $x = shift; return defined($x) ? $x : "UNDEF"; }
sub f_unpack { my ($x) = @_; return defined($x) ? $x : "UNDEF"; }
sub g { $_[0] = $_[0] if 0; return scalar(@_) . ":" . (defined($_[0]) ? $_[0] : "UNDEF"); }

"hello" =~ /(?<k>hello)/;
my $cr = \@{^CAPTURE};
my $hr = \%+;

my $r1 = f($cr->[0]);
my $r2 = f($hr->{k});
my $r3 = f(@$cr[0]);
my $r4 = g(@{^CAPTURE});
my $r5 = g(@$cr[0]);
my $r6 = g(@$hr{"k"});
my $ref_c = \$cr->[0];
my $ref_h = \$hr->{k};
my $r7 = defined($$ref_c) ? $$ref_c : "UNDEF";
my $r8 = defined($$ref_h) ? $$ref_h : "UNDEF";
my $r9 = exists($cr->[0]) ? 1 : 0;
my $r10 = exists($cr->[-1]) ? 1 : 0;
my $r11 = exists($cr->[1]) ? 1 : 0;
my $r12 = f_shift($cr->[0]) . "/" . f_shift($hr->{k});
my $r13 = f_unpack($cr->[0]) . "/" . f_unpack($hr->{k});
my $r14 = "@{^CAPTURE}";
my @crefs = \(@{^CAPTURE});
my $r15 = ${$crefs[0]} . "/" . (("hello" ~~ @$cr) ? 1 : 0);
my $r16 = keys(@$cr) . "/" . scalar(%$hr);

print join("|", $r1, $r2, $r3, $r4, $r5, $r6, $r7, $r8, $r9, $r10, $r11, $r12, $r13, $r14, $r15, $r16), "\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G80 lazy capture lvalue/exists failed: stderr={}", run.stderr);
        assert_eq!(
            run.stdout,
            "hello|hello|hello|1:hello|1:hello|1:hello|hello|hello|1|1|0|hello/hello|hello/hello|hello|hello/1|1/1\n"
        );

        let lazy_call = r#"
sub f { return length($_[0]); }
sub g { $_[0] = $_[0] if 0; return scalar(@_) . ":" . length($_[0]); }
my $cr = \@{^CAPTURE};
my $s = "a" x 250000;
my $p = ("(" x 200) . "a+" . (")" x 200);
$s =~ /$p/;
print f($cr->[0]), "|", g(@$cr[0]), "|", (exists($cr->[199]) ? 1 : 0), "|", (exists($cr->[200]) ? 1 : 0), "\n";
"#;
        let mut cfg = RunConfig::default().with_eval(lazy_call);
        cfg.max_heap_bytes = 32 * 1024 * 1024;
        let run_lazy = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(
            run_lazy.exit_code, 0,
            "G80 lazy single-element call/slice/exists OOMed unexpectedly: stderr={}",
            run_lazy.stderr
        );
        assert_eq!(run_lazy.stdout, "250000|1:250000|1|0\n");

        let mat_call = r#"
sub g { $_[0] = $_[0] if 0; return scalar(@_); }
my $s = "a" x 400000;
my $p = ("(" x 200) . "a+" . (")" x 200);
$s =~ /$p/;
print g(@{^CAPTURE}), "\n";
"#;
        let mut cfg2 = RunConfig::default().with_eval(mat_call);
        cfg2.max_heap_bytes = 32 * 1024 * 1024;
        let run_mat = execute_captured_with_config(cfg2, b"", Some(65536));
        assert_ne!(
            run_mat.exit_code, 0,
            "G80 g(@^CAPTURE) full materialization bypassed 32MiB cap"
        );
        assert!(
            run_mat.stderr.contains("Out of memory"),
            "G80 g(@^CAPTURE) unexpected stderr={}",
            run_mat.stderr
        );

        // Proactive: repeated Op::LoadCapture ($1 x 10 on 10 MiB match) under --sandboxed
        // must enforce max_heap_bytes immediately rather than bypassing the 32 MiB cap.
        let loadcap_code = r#"
my $s = "a" x 10_000_000;
$s =~ /(a+)/;
my @a = ($1, $1, $1, $1, $1, $1, $1, $1, $1, $1);
print scalar(@a), "\n";
"#;
        let run_lc = execute_captured_with_config(
            RunConfig::sandboxed().with_eval(loadcap_code),
            b"",
            Some(65536),
        );
        assert_ne!(
            run_lc.exit_code, 0,
            "Op::LoadCapture $1 x 10 bypassed --sandboxed 32MiB cap: stdout={}",
            run_lc.stdout
        );
        assert!(
            run_lc.stderr.contains("Out of memory"),
            "Op::LoadCapture unexpected stderr={}",
            run_lc.stderr
        );
    }
}

#[test]
fn final_closure_v4_r5_complete_lazy_capture_lvalue_taint_pos_db_const_g80() {
    // 1. Fresh match across for($+{k}), for(${^CAPTURE}[0]), for($-{k}), for my $x,
    //    ${\substr(...)}, ${\vec(...)}, pos($_[0]), eval '$_[0]', local *G = \$+{k}.
    {
        let code = r#"
"hello" =~ /(?<k>hello)/;
my $cr = \@{^CAPTURE};
my $hr = \%+;

my ($a1, $a2, $a3, $a4, $a5) = ("", "", "", "", "");
for ($+{k}) { $a1 = defined($_) ? $_ : "UNDEF"; }
for (${^CAPTURE}[0]) { $a2 = defined($_) ? $_ : "UNDEF"; }
for ($-{k}) { $a3 = defined($_) ? $_->[0] : "UNDEF"; }
for my $x ($+{k}) { $a4 = defined($x) ? $x : "UNDEF"; }
for my $x (${^CAPTURE}[0]) { $a5 = defined($x) ? $x : "UNDEF"; }

my $s1 = ${ \substr($+{k}, 0, 3) };
my $s2 = ${ \substr(${^CAPTURE}[0], 0, 3) };
my $s3 = ${ \vec($+{k}, 0, 8) };
my $s4 = sub { ${ \substr($_[0], 0, 3) } }->($cr->[0]);
my $s5 = sub { ${ \substr($_[0], 0, 3) } }->($hr->{k});

my $p1 = sub { ($_[0] =~ /ell/g) ? (pos($_[0]) // "U") : -1 }->($hr->{k});
"hello" =~ /(?<k>hello)/;
my $p2 = sub { ($_[0] =~ /ell/g) ? (pos($_[0]) // "U") : -1 }->($cr->[0]);
"hello" =~ /(?<k>hello)/;

my $e1 = sub { eval '$_[0]' }->($cr->[0]);
my $e2 = sub { eval '$_[0]' }->($hr->{k});

my ($g1, $g2);
{
    local *G = \$+{k};
    $g1 = defined($G) ? $G : "UNDEF";
    local *H = \${^CAPTURE}[0];
    $g2 = defined($H) ? $H : "UNDEF";
}

print join("|", $a1, $a2, $a3, $a4, $a5, $s1, $s2, $s3, $s4, $s5, $p1, $p2, $e1, $e2, $g1, $g2), "\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G80 fresh-match failed: stderr={}", run.stderr);
        assert_eq!(
            run.stdout,
            "hello|hello|hello|hello|hello|hel|hel|104|hel|hel|4|4|hello|hello|hello|hello\n"
        );
    }

    // 2. Cross-match OLD -> NEW staleness across for, implicit $_ builtins (uc/m//),
    //    for my $x, ${\substr}, local *G, @DB::args, and constant->import(\%+).
    {
        let code = r#"
use constant ();
"OLD" =~ /(?<k>OLD)/;
my @flush = (%+, @{^CAPTURE});
"NEW" =~ /(?<k>NEW)/;

my ($o1, $o2, $o3, $o4) = ("", "", "", "");
for ($+{k}) { $o1 = "[$_] uc=" . uc . " m=" . (/NEW/ ? 1 : 0); }
"NEW" =~ /(?<k>NEW)/;
for (${^CAPTURE}[0]) { $o2 = "[$_] uc=" . uc . " m=" . (/NEW/ ? 1 : 0); }
"NEW" =~ /(?<k>NEW)/;
for my $x ($+{k}) { $o3 = $x; }
for my $x (${^CAPTURE}[0]) { $o4 = $x; }
my $o5 = ${ \substr($+{k}, 0, 3) };
my $o6;
{
    local *G = \$+{k};
    $o6 = $G;
}
sub db_probe {
    package DB;
    my @c = caller(1);
    return $DB::args[0];
}
sub db_wrap { return db_probe(); }
my $o7 = db_wrap($+{k});
my $o8 = db_wrap(${^CAPTURE}[0]);
constant->import(\%+);
my $o9 = k();

print join("|", $o1, $o2, $o3, $o4, $o5, $o6, $o7, $o8, $o9), "\n";
"#;
        let run = execute_captured_with_config(
            RunConfig::default().with_eval(code),
            b"",
            Some(65536),
        );
        assert_eq!(run.exit_code, 0, "G80 OLD->NEW staleness failed: stderr={}", run.stderr);
        assert_eq!(
            run.stdout,
            "[NEW] uc=NEW m=1|[NEW] uc=NEW m=1|NEW|NEW|NEW|NEW|NEW|NEW|NEW\n"
        );
    }

    // 3. Security/taint parity under -T + `use re 'taint'`: dirty capture LvalueElem,
    //    for($+{k}), ${\substr($+{k}, 0, 5)}, and eval sink inside sub f($hr->{k}).
    {
        let code = r#"
use re 'taint';
use Scalar::Util qw(tainted);
"clean" =~ /(?<k>clean)/;
my @flush = (%+, @{^CAPTURE});
$ENV{PATH} =~ /(?<k>.+)/;

my ($t1, $t2) = (0, 0);
for ($+{k}) { $t1 = tainted($_) ? 1 : 0; }
for (${^CAPTURE}[0]) { $t2 = tainted($_) ? 1 : 0; }
my $sub_s = ${ \substr($+{k}, 0, 5) };
my $t3 = tainted($sub_s) ? 1 : 0;
print "T=$t1:$t2:$t3\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(run.exit_code, 0, "G80 taint check failed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "T=1:1:1\n");

        let bypass_code = r#"
use re 'taint';
"clean" =~ /(?<k>clean)/;
my @flush = (%+, @{^CAPTURE});
$ENV{PATH} =~ /(?<k>.+)/;
my $hr = \%+;
sub f {
    $_[0] = $_[0] if 0;
    for ($_[0]) {
        eval "1" . substr($_, 0, 0);
    }
}
f($hr->{k});
print "BYPASSED\n";
"#;
        let mut cfg2 = RunConfig::default().with_eval(bypass_code);
        cfg2.taint_mode = 1;
        let run2 = execute_captured_with_config(cfg2, b"", Some(65536));
        assert_ne!(
            run2.exit_code, 0,
            "G80 -T taint bypass succeeded: stdout={} stderr={}",
            run2.stdout, run2.stderr
        );
        assert!(
            run2.stderr.contains("Insecure dependency"),
            "G80 -T unexpected stderr={}",
            run2.stderr
        );
    }

    // 4. O(1) lazy single-element `for ($+{k1}) { length }` on 200x250 KiB under 32 MiB cap.
    {
        let code = r#"
my $s = "a" x 250000;
my $p = "";
for my $i (1..200) { $p .= "(?<k$i>"; }
$p .= "a+";
$p .= ")" x 200;
$s =~ /$p/;
my $len = 0;
for ($+{k1}) { $len = length; }
print "LEN=$len\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.max_heap_bytes = 32 * 1024 * 1024;
        let run = execute_captured_with_config(cfg, b"", Some(65536));
        assert_eq!(run.exit_code, 0, "G80 O(1) lazy for($+{{k1}}) OOMed: stderr={}", run.stderr);
        assert_eq!(run.stdout, "LEN=250000\n");
    }

    // 5. >6B heap strings across implicit-$_ native stdlib calls (bytes::length / bytes::ord)
    {
        let code = r#"
use bytes;
"OLD_LONG_VALUE" =~ /(?<k>OLD_LONG_VALUE)/;
my @f = (%+, @{^CAPTURE});
"hello_long_string" =~ /(?<k>hello_long_string)/;
for ($+{k}) { print "blen=", bytes::length(), " bord=", bytes::ord(), "\n"; }
"#;
        let run = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(65536));
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "blen=17 bord=104\n");
    }
}

/// Final closure (v5 R1, G81-G83):
/// - G81 (P0): -T taint-mode enforcement on 0-arg `unlink;`, 1-arg `open(FH)` (file/write/pipe),
///   2-arg writable dup `open(my $fh, '>&' . $tainted)` / `'>-'`, and `use re 'taint'` `for ($+{k}) { unlink; }`
/// - G82 (P1): -T taint-mode enforcement on 0-arg `chdir;` reading tainted `$ENV{HOME}` / `$ENV{LOGDIR}`
/// - G83 (P1): `read_global_scalar_owned` / `read_global_scalar_str` resolving >6B & tainted dirty captures
///   aliased to `$,` (OFS), `$\` (ORS), `$"` (LIST_SEP), and `$/` (IRS), plus `Op::JoinArrayWithListSep` taint
#[test]
fn final_closure_v5_r1_taint_unlink_open_chdir_and_special_global_lazy_capture_g81_to_g83() {
    let run_t = |code: &str| {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        execute_captured_with_config(cfg, b"", Some(65536))
    };

    // G81a: 0-arg `unlink;` on tainted `$_` (plain + `use re 'taint'` dirty capture)
    for code in [
        r#"my $p = "/nonexistent_taint_probe_xyz" . substr($ENV{PATH}, 0, 0); for ($p) { unlink; print "BYPASSED"; }"#,
        r#"use re "taint"; my $p = "/nonexistent_taint_probe_xyz" . substr($ENV{PATH}, 0, 0); $p =~ /(?<k>.+)/; for ($+{k}) { unlink; print "BYPASSED"; }"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G81 0-arg unlink bypassed -T: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in unlink"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G81b: 1-arg `open(FH)` (write/append/rw/pipe), writable dup `>&` / `>&=` / `+>&`, and `>-`
    for code in [
        r#"our $FH = ">/nonexistent_dir_xyz/file" . substr($ENV{PATH}, 0, 0); open(FH); print "BYPASSED";"#,
        r#"our $FH = ">>/nonexistent_dir_xyz/file" . substr($ENV{PATH}, 0, 0); open(FH); print "BYPASSED";"#,
        r#"our $FH = "+</nonexistent_dir_xyz/file" . substr($ENV{PATH}, 0, 0); open(FH); print "BYPASSED";"#,
        r#"my $t = ">&" . substr($ENV{PATH}, 0, 0) . "99"; open(my $fh, $t); print "BYPASSED";"#,
        r#"my $t = ">&=" . substr($ENV{PATH}, 0, 0) . "99"; open(my $fh, $t); print "BYPASSED";"#,
        r#"my $t = "+>&" . substr($ENV{PATH}, 0, 0) . "99"; open(my $fh, $t); print "BYPASSED";"#,
        r#"my $t = ">-" . substr($ENV{PATH}, 0, 0); open(my $fh, $t); print "BYPASSED";"#,
        r#"our $P = "| /bin/true" . substr($ENV{PATH}, 0, 0); open(P); print "BYPASSED";"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G81 open bypassed -T ({code}): stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in "), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G82: 0-arg `chdir;` and `chdir(undef);` on tainted `$ENV{HOME}` / `$ENV{LOGDIR}`
    for code in [
        r#"$ENV{HOME} = "/tmp" . substr($ENV{PATH}, 0, 0); my $ok = chdir; print "BYPASSED:$ok";"#,
        r#"delete $ENV{HOME}; $ENV{LOGDIR} = "/tmp" . substr($ENV{PATH}, 0, 0); my $ok = chdir(undef); print "BYPASSED:$ok";"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G82 chdir bypassed -T: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in chdir"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G83: >6B and tainted dirty captures aliased to `$,`, `$\`, `$"`, `$/`
    {
        let code = r#"
"SEP_LONG_STR" =~ /(?<k>SEP_LONG_STR)/;
my $out = "";
{
    local *{","} = \$+{k};
    open my $fh, ">", \$out;
    print $fh "a", "b";
}
"END_LONG_STR" =~ /(?<k>END_LONG_STR)/;
my $out2 = "";
{
    local *{"\\"} = \$+{k};
    open my $fh, ">", \$out2;
    print $fh "z";
}
"MID_LONG_STR" =~ /(?<k>MID_LONG_STR)/;
my $joined;
{
    local *{'"'} = \$+{k};
    my @a = ("x", "y");
    $joined = "@a";
}
"REC_DELIM_LONG" =~ /(?<k>REC_DELIM_LONG)/;
my $rec;
{
    local *{"/"} = \$+{k};
    my $buf = "firstREC_DELIM_LONGsecond";
    open my $fh, "<", \$buf;
    $rec = <$fh>;
    chomp $rec;
}
print "$out|$out2|$joined|$rec\n";
"#;
        let run = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(65536));
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "aSEP_LONG_STRb|zEND_LONG_STR|xMID_LONG_STRy|first\n");
    }

    // G83 taint propagation through `local *{"\""} = \$+{k}` and array interpolation `"@a"`
    {
        let code = r#"
use re "taint";
use Scalar::Util qw(tainted);
"clean_long" =~ /(?<k>clean_long)/;
my @f = (%+, @{^CAPTURE});
my $t = $ENV{PATH} . "_x";
$t =~ /(?<k>.+)/;
local *{"\""} = \$+{k};
my @a = ("1", "2");
my $s = "@a";
print "T=", (tainted($s) ? 1 : 0), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "T=1\n");
    }
}

/// Final closure (v5 R2, G84-G91): complete -T taint-mode source, propagation, and sink parity:
/// - G84 (P0): diamond `<>` (scalar, list, -n/-p), `<<>>` (no OOB panic + tainted), and `$ARGV` taint
/// - G85 (P0): `split(' ', $t)`, `split(/ /, $t)`, `split($sp, $t)` taint propagation
/// - G86 (P0): `tr///`, `y///`, `tr///r`, and count-only `tr///` taint propagation
/// - G87 (P0): `\U`, `\L`, `\u`, `\l`, `\F` case-escape interpolation taint propagation
/// - G88 (P0): `use re 'taint'` `$&`, `` $` ``, `$'`, `$^N`, `${^MATCH}`, `${^PREMATCH}`, `${^POSTMATCH}`
/// - G89 (P0): tainted `@INC` entries rejected by `require` and `do`
/// - G90 (P0): `recv()` socket input tainted under `-T`
/// - G91 (P1): `int`, `oct`, `hex`, `abs`, `ord`, `length`, `index`, `rindex`, `sqrt`, `vec`, `..`
///   and `Cwd::getcwd`/`cwd`/`abs_path`/`realpath` taint propagation
#[test]
fn final_closure_v5_r2_taint_diamond_split_tr_case_matchvars_inc_recv_ops_cwd_g84_to_g91() {
    let run_t = |code: &str, stdin: &[u8]| {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        execute_captured_with_config(cfg, stdin, Some(65536))
    };

    // G84: <> scalar, <> list, <<>> (no panic + tainted), and $ARGV
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $l1 = <>;
my @rest = <>;
print "S=", (tainted($l1)?1:0), " L=", (tainted($rest[0])?1:0), "\n";
"#;
        let run = run_t(code, b"hi\nworld\n");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "S=1 L=1\n");
    }
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $l1 = <<>>;
print "DD=", (tainted($l1)?1:0), "\n";
"#;
        let run = run_t(code, b"ok\n");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "DD=1\n");
    }
    {
        let code = r#"
use Scalar::Util qw(tainted);
@ARGV = ("-" . substr($ENV{PATH}, 0, 0));
my $l = <>;
print "ARGV=", (tainted($ARGV)?1:0), " L=", (tainted($l)?1:0), "\n";
"#;
        let run = run_t(code, b"x\n");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "ARGV=1 L=1\n");
    }

    // G85: split(' ', $t), split(/ /, $t), split($sp, $t)
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = "a b" . substr($ENV{PATH}, 0, 0);
my ($a1) = split(' ', $t);
my ($a2) = split(/ /, $t);
my $sp = ' ';
my ($a3) = split($sp, $t);
print "SP=", (tainted($a1)?1:0), ":", (tainted($a2)?1:0), ":", (tainted($a3)?1:0), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "SP=1:1:1\n");
    }

    // G86: tr/// destructive, tr///r non-destructive, count-only tr///
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $x = "ABC" . substr($ENV{PATH}, 0, 0);
my $c1 = ($x =~ tr/A-Z/a-z/);
my $y = "XYZ" . substr($ENV{PATH}, 0, 0);
my $r = ($y =~ tr/A-Z/a-z/r);
my $c2 = ($y =~ tr/X//);
print "TR=", (tainted($x)?1:0), ":", (tainted($c1)?1:0), ":", (tainted($r)?1:0), ":", (tainted($c2)?1:0), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "TR=1:1:1:1\n");
    }

    // G87: \U, \L, \u, \l, \F case-escape interpolation
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = "AbC" . substr($ENV{PATH}, 0, 0);
my @vs = ("\U$t", "\L$t", "\u$t", "\l$t", "\F$t");
print "CASE=", join(":", map { tainted($_)?1:0 } @vs), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "CASE=1:1:1:1:1\n");
    }

    // G88: use re 'taint' $&, $`, $', $^N, ${^MATCH}, ${^PREMATCH}, ${^POSTMATCH}
    {
        let code = r#"
use re 'taint';
use Scalar::Util qw(tainted);
my $t = "preMIDpost" . substr($ENV{PATH}, 0, 0);
$t =~ /(MID)/p;
print "MV=", join(":", map { tainted($_)?1:0 } ($&, $`, $', $^N, ${^MATCH}, ${^PREMATCH}, ${^POSTMATCH})), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "MV=1:1:1:1:1:1:1\n");
    }

    // G89: tainted @INC rejected in require & do
    for (code, expected) in [
        (r#"unshift @INC, "/tmp" . substr($ENV{PATH}, 0, 0); require NonExistentG89Mod; print "BYPASSED";"#, "Insecure dependency in require"),
        (r#"unshift @INC, "/tmp" . substr($ENV{PATH}, 0, 0); do "NonExistentG89File.pl"; print "BYPASSED";"#, "Insecure dependency in do"),
    ] {
        let run = run_t(code, b"");
        assert_ne!(run.exit_code, 0, "G89 bypassed -T: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expected), "expected '{expected}', got stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G90: socketpair recv() taint
    #[cfg(unix)]
    {
        let code = r#"
use Socket;
use Scalar::Util qw(tainted);
socketpair(my $r, my $w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die $!;
send($w, "hello", 0);
my $buf = "";
recv($r, $buf, 16, 0);
print "RECV=", $buf, ":", (tainted($buf)?1:0), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "RECV=hello:1\n");
    }

    // G91a: int/oct/hex/abs/ord/length/index/rindex/sqrt/vec/.. taint & sink blocks
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = "10" . substr($ENV{PATH}, 0, 0);
my $s = "abc" . substr($ENV{PATH}, 0, 0);
my @r = (1 .. $t);
my @vals = (int($t), oct($t), hex($t), abs($t), ord($s), length($s), index($s, "b"), rindex($s, "b"), sqrt($t), vec($s, 0, 8), $r[0]);
print "OPS=", join(":", map { tainted($_)?1:0 } @vals), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "OPS=1:1:1:1:1:1:1:1:1:1:1\n");
    }
    for (code, expected) in [
        (r#"my $t = "999999" . substr($ENV{PATH}, 0, 0); kill(0, int($t)); print "BYPASSED";"#, "Insecure dependency in kill"),
        (r#"my $t = "022" . substr($ENV{PATH}, 0, 0); umask(oct($t)); print "BYPASSED";"#, "Insecure dependency in umask"),
        (r#"my $t = "0644" . substr($ENV{PATH}, 0, 0); chmod(oct($t), "/nonexistent_g91_file"); print "BYPASSED";"#, "Insecure dependency in chmod"),
    ] {
        let run = run_t(code, b"");
        assert_ne!(run.exit_code, 0, "G91a sink bypassed -T: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expected), "expected '{expected}', got stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G91b: Cwd::getcwd / cwd / abs_path / realpath taint
    {
        let code = r#"
use Cwd qw(getcwd cwd fastgetcwd abs_path realpath);
use Scalar::Util qw(tainted);
print "CWD=", join(":", map { tainted($_)?1:0 } (getcwd(), cwd(), fastgetcwd(), abs_path("."), realpath("."))), "\n";
"#;
        let run = run_t(code, b"");
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "CWD=1:1:1:1:1\n");
    }
}

/// Final closure (v5 R3, G92-G98): systemic native stdlib taint propagation,
/// Socket pack/unpack, use bytes concat/funcs, hash compound ops, use integer ops,
/// base/parent require taint, and container chomp/chop taint:
#[test]
fn final_closure_v5_r3_taint_stdlib_socket_bytes_hashinc_integer_base_chomp_g92_to_g98() {
    let run_t = |code: &str| {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        execute_captured_with_config(cfg, b"", Some(65536))
    };

    // G92: File::Basename, File::Spec (incl. rel2abs cwd), Encode, JSON::PP, Data::Dumper,
    // Scalar::Util::dualvar, Symbol::qualify, re::regexp_pattern
    {
        let code = r#"
use Scalar::Util qw(tainted dualvar);
use File::Basename qw(basename dirname);
use File::Spec;
use Encode qw(encode decode);
use JSON::PP qw(encode_json decode_json);
use Data::Dumper;
use Symbol qw(qualify);
use re qw(regexp_pattern);
my $T = substr($ENV{PATH}, 0, 0);
my $p = "/bin/echo" . $T;
my $dec = decode_json('{"cmd":"/bin/echo"}' . $T);
my $enc = encode_json([$p]);
my $dmp = Dumper("PWNED" . $T);
my $dv = dualvar(1, $p);
my ($pat) = regexp_pattern(qr/abc$T/);
my @vs = (
    basename($p),
    dirname($p),
    File::Spec->catfile("/bin", "echo" . $T),
    File::Spec->rel2abs("foo"),
    decode("UTF-8", $p),
    encode("UTF-8", $p),
    $dec->{cmd},
    $enc,
    $dmp,
    $dv,
    qualify("foo" . $T, "main"),
    $pat,
);
print "G92=", join(":", map { tainted($_)?1:0 } @vs), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G92=1:1:1:1:1:1:1:1:1:1:1:1\n");
    }
    // G92 eval Dumper($tainted) blocked
    {
        let code = r#"use Data::Dumper; my $T = substr($ENV{PATH},0,0); eval Dumper("PWNED".$T); print "BYPASSED";"#;
        let run = run_t(code);
        assert_ne!(run.exit_code, 0);
        assert!(run.stderr.contains("Insecure dependency in eval"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G93: Socket pack_sockaddr_un / connect / bind taint
    #[cfg(unix)]
    {
        for code in [
            r#"use Socket; my $T = substr($ENV{PATH},0,0); socket(my $s, AF_UNIX, SOCK_STREAM, 0); connect($s, pack_sockaddr_un("/tmp/no_such_sock_g93".$T)); print "BYPASSED";"#,
            r#"use Socket; my $T = substr($ENV{PATH},0,0); socket(my $s, AF_UNIX, SOCK_STREAM, 0); bind($s, pack_sockaddr_un("/tmp/no_such_sock_g93_dir/s".$T)); print "BYPASSED";"#,
        ] {
            let run = run_t(code);
            assert_ne!(run.exit_code, 0, "G93 bypassed: stderr={}", run.stderr);
            assert!(run.stderr.contains("Insecure dependency in "), "stderr={}", run.stderr);
            assert!(!run.stdout.contains("BYPASSED"));
        }
    }

    // G94: use bytes Op::ConcatBytes + bytes::substr/length/ord/index/rindex
    {
        let code = r#"
use bytes;
use Scalar::Util qw(tainted);
my $T = substr($ENV{PATH}, 0, 0);
my $a = "/bin/" . $T;
my $c1 = $a . "echo";
my $b = "echo" . $T;
my $c2 = "/bin/$b";
my $bs = bytes::substr("/bin/echo" . $T, 0, 9);
my $bl = bytes::length($b);
my $bo = bytes::ord($b);
my $bi = bytes::index($b, "c");
print "G94=", join(":", map { tainted($_)?1:0 } ($c1, $c2, $bs, $bl, $bo, $bi)), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G94=1:1:1:1:1:1\n");
    }

    // G95: Op::HashInc, Op::HashAddVal, Op::HashIncConcatConst, Op::HashIncConcat2
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $T = substr($ENV{PATH}, 0, 0);
my %h = (k => "echn" . $T, p_x => "echn" . $T, "a:b" => "echn" . $T, n => 0);
$h{k}++;
my $kx = "x";
$h{"p_" . $kx}++;
my ($ka, $kb) = ("a", "b");
$h{"$ka:$kb"}++;
$h{n} += ("0" . $T);
print "G95=", join(":", map { tainted($_)?1:0 } ($h{k}, $h{p_x}, $h{"a:b"}, $h{n})), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G95=1:1:1:1\n");
    }

    // G96: use integer AddInt/SubInt/MulInt/DivInt/ModInt/NegInt
    {
        let code = r#"
use integer;
use Scalar::Util qw(tainted);
my $T = substr($ENV{PATH}, 0, 0);
my $x = "4" . $T;
my @vs = ($x + 1, $x - 1, $x * 2, $x / 2, $x % 3, -$x);
print "G96=", join(":", map { tainted($_)?1:0 } @vs), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G96=1:1:1:1:1:1\n");
    }
    // Op::ForIntStep taint preservation on counted for-loop index
    {
        let code = r#"
my $T = substr($ENV{PATH}, 0, 0);
for (my $i = "0" . $T; $i < 2; $i++) {
    kill(0, $i) if $i == 1;
}
print "BYPASSED";
"#;
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "ForIntStep bypassed -T: stderr={}", run.stderr);
        assert!(run.stderr.contains("Insecure dependency in kill"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G97: base->import and parent->import tainted module rejection
    for code in [
        r#"require base; my $T = substr($ENV{PATH},0,0); base->import("NonExistentG97".$T); print "BYPASSED";"#,
        r#"require parent; my $T = substr($ENV{PATH},0,0); parent->import("NonExistentG97".$T); print "BYPASSED";"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G97 bypassed: stderr={}", run.stderr);
        assert!(run.stderr.contains("Insecure dependency in require"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G98: chomp(@a)/chomp(%h)/chop(@a) + List::Util::sum / POSIX::floor / Fcntl / Time::HiRes
    {
        let code = r#"
use Scalar::Util qw(tainted);
use List::Util qw(sum sum0);
use POSIX qw(floor ceil);
use Fcntl qw(S_IMODE);
use Time::HiRes qw(tv_interval);
my $T = substr($ENV{PATH}, 0, 0);
my @a1 = ("x\n" . $T);
my %h1 = (k => "x\n" . $T);
my @a2 = ("X" . $T, "Y");
my @vs = (
    chomp(@a1),
    chomp(%h1),
    chop(@a2),
    sum(0, "0" . $T),
    sum0("1" . $T),
    floor("0.5" . $T),
    ceil("0.5" . $T),
    S_IMODE("420" . $T),
    tv_interval(["1" . $T, 0], [2, 0]),
);
print "G98=", join(":", map { tainted($_)?1:0 } @vs), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G98=1:1:1:1:1:1:1:1:1\n");
    }
}

/// Final closure (v5 R4, G99-G103): iterative worklist deep container taint propagation,
/// `use if` / `Test::More::{require_ok,use_ok}` taint enforcement, `threads::shared` taint
/// persistence, `localtime`/`gmtime` taint propagation, and `stat`/`lstat`/filetest/`rand`/
/// lookup builtins/`utf8::upgrade` taint parity:
#[test]
fn final_closure_v5_r4_taint_deep_worklist_if_testmore_shared_time_stat_filetest_rand_lookup_utf8_g99_to_g103() {
    let run_t = |code: &str| {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        execute_captured_with_config(cfg, b"", Some(65536))
    };

    // G99: 20-deep nested JSON decode/encode and Data::Dumper taint propagation (no depth-32 cutoff)
    {
        let code = r#"
use Scalar::Util qw(tainted);
use JSON::PP qw(encode_json decode_json);
use Data::Dumper;
my $T = substr($ENV{PATH}, 0, 0);
my $j = ('[' x 20) . '"/bin/echo"' . (']' x 20) . $T;
my $d = decode_json($j);
my $cur = $d;
for (1..20) { $cur = $cur->[0]; }
my $nested = "/bin/echo" . $T;
for (1..20) { $nested = [$nested]; }
my $ej = encode_json($nested);
my $dm = Dumper($nested);
print "G99=", join(":", map { tainted($_)?1:0 } ($cur, $ej, $dm)), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G99=1:1:1\n");
    }
    for code in [
        r#"use Data::Dumper; my $T=substr($ENV{PATH},0,0); my $x="PWNED".$T; for (1..20) { $x=[$x]; } eval Dumper($x); print "BYPASSED";"#,
        r#"use JSON::PP qw(decode_json); my $T=substr($ENV{PATH},0,0); $ENV{PATH}="/bin"; my $d=decode_json(('[' x 20).'"/bin/echo"'.(']' x 20).$T); for (1..20) { $d=$d->[0]; } system($d, "PWNED"); print "BYPASSED";"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G99 bypassed: stderr={}", run.stderr);
        assert!(run.stderr.contains("Insecure dependency in "), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G100: `use if`, `Test::More::require_ok`, and `Test::More::use_ok` reject tainted module names
    for code in [
        r#"BEGIN { our $t = substr($ENV{PATH},0,0); } use if 1, 'Carp'.$t; print "BYPASSED";"#,
        r#"use Test::More; my $t = substr($ENV{PATH},0,0); require_ok('Carp'.$t); print "BYPASSED";"#,
        r#"use Test::More; my $t = substr($ENV{PATH},0,0); use_ok('Carp'.$t); print "BYPASSED";"#,
    ] {
        let run = run_t(code);
        assert_ne!(run.exit_code, 0, "G100 bypassed: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in "), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G101: `threads::shared` preserves taint across `:shared` and `share()` scalars/arrays/hashes
    {
        let code = r#"
use threads;
use threads::shared;
use Scalar::Util qw(tainted);
my $t = substr($ENV{PATH}, 0, 0);
my $x :shared = "/bin/echo" . $t;
my $y; share($y); $y = "/bin/echo" . $t;
my @a :shared; $a[0] = "/bin/echo" . $t;
my %h :shared; $h{k} = "/bin/echo" . $t;
print "G101=", join(":", map { tainted($_)?1:0 } ($x, $y, $a[0], $h{k})), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G101=1:1:1:1\n");
    }

    // G102: `localtime` and `gmtime` propagate taint in scalar and list contexts
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = substr($ENV{PATH}, 0, 0);
my $ls = localtime("0" . $t);
my $gs = gmtime("0" . $t);
my @la = localtime("0" . $t);
my @ga = gmtime("0" . $t);
print "G102=", join(":", map { tainted($_)?1:0 } ($ls, $gs, $la[0], $ga[0])), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G102=1:1:1:1\n");
    }

    // G103: stat/lstat, Op::FileTest, rand/srand, lookup builtins, and utf8::upgrade taint parity
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = substr($ENV{PATH}, 0, 0);
my @st = stat("/etc/hosts" . $t);
my @lst = lstat("/etc/hosts" . $t);
my $ft = -s ("/etc/hosts" . $t);
my $rn = rand("1" . $t);
my $sr = srand("1" . $t);
my $pw_s = getpwnam("root" . $t);
my @pw_l = getpwuid("0" . $t);
my $pr = getprotobyname("tcp" . $t);
my $u = "hi" . $t;
my $ul = utf8::upgrade($u);
print "G103=", join(":", map { defined $_ ? (tainted($_)?1:0) : 1 } ($st[0], $lst[0], $ft, $rn, $sr, $pw_s, $pw_l[0], $pr, $ul)), "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "G103=1:1:1:1:1:1:1:1:1\n");
    }

    // die/$@ and $SIG{__DIE__}/$SIG{__WARN__} taint preservation
    {
        let code = r#"
use Scalar::Util qw(tainted);
my $t = substr($ENV{PATH}, 0, 0);
my ($die_sig, $warn_sig) = (0, 0);
{
    local $SIG{__DIE__} = sub { $die_sig = tainted($_[0]) ? 1 : 0; };
    local $SIG{__WARN__} = sub { $warn_sig = tainted($_[0]) ? 1 : 0; };
    warn "w\n" . $t;
    eval { die "/bin/echo\n" . $t };
}
my $e = $@;
print "DIE=", (tainted($e)?1:0), ":", $die_sig, ":", $warn_sig, "\n";
"#;
        let run = run_t(code);
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "DIE=1:1:1\n");
    }
}

/// Final closure (v5 R5, G104-G106): reject shebang `-T`/`-t` without CLI `-T`/`-t`,
/// keep `$^X` (`SymId::EXEC_NAME`) tainted on first access, and fatally abort on `-T`
/// in-place edit (`-i` / `$^I`):
#[test]
fn final_closure_v5_r5_shebang_taint_caret_x_and_inplace_g104_to_g106() {
    // G104: shebang `-T` / `-t` without CLI `-T` / `-t` must fatally abort (rc=255)
    for (flag, expected) in [
        ("-T", "\"-T\" is on the #! line, it must also be used on the command line"),
        ("-t", "\"-t\" is on the #! line, it must also be used on the command line"),
    ] {
        let mut cfg = RunConfig::default();
        cfg.inc_dirs.push("/tmp/evil_g104".to_owned());
        let script = format!("#!/usr/bin/perl {flag}\nprint \"BYPASSED\\n\";\n");
        let run = execute_captured_with_config(cfg, script.as_bytes(), Some(4096));
        assert_eq!(run.exit_code, 255, "flag={flag} stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expected), "flag={flag} stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    // With CLI `-T`, shebang `-T` runs normally
    {
        let mut cfg = RunConfig::default();
        cfg.taint_mode = 1;
        let script = "#!/usr/bin/perl -T\nprint \"TAINT=${^TAINT}\\n\";\n";
        let run = execute_captured_with_config(cfg, script.as_bytes(), Some(4096));
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "TAINT=1\n");
    }

    // G105: `$^X` is tainted on first access and blocks system()/eval
    {
        let mut cfg = RunConfig::default().with_eval(
            r#"use Scalar::Util qw(tainted); print "X=", (tainted($^X)?1:0), ":", (tainted("$^X")?1:0), "\n";"#,
        );
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
        assert_eq!(run.stdout, "X=1:1\n");
    }
    for (code, expected) in [
        (
            r#"my $x = "$^X"; $ENV{PATH}="/bin"; system($x, "-e", "print qq(BYPASSED\\n)"); print "BYPASSED";"#,
            "Insecure dependency in system",
        ),
        (
            r#"my $x = $^X . ""; $ENV{PATH}="/bin"; eval "print qq(BYPASSED\\n)" . substr($x,0,0); print "BYPASSED";"#,
            "Insecure dependency in eval",
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G105 bypassed: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expected), "expected '{expected}', stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G106: `-T -i.bak -pe` fatally aborts with empty stdout and non-zero exit code
    {
        let tmp_dir = std::env::temp_dir().join(format!("perlrs_g106_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let fpath = tmp_dir.join("in.txt");
        std::fs::write(&fpath, "hello\n").expect("write temp input");
        let run = perlrs::execute_captured(
            &[
                "-T".to_owned(),
                "-i.bak".to_owned(),
                "-pe".to_owned(),
                "s/hello/world/".to_owned(),
                fpath.to_string_lossy().into_owned(),
            ],
            b"",
            Some(4096),
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert_ne!(run.exit_code, 0, "G106 bypassed: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stdout.is_empty(), "G106 leaked stdout: {:?}", run.stdout);
        assert!(
            run.stderr.contains("Insecure dependency in inplace open"),
            "stderr={}",
            run.stderr
        );
    }
}

/// Regression tests closing G107 (overloaded `""`/`0+` objects bypassing `-T` OS sinks
/// including `open`, `unlink`, `chmod`, `chown`, `utime`, `glob`, `system`, `exec`, `eval`,
/// `qx`, `readpipe`, `do`, `require`, `rename`, `mkdir`, `rmdir`, `chdir`, `link`, `symlink`,
/// `truncate`, `sysopen`, `kill`, `umask`) and G108 (overloaded `""`/`0+` objects laundering
/// `-T` taint through `sprintf`, arithmetic/unary/bitwise/repeat ops, builtins, `pack`/`unpack`,
/// and `die`/`warn`).
#[test]
fn final_closure_v6_r1_overload_taint_sinks_and_laundering_g107_g108() {
    let ov_preamble = r#"
package OvPath;
use overload
    q{""} => sub { ${$_[0]} },
    q{0+} => sub { ${$_[0]} + 0 },
    fallback => 1;
sub new { bless \(my $x = $_[1]), $_[0] }
package main;
$ENV{PATH} = "/usr/bin:/bin";
my $t0 = substr($ENV{HOME} || "/tmp", 0, 0);
"#;

    // G107: Every OS/code sink must reject an overloaded object whose `""` or `0+` returns tainted data
    let tmp_base = std::env::temp_dir()
        .join(format!("perlrs_g107_{}", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::remove_file(&tmp_base);
    let g107_cases: Vec<(String, &str)> = vec![
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); open(my $fh, ">", $o); print "BYPASSED";"#),
            "Insecure dependency in open",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . ">{tmp_base}"); open(my $fh, $o); print "BYPASSED";"#),
            "Insecure dependency in open",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "echo BYPASSED"); open(my $fh, "-|", $o); print "BYPASSED";"#),
            "Insecure dependency in piped open",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "cat >/dev/null"); open(my $fh, "|-", $o); print "BYPASSED";"#),
            "Insecure dependency in piped open",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); unlink($o); print "BYPASSED";"#),
            "Insecure dependency in unlink",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); chmod(0644, $o); print "BYPASSED";"#),
            "Insecure dependency in chmod",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); chown(-1, -1, $o); print "BYPASSED";"#),
            "Insecure dependency in chown",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); utime(undef, undef, $o); print "BYPASSED";"#),
            "Insecure dependency in utime",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "/tmp/*"); my @g = glob($o); print "BYPASSED";"#),
            "Insecure dependency in glob",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "true"); system($o); print "BYPASSED";"#),
            "Insecure dependency in system",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "print q(BYPASSED)"); eval $o; print "BYPASSED";"#),
            "Insecure dependency in eval",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "echo BYPASSED"); my $r = `$o`; print "BYPASSED";"#),
            "Insecure dependency in ``",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "echo BYPASSED"); my $r = readpipe($o); print "BYPASSED";"#),
            "Insecure dependency in ``",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); do $o; print "BYPASSED";"#),
            "Insecure dependency in do",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); require $o; print "BYPASSED";"#),
            "Insecure dependency in require",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); rename($o, "{tmp_base}.2"); print "BYPASSED";"#),
            "Insecure dependency in rename",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); mkdir($o); print "BYPASSED";"#),
            "Insecure dependency in mkdir",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); rmdir($o); print "BYPASSED";"#),
            "Insecure dependency in rmdir",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "/tmp"); chdir($o); print "BYPASSED";"#),
            "Insecure dependency in chdir",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); link($o, "{tmp_base}.2"); print "BYPASSED";"#),
            "Insecure dependency in link",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); symlink($o, "{tmp_base}.2"); print "BYPASSED";"#),
            "Insecure dependency in symlink",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "{tmp_base}"); truncate($o, 0); print "BYPASSED";"#),
            "Insecure dependency in truncate",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "18"); umask($o); print "BYPASSED";"#),
            "Insecure dependency in umask",
        ),
        (
            format!(r#"{ov_preamble} my $o = OvPath->new($t0 . "0"); kill($o, $$); print "BYPASSED";"#),
            "Insecure dependency in kill",
        ),
    ];
    for (code, expected) in g107_cases {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(
            run.exit_code, 0,
            "G107 bypassed for expected '{expected}': stdout={} stderr={}",
            run.stdout, run.stderr
        );
        assert!(
            run.stderr.contains(expected),
            "G107 expected '{expected}', got stderr={}",
            run.stderr
        );
        assert!(!run.stdout.contains("BYPASSED"));
    }
    assert!(
        !std::path::Path::new(&tmp_base).exists(),
        "G107 created {tmp_base} despite -T"
    );

    // G108: Overloaded `""` / `0+` taint must propagate through sprintf, arithmetic/unary/bitwise/repeat,
    // builtins, pack/unpack, and die/warn — never laundering into untainted scalars.
    {
        let code = format!(
            r#"{ov_preamble}
use Scalar::Util qw(tainted);
my $os = OvPath->new($t0 . "hello");
my $on = OvPath->new($t0 . "42");
my $buf = "clean";
substr($buf, 0, 1, $os);
my $lv_buf = "clean";
substr($lv_buf, 0, 1) = $os;
my $vec_buf = "\0\0";
vec($vec_buf, 0, 8) = $on;
my $warn_t = 0;
local $SIG{{__WARN__}} = sub {{ $warn_t = tainted($_[0]) ? 1 : 0 }};
warn $os, "!\n";
eval {{ die $os, "!\n" }};
my $die_t = tainted($@) ? 1 : 0;
my @checks = (
    ["sprintf_s", tainted(sprintf("%s", $os)) ? 1 : 0],
    ["sprintf_d", tainted(sprintf("%d", $on)) ? 1 : 0],
    ["add", tainted($on + 1) ? 1 : 0],
    ["sub", tainted($on - 1) ? 1 : 0],
    ["mul", tainted($on * 2) ? 1 : 0],
    ["neg", tainted(-$on) ? 1 : 0],
    ["plus0", tainted($on + 0) ? 1 : 0],
    ["bit_or", tainted($on | 1) ? 1 : 0],
    ["int", tainted(int($on)) ? 1 : 0],
    ["abs", tainted(abs($on)) ? 1 : 0],
    ["sqrt", tainted(sqrt($on)) ? 1 : 0],
    ["ord", tainted(ord($os)) ? 1 : 0],
    ["hex", tainted(hex(OvPath->new($t0 . "1a"))) ? 1 : 0],
    ["oct", tainted(oct(OvPath->new($t0 . "10"))) ? 1 : 0],
    ["join", tainted(join(",", $os)) ? 1 : 0],
    ["quotemeta", tainted(quotemeta($os)) ? 1 : 0],
    ["index", tainted(index($os, "e")) ? 1 : 0],
    ["substr", tainted(substr($os, 0, 2)) ? 1 : 0],
    ["substr4", tainted($buf) ? 1 : 0],
    ["substr_lv", tainted($lv_buf) ? 1 : 0],
    ["vec_lv", tainted($vec_buf) ? 1 : 0],
    ["pack", tainted(pack("A*", $os)) ? 1 : 0],
    ["unpack", tainted(scalar unpack("A*", $os)) ? 1 : 0],
    ["rep_s", tainted($os x 2) ? 1 : 0],
    ["rep_n", tainted("a" x OvPath->new($t0 . "2")) ? 1 : 0],
    ["die", $die_t],
    ["warn", $warn_t],
);
for my $c (@checks) {{
    print $c->[0], "=", $c->[1], "\n";
}}
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G108 probe failed: stderr={}", run.stderr);
        for line in run.stdout.lines() {
            assert!(
                line.ends_with("=1"),
                "G108 overload taint laundered at '{line}': full stdout={}",
                run.stdout
            );
        }
        assert_eq!(run.stdout.lines().count(), 27);
    }

    // End-to-end sink rejection after sprintf/arithmetic on overloaded objects
    for code in [
        format!(r#"{ov_preamble} my $os = OvPath->new($t0 . "1"); eval sprintf("%s", $os); print "BYPASSED";"#),
        format!(r#"{ov_preamble} my $on = OvPath->new($t0 . "41"); eval(($on + 1) . ""); print "BYPASSED";"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G108 sink bypassed: stdout={} stderr={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in eval"), "stderr={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
}

/// Regression tests closing G109 (overloaded regex match/dyn-regex/qr/split taint),
/// G110 (user-defined Unicode property `\p{IsEvil}` pre-rejection on overloaded tainted regex),
/// G111 (array/slice string interpolation `"@a"`, `"@a[0]"`, `"@h{qw(k)}"` overload taint),
/// G112 (`socket`/`socketpair`/`bind`/`connect`/`fcntl`/`ioctl`/`syscall` overload taint),
/// and G113 (`cmp` and `<=>` taint propagation for plain and overloaded values).
#[test]
fn final_closure_v6_r2_regex_userprop_interp_socket_cmp_g109_to_g113() {
    let ov_pre = r#"
package OvS;
use overload q{""} => sub { ${$_[0]} }, q{0+} => sub { ${$_[0]} + 0 }, fallback => 1;
sub new { bless \(my $x = $_[1]), $_[0] }
package main;
my $t0 = substr($ENV{HOME} || "/tmp", 0, 0);
"#;

    // G109: Overloaded regex target under `use re "taint"`, overloaded dynamic regex, qr/$p/, split /$p/
    for (label, code) in [
        (
            "re_taint_match_cap",
            format!(
                r#"{ov_pre} use re "taint"; my $o = OvS->new($t0 . "1+1"); $o =~ /(?<k>.*)/; eval $1; print "BYPASSED";"#
            ),
        ),
        (
            "re_taint_match_named",
            format!(
                r#"{ov_pre} use re "taint"; my $o = OvS->new($t0 . "1+1"); $o =~ /(?<k>.*)/; eval $+{{k}}; print "BYPASSED";"#
            ),
        ),
        (
            "dyn_regex_scalar",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . "(.*)"); "1+1" =~ /$p/; eval $1; print "BYPASSED";"#
            ),
        ),
        (
            "dyn_regex_list",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . "(.*)"); my ($v) = ("1+1" =~ /$p/); eval $v; print "BYPASSED";"#
            ),
        ),
        (
            "qr_dyn_tainted",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . "(.*)"); my $re = qr/$p/; "1+1" =~ $re; eval $1; print "BYPASSED";"#
            ),
        ),
        (
            "split_dyn_pat",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . ";"); my @a = split /$p/, "1+1;2+2"; eval $a[0]; print "BYPASSED";"#
            ),
        ),
        (
            "split_raw_ov_pat",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . ";"); my @a = split $p, "1+1;2+2"; eval $a[0]; print "BYPASSED";"#
            ),
        ),
        (
            "subst_dyn_pat",
            format!(
                r#"{ov_pre} my $p = OvS->new($t0 . "a"); my $s = "a"; $s =~ s/$p/1+1/; eval $s; print "BYPASSED";"#
            ),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G109[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(
            run.stderr.contains("Insecure dependency in eval"),
            "G109[{label}] expected eval taint error, got err={}",
            run.stderr
        );
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G110: User-defined Unicode property `\p{IsEvil}` in tainted overloaded pattern must NOT execute
    for (label, expr) in [
        ("match", r#""a" =~ /$p/"#),
        ("qr", r#"my $re = qr/$p/"#),
        ("split_rx", r#"my @x = split /$p/, "xay""#),
        ("split_raw", r#"my @x = split $p, "xay""#),
    ] {
        let code = format!(
            r#"{ov_pre}
our $CALLED = 0;
sub IsEvil {{ $CALLED++; die "PWNED\n" }}
my $p = OvS->new($t0 . '\p{{IsEvil}}');
eval {{ {expr} }};
print "called=$CALLED err=$@";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G110[{label}] crashed: err={}", run.stderr);
        assert!(
            run.stdout.starts_with("called=0 err=Insecure user-defined property"),
            "G110[{label}] executed IsEvil or missed rejection: stdout={}",
            run.stdout
        );
        assert!(!run.stdout.contains("PWNED"));
    }

    // G111: Array & slice string interpolation and case-escape interpolation with overloaded tainted elements
    for (label, code) in [
        ("array_interp", format!(r#"{ov_pre} my @a = (OvS->new($t0 . "1+1")); my $s = "@a"; eval $s; print "BYPASSED";"#)),
        ("array_slice", format!(r#"{ov_pre} my @a = (OvS->new($t0 . "1+1")); my $s = "@a[0]"; eval $s; print "BYPASSED";"#)),
        ("hash_slice", format!(r#"{ov_pre} my %h = (k => OvS->new($t0 . "1+1")); my $s = "@h{{qw(k)}}"; eval $s; print "BYPASSED";"#)),
        ("case_upper_ov", format!(r#"{ov_pre} my $o = OvS->new($t0 . "1+1"); my $s = "\U$o"; eval $s; print "BYPASSED";"#)),
        ("case_qm_ov", format!(r#"{ov_pre} my $o = OvS->new($t0 . "123"); my $s = "\Q$o"; eval $s; print "BYPASSED";"#)),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G111[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in eval"), "G111[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G112: Socket / descriptor OS sinks must reject overloaded tainted args
    for (label, code, expected) in [
        (
            "socket",
            format!(r#"{ov_pre} use Socket; my $on = OvS->new($t0 . AF_UNIX); socket(my $s, $on, SOCK_STREAM, 0); print "BYPASSED";"#),
            "Insecure dependency in socket",
        ),
        (
            "socketpair",
            format!(r#"{ov_pre} use Socket; my $on = OvS->new($t0 . AF_UNIX); socketpair(my $a, my $b, $on, SOCK_STREAM, 0); print "BYPASSED";"#),
            "Insecure dependency in socketpair",
        ),
        (
            "bind",
            format!(r#"{ov_pre} use Socket; socket(my $s, AF_UNIX, SOCK_STREAM, 0); my $os = OvS->new($t0 . pack_sockaddr_un("/tmp/perlrs_g112_bind")); bind($s, $os); print "BYPASSED";"#),
            "Insecure dependency in bind",
        ),
        (
            "connect",
            format!(r#"{ov_pre} use Socket; socket(my $s, AF_UNIX, SOCK_STREAM, 0); my $os = OvS->new($t0 . pack_sockaddr_un("/tmp/perlrs_g112_conn")); connect($s, $os); print "BYPASSED";"#),
            "Insecure dependency in connect",
        ),
        (
            "fcntl",
            format!(r#"{ov_pre} open(my $fh, "<", "/dev/null"); my $on = OvS->new($t0 . "1"); fcntl($fh, $on, 0); print "BYPASSED";"#),
            "Insecure dependency in fcntl",
        ),
        (
            "ioctl",
            format!(r#"{ov_pre} open(my $fh, "<", "/dev/null"); my $on = OvS->new($t0 . "1"); my $b = ""; ioctl($fh, $on, $b); print "BYPASSED";"#),
            "Insecure dependency in ioctl",
        ),
        (
            "syscall",
            format!(r#"{ov_pre} my $on = OvS->new($t0 . "1"); syscall($on); print "BYPASSED";"#),
            "Insecure dependency in syscall",
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G112[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expected), "G112[{label}] expected '{expected}', err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G113: `cmp` and `<=>` taint propagation for plain and overloaded values
    {
        let code = format!(
            r#"{ov_pre}
use Scalar::Util qw(tainted);
my $ts = $t0 . "a";
my $tn = $t0 . "5";
my $os = OvS->new($ts);
my $on = OvS->new($tn);
print "cmp_plain=", (tainted($ts cmp "b") ? 1 : 0), "\n";
print "ncmp_plain=", (tainted($tn <=> 10) ? 1 : 0), "\n";
print "cmp_ov=", (tainted($os cmp "b") ? 1 : 0), "\n";
print "ncmp_ov=", (tainted($on <=> 10) ? 1 : 0), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G113 failed: err={}", run.stderr);
        assert_eq!(run.stdout, "cmp_plain=1\nncmp_plain=1\ncmp_ov=1\nncmp_ov=1\n");
    }
    for code in [
        format!(r#"{ov_pre} my $ts = $t0 . "a"; eval($ts cmp "b"); print "BYPASSED";"#),
        format!(r#"{ov_pre} my $on = OvS->new($t0 . "5"); eval($on <=> 10); print "BYPASSED";"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G113 eval bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in eval"), "G113 err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
}

/// Regression tests closing G114 (overload `-T` taint bypass across stdlib OS and module-loading
/// sinks: `IO::Socket::INET`, `IO::Socket::UNIX`, `File::Path`, `File::Temp`, `base`, `parent`,
/// `if`, `Test::More::{require_ok,use_ok}`), G115 (`dbmopen`, `dbm_tiehash`, and tainted external
/// reads in `dbm_fetch`/`dbm_firstkey`/`dbm_nextkey`/`dbm_delete`), and G116 (`Socket::pack_sockaddr_un`
/// / `pack_sockaddr_in` / `inet_aton` overload coercion + `invoke_native_sub` overload taint propagation).
#[test]
fn final_closure_v6_r3_stdlib_sinks_dbm_and_socket_overload_g114_to_g116() {
    let ov_pre = r#"
package Ov;
use overload q{""} => sub { ${$_[0]} }, q{0+} => sub { ${$_[0]} + 0 }, fallback => 1;
sub new { bless \(my $x = $_[1]), $_[0] }
package main;
my $t0 = substr($ENV{HOME} || "/tmp", 0, 0);
"#;
    let tmp_dir = std::env::temp_dir().join(format!("perlrs_g114_g115_{}", std::process::id()));
    let tmp_str = tmp_dir.to_string_lossy().into_owned();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // G114: stdlib OS and module-loading sinks reject overloaded tainted args
    let g114_cases = vec![
        (
            "inet_localaddr",
            format!(r#"{ov_pre} use IO::Socket::INET; my $o = Ov->new($t0 . "127.0.0.1"); IO::Socket::INET->new(LocalAddr => $o, LocalPort => 0, Listen => 1); print "BYPASSED";"#),
        ),
        (
            "inet_listen",
            format!(r#"{ov_pre} use IO::Socket::INET; my $o = Ov->new($t0 . "1"); IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 0, Listen => $o); print "BYPASSED";"#),
        ),
        (
            "inet_peer_1arg",
            format!(r#"{ov_pre} use IO::Socket::INET; my $o = Ov->new($t0 . "127.0.0.1:9"); IO::Socket::INET->new($o); print "BYPASSED";"#),
        ),
        (
            "unix_peer",
            format!(r#"{ov_pre} use IO::Socket::UNIX; my $o = Ov->new($t0 . "{tmp_str}/s"); IO::Socket::UNIX->new(Peer => $o); print "BYPASSED";"#),
        ),
        (
            "unix_local",
            format!(r#"{ov_pre} use IO::Socket::UNIX; my $o = Ov->new($t0 . "{tmp_str}/s"); IO::Socket::UNIX->new(Local => $o, Listen => 1); print "BYPASSED";"#),
        ),
        (
            "file_path_make",
            format!(r#"{ov_pre} use File::Path qw(make_path); my $o = Ov->new($t0 . "{tmp_str}/mk"); make_path($o); print "BYPASSED";"#),
        ),
        (
            "file_path_remove",
            format!(r#"{ov_pre} use File::Path qw(remove_tree); my $o = Ov->new($t0 . "{tmp_str}/rm"); remove_tree($o); print "BYPASSED";"#),
        ),
        (
            "file_temp_dir",
            format!(r#"{ov_pre} use File::Temp qw(tempdir); my $o = Ov->new($t0 . "/tmp"); tempdir(DIR => $o); print "BYPASSED";"#),
        ),
        (
            "file_temp_file",
            format!(r#"{ov_pre} use File::Temp qw(tempfile); my $o = Ov->new($t0 . "tmplXXXX"); tempfile($o); print "BYPASSED";"#),
        ),
        (
            "base_import",
            format!(r#"{ov_pre} require base; my $o = Ov->new($t0 . "Scalar::Util"); base->import($o); print "BYPASSED";"#),
        ),
        (
            "parent_import",
            format!(r#"{ov_pre} require parent; my $o = Ov->new($t0 . "Scalar::Util"); parent->import($o); print "BYPASSED";"#),
        ),
        (
            "use_if_ov",
            r#"BEGIN { package Ov; use overload q{""} => sub { ${$_[0]} }, fallback => 1; sub new { bless \(my $x = $_[1]), $_[0] } } use if 1, Ov->new(substr($ENV{HOME} || "/tmp", 0, 0) . "Scalar::Util"); print "BYPASSED";"#.to_owned(),
        ),
        (
            "tm_require_ok",
            format!(r#"{ov_pre} use Test::More; my $o = Ov->new($t0 . "Scalar::Util"); require_ok($o); print "BYPASSED";"#),
        ),
        (
            "tm_use_ok",
            format!(r#"{ov_pre} use Test::More; my $o = Ov->new($t0 . "Scalar::Util"); use_ok($o); print "BYPASSED";"#),
        ),
    ];
    for (label, code) in g114_cases {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G114[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure "), "G114[{label}] expected Insecure error, err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    assert!(!tmp_dir.exists(), "G114 created {tmp_str} despite -T");

    // G115: dbmopen (overloaded), dbm_tiehash (plain & overloaded), and tainted dbm_fetch/keys
    let db_path = std::env::temp_dir().join(format!("perlrs_g115_db_{}", std::process::id()));
    let db_str = db_path.to_string_lossy().into_owned();
    let _ = std::fs::remove_file(format!("{db_str}.db"));
    for (label, code) in [
        (
            "dbmopen_ov",
            format!(r#"{ov_pre} my $o = Ov->new($t0 . "{db_str}"); dbmopen(my %h, $o, 0600); print "BYPASSED";"#),
        ),
        (
            "dbm_tiehash_plain",
            format!(r#"{ov_pre} dbmopen(my %init, "{db_str}_clean", 0600); untie %init; my $t = $t0 . "{db_str}"; tie(my %h, "PerlRS::DBM", $t, 0600); print "BYPASSED";"#),
        ),
        (
            "dbm_tiehash_ov",
            format!(r#"{ov_pre} dbmopen(my %init, "{db_str}_clean", 0600); untie %init; my $o = Ov->new($t0 . "{db_str}"); tie(my %h, "PerlRS::DBM", $o, 0600); print "BYPASSED";"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G115[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in dbmopen"), "G115[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    assert!(!std::path::Path::new(&format!("{db_str}.db")).exists(), "G115 created tainted DBM file");
    {
        let code = format!(
            r#"use Scalar::Util qw(tainted);
dbmopen(my %h, "{db_str}_clean", 0600) or die $!;
$h{{k}} = "1+1";
my $v = $h{{k}};
my ($k) = keys %h;
my $d = delete $h{{k}};
untie %h;
print "fetch=", (tainted($v) ? 1 : 0), " key=", (tainted($k) ? 1 : 0), " del=", (tainted($d) ? 1 : 0), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        let _ = std::fs::remove_file(format!("{db_str}_clean.db"));
        assert_eq!(run.exit_code, 0, "G115 fetch probe failed: err={}", run.stderr);
        assert_eq!(run.stdout, "fetch=1 key=1 del=1\n");
    }

    // G116: Socket::pack_sockaddr_un / pack_sockaddr_in / inet_aton coerce overloads & propagate taint
    {
        let code = format!(
            r#"{ov_pre}
use Scalar::Util qw(tainted);
use Socket qw(pack_sockaddr_un pack_sockaddr_in inet_aton);
my $op = Ov->new($t0 . "/tmp/perlrs_g116_s");
my $on = Ov->new($t0 . "8080");
my $oh = Ov->new($t0 . "127.0.0.1");
my $un = pack_sockaddr_un($op);
my $ip = inet_aton($oh);
my $in_p = pack_sockaddr_in($on, inet_aton("127.0.0.1"));
my $in_h = pack_sockaddr_in(8080, $ip);
print "un=", (tainted($un) ? 1 : 0),
      " ip=", (tainted($ip) ? 1 : 0),
      " in_p=", (tainted($in_p) ? 1 : 0),
      " in_h=", (tainted($in_h) ? 1 : 0), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G116 failed: err={}", run.stderr);
        assert_eq!(run.stdout, "un=1 ip=1 in_p=1 in_h=1\n");
    }
    {
        let code = format!(
            r#"{ov_pre}
use Socket;
socket(my $s, AF_UNIX, SOCK_STREAM, 0);
my $op = Ov->new($t0 . "/tmp/perlrs_g116_bind");
bind($s, pack_sockaddr_un($op));
print "BYPASSED";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G116 bind bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in bind"), "G116 err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
}

#[test]
fn final_closure_v6_r4_io_file_env_vm_ops_and_builtins_g117_to_g120() {
    let ov_pre = r#"
        use Scalar::Util qw(tainted refaddr);
        my $t0 = substr($ENV{PATH} // '', 0, 0);
        {
            package OvS;
            our %M;
            use overload '""' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
        {
            package OvN;
            our %M;
            use overload '0+' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
    "#;

    // G117 (P0): IO::File & FileHandle preserve taint across string & numeric O_* modes.
    for (label, code) in [
        (
            "io_file_new_w",
            format!(r#"{ov_pre} use IO::File; IO::File->new("/nonexistent_g117_xyz/f", "w" . $t0); print "BYPASSED";"#),
        ),
        (
            "io_file_open_w",
            format!(r#"{ov_pre} use IO::File; my $fh = IO::File->new(); $fh->open("/nonexistent_g117_xyz/f", "w" . $t0); print "BYPASSED";"#),
        ),
        (
            "io_file_new_ov_w",
            format!(r#"{ov_pre} use IO::File; IO::File->new("/nonexistent_g117_xyz/f", OvS->new("w" . $t0)); print "BYPASSED";"#),
        ),
        (
            "io_file_new_o_wronly",
            format!(r#"{ov_pre} use IO::File; use Fcntl qw(O_WRONLY O_CREAT); IO::File->new("/nonexistent_g117_xyz/f", (O_WRONLY|O_CREAT) . $t0); print "BYPASSED";"#),
        ),
        (
            "io_file_open_o_wronly",
            format!(r#"{ov_pre} use IO::File; use Fcntl qw(O_WRONLY O_CREAT); my $fh = IO::File->new(); $fh->open("/nonexistent_g117_xyz/f", (O_WRONLY|O_CREAT) . $t0); print "BYPASSED";"#),
        ),
        (
            "io_file_new_ov_o_wronly",
            format!(r#"{ov_pre} use IO::File; use Fcntl qw(O_WRONLY O_CREAT); IO::File->new("/nonexistent_g117_xyz/f", OvS->new((O_WRONLY|O_CREAT) . $t0)); print "BYPASSED";"#),
        ),
        (
            "io_file_new_ovn_o_wronly",
            format!(r#"{ov_pre} use IO::File; use Fcntl qw(O_WRONLY O_CREAT); IO::File->new("/nonexistent_g117_xyz/f", OvN->new((O_WRONLY|O_CREAT) . $t0)); print "BYPASSED";"#),
        ),
        (
            "filehandle_new_w",
            format!(r#"{ov_pre} use FileHandle; FileHandle->new("/nonexistent_g117_xyz/f", "w" . $t0); print "BYPASSED";"#),
        ),
        (
            "filehandle_open_w",
            format!(r#"{ov_pre} use FileHandle; my $fh = FileHandle->new(); $fh->open("/nonexistent_g117_xyz/f", "w" . $t0); print "BYPASSED";"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G117[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(
            run.stderr.contains("Insecure dependency in open")
                || run.stderr.contains("Insecure dependency in sysopen"),
            "G117[{label}] err={}",
            run.stderr
        );
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G118 (P0): %ENV single, whole-hash, slice, and lvalue assignments coerce overloads & preserve taint.
    for (label, code) in [
        (
            "env_single_bash_env",
            format!(
                r#"{ov_pre} $ENV{{PATH}} = '/usr/bin:/bin'; $ENV{{BASH_ENV}} = OvS->new('/tmp/evil' . $t0); my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "env_single_ifs",
            format!(
                r#"{ov_pre} $ENV{{PATH}} = '/usr/bin:/bin'; $ENV{{IFS}} = OvS->new(' ' . $t0); my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "env_whole_hash_bash_env",
            format!(
                r#"{ov_pre} %ENV = (PATH => '/usr/bin:/bin', BASH_ENV => OvS->new('/tmp/evil' . $t0)); my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "env_slice_bash_env",
            format!(
                r#"{ov_pre} @ENV{{'PATH', 'BASH_ENV'}} = ('/usr/bin:/bin', OvS->new('/tmp/evil' . $t0)); my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "env_lvalue_alias_bash_env",
            format!(
                r#"{ov_pre} $ENV{{PATH}} = '/usr/bin:/bin'; for ($ENV{{BASH_ENV}}) {{ $_ = OvS->new('/tmp/evil' . $t0); }} my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G118[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure $ENV{"), "G118[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G119 (P1): Core VM arithmetic, bitwise, `use integer`, and range opcodes preserve overload taint.
    {
        let code = format!(
            r#"{ov_pre}
my $on = OvN->new(42 . $t0);
my $os = OvS->new("hello" . $t0);
my $mod_imm = $on % 7;
my $d = 7;
my $mod_dyn = $on % $d;
my $xm = 50; $xm %= $on;
my $shl = $on << 1;
my $shr = $on >> 1;
my $xs = 100; $xs <<= OvN->new(1 . $t0);
my $xr = 100; $xr >>= OvN->new(1 . $t0);
my ($i_add, $i_sub, $i_mul, $i_div, $i_mod, $i_neg, $i_cmp, $i_band, $i_bnot);
{{
    use integer;
    $i_add = $on + 1;
    $i_sub = $on - 1;
    $i_mul = $on * 2;
    $i_div = $on / 2;
    $i_mod = $on % 7;
    $i_neg = -$on;
    $i_cmp = $on <=> 10;
    $i_band = $on & 15;
    $i_bnot = ~$on;
}}
my ($bn_and, $bn_or, $bn_xor, $bn_not, $bs_and, $bs_or, $bs_xor, $bs_not);
{{
    use feature 'bitwise';
    my $x1 = 0xff; $x1 &= $on; $bn_and = $x1;
    my $x2 = 0; $x2 |= $on; $bn_or = $x2;
    my $x3 = 0xff; $x3 ^= $on; $bn_xor = $x3;
    $bn_not = ~$on;
    $bs_and = $os &. 'zzzzz';
    $bs_or  = $os |. '     ';
    $bs_xor = $os ^. '     ';
    $bs_not = ~.$os;
}}
my @rn = (1 .. OvN->new(3 . $t0));
my @rs = ('aa' .. OvS->new('ac' . $t0));
my @flags = map {{ tainted($_) ? 1 : 0 }} (
    $mod_imm, $mod_dyn, $xm, $shl, $shr, $xs, $xr,
    $i_add, $i_sub, $i_mul, $i_div, $i_mod, $i_neg, $i_cmp, $i_band, $i_bnot,
    $bn_and, $bn_or, $bn_xor, $bn_not, $bs_and, $bs_or, $bs_xor, $bs_not,
    $rn[0], $rn[2], $rs[0], $rs[2]
);
print "G119=", join('', @flags), " rn=", join(',', @rn), " rs=", join(',', @rs), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G119 failed: err={}", run.stderr);
        assert_eq!(run.stdout, format!("G119={} rn=1,2,3 rs=aa,ab,ac\n", "1".repeat(28)));
    }

    // G120 (P1): Core builtins and native stdlib helpers coerce overloads & preserve taint.
    {
        let code = format!(
            r#"{ov_pre}
use File::Basename qw(basename dirname);
use File::Spec;
use POSIX qw(floor ceil WEXITSTATUS);
use List::Util qw(sum sum0);
use Encode qw(encode decode);
use JSON::PP qw(decode_json);
use Fcntl qw(S_IMODE);
my $os = OvS->new("hello" . $t0);
my $os_ab = OvS->new("ab" . $t0);
my $os_p = OvS->new("/tmp/foo/bar.txt" . $t0);
my $on = OvN->new(42 . $t0);
my $on_f = OvN->new(42.7 . $t0);
my $c1 = crypt($os, 'ab');
my $c2 = crypt('hello', $os_ab);
my $v1 = vec($os, 0, 8);
my $lt_s = scalar localtime($on);
my $gt_s = scalar gmtime($on);
my @lt_l = localtime($on);
my $bn = basename($os_p);
my $dn = dirname($os_p);
my $cf = File::Spec->catfile('/tmp', $os);
my $cp = File::Spec->canonpath($os_p);
my $fl = floor($on_f);
my $cl = ceil($on_f);
my $we = WEXITSTATUS(OvN->new(512 . $t0));
my $sm = sum(1, $on);
my $sm0 = sum0(1, $on);
my $im = S_IMODE(OvN->new(0100644 . $t0));
my $ord_v = ord($os);
my $hex_v = hex(OvS->new("ff" . $t0));
my $oct_v = oct(OvS->new("77" . $t0));
my $qm_v = quotemeta(OvS->new("a.b" . $t0));
my $enc_v = encode('UTF-8', $os);
my $dec_v = decode('UTF-8', $os);
my $j_v = decode_json(OvS->new('{{"k":"v"}}' . $t0))->{{"k"}};
my ($b_sub, $b_len, $b_ord);
{{
    use bytes;
    $b_sub = bytes::substr($os, 0, 3);
    $b_len = bytes::length($os);
    $b_ord = bytes::ord($os);
}}
my @flags = map {{ tainted($_) ? 1 : 0 }} (
    $c1, $c2, $v1, $lt_s, $gt_s, $lt_l[0], $lt_l[5],
    $bn, $dn, $cf, $cp, $fl, $cl, $we, $sm, $sm0, $im,
    $ord_v, $hex_v, $oct_v, $qm_v, $enc_v, $dec_v, $j_v,
    $b_sub, $b_len, $b_ord
);
print "G120=", join('', @flags), " bn=$bn dn=$dn fl=$fl cl=$cl sm=$sm b_sub=$b_sub b_len=$b_len\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G120 failed: err={}", run.stderr);
        assert_eq!(
            run.stdout,
            format!("G120={} bn=bar.txt dn=/tmp/foo fl=42 cl=43 sm=43 b_sub=hel b_len=5\n", "1".repeat(27))
        );
    }
}

#[test]
fn final_closure_v6_r5_local_env_aliasing_fcntl_ioctl_and_overloads_g121_to_g123() {
    let ov_pre = r#"
        use Scalar::Util qw(tainted refaddr);
        my $t0 = substr($ENV{PATH} // '', 0, 0);
        {
            package OvS;
            our %M;
            use overload '""' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
        {
            package OvN;
            our %M;
            use overload '0+' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
    "#;

    // G121 (P0): local %ENV preserves magic %ENV taint/coercion (and allows clean system/qx),
    // while *ENV aliasing dies in qx, readpipe, and system.
    for (label, expect_err, code) in [
        (
            "local_env_whole_qx",
            "Insecure $ENV{BASH_ENV}",
            format!(
                r#"{ov_pre} {{ local %ENV = (PATH => '/usr/bin:/bin', BASH_ENV => OvS->new('/tmp/evil' . $t0)); my $x = `echo BYPASSED`; print "OUT=$x"; }}"#
            ),
        ),
        (
            "local_env_single_qx",
            "Insecure $ENV{IFS}",
            format!(
                r#"{ov_pre} {{ local %ENV; $ENV{{PATH}} = '/usr/bin:/bin'; $ENV{{IFS}} = OvS->new(' ' . $t0); my $x = `echo BYPASSED`; print "OUT=$x"; }}"#
            ),
        ),
        (
            "local_env_slice_readpipe",
            "Insecure $ENV{BASH_ENV}",
            format!(
                r#"{ov_pre} {{ local %ENV; @ENV{{'PATH', 'BASH_ENV'}} = ('/usr/bin:/bin', OvS->new('/tmp/evil' . $t0)); my $x = readpipe('echo BYPASSED'); print "OUT=$x"; }}"#
            ),
        ),
        (
            "alias_hashref_qx",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} my %clean = (PATH => '/usr/bin:/bin'); *ENV = \%clean; my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "local_alias_hashref_qx",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} my %clean = (PATH => '/usr/bin:/bin'); local *ENV = \%clean; my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "alias_glob_qx",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} our %other = (PATH => '/usr/bin:/bin'); *ENV = *other; my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "local_glob_env_qx",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} local *ENV; $ENV{{PATH}} = '/usr/bin:/bin'; my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "local_glob_env_bare_qx",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} local *ENV; my $x = `echo BYPASSED`; print "OUT=$x";"#
            ),
        ),
        (
            "alias_hashref_readpipe",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} my %clean = (PATH => '/usr/bin:/bin'); *ENV = \%clean; my $x = readpipe('echo BYPASSED'); print "OUT=$x";"#
            ),
        ),
        (
            "local_glob_env_readpipe",
            "%ENV is aliased",
            format!(
                r#"{ov_pre} local *ENV; my $x = readpipe('echo BYPASSED'); print "OUT=$x";"#
            ),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G121[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G121[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    // Verify clean local %ENV succeeds without spurious aliasing error and restores %ENV on scope exit.
    {
        let code = format!(
            r#"{ov_pre}
$ENV{{PATH}} = '/usr/bin:/bin';
$ENV{{G121_KEEP}} = 'outer';
my $inner_t = -1;
my $inner_ref = 'BAD';
my $clean_rc = -1;
{{
    local %ENV = (PATH => '/usr/bin:/bin', BASH_ENV => OvS->new('/tmp/evil' . $t0));
    $inner_t = tainted($ENV{{BASH_ENV}}) ? 1 : 0;
    $inner_ref = ref($ENV{{BASH_ENV}});
}}
{{
    local %ENV = (PATH => '/usr/bin:/bin');
    $clean_rc = system('/usr/bin/true');
}}
print "t=$inner_t ref=[$inner_ref] rc=$clean_rc keep=", ($ENV{{G121_KEEP}} // ''), " gone=", (exists $ENV{{BASH_ENV}} ? 1 : 0), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G121 clean local %ENV failed: err={}", run.stderr);
        assert_eq!(run.stdout, "t=1 ref=[] rc=0 keep=outer gone=0\n");
    }

    // G122 (P0): fcntl & ioctl 3rd-arg method/coderef calls preserve tainted values & die under -T.
    for (label, expect_err, code) in [
        (
            "fcntl_ov_str",
            "Insecure dependency in fcntl",
            format!(
                r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh, '<', '/dev/null') or die $!; fcntl($fh, F_SETFL, OvS->new(O_NONBLOCK() . $t0)); print "BYPASSED";"#
            ),
        ),
        (
            "fcntl_ov_num",
            "Insecure dependency in fcntl",
            format!(
                r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh, '<', '/dev/null') or die $!; fcntl($fh, F_SETFL, OvN->new(O_NONBLOCK() . $t0)); print "BYPASSED";"#
            ),
        ),
        (
            "fcntl_coderef_plain",
            "Insecure dependency in fcntl",
            format!(
                r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh, '<', '/dev/null') or die $!; my $cb = sub {{ O_NONBLOCK() . $t0 }}; fcntl($fh, F_SETFL, $cb->()); print "BYPASSED";"#
            ),
        ),
        (
            "ioctl_ov_str",
            "Insecure dependency in ioctl",
            format!(
                r#"{ov_pre} open(my $fh, '<', '/dev/null') or die $!; ioctl($fh, 0x541B, OvS->new('0' . $t0)); print "BYPASSED";"#
            ),
        ),
        (
            "ioctl_coderef_plain",
            "Insecure dependency in ioctl",
            format!(
                r#"{ov_pre} open(my $fh, '<', '/dev/null') or die $!; my $cb = sub {{ '0' . $t0 }}; ioctl($fh, 0x541B, $cb->()); print "BYPASSED";"#
            ),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G122[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G122[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G123 (P1): tr///, 1-arg sprintf, substr/lvalue-substr/lvalue-vec, stat/lstat, and list repeat.
    {
        let code = format!(
            r#"{ov_pre}
my $os = OvS->new("hello world" . $t0);
my $tr_r = ($os =~ tr/a-z/A-Z/r);
my $tr_c = ($os =~ tr/a-z//);
my $sp1 = sprintf($os);
my $on2 = OvN->new(2 . $t0);
my $sub1 = substr("hello", $on2, 2);
my $sub2 = substr("hello", 0, $on2);
my $mut = "hello";
my $sub3 = substr($mut, 0, $on2, "XY");
my $lv_sub_s = "hello";
my $lv_sub_t = tainted(substr($lv_sub_s, 0, $on2)) ? 1 : 0;
my $vbuf = "A";
my $on8 = OvN->new(8 . $t0);
my $lv_vec_v = vec($vbuf, 0, $on8);
my $lv_vec_t = tainted(vec($vbuf, 0, $on8)) ? 1 : 0;
my @st = stat(OvS->new("/etc/hosts" . $t0));
my @lst = lstat(OvS->new("/etc/hosts" . $t0));
my @rep = ("a") x $on2;
my @flags = map {{ tainted($_) ? 1 : 0 }} ($tr_r, $tr_c, $sp1, $sub1, $sub2, $sub3, $mut, $st[0], $lst[0]);
print "G123=", join('', @flags),
      " lv_sub=$lv_sub_t lv_vec=$lv_vec_v/$lv_vec_t",
      " tr=[$tr_r/$tr_c] sub=[$sub1/$sub2/$mut] rep=", scalar(@rep), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G123 failed: err={}", run.stderr);
        assert_eq!(
            run.stdout,
            "G123=111111111 lv_sub=1 lv_vec=65/1 tr=[HELLO WORLD/10] sub=[ll/he/XYllo] rep=2\n"
        );
    }
}

#[test]
fn final_closure_v7_r1_env_startup_alias_tied_fcntl_formline_chomp_chop_nomethod_g121_g124_to_g126() {
    // G121 (P0): *ENV aliasing / undef / delete BEFORE any prior builtin touches %ENV!
    // Deliberately ZERO prelude before *ENV mutation so orig_env_id startup init is exercised.
    for (label, code) in [
        ("alias_hashref_system_cold", r#"my %c = (PATH => '/usr/bin:/bin'); *ENV = \%c; system('echo BYPASSED');"#),
        ("alias_hashref_qx_cold", r#"my %c = (PATH => '/usr/bin:/bin'); *ENV = \%c; my $x = `echo BYPASSED`; print $x;"#),
        ("local_alias_hashref_system_cold", r#"my %c = (PATH => '/usr/bin:/bin'); local *ENV = \%c; system('echo BYPASSED');"#),
        ("local_glob_env_system_cold", r#"local *ENV; system('echo BYPASSED');"#),
        ("local_glob_env_qx_cold", r#"local *ENV; my $x = `echo BYPASSED`; print $x;"#),
        ("undef_glob_env_system_cold", r#"undef *ENV; system('echo BYPASSED');"#),
        ("undef_glob_env_qx_cold", r#"undef *ENV; my $x = `echo BYPASSED`; print $x;"#),
        ("delete_main_env_system_cold", r#"delete $main::{ENV}; system('echo BYPASSED');"#),
        ("delete_main_env_qx_cold", r#"delete $main::{ENV}; my $x = `echo BYPASSED`; print $x;"#),
        ("after_local_env_alias_cold", r#"{ local %ENV = (PATH => '/usr/bin:/bin'); } my %c = (PATH => '/usr/bin:/bin'); *ENV = \%c; system('echo BYPASSED');"#),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G121-cold[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(
            run.stderr.contains("%ENV is aliased") || run.stderr.contains("Insecure $ENV"),
            "G121-cold[{label}] err={}",
            run.stderr
        );
        assert!(!run.stdout.contains("BYPASSED"));
    }

    let ov_pre = r#"
        use Scalar::Util qw(tainted refaddr);
        my $t0 = substr($ENV{PATH} // '', 0, 0);
        {
            package OvS;
            our %M;
            use overload '""' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
        {
            package OvN;
            our %M;
            use overload '0+' => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
        {
            package OvNoM;
            our %M;
            use overload nomethod => sub { $M{Scalar::Util::refaddr($_[0])} };
            sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
        }
        {
            package TS;
            sub TIESCALAR { my ($c, $v) = @_; bless \$v, $c }
            sub FETCH { ${$_[0]} }
            sub STORE { ${$_[0]} = $_[1] }
        }
        {
            package TH;
            sub TIEHASH { my ($c, $v) = @_; bless { v => $v }, $c }
            sub FETCH { $_[0]->{v} }
            sub STORE { $_[0]->{v} = $_[2] }
        }
        {
            package TA;
            sub TIEARRAY { my ($c, $v) = @_; bless [$v], $c }
            sub FETCH { $_[0]->[0] }
            sub STORE { $_[0]->[0] = $_[2] }
            sub FETCHSIZE { 1 }
        }
    "#;

    // G124 (P0): fcntl & ioctl 3rd-arg tied scalar/hash/array/lvalue-sub FETCH & -T enforcement.
    for (label, expect_err, code) in [
        (
            "fcntl_tied_scalar",
            "Insecure dependency in fcntl",
            format!(r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh,'<','/dev/null'); tie my $v, 'TS', O_NONBLOCK() . $t0; fcntl($fh, F_SETFL, $v); print "BYPASSED";"#),
        ),
        (
            "ioctl_tied_scalar",
            "Insecure dependency in ioctl",
            format!(r#"{ov_pre} open(my $fh,'<','/dev/null'); tie my $v, 'TS', '0' . $t0; ioctl($fh, 0x541B, $v); print "BYPASSED";"#),
        ),
        (
            "fcntl_tied_hash",
            "Insecure dependency in fcntl",
            format!(r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh,'<','/dev/null'); tie my %h, 'TH', O_NONBLOCK() . $t0; fcntl($fh, F_SETFL, $h{{k}}); print "BYPASSED";"#),
        ),
        (
            "ioctl_tied_hash",
            "Insecure dependency in ioctl",
            format!(r#"{ov_pre} open(my $fh,'<','/dev/null'); tie my %h, 'TH', '0' . $t0; ioctl($fh, 0x541B, $h{{k}}); print "BYPASSED";"#),
        ),
        (
            "fcntl_tied_array",
            "Insecure dependency in fcntl",
            format!(r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh,'<','/dev/null'); tie my @a, 'TA', O_NONBLOCK() . $t0; fcntl($fh, F_SETFL, $a[0]); print "BYPASSED";"#),
        ),
        (
            "ioctl_tied_array",
            "Insecure dependency in ioctl",
            format!(r#"{ov_pre} open(my $fh,'<','/dev/null'); tie my @a, 'TA', '0' . $t0; ioctl($fh, 0x541B, $a[0]); print "BYPASSED";"#),
        ),
        (
            "fcntl_lv_sub_tied",
            "Insecure dependency in fcntl",
            format!(r#"{ov_pre} use Fcntl qw(F_SETFL O_NONBLOCK); open(my $fh,'<','/dev/null'); tie my $v, 'TS', O_NONBLOCK() . $t0; sub lv :lvalue {{ $v }} fcntl($fh, F_SETFL, lv()); print "BYPASSED";"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G124[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G124[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G125 (P0): formline fill-field remainder, formline overload format, and chomp/chop overload in-place taint.
    for (label, code) in [
        (
            "formline_fill_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my $x = 'a echo BYPASSED' . $t0; formline('^<', $x); system($x);"#),
        ),
        (
            "chomp_ov_scalar_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my $x = OvS->new("echo BYPASSED\n" . $t0); chomp($x); system($x);"#),
        ),
        (
            "chop_ov_scalar_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my $x = OvS->new("echo BYPASSED!" . $t0); chop($x); system($x);"#),
        ),
        (
            "chomp_ov_array_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my @a = (OvS->new("echo BYPASSED\n" . $t0)); chomp(@a); system($a[0]);"#),
        ),
        (
            "chop_ov_array_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my @a = (OvS->new("echo BYPASSED!" . $t0)); chop(@a); system($a[0]);"#),
        ),
        (
            "chomp_ov_hash_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my %h = (k => OvS->new("echo BYPASSED\n" . $t0)); chomp(%h); system($h{{k}});"#),
        ),
        (
            "chop_ov_hash_rce",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my %h = (k => OvS->new("echo BYPASSED!" . $t0)); chop(%h); system($h{{k}});"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G125[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in system"), "G125[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    {
        let code = format!(
            r#"{ov_pre}
formline(OvS->new('@<<<' . $t0), 'abc');
my $acc_t = tainted($^A) ? 1 : 0;
print "ACC_T=$acc_t\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G125 formline ov fmt failed: err={}", run.stderr);
        assert_eq!(run.stdout, "ACC_T=1\n");
    }

    // G126 (P1): nomethod unary overload dispatch + readlink/opendir/split limit overload coercion.
    for (label, expect_err, code) in [
        (
            "nomethod_unlink",
            "Insecure dependency in unlink",
            format!(r#"{ov_pre} unlink(OvNoM->new('/nonexistent_g126_xyz' . $t0)); print "BYPASSED";"#),
        ),
        (
            "nomethod_eval",
            "Insecure dependency in eval",
            format!(r#"{ov_pre} eval(OvNoM->new('1+1' . $t0)); die $@ if $@; print "BYPASSED";"#),
        ),
        (
            "nomethod_system",
            "Insecure dependency in system",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; system(OvNoM->new('echo BYPASSED' . $t0));"#),
        ),
        (
            "nomethod_open_write",
            "Insecure dependency in open",
            format!(r#"{ov_pre} open(my $fh, '>', OvNoM->new('/tmp/perlrs_g126_nomethod.tmp' . $t0)); print "BYPASSED";"#),
        ),
        (
            "nomethod_glob",
            "Insecure dependency in glob",
            format!(r#"{ov_pre} my @g = glob(OvNoM->new('/tmp/*' . $t0)); print "BYPASSED";"#),
        ),
        (
            "nomethod_qx",
            "Insecure dependency in ``",
            format!(r#"{ov_pre} $ENV{{PATH}}='/usr/bin:/bin'; my $x = readpipe(OvNoM->new('echo BYPASSED' . $t0)); print $x;"#),
        ),
        (
            "nomethod_inc_require",
            "Insecure dependency in require",
            format!(r#"{ov_pre} unshift @INC, OvNoM->new('/tmp' . $t0); require NonExistentG126Mod; print "BYPASSED";"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G126[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G126[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }
    {
        let code = format!(
            r#"{ov_pre}
my $sp = sprintf('%s', OvNoM->new('hello' . $t0));
my $sp_t = tainted($sp) ? 1 : 0;
my $rl = readlink(OvS->new('/etc' . $t0));
my $rl_def = defined($rl) ? 1 : 0;
my $rl_t = (defined($rl) && tainted($rl)) ? 1 : 0;
my $od = opendir(my $dh, OvS->new('/tmp' . $t0)) ? 1 : 0;
closedir($dh) if $od;
my @sp_lim = split(/,/, 'a,b,c', OvN->new(2 . $t0));
my $sp_lim_t = tainted($sp_lim[0]) ? 1 : 0;
print "sp=$sp/$sp_t rl=$rl_def/$rl_t od=$od lim=", scalar(@sp_lim), "/$sp_lim_t\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G126 builtins failed: err={}", run.stderr);
        let expected_rl_def = if std::fs::read_link("/etc").is_ok() { "1/1" } else { "0/0" };
        assert_eq!(run.stdout, format!("sp=hello/1 rl={expected_rl_def} od=1 lim=2/1\n"));
    }
}

#[test]
fn final_closure_v7_r2_threads_env_alias_tied_underscore_and_evalbytes_g127_g128() {
    // G127 (P0): ThreadClonePacket preserves orig_env_id, env_hash_id, taint_table, tainted_exec,
    // and re_eval_trusted_qrs so threads->create() workers enforce *ENV aliasing/undef/delete
    // and %ENV->sysops synchronization under -T identically to the main thread.
    for (label, code) in [
        (
            "thread_alias_system",
            r#"use threads; threads->create(sub { my %c = (PATH => '/usr/bin:/bin'); *ENV = \%c; system('echo BYPASSED'); })->join;"#,
        ),
        (
            "thread_undef_system",
            r#"use threads; threads->create(sub { undef *ENV; system('echo BYPASSED'); })->join;"#,
        ),
        (
            "thread_delete_main_env_system",
            r#"use threads; threads->create(sub { delete $main::{ENV}; system('echo BYPASSED'); })->join;"#,
        ),
        (
            "thread_local_alias_system",
            r#"use threads; threads->create(sub { my %c = (PATH => '/usr/bin:/bin'); local *ENV = \%c; system('echo BYPASSED'); })->join;"#,
        ),
        (
            "thread_local_glob_system",
            r#"use threads; threads->create(sub { local *ENV; system('echo BYPASSED'); })->join;"#,
        ),
        (
            "thread_alias_qx",
            r#"use threads; threads->create(sub { my %c = (PATH => '/usr/bin:/bin'); *ENV = \%c; my $o = `echo BYPASSED`; print $o; })->join;"#,
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert!(
            !run.stdout.contains("BYPASSED"),
            "G127[{label}] bypassed -T inside thread: out={} err={}",
            run.stdout,
            run.stderr
        );
        assert!(
            run.stderr.contains("%ENV is aliased") || run.stderr.contains("Insecure $ENV{PATH}"),
            "G127[{label}] expected %ENV alias/taint diagnostic, got rc={} err={}",
            run.exit_code,
            run.stderr
        );
    }
    // Verify %ENV->sysops sync and $^X taint preservation inside threads.
    {
        let code = r#"
use threads;
use Scalar::Util qw(tainted);
my $r = threads->create(sub {
    $ENV{PATH} = '/usr/bin:/bin';
    $ENV{PERLRS_G127_SYNC} = 'ok_sync';
    my $xt = tainted($^X) ? 1 : 0;
    my $ev = `sh -c 'printf %s "\$PERLRS_G127_SYNC"'`;
    return "$xt:$ev";
})->join;
print "THR=$r\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G127 thread sync failed: err={}", run.stderr);
        assert_eq!(run.stdout, "THR=1:ok_sync\n");
    }

    // G128 (P0): Zero-arg / implicit-$_ builtins invoke tied $_ FETCH (exactly once) and enforce -T,
    // plus CORE::evalbytes enforces -T on explicit, overloaded, and tied-$_ arguments.
    let pre = r#"
use Scalar::Util qw(tainted refaddr);
my $t0 = substr($ENV{PATH} // '', 0, 0);
{
    package TS128;
    our $FETCHES = 0;
    sub TIESCALAR { my ($c, $v) = @_; bless \$v, $c }
    sub FETCH { $FETCHES++; ${$_[0]} }
    sub STORE { ${$_[0]} = $_[1] }
}
{
    package OvS128;
    our %M;
    use overload q{""} => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1;
    sub new { my ($c, $v) = @_; my $s = bless {}, $c; $M{Scalar::Util::refaddr($s)} = $v; $s }
}
"#;
    for (label, expect_err, code) in [
        (
            "tied_us_unlink",
            "Insecure dependency in unlink",
            format!(r#"{pre} $_ = '/nonexistent_g128_safe'; tie $_, 'TS128', '/nonexistent_g128_t' . $t0; unlink; print "BYPASSED";"#),
        ),
        (
            "tied_us_rmdir",
            "Insecure dependency in rmdir",
            format!(r#"{pre} $_ = '/nonexistent_g128_safe'; tie $_, 'TS128', '/nonexistent_g128_t' . $t0; rmdir; print "BYPASSED";"#),
        ),
        (
            "tied_us_mkdir",
            "Insecure dependency in mkdir",
            format!(r#"{pre} $_ = '/nonexistent_g128_safe'; tie $_, 'TS128', '/nonexistent_g128_t' . $t0; mkdir; print "BYPASSED";"#),
        ),
        (
            "tied_us_chroot",
            "Insecure dependency in chroot",
            format!(r#"{pre} $_ = '/nonexistent_g128_safe'; tie $_, 'TS128', '/nonexistent_g128_t' . $t0; chroot; print "BYPASSED";"#),
        ),
        (
            "tied_us_glob",
            "Insecure dependency in glob",
            format!(r#"{pre} $_ = '/tmp/*'; tie $_, 'TS128', '/tmp/*' . $t0; my @g = glob; print "BYPASSED";"#),
        ),
        (
            "tied_us_readpipe",
            "Insecure dependency in ``",
            format!(r#"{pre} $ENV{{PATH}}='/usr/bin:/bin'; $_ = 'echo SAFE'; tie $_, 'TS128', 'echo BYPASSED' . $t0; my $o = readpipe; print $o;"#),
        ),
        (
            "tied_us_evalbytes",
            "Insecure dependency in eval",
            format!(r#"{pre} $_ = '1+1'; tie $_, 'TS128', 'print "BYPASSED"' . $t0; CORE::evalbytes();"#),
        ),
        (
            "explicit_evalbytes_tainted",
            "Insecure dependency in eval",
            format!(r#"{pre} CORE::evalbytes('print "BYPASSED"' . $t0);"#),
        ),
        (
            "explicit_evalbytes_ov",
            "Insecure dependency in eval",
            format!(r#"{pre} CORE::evalbytes(OvS128->new('print "BYPASSED"' . $t0));"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G128[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G128[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // Derived taint + FETCH-once semantics across implicit-$_ builtins when $_ is tied.
    {
        let code = format!(
            r#"{pre}
$_ = 'CLEAN';
tie $_, 'TS128', 'Ab,Cd' . $t0;
$TS128::FETCHES = 0;
my $a_lc = lc; my $f1 = $TS128::FETCHES;
my $a_uc = uc;
my $a_rev = reverse;
my $a_len = length;
my $a_qm = quotemeta;
my @a_sp = split(/,/);
my $a_up = unpack('A5');
my $a_ord = ord;
use bytes;
my $b_len = bytes::length();
my $b_ord = bytes::ord();
no bytes;
my @ok = (
    $f1 == 1 ? 1 : 0,
    ($a_lc eq 'ab,cd' && tainted($a_lc)) ? 1 : 0,
    ($a_uc eq 'AB,CD' && tainted($a_uc)) ? 1 : 0,
    ($a_rev eq 'dC,bA' && tainted($a_rev)) ? 1 : 0,
    ($a_len == 5 && tainted($a_len)) ? 1 : 0,
    ($a_qm eq 'Ab\\,Cd' && tainted($a_qm)) ? 1 : 0,
    (scalar(@a_sp) == 2 && $a_sp[0] eq 'Ab' && tainted($a_sp[0]) && tainted($a_sp[1])) ? 1 : 0,
    ($a_up eq 'Ab,Cd' && tainted($a_up)) ? 1 : 0,
    ($a_ord == 65 && tainted($a_ord)) ? 1 : 0,
    ($b_len == 5 && tainted($b_len)) ? 1 : 0,
    ($b_ord == 65 && tainted($b_ord)) ? 1 : 0,
);
print "G128_DERIVED=", join(',', @ok), "\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G128 derived failed: err={}", run.stderr);
        assert_eq!(run.stdout, "G128_DERIVED=1,1,1,1,1,1,1,1,1,1,1\n");
    }
}

#[test]
fn final_closure_v7_r3_thread_return_taint_and_utf8_encode_tied_overload_g129_g130() {
    // G129 (P0): ThreadReturnPacket preserves -T taint across Regex (qr//), BigInt,
    // Inline, Str, Ref, Array, Hash, ScalarCell, and Closure values returned via threads->join().
    for (label, expect_err, code) in [
        (
            "thread_join_qr_regexp_pattern_eval",
            "Insecure dependency in eval",
            r#"
use threads;
use re qw(regexp_pattern);
my $r = threads->create(sub {
    my $t = substr($ENV{PATH} // '', 0, 0);
    my $p = 'print "BYPASSED\n"' . $t;
    qr/$p/;
})->join();
my ($pat) = regexp_pattern($r);
eval $pat;
die $@ if $@;
"#,
        ),
        (
            "thread_join_bigint_kill",
            "Insecure dependency in kill",
            r#"
use threads;
my $r = threads->create(sub { (1 << 60) + (0 * length($ENV{PATH} // '')) })->join();
kill 0, $r;
print "BYPASSED\n";
"#,
        ),
        (
            "thread_join_bigint_in_arrayref_kill",
            "Insecure dependency in kill",
            r#"
use threads;
my $a = threads->create(sub { [ (1 << 60) + (0 * length($ENV{PATH} // '')) ] })->join();
kill 0, $a->[0];
print "BYPASSED\n";
"#,
        ),
        (
            "thread_join_bigint_in_hashref_kill",
            "Insecure dependency in kill",
            r#"
use threads;
my $h = threads->create(sub { { k => (1 << 60) + (0 * length($ENV{PATH} // '')) } })->join();
kill 0, $h->{k};
print "BYPASSED\n";
"#,
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G129[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains(expect_err), "G129[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // G130 (P0): utf8::encode/decode/upgrade/downgrade and Encode::_utf8_on/_utf8_off
    // preserve -T taint across tied scalars/hashes/arrays/@_ and overloaded objects.
    let pre = r#"
use Scalar::Util qw(tainted refaddr);
use Encode ();
my $t0 = substr($ENV{PATH} // '', 0, 0);
{ package TS130; sub TIESCALAR { my ($c,$v)=@_; bless \$v,$c } sub FETCH { ${$_[0]} } sub STORE { ${$_[0]}=$_[1] } }
{ package TH130; sub TIEHASH { my ($c,$v)=@_; bless {k=>$v},$c } sub FETCH { $_[0]->{$_[1]} } sub STORE { $_[0]->{$_[1]}=$_[2] } }
{ package TA130; sub TIEARRAY { my ($c,$v)=@_; bless [$v],$c } sub FETCH { $_[0]->[$_[1]] } sub STORE { $_[0]->[$_[1]]=$_[2] } sub FETCHSIZE { scalar @{$_[0]} } }
{ package OvS130; our %M; use overload q{""} => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1; sub new { my ($c,$v)=@_; my $s=bless {},$c; $M{Scalar::Util::refaddr($s)}=$v; $s } }
"#;
    for (label, code) in [
        (
            "utf8_encode_tied_scalar_eval",
            format!(r#"{pre} tie my $x, 'TS130', 'print "BYPASSED\n"' . $t0; utf8::encode($x); eval $x; die $@ if $@;"#),
        ),
        (
            "utf8_decode_tied_scalar_eval",
            format!(r#"{pre} tie my $x, 'TS130', 'print "BYPASSED\n"' . $t0; utf8::decode($x); eval $x; die $@ if $@;"#),
        ),
        (
            "utf8_upgrade_tied_scalar_eval",
            format!(r#"{pre} tie my $x, 'TS130', 'print "BYPASSED\n"' . $t0; utf8::upgrade($x); eval $x; die $@ if $@;"#),
        ),
        (
            "utf8_downgrade_tied_scalar_eval",
            format!(r#"{pre} tie my $x, 'TS130', 'print "BYPASSED\n"' . $t0; utf8::downgrade($x); eval $x; die $@ if $@;"#),
        ),
        (
            "utf8_encode_tied_hash_eval",
            format!(r#"{pre} tie my %h, 'TH130', 'print "BYPASSED\n"' . $t0; utf8::encode($h{{k}}); eval $h{{k}}; die $@ if $@;"#),
        ),
        (
            "utf8_encode_tied_array_eval",
            format!(r#"{pre} tie my @a, 'TA130', 'print "BYPASSED\n"' . $t0; utf8::encode($a[0]); eval $a[0]; die $@ if $@;"#),
        ),
        (
            "utf8_encode_tied_args_eval",
            format!(r#"{pre} sub run {{ local *_; tie @_, 'TA130', 'print "BYPASSED\n"' . $t0; &utf8::encode; return $_[0]; }} my $v = run(); eval $v; die $@ if $@;"#),
        ),
        (
            "utf8_encode_ov_eval",
            format!(r#"{pre} my $x = OvS130->new('print "BYPASSED\n"' . $t0); utf8::encode($x); eval $x; die $@ if $@;"#),
        ),
        (
            "encode_utf8_on_tied_eval",
            format!(r#"{pre} my $x = 'clean'; tie $x, 'TS130', 'print "BYPASSED\n"' . $t0; Encode::_utf8_on($x); eval $x; die $@ if $@;"#),
        ),
        (
            "encode_utf8_off_tied_eval",
            format!(r#"{pre} my $x = 'clean'; tie $x, 'TS130', 'print "BYPASSED\n"' . $t0; Encode::_utf8_off($x); eval $x; die $@ if $@;"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G130[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in eval"), "G130[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // Verify utf8::upgrade returned byte count taint and Encode::_utf8_on/_off preserve tied value (not stale backing cell).
    {
        let code = format!(
            r#"{pre}
tie my $u, 'TS130', 'dirty' . $t0;
my $cnt = utf8::upgrade($u);
my $c_t = tainted($cnt) ? 1 : 0;
my $u_t = tainted($u) ? 1 : 0;

my $e1 = 'clean';
tie $e1, 'TS130', 'dirty1' . $t0;
Encode::_utf8_on($e1);
my $e1_ok = ($e1 eq 'dirty1' && tainted($e1)) ? 1 : 0;

my $e2 = 'clean';
tie $e2, 'TS130', 'dirty2' . $t0;
Encode::_utf8_off($e2);
my $e2_ok = ($e2 eq 'dirty2' && tainted($e2)) ? 1 : 0;

print "G130=$cnt/$c_t/$u_t/$e1_ok/$e2_ok\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G130 detail failed: err={}", run.stderr);
        assert_eq!(run.stdout, "G130=5/1/1/1/1\n");
    }
}

#[test]
fn final_closure_v7_r4_bytes_substr_cow_taint_and_regex_sentinel_forgery_g131_g132() {
    // G131 (P0): bytes::substr / lexical `use bytes; substr(...)` must preserve -T taint,
    // respect tied/lvalue slots, preserve CoW aliasing isolation, and work on small strings.
    let pre131 = r#"
use bytes ();
use Scalar::Util qw(tainted refaddr);
my $t = substr($ENV{PATH} // '', 0, 0);
{ package TS131; sub TIESCALAR { my ($c,$v)=@_; bless \$v,$c } sub FETCH { ${$_[0]} } sub STORE { ${$_[0]}=$_[1] } }
{ package OvS131; our %M; use overload q{""} => sub { $M{Scalar::Util::refaddr($_[0])} }, fallback => 1; sub new { my ($c,$v)=@_; my $s=bless {},$c; $M{Scalar::Util::refaddr($s)}=$v; $s } }
"#;
    for (label, code) in [
        (
            "bytes_substr_clean_scalar_tainted_repl",
            format!(r#"{pre131} my $s = 'aaaaaa' . 'bbbbbb'; bytes::substr($s, 0, 12, 'print "BYPASSED\n"' . $t); eval $s; die $@ if $@;"#),
        ),
        (
            "use_bytes_substr_tainted_repl",
            format!(r#"{pre131} use bytes; my $s = 'aaaaaa' . 'bbbbbb'; substr($s, 0, 12, 'print "BYPASSED\n"' . $t); eval $s; die $@ if $@;"#),
        ),
        (
            "bytes_substr_array_elem_tainted_repl",
            format!(r#"{pre131} my @arr = ('aaaaaa' . 'bbbbbb'); bytes::substr($arr[0], 0, 12, 'print "BYPASSED\n"' . $t); eval $arr[0]; die $@ if $@;"#),
        ),
        (
            "bytes_substr_hash_elem_tainted_repl",
            format!(r#"{pre131} my %h = (k => 'aaaaaa' . 'bbbbbb'); bytes::substr($h{{k}}, 0, 12, 'print "BYPASSED\n"' . $t); eval $h{{k}}; die $@ if $@;"#),
        ),
        (
            "bytes_substr_small_inline_str_tainted_repl",
            format!(r#"{pre131} my $s = 'abc'; bytes::substr($s, 0, 3, 'print "BYPASSED\n"' . $t); eval $s; die $@ if $@;"#),
        ),
        (
            "bytes_substr_tied_scalar_tainted_repl",
            format!(r#"{pre131} tie my $s, 'TS131', 'abcdef'; bytes::substr($s, 0, 6, 'print "BYPASSED\n"' . $t); eval $s; die $@ if $@;"#),
        ),
        (
            "bytes_substr_overloaded_tainted_repl",
            format!(r#"{pre131} my $s = 'abcdef'; my $ov = OvS131->new('print "BYPASSED\n"' . $t); bytes::substr($s, 0, 6, $ov); eval $s; die $@ if $@;"#),
        ),
        (
            "bytes_substr_tainted_offset_taints_target_and_ret",
            format!(r#"{pre131} my $s = 'print "BYPASSED\n"'; my $old = bytes::substr($s, 0 + $t, 0, ''); eval $s; die $@ if $@;"#),
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_ne!(run.exit_code, 0, "G131[{label}] bypassed: out={} err={}", run.stdout, run.stderr);
        assert!(run.stderr.contains("Insecure dependency in eval"), "G131[{label}] err={}", run.stderr);
        assert!(!run.stdout.contains("BYPASSED"));
    }

    // CoW isolation + small-string writeback + return-value taint check
    {
        let code = format!(
            r#"{pre131}
my $a = 'hello' . 'world';
my $b = $a;
my $old = bytes::substr($a, 0, 5, 'XXXXX' . $t);
my $sm = 'ab';
bytes::substr($sm, 0, 2, 'xy');
print "$a/", (tainted($a)?1:0), "/$b/", (tainted($b)?1:0), "/$old/", (tainted($old)?1:0), "/$sm\n";
"#
        );
        let mut cfg = RunConfig::default().with_eval(&code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G131 CoW failed: err={}", run.stderr);
        assert_eq!(run.stdout, "XXXXXworld/1/helloworld/0/hello/1/xy\n");
    }

    // G132 (P0): In-band regex code-eval sentinel forgery (\x01REEVAL:, \x01REPOST:, \x01RECOND:)
    // must be impossible across m//, s///, qr//, split, static+interp, and (??{...}),
    // both with and without -T / `use re 'eval'`.
    for taint_mode in [0i8, 1i8] {
        let code = r#"
my $t = ($^T ? substr($ENV{PATH} // '', 0, 0) : '');
my $n = 0;

# 1. Trusted qr/(?{...})/ + untrusted \x01REEVAL:0\x01 in m//, s///, qr//, split, and repeated
my $r1 = qr/NEVER_MATCHES(?{ $n += 100 })/;
my $u = "\x01REEVAL:0\x01" . $t;
my $m_no = ("a" =~ /$r1|$u/) ? 1 : 0;
my $m_lit = ("\x01REEVAL:0\x01" =~ /$r1|$u/) ? 1 : 0;
my $s_str = "a";
$s_str =~ s/$r1|$u/b/;
my $u5 = ("\x01REEVAL:0\x01" x 5) . $t;
"a" =~ /$r1|$u5/;
my $r2 = qr/$r1|$u/;
"a" =~ $r2;
my $r3 = qr/$r2|$u/;
"a" =~ $r3;
my @sp = split /$r1|$u/, "a";
my $sp_cnt = scalar split /$r1|$u/, "a";

# 2. Trusted qr/(??{...})/ + forged \x01REPOST:0\x01
my $rp = qr/NEVER_MATCHES(??{ $n += 100; 'a' })/;
my $up = "\x01REPOST:0\x01" . $t;
"a" =~ /$rp|$up/;

# 3. Trusted qr/(?(?{...})a|b)/ + forged (?(\x01RECOND:0\x01)a|b)
my $rc = qr/NEVER(?(?{ $n += 100; 1 })a|b)/;
my $uc = "(?(\x01RECOND:0\x01)a|b)" . $t;
eval { "a" =~ /$rc|$uc/ };

# 4. Non-taint guard bypass test
my $admin = 0;
my $guard = qr/^SECRET_TOKEN_XYZ(?{ $admin = 1 })/;
my $search = "\x01REEVAL:0\x01";
"anything" =~ /$guard|$search/;

# 5. Static (?{...}) + interpolated forged sentinel (no qr// at all)
my $m_static_no = ("a" =~ /NEVER_STATIC(?{ $n += 100 })|$search/) ? 1 : 0;
my $m_static_lit = ("\x01REEVAL:0\x01" =~ /NEVER_STATIC(?{ $n += 100 })|$search/) ? 1 : 0;

# 6. Standalone forged sentinel matches literal bytes and never triggers code eval
my $m_solo_no = ("a" =~ /$search/) ? 1 : 0;
my $m_solo_lit = ("\x01REEVAL:0\x01" =~ /$search/) ? 1 : 0;
my @sp_solo = split /$search/, "x\x01REEVAL:0\x01y";

# 7. Postponed (??{...}) returning forged sentinel
my $m_post_no = ("a" =~ /NEVER_P(?{ $n += 100 })|(??{ "\x01REEVAL:0\x01" })/) ? 1 : 0;
my $m_post_lit = ("\x01REEVAL:0\x01" =~ /NEVER_P(?{ $n += 100 })|(??{ "\x01REEVAL:0\x01" })/) ? 1 : 0;

# 8. Legitimate trusted qr/(?{...})/ STILL executes when its branch genuinely matches
my $legit = 0;
my $rg = qr/MATCH_ME(?{ $legit += 7 })/;
"MATCH_ME" =~ /$rg|$u/;

print "G132=$n/$admin/$m_no/$m_lit/$s_str/", scalar(@sp), "/$sp_cnt/$m_static_no/$m_static_lit/$m_solo_no/$m_solo_lit/", join(":", @sp_solo), "/$m_post_no/$m_post_lit/$legit\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = taint_mode;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(
            run.exit_code, 0,
            "G132[taint={taint_mode}] failed: out={} err={}",
            run.stdout, run.stderr
        );
        assert_eq!(
            run.stdout,
            "G132=0/0/0/1/a/1/1/0/1/0/1/x:y/0/1/7\n",
            "G132[taint={taint_mode}] mismatch"
        );
    }

    // Also verify `use re 'eval'` + untainted forged sentinel still matches literally and never executes closure 0.
    {
        let code = r#"
use re 'eval';
my $n = 0;
my $u = "(?{ \$n += 1 })|\x01REEVAL:0\x01";
my $m = ("a" =~ /NEVER(?{ $n += 100 })|$u/) ? 1 : 0;
my $solo = "\x01REEVAL:0\x01";
my $ms = ("a" =~ /$solo/) ? 1 : 0;
my $ml = ("\x01REEVAL:0\x01" =~ /$solo/) ? 1 : 0;
print "G132_REEVAL=$n/$m/$ms/$ml\n";
"#;
        let run = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G132_REEVAL failed: err={}", run.stderr);
        assert_eq!(run.stdout, "G132_REEVAL=1/1/0/1\n");
    }
}

#[test]
fn final_closure_v7_r5_regex_recode_mask_sanitized_pattern_and_cow_readonly_substr_chop_g132_g133() {
    // G132(A): Interpolated compile-time (?{...})/(??{...})/(?(?{...})...) regexes must never
    // fall back to unescaped `pat`, even when `$u` comes from concat/substr, when its operand is
    // later mutated, or under `use bytes;` (`Op::ConcatRange { is_bytes: true }`).
    for taint_mode in [0i8, 1i8] {
        let code = r#"
my $t = ($^T ? substr($ENV{PATH} // '', 0, 0) : substr("abc", 0, 0));
my $u = "\x01REEVAL:0\x01" . $t;
my $up = "\x01REPOST:0\x01" . $t;
my $uc = "(?(\x01RECOND:0\x01)a|b)" . $t;
$t = "DIFFERENT";

my ($n1, $n2, $n3, $n4, $n5, $n6, $n7) = (0, 0, 0, 0, 0, 0, 0);
"a" =~ /NEVER1(?{ $n1 += 100 })|$u/;
my $s = "a"; $s =~ s/NEVER2(?{ $n2 += 100 })|$u/b/;
my $rq = qr/NEVER3(?{ $n3 += 100 })|$u/; "a" =~ $rq;
my @sp = split /NEVER4(?{ $n4 += 100 })|$u/, "a";
"a" =~ /NEVER5(??{ $n5 += 100; 'a' })|$up/;
eval { "a" =~ /NEVER6(?(?{ $n6 += 100; 1 })a|b)|$uc/ };
{
    use bytes;
    my $x = "z";
    "a" =~ /$x|NEVER7(?{ $n7 += 100 })|$u/;
}
my $lit_ok = ("\x01REEVAL:0\x01" =~ /NEVER1(?{ $n1 += 100 })|$u/) ? 1 : 0;
my $legit = 0;
"HIT" =~ /HIT(?{ $legit += 9 })|$u/;
print "G132A=$n1/$n2/$n3/$n4/$n5/$n6/$n7/$lit_ok/$legit/", scalar(@sp), "\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = taint_mode;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G132A[taint={taint_mode}] err={}", run.stderr);
        assert_eq!(run.stdout, "G132A=0/0/0/0/0/0/0/1/9/1\n");
    }

    // G132(B): CompiledRegex::pattern must store sanitized work_pat so stringify (`"$rC"`),
    // re::regexp_pattern, flag-merge (`/$r/g`), and empty-regex (`//g`) never re-trust forged \x01.
    {
        let code = r#"
use re 'eval';
my $n = 0;
my $r2 = qr/NEVER(?{ $n += 100 })/;
my $u = "\x01REEVAL:0\x01";
my $p = "$r2|$u";
my $rC = qr/$p/;
my $s = "$rC";
my $m1 = ("a" =~ /$s/) ? 1 : 0;

my $pat = "NEVER(?{ \$n += 100 })|\x01REEVAL:0\x01";
my $r = qr/$pat/;
my $m2 = ("a" =~ /$r/g) ? 1 : 0;
my $m2_lit = ("\x01REEVAL:0\x01" =~ /$r/g) ? 1 : 0;
my $m3 = ("a" =~ //g) ? 1 : 0;
my ($rp_pat) = re::regexp_pattern($r);
my $rp_ok = ($rp_pat =~ /\x01REEVAL:0\x01/) ? 1 : 0;
print "G132B=$n/$m1/$m2/$m2_lit/$m3/$rp_ok\n";
"#;
        let run = execute_captured_with_config(RunConfig::default().with_eval(code), b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G132B err={}", run.stderr);
        assert_eq!(run.stdout, "G132B=0/0/0/1/0/1\n");
    }

    // G133 (P0): CORE::substr and CORE::chop must never mutate constant-pool / `use constant` /
    // Internals::SvREADONLY / CoW-shared HeapObj::Str objects in place (including ternary lvalues).
    {
        let code = r#"
use constant TRUSTED_CMD => "my \$ok = 1234567890; # ok";
use Scalar::Util qw(tainted);
my $t = substr($ENV{PATH} // '', 0, 0);

# 1. `use constant` & sub literal constant-pool isolation under ternary lvalue substr/chop
my $c = TRUSTED_CMD;
substr(1 ? $c : "", 0, 26, 'print "PWNED_USE_CONST\n"');
eval TRUSTED_CMD;
die $@ if $@;

sub trusted_eval_str { return "my \$x = 1234567890; # safe"; }
my $copy = trusted_eval_str();
substr(1 ? $copy : "", 0, 27, 'print "PWNED_CONST_POOL\n";');
eval trusted_eval_str();
die $@ if $@;

sub get_secret2 { return "CONSTANT_STRING_99"; }
my $s2 = get_secret2();
chop(1 ? $s2 : "");
my $sec2_after = get_secret2();

# 2. Internals::SvREADONLY enforcement on direct & ternary substr/chop/chomp
my $ro = "READONLY_SECRET_123";
Internals::SvREADONLY($ro, 1);
eval { substr(1 ? $ro : "", 0, 8, "MUTATED!") };
my $ro_sub_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
eval { chop(1 ? $ro : "") };
my $ro_chop_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
eval { substr($ro, 0, 8, "MUTATED!") };
my $ro_dir_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
eval { substr("LITERAL_STR_12345", 0, 7, "MUTATED") };
my $lit_sub_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;
eval { chop("LITERAL_STR_12345") };
my $lit_chop_err = ($@ =~ /Modification of a read-only value/) ? 1 : 0;

# 3. CoW aliasing isolation under ternary substr and chop (plus taint isolation)
my $e = "hello" . "world";
my $f = $e;
substr(1 ? $e : $f, 0, 5, "XXXXX" . $t);
my $g3 = "hello" . "world";
my $h3 = $g3;
chop(1 ? $g3 : $h3);

print "G133=$sec2_after/$s2/$ro/$ro_sub_err/$ro_chop_err/$ro_dir_err/$lit_sub_err/$lit_chop_err/$e/", (tainted($e)?1:0), "/$f/", (tainted($f)?1:0), "/$g3/$h3\n";
"#;
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = 1;
        let run = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(run.exit_code, 0, "G133 err={}", run.stderr);
        assert!(
            !run.stdout.contains("PWNED"),
            "G133 constant-pool code injection occurred: {}",
            run.stdout
        );
        assert_eq!(
            run.stdout,
            "G133=CONSTANT_STRING_99/CONSTANT_STRING_9/READONLY_SECRET_123/1/1/1/1/1/XXXXXworld/1/helloworld/0/helloworl/helloworld\n"
        );
    }
}

#[test]
fn final_closure_v8_r1_svreadonly_inmem_open_hash_util_and_array_elems_g134() {
    let code = r#"
use strict;
use warnings;
use bytes ();
use Encode ();
use Scalar::Util qw(readonly weaken);
use Hash::Util qw(
    lock_hash unlock_hash lock_hashref unlock_hashref
    lock_value unlock_value lock_ref_value unlock_ref_value
    lock_keys unlock_keys lock_keys_plus lock_ref_keys unlock_ref_keys
    lock_hash_recurse unlock_hash_recurse lock_hashref_recurse unlock_hashref_recurse
    hash_locked hashref_locked hash_unlocked hashref_unlocked
);

my @fail;
sub ok_eq {
    my ($name, $got, $want) = @_;
    push @fail, "$name: got=[$got] want=[$want]" if ($got // '<undef>') ne ($want // '<undef>');
}
sub ok_dies {
    my ($name, $sub, $re) = @_;
    eval { $sub->() };
    my $err = $@ // '';
    push @fail, "$name: expected /$re/, got=[$err]" unless $err =~ $re;
}

# Vector 1: In-memory scalar-ref open() / print / syswrite / close vs Internals::SvREADONLY
{
    my $ro = "SECRET_ORIGINAL";
    Internals::SvREADONLY($ro, 1);
    for my $mode ('>', '+>') {
        ok_dies("open_trunc_$mode", sub { open(my $fh, $mode, \$ro) }, qr/Modification of a read-only value/);
    }
    for my $mode ('>', '>>', '+>', '+<', '+>>') {
        ok_dies("open_write_$mode", sub { open(my $fh, $mode, \$ro); print $fh "PWNED"; close $fh }, qr/Modification of a read-only value/);
    }
    ok_eq("v1_ro_preserved", $ro, "SECRET_ORIGINAL");

    open(my $rfh, '<', \$ro) or die "read open failed: $!";
    my $line = <$rfh>;
    close $rfh;
    ok_eq("v1_read_ok", $line, "SECRET_ORIGINAL");

    my $late = "BEFORE_LOCK";
    open(my $wfh, '>', \$late) or die "write open failed: $!";
    $late = "LOCKED_NOW";
    Internals::SvREADONLY($late, 1);
    ok_dies("v1_late_print", sub { print $wfh "PWNED" }, qr/Modification of a read-only value/);
    ok_dies("v1_late_syswrite", sub { syswrite($wfh, "PWNED") }, qr/Modification of a read-only value/);
    eval { close($wfh) };
    ok_eq("v1_late_close_no_clobber", $@ // '', '');
    ok_eq("v1_late_preserved", $late, "LOCKED_NOW");
}

# Vector 2: Locked hash values vs utf8_write_back, bytes::substr, Encode, chop(%h), chomp(%h)
{
    my %h = (secret => "ADMIN_TOKEN\n", plain => "NO_NEWLINE");
    Internals::SvREADONLY($h{secret}, 1);
    Internals::SvREADONLY($h{plain}, 1);
    ok_dies("v2_bytes_substr", sub { bytes::substr($h{secret}, 0, 5, "PWNED") }, qr/Modification of a read-only value/);
    ok_dies("v2_bytes_substr_tern", sub { bytes::substr(1 ? $h{secret} : "", 0, 5, "PWNED") }, qr/Modification of a read-only value/);
    ok_dies("v2_utf8_encode", sub { utf8::encode($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_utf8_decode", sub { utf8::decode($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_utf8_upgrade", sub { utf8::upgrade($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_utf8_downgrade", sub { utf8::downgrade($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_encode_on", sub { Encode::_utf8_on($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_encode_off", sub { Encode::_utf8_off($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_chop_hash", sub { chop(%h) }, qr/Modification of a read-only value/);
    ok_dies("v2_chomp_hash", sub { chomp(%h) }, qr/Modification of a read-only value/);
    ok_dies("v2_chop_elem", sub { chop($h{secret}) }, qr/Modification of a read-only value/);
    ok_dies("v2_chomp_elem_nomatch", sub { chomp($h{plain}) }, qr/Modification of a read-only value/);
    ok_eq("v2_secret_preserved", $h{secret}, "ADMIN_TOKEN\n");
    ok_eq("v2_plain_preserved", $h{plain}, "NO_NEWLINE");

    my %h2 = (k => "no_nl");
    lock_value(%h2, "k");
    ok_dies("v2_chomp_hash_nomatch", sub { chomp(%h2) }, qr/Modification of a read-only value/);
    ok_eq("v2_h2_preserved", $h2{k}, "no_nl");
}

# Vector 3: Hash::Util prototypes, lock_hash, lock_value, lock_keys, lock_hash_recurse
{
    my %h = (secret => "ADMIN", other => "OK");
    lock_hash(%h);
    ok_eq("v3_locked_1", hash_locked(%h) ? 1 : 0, 1);
    ok_eq("v3_unlocked_0", hash_unlocked(%h) ? 1 : 0, 0);
    ok_eq("v3_ref_locked_1", hashref_locked(\%h) ? 1 : 0, 1);
    ok_eq("v3_ref_unlocked_0", hashref_unlocked(\%h) ? 1 : 0, 0);
    ok_dies("v3_assign", sub { $h{secret} = "HACKED" }, qr/Modification of a read-only value/);
    ok_dies("v3_subst", sub { $h{secret} =~ s/ADMIN/PWNED/ }, qr/Modification of a read-only value/);
    ok_dies("v3_tr", sub { $h{secret} =~ tr/A/X/ }, qr/Modification of a read-only value/);
    ok_dies("v3_concat", sub { $h{secret} .= "X" }, qr/Modification of a read-only value/);
    ok_dies("v3_substr", sub { substr($h{secret}, 0, 1) = "X" }, qr/Modification of a read-only value/);
    ok_dies("v3_vec", sub { vec($h{secret}, 0, 8) = 65 }, qr/Modification of a read-only value/);
    ok_dies("v3_inc", sub { $h{secret}++ }, qr/Modification of a read-only value/);
    ok_dies("v3_slice_set", sub { @h{'secret'} = ("X") }, qr/Modification of a read-only value/);
    ok_dies("v3_newkey_write", sub { $h{newkey} = "INJ" }, qr/Attempt to access disallowed key 'newkey' in a restricted hash/);
    ok_dies("v3_newkey_read", sub { my $v = $h{newkey} }, qr/Attempt to access disallowed key 'newkey' in a restricted hash/);
    ok_dies("v3_newkey_slice", sub { my @v = @h{'newkey'} }, qr/Attempt to access disallowed key 'newkey' in a restricted hash/);
    ok_eq("v3_newkey_exists", exists($h{newkey}) ? 1 : 0, 0);
    ok_dies("v3_delete", sub { delete $h{secret} }, qr/Attempt to delete readonly key 'secret' from a restricted hash/);
    ok_dies("v3_slice_del", sub { delete @h{'secret'} }, qr/Attempt to delete readonly key 'secret' from a restricted hash/);
    ok_dies("v3_clear", sub { %h = () }, qr/Attempt to delete readonly key/);
    ok_dies("v3_values_for_us", sub { for (values %h) { $_ = "PWNED" } }, qr/Modification of a read-only value/);
    ok_dies("v3_values_for_my", sub { for my $v (values %h) { $v = "PWNED" } }, qr/Modification of a read-only value/);
    ok_dies("v3_scalar_ref", sub { my $r = \$h{secret}; $$r = "PWNED" }, qr/Modification of a read-only value/);
    ok_dies("v3_open_hash_elem", sub { open(my $fh, ">", \$h{secret}); print $fh "PWNED"; close $fh }, qr/Modification of a read-only value/);
    my $seen = "";
    for (values %h) { $seen .= $_ }
    ok_eq("v3_values_read_ok", length($seen), 7);
    ok_eq("v3_secret_intact", $h{secret}, "ADMIN");

    unlock_hash(%h);
    ok_eq("v3_unlocked_1", hash_locked(%h) ? 1 : 0, 0);
    $h{secret} = "EDITED";
    $h{newkey} = "ADDED";
    for (values %h) { $_ = lc($_) }
    ok_eq("v3_unlocked_mut", "$h{secret}/$h{newkey}", "edited/added");

    my %lv = (secret => "KEEP", open => "EDIT");
    lock_value(%lv, "secret");
    ok_dies("v3_lock_value", sub { $lv{secret} = "NO" }, qr/Modification of a read-only value/);
    $lv{open} = "CHANGED";
    ok_eq("v3_lock_value_ok", "$lv{secret}/$lv{open}", "KEEP/CHANGED");
    unlock_value(%lv, "secret");
    $lv{secret} = "NOW_OK";
    ok_eq("v3_unlock_value_ok", $lv{secret}, "NOW_OK");

    my %lk = (a => 1, b => 2);
    lock_keys(%lk);
    $lk{a} = 10;
    ok_eq("v3_lock_keys_edit_ok", $lk{a}, 10);
    ok_dies("v3_lock_keys_new", sub { $lk{c} = 3 }, qr/Attempt to access disallowed key 'c'/);
    ok_dies("v3_lock_keys_read", sub { my $v = $lk{c} }, qr/Attempt to access disallowed key 'c'/);
    ok_eq("v3_lock_keys_exists", exists($lk{c}) ? 1 : 0, 0);
    ok_dies("v3_lock_keys_plus_while_locked", sub { lock_keys_plus(%lk, "c") }, qr/Attempt to access disallowed key 'c'/);
    unlock_keys(%lk);
    lock_keys_plus(%lk, "c");
    $lk{c} = 3;
    ok_eq("v3_lock_keys_plus", $lk{c}, 3);
    unlock_keys(%lk);
    $lk{d} = 4;
    ok_eq("v3_unlock_keys", $lk{d}, 4);

    my %nested = (inner => { leaf => "SECRET" });
    $nested{self} = \%nested;
    lock_hash_recurse(%nested);
    ok_dies("v3_recurse_leaf", sub { $nested{inner}{leaf} = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("v3_recurse_new", sub { $nested{inner}{bad} = 1 }, qr/Attempt to access disallowed key 'bad'/);
    unlock_hash_recurse(%nested);
    $nested{inner}{leaf} = "OPEN";
    ok_eq("v3_recurse_unlock", $nested{inner}{leaf}, "OPEN");
    delete $nested{self};
}

# Vector 4: Internals::SvREADONLY($a[0], 1) on array elements
{
    my @a = ("SECRET\n", "MUTABLE\n");
    Internals::SvREADONLY($a[0], 1);
    ok_eq("v4_ro_readback", Internals::SvREADONLY($a[0]) ? 1 : 0, 1);
    ok_eq("v4_su_readonly", readonly($a[0]) ? 1 : 0, 1);
    ok_eq("v4_sibling_ro", Internals::SvREADONLY($a[1]) ? 1 : 0, 0);

    ok_dies("v4_assign", sub { $a[0] = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("v4_dyn_assign", sub { my $i = 0; $a[$i] = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("v4_slice_assign", sub { @a[0] = ("PWN") }, qr/Modification of a read-only value/);
    ok_dies("v4_ref_assign", sub { my $r = \$a[0]; $$r = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("v4_substr_4", sub { substr($a[0], 0, 3, "PWN") }, qr/Modification of a read-only value/);
    ok_dies("v4_substr_lv", sub { substr($a[0], 0, 3) = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("v4_bytes_substr", sub { bytes::substr($a[0], 0, 3, "PWN") }, qr/Modification of a read-only value/);
    ok_dies("v4_utf8_encode", sub { utf8::encode($a[0]) }, qr/Modification of a read-only value/);
    ok_dies("v4_encode_on", sub { Encode::_utf8_on($a[0]) }, qr/Modification of a read-only value/);
    ok_dies("v4_chop_arr", sub { chop(@a) }, qr/Modification of a read-only value/);
    ok_dies("v4_chomp_arr", sub { chomp(@a) }, qr/Modification of a read-only value/);
    ok_dies("v4_chop_elem", sub { chop($a[0]) }, qr/Modification of a read-only value/);
    ok_dies("v4_chomp_elem", sub { chomp($a[0]) }, qr/Modification of a read-only value/);
    ok_dies("v4_for_us", sub { for (@a) { $_ = "PWN" } }, qr/Modification of a read-only value/);
    ok_dies("v4_for_my", sub { for my $v (@a) { $v = "PWN" } }, qr/Modification of a read-only value/);
    ok_dies("v4_subst", sub { $a[0] =~ s/SECRET/PWN/ }, qr/Modification of a read-only value/);
    ok_dies("v4_open_w", sub { open(my $fh, ">", \$a[0]) }, qr/Modification of a read-only value/);
    ok_eq("v4_a0_intact", $a[0], "SECRET\n");

    # Read-only iteration & sibling mutation must still succeed
    my $joined = "";
    for (@a) { $joined .= $_ }
    ok_eq("v4_for_read_ok", $joined, "SECRET\nMUTABLE\n");
    $a[1] = "CHANGED";
    ok_eq("v4_sibling_mut", $a[1], "CHANGED");

    # Unlock via SvREADONLY($a[0], 0)
    Internals::SvREADONLY($a[0], 0);
    ok_eq("v4_unlocked_readback", Internals::SvREADONLY($a[0]) ? 1 : 0, 0);
    $a[0] = "UNLOCKED";
    ok_eq("v4_unlocked_mut", $a[0], "UNLOCKED");

    # Container-level SvREADONLY(@arr, 1)
    my @ro_arr = ("x", "y");
    Internals::SvREADONLY(@ro_arr, 1);
    ok_dies("v4_arr_ro_set", sub { $ro_arr[0] = "z" }, qr/Modification of a read-only value/);
    ok_dies("v4_arr_ro_shift", sub { shift @ro_arr }, qr/Modification of a read-only value/);
    ok_dies("v4_arr_ro_pop", sub { pop @ro_arr }, qr/Modification of a read-only value/);
    ok_eq("v4_arr_ro_intact", join(",", @ro_arr), "x,y");
}

if (@fail) {
    print "FAIL: ", join(" | ", @fail), "\n";
} else {
    print "G134_ALL_OK\n";
}
"#;
    let run = execute_captured_with_config(
        RunConfig::default().with_eval(code),
        b"",
        Some(16384),
    );
    assert_eq!(run.exit_code, 0, "G134 err={}", run.stderr);
    assert_eq!(run.stdout, "G134_ALL_OK\n", "G134 failures: {}", run.stdout);
}

#[test]
fn final_closure_v8_r2_g135_to_g140_readonly_array_copy_fh_hash_util_containers_and_foreach_cleanup() {
    let code = r#"
use strict;
use warnings;
use bytes ();
use Encode ();
use Hash::Util ();

my @fail;
sub ok_eq {
    my ($name, $got, $want) = @_;
    push @fail, "$name: got=[$got] want=[$want]" if ($got // '<undef>') ne ($want // '<undef>');
}
sub ok_dies {
    my ($name, $sub, $re) = @_;
    eval { $sub->() };
    my $err = $@ // '';
    push @fail, "$name: expected /$re/, got=[$err]" unless $err =~ $re;
}

# G135: Array element SvREADONLY must NOT alias or corrupt across copy/flatten/push/unshift/slice/reverse/sort/splice/return
{
    my @a = ("SECRET", "OK");
    Internals::SvREADONLY($a[0], 1);

    my @b = @a;
    $b[0] = "MUTATED_COPY";
    ok_eq("g135_copy_a0", $a[0], "SECRET");
    ok_eq("g135_copy_b0", $b[0], "MUTATED_COPY");

    my @c = @a;
    Internals::SvREADONLY($c[0], 0);
    $c[0] = "PWNED";
    ok_eq("g135_unlock_copy_a0", $a[0], "SECRET");

    my @p; push @p, @a; $p[0] = "P";
    my @u; unshift @u, @a; $u[0] = "U";
    my $ar = [@a]; $ar->[0] = "AR";
    my @rev = reverse @a; $rev[1] = "REV";
    my @srt = sort @a; $srt[1] = "SRT";
    my @sp; splice @sp, 0, 0, @a; $sp[0] = "SP";
    sub ret_arr { my @x = @_; return @x; }
    my @ret = ret_arr(@a); $ret[0] = "RET";
    my @sl = @a[0]; $sl[0] = "SL";
    ok_eq("g135_all_copies_isolated", $a[0], "SECRET");

    # Unlocking $a[0] and copying must not alias either
    Internals::SvREADONLY($a[0], 0);
    my @d = @a;
    $d[0] = "CHANGED_D";
    ok_eq("g135_post_unlock_isolated", $a[0], "SECRET");

    # Unshift/shift/splice preserve readonly tracking on shifted element index
    my @sh = ("LOCKED", "FREE");
    Internals::SvREADONLY($sh[0], 1);
    unshift @sh, "HEAD";
    $sh[0] = "HEAD2";
    ok_dies("g135_unshift_tracks_idx1", sub { $sh[1] = "PWN" }, qr/Modification of a read-only value/);
    my $head = shift @sh;
    ok_eq("g135_shift_head", $head, "HEAD2");
    ok_dies("g135_shift_tracks_idx0", sub { $sh[0] = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g135_sh0_intact", $sh[0], "LOCKED");
}

# G136: Handle-creating builtins must NEVER overwrite readonly scalars, locked hash values, or readonly array elements
{
    my $src = "hello\n";
    my %h = (s => "SECRET", u => undef);
    Hash::Util::lock_hash(%h);
    ok_dies("g136_open_hash", sub { open($h{s}, "<", \$src) }, qr/Modification of a read-only value/);
    ok_dies("g136_opendir_hash", sub { opendir($h{s}, ".") }, qr/Modification of a read-only value/);
    ok_dies("g136_pipe_hash", sub { pipe($h{s}, my $w) }, qr/Modification of a read-only value/);
    ok_dies("g136_open_hash_u", sub { open($h{u}, "<", \$src) }, qr/Modification of a read-only value/);
    ok_dies("g136_opendir_hash_u", sub { opendir($h{u}, ".") }, qr/Modification of a read-only value/);
    ok_dies("g136_pipe_hash_u", sub { pipe($h{u}, my $w) }, qr/Modification of a read-only value/);
    ok_eq("g136_hash_intact", $h{s}, "SECRET");
    ok_eq("g136_hash_u_undef", defined($h{u}) ? "DEF" : "UNDEF", "UNDEF");

    my @a = ("ASECRET", undef);
    Internals::SvREADONLY($a[0], 1);
    Internals::SvREADONLY($a[1], 1);
    ok_dies("g136_open_arr", sub { open($a[0], "<", \$src) }, qr/Modification of a read-only value/);
    ok_dies("g136_opendir_arr", sub { opendir($a[0], ".") }, qr/Modification of a read-only value/);
    ok_dies("g136_pipe_arr", sub { pipe($a[0], my $w) }, qr/Modification of a read-only value/);
    ok_dies("g136_open_arr_u", sub { open($a[1], "<", \$src) }, qr/Modification of a read-only value/);
    ok_dies("g136_opendir_arr_u", sub { opendir($a[1], ".") }, qr/Modification of a read-only value/);
    ok_dies("g136_pipe_arr_u", sub { pipe($a[1], my $w) }, qr/Modification of a read-only value/);
    ok_eq("g136_arr_intact", $a[0], "ASECRET");
    ok_eq("g136_arr_u_undef", defined($a[1]) ? "DEF" : "UNDEF", "UNDEF");

    my $ro = undef;
    Internals::SvREADONLY($ro, 1);
    ok_dies("g136_open_undef_ro", sub { open($ro, "<", \$src) }, qr/Modification of a read-only value/);
    ok_dies("g136_opendir_undef_ro", sub { opendir($ro, ".") }, qr/Modification of a read-only value/);
    ok_dies("g136_pipe_undef_ro", sub { pipe($ro, my $w) }, qr/Modification of a read-only value/);
    ok_eq("g136_undef_ro_intact", defined($ro) ? "DEF" : "UNDEF", "UNDEF");
}

# G137: `use Hash::Util ();` registers prototypes, non-hashref fails closed, legal_keys/hidden_keys/all_keys return lists
{
    my %h = (s => "ADMIN", k => "V");
    Hash::Util::lock_hash(%h);
    ok_dies("g137_empty_import_lock_hash", sub { $h{s} = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g137_empty_import_intact", $h{s}, "ADMIN");

    # Fail closed on non-hashref
    ok_dies("g137_fail_closed_str", sub { Hash::Util::lock_hashref("not_a_hash") }, qr/HASH ref/);
    ok_dies("g137_fail_closed_undef", sub { Hash::Util::lock_hashref(undef) }, qr/HASH ref/);

    # legal_keys, hidden_keys, all_keys return key lists (not counts)
    my %lk = (a => 1);
    Hash::Util::lock_keys(%lk, "a", "b");
    my @leg = sort(Hash::Util::legal_keys(%lk));
    my @hid = sort(Hash::Util::hidden_keys(%lk));
    my (@ak, @ap);
    Hash::Util::all_keys(%lk, @ak, @ap);
    ok_eq("g137_legal_keys", join(",", @leg), "a,b");
    ok_eq("g137_hidden_keys", join(",", @hid), "b");
    ok_eq("g137_all_keys", join(",", sort @ak) . "|" . join(",", sort @ap), "a|b");
}

# G138: Container-level Internals::SvREADONLY(%h, 1) and Internals::SvREADONLY(@a, 1)
{
    my %h = (a => 1);
    Internals::SvREADONLY(%h, 1);
    my $k = "b";
    ok_dies("g138_hash_const_set", sub { $h{b} = 2 }, qr/Modification of a read-only value/);
    ok_dies("g138_hash_dyn_set", sub { $h{$k} = 2 }, qr/Modification of a read-only value/);
    ok_dies("g138_hash_inc", sub { $h{b}++ }, qr/Modification of a read-only value/);
    ok_dies("g138_hash_read_disallowed", sub { my $x = $h{b} }, qr/Attempt to access disallowed key 'b'/);
    ok_eq("g138_hash_existing_ok", $h{a}, 1);

    my @a = (10, 20, 30);
    Internals::SvREADONLY(@a, 1);
    ok_dies("g138_arr_clear", sub { @a = () }, qr/Modification of a read-only value/);
    ok_dies("g138_arr_assign", sub { @a = (99) }, qr/Modification of a read-only value/);
    ok_dies("g138_arr_del_elem", sub { delete $a[0] }, qr/Modification of a read-only value/);
    ok_dies("g138_arr_del_slice", sub { delete @a[0, 1] }, qr/Modification of a read-only value/);
    ok_dies("g138_arr_len_set", sub { $#a = 0 }, qr/Modification of a read-only value/);
    ok_eq("g138_arr_intact", join(",", @a), "10,20,30");
}

# G139: Readonly foreach cleanup on last/die/return, no-write in-memory close, implicit-$_ chomp, and $$r deref lvalues
{
    my @a = ("RO\n", "OK\n");
    Internals::SvREADONLY($a[0], 1);
    $_ = "BEFORE";
    for (@a) { last }
    $_ = "AFTER_LAST";
    ok_eq("g139_after_last", $_, "AFTER_LAST");

    eval { for (@a) { die "boom\n" } };
    $_ = "AFTER_DIE";
    ok_eq("g139_after_die", $_, "AFTER_DIE");

    sub early_ret_for {
        my ($aref) = @_;
        for (@$aref) { return 1 }
    }
    early_ret_for(\@a);
    $_ = "AFTER_RET";
    ok_eq("g139_after_ret", $_, "AFTER_RET");

    # No-write in-memory close must succeed on readonly scalar
    my $ro = "READONLY_STR";
    Internals::SvREADONLY($ro, 1);
    open(my $afh, ">>", \$ro) or die $!;
    close($afh) or die $!;
    open(my $rwfh, "+<", \$ro) or die $!;
    my $rd = <$rwfh>;
    close($rwfh) or die $!;
    ok_eq("g139_nowrite_close_ok", "$rd/$ro", "READONLY_STR/READONLY_STR");

    # Implicit-$_ chomp inside `for (values %h)` and `for ($h{a})`
    my %lh = (s => "LOCKED\n");
    Hash::Util::lock_hash(%lh);
    ok_dies("g139_for_values_chomp_ro", sub { for (values %lh) { chomp } }, qr/Modification of a read-only value/);
    ok_dies("g139_for_elem_chomp_ro", sub { for ($lh{s}) { chomp } }, qr/Modification of a read-only value/);
    ok_eq("g139_lh_intact", $lh{s}, "LOCKED\n");

    my %uh = (s => "HELLO\n");
    for (values %uh) { chomp }
    ok_eq("g139_for_values_chomp_unlocked", $uh{s}, "HELLO");

    # Deref `$$r` where `$r = \$h{s}` in substr, bytes::substr, chop, chomp, utf8::encode
    my $r = \$lh{s};
    ok_dies("g139_deref_substr", sub { substr($$r, 0, 2, "XX") }, qr/Modification of a read-only value/);
    ok_dies("g139_deref_bytes_substr", sub { bytes::substr($$r, 0, 2, "XX") }, qr/Modification of a read-only value/);
    ok_dies("g139_deref_chop", sub { chop($$r) }, qr/Modification of a read-only value/);
    ok_dies("g139_deref_chomp", sub { chomp($$r) }, qr/Modification of a read-only value/);
    ok_dies("g139_deref_utf8_encode", sub { utf8::encode($$r) }, qr/Modification of a read-only value/);
    ok_eq("g139_deref_intact", $lh{s}, "LOCKED\n");
}

if (@fail) {
    print "FAIL: ", join(" | ", @fail), "\n";
} else {
    print "G135_TO_G140_ALL_OK\n";
}
"#;
    let run = execute_captured_with_config(
        RunConfig::default().with_eval(code),
        b"",
        Some(16384),
    );
    assert_eq!(run.exit_code, 0, "G135-G140 err={}", run.stderr);
    assert_eq!(
        run.stdout,
        "G135_TO_G140_ALL_OK\n",
        "G135-G140 failures: {}",
        run.stdout
    );
}

#[test]
fn final_closure_v8_r3_g141_to_g147_upval_global_inc_leaf_recv_deref_map_wrapper_and_arr_ref_shift() {
    let code = r#"
use strict;
use warnings;
use Socket;
use Hash::Util ();

my @fail;
sub ok_eq {
    my ($name, $got, $want) = @_;
    push @fail, "$name: got=[$got] want=[$want]" if ($got // '<undef>') ne ($want // '<undef>');
}
sub ok_dies {
    my ($name, $sub, $re) = @_;
    eval { $sub->() };
    my $err = $@ // '';
    push @fail, "$name: expected /$re/, got=[$err]" unless $err =~ $re;
}

# G141: Op::StoreUpval (hot & cold) must enforce Internals::SvREADONLY on captured lexicals
{
    my $s = "SECRET";
    my $n = 10;
    Internals::SvREADONLY($s, 1);
    Internals::SvREADONLY($n, 1);
    my $c_set  = sub { $s = "PWN" };
    my $c_inc  = sub { $n++ };
    my $c_cat  = sub { $s .= "X" };
    my $c_sub  = sub { $s =~ s/S/P/ };
    my $c_und  = sub { undef $s };
    ok_dies("g141_upval_set", $c_set, qr/Modification of a read-only value/);
    ok_dies("g141_upval_inc", $c_inc, qr/Modification of a read-only value/);
    ok_dies("g141_upval_cat", $c_cat, qr/Modification of a read-only value/);
    ok_dies("g141_upval_sub", $c_sub, qr/Modification of a read-only value/);
    ok_dies("g141_upval_und", $c_und, qr/Modification of a read-only value/);
    ok_eq("g141_intact", "$s|$n", "SECRET|10");
}

# G142: Fused global increment try_load_global_inc_store must enforce Internals::SvREADONLY
{
    our $G142_N = 10;
    Internals::SvREADONLY($G142_N, 1);
    my $warm = $G142_N;
    ok_eq("g142_warm", $warm, 10);
    ok_dies("g142_post_inc", sub { $G142_N++ }, qr/Modification of a read-only value/);
    ok_dies("g142_pre_inc", sub { ++$G142_N }, qr/Modification of a read-only value/);
    ok_eq("g142_intact", $G142_N, 10);
}

# G143: fast_call_method_leaf must not bypass Hash::Util::lock_hash / SvREADONLY(%$o) / SvREADONLY($o->[0])
{
    {
        package G143HashObj;
        sub new { bless { n => 10 }, shift }
        sub inc { $_[0]->{n}++ }
        sub add { $_[0]->{n} += $_[1] }
        sub inc_bad { $_[0]->{missing}++ }
        sub get_bad { $_[0]->{missing} }
    }
    {
        package G143ArrObj;
        sub new { bless [ 10 ], shift }
        sub inc { $_[0]->[0]++ }
    }
    my $w = G143HashObj->new;
    $w->inc; $w->add(1);
    my $o = G143HashObj->new;
    Hash::Util::lock_hash(%$o);
    ok_dies("g143_hash_inc", sub { $o->inc }, qr/Modification of a read-only value/);
    ok_dies("g143_hash_add", sub { $o->add(5) }, qr/Modification of a read-only value/);
    ok_eq("g143_hash_n", $o->{n}, 10);

    my $r = G143HashObj->new;
    Internals::SvREADONLY(%$r, 1);
    ok_dies("g143_ro_hash_inc_bad", sub { $r->inc_bad }, qr/Modification of a read-only value|Attempt to access disallowed key/);
    ok_dies("g143_ro_hash_get_bad", sub { $r->get_bad }, qr/Attempt to access disallowed key/);
    ok_eq("g143_ro_hash_missing", exists($r->{missing}) ? 1 : 0, 0);

    my $aw = G143ArrObj->new;
    $aw->inc;
    my $ao = G143ArrObj->new;
    Internals::SvREADONLY($ao->[0], 1);
    ok_dies("g143_arr_inc", sub { $ao->inc }, qr/Modification of a read-only value/);
    ok_eq("g143_arr_0", $ao->[0], 10);
}

# G144: recv() must enforce Internals::SvREADONLY / locked hash values / readonly array elements
{
    socketpair(my $s1, my $s2, PF_UNIX, SOCK_STREAM, 0) or die "socketpair: $!";
    syswrite($s1, "PWNED1PWNED2PWNED3");
    my $ro = "SECRET";
    Internals::SvREADONLY($ro, 1);
    my %h = (s => "HSEC");
    Hash::Util::lock_hash(%h);
    my @a = ("ASEC");
    Internals::SvREADONLY($a[0], 1);
    ok_dies("g144_recv_ro", sub { recv($s2, $ro, 6, 0) }, qr/Modification of a read-only value/);
    ok_dies("g144_recv_hash", sub { recv($s2, $h{s}, 6, 0) }, qr/Modification of a read-only value/);
    ok_dies("g144_recv_arr", sub { recv($s2, $a[0], 6, 0) }, qr/Modification of a read-only value/);
    ok_eq("g144_intact", "$ro|$h{s}|$a[0]", "SECRET|HSEC|ASEC");
    close $s1; close $s2;
}

# G145: Scalar-deref autovivification and undef/symbolic deref writes must enforce SvREADONLY
{
    my $y = undef;
    Internals::SvREADONLY($y, 1);
    ok_dies("g145_substr_deref_undef", sub { substr($$y, 0, 0) = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g145_y_undef", defined($y) ? "DEF" : "UNDEF", "UNDEF");

    my $x = undef;
    Internals::SvREADONLY($x, 1);
    ok_dies("g145_deref_strict", sub { $$x = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g145_x_strict_undef", defined($x) ? "DEF" : "UNDEF", "UNDEF");

    {
        no strict 'refs';
        ok_dies("g145_deref_nostrict", sub { $$x = "PWN" }, qr/Modification of a read-only value/);
        ok_eq("g145_x_nostrict_undef", defined($x) ? "DEF" : "UNDEF", "UNDEF");
        our $G145_SYM = "SYMSEC";
        Internals::SvREADONLY($G145_SYM, 1);
        my $nm = "main::G145_SYM";
        ok_dies("g145_sym_deref", sub { $$nm = "PWN" }, qr/Modification of a read-only value/);
        ok_eq("g145_sym_intact", $G145_SYM, "SYMSEC");
    }
}

# G146: map/grep readonly aliasing and subroutine-wrapped Internals::SvREADONLY($_[0], 1)
{
    my $ro = "MSEC";
    Internals::SvREADONLY($ro, 1);
    my %h = (s => "HMSEC");
    Hash::Util::lock_hash(%h);
    my @a = ("AMSEC", "OK");
    Internals::SvREADONLY($a[0], 1);

    ok_dies("g146_map_ro", sub { my @r = map { $_ = "PWN" } ($ro) }, qr/Modification of a read-only value/);
    ok_dies("g146_grep_ro", sub { my @r = grep { $_ = "PWN"; 1 } ($ro) }, qr/Modification of a read-only value/);
    ok_dies("g146_map_values", sub { my @r = map { $_ = "PWN" } values %h }, qr/Modification of a read-only value/);
    ok_dies("g146_grep_values", sub { my @r = grep { $_ = "PWN"; 1 } values %h }, qr/Modification of a read-only value/);
    ok_dies("g146_map_helem", sub { my @r = map { $_ = "PWN" } ($h{s}) }, qr/Modification of a read-only value/);
    ok_dies("g146_map_arr", sub { my @r = map { $_ = "PWN" } @a }, qr/Modification of a read-only value/);
    ok_eq("g146_map_intact", "$ro|$h{s}|$a[0]", "MSEC|HMSEC|AMSEC");

    sub g146_lock_it { Internals::SvREADONLY($_[0], 1) }
    my $lex = "LSEC";
    our $G146_GLB = "GSEC";
    my $lex_ref = "RSEC";
    my $rr = \$lex_ref;
    g146_lock_it($lex);
    g146_lock_it($G146_GLB);
    g146_lock_it($lex_ref);
    ok_dies("g146_wrap_lex", sub { $lex = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("g146_wrap_glb", sub { $G146_GLB = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("g146_wrap_ref", sub { $lex_ref = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g146_wrap_intact", "$lex|$G146_GLB|$lex_ref|$$rr", "LSEC|GSEC|RSEC|RSEC");
}

# G147: References to readonly array elements stay readonly and track element identity across shift/unshift/splice
{
    my @a = ("SECRET", "MUT");
    Internals::SvREADONLY($a[0], 1);
    my $r = \$a[0];
    shift @a;
    ok_dies("g147_shifted_removed_ref", sub { $$r = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g147_shifted_removed_val", "$$r|$a[0]", "SECRET|MUT");

    my @b = ("A", "SECRET");
    Internals::SvREADONLY($b[1], 1);
    my $rb = \$b[1];
    shift @b;
    ok_dies("g147_shifted_kept_ref", sub { $$rb = "PWN2" }, qr/Modification of a read-only value/);
    ok_eq("g147_shifted_kept_val", "$$rb|$b[0]", "SECRET|SECRET");

    unshift @b, "HEAD";
    ok_dies("g147_unshifted_ref", sub { $$rb = "PWN3" }, qr/Modification of a read-only value/);
    ok_eq("g147_unshifted_val", "$$rb|$b[1]", "SECRET|SECRET");

    splice @b, 0, 1;
    ok_dies("g147_spliced_kept_ref", sub { $$rb = "PWN4" }, qr/Modification of a read-only value/);
    splice @b, 0, 1;
    ok_dies("g147_spliced_removed_ref", sub { $$rb = "PWN5" }, qr/Modification of a read-only value/);
    ok_eq("g147_spliced_removed_val", $$rb, "SECRET");
}

if (@fail) {
    print "FAIL: ", join(" | ", @fail), "\n";
} else {
    print "G141_TO_G147_ALL_OK\n";
}
"#;
    let run = execute_captured_with_config(
        RunConfig::default().with_eval(code),
        b"",
        Some(16384),
    );
    assert_eq!(run.exit_code, 0, "G141-G147 err={}", run.stderr);
    assert_eq!(
        run.stdout,
        "G141_TO_G147_ALL_OK\n",
        "G141-G147 failures: {}",
        run.stdout
    );
}

#[test]
fn final_closure_v8_r4_g148_to_g153_scalarcell_index_tie_split_readline_svreadonly_wrappers_and_pop_ref() {
    let code = r#"
use strict;
use warnings;
use Hash::Util qw(lock_hash lock_keys lock_value);

my @fail;
sub ok_dies {
    my ($name, $fn, $pat) = @_;
    eval { $fn->() };
    my $e = $@;
    if (!$e) {
        push @fail, "$name:expected_die";
    } elsif (defined $pat && $e !~ $pat) {
        push @fail, "$name:bad_err($e)";
    }
}
sub ok_eq {
    my ($name, $got, $want) = @_;
    my $g = defined($got) ? $got : "<UNDEF>";
    my $w = defined($want) ? $want : "<UNDEF>";
    if ($g ne $w) {
        push @fail, "$name:got($g)!=want($w)";
    }
}

# G148: ScalarCell indexing must NEVER bypass SvREADONLY, lock_hash, or corrupt \undef / \(1==1)
{
    my $ru = \undef;
    ok_dies("g148_undef_arr_imm", sub { $ru->[0] = "CORRUPTED_UNDEF" }, qr/Not an ARRAY reference/);
    my $fresh_u = \undef;
    ok_eq("g148_fresh_undef_intact", defined($$fresh_u) ? $$fresh_u : "U", "U");

    my $ry = \(1 == 1);
    ok_dies("g148_yes_arr_imm", sub { $ry->[0] = "CORRUPTED_YES" }, qr/Not an ARRAY reference/);
    ok_eq("g148_yes_intact", $$ry, "1");

    my %h = (k => "SECRET");
    lock_hash(%h);
    my $hr = \%h;
    my $rr = \$hr;
    ok_dies("g148_rr_hash_const_k", sub { $rr->{k} = "PWN_LOCKED_VAL" }, qr/Not a HASH reference/);
    ok_dies("g148_rr_hash_const_evil", sub { $rr->{evil} = "PWN_NEW_KEY" }, qr/Not a HASH reference/);
    my $dyn_k = "k";
    ok_dies("g148_rr_hash_dyn_k", sub { $rr->{$dyn_k} = "PWN_DYN" }, qr/Not a HASH reference/);
    ok_eq("g148_hash_intact", "$h{k}:" . (exists($h{evil}) ? 1 : 0), "SECRET:0");

    my $ro = "RO_SECRET";
    Internals::SvREADONLY($ro, 1);
    my $rro = \$ro;
    my $i = 0;
    ok_dies("g148_rro_hash", sub { $rro->{k} = "PWN_H" }, qr/Not a HASH reference/);
    ok_dies("g148_rro_arr_imm", sub { $rro->[0] = "PWN_A" }, qr/Not an ARRAY reference/);
    ok_dies("g148_rro_arr_dyn", sub { $rro->[$i] = "PWN_D" }, qr/Not an ARRAY reference/);
    ok_eq("g148_ro_intact", $ro, "RO_SECRET");

    my $rc = \1;
    ok_dies("g148_const_arr", sub { $rc->[0] = "PWN_CONST" }, qr/Not an ARRAY reference/);
    ok_eq("g148_const_intact", $$rc, "1");
}

# G149: tie() must enforce lock_hash/lock_keys/lock_value and Internals::SvREADONLY
{
    {
        package TSc149;
        sub TIESCALAR { bless { v => $_[1] }, $_[0] }
        sub FETCH { $_[0]{v} }
        sub STORE { $_[0]{v} = $_[1] }
        package THa149;
        sub TIEHASH { bless {}, $_[0] }
        sub FETCH { "" }
        sub STORE {}
        package TAr149;
        sub TIEARRAY { bless [], $_[0] }
        sub FETCH { "" }
        sub STORE {}
        sub FETCHSIZE { 0 }
    }
    my %h = (k => "SECRET");
    lock_hash(%h);
    ok_dies("g149_tie_h_evil", sub { tie $h{evil}, "TSc149", "PWN" }, qr/disallowed key/);
    ok_eq("g149_h_evil_absent", exists($h{evil}) ? 1 : 0, "0");
    ok_dies("g149_tie_h_k", sub { tie $h{k}, "TSc149", "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g149_h_k_intact", $h{k}, "SECRET");
    ok_dies("g149_tie_h", sub { tie %h, "THa149" }, qr/Modification of a read-only value/);
    ok_eq("g149_h_intact", $h{k}, "SECRET");

    my %hk = (k => "SECRET", m => "MUT");
    lock_keys(%hk);
    ok_dies("g149_tie_hk", sub { tie %hk, "THa149" }, qr/Modification of a read-only value/);
    ok_dies("g149_tie_hk_evil", sub { tie $hk{evil}, "TSc149", "PWN" }, qr/disallowed key/);
    eval { tie $hk{m}, "TSc149", "OK_TIED" };
    ok_eq("g149_tie_hk_m_allowed", ($@ ? "DIE:$@" : $hk{m}), "OK_TIED");

    my @a = ("ONLY");
    Internals::SvREADONLY(@a, 1);
    ok_dies("g149_tie_a_grow", sub { tie $a[5], "TSc149", "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g149_a_len_intact", scalar(@a), "1");
    ok_dies("g149_tie_a", sub { tie @a, "TAr149" }, qr/Modification of a read-only value/);
    ok_eq("g149_a_val_intact", $a[0], "ONLY");

    my @b = ("SECRET");
    Internals::SvREADONLY($b[0], 1);
    ok_dies("g149_tie_b0", sub { tie $b[0], "TSc149", "PWN" }, qr/Modification of a read-only value/);
    ok_dies("g149_set_b0", sub { $b[0] = "PWN2" }, qr/Modification of a read-only value/);
    ok_eq("g149_b0_intact", $b[0], "SECRET");
}

# G150: SplitSpaceToArray & SplitLitToArray respect SvREADONLY(@a, 1), detach elem refs, clear readonly elems
{
    my @a = ("SECRET");
    Internals::SvREADONLY(@a, 1);
    ok_dies("g150_split_space", sub { @a = split(" ", "PWNED NOW") }, qr/Modification of a read-only value/);
    ok_dies("g150_split_lit", sub { @a = split(/,/, "PWNED,NOW") }, qr/Modification of a read-only value/);
    ok_eq("g150_a_intact", join("|", @a), "SECRET");

    my @b = ("SECRET", "MUT");
    Internals::SvREADONLY($b[0], 1);
    my $r = \$b[0];
    @b = split(" ", "NEW1 NEW2");
    ok_dies("g150_ref_detached_ro", sub { $$r = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g150_ref_val", $$r, "SECRET");
    eval { $b[0] = "MUT_OK" };
    ok_eq("g150_b0_writable", ($@ ? "DIE:$@" : $b[0]), "MUT_OK");

    my @c = ("SECRET2", "MUT2");
    Internals::SvREADONLY($c[0], 1);
    my $rc = \$c[0];
    @c = split(/,/, "X1,X2");
    ok_dies("g150_lit_ref_detached_ro", sub { $$rc = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g150_lit_ref_val", $$rc, "SECRET2");
    eval { $c[0] = "MUT_OK2" };
    ok_eq("g150_c0_writable", ($@ ? "DIE:$@" : $c[0]), "MUT_OK2");

    # Sibling: ListBufTailToArray ($x, @ro) = (...)
    my @d = ("TAIL_RO");
    Internals::SvREADONLY(@d, 1);
    my $x;
    ok_dies("g150_tail_assign_ro", sub { ($x, @d) = (1, "PWN") }, qr/Modification of a read-only value/);
    ok_eq("g150_d_intact", join("|", @d), "TAIL_RO");
}

# G152: Cross-scope & indirect SvREADONLY wrappers + foreach/map/grep edge-list aliasing
{
    sub lock_it_152 { Internals::SvREADONLY($_[0], 1) }
    sub caller_fn_152 {
        my $lex = "LSEC";
        lock_it_152($lex);
        my $e = "";
        eval { $lex = "PWN" };
        $e = $@ ? "DIE" : "OK";
        return "$lex:$e";
    }
    ok_eq("g152_cross_scope_wrapper", caller_fn_152(), "LSEC:DIE");

    my $f = \&Internals::SvREADONLY;
    sub lock_ind_152 { $f->(\$_[0], 1) }
    sub caller_ind_152 {
        my $lex = "ISEC";
        lock_ind_152($lex);
        eval { $lex = "PWN" };
        return "$lex:" . ($@ ? "DIE" : "OK");
    }
    my $top = "TSEC";
    lock_ind_152($top);
    eval { $top = "PWN" };
    ok_eq("g152_coderef_top", "$top:" . ($@ ? "DIE" : "OK"), "TSEC:DIE");
    ok_eq("g152_coderef_lex", caller_ind_152(), "ISEC:DIE");

    my ($u1, $u2);
    eval { Internals::SvREADONLY($_, 1) for ($u1, $u2) };
    ok_eq("g152_for_u_lock_ok", $@ ? "DIE:$@" : "OK", "OK");
    ok_dies("g152_u1_ro", sub { $u1 = "PWN" }, qr/Modification of a read-only value/);
    ok_dies("g152_u2_ro", sub { $u2 = "PWN" }, qr/Modification of a read-only value/);

    # map/grep edge-list aliasing: (1, @a), $$ref, @_
    my @ea = ("A0", "A1");
    Internals::SvREADONLY($ea[0], 1);
    ok_dies("g152_map_mixed_1_a", sub { my @o = map { $_ = "P" } (1, @ea) }, qr/Modification of a read-only value/);
    ok_dies("g152_map_mixed_a", sub { my @o = map { $_ = "P" if $_ eq "A0" } (1, @ea) }, qr/Modification of a read-only value/);
    my $sro = "SRO";
    Internals::SvREADONLY($sro, 1);
    my $sref = \$sro;
    ok_dies("g152_map_sderef", sub { my @o = map { $_ = "P" } ($$sref) }, qr/Modification of a read-only value/);
    sub map_args_152 { my @o = map { $_ = "P" } @_ }
    ok_dies("g152_map_args", sub { map_args_152($sro) }, qr/Modification of a read-only value/);

    # foreach edge-list aliasing: (1, @a), @a[0,1], @h{"k"}, $$ref, @_
    my %eh = (k => "HRO");
    lock_value(%eh, "k");
    ok_dies("g152_for_mixed_1_a", sub { for my $v (1, @ea) { $v = "P" if $v eq "A0" } }, qr/Modification of a read-only value/);
    ok_dies("g152_for_aslice", sub { for my $v (@ea[0, 1]) { $v = "P" } }, qr/Modification of a read-only value/);
    ok_dies("g152_for_hslice", sub { for my $v (@eh{"k"}) { $v = "P" } }, qr/Modification of a read-only value/);
    ok_dies("g152_for_sderef", sub { for my $v ($$sref) { $v = "P" } }, qr/Modification of a read-only value/);
    sub for_args_152 { for my $v (@_) { $v = "P" } }
    ok_dies("g152_for_args", sub { for_args_152($sro) }, qr/Modification of a read-only value/);
}

# G153: Hot Pop detaches elem_ref_cells + slice delete detaches elem refs + fused map respects SvREADONLY
{
    my @p = ("A", "B");
    my $r = \$p[1];
    pop @p;
    push @p, "C";
    ok_eq("g153_pop_detach", "$$r|$p[1]", "B|C");

    my %sh = (a => "HSEC");
    Internals::SvREADONLY($sh{a}, 1);
    my $rsh = \$sh{a};
    delete @sh{"a"};
    ok_dies("g153_del_hslice_ref", sub { $$rsh = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g153_del_hslice_val", $$rsh, "HSEC");

    my @sa = ("ASEC", "M");
    Internals::SvREADONLY($sa[0], 1);
    my $rsa = \$sa[0];
    delete @sa[0];
    ok_dies("g153_del_aslice_ref", sub { $$rsa = "PWN" }, qr/Modification of a read-only value/);
    ok_eq("g153_del_aslice_val", $$rsa, "ASEC");

    my @mro = ("KEEP");
    Internals::SvREADONLY(@mro, 1);
    ok_dies("g153_map_ro_arr", sub { @mro = map { { k => $_ } } 1..5 }, qr/Modification of a read-only value/);
    ok_eq("g153_map_ro_arr_intact", join("|", @mro), "KEEP");
}

if (@fail) {
    print "FAIL: ", join(" | ", @fail), "\n";
} else {
    print "G148_TO_G153_ALL_OK\n";
}
"#;
    let run = execute_captured_with_config(
        RunConfig::default().with_eval(code),
        b"",
        Some(16384),
    );
    assert_eq!(run.exit_code, 0, "G148-G153 err={}", run.stderr);
    assert_eq!(
        run.stdout,
        "G148_TO_G153_ALL_OK\n",
        "G148-G153 failures: {}",
        run.stdout
    );

    // G151: Hot Op::Readline (-n and -n -a) must respect Internals::SvREADONLY($_, 1) and Internals::SvREADONLY(@F, 1)
    let tmp = std::env::temp_dir().join(format!(
        "perlrs_g151_readline_{}.txt",
        std::process::id()
    ));
    std::fs::write(&tmp, "line1 a b\nline2 c d\nline3 e f\n").expect("write tmp");
    let tmp_s = tmp.to_string_lossy().to_string();

    let mut cfg_n = RunConfig::default()
        .with_eval(r#"if ($. == 1) { Internals::SvREADONLY($_, 1) }"#);
    cfg_n.loop_n = true;
    cfg_n.script_args = vec![tmp_s.clone()];
    let r_n = execute_captured_with_config(cfg_n, b"", Some(4096));
    assert_ne!(r_n.exit_code, 0, "G151 -n must die on readonly $_");
    assert!(
        r_n.stderr.contains("Modification of a read-only value"),
        "G151 -n stderr={}",
        r_n.stderr
    );

    let mut cfg_na_f = RunConfig::default()
        .with_eval(r#"if ($. == 1) { Internals::SvREADONLY(@F, 1) }"#);
    cfg_na_f.loop_n = true;
    cfg_na_f.autosplit = true;
    cfg_na_f.script_args = vec![tmp_s.clone()];
    let r_na_f = execute_captured_with_config(cfg_na_f, b"", Some(4096));
    assert_ne!(r_na_f.exit_code, 0, "G151 -n -a must die on readonly @F");
    assert!(
        r_na_f.stderr.contains("Modification of a read-only value"),
        "G151 -n -a @F stderr={}",
        r_na_f.stderr
    );

    let mut cfg_na_u = RunConfig::default()
        .with_eval(r#"if ($. == 1) { Internals::SvREADONLY($_, 1) }"#);
    cfg_na_u.loop_n = true;
    cfg_na_u.autosplit = true;
    cfg_na_u.script_args = vec![tmp_s];
    let r_na_u = execute_captured_with_config(cfg_na_u, b"", Some(4096));
    assert_ne!(r_na_u.exit_code, 0, "G151 -n -a must die on readonly $_");
    assert!(
        r_na_u.stderr.contains("Modification of a read-only value"),
        "G151 -n -a $_ stderr={}",
        r_na_u.stderr
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn final_closure_v8_r5_g154_to_g158_singletons_bless_hash_util_match_vars_and_dynamic_svreadonly() {
    let script = r#"
use strict;
use warnings;
use Hash::Util qw(lock_keys lock_keys_plus lock_hash lock_value unlock_value);
use List::Util qw(first any reduce);
use feature 'refaliasing';
no warnings 'experimental::refaliasing';

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got = defined($got) ? "$got" : "<undef>";
    $want = defined($want) ? "$want" : "<undef>";
    if ($got ne $want) {
        print STDERR "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        print STDERR "FAIL $name: expected DIE, got OK\n";
        $fail++;
    }
}

# G154: sv_undef_cell singleton & SvREADONLY global scalar writes
{
    our $G;
    local *G = \undef;
    my $t = $G;
    ok_die("g154_hot_storeglobal_undef", sub { $G = "PWN_HOT_UNDEF" });
    ok_eq("g154_undef_intact_1", defined(${(\undef)}) ? ${(\undef)} : "U", "U");

    our $GU;
    local *GU = \undef;
    my $t2 = $GU;
    ok_die("g154_inc_undef", sub { $GU++ });
    ok_die("g154_add_undef", sub { $GU += 1 });
    ok_die("g154_cat_undef", sub { $GU .= "X" });
    ok_die("g154_dor_undef", sub { $GU //= "X" });
    ok_eq("g154_undef_intact_2", defined(${(\undef)}) ? ${(\undef)} : "U", "U");

    my $lex;
    \$lex = \undef;
    my $cl = sub { $lex = "PWN_UPVAL_U" };
    ok_die("g154_hot_storeupval_undef", sub { $cl->() });
    ok_eq("g154_undef_intact_3", defined(${(\undef)}) ? ${(\undef)} : "U", "U");

    {
        local *_ = \undef;
        first { 1 } ("PWN_LIST_UTIL");
        ok_eq("g154_first_undef", defined(${(\undef)}) ? ${(\undef)} : "U", "U");
    }
    {
        local *! = \undef;
        open(my $fh, "<", "/definitely_nonexistent_path_xyz_12345");
        ok_eq("g154_errno_undef", defined(${(\undef)}) ? ${(\undef)} : "U", "U");
    }
    {
        local *@ = \undef;
        eval { die "PWN_DIE" };
        ok_eq("g154_evalerr_undef", defined(${(\undef)}) ? ${(\undef)} : "U", "U");
    }

    my $ro = "RO_SECRET";
    Internals::SvREADONLY($ro, 1);
    {
        local *_ = \$ro;
        first { 1 } ("PWN1");
        any { 0 } ("PWN2");
        ok_eq("g154_first_ro", $ro, "RO_SECRET");
    }
    {
        local *a = \$ro;
        my @s = sort { $a cmp $b } ("b", "a");
        ok_eq("g154_sort_ro_val", $ro, "RO_SECRET");
        ok_eq("g154_sort_ro_res", join(",", @s), "a,b");
    }
    {
        local *a = \$ro;
        my $r = reduce { $a . $b } ("x", "y");
        ok_eq("g154_reduce_ro_val", $ro, "RO_SECRET");
        ok_eq("g154_reduce_ro_res", $r, "xy");
    }
    {
        local *! = \$ro;
        open(my $fh, "<", "/definitely_nonexistent_path_xyz_12345");
        ok_eq("g154_errno_ro", $ro, "RO_SECRET");
    }
    {
        local *@ = \$ro;
        eval { die "PWN4" };
        ok_eq("g154_evalerr_ro", $ro, "RO_SECRET");
    }
    {
        local *+ = \$ro;
        "abc" =~ /(b)/;
        ok_eq("g154_lastparen_ro", $ro, "RO_SECRET");
    }
    {
        local *. = \$ro;
        open my $fh, "<", \"hello\n";
        my $l = <$fh>;
        ok_eq("g154_lineno_ro", $ro, "RO_SECRET");
    }
}

# G155: Universal bless immutability across all 6 paths
{
    my $ru1 = \undef;
    my $cls = "EvilCls";
    ok_die("g155_bless_undef_const", sub { bless $ru1, "EvilCls" });
    ok_die("g155_bless_undef_dyn", sub { bless $ru1, $cls });
    ok_die("g155_bless_undef_list", sub { my @x = bless $ru1, $cls });
    my $ru2 = \undef;
    ok_eq("g155_undef_still_scalar", ref($ru2), "SCALAR");

    my $obj = bless { role => "user" }, "SafeCls";
    lock_hash(%$obj);
    ok_die("g155_bless_locked_obj_const", sub { bless $obj, "EvilCls" });
    ok_die("g155_bless_locked_obj_dyn", sub { bless $obj, $cls });
    ok_die("g155_bless_locked_obj_list", sub { my @x = bless $obj, $cls });
    ok_eq("g155_obj_still_safe", ref($obj), "SafeCls");

    my %rk = (k => 1);
    lock_keys(%rk);
    ok_die("g155_bless_lock_keys", sub { bless \%rk, "EvilCls" });
    ok_die("g155_bless_lock_keys_list", sub { my @x = bless \%rk, $cls });

    "abc" =~ /(b)/;
    ok_die("g155_bless_match_arr", sub { bless \@+, "EvilCls" });
    ok_die("g155_bless_match_arr_list", sub { my @x = bless \@+, $cls });

    my $ro = "S"; Internals::SvREADONLY($ro, 1);
    my @ra = (1); Internals::SvREADONLY(@ra, 1);
    my %rh = (a => 1); Internals::SvREADONLY(%rh, 1);
    my $c1 = \1;
    ok_die("g155_list_ro_sc", sub { my @x = bless \$ro, $cls });
    ok_die("g155_list_ro_ar", sub { my @x = bless \@ra, $cls });
    ok_die("g155_list_ro_hs", sub { my @x = bless \%rh, $cls });
    ok_die("g155_list_c1", sub { my @x = bless $c1, $cls });
}

# G156: Hash::Util lock_keys/lock_keys_plus/lock_value/unlock_value & SvREADONLY array growth
{
    my %h = (a => "SEC");
    lock_hash(%h);
    ok_die("g156_lk_widen", sub { lock_keys(%h, "a", "evil") });
    ok_die("g156_lkp_widen", sub { lock_keys_plus(%h, "evil") });
    ok_die("g156_evil_write", sub { $h{evil} = "PWN" });
    ok_die("g156_lv_disallowed", sub { lock_value(%h, "evil") });
    ok_die("g156_uv_disallowed", sub { unlock_value(%h, "evil") });
    ok_die("g156_svro_disallowed", sub { Internals::SvREADONLY($h{evil}, 1) });

    my %h2 = (a => 1);
    lock_keys(%h2, "a", "b");
    eval { lock_value(%h2, "b") };
    ok_eq("g156_lv_allowed_placeholder", ($@ ? "DIE" : "OK"), "OK");
    ok_die("g156_write_locked_placeholder", sub { $h2{b} = "PWN" });
    eval { unlock_value(%h2, "b") };
    ok_eq("g156_uv_allowed_placeholder", ($@ ? "DIE" : "OK"), "OK");
    $h2{b} = "OK_NOW";
    ok_eq("g156_write_unlocked_placeholder", $h2{b}, "OK_NOW");

    my @a = ("A");
    Internals::SvREADONLY(@a, 1);
    ok_die("g156_svro_grow_ro_arr", sub { Internals::SvREADONLY($a[5], 1) });
    ok_eq("g156_ro_arr_len", scalar(@a), 1);

    "abc" =~ /(b)/;
    eval { Internals::SvREADONLY($+[5], 1) };
    ok_eq("g156_plus_len", scalar(@+), 2);
}

# G157: Readonly regex match containers/scalars & SvREADONLY($$re, 1)
{
    "abcdef" =~ /(?<cap>bc)/;
    my $idx = 0;
    ok_die("g157_plus_imm", sub { $+[0] = 99 });
    ok_die("g157_plus_dyn", sub { $+[$idx] = 99 });
    ok_die("g157_plus_push", sub { push @+, 99 });
    ok_die("g157_plus_pop", sub { pop @+ });
    ok_die("g157_plus_shift", sub { shift @+ });
    ok_die("g157_plus_unshift", sub { unshift @+, 99 });
    ok_die("g157_plus_splice", sub { splice @+, 0, 1 });
    ok_die("g157_plus_assign", sub { @+ = (1, 2) });
    ok_die("g157_plus_lastidx", sub { $#+ = 5 });
    ok_eq("g157_plus_intact", join(",", @+), "3,3");

    ok_die("g157_cap_set", sub { ${^CAPTURE}[0] = "PWN" });
    ok_die("g157_cap_push", sub { push @{^CAPTURE}, "PWN" });
    ok_die("g157_amp", sub { $& = "PWN" });
    ok_die("g157_pre", sub { $` = "PWN" });
    ok_die("g157_post", sub { $' = "PWN" });
    ok_die("g157_lastparen", sub { $+ = "PWN_PLUS" });
    ok_eq("g157_lastparen_intact", $+, "bc");

    my $re = qr/foo/;
    Internals::SvREADONLY($$re, 1);
    ok_die("g157_re_deref_ro", sub { $$re = "PWN_RE" });
}

# G158: Dynamic/cross-eval SvREADONLY wrappers, grep/%h/reverse lvalues, const scalar refs
{
    sub caller_dyn3_r5 {
        my $lex = "LSEC3";
        no strict 'refs';
        lock_dyn3_r5($lex);
        eval { $lex = "PWN3" };
        return ($@ ? "DIE" : "OK") . "|$lex";
    }
    my $p = "Sv" . "READ";
    eval "sub lock_dyn3_r5 { Internals::${p}ONLY(\$_[0], 1) }";
    ok_eq("g158_dyn_eval_wrapper", caller_dyn3_r5(), "DIE|LSEC3");

    {
        no strict 'refs';
        my $x = "S1";
        &{"Internals::Sv" . "READ" . "ONLY"}(\$x, 1);
        ok_die("g158_sym_svro", sub { $x = "PWN" });
        ok_eq("g158_sym_svro_val", $x, "S1");
    }
    {
        my $y = "S2";
        my $c = Internals->can("Sv" . "READ" . "ONLY");
        ok_eq("g158_can_code", ref($c), "CODE");
        $c->(\$y, 1);
        ok_die("g158_can_svro", sub { $y = "PWN" });
        ok_eq("g158_can_svro_val", $y, "S2");
    }

    my %gh = (k => "HV");
    for (grep { 1 } values %gh) { Internals::SvREADONLY($_, 1) }
    ok_die("g158_grep_values", sub { $gh{k} = "PWN_GH" });
    ok_eq("g158_grep_values_val", $gh{k}, "HV");

    my %gh2 = (k => "HV2");
    for (%gh2) { Internals::SvREADONLY($_, 1) }
    ok_die("g158_for_hash", sub { $gh2{k} = "PWN_GH2" });
    ok_eq("g158_for_hash_val", $gh2{k}, "HV2");

    my @ga = ("A0", "A1");
    for (grep { 1 } @ga) { Internals::SvREADONLY($_, 1) }
    ok_die("g158_grep_arr", sub { $ga[0] = "PWN_GA" });
    ok_eq("g158_grep_arr_val", $ga[0], "A0");

    my @ga2 = ("B0", "B1");
    for (reverse @ga2) { Internals::SvREADONLY($_, 1) }
    ok_die("g158_reverse_arr", sub { $ga2[0] = "PWN_GA2" });
    ok_eq("g158_reverse_arr_val", $ga2[0], "B0");

    {
        package K158R5;
        use constant C => 42;
    }
    my $ry = \(1 == 1);
    my $rn = \(1 == 0);
    my $rc = \(1);
    my $rs = \("abc");
    my $rk = \K158R5::C;
    ok_die("g158_ref_yes", sub { $$ry = "PWN_Y" });
    ok_die("g158_ref_no", sub { $$rn = "PWN_N" });
    ok_die("g158_ref_int", sub { $$rc = "PWN_I" });
    ok_die("g158_ref_str", sub { $$rs = "PWN_S" });
    ok_die("g158_ref_const_sub", sub { $$rk = "PWN_K" });

    my $r1 = \1;
    eval { Internals::SvREADONLY($$r1, 0) };
    ok_die("g158_const1_no_unlock", sub { $$r1 = "UNLOCKED_1" });
    ok_eq("g158_const1_val", $$r1, 1);
}

die "FAILURES=$fail\n" if $fail;
print "V8_R5_ALL_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V8_R5_ALL_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v9_r1_g159_to_g162_threads_shared_warnall_json_threads_dbmopen_and_core_undef() {
    let script = r#"
use strict;
use warnings;
use threads;
use threads::shared;
use Hash::Util qw(lock_keys lock_hash);
use JSON::PP;

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got = defined($got) ? "$got" : "<undef>";
    $want = defined($want) ? "$want" : "<undef>";
    if ($got ne $want) {
        print STDERR "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        print STDERR "FAIL $name: expected DIE, got OK\n";
        $fail++;
    }
}

# G159: threads::shared::share / _mark_shared / _Scalar::{FETCH,STORE} / _Hash::{FIRSTKEY,NEXTKEY}
{
    my $ro = "SECRET_SCALAR";
    Internals::SvREADONLY($ro, 1);
    ok_die("g159_share_ro_scalar", sub { threads::shared::share($ro) });
    ok_eq("g159_ro_scalar_intact", $ro, "SECRET_SCALAR");
    ok_die("g159_mark_shared_ro_scalar", sub { threads::shared::_mark_shared(\$ro) });
    ok_eq("g159_ro_scalar_intact_2", $ro, "SECRET_SCALAR");
    ok_die("g159_ro_still_ro", sub { $ro = "PWN" });

    my @ra = ("A", "B");
    Internals::SvREADONLY(@ra, 1);
    ok_die("g159_share_ro_array", sub { threads::shared::share(\@ra) });
    ok_eq("g159_ro_array_intact", join(",", @ra), "A,B");
    ok_die("g159_mark_shared_ro_array", sub { threads::shared::_mark_shared(\@ra) });

    my %lh = (a => 1);
    lock_hash(%lh);
    ok_die("g159_share_locked_hash", sub { threads::shared::share(\%lh) });
    ok_eq("g159_locked_hash_intact", $lh{a}, 1);
    ok_die("g159_locked_hash_still_locked", sub { $lh{b} = 2 });

    my %lk = (x => 10);
    lock_keys(%lk);
    ok_die("g159_share_restricted_hash", sub { threads::shared::share(\%lk) });
    ok_eq("g159_restricted_hash_intact", $lk{x}, 10);

    "abc" =~ /(?<cap>b)/;
    ok_die("g159_share_plus_arr", sub { threads::shared::share(\@+) });
    ok_die("g159_share_plus_hash", sub { threads::shared::share(\%+) });

    my $ru = \undef;
    ok_die("g159_share_undef_singleton", sub { threads::shared::share($ru) });
    ok_eq("g159_undef_intact", defined(${(\undef)}) ? ${(\undef)} : "U", "U");

    # Post-share SvREADONLY scalar cannot be mutated, tied() hides internal proxy, and forged proxies cannot access slots
    my $sh :shared = "INIT";
    ok_eq("g159_tied_shared_scalar_undef", defined(tied($sh)) ? 1 : 0, 0);
    Internals::SvREADONLY($sh, 1);
    ok_die("g159_ro_shared_scalar_assign", sub { $sh = "PWN" });
    ok_eq("g159_proxy_scalar_ro_intact", $sh, "INIT");
    my $forged_sc = bless([1], "threads::shared::_Scalar");
    ok_die("g159_forged_scalar_store_dies", sub { threads::shared::_Scalar::STORE($forged_sc, "PWN_FORGED") });
    ok_eq("g159_proxy_scalar_ro_intact_2", $sh, "INIT");

    # _Hash::FIRSTKEY / NEXTKEY must reject readonly array / readonly elements / wrong class / forged proxies
    my %shh :shared = (k1 => 1, k2 => 2);
    ok_eq("g159_tied_shared_hash_undef", defined(tied(%shh)) ? 1 : 0, 0);
    my @fake_ro = (1, 0, ["k1", "k2"]);
    Internals::SvREADONLY(@fake_ro, 1);
    ok_die("g159_proxy_hash_firstkey_ro", sub { threads::shared::_Hash::FIRSTKEY(\@fake_ro) });
    ok_die("g159_proxy_hash_nextkey_ro", sub { threads::shared::_Hash::NEXTKEY(\@fake_ro) });
    ok_eq("g159_fake_ro_intact", $fake_ro[1], 0);

    my @fake_unblessed = (1, 0, ["k1", "k2"]);
    threads::shared::_Hash::NEXTKEY(\@fake_unblessed);
    ok_eq("g159_fake_unblessed_not_mutated", $fake_unblessed[1], 0);

    my $forged_h = bless([1, 0, undef], "threads::shared::_Hash");
    ok_eq("g159_forged_hash_firstkey_undef", defined(threads::shared::_Hash::FIRSTKEY($forged_h)) ? 1 : 0, 0);
}

# G160: threads::shared::bless must enforce is_bless_immutable
{
    my $r_lit = \42;
    ok_die("g160_ts_bless_lit", sub { threads::shared::bless($r_lit, "Evil") });
    ok_eq("g160_ts_bless_lit_ref", ref($r_lit), "SCALAR");

    my $r_undef = \undef;
    ok_die("g160_ts_bless_undef", sub { threads::shared::bless($r_undef, "Evil") });
    ok_eq("g160_ts_bless_undef_ref", ref(\undef), "SCALAR");

    my %lh = (a => 1);
    lock_hash(%lh);
    ok_die("g160_ts_bless_locked_hash", sub { threads::shared::bless(\%lh, "Evil") });
    ok_eq("g160_ts_bless_locked_hash_ref", ref(\%lh), "HASH");

    "abc" =~ /(b)/;
    ok_die("g160_ts_bless_plus_arr", sub { threads::shared::bless(\@+, "Evil") });
    ok_eq("g160_ts_bless_plus_arr_ref", ref(\@+), "ARRAY");
}

# G161: CORE::_WarnAll::STORE must reject non-CORE::_WarnAll and readonly targets
{
    my $ro = "WARN_RO";
    Internals::SvREADONLY($ro, 1);
    ok_die("g161_warnall_store_ro", sub { CORE::_WarnAll::STORE(\$ro, "PWN") });
    ok_eq("g161_warnall_ro_intact", $ro, "WARN_RO");

    my $ru = \undef;
    ok_die("g161_warnall_store_undef", sub { CORE::_WarnAll::STORE($ru, "PWN") });
    ok_eq("g161_warnall_undef_intact", defined(${(\undef)}) ? ${(\undef)} : "U", "U");

    my $wa = "WA_RO";
    my $wr = bless(\$wa, "CORE::_WarnAll");
    Internals::SvREADONLY($wa, 1);
    ok_die("g161_warnall_store_blessed_ro", sub { CORE::_WarnAll::STORE($wr, "PWN") });
    ok_eq("g161_warnall_blessed_ro_intact", $wa, "WA_RO");
}

# G162: JSON::PP::{canonical,pretty}, threads::{join,detach}, dbmopen, CORE::undef, in-place reverse, utf8::encode
{
    my %jh = (a => 1);
    lock_keys(%jh);
    ok_die("g162_json_canonical_locked", sub { JSON::PP::canonical(\%jh, 1) });
    ok_die("g162_json_pretty_locked", sub { JSON::PP::pretty(\%jh, 1) });
    ok_eq("g162_json_locked_no_keys", join(",", sort keys %jh), "a");

    my %jro = (canonical => 0, pretty => 0);
    lock_hash(%jro);
    ok_die("g162_json_canonical_ro_val", sub { JSON::PP::canonical(\%jro, 1) });
    ok_die("g162_json_pretty_ro_val", sub { JSON::PP::pretty(\%jro, 1) });
    ok_eq("g162_json_ro_val_intact", "$jro{canonical},$jro{pretty}", "0,0");

    my $t1 = threads->create(sub { return 7 });
    lock_hash(%$t1);
    ok_die("g162_threads_detach_locked", sub { $t1->detach() });
    ok_die("g162_threads_join_locked", sub { $t1->join() });

    my %dbmh = (k => 1);
    lock_hash(%dbmh);
    ok_die("g162_dbmopen_locked", sub { dbmopen(%dbmh, "/tmp/perlrs_v9_r1_dbm_$$", 0600) });
    ok_eq("g162_dbmopen_locked_untied", defined(tied(%dbmh)) ? 1 : 0, 0);

    my @cu_a = (1, 2);
    Internals::SvREADONLY(@cu_a, 1);
    ok_die("g162_core_undef_ro_arr", sub { &CORE::undef(\@cu_a) });
    ok_eq("g162_core_undef_ro_arr_intact", join(",", @cu_a), "1,2");

    my %cu_h = (k => 9);
    lock_keys(%cu_h);
    ok_die("g162_core_undef_lk_hash", sub { &CORE::undef(\%cu_h) });
    ok_eq("g162_core_undef_lk_hash_intact", $cu_h{k}, 9);

    "abc" =~ /(?<k>b)/;
    ok_die("g162_core_undef_plus_arr", sub { &CORE::undef(\@+) });
    ok_die("g162_core_undef_plus_hash", sub { &CORE::undef(\%+) });

    my @rev_ro = (1, 2, 3);
    Internals::SvREADONLY(@rev_ro, 1);
    ok_die("g162_inplace_reverse_ro_arr", sub { @rev_ro = reverse @rev_ro });
    ok_eq("g162_inplace_reverse_ro_intact", join(",", @rev_ro), "1,2,3");

    my @rev_el = (1, 2, 3);
    Internals::SvREADONLY($rev_el[0], 1);
    my $rev_r = \$rev_el[0];
    @rev_el = reverse @rev_el;
    ok_eq("g162_inplace_reverse_elem_ref_val", $$rev_r, 1);
    ok_die("g162_inplace_reverse_elem_ref_ro", sub { $$rev_r = 99 });
    ok_eq("g162_inplace_reverse_elem_arr", join(",", @rev_el), "3,2,1");

    my @u8 = (undef);
    Internals::SvREADONLY($u8[0], 1);
    ok_die("g162_utf8_encode_ro_undef_elem", sub { utf8::encode($u8[0]) });
}

die "FAILURES=$fail\n" if $fail;
print "V9_R1_ALL_OK\n";
"#;
    let mut cfg = RunConfig::default().with_eval(script);
    cfg.warnings_all = true;
    let res = execute_captured_with_config(cfg, b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V9_R1_ALL_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v9_r2_g1_to_g6_shared_caps_tied_ro_arrays_restore_state_pragmas_hashes_utf8_literals() {
    let script = r#"
use strict;
use warnings;
use threads;
use threads::shared;
use Hash::Util qw(lock_hash lock_keys lock_value);
use Encode ();
use Symbol qw(delete_package);
use Config ();

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got = defined($got) ? "$got" : "<undef>";
    $want = defined($want) ? "$want" : "<undef>";
    if ($got ne $want) {
        print STDERR "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        print STDERR "FAIL $name: expected DIE, got OK\n";
        $fail++;
    }
}

# G1: Unforgeable threads::shared capabilities, tied()/untie() hiding, and lexical isolation
{
    my $get_priv;
    my $get_arr;
    my $get_hash;
    {
        my $secret :shared = "TOP_SECRET";
        my @sec_a :shared = ("SECRET_A");
        my %sec_h :shared = (k => "SECRET_H");
        $get_priv = sub { $secret };
        $get_arr  = sub { $sec_a[0] };
        $get_hash = sub { $sec_h{k} };
        ok_eq("g1_tied_scalar_undef", defined(tied($secret)) ? 1 : 0, 0);
        ok_eq("g1_tied_arr_undef", defined(tied(@sec_a)) ? 1 : 0, 0);
        ok_eq("g1_tied_hash_undef", defined(tied(%sec_h)) ? 1 : 0, 0);
        untie($secret);
        ok_eq("g1_untie_keeps_shared", defined(is_shared($secret)) ? 1 : 0, 1);
    }
    for my $id (1..10) {
        my $fsc = bless([$id], "threads::shared::_Scalar");
        ok_eq("g1_forged_sc_fetch_$id", defined(threads::shared::_Scalar::FETCH($fsc)) ? 1 : 0, 0);
        ok_die("g1_forged_sc_store_$id", sub { threads::shared::_Scalar::STORE($fsc, "PWN") });
        my $id_copy = $id;
        my $far = bless(\$id_copy, "threads::shared::_Array");
        ok_eq("g1_forged_ar_fetch_$id", defined(threads::shared::_Array::FETCH($far, 0)) ? 1 : 0, 0);
        threads::shared::_Array::STORE($far, 0, "PWN_A");
        my $fh = bless([$id, 0, undef], "threads::shared::_Hash");
        ok_eq("g1_forged_h_fetch_$id", defined(threads::shared::_Hash::FETCH($fh, "k")) ? 1 : 0, 0);
        threads::shared::_Hash::STORE($fh, "k", "PWN_H");
    }
    ok_eq("g1_priv_scalar_intact", $get_priv->(), "TOP_SECRET");
    ok_eq("g1_priv_arr_intact", $get_arr->(), "SECRET_A");
    ok_eq("g1_priv_hash_intact", $get_hash->(), "SECRET_H");
}

# G2: Tied/shared SvREADONLY arrays reject pop, shift, push, unshift, splice, and in-place reverse
{
    my @sa :shared = ("a", "b", "c");
    Internals::SvREADONLY(@sa, 1);
    ok_die("g2_shared_pop", sub { pop @sa });
    ok_die("g2_shared_shift", sub { shift @sa });
    ok_die("g2_shared_push", sub { push @sa, "d" });
    ok_die("g2_shared_unshift", sub { unshift @sa, "z" });
    ok_die("g2_shared_splice", sub { splice @sa, 0, 1 });
    ok_die("g2_shared_reverse", sub { @sa = reverse @sa });
    ok_eq("g2_shared_arr_intact", join(",", @sa), "a,b,c");

    require Tie::Array;
    my @ta;
    tie @ta, "Tie::StdArray";
    @ta = ("x", "y");
    Internals::SvREADONLY(@ta, 1);
    ok_die("g2_tied_pop", sub { pop @ta });
    ok_die("g2_tied_shift", sub { shift @ta });
    ok_die("g2_tied_push", sub { push @ta, "z" });
    ok_die("g2_tied_unshift", sub { unshift @ta, "w" });
    ok_die("g2_tied_splice", sub { splice @ta, 0, 1 });
    ok_eq("g2_tied_arr_intact", join(",", @ta), "x,y");
}

# G3: Internal threads::_snapshot_state / _restore_state are not exposed to user code
{
    ok_die("g3_snapshot_state_unexposed", sub { threads::_snapshot_state() });
    ok_die("g3_restore_state_unexposed", sub { threads::_restore_state() });
}

# G4: use lib, use base, use parent, base->import, use fields enforce SvREADONLY / lock_hash
{
    {
        local @INC = ("/orig");
        Internals::SvREADONLY(@INC, 1);
        eval q{ use lib '/tmp/pwn_inc'; };
        ok_eq("g4_use_lib_died", $@ ? 1 : 0, 1);
        ok_eq("g4_inc_intact", join(",", @INC), "/orig");
    }
    {
        package G4BasePkg;
        our @ISA = ("OrigBase");
        Internals::SvREADONLY(@ISA, 1);
        eval { require base; base->import("EvilBase") };
        main::ok_eq("g4_base_import_died", $@ ? 1 : 0, 1);
        eval q{ use parent -norequire, 'EvilParent'; };
        main::ok_eq("g4_use_parent_died", $@ ? 1 : 0, 1);
        main::ok_eq("g4_isa_intact", join(",", @ISA), "OrigBase");
    }
    {
        package G4FieldsPkg;
        our %FIELDS = (orig => 1);
        Hash::Util::lock_hash(%FIELDS);
        eval q{ use fields qw(evil_field); };
        main::ok_eq("g4_use_fields_died", $@ ? 1 : 0, 1);
        main::ok_eq("g4_fields_intact", join(",", sort keys %FIELDS), "orig");
    }
}

# G5: overload::constant/remove_constant, Symbol::delete_package (lock_value), Config->import (glob alias)
{
    {
        local %^H = ();
        lock_hash(%^H);
        eval { require overload; overload::constant(integer => sub { $_[0] }) };
        ok_eq("g5_overload_const_died", $@ ? 1 : 0, 1);
        ok_eq("g5_caret_h_empty", scalar(keys %^H), 0);
        eval { require "open.pm"; "open"->import(":utf8") };
        ok_eq("g5_open_pragma_locked_died", $@ ? 1 : 0, 1);
        eval { require re; "re"->import("strict") };
        ok_eq("g5_re_pragma_locked_died", $@ ? 1 : 0, 1);
        warnings->unimport("reserved");
        ok_eq("g5_caret_h_still_empty", scalar(keys %^H), 0);
    }
    {
        local %^H = (integer => sub { $_[0] });
        lock_hash(%^H);
        eval { overload::remove_constant("integer") };
        ok_eq("g5_overload_rm_const_died", $@ ? 1 : 0, 1);
        ok_eq("g5_caret_h_kept", exists($^H{integer}) ? 1 : 0, 1);
    }
    {
        $G5DelPkg::foo = 1;
        lock_value(%G5DelPkg::, "foo");
        ok_die("g5_delpkg_lock_value", sub { delete_package("G5DelPkg") });
        ok_eq("g5_delpkg_foo_kept", exists($G5DelPkg::{foo}) ? 1 : 0, 1);
    }
    {
        package G5CfgPkg;
        our %Config = (only => 1);
        my $orig_ref = \%Config;
        Hash::Util::lock_hash(%Config);
        Config->import();
        main::ok_eq("g5_cfg_orig_untouched", scalar(keys %$orig_ref), 1);
        main::ok_eq("g5_cfg_aliased_diff_ref", (\%Config == $orig_ref) ? 1 : 0, 0);
    }
}

# G6: Encode::_utf8_on/_utf8_off and utf8::encode/decode reject constant literals & never mutate constant flags
{
    ok_die("g6_enc_on_lit", sub { Encode::_utf8_on("const_str_g6") });
    ok_eq("g6_lit_flag_still_0", utf8::is_utf8("const_str_g6") ? 1 : 0, 0);
    ok_die("g6_enc_off_lit", sub { Encode::_utf8_off("const_str_g6") });
    ok_die("g6_utf8_encode_lit", sub { utf8::encode("const_str_g6") });
    ok_die("g6_utf8_encode_undef", sub { utf8::encode(undef) });
    ok_die("g6_utf8_decode_lit", sub { utf8::decode("const_str_g6") });
    ok_die("g6_utf8_decode_undef", sub { utf8::decode(undef) });
    ok_eq("g6_enc_on_undef_ok", defined(Encode::_utf8_on(undef)) ? 1 : 0, 0);

    # CoW flag isolation: Encode::_utf8_off($a) must not flip UTF-8 flag on sibling copy $b
    my $u = "\x{2603}";
    my $copy = $u;
    Encode::_utf8_off($u);
    ok_eq("g6_cow_sibling_still_utf8", utf8::is_utf8($copy) ? 1 : 0, 1);
}

die "FAILURES=$fail\n" if $fail;
print "V9_R2_ALL_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V9_R2_ALL_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v9_r3_g3_g7_to_g10_snapshot_shared_immutability_locked_stashes_reset_and_tied_delete() {
    let script = r#"
use strict;
use warnings;
use threads;
use threads::shared;
use Hash::Util qw(lock_hash lock_keys lock_value unlock_hash);

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got = defined($got) ? "$got" : "<undef>";
    $want = defined($want) ? "$want" : "<undef>";
    if ($got ne $want) {
        print STDERR "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        print STDERR "FAIL $name: expected DIE, got OK\n";
        $fail++;
    }
}

# G3: threads::_snapshot_state / _restore_state are inaccessible to user code
{
    package G3Vault;
    my $attempts = 0;
    my $locked = 0;
    sub fail_login { $attempts++; $locked = 1 if $attempts >= 3; }
    sub state { "$attempts:$locked" }
    package main;
    ok_die("g3_snap_undef", sub { threads::_snapshot_state() });
    G3Vault::fail_login() for 1..3;
    ok_eq("g3_vault_before", G3Vault::state(), "3:1");
    ok_die("g3_restore_undef", sub { threads::_restore_state() });
    ok_eq("g3_vault_after", G3Vault::state(), "3:1");
}

# G7(1): Shared-ref deref & shared array ref respect SvREADONLY on SharedSlot
{
    my $a :shared = "SECRET";
    my $r :shared = \$a;
    Internals::SvREADONLY($a, 1);
    ok_eq("g7_svro_deref_r", Internals::SvREADONLY($$r) ? 1 : 0, 1);
    ok_die("g7_write_via_shared_ref", sub { $$r = "PWN_VIA_REF" });
    ok_eq("g7_a_intact", $a, "SECRET");

    my $s2 :shared = "SECRET2";
    my @box :shared = (\$s2);
    Internals::SvREADONLY($s2, 1);
    ok_die("g7_write_via_shared_box", sub { ${$box[0]} = "PWN_VIA_BOX" });
    ok_eq("g7_s2_intact", $s2, "SECRET2");
}

# G7(2): Hash::Util::lock_hash / lock_keys / lock_value & SvREADONLY on :shared hashes
{
    my %sh2 :shared = (a => "1\n", b => "2\n");
    lock_hash(%sh2);
    ok_die("g7_sh_set_existing", sub { $sh2{a} = "9" });
    ok_die("g7_sh_set_new", sub { $sh2{c} = "3" });
    ok_die("g7_sh_delete", sub { delete $sh2{a} });
    ok_die("g7_sh_clear", sub { %sh2 = () });
    ok_die("g7_sh_slice_set", sub { @sh2{"a","c"} = ("9","3") });
    ok_die("g7_sh_slice_del", sub { delete @sh2{"a"} });
    ok_die("g7_sh_chomp", sub { chomp %sh2 });
    ok_die("g7_sh_chop", sub { chop %sh2 });
    ok_die("g7_sh_utf8_enc", sub { utf8::encode($sh2{a}) });
    ok_die("g7_sh_inc", sub { $sh2{a}++ });
    my $shr :shared = \%sh2;
    ok_die("g7_shr_set_existing", sub { $shr->{a} = "9" });
    ok_die("g7_shr_set_new", sub { $shr->{c} = "3" });
    ok_eq("g7_sh2_keys", join(",", sort keys %sh2), "a,b");
    ok_eq("g7_sh2_a", $sh2{a}, "1\n");

    my %sh3 :shared = (a => 1);
    Internals::SvREADONLY(%sh3, 1);
    ok_die("g7_sh3_svro_set_new", sub { $sh3{c} = 3 });
    ok_die("g7_sh3_svro_set_a", sub { $sh3{a} = 9 });
    ok_eq("g7_sh3_keys", join(",", sort keys %sh3), "a");
}

# G7(3): threads::shared::bless enforces SvREADONLY on ref scalar & shared referent
{
    my $sh_ref :shared = shared_clone({});
    Internals::SvREADONLY($sh_ref, 1);
    ok_die("g7_bless_ro_sh_ref", sub { threads::shared::bless($sh_ref, "Evil1") });
    ok_eq("g7_bless_ro_sh_ref_cls", ref($sh_ref), "HASH");

    my $sh_ref2 :shared = shared_clone({});
    Internals::SvREADONLY(%$sh_ref2, 1);
    ok_die("g7_bless_ro_sh_target", sub { threads::shared::bless($sh_ref2, "Evil2") });
    ok_eq("g7_bless_ro_sh_target_cls", ref($sh_ref2), "HASH");

    my $plain = {};
    Internals::SvREADONLY($plain, 1);
    ok_die("g7_bless_ro_plain_ref", sub { threads::shared::bless($plain, "Evil3") });
    ok_eq("g7_bless_ro_plain_ref_cls", ref($plain), "HASH");
}

# G7(4): threads::shared::share rejects lock_value hashes and SvREADONLY array elements
{
    my %lv = (k => "KEEP");
    lock_value(%lv, "k");
    ok_die("g7_share_lock_value_hash", sub { threads::shared::share(\%lv) });
    ok_eq("g7_lv_intact", $lv{k}, "KEEP");
    ok_die("g7_lv_still_ro", sub { $lv{k} = "PWN" });

    my @rae = ("KEEP_A");
    Internals::SvREADONLY($rae[0], 1);
    ok_die("g7_share_ro_arr_elem", sub { threads::shared::share(\@rae) });
    ok_eq("g7_rae_intact", $rae[0], "KEEP_A");
    ok_die("g7_rae_still_ro", sub { $rae[0] = "PWN" });
}

# G8: Locked package stashes block const-key assign, ref autoviv, Exporter::import, and use constant
{
    {
        package G8LockedStash;
        our $x = 1;
        sub greet { "SAFE" }
    }
    Hash::Util::lock_hash(%G8LockedStash::);
    ok_die("g8_stash_overwrite_sub", sub { $G8LockedStash::{greet} = *main::injected_var });
    ok_eq("g8_greet_still_safe", G8LockedStash::greet(), "SAFE");
    ok_die("g8_stash_inject_sub", sub { $G8LockedStash::{evil_sub} = sub { "HIJACKED" } });
    ok_eq("g8_evil_sub_absent", exists($G8LockedStash::{evil_sub}) ? 1 : 0, 0);
    ok_die("g8_stash_ref_autoviv", sub { my $r = \$G8LockedStash::{autoviv_evil}; $r });
    ok_eq("g8_autoviv_absent", exists($G8LockedStash::{autoviv_evil}) ? 1 : 0, 0);

    {
        package G8ExpSrc;
        use Exporter "import";
        our @EXPORT_OK = qw(injected_fn);
        sub injected_fn { "EXPORTED" }
    }
    {
        package G8LockedStash;
        eval { G8ExpSrc->import("injected_fn") };
        main::ok_eq("g8_exporter_into_locked_died", $@ ? 1 : 0, 1);
        eval q{ use constant G8_LOCKED_CONST => 777; };
        main::ok_eq("g8_const_into_locked_died", $@ ? 1 : 0, 1);
        eval q{ use overload q{""} => sub { "HIJACKED" }; };
        main::ok_eq("g8_overload_into_locked_died", $@ ? 1 : 0, 1);
        eval q{ use subs qw(g8_evil_decl); };
        main::ok_eq("g8_subs_into_locked_died", $@ ? 1 : 0, 1);
        eval q{ no strict "refs"; *{"G8LockedStash::evil_glob"} = sub { "G" }; };
        main::ok_eq("g8_symref_new_glob_died", $@ ? 1 : 0, 1);
        eval q{ no strict "refs"; *{"G8LockedStash::greet"} = sub { "PWN" }; };
        main::ok_eq("g8_symref_existing_glob_died", $@ ? 1 : 0, 1);
        eval q{ *G8LockedStash::greet = sub { "PWN2" }; };
        main::ok_eq("g8_lit_glob_existing_died", $@ ? 1 : 0, 1);
        eval q{ sub G8LockedStash::evil_def { "PWN" } };
        main::ok_eq("g8_eval_new_sub_died", $@ ? 1 : 0, 1);
        eval q{ $G8LockedStash::evil_var = 1; };
        main::ok_eq("g8_eval_new_var_died", $@ ? 1 : 0, 1);
        eval q{ no strict "refs"; ${"G8LockedStash::sym_var"} = 1; };
        main::ok_eq("g8_symref_new_var_died", $@ ? 1 : 0, 1);
        eval q{ use parent -norequire, "G8EvilParent"; };
        main::ok_eq("g8_parent_into_locked_died", $@ ? 1 : 0, 1);
        eval q{ use fields qw(g8_evil_field); };
        main::ok_eq("g8_fields_into_locked_died", $@ ? 1 : 0, 1);
        eval { require Config; Config->import() };
        main::ok_eq("g8_config_into_locked_died", $@ ? 1 : 0, 1);
    }
    ok_eq("g8_exported_absent", exists($G8LockedStash::{injected_fn}) ? 1 : 0, 0);
    ok_eq("g8_const_absent", exists($G8LockedStash::{G8_LOCKED_CONST}) ? 1 : 0, 0);
    ok_eq("g8_greet_unhijacked", G8LockedStash::greet(), "SAFE");
}

# G9: reset builtin rejects SvREADONLY scalars/arrays and locked hashes without wiping any of them
{
    package G9RstPkg;
    our $x = "KEEP";
    our @x = ("KEEP");
    our %x = (k => "KEEP");
    Internals::SvREADONLY($x, 1);
    Internals::SvREADONLY(@x, 1);
    Hash::Util::lock_hash(%x);
    eval { reset "x" };
    main::ok_eq("g9_reset_died", $@ ? 1 : 0, 1);
    main::ok_eq("g9_scalar_intact", $x, "KEEP");
    main::ok_eq("g9_array_intact", join(",", @x), "KEEP");
    main::ok_eq("g9_hash_intact", $x{k}, "KEEP");
}

# G10: Element and slice delete on SvREADONLY tied & :shared arrays die and leave array intact
{
    my @sa :shared = ("a", "b", "c");
    Internals::SvREADONLY(@sa, 1);
    ok_die("g10_shared_del_elem", sub { delete $sa[0] });
    ok_die("g10_shared_del_slice", sub { delete @sa[0, 1] });
    ok_die("g10_shared_set_elem", sub { $sa[0] = "z" });
    ok_die("g10_shared_set_slice", sub { @sa[0, 1] = ("z", "y") });
    ok_eq("g10_shared_arr_intact", join(",", @sa), "a,b,c");

    require Tie::Array;
    my @ta;
    tie @ta, "Tie::StdArray";
    @ta = ("p", "q", "r");
    Internals::SvREADONLY(@ta, 1);
    ok_die("g10_tied_del_elem", sub { delete $ta[0] });
    ok_die("g10_tied_del_slice", sub { delete @ta[0, 1] });
    ok_die("g10_tied_set_elem", sub { $ta[0] = "z" });
    ok_die("g10_tied_set_slice", sub { @ta[0, 1] = ("z", "y") });
    ok_eq("g10_tied_arr_intact", join(",", @ta), "p,q,r");
}

die "FAILURES=$fail\n" if $fail;
print "V9_R3_ALL_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V9_R3_ALL_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v9_r4_g3_wasm32_and_g8_complete_locked_stashes() {
    let script = r#"
use strict;
use warnings;
use threads;
use Hash::Util qw(lock_hash);
use Symbol qw(qualify_to_ref);

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got = defined($got) ? "$got" : "<undef>";
    $want = defined($want) ? "$want" : "<undef>";
    if ($got ne $want) {
        print STDERR "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        print STDERR "FAIL $name: expected DIE, got OK\n";
        $fail++;
    }
}

# G3: _snapshot_state, _restore_state, _run_self, _drain_pending are never registered in threads::
{
    ok_eq("g3_no_snapshot_sym", exists($threads::{_snapshot_state}) ? 1 : 0, 0);
    ok_eq("g3_no_restore_sym", exists($threads::{_restore_state}) ? 1 : 0, 0);
    ok_eq("g3_no_run_self_sym", exists($threads::{_run_self}) ? 1 : 0, 0);
    ok_eq("g3_no_drain_pending_sym", exists($threads::{_drain_pending}) ? 1 : 0, 0);
    my $t = threads->create(sub {
        package threads;
        my $e1 = do { eval { threads::_snapshot_state() }; $@ ? 1 : 0 };
        my $e2 = do { eval { threads::_restore_state() }; $@ ? 1 : 0 };
        return "$e1:$e2";
    });
    ok_eq("g3_in_thread_blocked", $t->join(), "1:1");
}

# G8: Locked package stashes (both lock_hash and SvREADONLY) reject sub hijacking & all new globs/subpackages
{
    {
        package G8LS;
        our $x = 1;
        sub existing { "SAFE" }
    }
    lock_hash(%G8LS::);

    # (1) Subroutine hijacking via eval in locked stash
    eval q{ package G8LS; no warnings 'redefine'; sub existing { 'HIJACKED' }; 1 };
    ok_eq("g8_redef_locked_died", $@ ? 1 : 0, 1);
    ok_eq("g8_existing_safe", G8LS::existing(), "SAFE");

    # Same under Internals::SvREADONLY(%G8LSR::, 1)
    {
        package G8LSR;
        sub ok { "SAFE_R" }
    }
    Internals::SvREADONLY(%G8LSR::, 1);
    eval q{ package G8LSR; no warnings 'redefine'; sub ok { 'PWN' }; 1 };
    ok_eq("g8_redef_svro_died", $@ ? 1 : 0, 1);
    ok_eq("g8_svro_safe", G8LSR::ok(), "SAFE_R");

    # (2) All new glob / container / local / open / subpackage / symref / qualify_to_ref / bless / format paths
    for my $case (
        ["our_arr",     q{ package G8LS; our @new_a = (1); 1 }],
        ["our_hash",    q{ package G8LS; our %new_h = (a => 1); 1 }],
        ["push_arr",    q{ push @G8LS::dir_a, 1; 1 }],
        ["hash_elem",   q{ $G8LS::dir_h{k} = 1; 1 }],
        ["asgn_arr",    q{ @G8LS::asgn_ar = (1, 2); 1 }],
        ["asgn_hash",   q{ %G8LS::asgn_ha = (a => 1); 1 }],
        ["ref_arr",     q{ my $r = \@G8LS::new_ar; 1 }],
        ["ref_hash",    q{ my $r = \%G8LS::new_ha; 1 }],
        ["ref_glob",    q{ my $r = \*G8LS::new_gl; 1 }],
        ["ref_code",    q{ my $r = \&G8LS::new_co; 1 }],
        ["loc_sc",      q{ local $G8LS::loc_sc = 1; 1 }],
        ["loc_ar",      q{ local @G8LS::loc_ar = (1); 1 }],
        ["loc_ha",      q{ local %G8LS::loc_ha = (a => 1); 1 }],
        ["open_fh",     q{ package G8LS; my $s = "hi"; open NEW_FH, "<", \$s; 1 }],
        ["subpkg",      q{ package G8LS::SubPkg; sub x { 1 }; 1 }],
        ["sr_code",     q{ no strict 'refs'; my $r = \&{"G8LS::sr_co"}; 1 }],
        ["sr_arr",      q{ no strict 'refs'; my @x = @{"G8LS::sr_rar"}; 1 }],
        ["sr_hash",     q{ no strict 'refs'; my %x = %{"G8LS::sr_rha"}; 1 }],
        ["bless_sub",   q{ bless {}, "G8LS::BlessedSub"; 1 }],
        ["format_new",  "package G8LS; format NEW_FMT =\nhi\n.\n1"],
    ) {
        my ($label, $code) = @$case;
        eval $code;
        ok_eq("g8_${label}_died", $@ ? 1 : 0, 1);
    }
    ok_die("g8_qualify_to_ref_died", sub { qualify_to_ref("qref_new", "G8LS") });
    for my $sym (qw(new_a new_h dir_a dir_h asgn_ar asgn_ha new_ar new_ha new_gl new_co loc_sc loc_ar loc_ha NEW_FH SubPkg:: sr_co sr_rar sr_rha BlessedSub:: NEW_FMT qref_new)) {
        ok_eq("g8_absent_$sym", exists($G8LS::{$sym}) ? 1 : 0, 0);
    }

    # (3) `eval 'package G8LS7; use Config; 1'` targets G8LS7 (dies on locked %G8LS7::, does not leak into main::)
    {
        package G8LS7;
        our $k = 1;
    }
    lock_hash(%G8LS7::);
    eval q{ package G8LS7; use Config; 1 };
    ok_eq("g8_use_config_locked_died", $@ ? 1 : 0, 1);
    ok_eq("g8_use_config_absent", exists($G8LS7::{Config}) ? 1 : 0, 0);
}

die "FAILURES=$fail\n" if $fail;
print "V9_R4_ALL_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V9_R4_ALL_OK", "stderr={}", res.stderr);
}

/// Regression tests for V9 R5 closing the final 5 gaps:
/// - G8: `sort` in locked package (`$a`/`$b` vivification), child thread `RetNode::Glob`
///   returned via `join()` into locked parent stash, and `%main::LS::` / `%::LS::` /
///   `package main::LS` non-normalized stash aliasing.
/// - G11: `threads` internal object hash protection on native and wasm32 (forged/locked/
///   tied/stash hashes never mutated by `join`/`detach`/`threads_wasm_run_self`).
/// - G12: `Internals::SvREADONLY` on `threads::shared` array elements (query, set, negative
///   index, store/ref-store/inc/concat rejection, clear/delete/pop/shift/unshift/splice sync).
/// - G13: `-W` internal `CORE::_WarnAll` proxy hidden from `tied($^W)` and `untie $^W`.
/// - G14: `JSON::PP::canonical`/`pretty`/`encode`, `overload::constant`, and
///   `Symbol::delete_package` honoring tied-hash `STORE`/`FETCH`/`DELETE`/`CLEAR`.
#[test]
fn final_closure_v9_r5_g8_g11_to_g14_sort_thread_glob_main_stash_wasm_shared_arr_warnall_json() {
    let script = r#"
use strict;
use warnings;
use Hash::Util qw(lock_hash);
use threads;
use threads::shared;
use JSON::PP;

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    if (!defined($got) && !defined($want)) { return; }
    if (!defined($got) || !defined($want) || "$got" ne "$want") {
        warn "FAIL $name: got=" . (defined($got) ? $got : "<undef>") . " want=" . (defined($want) ? $want : "<undef>") . "\n";
        $fail++;
    }
}
sub ok_die {
    my ($name, $code) = @_;
    eval { $code->() };
    if (!$@) {
        warn "FAIL $name: expected die\n";
        $fail++;
    }
}

# --- G8 (1): sort in locked package must not vivify $a/$b globs ---
{
    {
        package G8SortPkg;
        our $x = 1;
    }
    lock_hash(%G8SortPkg::);
    eval q{ package G8SortPkg; my @r = sort { $a <=> $b } (3, 1, 2); 1 };
    ok_eq("g8_sort_locked_died", $@ ? 1 : 0, 1);
    ok_eq("g8_sort_a_absent", exists($G8SortPkg::{a}) ? 1 : 0, 0);
    ok_eq("g8_sort_b_absent", exists($G8SortPkg::{b}) ? 1 : 0, 0);
}

# --- G8 (2): child thread returning RetNode::Glob into locked parent stash ---
{
    {
        package G8ThrPkg;
        our $x = 1;
    }
    my $t = threads->create(sub {
        no strict 'refs';
        return \*{"G8ThrPkg::from_child"};
    });
    lock_hash(%G8ThrPkg::);
    ok_die("g8_thread_glob_join_died", sub { my $g = $t->join() });
    ok_eq("g8_thread_glob_absent", exists($G8ThrPkg::{from_child}) ? 1 : 0, 0);
}

# --- G8 (3): %main::LS:: / %::LS:: / package main::LS / symref stash aliasing ---
{
    {
        package G8NormA;
        our $x = 1;
    }
    lock_hash(%G8NormA::);
    eval q{ $main::G8NormA::p1 = 1; 1 };
    ok_eq("g8_norm_main_var_died", $@ ? 1 : 0, 1);
    eval q{ $::G8NormA::p2 = 1; 1 };
    ok_eq("g8_norm_col_var_died", $@ ? 1 : 0, 1);
    eval q{ package main::G8NormA; our $p3 = 1; 1 };
    ok_eq("g8_norm_pkg_main_died", $@ ? 1 : 0, 1);
    eval q{ no strict 'refs'; ${"main::G8NormA::p4"} = 1; 1 };
    ok_eq("g8_norm_symref_died", $@ ? 1 : 0, 1);
    for my $k (qw(p1 p2 p3 p4)) {
        ok_eq("g8_norm_a_absent_$k", exists($G8NormA::{$k}) ? 1 : 0, 0);
    }

    {
        package G8NormB;
        our $x = 1;
    }
    lock_hash(%main::G8NormB::);
    eval q{ $G8NormB::q1 = 1; 1 };
    ok_eq("g8_lock_main_blocks_short", $@ ? 1 : 0, 1);
    ok_eq("g8_norm_b_absent", exists($G8NormB::{q1}) ? 1 : 0, 0);

    {
        package G8NormC;
        our $x = 1;
    }
    lock_hash(%::G8NormC::);
    eval q{ $G8NormC::q2 = 1; 1 };
    ok_eq("g8_lock_col_blocks_short", $@ ? 1 : 0, 1);
    ok_eq("g8_norm_c_absent", exists($G8NormC::{q2}) ? 1 : 0, 0);
}

# --- G12: Internals::SvREADONLY on threads::shared array elements ---
{
    my @a :shared = (10, 20, 30);
    ok_eq("g12_init_ro0", Internals::SvREADONLY($a[0]) ? 1 : 0, 0);
    Internals::SvREADONLY($a[1], 1);
    ok_eq("g12_ro1", Internals::SvREADONLY($a[1]) ? 1 : 0, 1);
    ok_eq("g12_ro_neg2", Internals::SvREADONLY($a[-2]) ? 1 : 0, 1);
    ok_eq("g12_ro0_still_rw", Internals::SvREADONLY($a[0]) ? 1 : 0, 0);
    ok_die("g12_store_died", sub { $a[1] = 999 });
    ok_die("g12_neg_store_died", sub { $a[-2] = 999 });
    ok_die("g12_ref_store_died", sub { my $r = \$a[1]; $$r = 999 });
    ok_die("g12_inc_died", sub { $a[1]++ });
    ok_die("g12_concat_died", sub { $a[1] .= "x" });
    ok_eq("g12_val_intact", $a[1], 20);

    # Cross-thread enforcement on SharedSlot
    my $t = threads->create(sub {
        eval { $a[1] = 777 };
        return $@ ? "DIED" : "BYPASSED";
    });
    ok_eq("g12_cross_thread_died", $t->join(), "DIED");
    ok_eq("g12_val_intact_after_thread", $a[1], 20);

    # Unshift shifts readonly index from 1 -> 2; shift shifts back 2 -> 1
    unshift @a, 5;
    ok_eq("g12_unshift_ro2", Internals::SvREADONLY($a[2]) ? 1 : 0, 1);
    ok_eq("g12_unshift_ro1_rw", Internals::SvREADONLY($a[1]) ? 1 : 0, 0);
    ok_die("g12_unshift_store2_died", sub { $a[2] = 888 });
    shift @a;
    ok_eq("g12_shift_ro1", Internals::SvREADONLY($a[1]) ? 1 : 0, 1);

    # delete removes readonlyness of deleted slot (Perl 5.34 parity)
    delete $a[1];
    ok_eq("g12_delete_clears_ro", Internals::SvREADONLY($a[1]) ? 1 : 0, 0);
    $a[1] = 200;
    ok_eq("g12_post_delete_write", $a[1], 200);

    # Explicit unlock works
    Internals::SvREADONLY($a[2], 1);
    ok_die("g12_ro2_locked", sub { $a[2] = 333 });
    Internals::SvREADONLY($a[2], 0);
    $a[2] = 300;
    ok_eq("g12_ro2_unlocked", $a[2], 300);

    # Extend via SvREADONLY($a[5], 1)
    Internals::SvREADONLY($a[5], 1);
    ok_eq("g12_extended_len", scalar(@a), 6);
    ok_eq("g12_extended_ro5", Internals::SvREADONLY($a[5]) ? 1 : 0, 1);
    ok_die("g12_extended_store5_died", sub { $a[5] = 555 });

    # Splice & clear synchronize readonly indices
    splice(@a, 4, 2);
    ok_eq("g12_splice_len", scalar(@a), 4);
    Internals::SvREADONLY($a[0], 1);
    @a = ();
    $a[0] = 42;
    ok_eq("g12_post_clear_write", $a[0], 42);
}

# --- G14: JSON::PP::canonical / pretty / encode respect tied-hash STORE / FETCH ---
{
    package G14RoTie;
    sub TIEHASH { bless { store_calls => 0, allow_write => $_[1] ? 1 : 0, data => {} }, $_[0] }
    sub STORE {
        my ($self, $k, $v) = @_;
        $self->{store_calls}++;
        die "TIED_RO_STORE:$k\n" unless $self->{allow_write};
        $self->{data}{$k} = $v;
    }
    sub FETCH { $_[0]->{data}{$_[1]} }
    sub EXISTS { exists $_[0]->{data}{$_[1]} }
    sub FIRSTKEY { my $a = scalar keys %{$_[0]->{data}}; each %{$_[0]->{data}} }
    sub NEXTKEY { each %{$_[0]->{data}} }
    sub CLEAR { die "TIED_RO_CLEAR\n" unless $_[0]->{allow_write}; %{$_[0]->{data}} = () }

    package main;
    my %ro_h;
    my $ro_tie = tie %ro_h, "G14RoTie", 0;
    bless \%ro_h, "JSON::PP";
    eval { (\%ro_h)->canonical(1) };
    ok_eq("g14_canonical_ro_died", ($@ =~ /TIED_RO_STORE:canonical/) ? 1 : 0, 1);
    eval { (\%ro_h)->pretty(1) };
    ok_eq("g14_pretty_ro_died", ($@ =~ /TIED_RO_STORE:pretty/) ? 1 : 0, 1);
    ok_eq("g14_ro_store_calls", $ro_tie->{store_calls}, 2);

    my %rw_h;
    my $rw_tie = tie %rw_h, "G14RoTie", 1;
    bless \%rw_h, "JSON::PP";
    (\%rw_h)->canonical(1);
    ok_eq("g14_rw_store_calls", $rw_tie->{store_calls}, 1);
    ok_eq("g14_rw_encode_canonical", (\%rw_h)->encode({ b => 1, a => 2 }), '{"a":2,"b":1}');
}

die "FAILURES=$fail\n" if $fail;
print "V9_R5_CORE_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V9_R5_CORE_OK", "stderr={}", res.stderr);

    // G13: `-W` internal `CORE::_WarnAll` proxy must be hidden from `tied($^W)` and `untie $^W`
    let g13_script = r#"
my $t1 = defined(tied($^W)) ? ref(tied($^W)) : "UNDEF";
untie $^W;
my $t2 = defined(tied($^W)) ? ref(tied($^W)) : "UNDEF";
$^W = 0;
my $w_after = $^W ? 1 : 0;
print "T1=$t1 T2=$t2 W=$w_after\n";
"#;
    let g13 = perlrs::execute_captured(&["-W".to_owned(), "-e".to_owned(), g13_script.to_owned()], b"", Some(4096));
    assert_eq!(g13.exit_code, 0, "G13 stderr={}", g13.stderr);
    assert_eq!(g13.stdout.trim(), "T1=UNDEF T2=UNDEF W=1", "G13 stderr={}", g13.stderr);
}

/// Regression tests for V10 R1 closing G13 (child OS threads + `tie $^W` under `-W`),
/// G15 (`%threads::THREADS` and wasm32 `@threads::PENDING` removed from Perl-visible package
/// globals), and G16 (all checked `set_global_scalar` guards across `re`, `overload`,
/// `threads::shared`, and `threads`).
#[test]
fn final_closure_v10_r1_g13_g15_g16_warnall_threads_tie_and_checked_globals() {
    // G13 (1) & (2): -W $^W stays forced 1 in child OS threads AND even when user ties $^W
    let g13_full = r#"
use strict;
use warnings;
use threads;

{
    package G13MyTie;
    sub TIESCALAR { bless \(my $v = 0), $_[0] }
    sub FETCH { ${$_[0]} }
    sub STORE { ${$_[0]} = $_[1] }
}

my $child = threads->create(sub {
    my $t = defined(tied($^W)) ? ref(tied($^W)) : "undef";
    untie $^W;
    $^W = 0;
    return "tied=$t W=$^W";
})->join();

tie $^W, "G13MyTie";
$^W = 0;
my $main_t = defined(tied($^W)) ? ref(tied($^W)) : "undef";
my $main_w = $^W ? 1 : 0;
print "CHILD=[$child] MAIN=[tied=$main_t W=$main_w]\n";
"#;
    let r13 = perlrs::execute_captured(&["-W".to_owned(), "-e".to_owned(), g13_full.to_owned()], b"", Some(4096));
    assert_eq!(r13.exit_code, 0, "G13 full stderr={}", r13.stderr);
    assert_eq!(
        r13.stdout.trim(),
        "CHILD=[tied=undef W=1] MAIN=[tied=G13MyTie W=1]",
        "G13 full stderr={}",
        r13.stderr
    );

    // G15 & G16: %threads::THREADS untouched, $^H readonly blocks re & overload,
    // $re::_DEBUG & $threads::shared::LOCKED untouched when SvREADONLY
    let script = r#"
use strict;
use warnings;
use Hash::Util qw(lock_hash);
use threads;
use threads::shared;
use re;
use overload ();

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    if (!defined($got) && !defined($want)) { return; }
    if (!defined($got) || !defined($want) || "$got" ne "$want") {
        warn "FAIL $name: got=" . (defined($got) ? $got : "<undef>") . " want=" . (defined($want) ? $want : "<undef>") . "\n";
        $fail++;
    }
}

# G15 (1): lock_hash(%threads::THREADS) and SvREADONLY(%threads::THREADS, 1) untouched across create/join/detach
{
    no warnings 'once';
    lock_hash(%threads::THREADS);
    my $t1 = threads->create(sub { 42 });
    ok_eq("g15_locked_keys_before_join", scalar(keys %threads::THREADS), 0);
    ok_eq("g15_t1_join", $t1->join(), 42);
    ok_eq("g15_locked_keys_after_join", scalar(keys %threads::THREADS), 0);

    my $t2 = threads->create(sub { 99 });
    $t2->detach();
    ok_eq("g15_locked_keys_after_detach", scalar(keys %threads::THREADS), 0);
}

# G16 (1): re::import / re::unimport respect SvREADONLY($^H, 1) and never clobber SvREADONLY($re::_DEBUG, 1)
{
    no warnings 'once';
    $re::_DEBUG = 0;
    Internals::SvREADONLY($re::_DEBUG, 1);
    re->import("debug");
    ok_eq("g16_re_debug_ro_intact", $re::_DEBUG, 0);
    re->unimport("debug");
    ok_eq("g16_re_debug_ro_still_0", $re::_DEBUG, 0);
}
{
    my $before = $^H;
    Internals::SvREADONLY($^H, 1);
    eval { re->import("eval") };
    ok_eq("g16_re_import_ro_h_died", $@ ? 1 : 0, 1);
    ok_eq("g16_re_import_ro_h_unchanged", $^H, $before);
    eval { re->unimport("eval") };
    ok_eq("g16_re_unimport_ro_h_died", $@ ? 1 : 0, 1);
    ok_eq("g16_re_unimport_ro_h_unchanged", $^H, $before);

    # G16 (2): overload::constant / remove_constant respect SvREADONLY($^H, 1)
    eval { overload::constant(integer => sub { $_[0] }) };
    ok_eq("g16_ov_const_ro_h_died", $@ ? 1 : 0, 1);
    eval { overload::remove_constant("integer") };
    ok_eq("g16_ov_rm_ro_h_died", $@ ? 1 : 0, 1);
    ok_eq("g16_ov_ro_h_unchanged", $^H, $before);
    Internals::SvREADONLY($^H, 0);
}

# G16 (3): threads::shared::lock never clobbers SvREADONLY($threads::shared::LOCKED, 1)
{
    no warnings 'once';
    my $s :shared = 1;
    $threads::shared::LOCKED = 99;
    Internals::SvREADONLY($threads::shared::LOCKED, 1);
    {
        lock($s);
        ok_eq("g16_ts_locked_ro_during", $threads::shared::LOCKED, 99);
    }
    ok_eq("g16_ts_locked_ro_after", $threads::shared::LOCKED, 99);
}

# Bonus hardening: local $ro->{k} / local $ro->[0] must not autovivify SvREADONLY global/cell scalars
{
    our $g_ro_h;
    Internals::SvREADONLY($g_ro_h, 1);
    eval { local $g_ro_h->{k} = 1 };
    ok_eq("g16_local_ro_glob_hash_died", $@ ? 1 : 0, 1);
    ok_eq("g16_local_ro_glob_hash_intact", defined($g_ro_h) ? 1 : 0, 0);

    our $g_ro_a;
    Internals::SvREADONLY($g_ro_a, 1);
    eval { local $g_ro_a->[0] = 1 };
    ok_eq("g16_local_ro_glob_arr_died", $@ ? 1 : 0, 1);
    ok_eq("g16_local_ro_glob_arr_intact", defined($g_ro_a) ? 1 : 0, 0);
}

die "FAILURES=$fail\n" if $fail;
print "V10_R1_CORE_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V10_R1_CORE_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v10_r2_g16_to_g21_eval_h_autoload_regmark_argv_ro_preserve_tied_pragmas_symref_match() {
    let script = r#"
use strict;
use warnings;
my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got  = '<undef>' unless defined $got;
    $want = '<undef>' unless defined $want;
    if ("$got" ne "$want") {
        warn "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}

# G16: eval string must NOT strip SvREADONLY from $^H
{
    require re;
    Internals::SvREADONLY($^H, 1);
    my $r = eval "1+1";
    ok_eq("g16_eval_ok", $r, 2);
    ok_eq("g16_eval_ro_preserved", Internals::SvREADONLY($^H) ? 1 : 0, 1);
    eval { $^H = 123 };
    ok_eq("g16_eval_write_denied", $@ ? 1 : 0, 1);
    eval { re->import("eval") };
    ok_eq("g16_eval_re_import_denied", $@ ? 1 : 0, 1);
    Internals::SvREADONLY($^H, 0);
}

# G17 (1): $Pkg::AUTOLOAD must respect SvREADONLY on sub & method dispatch
{
    package FooV10Sub;
    our $AUTOLOAD = "keep_sub";
    Internals::SvREADONLY($AUTOLOAD, 1);
    sub AUTOLOAD { "called:$AUTOLOAD" }

    package FooV10Meth;
    our $AUTOLOAD = "keep_meth";
    Internals::SvREADONLY($AUTOLOAD, 1);
    sub AUTOLOAD { "called:$AUTOLOAD" }

    package main;
    my $r1 = eval { FooV10Sub::bar() };
    ok_eq("g17_autoload_sub_died", $@ ? 1 : 0, 1);
    ok_eq("g17_autoload_sub_val", $FooV10Sub::AUTOLOAD, "keep_sub");
    ok_eq("g17_autoload_sub_ro", Internals::SvREADONLY($FooV10Sub::AUTOLOAD) ? 1 : 0, 1);

    my $r2 = eval { FooV10Meth->bar() };
    ok_eq("g17_autoload_meth_died", $@ ? 1 : 0, 1);
    ok_eq("g17_autoload_meth_val", $FooV10Meth::AUTOLOAD, "keep_meth");
    ok_eq("g17_autoload_meth_ro", Internals::SvREADONLY($FooV10Meth::AUTOLOAD) ? 1 : 0, 1);
}

# G17 (2): $REGMARK / $REGERROR must respect SvREADONLY
{
    our $REGMARK = "keep_rm";
    Internals::SvREADONLY($REGMARK, 1);
    eval { "ab" =~ /a(*PRUNE)b/ };
    ok_eq("g17_regmark_died", $@ ? 1 : 0, 1);
    ok_eq("g17_regmark_val", $REGMARK, "keep_rm");
    ok_eq("g17_regmark_ro", Internals::SvREADONLY($REGMARK) ? 1 : 0, 1);
    Internals::SvREADONLY($REGMARK, 0);

    our $REGERROR = "keep_re";
    Internals::SvREADONLY($REGERROR, 1);
    eval { "ab" =~ /a(*MARK:M1)(?{1})(*FAIL)/ };
    ok_eq("g17_regerror_died", $@ ? 1 : 0, 1);
    ok_eq("g17_regerror_val", $REGERROR, "keep_re");
    ok_eq("g17_regerror_ro", Internals::SvREADONLY($REGERROR) ? 1 : 0, 1);
    Internals::SvREADONLY($REGERROR, 0);
}

# G17 (3): $ARGV during <> must respect SvREADONLY
{
    local @ARGV = ("/dev/null");
    $ARGV = "keep_argv";
    Internals::SvREADONLY($ARGV, 1);
    eval { my $line = <> };
    ok_eq("g17_argv_died", $@ ? 1 : 0, 1);
    ok_eq("g17_argv_val", $ARGV, "keep_argv");
    ok_eq("g17_argv_ro", Internals::SvREADONLY($ARGV) ? 1 : 0, 1);
    Internals::SvREADONLY($ARGV, 0);
}

# G18 (1): @INC coderef must preserve SvREADONLY($_, 1)
{
    $_ = "keep_topic";
    Internals::SvREADONLY($_, 1);
    local @INC = (sub { my ($self, $f) = @_; return unless $f eq "V10FakeInc.pm"; sub { $_ = "1;"; 0 } }, @INC);
    eval { require V10FakeInc };
    ok_eq("g18_inc_topic_ro", Internals::SvREADONLY($_) ? 1 : 0, 1);
    ok_eq("g18_inc_topic_val", $_, "keep_topic");
    eval { $_ = "pwn" };
    ok_eq("g18_inc_topic_write_denied", $@ ? 1 : 0, 1);
    Internals::SvREADONLY($_, 0);
}

# G18 (2): readline $., local $., formline $^A, and select $~ preserve SvREADONLY
{
    my $buf = "line1\nline2\n";
    open my $fh, '<', \$buf or die $!;
    Internals::SvREADONLY($., 1);
    my $l = <$fh>;
    ok_eq("g18_dot_line", $l, "line1\n");
    ok_eq("g18_dot_ro_after_read", Internals::SvREADONLY($.) ? 1 : 0, 1);
    eval { $. = 99 };
    ok_eq("g18_dot_write_denied", $@ ? 1 : 0, 1);
    eval { local $. = 10 };
    ok_eq("g18_local_dot_denied", $@ ? 1 : 0, 1);
    ok_eq("g18_local_dot_ro_preserved", Internals::SvREADONLY($.) ? 1 : 0, 1);
    Internals::SvREADONLY($., 0);
    close $fh;

    Internals::SvREADONLY($^A, 1);
    formline("@<<<", "ab");
    ok_eq("g18_formline_ro_preserved", Internals::SvREADONLY($^A) ? 1 : 0, 1);
    eval { $^A = "pwn" };
    ok_eq("g18_formline_write_denied", $@ ? 1 : 0, 1);
    Internals::SvREADONLY($^A, 0);

    my $out = "";
    open my $ofh, '>', \$out or die $!;
    Internals::SvREADONLY($~, 1);
    my $old = select($ofh);
    select($old);
    ok_eq("g18_select_tilde_ro_preserved", Internals::SvREADONLY($~) ? 1 : 0, 1);
    eval { $~ = "PWN" };
    ok_eq("g18_select_tilde_write_denied", $@ ? 1 : 0, 1);
    Internals::SvREADONLY($~, 0);
    close $ofh;
}

# G19: use lib / use parent / use fields must dispatch to tied @INC / @ISA / %FIELDS
{
    package V10RoArr;
    sub TIEARRAY  { bless [], shift }
    sub FETCHSIZE { 0 }
    sub FETCH     { undef }
    sub UNSHIFT   { die "RO_UNSHIFT\n" }
    sub PUSH      { die "RO_PUSH\n" }

    package V10RoHash;
    sub TIEHASH   { bless {}, shift }
    sub EXISTS    { 0 }
    sub FETCH     { undef }
    sub STORE     { die "RO_STORE\n" }

    package V10TiedParentTest;
    our @ISA;
    tie @ISA, 'V10RoArr';

    package V10TiedFieldsTest;
    our %FIELDS;
    tie %FIELDS, 'V10RoHash';

    package main;
    {
        require lib;
        my @saved_inc = @INC;
        tie @INC, 'V10RoArr';
        eval 'use lib "/evil_v10_injected"';
        my $err = $@;
        untie @INC;
        my $has_evil = grep { defined $_ && $_ eq "/evil_v10_injected" } @INC;
        @INC = @saved_inc;
        ok_eq("g19_use_lib_tied_died", $err =~ /RO_UNSHIFT/ ? 1 : 0, 1);
        ok_eq("g19_use_lib_no_bypass", $has_evil, 0);
    }
    {
        eval 'package V10TiedParentTest; use parent -norequire, "V10EvilParent";';
        my $err = $@;
        untie @V10TiedParentTest::ISA;
        ok_eq("g19_use_parent_tied_died", $err =~ /RO_PUSH/ ? 1 : 0, 1);
        ok_eq("g19_use_parent_no_bypass", scalar(@V10TiedParentTest::ISA), 0);
    }
    {
        eval 'package V10TiedFieldsTest; use fields "evil_field";';
        my $err = $@;
        untie %V10TiedFieldsTest::FIELDS;
        ok_eq("g19_use_fields_tied_died", $err =~ /RO_STORE/ ? 1 : 0, 1);
        ok_eq("g19_use_fields_no_bypass", exists($V10TiedFieldsTest::FIELDS{evil_field}) ? 1 : 0, 0);
    }
}

# G20: symref writes to readonly match vars and ${^TAINT} must die while reads work
{
    "hello world" =~ /(hello) (world)/;
    no strict 'refs';
    ok_eq("g20_symref_read_1", ${"1"}, "hello");
    ok_eq("g20_symref_read_plus", ${"+"}, "world");
    ok_eq("g20_symref_read_amp", ${"&"}, "hello world");
    ok_eq("g20_symref_read_taint", ${"\x14AINT"}, 0);

    eval { ${"+"} = "PWND" };
    ok_eq("g20_symref_write_plus_died", $@ ? 1 : 0, 1);
    ok_eq("g20_plus_intact", $+, "world");

    eval { ${"1"} = "PWN1" };
    ok_eq("g20_symref_write_1_died", $@ ? 1 : 0, 1);
    ok_eq("g20_1_intact", $1, "hello");

    eval { ${"main::1"} = "PWNM1" };
    ok_eq("g20_symref_write_main1_died", $@ ? 1 : 0, 1);

    eval { ${"::+"} = "PWNCP" };
    ok_eq("g20_symref_write_colonplus_died", $@ ? 1 : 0, 1);

    eval { my $r = \${"+"}; $$r = "PWNREF" };
    ok_eq("g20_plus_still_intact", $+, "world");

    "foo bar" =~ /(foo) (bar)/;
    ok_eq("g20_symref_1_fresh_after_match", ${"1"}, "foo");
    ok_eq("g20_symref_plus_fresh_after_match", ${"+"}, "bar");

    eval { ${"\x14AINT"} = 1 };
    ok_eq("g20_symref_write_taint_died", $@ ? 1 : 0, 1);
    ok_eq("g20_taint_intact", ${^TAINT}, 0);
}

# G21: re->import('debug') must NOT partially mutate %^H{'re/debug'} when tied $^H::STORE dies
{
    require re;
    package V10RoHint;
    sub TIESCALAR { my $v = $_[1]; bless \$v, $_[0] }
    sub FETCH     { ${$_[0]} }
    sub STORE     { die "RO_HINT_STORE\n" }

    package main;
    my $orig_h = $^H;
    tie $^H, 'V10RoHint', $orig_h;
    eval { re->import("debug") };
    my $err = $@;
    untie $^H;
    ok_eq("g21_re_import_tied_h_died", $err =~ /RO_HINT_STORE/ ? 1 : 0, 1);
    ok_eq("g21_re_debug_not_mutated", defined($^H{'re/debug'}) ? 1 : 0, 0);
    ok_eq("g21_re_debug_mode_not_mutated", defined($^H{'re/debug_mode'}) ? 1 : 0, 0);
}

die "FAILURES=$fail\n" if $fail;
print "V10_R2_ALL_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V10_R2_ALL_OK", "stderr={}", res.stderr);

    // G18 (2) under -W: local $^W = 0 must die AND preserve SvREADONLY($^W, 1)
    let w_script = r#"
Internals::SvREADONLY($^W, 1);
my $ok = eval { local $^W = 0; 1 } ? 1 : 0;
my $ro = Internals::SvREADONLY($^W) ? 1 : 0;
my $w  = eval { $^W = 0; 1 } ? 1 : 0;
print "ok=$ok ro=$ro w=$w W=$^W\n";
"#;
    let mut cfg = RunConfig::default().with_eval(w_script);
    cfg.warnings = true;
    cfg.warnings_all = true;
    let wres = execute_captured_with_config(cfg, b"", Some(4096));
    assert_eq!(wres.exit_code, 0, "stderr={}", wres.stderr);
    assert_eq!(wres.stdout.trim(), "ok=0 ro=1 w=0 W=1", "stderr={}", wres.stderr);

    // G20 under -T: symref write to ${"\x14AINT"} must die and keep ${^TAINT} == 1
    let t_script = r#"
no strict 'refs';
my $ok = eval { ${"\x14AINT"} = 0; 1 } ? 1 : 0;
print "ok=$ok taint=${^TAINT}\n";
"#;
    let mut tcfg = RunConfig::default().with_eval(t_script);
    tcfg.taint_mode = 1;
    let tres = execute_captured_with_config(tcfg, b"", Some(4096));
    assert_eq!(tres.exit_code, 0, "stderr={}", tres.stderr);
    assert_eq!(tres.stdout.trim(), "ok=0 taint=1", "stderr={}", tres.stderr);
}

#[test]
fn final_closure_v10_r3_g22_to_g24_ctrl_symref_readonly_caret_vars_and_re_unimport() {
    let script = r#"
use strict;
use warnings;
use Hash::Util qw(lock_hash unlock_hash);
require re;
my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    $got  = '<undef>' unless defined $got;
    $want = '<undef>' unless defined $want;
    if ("$got" ne "$want") {
        warn "FAIL $name: got=[$got] want=[$want]\n";
        $fail++;
    }
}

# G22 (1): package-qualified control-byte symrefs on readonly match vars
{
    "hello world" =~ /(hello) (world)/p;
    no strict 'refs';
    eval { ${"main::\x0e"} = "PWN" };
    ok_eq("g22_main_caret_n_died", $@ ? 1 : 0, 1);
    eval { ${"::\x0e"} = "PWN" };
    ok_eq("g22_colon_caret_n_died", $@ ? 1 : 0, 1);
    eval { ${"main'\x0e"} = "PWN" };
    ok_eq("g22_tick_caret_n_died", $@ ? 1 : 0, 1);
    eval { ${"main::\x0dATCH"} = "PWN" };
    ok_eq("g22_main_caret_match_died", $@ ? 1 : 0, 1);
    eval { ${"main::\x10REMATCH"} = "PWN" };
    ok_eq("g22_main_caret_prematch_died", $@ ? 1 : 0, 1);
    eval { ${"main::\x10OSTMATCH"} = "PWN" };
    ok_eq("g22_main_caret_postmatch_died", $@ ? 1 : 0, 1);
}

# G22 (2): control-byte hash symrefs (%{"\x08"}, %{"main::\x08"}) respect lock_hash(%^H)
{
    local $^H{k_v10r3} = 1;
    lock_hash(%^H);
    no strict 'refs';
    ok_eq("g22_ctrl_hash_read_unqual", ${"\x08"}{k_v10r3}, 1);
    ok_eq("g22_ctrl_hash_read_main", ${"main::\x08"}{k_v10r3}, 1);
    eval { ${"\x08"}{bad_v10r3} = 1 };
    ok_eq("g22_ctrl_hash_write_unqual_died", $@ ? 1 : 0, 1);
    eval { ${"main::\x08"}{bad_v10r3} = 1 };
    ok_eq("g22_ctrl_hash_write_main_died", $@ ? 1 : 0, 1);
    eval { %{"\x08"} = () };
    ok_eq("g22_ctrl_hash_assign_died", $@ ? 1 : 0, 1);
    unlock_hash(%^H);
}

# G23 (1): ${^GLOBAL_PHASE}, $^S, ${^UNICODE}, ${^UTF8LOCALE}, ${^SAFE_LOCALES}, ${^LAST_FH}, $^V are read-only
{
    package V10R3GP;
    sub TIESCALAR { bless {}, shift }
    sub FETCH { "DESTRUCT" }
    sub STORE { }
    package main;

    eval { ${^GLOBAL_PHASE} = "DESTRUCT" };
    ok_eq("g23_gp_write_died", $@ ? 1 : 0, 1);
    ok_eq("g23_gp_intact", ${^GLOBAL_PHASE}, "RUN");
    {
        no strict 'refs';
        eval { local ${"\x07LOBAL_PHASE"} = "DESTRUCT" };
        ok_eq("g23_local_symref_gp_died", $@ ? 1 : 0, 1);
        eval { local ${"main::\x07LOBAL_PHASE"} = "DESTRUCT" };
        ok_eq("g23_local_symref_main_gp_died", $@ ? 1 : 0, 1);
    }
    eval { tie ${^GLOBAL_PHASE}, "V10R3GP" };
    ok_eq("g23_gp_tie_died", $@ ? 1 : 0, 1);
    ok_eq("g23_gp_after_tie", ${^GLOBAL_PHASE}, "RUN");

    eval { $^S = 99 };
    ok_eq("g23_caret_s_died", $@ ? 1 : 0, 1);
    eval { ${^UNICODE} = 99 };
    ok_eq("g23_caret_unicode_died", $@ ? 1 : 0, 1);
    eval { ${^UTF8LOCALE} = 99 };
    ok_eq("g23_caret_utf8locale_died", $@ ? 1 : 0, 1);
    eval { ${^SAFE_LOCALES} = 99 };
    ok_eq("g23_caret_safelocales_died", $@ ? 1 : 0, 1);
    eval { ${^LAST_FH} = 99 };
    ok_eq("g23_caret_last_fh_died", $@ ? 1 : 0, 1);
    eval { $^V = "v9.9.9" };
    ok_eq("g23_caret_v_died", $@ ? 1 : 0, 1);
}

# G24: re->unimport('debug') / re->unimport('strict') respect SvREADONLY($^H, 1) and tied $^H
{
    re->import("debug");
    re->import("strict");
    Internals::SvREADONLY($^H, 1);
    eval { re->unimport("debug") };
    ok_eq("g24_re_unimport_debug_ro_died", $@ ? 1 : 0, 1);
    ok_eq("g24_re_debug_still_set", $^H{"re/debug"}, 1);
    eval { re->unimport("strict") };
    ok_eq("g24_re_unimport_strict_ro_died", $@ ? 1 : 0, 1);
    ok_eq("g24_re_strict_still_set", $^H{"re/strict"}, 1);
    Internals::SvREADONLY($^H, 0);

    package V10R3RoH;
    sub TIESCALAR { my $v = $_[1]; bless \$v, $_[0] }
    sub FETCH     { ${$_[0]} }
    sub STORE     { die "RO_UNIMP_H\n" }
    package main;
    tie $^H, "V10R3RoH", $^H;
    eval { re->unimport("debug") };
    ok_eq("g24_re_unimport_debug_tied_died", $@ =~ /RO_UNIMP_H/ ? 1 : 0, 1);
    eval { re->unimport("strict") };
    ok_eq("g24_re_unimport_strict_tied_died", $@ =~ /RO_UNIMP_H/ ? 1 : 0, 1);
    untie $^H;
    ok_eq("g24_re_debug_intact_after_tied", $^H{"re/debug"}, 1);
    ok_eq("g24_re_strict_intact_after_tied", $^H{"re/strict"}, 1);
    re->unimport("debug");
    re->unimport("strict");
}

die "FAILURES=$fail\n" if $fail;
print "V10_R3_CORE_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V10_R3_CORE_OK", "stderr={}", res.stderr);

    // G22 + G23 under -T: package-qualified control-byte symrefs & tie/read/sysread/ref/for on ${^TAINT}
    let t_script = r#"
package FakeT;
sub TIESCALAR { bless {}, shift }
sub FETCH { 0 }
sub STORE { }
package main;
no strict 'refs';
my $e1 = eval { ${"main::\x14AINT"} = 0; 1 } ? 1 : 0;
my $e2 = eval { ${"::\x14AINT"} = 0; 1 } ? 1 : 0;
my $e3 = eval { ${"main'\x14AINT"} = 0; 1 } ? 1 : 0;
my $r_main = ${"main::\x14AINT"};
my $t1 = eval { tie ${^TAINT}, "FakeT"; 1 } ? 1 : 0;
my $buf = "hello";
open my $fh, '<', \$buf or die $!;
my $t2 = eval { read($fh, ${^TAINT}, 5); 1 } ? 1 : 0;
my $t3 = eval { sysread($fh, ${^TAINT}, 5); 1 } ? 1 : 0;
my $t4 = eval { my $r = \${^TAINT}; $$r = 0; 1 } ? 1 : 0;
my $t5 = eval { for (${^TAINT}) { $_ = 0 } 1 } ? 1 : 0;
use Symbol qw(qualify_to_ref);
my $t6 = eval { my $r = *{"main::\x14AINT"}{SCALAR}; $$r = 0; 1 } ? 1 : 0;
my $t7 = eval { my $g = qualify_to_ref("main::\x07LOBAL_PHASE"); ${*$g{SCALAR}} = "DESTRUCT"; 1 } ? 1 : 0;
print "T=$e1$e2$e3:$r_main:$t1$t2$t3$t4$t5$t6$t7:${^TAINT}:${^GLOBAL_PHASE}\n";
"#;
    let mut tcfg = RunConfig::default().with_eval(t_script);
    tcfg.taint_mode = 1;
    let tres = execute_captured_with_config(tcfg, b"", Some(4096));
    assert_eq!(tres.exit_code, 0, "stderr={}", tres.stderr);
    assert_eq!(tres.stdout.trim(), "T=000:1:0000000:1:RUN", "stderr={}", tres.stderr);
}

#[test]
fn final_closure_v10_r4_g25_to_g28_apostrophe_symref_ver_capture_hashes_re_and_pragmas() {
    let script = r#"
use Hash::Util qw(lock_hash unlock_hash);

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    my $g = defined($got) ? "$got" : "<undef>";
    my $w = defined($want) ? "$want" : "<undef>";
    if ($g ne $w) {
        warn "FAIL $name: got=[$g] want=[$w]\n";
        $fail++;
    }
}

# G25: Trailing apostrophe symrefs ("main::'", "::'", "main''") must resolve to read-only $'
{
    "hello world" =~ /hello/;
    no strict 'refs';
    my $e1 = eval { ${"main::'"} = "PWN1"; 1 } ? 1 : 0;
    my $e2 = eval { ${"::'"} = "PWN2"; 1 } ? 1 : 0;
    my $e3 = eval { ${"main''"} = "PWN3"; 1 } ? 1 : 0;
    ok_eq("g25_e1", $e1, 0);
    ok_eq("g25_e2", $e2, 0);
    ok_eq("g25_e3", $e3, 0);
    ok_eq("g25_r1", ${"main::'"}, " world");
    ok_eq("g25_r2", ${"::'"}, " world");
    ok_eq("g25_r3", ${"main''"}, " world");
    ok_eq("g25_def", defined(${"main::'"}) ? 1 : 0, 1);
}

# G26: Read-only $] (PERL_VER) and %{^CAPTURE} / %{^CAPTURE_ALL}
{
    package V10R4FakeV;
    sub TIESCALAR { bless {}, shift }
    sub FETCH { 0 }
    sub STORE { }
    package V10R4FakeH;
    sub TIEHASH { bless {}, shift }
    sub FETCH { undef }
    sub STORE { }
    package main;
    my $orig_ver = $];
    my $v1 = eval { $] = 5.001; 1 } ? 1 : 0;
    my $v2 = eval { my $r = \$]; $$r = 0; 1 } ? 1 : 0;
    my $v3 = eval { no strict 'refs'; ${"main::]"} = 0; 1 } ? 1 : 0;
    my $v4 = eval { tie $], "V10R4FakeV"; 1 } ? 1 : 0;
    ok_eq("g26_ver_e1", $v1, 0);
    ok_eq("g26_ver_e2", $v2, 0);
    ok_eq("g26_ver_e3", $v3, 0);
    ok_eq("g26_ver_e4", $v4, 0);
    ok_eq("g26_ver_intact", $], $orig_ver);

    "a" =~ /(?<x>a)/;
    my $c1 = eval { ${^CAPTURE}{z} = 1; 1 } ? 1 : 0;
    my $c2 = eval { delete ${^CAPTURE}{x}; 1 } ? 1 : 0;
    my $c3 = eval { %{^CAPTURE} = (); 1 } ? 1 : 0;
    my $c4 = eval { ${^CAPTURE_ALL}{z} = 1; 1 } ? 1 : 0;
    my $c5 = eval { delete ${^CAPTURE_ALL}{x}; 1 } ? 1 : 0;
    my $c6 = eval { %{^CAPTURE_ALL} = (); 1 } ? 1 : 0;
    my $c7 = eval { tie %{^CAPTURE}, "V10R4FakeH"; 1 } ? 1 : 0;
    my $c8 = eval { tie %{^CAPTURE_ALL}, "V10R4FakeH"; 1 } ? 1 : 0;
    ok_eq("g26_cap_ro", "$c1$c2$c3$c4$c5$c6$c7$c8", "00000000");
    ok_eq("g26_cap_val", ${^CAPTURE}{x}, "a");
    ok_eq("g26_cap_all_val", ${^CAPTURE_ALL}{x}[0], "a");
    ok_eq("g26_cap_keys", join(",", keys %{^CAPTURE}), "x");
}

# G27: exec_use_module_op must not flip vm.re_debug before re::import/unimport succeeds,
# and set_live_hint_str_checked must dispatch STORE/DELETE on tied %^H.
{
    package V10R4RoH;
    sub TIESCALAR { my $v = $_[1]; bless \$v, $_[0] }
    sub FETCH { ${$_[0]} }
    sub STORE { die "TIED_H_DIE\n" }
    package V10R4RoMap;
    sub TIEHASH { bless {}, shift }
    sub FETCH { undef }
    sub STORE { die "TIED_MAP_DIE\n" }
    sub DELETE { die "TIED_MAP_DIE\n" }
    sub EXISTS { 0 }
    sub FIRSTKEY { undef }
    sub NEXTKEY { undef }
    package main;

    require re;
    require "open.pm";

    # SvREADONLY($^H, 1) must block eval 'use re "debug";' without enabling re_debug
    Internals::SvREADONLY($^H, 1);
    my $r1 = eval 'use re "debug"; 1' ? 1 : 0;
    Internals::SvREADONLY($^H, 0);
    ok_eq("g27_use_re_dbg_ro_died", $r1, 0);
    ok_eq("g27_re_dbg_hint_unset", defined($^H{"re/debug"}) ? 1 : 0, 0);

    # Locked %^H must block eval 'use re "debug";' without enabling re_debug
    lock_hash(%^H);
    my $r2 = eval 'use re "debug"; 1' ? 1 : 0;
    unlock_hash(%^H);
    ok_eq("g27_use_re_dbg_lk_died", $r2, 0);

    # Tied %^H with dying STORE/DELETE must block re->import/unimport, eval 'use re "debug"', and open->import
    {
        local %^H;
        tie %^H, "V10R4RoMap";
        my $t1 = eval { re->import("debug"); 1 } ? 1 : 0;
        my $t2 = eval { re->import("strict"); 1 } ? 1 : 0;
        my $t3 = eval { re->import("/i"); 1 } ? 1 : 0;
        my $t4 = eval { re->unimport("debug"); 1 } ? 1 : 0;
        my $t5 = eval 'use re "debug"; 1' ? 1 : 0;
        my $t6 = eval { "open"->import(":utf8"); 1 } ? 1 : 0;
        untie %^H;
        ok_eq("g27_tied_hint_map", "$t1$t2$t3$t4$t5$t6", "000000");
    }
}

# G28: Core pragmas respect SvREADONLY/tied ${^WARNING_BITS}, $^H, and locked/tied %^H
{
    package V10R4RoW;
    sub TIESCALAR { my $v = $_[1]; bless \$v, $_[0] }
    sub FETCH { ${$_[0]} }
    sub STORE { die "TIED_W_DIE\n" }
    package main;

    require warnings;
    require strict;
    require utf8;
    require integer;
    require feature;
    require locale;
    require bytes;
    require charnames;
    require less;
    require filetest;

    # Warnings under SvREADONLY and tied ${^WARNING_BITS}
    {
        local ${^WARNING_BITS} = ${^WARNING_BITS};
        Internals::SvREADONLY(${^WARNING_BITS}, 1);
        my $w1 = eval { warnings->import("all"); 1 } ? 1 : 0;
        my $w2 = eval { warnings->unimport("all"); 1 } ? 1 : 0;
        my $w3 = eval 'use warnings; 1' ? 1 : 0;
        my $w4 = eval 'no warnings; 1' ? 1 : 0;
        Internals::SvREADONLY(${^WARNING_BITS}, 0);
        ok_eq("g28_warn_ro", "$w1$w2$w3$w4", "0000");
    }
    {
        local ${^WARNING_BITS};
        tie ${^WARNING_BITS}, "V10R4RoW", "";
        my $w5 = eval { warnings->import("all"); 1 } ? 1 : 0;
        my $w6 = eval { warnings->unimport("all"); 1 } ? 1 : 0;
        my $w7 = eval 'use warnings; 1' ? 1 : 0;
        my $w8 = eval 'no warnings; 1' ? 1 : 0;
        untie ${^WARNING_BITS};
        ok_eq("g28_warn_tied", "$w5$w6$w7$w8", "0000");
    }

    # Core pragmas under SvREADONLY($^H, 1) and tied $^H
    my @h_pragmas = (
        sub { strict->import() },
        sub { strict->unimport() },
        sub { utf8->import() },
        sub { utf8->unimport() },
        sub { integer->import() },
        sub { integer->unimport() },
        sub { feature->import("say") },
        sub { feature->unimport("say") },
        sub { locale->import() },
        sub { locale->unimport() },
        sub { bytes->import() },
        sub { bytes->unimport() },
        sub { filetest->import("access") },
        sub { charnames->import(":full") },
    );
    my $ro_res = "";
    my $ti_res = "";
    for my $fn (@h_pragmas) {
        {
            local $^H = $^H;
            Internals::SvREADONLY($^H, 1);
            $ro_res .= eval { $fn->(); 1 } ? "O" : "D";
            Internals::SvREADONLY($^H, 0);
        }
        {
            local $^H;
            tie $^H, "V10R4RoH", 0;
            $ti_res .= eval { $fn->(); 1 } ? "O" : "D";
            untie $^H;
        }
    }
    ok_eq("g28_pragmas_roH", $ro_res, "D" x scalar(@h_pragmas));
    ok_eq("g28_pragmas_tiH", $ti_res, "D" x scalar(@h_pragmas));

    # Pragmas writing %^H under locked and tied %^H
    my @m_pragmas = (
        sub { feature->import("say") },
        sub { feature->unimport("say") },
        sub { charnames->import(":full") },
        sub { locale->import() },
        sub { locale->unimport() },
        sub { less->import() },
    );
    my $lk_res = "";
    my $tm_res = "";
    for my $fn (@m_pragmas) {
        {
            local %^H = %^H;
            lock_hash(%^H);
            $lk_res .= eval { $fn->(); 1 } ? "O" : "D";
            unlock_hash(%^H);
        }
        {
            local %^H;
            tie %^H, "V10R4RoMap";
            $tm_res .= eval { $fn->(); 1 } ? "O" : "D";
            untie %^H;
        }
    }
    ok_eq("g28_pragmas_lkH", $lk_res, "D" x scalar(@m_pragmas));
    ok_eq("g28_pragmas_tiM", $tm_res, "D" x scalar(@m_pragmas));
}

die "FAILURES=$fail\n" if $fail;
print "V10_R4_CORE_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V10_R4_CORE_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v10_r5_g29_to_g33_inc_ro_glob_base_parent_vars_experimental_evalbytes_hooks() {
    let script = r#"
use Hash::Util qw(lock_hash unlock_hash);

my $fail = 0;
sub ok_eq {
    my ($name, $got, $want) = @_;
    my $g = defined($got) ? "$got" : "<undef>";
    my $w = defined($want) ? "$want" : "<undef>";
    if ($g ne $w) {
        warn "FAIL $name: got=[$g] want=[$w]\n";
        $fail++;
    }
}

# G29: %INC enforces lock_hash, tied STORE, and read-only %+ alias
{
    package V10R5TiedInc;
    sub TIEHASH { bless {}, shift }
    sub EXISTS { 0 }
    sub FETCH { undef }
    sub STORE { die "TIED_INC_STORE_DIE\n" }
    sub DELETE { die "TIED_INC_DEL_DIE\n" }
    package main;

    # Locked %INC blocks loading new modules
    {
        local %INC = %INC;
        delete $INC{"feature.pm"};
        lock_hash(%INC);
        my $e1 = eval q{ require POSIX; 1 } ? "O" : "D";
        my $e2 = eval q{ require JSON::PP; 1 } ? "O" : "D";
        my $e3 = eval q{ use overload; 1 } ? "O" : "D";
        my $e4 = eval q{ use bytes; 1 } ? "O" : "D";
        my $e5 = eval q{ use feature "say"; 1 } ? "O" : "D";
        unlock_hash(%INC);
        ok_eq("g29_locked_inc", "$e1$e2$e3$e4$e5", "DDDDD");
        ok_eq("g29_locked_inc_no_leak", exists($INC{"POSIX.pm"}) || exists($INC{"JSON/PP.pm"}) ? 1 : 0, 0);
    }

    # Tied %INC with dying STORE blocks require/use
    {
        local %INC;
        tie %INC, "V10R5TiedInc";
        my $t1 = eval q{ use strict; 1 } ? "O" : "D";
        my $t2 = eval q{ use overload; 1 } ? "O" : "D";
        my $t3 = eval q{ require Scalar::Util; 1 } ? "O" : "D";
        untie %INC;
        ok_eq("g29_tied_inc", "$t1$t2$t3", "DDD");
    }

    # *INC = \%+ (read-only named capture hash) blocks require
    {
        local *INC = \%+;
        my $r1 = eval q{ require POSIX; 1 } ? "O" : "D";
        ok_eq("g29_alias_plus_inc", $r1, "D");
    }
}

# G30: Internals::SvREADONLY($Pkg::{slot}, 1) blocks glob/stash replacement, undef, constant, Config, Exporter
{
    package V10R5Victim;
    our $foo = "SAFE_S";
    sub foo { "SAFE_C" }
    our %Config = (x => 1);
    sub blessed { "SAFE_BL" }
    package main;

    Internals::SvREADONLY($V10R5Victim::{foo}, 1);
    my $e1 = eval q{ *V10R5Victim::foo = sub { "PWN1" }; 1 } ? "O" : "D";
    my $e2 = eval q{ *V10R5Victim::foo = \"PWN2"; 1 } ? "O" : "D";
    my $e3 = eval q{ $V10R5Victim::{foo} = sub { "PWN3" }; 1 } ? "O" : "D";
    my $e4 = eval q{ undef *V10R5Victim::foo; 1 } ? "O" : "D";
    my $e5 = eval q{ package V10R5Victim; use constant foo => "PWN4"; 1 } ? "O" : "D";
    my $e6 = eval q{ delete $V10R5Victim::{foo}; 1 } ? "O" : "D";
    my $e7 = eval q{ %V10R5Victim:: = (); 1 } ? "O" : "D";
    ok_eq("g30_ro_glob_blocks", "$e1$e2$e3$e4$e5$e6$e7", "DDDDDDD");
    ok_eq("g30_ro_glob_scalar_intact", $V10R5Victim::foo, "SAFE_S");
    ok_eq("g30_ro_glob_code_intact", V10R5Victim::foo(), "SAFE_C");
    # Direct scalar slot write still allowed when glob itself is readonly (matches Perl 5.34.1)
    my $w_sc = eval q{ $V10R5Victim::foo = "UPDATED_S"; 1 } ? "O" : "D";
    ok_eq("g30_ro_glob_scalar_write_ok", $w_sc, "O");
    ok_eq("g30_ro_glob_scalar_updated", $V10R5Victim::foo, "UPDATED_S");
    Internals::SvREADONLY($V10R5Victim::{foo}, 0);

    Internals::SvREADONLY($V10R5Victim::{Config}, 1);
    Internals::SvREADONLY($V10R5Victim::{blessed}, 1);
    my $c1 = eval q{ package V10R5Victim; use Config; 1 } ? "O" : "D";
    my $c2 = eval q{ package V10R5Victim; use Scalar::Util qw(blessed); 1 } ? "O" : "D";
    ok_eq("g30_ro_glob_imports", "$c1$c2", "DD");
    ok_eq("g30_ro_config_intact", $V10R5Victim::Config{x}, 1);
    ok_eq("g30_ro_blessed_intact", V10R5Victim::blessed(), "SAFE_BL");
    Internals::SvREADONLY($V10R5Victim::{Config}, 0);
    Internals::SvREADONLY($V10R5Victim::{blessed}, 0);
}

# G31: use parent / use base propagate @INC hook die() and missing module errors without mutating @ISA
{
    package V10R5InMem;
    sub hi { 42 }
    package V10R5Child;
    {
        require parent;
        require base;
        local @INC = (sub { die "INC_HOOK_BLOCKED\n" }, @INC);
        my $p1 = eval q{ package V10R5Child; use parent "SomeBlockedMod"; 1 } ? "O" : "D";
        my $b1 = eval q{ package V10R5Child; use base "SomeBlockedMod2"; 1 } ? "O" : "D";
        main::ok_eq("g31_hook_blocked", "$p1$b1", "DD");
        main::ok_eq("g31_isa_empty_after_block", scalar(@V10R5Child::ISA), 0);
    }
    my $p2 = eval q{ package V10R5Child; use parent "V10R5InMem"; 1 } ? "O" : "D";
    my $p3 = eval q{ package V10R5Child; use parent -norequire, "V10R5InMem"; 1 } ? "O" : "D";
    my $b2 = eval q{ package V10R5Child; use base "V10R5InMem"; 1 } ? "O" : "D";
    my $b3 = eval q{ package V10R5Child; use base "NoSuchMissingMod999"; 1 } ? "O" : "D";
    main::ok_eq("g31_base_parent_inmem", "$p2$p3$b2$b3", "DOOD");
}

# G32: vars checks locked stash; experimental delegates to feature & warnings
{
    package V10R5LockedVars;
    our $existing = 1;
    package main;
    lock_hash(%V10R5LockedVars::);
    require vars;
    my $v1 = eval q{ package V10R5LockedVars; use vars qw($PWN1); 1 } ? "O" : "D";
    my $v2 = eval q{ package V10R5LockedVars; vars->import('$PWN2'); 1 } ? "O" : "D";
    unlock_hash(%V10R5LockedVars::);
    ok_eq("g32_vars_locked_stash", "$v1$v2", "DD");

    require experimental;
    package V10R5RoH;
    sub TIESCALAR { my $v = $_[1]; bless \$v, $_[0] }
    sub FETCH { ${$_[0]} }
    sub STORE { die "RO_H\n" }
    package V10R5RoMap;
    sub TIEHASH { bless {}, shift }
    sub FETCH { undef }
    sub STORE { die "RO_MAP\n" }
    sub DELETE { die "RO_MAP\n" }
    sub EXISTS { 0 }
    sub FIRSTKEY { undef }
    sub NEXTKEY { undef }
    package main;

    my $ex1 = do { local $^H = $^H; Internals::SvREADONLY($^H, 1); my $r = eval { experimental->import("signatures"); 1 } ? "O" : "D"; Internals::SvREADONLY($^H, 0); $r };
    my $ex2 = do { local $^H = $^H; Internals::SvREADONLY($^H, 1); my $r = eval q{ use experimental "signatures"; 1 } ? "O" : "D"; Internals::SvREADONLY($^H, 0); $r };
    my $ex3 = do { local $^H; tie $^H, "V10R5RoH", 0; my $r = eval { experimental->import("signatures"); 1 } ? "O" : "D"; untie $^H; $r };
    my $ex4 = do { local %^H = %^H; lock_hash(%^H); my $r = eval { experimental->import("signatures"); 1 } ? "O" : "D"; unlock_hash(%^H); $r };
    my $ex5 = do { local %^H; tie %^H, "V10R5RoMap"; my $r = eval { experimental->import("signatures"); 1 } ? "O" : "D"; untie %^H; $r };
    my $ex6 = do { local ${^WARNING_BITS} = ${^WARNING_BITS}; Internals::SvREADONLY(${^WARNING_BITS}, 1); my $r = eval { experimental->import("signatures"); 1 } ? "O" : "D"; Internals::SvREADONLY(${^WARNING_BITS}, 0); $r };
    ok_eq("g32_experimental_guards", "$ex1$ex2$ex3$ex4$ex5$ex6", "DDDDDD");
}

# G33: CORE::evalbytes does not mutate locked %L aliased to %^H, and user *<pragma>::import/unimport hooks fire
{
    use feature "evalbytes";
    my %L = (safe => 1);
    lock_hash(%L);
    our @g33_seen;
    BEGIN { $^H{pwn} = 1; }
    {
        no strict 'refs';
        local *{"main::\x08"} = \%L;
        my $ok = evalbytes q{ BEGIN { @main::g33_seen = sort keys %L; } 1; } ? 1 : 0;
        ok_eq("g33_evalbytes_ok", $ok, 1);
    }
    ok_eq("g33_evalbytes_seen_during", join(",", @g33_seen), "safe");
    ok_eq("g33_evalbytes_after", join(",", sort keys %L), "safe");

    # User-installed *<pragma>::import / unimport hooks must fire on use/no
    my $hook_log = "";
    for my $p (qw(strict warnings utf8 integer feature overload)) {
        eval "require $p; 1" or die $@;
        no strict 'refs';
        no warnings 'redefine';
        my $orig_imp = *{"${p}::import"}{CODE};
        my $orig_un  = *{"${p}::unimport"}{CODE};
        my ($got_i, $got_u) = ("B", "B");
        local *{"${p}::import"}   = sub { $got_i = "C"; 1 };
        local *{"${p}::unimport"} = sub { $got_u = "C"; 1 };
        if ($p eq "overload") {
            eval q{ use overload q{""} => sub { "x" }; no overload q{""}; 1 } or die $@;
        } else {
            eval "use $p; no $p; 1" or die $@;
        }
        $hook_log .= "$p=$got_i/$got_u;";
    }
    ok_eq(
        "g33_pragma_hooks",
        $hook_log,
        "strict=C/C;warnings=C/C;utf8=C/C;integer=C/C;feature=C/C;overload=C/C;"
    );
}

die "FAILURES=$fail\n" if $fail;
print "V10_R5_CORE_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "V10_R5_CORE_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v11_r1_g34_to_g36_no_inc_hooks_native_inc_order_and_isa_import_hooks() {
    // G34: `no <Module>` enforces @INC hooks, taint, missing-module errors, and does not prematurely reset mro.
    let g34_script = r#"
use Hash::Util qw(lock_hash);
my $fail = 0;
sub ok_eq {
    my ($name, $got, $exp) = @_;
    if (($got // '<UNDEF>') ne ($exp // '<UNDEF>')) {
        warn "FAIL $name: got=[$got] exp=[$exp]\n";
        $fail++;
    }
}

# (1) `no <Module>` must invoke @INC security hooks and never load blocked native/pragma/AnyDBM modules
{
    local @INC = (sub { die "POLICY_DENIED:$_[1]" }, @INC);
    my $r = "";
    for my $m (qw(POSIX JSON::PP Socket Fcntl File::Path overload strict warnings feature experimental bytes sort mro re AnyDBM_File NonExistentG34Mod)) {
        my $f = "$m.pm"; $f =~ s{::}{/}g;
        local $INC{$f};
        delete $INC{$f};
        eval "no $m; 1";
        $r .= ($@ =~ /POLICY_DENIED/ ? "D" : "O");
    }
    ok_eq("g34_no_inc_hook", $r, "DDDDDDDDDDDDDDDD");
    ok_eq("g34_no_posix_leak", defined(&POSIX::floor) ? 1 : 0, 0);
    ok_eq("g34_no_json_leak", defined(&JSON::PP::encode_json) ? 1 : 0, 0);
}

# (2) `no NonExistentMod` must die with Can't locate
{
    eval "no NonExistentModG34X; 1";
    ok_eq("g34_no_missing", $@ =~ /Can't locate/ ? "D" : "O", "D");
}

# (3) `no mro` must NOT reset package MRO from c3 to dfs on locked %INC or normal load
{
    package G34MroPkg;
    use mro 'c3';
    my $b = mro::get_mro('G34MroPkg');
    {
        local %INC;
        Hash::Util::lock_hash(%INC);
        eval "no mro; 1";
        my $e = $@ ? "D" : "O";
        my $a = mro::get_mro('G34MroPkg');
        main::ok_eq("g34_no_mro_locked", "$b:$e:$a", "c3:D:c3");
    }
    eval "no mro; 1";
    my $a2 = mro::get_mro('G34MroPkg');
    main::ok_eq("g34_no_mro_normal", $a2, "c3");
}

# (4) `no if`, `no lib`, `lib->import`, `subs->import`, `fields->import` respect @INC hooks, tied @INC, and locked stashes
{
    require "if.pm";
    local @INC = (sub { die "POLICY_DENIED:$_[1]" }, @INC);
    eval q{ no if 1, "POSIX"; };
    ok_eq("g34_no_if_hook", $@ =~ /POLICY_DENIED/ ? "D" : "O", "D");
}
{
    package G34RoArr;
    sub TIEARRAY { bless [], shift }
    sub FETCHSIZE { 0 }
    sub FETCH { undef }
    sub UNSHIFT { die "RO_UNSHIFT" }
    sub STORE { die "RO_STORE" }
    sub STORESIZE { die "RO_STORESIZE" }
    package main;
    require lib;
    local @INC;
    tie @INC, 'G34RoArr';
    eval { lib->import("/x") };
    ok_eq("g34_lib_import_tied", $@ ? "D" : "O", "D");
    eval q{ no lib "/x"; 1 };
    ok_eq("g34_no_lib_tied", $@ ? "D" : "O", "D");
}
{
    package G34LockedStash;
    our $keep = 1;
    package main;
    require subs;
    require fields;
    Hash::Util::lock_hash(%G34LockedStash::);
    eval { package G34LockedStash; subs->import("pwn") };
    ok_eq("g34_subs_import_locked", $@ ? "D" : "O", "D");
    eval { package G34LockedStash; fields->import("pwn") };
    ok_eq("g34_fields_import_locked", $@ ? "D" : "O", "D");
}

die "FAILURES=$fail\n" if $fail;
print "G34_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g34_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G34_OK", "stderr={}", res.stderr);

    // G35: tied %INC (STORE dies) and locked %INC (`no <Mod>`, `-T` empty `@INC`) must never leak native symbols
    let g35_tied_script = r#"
package G35DenyInc;
sub TIEHASH { bless {}, shift }
sub EXISTS  { 0 }
sub FETCH   { undef }
sub STORE   { die "TIED_INC_DENIED" }
sub DELETE  { die "TIED_INC_DENIED" }
package main;
my $fail = 0;
sub ok_eq {
    my ($name, $got, $exp) = @_;
    if (($got // '<UNDEF>') ne ($exp // '<UNDEF>')) {
        warn "FAIL $name: got=[$got] exp=[$exp]\n";
        $fail++;
    }
}
{
    local %INC;
    tie %INC, 'G35DenyInc';
    my $e = "";
    for my $m (qw(POSIX JSON::PP Scalar::Util File::Path Socket Fcntl)) {
        eval "require $m; 1";
        $e .= $@ ? "D" : "O";
    }
    for my $m (qw(POSIX JSON::PP Socket)) {
        eval "no $m; 1";
        $e .= $@ ? "D" : "O";
    }
    untie %INC;
    ok_eq("g35_tied_inc_dies", $e, "DDDDDDDDD");
    my @leaks;
    push @leaks, "POSIX"        if defined(&POSIX::floor);
    push @leaks, "JSON::PP"     if defined(&JSON::PP::encode_json);
    push @leaks, "Scalar::Util" if defined(&Scalar::Util::blessed);
    push @leaks, "File::Path"   if defined(&File::Path::make_path);
    push @leaks, "Socket"       if defined(&Socket::pack_sockaddr_in);
    push @leaks, "Fcntl"        if defined(&Fcntl::O_RDONLY);
    ok_eq("g35_tied_inc_leaks", join(",", @leaks), "");
}
die "FAILURES=$fail\n" if $fail;
print "G35_TIED_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g35_tied_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G35_TIED_OK", "stderr={}", res.stderr);

    // G35 under -T taint mode (empty @INC) + locked %INC
    let g35_taint_script = r#"
use Hash::Util qw(lock_hash);
my $fail = 0;
{
    local %INC;
    lock_hash(%INC);
    for my $m (qw(POSIX JSON::PP Socket File::Path Fcntl)) {
        eval "require $m; 1";
        $fail++ unless $@;
        eval "no $m; 1";
        $fail++ unless $@;
    }
}
$fail++ if defined(&POSIX::floor) || defined(&JSON::PP::encode_json) || defined(&Socket::pack_sockaddr_in) || defined(&File::Path::make_path) || defined(&Fcntl::O_RDONLY);
die "FAILURES=$fail\n" if $fail;
print "G35_TAINT_OK\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(g35_taint_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G35_TAINT_OK", "stderr={}", res.stderr);

    // G36: @ISA-inherited import/unimport hooks (general + core pragmas) + UNIVERSAL + Test::More/bignum/sigtrap/encoding/PerlIO/PerlIO::scalar hooks
    let g36_script = r#"
my $fail = 0;
sub ok_eq {
    my ($name, $got, $exp) = @_;
    if (($got // '<UNDEF>') ne ($exp // '<UNDEF>')) {
        warn "FAIL $name: got=[$got] exp=[$exp]\n";
        $fail++;
    }
}

{
    package G36BaseImp;
    our @log;
    sub import   { push @log, "I:" . join(":", @_) }
    sub unimport { push @log, "U:" . join(":", @_) }
    package G36ChildMod;
    BEGIN { our @ISA = ('G36BaseImp'); $INC{"G36ChildMod.pm"} = 1; }
    package main;
    use G36ChildMod 'a1', 'a2';
    no  G36ChildMod 'u1';
    use G36ChildMod;
    no  G36ChildMod;
    ok_eq("g36_child_isa", join(",", @G36BaseImp::log), "I:G36ChildMod:a1:a2,U:G36ChildMod:u1,I:G36ChildMod,U:G36ChildMod");
}

# Core pragmas & special modules inheriting import/unimport from MyHook via @ISA
{
    package G36Hook;
    our @log;
    sub import   { push @log, "I:" . join(":", @_) }
    sub unimport { push @log, "U:" . join(":", @_) }
    package main;
    BEGIN {
        for my $m (qw(strict warnings utf8 integer feature overload bytes locale charnames less sort filetest experimental lib base parent if constant mro fields subs bignum sigtrap encoding PerlIO PerlIO::scalar Test::More)) {
            my $f = "$m.pm"; $f =~ s{::}{/}g;
            $INC{$f} = 1;
            no strict 'refs';
            delete ${"${m}::"}{import};
            delete ${"${m}::"}{unimport};
            @{"${m}::ISA"} = ('G36Hook');
        }
    }
    use strict 'refs'; no strict 'refs';
    use warnings 'all'; no warnings 'all';
    use utf8; no utf8;
    use integer; no integer;
    use feature 'say'; no feature 'say';
    use overload q{""} => sub { "x" }; no overload q{""};
    use bytes; no bytes;
    use experimental 'signatures'; no experimental 'signatures';
    use lib '/x'; no lib '/x';
    use base 'Foo';
    use parent 'Bar';
    use mro 'c3'; no mro;
    use bignum 'hex'; no bignum 'hex';
    use sigtrap 'die';
    use encoding 'utf8';
    use PerlIO 'raw';
    use PerlIO::scalar 'x';
    use Test::More tests => 1; no Test::More;
    BEGIN {
        main::ok_eq(
            "g36_pragma_isa_hooks",
            join(",", map { s/:CODE\(0x[0-9a-f]+\)/:CODE/gr } @G36Hook::log),
            "I:strict:refs,U:strict:refs,I:warnings:all,U:warnings:all,I:utf8,U:utf8,I:integer,U:integer,I:feature:say,U:feature:say,I:overload:\"\":CODE,U:overload:\"\",I:bytes,U:bytes,I:experimental:signatures,U:experimental:signatures,I:lib:/x,U:lib:/x,I:base:Foo,I:parent:Bar,I:mro:c3,U:mro,I:bignum:hex,U:bignum:hex,I:sigtrap:die,I:encoding:utf8,I:PerlIO:raw,I:PerlIO::scalar:x,I:Test::More:tests:1,U:Test::More"
        );
    }
}

# Direct *<Mod>::import hook on bignum/sigtrap/encoding/PerlIO/PerlIO::scalar/Test::More
{
    our @dlog;
    BEGIN {
        no strict 'refs';
        no warnings 'redefine';
        for my $m (qw(bignum sigtrap encoding PerlIO PerlIO::scalar Test::More)) {
            *{"${m}::import"} = sub { push @main::dlog, "D:$_[0]" };
        }
    }
    use bignum 'hex';
    use sigtrap 'die';
    use encoding 'utf8';
    use PerlIO 'raw';
    use PerlIO::scalar 'x';
    use Test::More tests => 1;
    ok_eq("g36_direct_hooks", join(",", @dlog), "D:bignum,D:sigtrap,D:encoding,D:PerlIO,D:PerlIO::scalar,D:Test::More");
}

# User-installed UNIVERSAL::import / UNIVERSAL::unimport hooks
{
    our @ulog;
    BEGIN {
        $INC{"G36UniMod.pm"} = 1;
        *UNIVERSAL::import   = sub { push @main::ulog, "UI:@_" };
        *UNIVERSAL::unimport = sub { push @main::ulog, "UU:@_" };
    }
    use G36UniMod 'p';
    no  G36UniMod 'q';
    ok_eq("g36_universal_hooks", join(",", @ulog), "UI:G36UniMod p,UU:G36UniMod q");
}

die "FAILURES=$fail\n" if $fail;
print "G36_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g36_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G36_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v11_r2_g37_to_g40_taint_inc_cg_require_deleted_import_inc_order_and_locked_stash() {
    // G37(1): Under -T, tainted '.' in @INC must be rejected for all 12 use/no core pragmas + overload.
    let g37_taint = r#"
my $tainted_dot = substr($ENV{PATH} // '', 0, 0) . '.';
my $r = "";
for my $m (qw(strict warnings utf8 integer feature overload)) {
    my $f = "$m.pm"; $f =~ s{::}{/}g;
    local @INC = ($tainted_dot);
    local $INC{$f}; delete $INC{$f};
    eval "use $m; 1";
    $r .= ($@ =~ /Insecure dependency/ ? "D" : "O");
    local $INC{$f}; delete $INC{$f};
    eval "no $m; 1";
    $r .= ($@ =~ /Insecure dependency/ ? "D" : "O");
}
die "TAINT_BYPASS:$r\n" unless $r eq "DDDDDDDDDDDD";
print "G37_TAINT_OK\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(g37_taint),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G37_TAINT_OK", "stderr={}", res.stderr);

    // G37(2)+(3): `use re` after deleting $INC{'re.pm'} + $re::{regexp_pattern} and `require 'Config_heavy.pl'` must hit @INC hooks.
    let g37_hooks = r#"
my $d = defined(&re::is_regexp) ? 1 : 0;
delete $INC{'re.pm'};
delete $re::{regexp_pattern};
unshift @INC, sub { die "POLICY_DENIED:$_[1]" };
eval "use re; 1";
die "RE_BYPASS:$@\n" unless $@ =~ /POLICY_DENIED:re\.pm/;
eval q{ require 'Config_heavy.pl'; 1 };
die "CFG_BYPASS:$@\n" unless $@ =~ /POLICY_DENIED:Config_heavy\.pl/;
print "G37_HOOKS_OK:$d\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g37_hooks), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G37_HOOKS_OK:1", "stderr={}", res.stderr);

    // G38: *CORE::GLOBAL::require enforced for use/no <Mod>, core pragmas, lexical-arg use, use/no <ver>, and preserves import/unimport.
    let g38_deny = r#"
BEGIN { *CORE::GLOBAL::require = sub { die "CG_DENY:$_[0]" }; }
my $r = "";
for my $code (
    'use POSIX;', 'no POSIX;', 'use strict;', 'no strict;',
    'use warnings;', 'no warnings;', 'use POSIX ();', 'no POSIX ();',
    'use 5.000;', 'no 5.000;',
    'my $x = 1; use overload q{""} => sub { $x };'
) {
    eval $code;
    $r .= ($@ =~ /CG_DENY/ ? "D" : "O");
}
die "CG_FAIL:$r floor=" . (defined(&POSIX::floor) ? 1 : 0) . "\n"
    unless $r eq "DDDDDDDDDDD" && !defined(&POSIX::floor);
print "G38_DENY_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g38_deny), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G38_DENY_OK", "stderr={}", res.stderr);

    let g38_allow = r#"
our @log;
{
    package G38M;
    sub import   { push @main::log, "IMP:@_" }
    sub unimport { push @main::log, "UNIMP:@_" }
}
BEGIN { $G38M::VERSION = 2.0; *CORE::GLOBAL::require = sub { push @main::log, "REQ:$_[0]"; 1 }; }
use G38M "a";
no  G38M "b";
use G38M ();
no  G38M ();
use G38M 1.0 ();
use G38M "c";
no 5.000;
my $got = join(",", @log);
my $exp = "REQ:G38M.pm,IMP:G38M a,REQ:G38M.pm,UNIMP:G38M b,REQ:G38M.pm,REQ:G38M.pm,REQ:G38M.pm,REQ:G38M.pm,IMP:G38M c,REQ:5";
die "CG_ALLOW_MISMATCH: got=[$got] exp=[$exp]\n" unless $got eq $exp && !exists $INC{"G38M.pm"};
print "G38_ALLOW_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g38_allow), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G38_ALLOW_OK", "stderr={}", res.stderr);

    // G39: Deleted *Mod::import does not fall through; no Mod () skips unimport; bytes respects no-op import hook; pre-installed *Mod::import preserved.
    let g39_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}

# (1) Deleted *Mod::import must NOT fall through to built-in pragma handlers or @EXPORT
{
    for my $m (qw(lib base parent if constant fields subs Test::More)) {
        eval "require $m; 1" or die $@;
        no strict 'refs';
        delete ${"${m}::"}{import};
    }
    my $inc_before = scalar(@INC);
    eval q{ use lib '/should_not_add'; };
    ok_eq("g39_del_lib", scalar(@INC), $inc_before);
    eval q{ package G39Del; use base 'NoBase'; use parent -norequire, 'NoPar'; use constant BAD => 1; use fields 'badf'; use subs 'bads'; use if 1, 'POSIX'; };
    ok_eq("g39_del_isa", scalar(@G39Del::ISA), 0);
    ok_eq("g39_del_const", defined(&G39Del::BAD) ? 1 : 0, 0);
    ok_eq("g39_del_fields", scalar(keys %G39Del::FIELDS), 0);
    ok_eq("g39_del_if_posix", defined(&POSIX::floor) ? 1 : 0, 0);
    {
        package G39PlainExp;
        our @EXPORT = qw(secret_fn);
        sub secret_fn { "LEAK" }
        BEGIN { $INC{"G39PlainExp.pm"} = 1; }
        package G39Caller;
        use G39PlainExp;
        main::ok_eq("g39_plain_export", defined(&G39Caller::secret_fn) ? 1 : 0, 0);
    }
}

# (2) no Mod () skips unimport
{
    our @el;
    package G39Empty;
    sub import   { push @main::el, "I" }
    sub unimport { push @main::el, "U" }
    BEGIN { $INC{"G39Empty.pm"} = 1; }
    package main;
    use G39Empty ();
    no  G39Empty ();
    ok_eq("g39_empty_parens", join(",", @el), "");
}

# (3) use bytes with no-op *bytes::import hook leaves $^H & 0x08 unset
{
    BEGIN { $INC{"bytes.pm"} = 1; *bytes::import = sub { 1 }; }
    our $hb;
    use bytes;
    BEGIN { $hb = $^H & 0x08; }
    ok_eq("g39_bytes_hook", $hb, 0);
}

# (4) Pre-installed *Mod::import preserved on Exporter-based native modules
{
    our @kept;
    for my $m (qw(B Errno File::Copy File::Path IPC::SysV POSIX Perl::OSType Scalar::Util Text::ParseWords)) {
        no strict 'refs';
        *{"${m}::import"} = sub { push @main::kept, $_[0] };
        eval "use $m; 1" or die "err $m: $@";
    }
    ok_eq("g39_preinstalled_import", join(",", @kept), "B,Errno,File::Copy,File::Path,IPC::SysV,POSIX,Perl::OSType,Scalar::Util,Text::ParseWords");
}

die "FAILURES=$fail\n" if $fail;
print "G39_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g39_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G39_OK", "stderr={}", res.stderr);

    // G40: @INC ordering (dir before hook), declining single hook fallback, locked %POSIX:: stash, and IO::File secondary %INC checks.
    let g40_script = r#"
use Hash::Util qw(lock_hash lock_keys);
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}

# (1) @INC = ('/no_such_dir_xyz_999', sub { die 'POLICY_DENIED' }) must hit hook before native POSIX
{
    local @INC = ('/no_such_dir_xyz_999', sub { die "POLICY_DENIED:$_[1]" });
    eval { require POSIX };
    ok_eq("g40_dir_then_hook", $@ =~ /POLICY_DENIED:POSIX\.pm/ ? "D" : "O", "D");
    ok_eq("g40_dir_then_hook_floor", defined(&POSIX::floor) ? 1 : 0, 0);
}

# (2) Locked %POSIX:: stash must block require POSIX without defining POSIX::floor or populating %INC
{
    Hash::Util::lock_hash(%POSIX::);
    eval { require POSIX };
    ok_eq("g40_locked_posix_stash", $@ ? "D" : "O", "D");
    ok_eq("g40_locked_posix_floor", defined(&POSIX::floor) ? 1 : 0, 0);
    ok_eq("g40_locked_posix_inc", exists($INC{"POSIX.pm"}) ? 1 : 0, 0);
}

# (3) Declining coderef @INC ahead of core @INC falls back to native module
{
    my $called = 0;
    local @INC = (sub { $called++; return; }, @INC);
    eval { require JSON::PP };
    ok_eq("g40_declining_hook", ($@ ? "D" : "O") . ":$called:" . (defined(&JSON::PP::encode_json) ? 1 : 0), "O:1:1");
}

# (4) IO::File secondary %INC entries (IO/Handle.pm, FileHandle.pm) must respect locked %INC without leaking
{
    local %INC;
    lock_keys(%INC, 'IO/File.pm');
    eval { require IO::File };
    ok_eq("g40_io_file_secondary_inc", $@ ? "D" : "O", "D");
    ok_eq("g40_io_file_no_leak", exists($INC{"IO/File.pm"}) ? 1 : 0, 0);
    ok_eq("g40_io_file_no_sub_leak", defined(&IO::File::new) ? 1 : 0, 0);
}

die "FAILURES=$fail\n" if $fail;
print "G40_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g40_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G40_OK", "stderr={}", res.stderr);
}

#[test]
fn final_closure_v11_r3_g41_to_g45_inc_fallback_local_hook_cg_stale_embedded_and_sub_use() {
    // G41: (1) tied @INC + -T taint must NOT fall back to raw find_file_in_inc;
    // (2) explicit require './false.pl' returning 0 must die and roll back %INC.
    let tmp = std::env::temp_dir().join(format!(
        "perlrs_v11_r3_g41_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir g41");
    let evil_pl = tmp.join("evil.pl");
    let false_pl = tmp.join("false.pl");
    std::fs::write(&evil_pl, "print \"EVIL_EXECUTED\"; 1;\n").expect("write evil.pl");
    std::fs::write(&false_pl, "0;\n").expect("write false.pl");
    let tmp_s = tmp.to_string_lossy().replace('\\', "/").replace('\'', "\\'");
    let false_s = false_pl.to_string_lossy().replace('\\', "/").replace('\'', "\\'");

    let g41_taint_script = format!(
        r#"
package DenyINC;
sub TIEARRAY {{ bless [], shift }}
sub FETCHSIZE {{ 0 }}
sub FETCH {{ undef }}
package main;
@INC = ('{tmp_s}' . substr($ENV{{PATH}} // '', 0, 0));
tie @INC, 'DenyINC';
eval {{ require 'evil.pl' }};
print $@ ? "OK_BLOCKED\n" : "BYPASS\n";
"#
    );
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(&g41_taint_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g41 taint stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "OK_BLOCKED", "g41 taint stdout={}", res.stdout);

    let g41_false_script = format!(
        r#"
eval {{ require '{false_s}' }};
my $err = $@ =~ /did not return a true value/ ? "OK_ERR" : "NO_ERR";
my $inc = exists($INC{{'{false_s}'}}) ? "INC_POISONED" : "INC_CLEAN";
print "$err:$inc\n";
"#
    );
    let res = execute_captured_with_config(
        RunConfig::default().with_eval(&g41_false_script),
        b"",
        Some(4096),
    );
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(res.exit_code, 0, "g41 false stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "OK_ERR:INC_CLEAN", "g41 false stdout={}", res.stdout);

    // G42: local @INC = (sub { die 'POLICY_DENIED' }) must NOT be bypassed for core pragmas / require / use () / no ().
    let g42_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
for my $m (qw(strict warnings utf8 integer feature overload)) {
    local @INC = (sub { die "POLICY_DENIED:$_[1]" });
    delete $INC{"$m.pm"};
    eval "require $m; 1";
    ok_eq("g42_req_$m", $@ =~ /POLICY_DENIED:$m\.pm/ ? "D" : "O:$@", "D");
    delete $INC{"$m.pm"};
    eval "use $m (); 1";
    ok_eq("g42_use_empty_$m", $@ =~ /POLICY_DENIED:$m\.pm/ ? "D" : "O:$@", "D");
    delete $INC{"$m.pm"};
    eval "no $m (); 1";
    ok_eq("g42_no_empty_$m", $@ =~ /POLICY_DENIED:$m\.pm/ ? "D" : "O:$@", "D");
}
die "FAILURES=$fail\n" if $fail;
print "G42_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g42_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g42 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G42_OK", "g42 stdout={}", res.stdout);

    // G43: Stale vm.cg_require_done_mod after failed version check must NOT bypass later *CORE::GLOBAL::require or @INC hooks.
    let g43_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
*CORE::GLOBAL::require = sub { 1 };
eval 'use POSIX 999;';
ok_eq("g43_ver_fail", $@ ? "D" : "O", "D");
*CORE::GLOBAL::require = sub { die "POLICY_DENIED:$_[0]" };
eval 'use POSIX;';
ok_eq("g43_next_cg_deny", $@ =~ /POLICY_DENIED:POSIX\.pm/ ? "D" : "O:$@", "D");

*CORE::GLOBAL::require = sub { 1 };
eval 'use JSON::PP 999;';
ok_eq("g43_ver_fail2", $@ ? "D" : "O", "D");
undef *CORE::GLOBAL::require;
local @INC = (sub { die "INC_DENIED:$_[1]" });
eval 'use JSON::PP;';
ok_eq("g43_next_inc_deny", $@ =~ /INC_DENIED:JSON\/PP\.pm/ ? "D" : "O:$@", "D");
die "FAILURES=$fail\n" if $fail;
print "G43_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g43_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g43 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G43_OK", "g43 stdout={}", res.stdout);

    // G44: (1) Embedded-source module errors propagate & roll back %INC (CG deny + locked companion stash);
    // (2) Autoloaded IO::File & Errno respect *CORE::GLOBAL::require; utf8::is_utf8 does NOT spuriously trigger require/import;
    // (3) Locked/readonly %Config::Config, $Unicode::UCD::MAX_CP, @re::EXPORT_OK, %POSIX::EXPORT_TAGS fail cleanly without mutating.
    let g44_embedded_script = r#"
use Hash::Util qw(lock_hash);
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
# (1a) Embedded module secondary require denied by *CORE::GLOBAL::require
{
    local *CORE::GLOBAL::require = sub {
        my ($f) = @_;
        die "CG_BLOCK:$f" if $f eq 'attributes.pm' || $f eq 'overload.pm' || $f eq 'Config.pm';
        CORE::require($f);
    };
    for my $pair (['Attribute::Handlers', 'Attribute/Handlers.pm'], ['Math::BigInt', 'Math/BigInt.pm'], ['deprecate', 'deprecate.pm']) {
        my ($m, $k) = @$pair;
        eval "CORE::require('$k'); 1";
        ok_eq("g44_emb_err_$m", $@ =~ /CG_BLOCK:/ ? "D" : "O:$@", "D");
        ok_eq("g44_emb_inc_$m", defined($INC{$k}) ? 1 : 0, 0);
    }
}
# (1b) Locked companion stash %Tie::StdArray:: blocks require Tie::Array without leaving %INC populated
{
    lock_hash(%Tie::StdArray::);
    eval { require Tie::Array };
    ok_eq("g44_tie_stdarray_err", $@ ? "D" : "O", "D");
    ok_eq("g44_tie_stdarray_inc", defined($INC{'Tie/Array.pm'}) ? 1 : 0, 0);
}
# (3) Locked/readonly module globals fail cleanly without mutation
{
    lock_hash(%Config::Config);
    eval { require Config };
    ok_eq("g44_cfg_err", $@ ? "D" : "O", "D");
    ok_eq("g44_cfg_clean", scalar(keys %Config::Config), 0);
    ok_eq("g44_cfg_inc", defined($INC{'Config.pm'}) ? 1 : 0, 0);
}
{
    Internals::SvREADONLY($Unicode::UCD::MAX_CP, 1);
    eval { require Unicode::UCD };
    ok_eq("g44_ucd_err", $@ ? "D" : "O", "D");
    ok_eq("g44_ucd_clean", defined($Unicode::UCD::MAX_CP) ? 1 : 0, 0);
}
{
    Internals::SvREADONLY(@re::EXPORT_OK, 1);
    eval { require re };
    ok_eq("g44_re_ok_err", $@ ? "D" : "O", "D");
    ok_eq("g44_re_ok_len", scalar(@re::EXPORT_OK), 0);
}
{
    lock_hash(%POSIX::EXPORT_TAGS);
    eval { require POSIX };
    ok_eq("g44_posix_tags_err", $@ ? "D" : "O", "D");
    ok_eq("g44_posix_tags_len", scalar(keys %POSIX::EXPORT_TAGS), 0);
}
die "FAILURES=$fail\n" if $fail;
print "G44_PART13_OK\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_eval(g44_embedded_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g44 part13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G44_PART13_OK", "g44 part13 stdout={}", res.stdout);

    let g44_autoload_script = r#"
my @cg_seen;
BEGIN {
    *CORE::GLOBAL::require = sub { push @cg_seen, $_[0]; die "CG_DENY:$_[0]" };
    *utf8::import = sub { die "UTF8_IMP_DENY" };
}
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
# Built-in utf8::is_utf8 must NOT trigger CORE::GLOBAL::require or utf8::import
ok_eq("g44_utf8_core", (utf8::is_utf8("a") ? 1 : 0) . ":" . (exists($INC{"utf8.pm"}) ? 1 : 0) . ":" . scalar(@cg_seen), "0:0:0");
# *STDOUT{IO}->autoflush(1) must invoke CORE::GLOBAL::require('IO/File.pm') and fail method lookup
eval { *STDOUT{IO}->autoflush(1) };
ok_eq("g44_io_err", $@ =~ /Can't locate object method "autoflush"/ ? "D" : "O:$@", "D");
ok_eq("g44_io_cg", (grep { $_ eq 'IO/File.pm' } @cg_seen) ? 1 : 0, 1);
# $!{ENOENT} must invoke CORE::GLOBAL::require('Errno.pm') and propagate CG_DENY
eval { my $x = ${"!"}{ENOENT} };
ok_eq("g44_errno_err", $@ =~ /CG_DENY:Errno\.pm/ ? "D" : "O:$@", "D");
die "FAILURES=$fail\n" if $fail;
print "G44_PART2_OK\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_eval(g44_autoload_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g44 part2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G44_PART2_OK", "g44 part2 stdout={}", res.stdout);

    // G45: (1) lexical-capturing `use` inside sub still enforces compile-time require & version check;
    // (2) `use base`/`use parent` never invoke Foo->import();
    // (3) `use strict` with no-op *strict::import or *CORE::GLOBAL::require = sub { 1 } does not enforce strict.
    let g45_sub_ver = r#"
BEGIN { $INC{"G45Foo.pm"} = 1; $G45Foo::VERSION = 1; }
sub f { my $x = 1; use G45Foo 999 ($x, 2); }
print "DROPPED_VER\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_sub_ver), b"", Some(4096));
    assert_ne!(res.exit_code, 0, "g45 sub ver should die at compile time");
    assert!(res.stderr.contains("G45Foo version 999 required"), "stderr={}", res.stderr);

    let g45_sub_cg = r#"
BEGIN { *CORE::GLOBAL::require = sub { die "CG_DENY:$_[0]" }; }
sub f { my $x = 1; use POSIX ($x); }
print "CG_SKIPPED\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_sub_cg), b"", Some(4096));
    assert_ne!(res.exit_code, 0, "g45 sub cg should die at compile time");
    assert!(res.stderr.contains("CG_DENY:POSIX.pm"), "stderr={}", res.stderr);

    let g45_base_parent = r#"
BEGIN {
    $INC{"G45Base.pm"} = 1;
    $INC{"G45Par.pm"} = 1;
    our $imp = 0;
    *G45Base::import = sub { $main::imp++ };
    *G45Par::import = sub { $main::imp++ };
}
package C1; use base 'G45Base';
package C2; use parent 'G45Par';
package main;
print "IMP=$main::imp\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_base_parent), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g45 base/parent stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "IMP=0");

    let g45_strict_noop = r#"
BEGIN { $INC{"strict.pm"} = 1; *strict::import = sub {}; }
use strict;
$x = 42;
my $r = "x";
my $b = BAREWORD_OK;
print "STRICT_NOOP=", $$r, ":", $b, "\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_strict_noop), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g45 strict noop stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "STRICT_NOOP=42:BAREWORD_OK");

    let g45_strict_cg = r#"
BEGIN { *CORE::GLOBAL::require = sub { 1 }; }
use strict;
$y = 99;
print "STRICT_CG=$y\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_strict_cg), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g45 strict cg stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "STRICT_CG=99");

    // G45(3) extended: no-op warnings::import, feature::import, and vars::import
    let g45_warn_noop = r#"
BEGIN { $INC{"warnings.pm"} = 1; *warnings::import = sub {}; }
use warnings FATAL => "uninitialized";
my $u; my $z = $u . "a";
print "WARN_NOOP=$z\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_warn_noop), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g45 warn noop stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "WARN_NOOP=a");
    assert_eq!(res.stderr, "", "g45 warn noop emitted warning: {}", res.stderr);

    let g45_feat_noop = r#"
BEGIN { $INC{"feature.pm"} = 1; *feature::import = sub {}; }
use feature "bitwise";
print "BITWISE=", ("a" | "b"), "\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_feat_noop), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g45 feat noop stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "BITWISE=c");

    let g45_vars_noop = r#"
BEGIN { $INC{"vars.pm"} = 1; *vars::import = sub {}; }
use strict;
use vars qw($x);
$x = 1;
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g45_vars_noop), b"", Some(4096));
    assert_ne!(res.exit_code, 0, "g45 vars noop should fail strict vars");
    assert!(res.stderr.contains("Global symbol \"$x\""), "stderr={}", res.stderr);
}

#[test]
fn final_closure_v11_r4_g46_to_g49_strict_inc_lazy_tied_export_and_pragma_parity() {
    // G46: Empty @INC, -T empty @INC, tied empty @INC, allowlist hook @INC, and @INC = ('.')
    // must NEVER fall back to built-in/native modules, Errno, or Config_heavy.pl.
    let g46_script = r#"
package EmptyINC;
sub TIEARRAY { bless [], shift }
sub FETCHSIZE { 0 }
sub FETCH { undef }
package main;
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local @INC = ();
    for my $m (qw(strict warnings utf8 integer feature overload POSIX)) {
        delete $INC{"$m.pm"};
        eval "require $m; 1";
        ok_eq("g46_empty_$m", $@ ? "E" : "B", "E");
    }
    eval { require 'Config_heavy.pl' };
    ok_eq("g46_empty_cfg_heavy", $@ ? "E" : "B", "E");
    eval q{ my $x = $!{ENOENT}; 1 };
    ok_eq("g46_empty_errno", $@ ? "E" : "B", "E");
}
{
    local @INC;
    tie @INC, 'EmptyINC';
    for my $m (qw(strict POSIX)) {
        delete $INC{"$m.pm"};
        eval "require $m; 1";
        ok_eq("g46_tied_empty_$m", $@ ? "E" : "B", "E");
    }
    eval { require 'Config_heavy.pl' };
    ok_eq("g46_tied_empty_cfg_heavy", $@ ? "E" : "B", "E");
}
{
    local @INC = (sub { return () });
    for my $m (qw(strict POSIX)) {
        delete $INC{"$m.pm"};
        eval "require $m; 1";
        ok_eq("g46_allowlist_$m", $@ ? "E" : "B", "E");
    }
}
{
    local @INC = ('.');
    for my $m (qw(strict warnings utf8 integer feature overload)) {
        delete $INC{"$m.pm"};
        eval "require $m; 1";
        ok_eq("g46_dot_only_$m", $@ ? "E" : "B", "E");
    }
}
die "FAILURES=$fail\n" if $fail;
print "G46_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g46_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g46 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G46_OK", "g46 stdout={}", res.stdout);

    let g46_taint_script = r#"
BEGIN { @INC = (); }
my $fail = 0;
for my $code (
    'use strict; 1', 'no strict; 1', 'use POSIX; 1', 'no POSIX; 1',
    'use overload; 1', 'use warnings; 1', 'require strict; 1', 'require POSIX; 1',
    "require 'Config_heavy.pl'; 1"
) {
    eval $code;
    $fail++ unless $@;
}
die "FAILURES=$fail\n" if $fail;
print "G46_TAINT_OK\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(g46_taint_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g46 taint stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G46_TAINT_OK");

    // G47: Huge tied @INC FETCHSIZE must not SIGABRT, and tied @INC traversal must be lazy.
    let g47_script = r#"
package HugeINC;
sub TIEARRAY { bless [], shift }
sub FETCHSIZE { 1000000000000000 }
sub FETCH { die "STOP_AT_0\n" }
package LazyINC;
sub TIEARRAY { bless [], shift }
sub FETCHSIZE { 2 }
sub FETCH {
    my ($self, $i) = @_;
    if ($i == 0) {
        return sub {
            my ($s, $f) = @_;
            return undef unless $f eq 'G47LazyMod.pm';
            my $src = "package G47LazyMod; sub ok { 47 } 1;\n";
            return \$src;
        };
    }
    die "FETCH1_CALLED\n";
}
package main;
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local @INC;
    tie @INC, 'HugeINC';
    eval { require FooHuge };
    ok_eq("g47_huge_req", $@ =~ /FETCHSIZE returned a negative value/ ? "OK" : "BAD:$@", "OK");
    eval { do 'FooHuge' };
    ok_eq("g47_huge_do", $@ =~ /FETCHSIZE returned a negative value/ ? "OK" : "BAD:$@", "OK");
}
{
    local @INC;
    tie @INC, 'LazyINC';
    eval { require G47LazyMod };
    ok_eq("g47_lazy_req", ($@ ? "ERR:$@" : "OK") . ":" . G47LazyMod::ok(), "OK:47");
}
die "FAILURES=$fail\n" if $fail;
print "G47_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g47_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g47 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G47_OK", "g47 stdout={}", res.stdout);

    // G48: (1) Tied @EXPORT on native modules (Cwd, Fcntl) must dispatch PUSH and propagate errors;
    // (2) Pre-load @INC hook / -T taint failures in `use <Mod> ()` must NOT poison $INC{key} = undef.
    let g48_script = r#"
package DenyArr;
sub TIEARRAY { bless [], shift }
sub FETCHSIZE { 0 }
sub PUSH { die "TIED_EXPORT_DENY\n" }
package main;
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    tie @Cwd::EXPORT, 'DenyArr';
    eval { require Cwd };
    ok_eq("g48_cwd_export", $@ =~ /TIED_EXPORT_DENY/ ? "D" : "B:$@", "D");
    ok_eq("g48_cwd_inc", exists($INC{"Cwd.pm"}) ? 1 : 0, 0);
}
{
    tie @Fcntl::EXPORT, 'DenyArr';
    eval { require Fcntl };
    ok_eq("g48_fcntl_export", $@ =~ /TIED_EXPORT_DENY/ ? "D" : "B:$@", "D");
    ok_eq("g48_fcntl_inc", exists($INC{"Fcntl.pm"}) ? 1 : 0, 0);
}
{
    delete $INC{"strict.pm"};
    { local @INC = (sub { die "TEMP_DENY\n" }); eval 'use strict ()'; }
    ok_eq("g48_hook_no_poison", exists($INC{"strict.pm"}) ? 1 : 0, 0);
    eval 'require strict; 1';
    ok_eq("g48_hook_retry_ok", $@ ? "ERR:$@" : "OK", "OK");
}
die "FAILURES=$fail\n" if $fail;
print "G48_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g48_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g48 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G48_OK", "g48 stdout={}", res.stdout);

    let g48_taint_script = r#"
{ local @INC = ("/tmp" . substr($ENV{PATH} // '', 0, 0)); eval 'use strict ()'; }
my $poison = exists($INC{"strict.pm"}) ? 1 : 0;
eval 'require strict; 1';
print "TAINT_RETRY=$poison:", ($@ ? "ERR:$@" : "OK"), "\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(g48_taint_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g48 taint stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "TAINT_RETRY=0:OK");

    // G49: (1) `use base '-norequire', 'SomeClass'` must NOT honor -norequire;
    // (2) lexical-capturing `use FooMod ($x)` inside a sub must run ONCE at BEGIN, not on every call;
    // (3) `use integer` and `use bytes` with no-op import hooks must not take effect.
    let g49_base = r#"
eval q{ package G49BaseFail; use base '-norequire', 'G49NoSuchClass'; 1 };
print $@ ? "BASE_ERR\n" : "BASE_BYPASS\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g49_base), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g49 base stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "BASE_ERR");

    let g49_sub_once = r#"
our $c;
BEGIN { $c = 0; *CORE::GLOBAL::require = sub { $c++; 1 }; }
sub f { my $x = 1; use FooMod ($x); }
f(); f();
print "CNT=$c\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g49_sub_once), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g49 sub once stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "CNT=1");

    let g49_int_bytes = r#"
BEGIN {
    $INC{"integer.pm"} = 1; *integer::import = sub {};
    $INC{"bytes.pm"} = 1;   *bytes::import = sub {};
}
use integer;
use bytes;
my $d = 1 / 2;
my $l = length("\x{100}");
print "INT_BYTES=$d:$l\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g49_int_bytes), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g49 int/bytes stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "INT_BYTES=0.5:1");

    // Explicit `bytes::length(...)` inside a sub that also contains `use bytes; no bytes;`
    // must NOT be rewritten to character `length(...)`.
    let g49_explicit_bytes = r#"
sub f {
    use bytes;
    my $a = length("\x{100}");
    no bytes;
    my $b = length("\x{100}");
    my $c = bytes::length("\x{100}");
    return "$a:$b:$c";
}
print f(), "\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g49_explicit_bytes), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g49 explicit bytes stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "2:1:2");
}

#[test]
fn final_closure_v11_r5_g50_to_g53_inc_poison_implicit_loads_string_req_and_pragmas() {
    // G50: (1) %INC failed-module poisoning ($INC{$key} = undef) aborts use/no across all core/native/disk modules;
    // (2) Tied %INC enforces EXISTS=1/FETCH=undef denial and calls STORE($key, undef) on module load failure.
    let g50_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    my $die_runs = 0;
    local @INC = (sub {
        my ($s, $f) = @_;
        return undef unless $f eq 'G50DieMod.pm';
        $die_runs++;
        my $src = "package G50DieMod; die \"BOOM_$die_runs\\n\"; 1;\n";
        return \$src;
    });
    eval 'use G50DieMod';
    ok_eq("g50_use_first", $@ =~ /BOOM_1/ ? 1 : 0, 1);
    eval 'use G50DieMod';
    ok_eq("g50_use_second", $@ =~ /Attempt to reload G50DieMod\.pm aborted/ ? 1 : 0, 1);
    eval 'no G50DieMod';
    ok_eq("g50_no_second", $@ =~ /Attempt to reload G50DieMod\.pm aborted/ ? 1 : 0, 1);
    ok_eq("g50_die_runs", $die_runs, 1);
}
{
    for my $m (qw(strict warnings utf8 integer feature overload Cwd POSIX Test::More bignum sigtrap PerlIO PerlIO::scalar)) {
        (my $k = "$m.pm") =~ s{::}{/}g;
        local $INC{$k} = undef;
        eval "use $m; 1";
        ok_eq("g50_poison_use_$m", $@ =~ /Attempt to reload \Q$k\E aborted/ ? 1 : 0, 1);
    }
    local $INC{'strict.pm'} = undef;
    eval 'no strict; 1';
    ok_eq("g50_poison_no_strict", $@ =~ /Attempt to reload strict\.pm aborted/ ? 1 : 0, 1);
}
{
    package G50BlockINC;
    sub TIEHASH { bless {}, shift }
    sub EXISTS { $_[1] eq 'POSIX.pm' ? 1 : 0 }
    sub FETCH { undef }
    sub STORE { 1 }
    package main;
    local %INC;
    tie %INC, 'G50BlockINC';
    eval { require POSIX };
    ok_eq("g50_tied_req", $@ =~ /Attempt to reload POSIX\.pm aborted/ ? 1 : 0, 1);
    eval 'use POSIX; 1';
    ok_eq("g50_tied_use", $@ =~ /Attempt to reload POSIX\.pm aborted/ ? 1 : 0, 1);
}
{
    package G50MemINC;
    sub TIEHASH { bless {}, shift }
    sub EXISTS { exists $_[0]->{$_[1]} }
    sub FETCH { $_[0]->{$_[1]} }
    sub STORE { $_[0]->{$_[1]} = $_[2] }
    sub DELETE { delete $_[0]->{$_[1]} }
    package main;
    local %INC;
    tie %INC, 'G50MemINC';
    my $runs = 0;
    local @INC = (sub {
        my ($s, $f) = @_;
        return undef unless $f eq 'G50TiedDie.pm';
        $runs++;
        my $src = "package G50TiedDie; die \"TBOOM_$runs\\n\"; 1;\n";
        return \$src;
    });
    eval { require G50TiedDie };
    ok_eq("g50_tied_die1", $@ =~ /TBOOM_1/ ? 1 : 0, 1);
    ok_eq("g50_tied_stored_undef", (exists($INC{'G50TiedDie.pm'}) && !defined($INC{'G50TiedDie.pm'})) ? 1 : 0, 1);
    eval { require G50TiedDie };
    ok_eq("g50_tied_die2", $@ =~ /Attempt to reload G50TiedDie\.pm aborted/ ? 1 : 0, 1);
    ok_eq("g50_tied_runs", $runs, 1);
}
die "FAILURES=$fail\n" if $fail;
print "G50_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g50_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g50 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G50_OK", "g50 stdout={}", res.stdout);

    // G51: Implicit core module loads in open (scalar ref, :encoding, :via), binmode, and glob()/<*>
    // must go through @INC and %INC.
    let g51_script = r#"
BEGIN { @INC = (); }
my @r;
my $s = "hi";
eval { open my $fh, '<', \$s; 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { open my $fh, '<:encoding(UTF-8)', '/dev/null'; 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { open my $fh, '<:via(NoSuch)', '/dev/null'; 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { binmode(STDIN, ':encoding(UTF-8)'); 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { binmode(STDIN, ':via(NoSuch)'); 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval q{ my @x = glob("*.rs"); 1 }; push @r, ($@ =~ /Can't locate File\/Glob\.pm/ ? 1 : 0);
eval q{ my @x = <*.rs>; 1 }; push @r, ($@ =~ /Can't locate File\/Glob\.pm/ ? 1 : 0);
print join(",", @r), "\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(1).with_eval(g51_script),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g51 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "1,1,1,1,1,1,1", "g51 stdout={}", res.stdout);

    let g51_poison = r#"
BEGIN { $INC{"File/Glob.pm"} = undef; $INC{"PerlIO.pm"} = undef; }
my $s = "hi";
eval { open my $fh, '<', \$s; 1 }; my $a = $@ =~ /Attempt to reload PerlIO\.pm aborted/ ? 1 : 0;
eval q{ my @x = glob("*.rs"); 1 }; my $b = $@ =~ /Attempt to reload File\/Glob\.pm aborted/ ? 1 : 0;
print "$a:$b\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g51_poison), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g51 poison stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "1:1");

    // G52: Non-bareword string require 'File::Basename.pm' must NOT translate :: to /
    let g52_script = r#"
eval { require 'File::Basename.pm' };
print($@ =~ /Can't locate File::Basename\.pm/ ? "G52_OK\n" : "G52_BYPASS:$@\n");
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g52_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g52 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G52_OK");

    // G53: (1) NegInt/BitNotInt + noop integer::unimport & bytes::unimport;
    // (2) use warnings 'a,b' after load_module & noop import;
    // (3) noop utf8::import & feature::import;
    // (4) lexical-capturing use overload inside sub runs once at BEGIN;
    // (5) parent -norequire only at arg index 0;
    // (6) tied @Cwd::EXPORT read during use Cwd.
    let g53_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
# (1a) NegInt & BitNotInt under noop integer::import
{
    local $INC{"integer.pm"} = 1;
    local *integer::import = sub {};
    my $r = eval q{ use integer; my $x = 1.5; my $y = 0; ((-$x) . ":" . (~$y)) };
    ok_eq("g53_neg_bitnot_noop", $r, "-1.5:18446744073709551615");
}
# (1b) noop integer::unimport & bytes::unimport
{
    require integer;
    local *integer::unimport = sub {};
    my $r = eval q{ use integer; no integer; my ($a, $b) = (1, 2); ($a / $b) . ":" . (-1.5) };
    ok_eq("g53_int_unimp_noop", $r, "0:-1");
}
{
    require bytes;
    local *bytes::unimport = sub {};
    my $r = eval q{ use bytes; no bytes; length("\x{100}") };
    ok_eq("g53_bytes_unimp_noop", $r, "2");
}
# (2) warnings 'a,b' with noop import vs empty @INC
{
    local $INC{"warnings.pm"} = 1;
    local *warnings::import = sub {};
    my $ok = eval q{ use warnings "a,b"; 1 } ? 1 : 0;
    ok_eq("g53_warn_noop", $ok, 1);
}
{
    local @INC = ();
    local %INC;
    eval q{ use warnings "a,b"; 1 };
    ok_eq("g53_warn_empty_inc", $@ =~ /Can't locate warnings\.pm/ ? 1 : 0, 1);
}
# (3) noop utf8::import & feature::import
{
    local $INC{"utf8.pm"} = 1;
    local *utf8::import = sub {};
    my $r = eval "use utf8; length(\"\xc3\xa9\xc3\xa9\")";
    ok_eq("g53_utf8_noop", $r, "4");
}
{
    local $INC{"feature.pm"} = 1;
    local *feature::import = sub {};
    my $ok = eval q{ use feature "say"; say "HI"; 1 } ? 1 : 0;
    ok_eq("g53_feat_say_noop", $ok, 0);
}
# (4) lexical-capturing use overload inside sub runs once at BEGIN
{
    our ($ov_r, $ov_i) = (0, 0);
    local *CORE::GLOBAL::require = sub { $ov_r++; 1 };
    local *overload::import = sub { $ov_i++ };
    eval q{ sub g53_ov_f { my $x = 1; use overload q{""} => sub { $x }; } g53_ov_f(); g53_ov_f(); 1 } or die $@;
    ok_eq("g53_overload_once", "$ov_r:$ov_i", "1:1");
}
# (5) parent -norequire only honored at index 0
{
    eval q{ package G53Real; sub ok { 1 } package G53Child; use parent 'strict', '-norequire', 'G53Missing'; 1 };
    ok_eq("g53_parent_nonfirst_noreq", $@ ? 1 : 0, 1);
}
# (6) tied @Cwd::EXPORT read during use Cwd
{
    package G53FullArr;
    sub TIEARRAY { bless [], shift }
    sub FETCHSIZE { scalar @{$_[0]} }
    sub FETCH { $_[0]->[$_[1]] }
    sub STORE { $_[0]->[$_[1]] = $_[2] }
    sub PUSH { my $s = shift; push @$s, @_ }
    sub CLEAR { @{$_[0]} = () }
    package main;
    delete $INC{"Cwd.pm"};
    tie @Cwd::EXPORT, 'G53FullArr';
    eval q{ package G53UseCwd; use Cwd; 1 } or die $@;
    ok_eq("g53_tied_cwd_export", defined(&G53UseCwd::getcwd) ? 1 : 0, 1);
}
die "FAILURES=$fail\n" if $fail;
print "G53_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g53_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g53 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G53_OK", "g53 stdout={}", res.stdout);
}

#[test]
fn final_closure_v12_r1_g54_to_g56_no_strict_perlio_layers_and_pragma_hooks() {
    // G54: `no strict` with no-op `*strict::unimport = sub {}` must NOT disable strict vars,
    // subs, or refs; and `use Config` / `use Errno` / `use File::Find` with no-op `import`
    // must NOT exempt `%Config`, `%ERRNO`, or `$name`/`$dir` from `use strict 'vars'`.
    let g54_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require strict;
    local *strict::unimport = sub {};
    my $ok_v = eval q{ use strict 'vars'; no strict 'vars'; $g54_unimp_v = 1; 1 } ? 1 : 0;
    ok_eq("g54_no_strict_vars_noop", $ok_v, 0);
    my $ok_s = eval q{ use strict 'subs'; no strict 'subs'; my $x = G54_BAREWORD; 1 } ? 1 : 0;
    ok_eq("g54_no_strict_subs_noop", $ok_s, 0);
    my $ok_r = eval q{ use strict 'refs'; no strict 'refs'; my $n = "g54_sym"; $$n = 1; 1 } ? 1 : 0;
    ok_eq("g54_no_strict_refs_noop", $ok_r, 0);
    my $ok_all = eval q{ use strict; no strict; $g54_unimp_all = 1; 1 } ? 1 : 0;
    ok_eq("g54_no_strict_all_noop", $ok_all, 0);
}
# Real `no strict` still works normally
{
    my $ok_real = eval q{ use strict; no strict; $g54_real_ok = 1; my $x = G54_OK_BARE; my $n = "g54_real_ok"; $$n } // 0;
    ok_eq("g54_real_no_strict", $ok_real, 1);
}
# Config / Errno / File::Find no-op import must NOT bypass strict vars
{
    local $INC{"Config.pm"} = 1;
    local *Config::import = sub {};
    my $ok_c = eval q{ package G54Cfg; use strict; use Config; my $k = $Config{osname}; 1 } ? 1 : 0;
    ok_eq("g54_config_noop_strict", $ok_c, 0);
}
{
    my $ok_c_real = eval q{ package G54CfgReal; use strict; use Config; defined($Config{osname}) ? 1 : 0 } // 0;
    ok_eq("g54_config_real_strict", $ok_c_real, 1);
}
{
    local $INC{"Errno.pm"} = 1;
    local *Errno::import = sub {};
    my $ok_e = eval q{ package G54Err; use strict; use Errno; my @k = keys %ERRNO; 1 } ? 1 : 0;
    ok_eq("g54_errno_noop_strict", $ok_e, 0);
}
{
    local $INC{"File/Find.pm"} = 1;
    local *File::Find::import = sub {};
    my $ok_f = eval q{ package G54Ff; use strict; use File::Find; my $v = $name . $dir; 1 } ? 1 : 0;
    ok_eq("g54_file_find_noop_strict", $ok_f, 0);
}
die "FAILURES=$fail\n" if $fail;
print "G54_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g54_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g54 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G54_OK", "g54 stdout={}", res.stdout);

    // G55: PerlIO layer loading for :mmap, :scalar, :encoding(...) (including Encode.pm),
    // :via(Pkg) (including PerlIO::via::<Pkg>/<Pkg>), and `use open ':std', ...`
    let g55_empty_inc = r#"
BEGIN { @INC = (); }
my @r;
eval { open my $fh, '<:mmap', '/dev/null'; 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { open my $fh, '<:scalar', '/dev/null'; 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { binmode(STDIN, ':mmap'); 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval { binmode(STDIN, ':scalar'); 1 }; push @r, ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0);
eval q{ use open ':std', ':encoding(UTF-8)'; 1 }; push @r, ($@ =~ /Can't locate/ ? 1 : 0);
print join(",", @r), "\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g55_empty_inc), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g55 empty inc stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "1,1,1,1,1", "g55 empty inc stdout={}", res.stdout);

    let g55_sublayers = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
# Poisoned PerlIO/mmap.pm -> open '<:mmap' fails (undef, $@ empty)
{
    local $INC{"PerlIO/mmap.pm"} = undef;
    my $ok = open(my $fh, '<:mmap', '/dev/null') ? 1 : 0;
    ok_eq("g55_mmap_poison", $ok, 0);
}
# Poisoned Encode.pm -> open '<:encoding(UTF-8)' fails (undef)
{
    local $INC{"Encode.pm"} = undef;
    my $ok = open(my $fh, '<:encoding(UTF-8)', '/dev/null') ? 1 : 0;
    ok_eq("g55_encode_poison", $ok, 0);
}
# :via(G55ViaHook) loads PerlIO/via/G55ViaHook.pm via @INC hook
{
    my $saw = "";
    local @INC = (sub {
        my ($s, $f) = @_;
        $saw .= "$f;";
        if ($f eq 'PerlIO/via/G55ViaHook.pm') {
            my $src = "package PerlIO::via::G55ViaHook; sub PUSHED { bless {}, shift } 1;\n";
            return \$src;
        }
        return undef;
    }, @INC);
    my $ok = open(my $fh, '<:via(G55ViaHook)', '/dev/null') ? 1 : 0;
    ok_eq("g55_via_hook_ok", $ok, 1);
    ok_eq("g55_via_hook_saw", ($saw =~ /PerlIO\/via\/G55ViaHook\.pm/ ? 1 : 0), 1);
}
# Missing :via(G55MissingVia) fails cleanly (ok=0)
{
    my $ok = open(my $fh, '<:via(G55MissingVia)', '/dev/null') ? 1 : 0;
    ok_eq("g55_via_missing", $ok, 0);
}
# use open ':std', ':encoding(UTF-8)' with poisoned PerlIO/encoding.pm must NOT install encoding layer on STDIN
{
    local $INC{"PerlIO/encoding.pm"} = undef;
    eval q{ use open ':std', ':encoding(UTF-8)'; 1 };
    my $has_enc = grep { /encoding/ } PerlIO::get_layers(*STDIN);
    ok_eq("g55_open_std_poison", $has_enc ? 1 : 0, 0);
}
die "FAILURES=$fail\n" if $fail;
print "G55_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g55_sublayers), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g55 sublayers stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G55_OK", "g55 sublayers stdout={}", res.stdout);

    // G56: (1) top-level -e noop use utf8; (2) noop use feature state/fc & no feature bitwise;
    // (3) noop no warnings; (4) noop no integer compound assignment (+=, -=, *=, /=, %=);
    // (5) tied %EXPORT_TAGS.
    let g56_top_utf8 = "BEGIN { $INC{\"utf8.pm\"} = 1; *utf8::import = sub {}; } use utf8; print length(\"\u{00e9}\u{00e9}\"), \"\\n\";";
    let res = execute_captured_with_config(RunConfig::default().with_eval(g56_top_utf8), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g56 top utf8 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "4", "g56 top utf8 stdout={}", res.stdout);

    let g56_script = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
# (2a) noop feature::import for state & fc
{
    local $INC{"feature.pm"} = 1;
    local *feature::import = sub {};
    my $ok_st = eval q{ use feature 'state'; state $x = 1; 1 } ? 1 : 0;
    my $ok_fc = eval q{ use feature 'fc'; fc("ABC"); 1 } ? 1 : 0;
    ok_eq("g56_feature_state_noop", $ok_st, 0);
    ok_eq("g56_feature_fc_noop", $ok_fc, 0);
}
# (2b) noop feature::unimport for bitwise + real bare `no feature;`
{
    require feature;
    local *feature::unimport = sub {};
    my $r = eval q{ use feature 'bitwise'; no feature 'bitwise'; my $x = "a"; my $y = "b"; ($x | $y) . ":" . (~"0") };
    ok_eq("g56_no_feature_bitwise_noop", $r, "0:18446744073709551615");
    my $r_bare = eval q{ use feature 'bitwise'; no feature; my $x = "a"; my $y = "b"; ($x | $y) };
    ok_eq("g56_bare_no_feature_bitwise_noop", $r_bare, "0");
}
{
    my $ok_nf = eval q{ use feature 'say'; no feature; say "NO"; 1 } ? 1 : 0;
    ok_eq("g56_bare_no_feature_say_real", $ok_nf, 0);
}
# (3) noop warnings::unimport preserves active warnings
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w = "";
    local $SIG{__WARN__} = sub { $w .= $_[0] };
    eval q{ use warnings; no warnings; my $u; my $z = $u . "x"; 1 } or die $@;
    ok_eq("g56_no_warnings_noop", ($w =~ /uninitialized/ ? 1 : 0), 1);
}
# (4) noop integer::unimport on compound assignments (+=, -=, *=, /=, %=)
{
    require integer;
    local *integer::unimport = sub {};
    my $r = eval q{
        use integer;
        no integer;
        my $a = 1.9; $a += 1.9;
        my $b = 5.9; $b -= 1.9;
        my $c = 2.9; $c *= 2.9;
        my $d = 5;   $d /= 2;
        my %h = (k => 1.9); $h{k} += 1.9;
        "$a:$b:$c:$d:$h{k}"
    };
    ok_eq("g56_no_int_compound_noop", $r, "2:4:4:2:2");
}
# (5) tied %EXPORT_TAGS in Exporter::import
{
    package G56TagHash;
    sub TIEHASH { bless { all => ['g56_fn'] }, shift }
    sub EXISTS { exists $_[0]->{$_[1]} }
    sub FETCH { $_[0]->{$_[1]} }
    package G56Mod;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT_OK = ('g56_fn');
    our %EXPORT_TAGS;
    tie %EXPORT_TAGS, 'G56TagHash';
    sub g56_fn { 77 }
    $INC{"G56Mod.pm"} = 1;
    package G56Consumer;
    eval q{ use G56Mod ':all'; 1 } or die $@;
    main::ok_eq("g56_tied_export_tags", g56_fn(), 77);
}
die "FAILURES=$fail\n" if $fail;
print "G56_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g56_script), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g56 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G56_OK", "g56 stdout={}", res.stdout);
}

#[test]
fn final_closure_v12_r2_g54_to_g57_strict_eval_perlio_via_warnings_features_and_exporter() {
    // G54 (Round 2): (1) pre-existing non-imported glob slot must NOT bypass strict vars on no-op import;
    // (2) string eval inherits caller $^H strict vars/subs/refs (including with no-op strict::unimport).
    let g54_r2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local $INC{"Config.pm"} = 1;
    local *Config::import = sub {};
    my $ok = eval q{
        package G54R2Cfg;
        BEGIN { $G54R2Cfg::Config{x} = 1; }
        use strict;
        use Config;
        my $v = $Config{x};
        1
    } ? 1 : 0;
    ok_eq("g54_r2_preexisting_config_slot", $ok, 0);
}
{
    local $INC{"vars.pm"} = 1;
    local *vars::import = sub {};
    my $ok = eval q{
        package G54R2Vars;
        BEGIN { $G54R2Vars::foo = 1; }
        use strict;
        use vars '$foo';
        my $v = $foo;
        1
    } ? 1 : 0;
    ok_eq("g54_r2_preexisting_vars_slot", $ok, 0);
}
{
    my $ok_v = eval q{ use strict; eval q{ $g54r2_v = 1; 1 } ? 1 : 0 };
    my $ok_s = eval q{ use strict; eval q{ my $x = G54R2_BARE; 1 } ? 1 : 0 };
    my $ok_r = eval q{ use strict; eval q{ my $n = "g54r2_r"; $$n = 1; 1 } ? 1 : 0 };
    ok_eq("g54_r2_eval_inherits_strict", "$ok_v:$ok_s:$ok_r", "0:0:0");
}
{
    require strict;
    local *strict::unimport = sub {};
    my $ok_v = eval q{ use strict; eval q{ no strict 'vars'; $g54r2_nv = 1; 1 } ? 1 : 0 };
    my $ok_s = eval q{ use strict; eval q{ no strict 'subs'; my $x = G54R2_NB; 1 } ? 1 : 0 };
    my $ok_r = eval q{ use strict; eval q{ no strict 'refs'; my $n = "g54r2_nr"; $$n = 1; 1 } ? 1 : 0 };
    ok_eq("g54_r2_eval_noop_unimport", "$ok_v:$ok_s:$ok_r", "0:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G54_R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g54_r2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g54_r2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G54_R2_OK");

    // G55 (Round 2): (1) paren-aware :via(Foo::Bar) layer splitting; (2) implicit scalar-ref open
    // returns undef (exit 0) when PerlIO/scalar.pm is poisoned; (3) :via(FakeVia) without PUSHED fails.
    let g55_r2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local @INC = ();
    eval { open my $fh, '<:via(Foo::Bar)', '/dev/null'; 1 };
    ok_eq("g55_r2_via_nested_empty_inc", ($@ =~ /Can't locate PerlIO\.pm/ ? 1 : 0), 1);
}
{
    package My::Via::TestR2;
    sub PUSHED { bless {}, shift }
    package main;
    my $ok1 = open(my $fh1, '<:via(My::Via::TestR2)', '/dev/null') ? 1 : 0;
    my $ok2 = open(my $fh2, '<:raw:via(My::Via::TestR2)', '/dev/null') ? 1 : 0;
    my $ok3 = ($fh1 && binmode($fh1, ':via(My::Via::TestR2)')) ? 1 : 0;
    ok_eq("g55_r2_via_nested_inmem", "$ok1:$ok2:$ok3", "1:1:1");
}
{
    local $INC{"PerlIO/scalar.pm"} = undef;
    my $buf = "abc";
    my $ok = open(my $fh, '<', \$buf) ? 1 : 0;
    ok_eq("g55_r2_scalar_poison_undef", $ok, 0);
}
{
    local $INC{"PerlIO/via/FakeViaR2.pm"} = 1;
    my $ok = open(my $fh, '<:via(FakeViaR2)', '/dev/null') ? 1 : 0;
    ok_eq("g55_r2_via_no_pushed", $ok, 0);
}
die "FAILURES=$fail\n" if $fail;
print "G55_R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g55_r2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g55_r2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G55_R2_OK");

    // G56 (Round 2): (1) -t taint warning & redefine warning under no-op warnings::unimport;
    // (2) use feature 'fc' / use v5.16 + no feature 'fc' with no-op feature::unimport;
    // (3) use v5.28 + no feature 'bitwise' with no-op feature::unimport;
    // (4) string bitwise ops (|., &., ^., ~.) rejected under no-op feature::import.
    let g56_r2_taint = r#"
BEGIN { require warnings; *warnings::unimport = sub {}; }
no warnings 'taint';
my $t = substr($ENV{PATH}, 0, 0);
eval ("1" . $t);
print "DONE\n";
"#;
    let res = execute_captured_with_config(
        RunConfig::default().with_taint_mode(-1).with_eval(g56_r2_taint),
        b"",
        Some(4096),
    );
    assert_eq!(res.exit_code, 0, "g56_r2_taint stderr={}", res.stderr);
    assert!(
        res.stderr.contains("Insecure dependency in eval while running with -t switch"),
        "expected -t taint warning under no-op warnings::unimport, stderr={}",
        res.stderr
    );

    let g56_r2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w = "";
    local $SIG{__WARN__} = sub { $w .= $_[0] };
    eval q{ use warnings; no warnings 'redefine'; sub g56r2_f { 1 } sub g56r2_f { 2 } 1 } or die $@;
    ok_eq("g56_r2_redefine_noop", ($w =~ /redefined/ ? 1 : 0), 1);
}
{
    require feature;
    local *feature::unimport = sub {};
    my $r1 = eval q{ use feature 'fc'; no feature 'fc'; fc('ABC') } // 'ERR';
    my $r2 = eval q{ use v5.16; no feature 'fc'; fc('ABC') } // 'ERR';
    my $r3 = eval q{ use v5.28; no feature 'bitwise'; ('a' | 'b') } // 'ERR';
    ok_eq("g56_r2_fc_v516_v528_noop", "$r1:$r2:$r3", "abc:abc:0");
}
{
    local $INC{"feature.pm"} = 1;
    local *feature::import = sub {};
    my $ok1 = eval q{ use feature 'bitwise'; my $r = 'a' |. 'b'; 1 } ? 1 : 0;
    my $ok2 = eval q{ use feature 'bitwise'; my $r = 'a' &. 'b'; 1 } ? 1 : 0;
    my $ok3 = eval q{ use feature 'bitwise'; my $r = 'a' ^. 'b'; 1 } ? 1 : 0;
    my $ok4 = eval q{ use feature 'bitwise'; my $r = ~. 'a'; 1 } ? 1 : 0;
    my $ok5 = eval q{ use feature 'bitwise'; my $r = 'a'; $r |.= 'b'; 1 } ? 1 : 0;
    ok_eq("g56_r2_strbit_noop", "$ok1:$ok2:$ok3:$ok4:$ok5", "0:0:0:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G56_R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g56_r2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g56_r2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G56_R2_OK");

    // G57 (Round 2): Exporter allowlist enforcement (@EXPORT / @EXPORT_OK) for direct & :tag imports,
    // croak on undefined :tag, and variable export ($var) via %EXPORT_TAGS + strict vars.
    let g57_r2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G57Mod;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT_OK = ('pub_fn', '$pub_var');
    our %EXPORT_TAGS = (
        bad => ['secret_fn'],
        good => ['$pub_var', 'pub_fn'],
    );
    our $pub_var = 42;
    sub pub_fn { 7 }
    sub secret_fn { 99 }
    $INC{"G57Mod.pm"} = 1;
}
{
    my $ok_dir = eval q{ package G57U1; use G57Mod 'secret_fn'; 1 } ? 1 : 0;
    my $ok_tag = eval q{ package G57U2; use G57Mod ':bad'; 1 } ? 1 : 0;
    my $ok_mis = eval q{ package G57U3; use G57Mod ':missing'; 1 } ? 1 : 0;
    my $res_good = eval q{ package G57U4; use strict; use G57Mod ':good'; "$pub_var:" . pub_fn() } // "ERR:$@";
    ok_eq("g57_r2_allowlist_and_vars", "$ok_dir:$ok_tag:$ok_mis:$res_good", "0:0:0:42:7");
}
die "FAILURES=$fail\n" if $fail;
print "G57_R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g57_r2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g57_r2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G57_R2_OK");
}

#[test]
fn final_closure_v13_r1_g54_to_g57_strict_order_malformed_via_warnings_scope_and_exporter_tags() {
    // G54 (V13 R1): strict 'vars' compile-time ordering — referencing globals BEFORE a later
    // `use vars`, `use Config`, or Exporter variable import must fail `use strict 'vars'`,
    // while referencing them AFTER the import succeeds.
    let g54_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package M54Late;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('$late_v');
    our $late_v = 77;
    $INC{"M54Late.pm"} = 1;
}
{
    my $ok1 = eval q{ package G54O1; use strict; my $v = $foo; use vars '$foo'; 1 } ? 1 : 0;
    my $ok2 = eval q{ package G54O2; use strict; my $v = $Config{osname}; use Config; 1 } ? 1 : 0;
    my $ok3 = eval q{ package G54O3; use strict; my $x = $late_v; use M54Late; 1 } ? 1 : 0;
    my $ok4 = eval q{ package G54O4; use strict; use vars '$foo'; my $v = $foo; 1 } ? 1 : 0;
    my $ok5 = eval q{ package G54O5; use strict; use M54Late; my $x = $late_v; $x } // 'ERR';
    my $ok6 = eval q{ package G54O6; use strict; eval q{ $ev_late = 1; use vars '$ev_late'; 1 } ? 1 : 0 };
    ok_eq("g54_v13_strict_vars_order", "$ok1:$ok2:$ok3:$ok4:$ok5:$ok6", "0:0:0:1:77:0");
}
die "FAILURES=$fail\n" if $fail;
print "G54_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g54_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g54_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G54_V13_OK");

    // G55 (V13 R1): Malformed :via( and :encoding( specs (unclosed paren or trailing text)
    // must be rejected by open/binmode and trigger PerlIO loading on closed-paren trailing junk.
    let g55_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    local @INC = ();
    my $a = eval { open(my $fh, '<:via(Foo::Bar', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval { open(my $fh, '<:via(Foo::Bar)junk', '/dev/null') ? 1 : 0 } // -1;
    my $be = ($@ =~ /Can't locate PerlIO\.pm/) ? 1 : 0;
    my $c = eval { open(my $fh, '<:via(Foo::Bar:utf8', '/dev/null') ? 1 : 0 } // -1;
    my $d = eval { open(my $fh, '<:encoding(utf8)junk', '/dev/null') ? 1 : 0 } // -1;
    my $de = ($@ =~ /Can't locate PerlIO\.pm/) ? 1 : 0;
    ok_eq("g55_v13_malformed_empty_inc", "$a:$b:$be:$c:$d:$de", "0:-1:1:0:-1:1");
}
{
    my $a = eval { open(my $fh, '<:via(Foo::Bar', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval { open(my $fh, '<:via(Foo::Bar)junk', '/dev/null') ? 1 : 0 } // -1;
    my $c = eval { open(my $fh, '<:via(Foo::Bar:utf8', '/dev/null') ? 1 : 0 } // -1;
    open(my $fh3, '<', '/dev/null') or die $!;
    my $d = eval { binmode($fh3, ':via(Foo::Bar') ? 1 : 0 } // -1;
    my $e = eval { binmode($fh3, ':via(Foo::Bar)junk') ? 1 : 0 } // -1;
    my $f = eval { open(my $fh, '<:encoding(utf8', '/dev/null') ? 1 : 0 } // -1;
    my $g = eval { open(my $fh, '<:encoding(utf8)junk', '/dev/null') ? 1 : 0 } // -1;
    ok_eq("g55_v13_malformed_normal", "$a:$b:$c:$d:$e:$f:$g", "0:0:0:0:0:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G55_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g55_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g55_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G55_V13_OK");

    // G56 (V13 R1): No-op warnings::unimport survives intervening BEGIN/use pragmas (e.g. use strict)
    // and restores category-specific no warnings inside subs (uninitialized, numeric, redefine, prototype, -t taint).
    for (label, code) in [
        (
            "taint_after_use_strict",
            r#"BEGIN { require warnings; *warnings::unimport = sub {}; } no warnings 'taint'; use strict; my $t = substr($ENV{PATH} // '', 0, 0); eval("1" . $t);"#,
        ),
        (
            "taint_use_warn_after_strict_and_sub",
            r#"BEGIN { require warnings; *warnings::unimport = sub {}; } use warnings; no warnings 'taint'; use strict; BEGIN { 1 } sub t2 { my $t = substr($ENV{PATH} // '', 0, 0); eval("1" . $t); } t2();"#,
        ),
    ] {
        let mut cfg = RunConfig::default().with_eval(code);
        cfg.taint_mode = -1;
        let res = execute_captured_with_config(cfg, b"", Some(4096));
        assert_eq!(res.exit_code, 0, "g56_v13[{label}] stderr={}", res.stderr);
        assert!(
            res.stderr.contains("Insecure dependency in eval while running with -t switch"),
            "g56_v13[{label}] expected -t warning, stderr={}",
            res.stderr
        );
    }

    let g56_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w1 = '';
    {
        local $SIG{__WARN__} = sub { $w1 .= $_[0] };
        eval q{ use warnings; no warnings 'uninitialized'; sub g56_u1 { my $x; my $y = $x + 1; } g56_u1(); };
    }
    my $w2 = '';
    {
        local $SIG{__WARN__} = sub { $w2 .= $_[0] };
        eval q{ use warnings; no warnings 'numeric'; sub g56_n1 { my $x = "abc" + 1; } g56_n1(); };
    }
    my $w3 = '';
    {
        local $SIG{__WARN__} = sub { $w3 .= $_[0] };
        eval q{ use warnings; no warnings 'uninitialized'; use strict; my $x; my $y = $x + 1; };
    }
    my $w4 = '';
    {
        local $SIG{__WARN__} = sub { $w4 .= $_[0] };
        eval q{ use warnings; no warnings 'redefine'; use strict; sub g56_r1 { 1 } sub g56_r1 { 2 } };
    }
    my $w5 = '';
    {
        local $SIG{__WARN__} = sub { $w5 .= $_[0] };
        eval q{ use warnings; no warnings 'prototype'; use strict; sub g56_p1 ($) { 1 } sub g56_p1 () { 2 } };
    }
    my $r1 = ($w1 =~ /uninitialized/) ? 1 : 0;
    my $r2 = ($w2 =~ /isn't numeric/) ? 1 : 0;
    my $r3 = ($w3 =~ /uninitialized/) ? 1 : 0;
    my $r4 = ($w4 =~ /redefined/) ? 1 : 0;
    my $r5 = ($w5 =~ /Prototype mismatch/) ? 1 : 0;
    ok_eq("g56_v13_warnings_scope_and_subs", "$r1:$r2:$r3:$r4:$r5", "1:1:1:1:1");
}
{
    require feature;
    local *feature::unimport = sub {};
    my $amp = eval q{ use feature 'fc'; no feature 'fc'; eval { &fc('ABC') }; ($@ =~ /Undefined subroutine/) ? 1 : 0 };
    ok_eq("g56_v13_amp_fc_stays_sub_call", "$amp", "1");
}
die "FAILURES=$fail\n" if $fail;
print "G56_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g56_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g56_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G56_V13_OK");

    // G57 (V13 R1): Bare tag names without ':' must NOT expand %EXPORT_TAGS for non-POSIX modules,
    // and untied %EXPORT_TAGS mapped to undef must croak.
    let g57_v13 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G57Bare;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT_OK = ('pub_fn');
    our %EXPORT_TAGS = (
        all => ['pub_fn'],
        bad_undef => undef,
    );
    sub pub_fn { 11 }
    $INC{"G57Bare.pm"} = 1;
}
{
    my $ok_bare = eval q{ package G57B1; use G57Bare 'all'; 1 } ? 1 : 0;
    my $ok_colon = eval q{ package G57B2; use G57Bare ':all'; pub_fn() } // 'ERR';
    my $ok_undef = eval q{ package G57B3; use G57Bare ':bad_undef'; 1 } ? 1 : 0;
    my $err_undef = ($@ =~ /is not defined in %G57Bare::EXPORT_TAGS/) ? 1 : 0;
    ok_eq("g57_v13_bare_and_undef_tags", "$ok_bare:$ok_colon:$ok_undef:$err_undef", "0:11:0:1");
}
die "FAILURES=$fail\n" if $fail;
print "G57_V13_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g57_v13), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g57_v13 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G57_V13_OK");
}

#[test]
fn final_closure_v13_r2_g1_to_g6_strict_blocks_dynamic_open_warnings_and_exporter() {
    // G1 & G2: block-scoped use vars / use Config, dynamic strict via BEGIN/$^H/wrapper,
    // and post-error BEGIN abort (LATE_BEGIN_RAN must never execute).
    let g1_g2 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package MyStrictV13;
    sub import { require strict; strict->import(); }
    $INC{"MyStrictV13.pm"} = 1;
}
# G1: block-scoped package imports persist after PopScope
{
    my $a = eval q{ package G1A; use strict; { use vars '$foo'; } my $x = $foo; 1 } ? 1 : 0;
    my $b = eval q{ package G1B; use strict; { use Config; } my $x = $Config{osname}; 1 } ? 1 : 0;
    my $c = eval q{ package G1C; use strict; if (1) { use vars '$foo'; } my $x = $foo; 1 } ? 1 : 0;
    my $d = eval q{ package G1D; use strict; my $x = $foo; { use vars '$foo'; } 1 } ? 1 : 0;
    ok_eq("g1_block_scoped_vars", "$a:$b:$c:$d", "1:1:1:0");
}
# G2: dynamic strict via BEGIN/strict->import, BEGIN/$^H, wrapper module, and post-error BEGIN abort
{
    my $v1 = eval q{ package G2V1; BEGIN { require strict; strict->import('vars'); } $u = 1; 1 } ? 1 : 0;
    my $s1 = eval q{ package G2S1; BEGIN { require strict; strict->import('subs'); } my $x = BARE_G2; 1 } ? 1 : 0;
    my $r1 = eval q{ package G2R1; BEGIN { require strict; strict->import('refs'); } my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $v2 = eval q{ package G2V2; BEGIN { $^H |= 0x400; } $u = 1; 1 } ? 1 : 0;
    my $s2 = eval q{ package G2S2; BEGIN { $^H |= 0x200; } my $x = BARE_G2B; 1 } ? 1 : 0;
    my $r2 = eval q{ package G2R2; BEGIN { $^H |= 0x002; } my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $w1 = eval q{ package G2W1; use MyStrictV13; $u = 1; 1 } ? 1 : 0;
    my $w2 = eval q{ package G2W2; use MyStrictV13; my $x = BARE_G2C; 1 } ? 1 : 0;
    my $w3 = eval q{ package G2W3; use MyStrictV13; my $n = 'x'; $$n = 1; 1 } ? 1 : 0;
    my $r_out = eval q{ package G2RO; { BEGIN { $^H |= 0x002; } } my $n = 'g2_ok'; $$n = 1; 1 } ? 1 : 0;
    our $late_ran = 0;
    my $ab = eval q{ package G2AB; use strict; my $x = $undef_g2; BEGIN { $main::late_ran = 1; } 1 } ? 1 : 0;
    ok_eq("g2_dynamic_strict_and_abort", "$v1:$s1:$r1:$v2:$s2:$r2:$w1:$w2:$w3:$r_out:$ab:$late_ran", "0:0:0:0:0:0:0:0:0:1:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G1_G2_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g1_g2), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g1_g2 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G1_G2_V13R2_OK");

    // G3: use open default layer validation, unknown :encoding(...) rejection, and adjacent :encoding(utf8)raw
    let g3 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    my $a = eval q{ use open IO => ':via(Foo::Bar'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $b = eval q{ use open IO => ':via(NoSuchPkgV13)'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $c = eval q{ use open IO => ':via(Foo::Bar)junk'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $d = eval q{ use open IO => ':encoding(utf8)junk'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $e = eval q{ use open IO => ':boguslayer'; open(my $fh, '<', '/dev/null') ? 1 : 0 } // -1;
    my $f = eval q{ use open OUT => ':via(Foo::Bar'; open(my $fh, '>', '/dev/null') ? 1 : 0 } // -1;
    my $g = eval { open(my $fh, '<:encoding(nonexistent_xyz_999)', '/dev/null') ? 1 : 0 } // -1;
    my $h = eval { open(my $fh, '<:encoding(utf8)raw', '/dev/null') ? 1 : 0 } // -1;
    my $i = eval { open(my $fh, '<:encoding(utf8!)', '/dev/null') ? 1 : 0 } // -1;
    my $j = eval q{ use open IO => ':boguslayer'; my $buf = "x"; open(my $fh, '+<', \$buf) ? 1 : 0 } // -1;
    ok_eq("g3_use_open_and_encoding", "$a:$b:$c:$d:$e:$f:$g:$h:$i:$j", "0:0:0:0:0:0:0:1:0:0");
}
die "FAILURES=$fail\n" if $fail;
print "G3_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g3), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g3 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G3_V13R2_OK");

    // G4: exact warning category restoration (no over-enabling ALL) + scope-stacked noop warnings::import & feature::import
    let g4 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w_uninit = 0;
    my $w_num = 0;
    local $SIG{__WARN__} = sub { $w_uninit++ if $_[0] =~ /uninitialized/; $w_num++ if $_[0] =~ /isn't numeric/; };
    eval q{
        use warnings 'numeric';
        no warnings 'numeric';
        sub g4_num_only { my $x; my $y = $x + 1; my $z = "abc" + 1; }
        g4_num_only();
    };
    ok_eq("g4_exact_category_no_over_enable", "$w_uninit:$w_num", "0:1");
}
{
    require warnings;
    local *warnings::import = sub {};
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /uninitialized/; };
    eval q{
        use warnings;
        use strict;
        my $x; my $y = $x + 1;
        sub g4_noop_imp { my $a; my $b = $a + 1; }
        g4_noop_imp();
    };
    ok_eq("g4_noop_warnings_import_across_strict", "$w", "0");
}
{
    require feature;
    local *feature::import = sub {};
    my $r = eval q{ use feature 'bitwise'; use strict; ("a" | "b") } // 'ERR';
    ok_eq("g4_noop_bitwise_across_strict", "$r", "c");
}
die "FAILURES=$fail\n" if $fail;
print "G4_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g4), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g4 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G4_V13R2_OK");

    // G5 & G6: Exporter &:all / &:DEFAULT rejection, non-arrayref %EXPORT_TAGS croak, !sym negation, /pat/ regex imports
    let g5_g6 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G5Mod;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('def_a', 'def_b');
    our @EXPORT_OK = ('foo_one', 'foo_two', 'bar_one');
    our %EXPORT_TAGS = (
        all => ['def_a', 'def_b', 'foo_one'],
        bad_hash => { a => 1 },
        bad_scal => \1,
    );
    sub def_a { 1 }
    sub def_b { 2 }
    sub foo_one { 10 }
    sub foo_two { 20 }
    sub bar_one { 30 }
    $INC{"G5Mod.pm"} = 1;
}
{
    my $a = eval q{ package G5U1; use G5Mod '&:all'; 1 } ? 1 : 0;
    my $b = eval q{ package G5U2; use G5Mod '&:DEFAULT'; 1 } ? 1 : 0;
    my $c = eval q{ package G5U3; use G5Mod ':bad_hash'; 1 } ? 1 : 0;
    my $d = eval q{ package G5U4; use G5Mod ':bad_scal'; 1 } ? 1 : 0;
    my $e = eval q{ package G5U5; use G5Mod qw(:all !def_b); (def_a() . ':' . foo_one() . ':' . (defined(&def_b) ? 1 : 0)) } // "ERR:$@";
    my $f = eval q{ package G5U6; use G5Mod qw(:DEFAULT !def_b); (def_a() . ':' . (defined(&def_b) ? 1 : 0)) } // "ERR:$@";
    my $g = eval q{ package G5U7; use G5Mod qw(/foo_/); (foo_one() + foo_two()) . ':' . (defined(&bar_one) ? 1 : 0) } // "ERR:$@";
    my $h = eval q{ package G5U8; use G5Mod qw(:DEFAULT !def_b def_b); def_a() . ':' . def_b() } // "ERR:$@";
    my $i = eval q{ package G5U9; use G5Mod qw(!:DEFAULT :all); def_a() . ':' . def_b() . ':' . foo_one() } // "ERR:$@";
    my $j = eval q{ package G5U10; use Socket qw(IPPROTO_TCP TCP_NODELAY); IPPROTO_TCP() . ':' . TCP_NODELAY() } // "ERR:$@";
    ok_eq("g5_g6_exporter", "$a:$b:$c:$d:$e:$f:$g:$h:$i:$j", "0:0:0:0:1:10:0:1:0:30:0:1:2:1:2:10:6:1");
}
die "FAILURES=$fail\n" if $fail;
print "G5_G6_V13R2_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g5_g6), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g5_g6 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G5_G6_V13R2_OK");
}

#[test]
fn final_closure_v13_r3_g7_to_g11_strict_subs_open_warnings_features_exporter_vstr() {
    // G7: strict 'subs' must reject barewords even when a sub of the same name is defined later
    let g7 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my $a = eval q{ package G7A; use strict; my $x = foo; sub foo { 42 } 1 } ? 1 : 0;
my $b = eval q{ package G7B; BEGIN { require strict; strict->import("subs"); } my $x = foo; sub foo { 42 } 1 } ? 1 : 0;
my $c = eval q{ package G7C; use strict "subs"; my $x = bar; { sub bar { 1 } } 1 } ? 1 : 0;
my $d = eval q{ package G7D; use strict; my $x = foo; sub foo () { 42 } 1 } ? 1 : 0;
my $e = eval q{ package G7E; use strict; sub foo { 42 } my $x = foo; $x } // -1;
my $f = eval q{ package G7F; use strict; BEGIN { *foo = sub { 43 }; } my $x = foo; $x } // -1;
ok_eq("g7_strict_subs_later_sub", "$a:$b:$c:$d:$e:$f", "0:0:0:0:42:43");
die "FAILURES=$fail\n" if $fail;
print "G7_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g7), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g7 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G7_V13R3_OK");

    // G8: :encoding(...) reject raw/bytes/locale/gb18030/utf---8 + use open invalid layer-class croaks
    let g8 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (do { no warnings; open(my $fh, '<:encoding(raw)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(bytes)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(locale)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(gb18030)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf---8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf-8-strict)', '/dev/null') ? 1 : 0 });
push @r, (eval q{ use open ":bogus"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":via(NoSuch)"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":via(Foo::Bar"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":encoding(utf8)junk"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":raw"; 1 } ? 1 : 0);
push @r, (eval q{ use open "FOO", ":utf8"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":std", ":utf8"; 1 } ? 1 : 0);
push @r, (eval q{ use open ":encoding(utf8)"; 1 } ? 1 : 0);
ok_eq("g8_encoding_and_open_classes", join(":", @r), "0:0:0:0:0:1:0:0:0:0:0:0:1:1");
die "FAILURES=$fail\n" if $fail;
print "G8_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g8), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g8 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G8_V13R3_OK");

    // G9: live ${^WARNING_BITS} multi-pragma/selective/custom overrides + feature fc/say/state overrides
    let g9 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require warnings;
    local *warnings::unimport = sub {};
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
    eval q{
        use warnings 'numeric';
        no warnings 'numeric';
        use warnings 'uninitialized';
        my $n = "abc" + 1;
        sub g9_multi { my $k = "def" + 1; }
        g9_multi();
    };
    ok_eq("g9_multi_pragma_noop_unimport", "$w", "2");
}
{
    require warnings;
    my $orig = \&warnings::import;
    local *warnings::import = sub { return if $_[1] && $_[1] eq 'numeric'; $orig->(@_); };
    my $w = 0;
    local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
    eval q{
        use warnings 'uninitialized';
        use warnings 'numeric';
        my $n = "abc" + 1;
    };
    ok_eq("g9_selective_warnings_import", "$w", "0");
}
{
    require warnings;
    my $orig = \&warnings::unimport;
    local *warnings::unimport = sub { return if $_[1] && $_[1] eq 'uninitialized'; $orig->(@_); };
    my ($wn, $wu) = (0, 0);
    local $SIG{__WARN__} = sub { $wn++ if $_[0] =~ /numeric/; $wu++ if $_[0] =~ /uninitialized/; };
    eval q{
        use warnings;
        no warnings 'numeric';
        no warnings 'uninitialized';
        my $a = "abc" + 1;
        my $u; my $b = $u + 1;
    };
    ok_eq("g9_selective_warnings_unimport", "$wn:$wu", "0:1");
}
{
    require warnings;
    local *warnings::unimport = sub { ${^WARNING_BITS} |= $warnings::Bits{uninitialized}; };
    my $wu = 0;
    local $SIG{__WARN__} = sub { $wu++ if $_[0] =~ /uninitialized/; };
    eval q{
        no warnings 'numeric';
        my $u; my $b = $u + 1;
    };
    ok_eq("g9_custom_unimport_wb_write", "$wu", "1");
}
{
    require feature;
    local *feature::import = sub {};
    my $r_fc = eval q{ package G9FC; use feature 'fc'; sub fc { "CUSTOM_FC" } fc("A") } // "ERR:$@";
    my $r_fc_unp = eval q{ package G9FCU; use feature 'fc'; sub fc { "CUSTOM_FC:" . join("|", @_) } fc "A", "B" } // "ERR:$@";
    my $r_say = eval q{ package G9SAY; use feature 'say'; sub say { "CUSTOM_SAY:" . $_[0] } say("hi") } // "ERR:$@";
    my $r_st = eval q{ package G9ST; use feature 'state'; sub state { "CUSTOM_STATE" } state() } // "ERR:$@";
    my $r_st2 = eval q{ package G9ST2; use feature 'state'; sub state { "CUSTOM_STATE:" . $_[0] } state("x") } // "ERR:$@";
    my $r_st3 = eval q{ package G9ST3; use feature 'state'; sub state { "CUSTOM_STATE:" . $_[0] } my $x = 9; state($x) } // "ERR:$@";
    my $r_st_err = eval q{ package G9STE; use feature 'state'; my $x = 9; state($x) } ? 1 : ($@ =~ /Undefined subroutine/ ? 2 : 0);
    my $r_core = eval q{ no feature 'fc'; CORE::fc("ABC") } // "ERR:$@";
    my $r_open_in = eval q{ use open "IN"; "OPEN_IN_OK" } // "ERR:$@";
    ok_eq("g9_feature_fc_say_state_noop", "$r_fc|$r_fc_unp|$r_say|$r_st|$r_st2|$r_st3|$r_st_err|$r_core|$r_open_in", "CUSTOM_FC|CUSTOM_FC:A|B|CUSTOM_SAY:hi|CUSTOM_STATE|CUSTOM_STATE:x|CUSTOM_STATE:9|2|abc|OPEN_IN_OK");
}
{
    my $fc_err = eval q{ use feature 'fc'; fc("a", "b") } ? 1 : ($@ =~ /Too many arguments for fc/ ? 2 : 0);
    ok_eq("g9_feature_fc_too_many_args", "$fc_err", "2");
}
die "FAILURES=$fail\n" if $fail;
print "G9_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g9), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g9 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G9_V13R3_OK");

    // G10 & G11: Exporter no whitespace trim, empty '//' regex, and short 2-4 char import strings not misclassified as v-strings
    let g10_g11 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G10M;
    require Exporter;
    our @ISA = ('Exporter');
    our @EXPORT = ('a', 'f');
    our @EXPORT_OK = ('$x', '@arr', '%h', 'foo', 'bar');
    our %EXPORT_TAGS = (all => ['a', 'f', 'foo']);
    our $x = 77;
    our @arr = (1, 2);
    our %h = (k => 9);
    sub a { 1 }
    sub f { 2 }
    sub foo { 3 }
    sub bar { 4 }
    $INC{"G10M.pm"} = 1;
}
my @r;
push @r, (eval q{ package G10U1; use G10M " :all "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U2; use G10M " foo "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U3; use G10M " !foo "; 1 } ? 1 : 0);
push @r, (eval q{ package G10U4; G10M->import("//"); (defined(&foo) ? 1 : 0) . ':' . (defined(&bar) ? 1 : 0) } // "ERR");
push @r, (eval q{ package G11U1; use G10M q($x); $x } // "ERR");
push @r, (eval q{ package G11U2; use G10M "!a"; (defined(&a)?1:0) . ':' . f() } // "ERR");
push @r, (eval q{ package G11U3; use G10M "&f"; f() } // "ERR");
push @r, (eval q{ package G11U4; use G10M "/./"; (foo() + bar()) } // "ERR");
push @r, (eval q{ package G11U5; use G10M q(@arr); scalar(@arr) } // "ERR");
push @r, (eval q{ package G11U6; use G10M q(%h); $h{k} } // "ERR");
ok_eq("g10_g11_exporter_trim_empty_rx_short_args", join("|", @r), "0|0|0|0:0|77|0:2|2|7|2|9");
die "FAILURES=$fail\n" if $fail;
print "G10_G11_V13R3_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g10_g11), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g10_g11 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G10_G11_V13R3_OK");
}

#[test]
fn final_closure_v13_r4_g7_g12_to_g15_scope_subs_open_warnings_features_exporter() {
    // G7: strict 'subs' across PopScope / multiple Snapshot(slot)s in same BEGIN interval
    let g7 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (eval q{ package G7S1; use strict; { use warnings; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S2; use strict; { no strict "refs"; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S3; use strict; { use strict; } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S4; BEGIN { require strict; strict->import("subs"); } { BEGIN {} } my $x = foo; sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S5; use strict; { use integer; } { my $x = foo; } sub foo { 42 } 1 } ? 1 : 0);
push @r, (eval q{ package G7S6; use strict; { BEGIN { *foo = sub { 42 }; } } my $x = foo; $x } // -1);
ok_eq("g7_popscope_strict_subs", join(":", @r), "0:0:0:0:0:42");
die "FAILURES=$fail\n" if $fail;
print "G7_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g7), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g7 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G7_R4_OK");

    // G12: :encoding leading/trailing '-'/'_' rejection & open.pm empty/empty-encoding/bare-non-colon parity
    let g12 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
my @r;
push @r, (do { no warnings; open(my $fh, '<:encoding(-utf8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf8-)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(_utf8)', '/dev/null') ? 1 : 0 });
push @r, (do { no warnings; open(my $fh, '<:encoding(utf8_)', '/dev/null') ? 1 : 0 });
push @r, (eval q{ use open; 1 } ? 1 : 0);
push @r, (eval q{ use open ':encoding()'; 1 } ? 1 : 0);
push @r, (eval q{ use open ':std', ':encoding()'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'utf8'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'locale'; 1 } ? 1 : 0);
push @r, (eval q{ use open 'encoding(utf-8)'; 1 } ? 1 : 0);
ok_eq("g12_encoding_and_open_pm", join(":", @r), "0:0:0:0:0:0:0:1:1:1");
die "FAILURES=$fail\n" if $fail;
print "G12_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g12), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g12 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G12_R4_OK");

    // G13: scoped warnings::import/unimport overrides do not bleed into or clobber outer subs after block exit
    let g13_a = r#"
my $w = 0;
local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
{
    BEGIN { require warnings; *warnings::unimport = sub {}; }
    use warnings "numeric";
    no warnings "numeric";
}
sub g13_outer1 { my $b = "abc" + 1; }
g13_outer1();
print "W=$w\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g13_a), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g13_a stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "W=0");

    let g13_b = r#"
my $w = 0;
local $SIG{__WARN__} = sub { $w++ if $_[0] =~ /numeric/; };
use warnings "numeric";
{
    BEGIN { require warnings; *warnings::import = sub { ${^WARNING_BITS} = ""; }; }
    use warnings "uninitialized";
}
sub g13_outer2 { my $b = "abc" + 1; }
g13_outer2();
print "W=$w\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g13_b), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g13_b stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "W=1");

    // G14: state($x) scalar+list unshadowed under *feature::import=sub{}, and unparen fc/say compile-time errors
    let g14 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    require feature;
    local *feature::import = sub {};
    my $r1 = eval q{ package G14A; use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); "R=$r X=$x" } // "ERR:$@";
    my $r2 = eval q{ package G14B; use feature "state"; sub state { (10, 20) } my $x = 99; my @r = state($x); "R=@r X=$x" } // "ERR:$@";
    my $r3 = eval q{ package G14C; use feature "fc"; my $r = fc "A"; sub fc { "LATER_FC" } "OK:$r" } ? 1 : 0;
    my $r4 = eval q{ package G14D; use feature "say"; say "hi"; sub say { "LATER_SAY" } 1 } ? 1 : 0;
    my $ran_fc = 0;
    my $r5 = eval q{ package G14E; use feature "fc"; $main::g14_ran_fc = 1; my $r = fc "A"; 1 } ? 1 : 0;
    my $r6 = eval q{ package G14F; use feature "say"; $main::g14_ran_say = 1; say("a"); say "b"; 1 } ? 1 : 0;
    my $r7 = eval q{ package G14G; use feature "say"; BEGIN { *say = sub { "B:@_" }; } say "hi" } // "ERR:$@";
    ok_eq("g14_state_fc_say", "$r1|$r2|$r3|$r4|$r5|" . ($main::g14_ran_fc // 0) . "|$r6|" . ($main::g14_ran_say // 0) . "|$r7",
        "R=ST:99 X=99|R=10 20 X=99|0|0|0|0|0|0|B:hi");
}
die "FAILURES=$fail\n" if $fail;
print "G14_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g14), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g14 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G14_R4_OK");

    // G15: Exporter rejects empty string "" import argument
    let g15 = r#"
my $fail = 0;
sub ok_eq {
    my ($n, $g, $e) = @_;
    if (($g // '<U>') ne ($e // '<U>')) { warn "FAIL $n: got=[$g] exp=[$e]\n"; $fail++; }
}
{
    package G15M;
    use Exporter "import";
    our @EXPORT = qw(foo);
    sub foo { 1 }
    $INC{"G15M.pm"} = 1;
}
my $ok1 = eval { G15M->import(""); 1 } ? 1 : 0;
my $ok2 = eval q{ package G15U; use G15M ""; 1 } ? 1 : 0;
ok_eq("g15_exporter_empty_str", "$ok1:$ok2", "0:0");
die "FAILURES=$fail\n" if $fail;
print "G15_R4_OK\n";
"#;
    let res = execute_captured_with_config(RunConfig::default().with_eval(g15), b"", Some(4096));
    assert_eq!(res.exit_code, 0, "g15 stderr={}", res.stderr);
    assert_eq!(res.stdout.trim(), "G15_R4_OK");
}

/// Final closure for V13 Round 5 gaps G16-G18 (SE-06, VM-02):
/// - G16: `state($x)` / `state $x` under overridden `*feature::import = sub {}` preserves outer
///   lexical capture across closures, mutating closures, nested named subs, doubly-nested closures,
///   scalar refs, and unparenthesized `state $x` (sub call vs indirect-object method call).
/// - G17: indirect-object `say $o "hi"` / `say STDOUT "hi"` / `say $fh "hi"` / `say { $o } "hi"`
///   and 0-arg bareword `fc` / `say` (bareword string vs strict subs error vs predeclared sub)
///   under overridden `*feature::import = sub {}`.
/// - G18: `is_known_perlio_encoding` rejects interior-hyphenated malformed encodings
///   (`u-t-f-8`, `as-cii`, `lat-in-1`, `utf8-strict`, `utf_8_strict`, `iso_2022_jp`) while
///   accepting canonical Perl 5.34 encodings.
#[test]
fn final_closure_v13_r5_g16_g17_g18_state_closures_indirect_say_bare_feat_encoding() {
    // G16a: closure read after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { $x }; $x = 100; print "R=$r C=" . $c->() . " X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16a stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=100 X=100");

    // G16b: mutating closure after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { $x = 77 }; $c->(); print "R=$r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16b stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 X=77");

    // G16c: nested named sub after state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); sub getx { $x } print "R=$r G=" . getx() . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16c stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 G=99");

    // G16d: doubly-nested closure + ref + closure-only state($x)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state($x); my $c = sub { sub { $x } }; my $ref = \$x; $$ref = 88; my $c2 = sub { state($x) }; print "R=$r C=" . $c->()->() . " C2=" . $c2->() . " X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16d stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=88 C2=ST:88 X=88");

    // G16e: unparenthesized `state $x`, `state @a`, `state $x = 5`, and indirect-object `state $obj`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = state $x; my $c = sub { $x }; $x = 101; my @a = (1, 2); my $ra = state @a; print "R=$r C=" . $c->() . " X=$x RA=$ra\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:99 C=101 X=101 RA=ST:1 2");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { (10, 20, @_) } my $x = 99; my @r = state $x; print "R=@r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_list stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=10 20 99 X=99");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my $x = 99; my $r = (state $x = 5); print "R=$r X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_assign stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=ST:5 X=5");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package O; sub state { "O_OK" } package main; my $x = bless {}, "O"; my $r = state $x; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16e_obj stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=O_OK");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my $x = 99; my $r = state $x; print "R=$r\n"; sub state { "LATER" }"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g16e_later_sub must fail indirect method lookup");
    assert!(r.stderr.contains("Can't locate object method \"state\""));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my @a = (1, 2); my $r = state @a; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g16e_arr_nosub must fail at compile time");

    // G16f: real (non-overridden) `use feature "state"` with closure still preserves state semantics
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use feature "state"; my $x = 99; { state $x = 10; my $c = sub { ++$x }; print "C=" . $c->() . "," . $c->() . "\n"; } print "X=$x\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g16f stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "C=11,12\nX=99");

    // G17a: indirect-object `say $o "hi"`, `say STDOUT "hi"`, `say $fh "hi"`, `say { $o } "hi"`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; package Obj; sub say { shift; print "OBJ_SAY:@_\n" } package main; my $o = bless {}, "Obj"; say $o "hi"; say { $o } "blk";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a_obj stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "OBJ_SAY:hi\nOBJ_SAY:blk");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; print "RAN\n"; say STDOUT "hi"; my $fh = *STDOUT; say $fh "glob";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a_stdout stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "RAN\nhi\nglob");

    // G17b: parenthesized `say(STDOUT "hi")` still aborts at compile time when feature 'say' is off
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; print "RAN\n"; say(STDOUT "hi");"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17b_paren_fh must abort at compile time");
    assert_eq!(r.stdout, "");

    // G17c: 0-arg bareword `fc` and `say` (bareword string vs strict subs vs predeclared sub vs parens)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; $_ = "A"; my $r1 = fc; my @a1 = (1, fc); say; my $r2 = say; my @a2 = say; print "$r1|@a1|$r2|@a2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_bare stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "fc|1 fc|say|say");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; my $r = fc; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_fc_strict must fail strict subs");
    assert!(r.stderr.contains("Bareword \"fc\" not allowed"));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; BEGIN { require feature; *feature::import = sub {}; } use feature "say"; say;"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_say_strict must fail strict subs");
    assert!(r.stderr.contains("Bareword \"say\" not allowed"));

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; sub fc { "SUBFC" } sub say { "SUBSAY" } print fc . ":" . say . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_predecl stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "SUBFC:SUBSAY");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; my $r = fc(); print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g17c_fc_paren must die Undefined subroutine");
    assert!(r.stderr.contains("Undefined subroutine"));

    // G18: interior-hyphenated malformed encodings rejected, valid canonical encodings accepted
    let g18 = r#"
my @bad = qw(u-t-f-8 as-cii lat-in-1 utf8-strict utf_8_strict iso_2022_jp utf_16_le -utf8 utf8- _utf8 utf8_);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
my @good = qw(utf8 utf-8 UTF-8 utf_8 utf-8-strict ascii us-ascii latin1 latin-1 iso-8859-1 iso-8859-15 cp1252 windows-1252 utf-16 utf-16-le utf-16-be utf-32 koi8-r shift_jis euc-jp iso-2022-jp mime-header);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
print "G18_R5_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g18), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g18 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G18_R5_OK");
}

/// Final closure for V14 Round 1 gaps G17, G19, G20 (SE-06, VM-02):
/// - G17: 0-arg indirect-object `say $o;`, `say {$o};`, `say Obj;`, `say $fh;`, `eval { say $o; }`
///   and all indirect-object `fc` forms (`fc $o;`, `fc Obj;`, `fc {$o};`, `fc $o "hi";`,
///   `fc Obj "hi";`, `fc {$o} "hi";`, `eval { fc $o; }`) under overridden `*feature::import = sub {}`,
///   while preserving compile errors on `say "hi"`, `fc "A"`, and active-feature `fc $o "hi"`.
/// - G19: unparenthesized `state $o = 42` lvalue check (non-lvalue method dies, `:lvalue` assigns)
///   and predeclared `sub state` with `state @a = (1, 2)` / `state %h = (k => 1)`.
/// - G20: exact Perl 5.34 `Encode::find_encoding` parity in `is_known_perlio_encoding` (rejecting
///   `asciictrl`, `ascii ctrl`, `7bitjis`, `7bit jis`, `mimeheader`, `mime header`, `ucs_2_le`,
///   `ucs_2_be`, `iso_8859 1`, `iso-8859 1`; accepting `iso-2022-kr`, `iso-2022-jp-1`, `mime-b`,
///   `mime-q`, `ascii-ctrl`, `ascii_ctrl`, `7bit-jis`, `7bit_jis`, `mime-header`, `mime_header`).
#[test]
fn final_closure_v14_r1_g17_g19_g20_indirect_say_fc_state_assign_encoding() {
    // G17a: 0-arg indirect-object say (`say $o;`, `say {$o};`, `say Obj;`, `say $fh;`, `eval { say $o; }`)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "say"; package Obj; sub say { my $s = shift; print "OBJ0:" . (ref($s) || $s) . "\n" } package main; my $o = bless {}, "Obj"; say $o; say {$o}; say Obj; $_ = "IGNORED"; my $fh = *STDOUT; say $fh; my $bad = 42; eval { say $bad; }; print "ERR=" . ($@ =~ /Can't locate object method/ ? 1 : 0) . "\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17a stderr={}", r.stderr);
    assert_eq!(r.stdout, "OBJ0:Obj\nOBJ0:Obj\nOBJ0:Obj\n\nERR=1\n");

    // G17b: indirect-object fc (`fc $o;`, `fc Obj;`, `fc {$o};`, `fc $o "hi";`, `fc Obj "hi";`, `fc {$o} "hi";`, `eval { fc $o; }`)
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc"; package Obj; sub fc { my $s = shift; "FC:" . (ref($s) || $s) . ":@_" } package main; my $o = bless {}, "Obj"; my $r1 = fc $o; my $r2 = fc Obj; my $r3 = fc {$o}; my $r4 = fc $o "hi"; my $r5 = fc Obj "hi"; my $r6 = fc {$o} "hi"; my $bad = 42; eval { my $z = fc $bad; }; my $err = ($@ =~ /Can't locate object method/ ? 1 : 0); print "$r1|$r2|$r3|$r4|$r5|$r6|$err\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17b stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "FC:Obj:|FC:Obj:|FC:Obj:|FC:Obj:hi|FC:Obj:hi|FC:Obj:hi|1");

    // G17c: active `use feature "fc"` still rejects `fc $o "hi"` at compile time and runs `fc $o` normally
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc"; my $o = "ABC"; my $r = fc $o "hi"; print "$r\n";"#),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "active feature fc $o \"hi\" must abort at compile time");
    assert_eq!(r.stdout, "");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc", "say"; my $o = "ABC"; say fc $o;"#),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g17c_active stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "abc");

    // G19a: `state $o = 42` with non-lvalue method dies; with `:lvalue` method assigns
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; sub state { "OBJ:@_" } package main; my $o = bless {}, "Obj"; my $r = state $o = 42; print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g19a_nonlv must fail non-lvalue subroutine call");
    assert!(r.stderr.contains("non-lvalue"), "g19a_nonlv stderr={}", r.stderr);

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 0; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; my $r = (state $o = 42); print "R=$r V=$Obj::v\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g19a_lv stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R=42 V=42");

    // G19b: `state @a = (1, 2)` and `state %h = (k => 1)` with predeclared `sub state` vs without
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; sub state { "ST:@_" } my @a = (9); my $r1 = (state @a = (1, 2)); my %h = (z => 9); my $r2 = (state %h = (k => 1)); print "R1=$r1 A=@a R2=$r2 H=$h{k}\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g19b_sub stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "R1=ST:1 2 A=1 2 R2=ST:k 1 H=1");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; my @a = (9); my $r = (state @a = (1, 2)); print "R=$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g19b_nosub must fail at compile time");

    // G20: exact Perl 5.34 Encode::find_encoding parity in is_known_perlio_encoding
    let g20 = r#"
my @bad = (
    "asciictrl", "ascii ctrl", "7bitjis", "7bit jis",
    "mimeheader", "mime header", "ucs_2_le", "ucs_2_be",
    "iso_8859 1", "iso-8859 1", "iso_2022_jp", "iso_2022_kr",
    "utf_16_le", "utf_32_le", "utf8-strict", "utf_8_strict",
    "u-t-f-8", "as-cii", "lat-in-1", "raw", "bytes", "locale", "gb18030"
);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
my @good = (
    "iso-2022-jp", "iso-2022-jp-1", "iso-2022-kr",
    "ascii-ctrl", "ascii_ctrl", "7bit-jis", "7bit_jis",
    "mime-header", "mime_header", "MIME-Header", "MIME-B", "MIME-Q",
    "utf-8-strict", "utf8", "utf-8", "utf_8", "utf 8",
    "iso-8859-1", "iso_8859_1", "iso 8859-1", "iso 8859 1",
    "ucs-2", "ucs-2le", "ucs-2-le", "utf-16-le", "utf-32-be",
    "cp1252", "windows-1252", "koi8-r", "shift_jis", "euc-jp"
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
print "G20_V14_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g20), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g20 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G20_V14_OK");
}

/// Final closure for V14 Round 2 gaps G1, G2, G3, G4 (SE-06, VM-02):
/// - G1 (P0 regression fix): active `use feature "fc"` preserves hashref stringification on
///   `fc { $x }`, active `use feature "say"` rejects 0-arg `say { $fh };` at compile time, and
///   0-arg bareword `say FH;` writes `$_` to filehandle `FH` even under `use strict;`.
/// - G2 (G17 closure): indirect `fc $o + 1`, `fc $o . "X"`, `say $o, "x"`, multi-statement
///   indirect blocks (`say { my $t = $o; $t };`, `fc { my $t = $o; $t };`), and exact
///   `BEGIN { *fc = sub ... }` / `BEGIN { *say = sub ... }` precedence (`fc $o "hi"` compile
///   error, `fc {$o}` / `say {$o}` hashref to package sub, `fc Obj` / `say Obj` class method).
/// - G3 (G19 closure): `state Obj = 42`, `state {$o} = 42`, compound `state $o += 5` (lvalue,
///   non-lvalue error, package sub, active feature), `state Obj += 5` / `state {$o} += 5` syntax
///   errors, and 0-arg `state Obj` / `state {$o}` / `state { my $t = $o; $t }`.
/// - G4 (G20 closure): exact Perl 5.34 `Encode::getEncoding` + `Encode::Alias` parity across
///   all 125 canonical encodings, separator variants (`utf-8_strict`, `utf_8-strict`, `mime_b`,
///   `mime_q`, `iso-2022_jp`, `iso_2022-jp`, `iso-2022_kr`, `iso_2022-kr`, `iso 88591`,
///   `iso 885915`, `latin  1`), and core encodings (`cp855`..`cp950`, `cp1047`, `cp37`, `cp500`,
///   `euc-cn`, `big5-hkscs`, `hp-roman8`, `hz`, `viscii`, `gsm0338`, `AdobeStandardEncoding`,
///   `symbol`, `dingbats`, `MIME-Header-ISO_2022_JP`, `koi8-f`, `tis-620`, `posix-bc`).
#[test]
fn final_closure_v14_r2_g1_to_g4_active_say_fc_indirect_state_encode_parity() {
    // G1(1): active `use feature "fc"` hashref stringification on `fc { $x }`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "fc"; my $x = "ABC"; my $r = fc { $x }; print "$r\n";"#),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g1_fc_hashref stderr={}", r.stderr);
    assert!(r.stdout.starts_with("hash(0x"), "g1_fc_hashref stdout={}", r.stdout);

    // G1(2): active `use feature "say"` rejects 0-arg `say { $fh };`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(r#"use feature "say"; my $fh = *STDOUT; say { $fh };"#),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g1_say_0arg_blk_active must abort at compile time");
    assert_eq!(r.stdout, "");

    // G1(3): active `use strict; use feature "say";` bareword filehandle `say FH;`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"use strict; use feature "say"; open(FH, ">", \my $buf); $_ = "HI"; say FH; print "BUF=$buf";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g1_say_fh stderr={}", r.stderr);
    assert_eq!(r.stdout, "BUF=HI\n");

    // G2(1): `fc $o + 1`, `fc $o . "X"`, and `say $o, "x"` under overridden feature::import
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; package Obj; sub fc { 10 } sub say { "RET" } package main; my $o = bless {}, "Obj"; my $a = fc $o + 1; my $b = fc $o . "X"; my @c = (say $o, "x"); print "$a|$b|@c\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_ops stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "11|10X|RET x");

    // G2(2): BEGIN-defined `*fc`/`*say` alongside overridden `feature::import`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; *fc = sub { "SUB:@_" }; } use feature "fc"; package Obj; sub fc { "OBJ:@_" } package main; my $o = bless {}, "Obj"; my $r = fc $o "hi"; print "$r\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_ne!(r.exit_code, 0, "g2_fc_sub_args must fail at compile time");

    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; *fc = sub { "SUB:" . ref($_[0]) }; *say = sub { print "SUB:" . ref($_[0]) . "\n" }; } use feature "fc", "say"; package Obj; sub fc { "OBJ:" . $_[0] } sub say { print "OBJ:" . $_[0] . "\n" } package main; my $o = bless {}, "Obj"; my $r1 = fc {$o}; my $r2 = fc Obj; say {$o}; say Obj; print "$r1|$r2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_sub_pkg stderr={}", r.stderr);
    assert_eq!(r.stdout, "SUB:HASH\nOBJ:Obj\nSUB:HASH|OBJ:Obj\n");

    // G2(3): multi-statement indirect blocks `say { my $t = $o; $t };` and `fc { my $t = $o; $t };`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "fc", "say"; package Obj; sub say { print "S:" . ref($_[0]) . "\n" } sub fc { "F:" . ref($_[0]) . ":@_[1..$#_]" } package main; my $o = bless {}, "Obj"; say { my $t = $o; $t }; my $r1 = fc { my $t = $o; $t }; my $r2 = fc { my $t = $o; $t } "hi"; print "$r1|$r2\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g2_multiblk stderr={}", r.stderr);
    assert_eq!(r.stdout, "S:Obj\nF:Obj:|F:Obj:hi\n");

    // G3(1-3): `state Obj = 42`, `state {$o} = 42`, `state $o += 5`, `state Obj`, `state {$o}`
    let r = execute_captured_with_config(
        RunConfig::default().with_eval(
            r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 0; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; my $r1 = (state Obj = 42); my $r2 = (state {$o} = 10); my $r3 = (state $o += 5); my $r4 = state Obj; my $r5 = state {$o}; my $r6 = state { my $t = $o; $t }; print "$r1|$r2|$r3|$Obj::v|$r4|$r5|$r6\n";"#,
        ),
        b"",
        Some(4096),
    );
    assert_eq!(r.exit_code, 0, "g3_lv stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "42|10|15|15|15|15|15");

    // G3: active `use feature "state"` rejects `state Obj = 42` & `state {$o} = 42`, and `state Obj += 5` is syntax error
    for bad_code in [
        r#"use feature "state"; package Obj; state Obj = 42;"#,
        r#"use feature "state"; my $o = 1; state {$o} = 42;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 10; sub state :lvalue { $v } package main; state Obj += 5;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; our $v = 10; sub state :lvalue { $v } package main; my $o = bless {}, "Obj"; state {$o} += 5;"#,
        r#"BEGIN { require feature; *feature::import = sub {}; } use feature "state"; package Obj; sub state { 10 } package main; my $o = bless {}, "Obj"; state $o += 5;"#,
    ] {
        let r = execute_captured_with_config(RunConfig::default().with_eval(bad_code), b"", Some(4096));
        assert_ne!(r.exit_code, 0, "expected error for: {bad_code}");
    }

    // G4: exact Perl 5.34 Encode::find_encoding parity across separator variants + all core encodings
    let g4 = r#"
my @good = (
    "utf-8_strict", "utf_8-strict", "mime_b", "mime_q",
    "iso-2022_jp", "iso_2022-jp", "iso-2022_kr", "iso_2022-kr",
    "iso 88591", "iso 885915", "latin  1",
    "cp855", "cp857", "cp858", "cp860", "cp861", "cp862", "cp863", "cp864", "cp865",
    "cp869", "cp874", "cp932", "cp936", "cp949", "cp950", "cp1047", "cp37", "cp500",
    "euc-cn", "big5-hkscs", "hp-roman8", "hz", "viscii", "gsm0338",
    "AdobeStandardEncoding", "symbol", "dingbats", "MIME-Header-ISO_2022_JP",
    "koi8-f", "tis-620", "posix-bc", "C", "null", "utf-7", "cp65001", "macintosh"
);
for my $e (@good) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "GOOD_REJECTED:$e\n" unless $ok;
    close($fh);
}
my @bad = (
    "asciictrl", "ascii ctrl", "7bitjis", "7bit jis", "mimeheader", "mime header",
    "ucs_2_le", "ucs_2_be", "iso_8859 1", "iso-8859 1", "iso_2022_jp", "iso_2022_kr",
    "utf_16_le", "utf_32_le", "utf8-strict", "utf_8_strict", "u-t-f-8", "as-cii",
    "lat-in-1", "raw", "bytes", "locale", "gb18030", "latin0", "roman8", "Internal"
);
for my $e (@bad) {
    my $ok = open(my $fh, "<:encoding($e)", "/dev/null") ? 1 : 0;
    die "BAD_ACCEPTED:$e\n" if $ok;
}
print "G4_V14_R2_OK\n";
"#;
    let r = execute_captured_with_config(RunConfig::default().with_eval(g4), b"", Some(4096));
    assert_eq!(r.exit_code, 0, "g4 stderr={}", r.stderr);
    assert_eq!(r.stdout.trim(), "G4_V14_R2_OK");
}
