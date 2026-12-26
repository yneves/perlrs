use std::process::{Command, Stdio};

const PERLRS_BIN: &str = env!("CARGO_BIN_EXE_perlrs");

fn run_bin(args: &[&str], stdin_data: Option<&[u8]>) -> (Vec<u8>, String, i32) {
    let mut cmd = Command::new(PERLRS_BIN);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn perlrs");
    if let Some(data) = stdin_data {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(data).unwrap();
    }
    let out = child.wait_with_output().expect("wait failed");
    (
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

#[test]
fn binary_and_invalid_utf8_stdin_no_ub_or_crash() {
    let payload = b"ok \xff\xfe 42\n\x80\x81 a b\nplain line\n";
    for args in [
        &["-ne", "print if /ok/"][..],
        &["-ne", "print $2 if /(\\w+) (\\d+)/"][..],
        &["-pe", "s/ok/OK/"][..],
        &["-ane", "print \"$F[0]\\n\""][..],
        &["-lane", "print scalar(@F)"][..],
        &["-F,", "-lane", "print $F[0]"][..],
    ] {
        let (_out, _err, code) = run_bin(args, Some(payload));
        assert_eq!(code, 0, "failed on args={args:?} stderr={_err}");
    }
}

#[test]
fn infinite_recursion_hits_call_depth_limit_not_sigabrt() {
    let (_out, err, code) = run_bin(&["-e", "sub f { f() } f()"], None);
    assert_ne!(code, 0);
    assert!(
        err.contains("Deep recursion"),
        "expected Deep recursion error, got code={code} err={err:?}"
    );
}

#[test]
fn deep_parser_nesting_rejected_cleanly() {
    let expr = format!("{}1{}", "(".repeat(1500), ")".repeat(1500));
    let (_out, err, code) = run_bin(&["-e", &expr], None);
    assert_ne!(code, 0);
    assert!(
        err.contains("nested too deeply"),
        "expected nesting limit error, got code={code} err={err:?}"
    );
}

#[test]
fn captured_output_limit_stops_runaway_stdout() {
    let args: Vec<String> = vec!["-e", "print \"x\" while 1"]
        .into_iter()
        .map(String::from)
        .collect();
    let run = perlrs::execute_captured(&args, b"", Some(4096));
    assert_ne!(run.exit_code, 0);
    assert!(run.stderr.contains("Output limit exceeded"));
}

#[test]
fn open_non_scalar_refs_do_not_panic_or_leak() {
    let (out, err, code) = run_bin(
        &[
            "-e",
            "my $a=[]; my $h={}; my $ok1=open(my $f1,'<',$a)?1:0; my $ok2=open(my $f2,'<',$h)?1:0; print \"$ok1:$ok2:\", scalar(@$a), \":\", scalar(keys %$h), \"\\n\";",
        ],
        None,
    );
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(String::from_utf8_lossy(&out), "0:0:0:0\n");
}

#[test]
fn dynamic_regex_cache_is_bounded() {
    let mut vm = perlrs::Vm::new();
    vm.capture_stdout = Some(Vec::new());
    let res = vm.run_source(
        r#"
            for my $i (1..5000) {
                my $p = "pat_$i";
                "pat_42" =~ /$p/;
            }
        "#,
        "-e",
    );
    assert!(res.is_ok(), "unexpected err: {res:?}");
    assert!(
        vm.regex_cache.len() <= perlrs::regex_engine::MAX_REGEX_CACHE,
        "regex cache grew unbounded: {}",
        vm.regex_cache.len()
    );
}

#[test]
fn deep_block_and_label_nesting_rejected_cleanly() {
    let blocks = format!("{}1{}", "{".repeat(300), "}".repeat(300));
    let (_out, err, code) = run_bin(&["-e", &blocks], None);
    assert_ne!(code, 0);
    assert!(
        err.contains("nested too deeply"),
        "expected block nesting limit error, got code={code} err={err:?}"
    );
    let labels = format!("{}1;", "L: ".repeat(300));
    let (_out2, err2, code2) = run_bin(&["-e", &labels], None);
    assert_ne!(code2, 0);
    assert!(
        err2.contains("nested too deeply"),
        "expected label nesting limit error, got code={code2} err={err2:?}"
    );
    let derefs = format!("{}x", "$".repeat(20_000));
    let (_out3, err3, code3) = run_bin(&["-e", &derefs], None);
    assert_ne!(code3, 0);
    assert!(
        err3.contains("nested too deeply"),
        "expected deref nesting limit error, got code={code3} err={err3:?}"
    );
}

#[test]
fn oversized_regex_rejected_within_limits() {
    use perlrs::regex_engine::{CompiledRegex, RegexFlags};
    let res = CompiledRegex::compile("(a|b){1,50000}", RegexFlags::default());
    assert!(res.is_err(), "expected oversized regex to fail closed");
    let err = res.err().unwrap();
    assert!(
        err.contains("size limit") || err.contains("too big") || err.contains("Invalid regex"),
        "unexpected oversized regex error: {err}"
    );
}

#[test]
fn dynamic_regex_cannot_execute_code_eval() {
    use perlrs::regex_engine::{CompiledRegex, RegexFlags};
    let direct = CompiledRegex::compile("(?{ 1 })", RegexFlags::default());
    assert!(
        direct.err().map(|e| e.contains("disabled")).unwrap_or(false),
        "expected CompiledRegex::compile to explicitly reject (?{{...}})"
    );
    let non_pure_static = CompiledRegex::compile_static("a(?{ 1 })b", RegexFlags::default());
    assert!(
        non_pure_static.err().map(|e| e.contains("disabled")).unwrap_or(false),
        "expected CompiledRegex::compile_static to reject non-pure (?{{...}})"
    );
    let args: Vec<String> = vec![
        "-e",
        r#"
            $hit = 0;
            $lit_hit = 0;
            sub hit_sidefx { $lit_hit += 1 }
            my $p = '(?{ $hit = 1 })';
            eval { "x" =~ /$p/ };
            my $e1 = ($@ =~ /Eval-group not allowed at runtime/) ? 1 : 0;
            eval { my $r = qr/$p/; "x" =~ $r };
            my $e2 = ($@ =~ /Eval-group not allowed at runtime/) ? 1 : 0;
            eval { my $r = qr/(?{ $hit = 1 }) $p (?{ 1 })/ };
            my $e3 = ($@ =~ /Eval-group not allowed at runtime/) ? 1 : 0;
            # Compile-time literal (?{...}) executes under Perl 5.34.1 semantics:
            eval { "ab" =~ /a(?{ hit_sidefx() })b/ };
            my $e4 = ($@ eq "") ? 1 : 0;
            # Mixed literal + untrusted interpolated $p MUST still fail closed!
            eval { "ab" =~ m"(?{ hit_sidefx() }) $p" };
            my $e5 = ($@ =~ /Eval-group not allowed at runtime/) ? 1 : 0;
            eval { my $r = qr/a(?{ hit_sidefx() })b/; "ab" =~ $r };
            my $e6 = ($@ eq "") ? 1 : 0;
            eval { my $t = "ab"; $t =~ s/a(?{ hit_sidefx() })b// };
            my $e7 = ($@ eq "") ? 1 : 0;
            my $s = 0;
            sub sidefx { $s = 1; "a" }
            sidefx() =~ /(?{ 1 })/;
            print "$hit:$e1:$e2:$e3:$e4:$e5:$e6:$e7:$lit_hit:$s\n";
        "#,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let run = perlrs::execute_captured(&args, b"", Some(4096));
    assert_eq!(run.exit_code, 0, "stderr={}", run.stderr);
    assert_eq!(
        run.stdout, "0:1:1:1:1:1:1:1:3:1\n",
        "dynamic/mixed (?{{}}) must fail without executing; literal (?{{}}) and target side effects must run"
    );

    // Under -T, tainted dynamic /(?{...})/ MUST fail closed even WITH `use re 'eval'`.
    let taint_args: Vec<String> = vec![
        "-T",
        "-e",
        r#"
            use re 'eval';
            my $hit = 0;
            my $tp = substr($ENV{PERLRS_TAINT_TEST} // '(?{ $hit = 1 })', 0);
            my $raw = keys(%ENV) ? (values %ENV)[0] : '';
            my $pat = '(?{ $hit = 1 })' . substr($raw, 0, 0);
            eval { "x" =~ /$pat/ };
            my $te1 = ($@ =~ /Eval-group in insecure regular expression/) ? 1 : 0;
            eval { my $r = qr/$pat/ };
            my $te2 = ($@ =~ /Eval-group in insecure regular expression/) ? 1 : 0;
            print "$hit:$te1:$te2\n";
        "#,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let trun = perlrs::execute_captured(&taint_args, b"", Some(4096));
    assert_eq!(trun.exit_code, 0, "stderr={}", trun.stderr);
    assert_eq!(
        trun.stdout, "0:1:1\n",
        "tainted dynamic (?{{}}) under -T must fail with Eval-group in insecure regular expression even with use re 'eval'"
    );
}

#[test]
fn pipe_open_reaps_child_on_close_and_drop() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let m1 = tmp.join(format!("perlrs_reap_close_{pid}"));
    let m2 = tmp.join(format!("perlrs_reap_drop_r_{pid}"));
    let m3 = tmp.join(format!("perlrs_reap_drop_w_{pid}"));
    for p in [&m1, &m2, &m3] {
        let _ = std::fs::remove_file(p);
    }
    let script = format!(
        r#"
            open(my $r1, '-|', 'echo hi; sleep 0.15; printf ok > "{m1}"') or die $!;
            my $l1 = <$r1>;
            close($r1);
            my $c1 = (-e "{m1}") ? 1 : 0;
            my $c2 = 0;
            my $l2 = "";
            {{
                open(my $r2, '-|', 'echo bye; sleep 0.15; printf ok > "{m2}"') or die $!;
                $l2 = <$r2>;
            }}
            $c2 = (-e "{m2}") ? 1 : 0;
            {{
                open(my $w1, '|-', 'cat >/dev/null; sleep 0.15; printf ok > "{m3}"') or die $!;
                print $w1 "drop me\n";
            }}
            my $c3 = (-e "{m3}") ? 1 : 0;
            print "$l1$l2$c1:$c2:$c3:reaped\n";
        "#,
        m1 = m1.display(),
        m2 = m2.display(),
        m3 = m3.display(),
    );
    let (out, err, code) = run_bin(&["-e", &script], None);
    for p in [&m1, &m2, &m3] {
        let _ = std::fs::remove_file(p);
    }
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(String::from_utf8_lossy(&out), "hi\nbye\n1:1:1:reaped\n");
}

#[test]
fn seeded_mutation_fuzz_parser_regex_no_panic() {
    use perlrs::parser::Parser;
    use perlrs::regex_engine::{CompiledRegex, RegexFlags};

    let seeds = [
        r#"my $x = "${foo{$bar}}"; print $x;"#,
        r#"$_ = "foo123 bar456"; s/([a-z]+)(\d+)/$2:$1/g;"#,
        r#"print <<'E';\n@{[ <<F ]}\nhi\nF\nE\n"#,
        r#"eval 's/${\%x}{3}//e';"#,
        r#"eval 's/${foo#}//e';"#,
        r#"sub fop() { 0 } my $r = $::{fop};"#,
        r#"qq{@{[0}*sub{]]}}}=u"#,
        r#"/$a{ 1 m\/\/ }/;"#,
        r#"my @a = map { { id => $_ } } 0..4;"#,
        r#"($^Q^XX) + ${^TEST[0]} + ${^TEST{k}}"#,
        r#"v23: $c++; last v23;"#,
        r#"qr/(?{<<END})\nfoo\nEND\n/"#,
    ];
    let rx_seeds = [
        r"(\w+) (\d+)",
        r"([a-z]+)(\d+)",
        r"(?{ print 1 })",
        r"(a+)+$",
        r"((([a-z]+)\d+))",
        r"foo(?:bar|baz)",
        r"^\d+[a-z]*$",
        r"(?<=a)b(?=c)",
    ];
    let alphabet = [
        '(', ')', '{', '}', '[', ']', '$', '@', '%', '\\', '/', '"', '\'', '#',
        ';', ':', ',', '=', '<', '>', '+', '*', '?', '^', '|', '0', 'a', '\n', '\0',
    ];
    let mut state: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for iter in 0..320usize {
        let base = seeds[iter % seeds.len()];
        let mut s: Vec<char> = base.chars().collect();
        let edits = 1 + (next_u64() as usize % 4);
        for _ in 0..edits {
            let kind = next_u64() % 4;
            if s.is_empty() || kind == 0 {
                let pos = if s.is_empty() { 0 } else { next_u64() as usize % (s.len() + 1) };
                let ch = alphabet[next_u64() as usize % alphabet.len()];
                s.insert(pos, ch);
            } else if kind == 1 {
                let pos = next_u64() as usize % s.len();
                s.remove(pos);
            } else if kind == 2 {
                let pos = next_u64() as usize % s.len();
                s[pos] = alphabet[next_u64() as usize % alphabet.len()];
            } else {
                let cut = next_u64() as usize % (s.len() + 1);
                s.truncate(cut);
            }
        }
        let mutated: String = s.into_iter().collect();
        // Must never panic or overflow stack on arbitrary mutated Perl syntax.
        let _ = Parser::parse_source(&mutated);

        // Also fuzz the dynamic regex compiler (must never execute CodeEval or panic).
        let rbase = rx_seeds[iter % rx_seeds.len()];
        let mut rs: Vec<char> = rbase.chars().collect();
        if !rs.is_empty() {
            let pos = next_u64() as usize % rs.len();
            rs[pos] = alphabet[next_u64() as usize % alphabet.len()];
        }
        let rmut: String = rs.into_iter().collect();
        if let Ok(rx) = CompiledRegex::compile(&rmut, RegexFlags::default()) {
            let _ = rx.find_from("foo123 bar456 abc \u{00e9}", 0);
        }
    }

    // Non-ASCII UTF-8 fallback & ASCII fast path on TwoClassCapture.
    let rx = CompiledRegex::compile(r"(\w+) (\d+)", RegexFlags::default()).unwrap();
    assert!(rx.find_from("caf\u{00e9} 42", 0).is_some());
    assert!(rx.find_from("abc 99", 0).is_some());
    assert!(rx.find_from("   ", 0).is_none());

    // Also fuzz Compiler on mutated inputs that parse cleanly (never panic or UB).
    use perlrs::compiler::Compiler;
    use perlrs::intern::{Interner, SymId};
    for iter in 0..200usize {
        let base = seeds[iter % seeds.len()];
        let mut s: Vec<char> = base.chars().collect();
        if !s.is_empty() {
            let pos = next_u64() as usize % s.len();
            s[pos] = alphabet[next_u64() as usize % alphabet.len()];
        }
        let mutated: String = s.into_iter().collect();
        if let Ok(prog) = Parser::parse_source(&mutated) {
            let mut interner = Interner::new();
            let _ = Compiler::new(&mut interner, "fuzz").compile_program(&prog, SymId::MAIN);
        }
    }
    // Fuzz unpack templates via execute_captured with tight output cap.
    for tpl in ["A4", "H*", "C*", "N*", "x9999", "a100", "(A2)*", "Z*", "b8"] {
        let code = format!("my $x = unpack('{}', \"abcd\\xff\\xfe\");", tpl);
        let args = vec!["-e".to_owned(), code];
        let _ = perlrs::execute_captured(&args, b"", Some(4096));
    }
}

#[test]
fn shm_oob_and_ioctl_bounds_safety() {
    // Verify SysV shmread/shmwrite reject out-of-bounds offset/size via shmctl(IPC_STAT)
    // without crashing or reading/writing past the segment boundary.
    let code = r#"
        use strict;
        use warnings;
        my $shmid = shmget(0, 32, 0600 | 01000);
        if (!defined($shmid)) {
            print "SHM_UNAVAILABLE_OK\n";
            exit(0);
        }
        my $ok_w = shmwrite($shmid, "SAFE", 0, 4) ? 1 : 0;
        my $buf = "";
        my $ok_r = shmread($shmid, $buf, 0, 4) ? 1 : 0;
        my $oob1 = shmread($shmid, $buf, 1000000, 16) ? 1 : 0;
        my $oob2 = shmread($shmid, $buf, 16, 64) ? 1 : 0;
        my $oob3 = shmwrite($shmid, "X" x 64, 0, 64) ? 1 : 0;
        my $oob4 = shmwrite($shmid, "X", -1, 1) ? 1 : 0;
        my $oob5 = shmread($shmid, $buf, 0, -5) ? 1 : 0;
        shmctl($shmid, 0, undef);
        print "SHM_OK:$ok_w:$ok_r:$buf:$oob1:$oob2:$oob3:$oob4:$oob5\n";
    "#;
    let args = vec!["-e".to_owned(), code.to_owned()];
    let res = perlrs::execute_captured(&args, b"", Some(4096));
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert!(
        res.stdout.trim() == "SHM_UNAVAILABLE_OK" || res.stdout.trim() == "SHM_OK:1:1:SAFE:0:0:0:0:0",
        "unexpected shm bounds output: {:?}",
        res.stdout
    );

    // Oversize msgrcv allocation cap: must reject cleanly with EINVAL (no OOM abort / overflow panic)
    let msg_code = r#"
        use strict;
        use warnings;
        my $buf = "";
        my $ok = msgrcv(0, $buf, 1 << 40, 0, 0) ? 1 : 0;
        my $ok2 = msgrcv(0, $buf, 32 * 1024 * 1024, 0, 0) ? 1 : 0;
        print "MSG_OOB:$ok:$ok2\n";
    "#;
    let margs = vec!["-e".to_owned(), msg_code.to_owned()];
    let mres = perlrs::execute_captured(&margs, b"", Some(4096));
    assert_eq!(mres.exit_code, 0, "stderr: {}", mres.stderr);
    assert_eq!(mres.stdout.trim(), "MSG_OOB:0:0");
}

#[test]
fn reentrant_recursion_hits_limit_not_sigabrt() {
    let cases = [
        ("sort", r#"sub f { sort { f() } 1, 2 } f()"#),
        ("subst_e", r#"sub f { my $s = "a"; $s =~ s/a/f()/e } f()"#),
        ("eval_str", r#"sub f { eval "f()"; die $@ if $@ } f()"#),
        (
            "tied_fetch",
            r#"package T; sub TIESCALAR { bless {}, shift } sub FETCH { my $x; tie $x, "T"; $x } package main; tie my $x, "T"; my $y = $x"#,
        ),
        (
            "overload",
            r#"package O; use overload "+" => sub { $_[0] + $_[1] }; package main; my $a = bless {}, "O"; my $b = $a + $a"#,
        ),
        ("autoload", r#"sub AUTOLOAD { foo() } foo()"#),
    ];
    for (name, code) in cases {
        let (_out, err, status) = run_bin(&["-e", code], None);
        assert_ne!(status, 0, "{name}: expected non-zero exit");
        assert!(
            status != 134 && status != 139 && status != -6 && status != -11,
            "{name}: crashed with status={status}, stderr={err}"
        );
        assert!(
            err.contains("Deep recursion") || err.contains("call stack limit"),
            "{name}: expected call stack limit diagnostic, got status={status} stderr={err}"
        );
    }
}

#[test]
fn localtime_env_tz_embedded_nul_does_not_abort() {
    let code = r#"local $ENV{TZ} = "EST\0foo"; print scalar localtime(0), "\n";"#;
    let (out, err, status) = run_bin(&["-e", code], None);
    assert_eq!(status, 0, "stderr: {err}");
    assert_eq!(
        String::from_utf8_lossy(&out).trim(),
        "Wed Dec 31 19:00:00 1969",
        "stderr: {err}"
    );

    let code2 = r#"local $ENV{TZ} = "\0UTC"; print scalar localtime(0), "\n";"#;
    let (out2, err2, status2) = run_bin(&["-e", code2], None);
    assert_eq!(status2, 0, "stderr: {err2}");
    assert!(
        !String::from_utf8_lossy(&out2).trim().is_empty(),
        "expected valid localtime string, stderr: {err2}"
    );
}
