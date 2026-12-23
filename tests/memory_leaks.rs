use perlrs::eval_capture;

#[test]
fn zero_leak_cyclic_hash_graphs() {
    let code = r#"
        for my $i (1..25000) {
            my $a = { id => $i };
            my $b = { id => $i + 1, back => $a };
            $a->{next} = $b;
        }
        print "done\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(out, "done\n");
    assert_eq!(exit, 0);
    assert!(
        stats.cycles_collected > 0,
        "expected Bacon-Rajan cycle collector to reclaim cycles, stats={:?}",
        stats
    );
    // Allow tiny fixed baseline for globals (@INC, %ENV, STDIN/OUT/ERR, UNIVERSAL)
    assert!(
        stats.live_objects < 1000,
        "cyclic graphs leaked! live_objects={} peak_live={} total_allocs={} total_frees={} cycles_collected={}",
        stats.live_objects,
        stats.peak_live_objects,
        stats.total_allocs,
        stats.total_frees,
        stats.cycles_collected
    );
}

#[test]
fn zero_leak_self_referencing_closures() {
    let code = r#"
        for my $i (1..10000) {
            my $fn;
            $fn = sub { return $fn ? $i : 0; };
        }
        print "ok\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(out, "ok\n");
    assert_eq!(exit, 0);
    assert!(
        stats.cycles_collected > 0,
        "expected self-referencing closures to be cycle-collected, stats={:?}",
        stats
    );
    assert!(
        stats.live_objects < 1000,
        "closures leaked! stats={:?}",
        stats
    );
}

#[test]
fn zero_pad_retention_on_large_lexical_buffers() {
    let code = r#"
        sub make_big {
            my $buf = "x" x (1024 * 1024); # 1 MB lexical string per call
            return length($buf);
        }
        my $total = 0;
        for my $i (1..50) {
            $total += make_big();
        }
        print "$total\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(out, format!("{}\n", 50 * 1024 * 1024));
    assert_eq!(exit, 0);
    assert!(
        stats.live_string_bytes < 512 * 1024,
        "lexical pad retained large buffer! live_string_bytes={}",
        stats.live_string_bytes
    );
}

#[test]
fn bounded_eval_and_regex_cache() {
    let code = r#"
        my $sum = 0;
        for my $i (1..1500) {
            $sum += eval "$i + 1";
        }
        print "$sum\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    let expected: i64 = (1..=1500).map(|i| i + 1).sum();
    assert_eq!(out, format!("{}\n", expected));
    assert_eq!(exit, 0);
    assert!(
        stats.live_objects < 1500,
        "eval loop leaked heap objects! stats={:?}",
        stats
    );
}

#[test]
fn blessed_cycle_runs_destroy_and_frees() {
    let code = r#"
        package Node;
        our $destroyed = 0;
        sub new { bless { val => $_[1] }, $_[0] }
        sub DESTROY { $destroyed++ }
        package main;
        for my $i (1..500) {
            my $a = Node->new($i);
            my $b = Node->new($i);
            $a->{peer} = $b;
            $b->{peer} = $a;
        }
        END { print "$Node::destroyed\n"; }
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(exit, 0);
    let destroyed: i64 = out.trim().parse().expect("expected integer count");
    assert_eq!(destroyed, 1000, "every blessed cyclic node must run DESTROY exactly once");
    assert!(
        stats.live_objects < 1000,
        "blessed cyclic objects leaked! stats={:?}",
        stats
    );
}
