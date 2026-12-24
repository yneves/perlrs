use perlrs::eval_capture;

fn run_pair(label: &str, make_code: impl Fn(usize) -> String, small_n: usize, big_n: usize) -> (String, perlrs::gc::GcStats, perlrs::gc::GcStats) {
    let (out_s, exit_s, stats_s) = eval_capture(&make_code(small_n)).unwrap_or_else(|e| panic!("{label} small failed: {e}"));
    assert_eq!(exit_s, 0, "{label} small non-zero exit");
    let (out_b, exit_b, stats_b) = eval_capture(&make_code(big_n)).unwrap_or_else(|e| panic!("{label} big failed: {e}"));
    assert_eq!(exit_b, 0, "{label} big non-zero exit");
    assert!(
        stats_b.live_objects <= stats_s.live_objects,
        "{label} grew live_objects from {small_n}->{big_n}: small={} big={} (small={stats_s:?}, big={stats_b:?})",
        stats_s.live_objects,
        stats_b.live_objects
    );
    assert!(
        stats_b.live_string_bytes <= stats_s.live_string_bytes,
        "{label} grew live_string_bytes from {small_n}->{big_n}: small={} big={} (small={stats_s:?}, big={stats_b:?})",
        stats_s.live_string_bytes,
        stats_b.live_string_bytes
    );
    let _ = out_s;
    (out_b, stats_s, stats_b)
}

#[test]
fn zero_leak_cyclic_hash_graphs() {
    let (out, _s, stats) = run_pair(
        "cyclic_hash_graphs",
        |n| {
            format!(
                r#"
                for my $i (1..{n}) {{
                    my $a = {{ id => $i }};
                    my $b = {{ id => $i + 1, back => $a }};
                    $a->{{next}} = $b;
                }}
                print "done\n";
                "#
            )
        },
        2_500,
        25_000,
    );
    assert_eq!(out, "done\n");
    assert!(
        stats.cycles_collected > 0,
        "expected cycle collector to reclaim cycles, stats={stats:?}"
    );
}

#[test]
fn zero_leak_self_referencing_closures() {
    let (out, _s, stats) = run_pair(
        "self_ref_closures",
        |n| {
            format!(
                r#"
                for my $i (1..{n}) {{
                    my $fn;
                    $fn = sub {{ return $fn ? $i : 0; }};
                }}
                print "ok\n";
                "#
            )
        },
        1_000,
        10_000,
    );
    assert_eq!(out, "ok\n");
    assert!(
        stats.cycles_collected > 0,
        "expected self-referencing closures to be cycle-collected, stats={stats:?}"
    );
}

#[test]
fn zero_pad_retention_on_large_lexical_buffers() {
    let (out, _s, stats) = run_pair(
        "large_lexical_buffers",
        |n| {
            format!(
                r#"
                sub make_big {{
                    my $buf = "x" x (1024 * 1024);
                    return length($buf);
                }}
                my $total = 0;
                for my $i (1..{n}) {{
                    $total += make_big();
                }}
                print "$total\n";
                "#
            )
        },
        10,
        50,
    );
    assert_eq!(out, format!("{}\n", 50 * 1024 * 1024));
    assert!(
        stats.live_string_bytes < 512 * 1024,
        "lexical pad retained large buffer! live_string_bytes={}",
        stats.live_string_bytes
    );
}

#[test]
fn bounded_eval_and_regex_cache() {
    let (out, _s, _stats) = run_pair(
        "bounded_eval",
        |n| {
            format!(
                r#"
                my $sum = 0;
                for my $i (1..{n}) {{
                    $sum += eval "$i + 1";
                }}
                print "$sum\n";
                "#
            )
        },
        150,
        1500,
    );
    let expected: i64 = (1..=1500).map(|i| i + 1).sum();
    assert_eq!(out, format!("{expected}\n"));
}

#[test]
fn blessed_cycle_runs_destroy_and_frees() {
    let (out, _s, _stats) = run_pair(
        "blessed_cycle",
        |n| {
            format!(
                r#"
                package Node;
                our $destroyed = 0;
                sub new {{ bless {{ val => $_[1] }}, $_[0] }}
                sub DESTROY {{ $destroyed++ }}
                package main;
                for my $i (1..{n}) {{
                    my $a = Node->new($i);
                    my $b = Node->new($i);
                    $a->{{peer}} = $b;
                    $b->{{peer}} = $a;
                }}
                END {{ print "$Node::destroyed\n"; }}
                "#
            )
        },
        100,
        500,
    );
    let destroyed: i64 = out.trim().parse().expect("expected integer count");
    assert_eq!(destroyed, 1000, "every blessed cyclic node must run DESTROY exactly once");
}

#[test]
fn sustained_mixed_workload_zero_leak() {
    let (out, _s, stats) = run_pair(
        "sustained_mixed_workload",
        |n| {
            format!(
                r#"
                package MixNode;
                our $destroyed = 0;
                sub new {{ bless {{ v => $_[1], buf => ("z" x 64) }}, $_[0] }}
                sub DESTROY {{ $destroyed++ }}
                package main;
                my $acc = 0;
                for my $i (1..{n}) {{
                    my $a = MixNode->new($i);
                    my $b = MixNode->new($i + 1);
                    $a->{{peer}} = $b;
                    $b->{{peer}} = $a;
                    my $fn;
                    $fn = sub {{ return $fn ? ($a->{{v}} + 1) : 0; }};
                    $acc += $fn->();
                    my $s = "item$i match123";
                    if ($s =~ /item(\d+)/) {{
                        $acc += $1;
                    }}
                    if ($i % 5 == 0) {{
                        $acc += eval "$i * 2";
                    }}
                }}
                END {{ print "$MixNode::destroyed\n"; }}
                "#
            )
        },
        1000,
        5000,
    );
    let destroyed: i64 = out.trim().parse().expect("expected integer destroyed count");
    assert_eq!(destroyed, 10000, "all 10000 blessed cyclic MixNode objects must run DESTROY once");
    assert!(stats.cycles_collected > 0, "expected cycle collection on mixed workload: {stats:?}");
    assert!(
        stats.live_string_bytes < 512 * 1024,
        "mixed workload leaked strings! live_string_bytes={}",
        stats.live_string_bytes
    );
}

#[test]
fn non_cyclic_str_churn_does_not_inflate_cycles_collected() {
    let code = r#"
        for my $i (1..5000) {
            my $s = "payload_" . $i . "_long_string";
        }
        print "ok\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(out, "ok\n");
    assert_eq!(exit, 0);
    assert_eq!(
        stats.cycles_collected, 0,
        "GAP-09: non-cyclic string churn must not increment cycles_collected, stats={stats:?}"
    );
}

#[test]
fn zero_uaf_on_cycles_sharing_external_leaves() {
    // Regression test: Bacon-Rajan cycle collection must NOT double-release surviving external
    // leaves (such as constant folded strings) pointed to by unreachable cyclic subgraphs.
    let code = r#"
        package EventBus;
        sub new {
            my ($c, $id) = @_;
            bless {
                id       => $id,
                handlers => {},
                payload  => ("event-bus-metadata-block-" x 10),
                fired    => 0,
            }, $c;
        }
        sub on {
            my ($s, $t, $cb) = @_;
            push @{ $s->{handlers}{$t} }, $cb;
        }
        sub emit {
            my ($s, $t, $v) = @_;
            my $l = $s->{handlers}{$t} or return 0;
            my $sum = 0;
            for my $cb (@$l) { $sum += $cb->($v); }
            return $sum;
        }
        package main;
        my $events = 0;
        my $sum = 0;
        for (my $i = 0; $i < 25000; $i++) {
            my $bus = EventBus->new($i);
            my $ctx = { req_id => $i, bus => $bus, scratch => ("x" x 192) };
            $bus->{ctx} = $ctx;
            $bus->on("tick", sub {
                my ($v) = @_;
                $bus->{fired}++;
                return $v + ($ctx->{req_id} % 5);
            });
            $sum += $bus->emit("tick", 1);
            $events += $bus->{fired};
        }
        print "$events:$sum\n";
    "#;
    let (out, exit, stats) = eval_capture(code).expect("script failed");
    assert_eq!(exit, 0);
    assert_eq!(out, "25000:75000\n", "all 25000 cyclic EventBus handlers must fire without UAF");
    assert!(stats.cycles_collected > 0, "expected cycle collection on EventBus cycles");
}
