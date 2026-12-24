use strict;
use warnings;

# Stage 16 — SUPERNOVA BOSS (All Cliffs Combined at Scale):
# 1) 1,000,000 Collatz sequences (branchy integer compute)
# 2) 1,000,000 quad-linked cyclic DOM trees + self-capturing closures
# 3) Multi-pattern 6,000-char ReDoS validation
# 4) 60 MB log scrubbing via s///g

# Phase 1: Collatz compute
my $c_steps = 0;
for (my $s = 1; $s <= 1_000_000; $s++) {
    my $n = $s;
    while ($n != 1) {
        if (($n & 1) == 0) { $n = $n >> 1 }
        else               { $n = 3 * $n + 1 }
        $c_steps++;
    }
}

# Phase 2: Cyclic DOM + closure leaks
my $dom_ok = 0;
for (my $i = 0; $i < 1_000_000; $i++) {
    my $root = { tag => "div", payload => ("z" x 256) };
    my $leaf = { tag => "span", parent => $root };
    $root->{child} = $leaf;
    my $cb;
    $cb = sub { return $cb ? 1 : 0 };
    $leaf->{cb} = $cb;
    $dom_ok += $cb->();
}

# Phase 3: ReDoS validation
my $bad1 = ("aa-bb-" x 1000) . "!";
my $bad2 = ("ab/cd/" x 1000) . "?";
my $r1 = ($bad1 =~ /^([a-z]+-?[a-z]+)+$/) ? 1 : 0;
my $r2 = ($bad2 =~ /^([a-z]+\/?[a-z]+)+$/) ? 1 : 0;

# Phase 4: ~60 MB in-memory regex redaction
my $log = ("2026-12-24 INFO user=alice ip=10.0.0.42 token=abcd msg=ok\n") x 1_000_000;
my $redacted = ($log =~ s/token=[a-z]{4}/token=XXXX/g);

print "stage=16 collatz=$c_steps dom=$dom_ok redos=$r1:$r2 redacted=$redacted\n";
