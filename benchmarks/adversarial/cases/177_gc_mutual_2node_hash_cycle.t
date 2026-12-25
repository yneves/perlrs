#!/usr/bin/env perl
# META: module=gc class=breaker title=Mutual 2-node hash cycle reclamation with 2KB payloads
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..5\n";

my (@probes_a, @probes_b);
for my $i (1 .. 18_000) {
    my $a = { side => "A", id => $i, buf => "X" x 1024 };
    my $b = { side => "B", id => $i, buf => "Y" x 1024, peer => $a };
    $a->{peer} = $b;
    if ($i <= 80) {
        my ($wa, $wb) = ($a, $b);
        weaken($wa);
        weaken($wb);
        push @probes_a, $wa;
        push @probes_b, $wb;
    }
}

my $exp_a = grep { !defined($_) } @probes_a;
my $exp_b = grep { !defined($_) } @probes_b;
my $both  = grep { !defined($probes_a[$_]) && !defined($probes_b[$_]) } 0 .. $#probes_a;

print +($exp_a >= 70 ? "ok 1" : "not ok 1"), " - side-A nodes reclaimed ($exp_a/80)\n";
print +($exp_b >= 70 ? "ok 2" : "not ok 2"), " - side-B nodes reclaimed ($exp_b/80)\n";
print +($both >= 70 ? "ok 3" : "not ok 3"), " - both halves of pairs reclaimed together ($both/80)\n";
print +(scalar(@probes_a) == 80 ? "ok 4" : "not ok 4"), " - tracked 80 A-side probes\n";
print +(scalar(@probes_b) == 80 ? "ok 5" : "not ok 5"), " - tracked 80 B-side probes\n";
