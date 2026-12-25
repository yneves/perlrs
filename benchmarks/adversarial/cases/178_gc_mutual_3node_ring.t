#!/usr/bin/env perl
# META: module=gc class=breaker title=3-node directed hash ring cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my (@p1, @p2, @p3);
for my $i (1 .. 12_000) {
    my $n1 = { step => 1, pad => "1" x 512 };
    my $n2 = { step => 2, pad => "2" x 512 };
    my $n3 = { step => 3, pad => "3" x 512 };
    $n1->{next} = $n2;
    $n2->{next} = $n3;
    $n3->{next} = $n1;
    if ($i <= 60) {
        my ($w1, $w2, $w3) = ($n1, $n2, $n3);
        weaken($w1); weaken($w2); weaken($w3);
        push @p1, $w1; push @p2, $w2; push @p3, $w3;
    }
}

my $e1 = grep { !defined($_) } @p1;
my $e2 = grep { !defined($_) } @p2;
my $e3 = grep { !defined($_) } @p3;
my $all = grep { !defined($p1[$_]) && !defined($p2[$_]) && !defined($p3[$_]) } 0 .. $#p1;

print +($e1 >= 50 ? "ok 1" : "not ok 1"), " - ring node 1 reclaimed ($e1/60)\n";
print +($e2 >= 50 ? "ok 2" : "not ok 2"), " - ring node 2 reclaimed ($e2/60)\n";
print +($e3 >= 50 ? "ok 3" : "not ok 3"), " - ring node 3 reclaimed ($e3/60)\n";
print +($all >= 50 ? "ok 4" : "not ok 4"), " - complete 3-node rings reclaimed atomically ($all/60)\n";
