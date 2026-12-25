#!/usr/bin/env perl
# META: module=gc class=breaker title=Per-request self-memoizing recursive closure reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @probes;
my $fib10 = 0;

for my $i (1 .. 18_000) {
    my %memo = (0 => 0, 1 => 1);
    my $pad  = "F" x 256;
    my $fib;
    $fib = sub {
        my ($n) = @_;
        return $memo{$n} if exists $memo{$n};
        return $memo{$n} = $fib->($n - 1) + $fib->($n - 2) + (length($pad) ? 0 : 1);
    };
    $fib10 = $fib->(10) if $i == 1;
    if ($i <= 60) {
        my $w = $fib;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($fib10 == 55 ? "ok 1" : "not ok 1"), " - memoized recursive closure fib(10) == 55\n";
print +($expired >= 48 ? "ok 2" : "not ok 2"), " - self-memoizing closures reclaimed ($expired/60)\n";
print +(scalar(@probes) == 60 ? "ok 3" : "not ok 3"), " - tracked 60 memoized closures\n";
print +($expired <= 60 ? "ok 4" : "not ok 4"), " - reclamation count within bounds\n";
