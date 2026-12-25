#!/usr/bin/env perl
# META: module=gc class=breaker title=Recursive self-capturing closure cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my @probes;
my $checksum = 0;

for my $i (1 .. 20_000) {
    my $buf = "Z" x 512;
    my $fact;
    $fact = sub {
        my ($n) = @_;
        return length($buf) if $n <= 1;
        return $n + $fact->($n - 1);
    };
    $checksum += $fact->(4) if $i <= 5;
    if ($i <= 80) {
        my $w = $fact;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
my $expected = 5 * (4 + 3 + 2 + 512);
print +($checksum == $expected ? "ok 1" : "not ok 1"), " - recursive closure computed exact checksum ($checksum)\n";
print +($expired >= 65 ? "ok 2" : "not ok 2"), " - self-capturing closures reclaimed ($expired/80)\n";
print +(scalar(@probes) == 80 ? "ok 3" : "not ok 3"), " - tracked 80 closure probes\n";
print +($expired <= 80 ? "ok 4" : "not ok 4"), " - reclaimed count within bounds\n";
