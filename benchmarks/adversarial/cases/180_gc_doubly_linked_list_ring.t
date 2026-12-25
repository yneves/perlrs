#!/usr/bin/env perl
# META: module=gc class=breaker title=Circular doubly-linked list reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

sub make_dll {
    my ($len, $gen) = @_;
    my @n = map { { v => $_, gen => $gen, buf => "D" x 256 } } 1 .. $len;
    for my $k (0 .. $len - 1) {
        $n[$k]->{next} = $n[($k + 1) % $len];
        $n[$k]->{prev} = $n[($k - 1) % $len];
    }
    return $n[0];
}

my $live_head = make_dll(4, 0);
my $walk_sum = 0;
{
    my $cur = $live_head;
    for (1 .. 4) { $walk_sum += $cur->{v}; $cur = $cur->{next}; }
}

my @probes;
for my $i (1 .. 8_000) {
    my $h = make_dll(4, $i);
    if ($i <= 50) {
        my $w = $h;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($walk_sum == 10 ? "ok 1" : "not ok 1"), " - circular doubly-linked traversal sum == 10\n";
print +($live_head->{prev}->{next} == $live_head ? "ok 2" : "not ok 2"), " - live DLL prev/next invariant holds\n";
print +($expired >= 40 ? "ok 3" : "not ok 3"), " - unreachable circular DLLs reclaimed ($expired/50)\n";
print +($live_head->{next}->{prev} == $live_head ? "ok 4" : "not ok 4"), " - live DLL next/prev invariant holds\n";
