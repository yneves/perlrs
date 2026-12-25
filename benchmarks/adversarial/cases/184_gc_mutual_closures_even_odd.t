#!/usr/bin/env perl
# META: module=gc class=breaker title=Mutually recursive even/odd closure cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my (@pe, @po);
my ($ev_ok, $od_ok) = (0, 0);

for my $i (1 .. 14_000) {
    my $pad = "M" x 512;
    my ($is_even, $is_odd);
    $is_even = sub { my $n = shift; return length($pad) ? 1 : 0 if $n == 0; return $is_odd->($n - 1); };
    $is_odd  = sub { my $n = shift; return 0 if $n == 0; return $is_even->($n - 1); };
    if ($i <= 5) {
        $ev_ok++ if $is_even->(6) == 1 && $is_even->(5) == 0;
        $od_ok++ if $is_odd->(5)  == 1 && $is_odd->(6)  == 0;
    }
    if ($i <= 60) {
        my ($we, $wo) = ($is_even, $is_odd);
        weaken($we); weaken($wo);
        push @pe, $we; push @po, $wo;
    }
}

my $de = grep { !defined($_) } @pe;
my $do = grep { !defined($_) } @po;

print +($ev_ok == 5 ? "ok 1" : "not ok 1"), " - mutual even closure logic accurate\n";
print +($od_ok == 5 ? "ok 2" : "not ok 2"), " - mutual odd closure logic accurate\n";
print +($de >= 45 ? "ok 3" : "not ok 3"), " - even closures reclaimed ($de/60)\n";
print +($do >= 45 ? "ok 4" : "not ok 4"), " - odd closures reclaimed ($do/60)\n";
