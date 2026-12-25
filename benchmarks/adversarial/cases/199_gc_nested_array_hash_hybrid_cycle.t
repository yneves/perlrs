#!/usr/bin/env perl
# META: module=gc class=breaker title=Heterogeneous Hash-Array-ScalarRef-Closure cycle reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my (@wh, @wa, @wc);
for my $i (1 .. 10_000) {
    my $hash = { id => $i, pad => "H" x 256 };
    my $arr  = [ $hash, "A" x 256 ];
    my $sref = \$arr;
    my $code = sub { return $$sref->[0]{id} };
    $hash->{fn} = $code;

    if ($i <= 50) {
        my ($a, $b, $c) = ($hash, $arr, $code);
        weaken($a); weaken($b); weaken($c);
        push @wh, $a; push @wa, $b; push @wc, $c;
    }
}

my $dh = grep { !defined($_) } @wh;
my $da = grep { !defined($_) } @wa;
my $dc = grep { !defined($_) } @wc;
my $full = grep { !defined($wh[$_]) && !defined($wa[$_]) && !defined($wc[$_]) } 0 .. 49;

print +($dh >= 40 ? "ok 1" : "not ok 1"), " - hybrid cycle hashes reclaimed ($dh/50)\n";
print +($da >= 40 ? "ok 2" : "not ok 2"), " - hybrid cycle arrays reclaimed ($da/50)\n";
print +($dc >= 40 ? "ok 3" : "not ok 3"), " - hybrid cycle closures reclaimed ($dc/50)\n";
print +($full >= 40 ? "ok 4" : "not ok 4"), " - complete mixed-type cycles reclaimed ($full/50)\n";
