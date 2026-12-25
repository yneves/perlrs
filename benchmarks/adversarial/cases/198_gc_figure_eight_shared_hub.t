#!/usr/bin/env perl
# META: module=gc class=breaker title=Figure-eight overlapping twin cycles sharing central hub
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my (@whub, @wa, @wb);
for my $i (1 .. 9_000) {
    my $hub = { role => "hub", pad => "H" x 256 };
    my $a1  = { role => "a1",  pad => "A" x 128 };
    my $a2  = { role => "a2",  pad => "A" x 128 };
    my $b1  = { role => "b1",  pad => "B" x 128 };
    my $b2  = { role => "b2",  pad => "B" x 128 };
    $hub->{loopA} = $a1; $a1->{next} = $a2; $a2->{next} = $hub;
    $hub->{loopB} = $b1; $b1->{next} = $b2; $b2->{next} = $hub;

    if ($i <= 50) {
        my ($x, $y, $z) = ($hub, $a2, $b2);
        weaken($x); weaken($y); weaken($z);
        push @whub, $x; push @wa, $y; push @wb, $z;
    }
}

my $dh = grep { !defined($_) } @whub;
my $da = grep { !defined($_) } @wa;
my $db = grep { !defined($_) } @wb;
my $both = grep { !defined($whub[$_]) && !defined($wa[$_]) && !defined($wb[$_]) } 0 .. 49;

print +($dh >= 40 ? "ok 1" : "not ok 1"), " - shared hubs reclaimed ($dh/50)\n";
print +($da >= 40 ? "ok 2" : "not ok 2"), " - wing-A nodes reclaimed ($da/50)\n";
print +($db >= 40 ? "ok 3" : "not ok 3"), " - wing-B nodes reclaimed ($db/50)\n";
print +($both >= 40 ? "ok 4" : "not ok 4"), " - entire figure-eight components reclaimed ($both/50)\n";
