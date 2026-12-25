#!/usr/bin/env perl
# META: module=gc class=breaker title=3 sequential waves of mixed hash/array/closure/blessed cycles
use strict;
use warnings;
use Scalar::Util qw(weaken);

package WaveObj;
our $destroyed = 0;
sub new { my $s = bless { w => $_[1] }, $_[0]; $s->{self} = $s; $s }
sub DESTROY { $destroyed++ }

package main;
print "1..5\n";

my @wave_dead;
for my $wave (1 .. 3) {
    my @probes;
    for my $i (1 .. 8_000) {
        my $h = { wave => $wave, pad => "H" x 256 }; $h->{self} = $h;
        my $a = [ $wave, "A" x 256 ]; push @$a, $a;
        my $fn; $fn = sub { $fn };
        my $o = WaveObj->new($wave);
        if ($i <= 30) {
            my ($wh, $wa, $wf) = ($h, $a, $fn);
            weaken($wh); weaken($wa); weaken($wf);
            push @probes, $wh, $wa, $wf;
        }
    }
    my $dead = grep { !defined($_) } @probes;
    push @wave_dead, $dead;
}

print +($wave_dead[0] >= 60 ? "ok 1" : "not ok 1"), " - wave 1 mixed cycles reclaimed ($wave_dead[0]/90)\n";
print +($wave_dead[1] >= 60 ? "ok 2" : "not ok 2"), " - wave 2 mixed cycles reclaimed ($wave_dead[1]/90)\n";
print +($wave_dead[2] >= 60 ? "ok 3" : "not ok 3"), " - wave 3 mixed cycles reclaimed ($wave_dead[2]/90)\n";
print +($WaveObj::destroyed >= 12_000 ? "ok 4" : "not ok 4"), " - blessed WaveObj destroyed across waves ($WaveObj::destroyed/24000)\n";
print +($WaveObj::destroyed <= 24_000 ? "ok 5" : "not ok 5"), " - WaveObj destruction bounded\n";
