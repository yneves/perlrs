#!/usr/bin/env perl
# META: module=gc class=breaker title=Diamond DAG closed by bottom-to-top back-edge cycle
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

my (@wt, @wl, @wr, @wb);
for my $i (1 .. 9_000) {
    my $top = { name => "top", pad => "T" x 128 };
    my $lft = { name => "lft", pad => "L" x 128 };
    my $rgt = { name => "rgt", pad => "R" x 128 };
    my $bot = { name => "bot", pad => "B" x 128 };
    $top->{left}  = $lft;
    $top->{right} = $rgt;
    $lft->{down}  = $bot;
    $rgt->{down}  = $bot;
    $bot->{back}  = $top;

    if ($i <= 50) {
        my ($a, $b, $c, $d) = ($top, $lft, $rgt, $bot);
        weaken($a); weaken($b); weaken($c); weaken($d);
        push @wt, $a; push @wl, $b; push @wr, $c; push @wb, $d;
    }
}

my $dt = grep { !defined($_) } @wt;
my $dl = grep { !defined($_) } @wl;
my $dr = grep { !defined($_) } @wr;
my $db = grep { !defined($_) } @wb;

print +($dt >= 40 ? "ok 1" : "not ok 1"), " - diamond top nodes reclaimed ($dt/50)\n";
print +($dl >= 40 ? "ok 2" : "not ok 2"), " - diamond left nodes reclaimed ($dl/50)\n";
print +($dr >= 40 ? "ok 3" : "not ok 3"), " - diamond right nodes reclaimed ($dr/50)\n";
print +($db >= 40 ? "ok 4" : "not ok 4"), " - diamond bottom nodes reclaimed ($db/50)\n";
