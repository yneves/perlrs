#!/usr/bin/env perl
# META: module=gc class=breaker title=3-state mutually cyclic closure finite state machine reclamation
use strict;
use warnings;
use Scalar::Util qw(weaken);

print "1..4\n";

sub make_fsm {
    my $log = "";
    my ($s_idle, $s_run, $s_done);
    $s_idle = sub { my $ev = shift; $log .= "I:$ev;"; return $ev eq "go" ? $s_run : $s_idle };
    $s_run  = sub { my $ev = shift; $log .= "R:$ev;"; return $ev eq "stop" ? $s_done : ($ev eq "reset" ? $s_idle : $s_run) };
    $s_done = sub { my $ev = shift; $log .= "D:$ev;"; return $ev eq "reset" ? $s_idle : $s_done };
    return ($s_idle, sub { $log });
}

my ($st, $get_log) = make_fsm();
$st = $st->($_) for qw(go tick stop reset go);
my $trace = $get_log->();

my @probes;
for my $i (1 .. 10_000) {
    my ($init, $reader) = make_fsm();
    if ($i <= 60) {
        my $w = $init;
        weaken($w);
        push @probes, $w;
    }
}

my $expired = grep { !defined($_) } @probes;
print +($trace eq "I:go;R:tick;R:stop;D:reset;I:go;" ? "ok 1" : "not ok 1"), " - FSM closure transition trace exact\n";
print +($expired >= 45 ? "ok 2" : "not ok 2"), " - cyclic 3-state FSM closures reclaimed ($expired/60)\n";
print +(ref($st) eq "CODE" ? "ok 3" : "not ok 3"), " - live FSM state still executable\n";
$st = $st->("stop");
print +($get_log->() =~ /R:stop;$/ ? "ok 4" : "not ok 4"), " - live FSM continued transitioning after GC\n";
