#!/usr/bin/env perl
# META: module=gc class=breaker title=Event bus pub-sub subscriber callback cycle reclamation
use strict;
use warnings;

package EventBus;
our $destroyed = 0;

sub new {
    my ($c) = @_;
    bless { handlers => {}, delivered => 0, pad => "E" x 256 }, $c;
}
sub on {
    my ($self, $ev, $cb) = @_;
    push @{ $self->{handlers}{$ev} }, $cb;
}
sub emit {
    my ($self, $ev, $arg) = @_;
    for my $cb (@{ $self->{handlers}{$ev} || [] }) {
        $cb->($arg);
    }
}
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $delivered_check = 0;
for my $i (1 .. 14_000) {
    my $bus = EventBus->new();
    $bus->on("ping", sub { my $v = shift; $bus->{delivered} += $v; });
    $bus->on("pong", sub { my $v = shift; $bus->{delivered} += $v * 2; });
    if ($i <= 5) {
        $bus->emit("ping", 3);
        $bus->emit("pong", 4);
        $delivered_check += $bus->{delivered};
    }
}

print +($delivered_check == 55 ? "ok 1" : "not ok 1"), " - event bus dispatched handlers accurately ($delivered_check)\n";
print +($EventBus::destroyed >= 5_000 ? "ok 2" : "not ok 2"), " - cyclic EventBus instances destroyed ($EventBus::destroyed/14000)\n";
print +($EventBus::destroyed <= 14_000 ? "ok 3" : "not ok 3"), " - zero double-destroy on EventBus\n";
my $final_bus = EventBus->new();
$final_bus->on("x", sub { $final_bus->{delivered} += 9 });
$final_bus->emit("x", 0);
print +($final_bus->{delivered} == 9 ? "ok 4" : "not ok 4"), " - fresh EventBus operational after GC waves\n";
