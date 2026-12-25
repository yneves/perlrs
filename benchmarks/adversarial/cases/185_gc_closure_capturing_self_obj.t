#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed object holding callback closure capturing self
use strict;
use warnings;

package Widget;
our $created   = 0;
our $destroyed = 0;

sub new {
    my ($class, $val) = @_;
    $created++;
    my $self = bless { val => $val, buf => "W" x 512 }, $class;
    $self->{on_click} = sub { return $self->{val} * 2 };
    return $self;
}

sub trigger { $_[0]->{on_click}->() }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $sample_sum = 0;
for my $i (1 .. 18_000) {
    my $w = Widget->new($i);
    $sample_sum += $w->trigger() if $i <= 5;
}

print +($Widget::created == 18_000 ? "ok 1" : "not ok 1"), " - created 18000 Widget instances\n";
print +($sample_sum == 30 ? "ok 2" : "not ok 2"), " - callback capturing self executed accurately ($sample_sum)\n";
print +($Widget::destroyed >= 8_000 ? "ok 3" : "not ok 3"), " - cyclic Widget DESTROY reclaimed ($Widget::destroyed/18000)\n";
print +($Widget::destroyed <= $Widget::created ? "ok 4" : "not ok 4"), " - no double-DESTROY occurred\n";
