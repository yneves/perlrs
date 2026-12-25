#!/usr/bin/env perl
# META: module=gc class=breaker title=Subject-Observer bidirectional cycle DESTROY reclamation
use strict;
use warnings;

package Subject;
our $destroyed = 0;
sub new { bless { state => 0, observers => [] }, $_[0] }
sub attach { my ($s, $o) = @_; push @{ $s->{observers} }, $o; $o->{subject} = $s; }
sub notify { my ($s, $v) = @_; $s->{state} = $v; $_->update($v) for @{ $s->{observers} }; }
sub DESTROY { $destroyed++ }

package Observer;
our $destroyed = 0;
sub new { bless { seen => 0, pad => "O" x 128 }, $_[0] }
sub update { my ($self, $v) = @_; $self->{seen} += $v + $self->{subject}{state}; }
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $seen_sum = 0;
for my $i (1 .. 6_000) {
    my $subj = Subject->new();
    my @obs  = map { Observer->new() } 1 .. 3;
    $subj->attach($_) for @obs;
    if ($i <= 5) {
        $subj->notify(5);
        $seen_sum += $_->{seen} for @obs;
    }
}

print +($seen_sum == 150 ? "ok 1" : "not ok 1"), " - observer notifications summed to 150 ($seen_sum)\n";
print +($Subject::destroyed >= 2_000 ? "ok 2" : "not ok 2"), " - Subject cycles reclaimed ($Subject::destroyed/6000)\n";
print +($Observer::destroyed >= 6_000 ? "ok 3" : "not ok 3"), " - Observer cycles reclaimed ($Observer::destroyed/18000)\n";
print +($Observer::destroyed <= 18_000 ? "ok 4" : "not ok 4"), " - Observer destruction count bounded\n";
