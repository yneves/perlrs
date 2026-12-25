#!/usr/bin/env perl
# META: module=gc class=breaker title=Cyclic promise/resolver callback pair DESTROY reclamation
use strict;
use warnings;

package MiniPromise;
our $destroyed = 0;

sub new {
    my ($c) = @_;
    my $self = bless { state => "pending", val => undef, cbs => [], pad => "P" x 128 }, $c;
    my $resolve = sub {
        my ($v) = @_;
        return if $self->{state} ne "pending";
        $self->{state} = "fulfilled";
        $self->{val}   = $v;
        $_->($v) for @{ $self->{cbs} };
    };
    $self->{resolver} = $resolve;
    return ($self, $resolve);
}

sub then_cb {
    my ($self, $cb) = @_;
    if ($self->{state} eq "fulfilled") { $cb->($self->{val}); }
    else { push @{ $self->{cbs} }, $cb; }
}

sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $resolved_total = 0;
for my $i (1 .. 14_000) {
    my ($p, $res) = MiniPromise->new();
    $p->then_cb(sub { $resolved_total += $_[0] if $i <= 10; my $keep = $p->{state}; });
    $res->($i);
}

print +($resolved_total == 55 ? "ok 1" : "not ok 1"), " - promise resolution sum 1..10 == 55 ($resolved_total)\n";
print +($MiniPromise::destroyed >= 5_000 ? "ok 2" : "not ok 2"), " - cyclic promises destroyed ($MiniPromise::destroyed/14000)\n";
print +($MiniPromise::destroyed <= 14_000 ? "ok 3" : "not ok 3"), " - no double-destroy on promises\n";
my ($p2, $r2) = MiniPromise->new();
$r2->(99);
print +($p2->{val} == 99 && $p2->{state} eq "fulfilled" ? "ok 4" : "not ok 4"), " - fresh promise works after GC\n";
