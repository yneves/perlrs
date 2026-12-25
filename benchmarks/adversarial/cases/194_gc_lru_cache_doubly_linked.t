#!/usr/bin/env perl
# META: module=gc class=breaker title=LRU cache with doubly-linked cyclic node list reclamation
use strict;
use warnings;

package LruCache;
our $destroyed = 0;

sub new {
    my ($c) = @_;
    my $head = { key => "__head__", val => 0 };
    $head->{next} = $head;
    $head->{prev} = $head;
    my $self = bless { map => {}, head => $head }, $c;
    $head->{owner} = $self;
    return $self;
}

sub put {
    my ($self, $k, $v) = @_;
    my $h = $self->{head};
    my $node = { key => $k, val => $v, prev => $h, next => $h->{next}, pad => "L" x 128 };
    $h->{next}{prev} = $node;
    $h->{next} = $node;
    $self->{map}{$k} = $node;
}

sub get {
    my ($self, $k) = @_;
    my $n = $self->{map}{$k};
    return defined($n) ? $n->{val} : undef;
}

sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $hits = 0;
for my $i (1 .. 8_000) {
    my $lru = LruCache->new();
    $lru->put("a", $i);
    $lru->put("b", $i + 1);
    $lru->put("c", $i + 2);
    $hits++ if $i <= 10 && $lru->get("b") == $i + 1;
}

print +($hits == 10 ? "ok 1" : "not ok 1"), " - LRU cache lookups matched ($hits/10)\n";
print +($LruCache::destroyed >= 2_500 ? "ok 2" : "not ok 2"), " - cyclic LRU caches destroyed ($LruCache::destroyed/8000)\n";
print +($LruCache::destroyed <= 8_000 ? "ok 3" : "not ok 3"), " - bounded DESTROY count\n";
my $c2 = LruCache->new();
$c2->put("k", 77);
print +($c2->get("k") == 77 ? "ok 4" : "not ok 4"), " - fresh LRU cache works after GC\n";
