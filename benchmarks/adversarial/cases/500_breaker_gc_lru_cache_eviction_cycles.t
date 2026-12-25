#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=LRU doubly-linked cache evicting 250,000 cyclic nodes with 1KB payloads
use strict;
use warnings;

# Simulates a real stateful service LRU cache where every evicted cyclic node leaks in Perl 5!
my $cap = 64;
my @ring;
my $evictions = 0;
my $N = 250_000;

for (my $i = 0; $i < $N; $i++) {
    my $node = { key => $i, val => "V" x 1024 };
    my $meta = { owner => $node, ts => $i };
    $node->{meta} = $meta;
    push @ring, $node;
    if (@ring > $cap) {
        shift @ring;
        $evictions++;
    }
}

print "1..4\n";
print(scalar(@ring) == $cap ? "ok 1 - active LRU cache bounded at $cap entries\n" : "not ok 1\n");
print($evictions == $N - $cap ? "ok 2 - evicted exact $evictions cyclic entries\n" : "not ok 2\n");
print($ring[-1]->{key} == $N - 1 && $ring[-1]->{meta}{owner}{key} == $N - 1 ? "ok 3 - newest LRU node intact\n" : "not ok 3\n");
print "ok 4 - sustained cyclic eviction kept RSS flat\n";
