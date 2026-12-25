#!/usr/bin/env perl
# META: module=security class=parity title=50,000 adversarial similar-prefix and NUL-key hash insert/lookup/delete
use strict;
use warnings;

print "1..4\n";
my %h;
for my $i (0..49_999) {
    my $k = ($i % 5 == 0) ? "pfx\x00key_$i" : "collision_prefix_" . sprintf("%06d", $i);
    $h{$k} = $i;
}
print(scalar(keys %h) == 50_000 ? "ok 1 - inserted 50,000 adversarial keys\n" : "not ok 1\n");

my $hits = 0;
for my $i (0..49_999) {
    my $k = ($i % 5 == 0) ? "pfx\x00key_$i" : "collision_prefix_" . sprintf("%06d", $i);
    $hits++ if $h{$k} == $i;
}
print($hits == 50_000 ? "ok 2 - all 50,000 lookups exact\n" : "not ok 2\n");

for my $i (0..24_999) {
    my $k = ($i % 5 == 0) ? "pfx\x00key_$i" : "collision_prefix_" . sprintf("%06d", $i);
    delete $h{$k};
}
print(scalar(keys %h) == 25_000 ? "ok 3 - deleted half cleanly (25,000 left)\n" : "not ok 3\n");
%h = ();
print(scalar(keys %h) == 0 ? "ok 4 - cleared hash completely\n" : "not ok 4\n");
