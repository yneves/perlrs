#!/usr/bin/env perl
# META: module=regex_vm class=parity title=List-context /g multi-capture flattening vs scalar-context iteration
use strict;
use warnings;

print "1..4\n";

my $kv = "a=1, b=22, c=333";
my %h = ($kv =~ /(\w+)=(\d+)/g);
print +($h{a} == 1 && $h{b} == 22 && $h{c} == 333 ? "ok 1" : "not ok 1"), " - list-context 2-capture /g populates hash directly\n";

my @flat = ($kv =~ /(\w+)=(\d+)/g);
print +(join(":", @flat) eq "a:1:b:22:c:333" ? "ok 2" : "not ok 2"), " - flat list preserves exact capture order\n";

my @no_cap = ("10 20 30" =~ /\d+/g);
print +(join(",", @no_cap) eq "10,20,30" ? "ok 3" : "not ok 3"), " - list-context /g without captures returns full matches\n";

my @iter;
while ($kv =~ /(\w+)=(\d+)/g) {
    push @iter, "$1->$2";
}
print +(join(" ", @iter) eq "a->1 b->22 c->333" ? "ok 4" : "not ok 4"), " - scalar while /g iterates all matches cleanly\n";
