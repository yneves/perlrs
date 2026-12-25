#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Modifiers /i /m /s and scoped inline (?i:...) / (?-i:...)
use strict;
use warnings;

print "1..6\n";

my $ml = "first\nsecond\nthird";
my @lines = ($ml =~ /^(\w+)$/mg);
print +(join(",", @lines) eq "first,second,third" ? "ok 1" : "not ok 1"), " - /m matches ^ and \$ on every line\n";
print +($ml !~ /^first.second/ ? "ok 2" : "not ok 2"), " - dot does not match newline without /s\n";
print +($ml =~ /^first.second/s ? "ok 3" : "not ok 3"), " - /s allows dot to match newline\n";
print +("Hello_WORLD" =~ /^(?i:hello)_(?-i:WORLD)$/ ? "ok 4" : "not ok 4"), " - scoped (?i:...) and (?-i:...) both respected\n";
print +("Hello_world" !~ /^(?i:hello)_(?-i:WORLD)$/ ? "ok 5" : "not ok 5"), " - (?-i:...) enforces case sensitivity\n";
print +("ONE\ntwo" =~ /^one.TWO$/ims ? "ok 6" : "not ok 6"), " - combined /ims flags work together\n";
