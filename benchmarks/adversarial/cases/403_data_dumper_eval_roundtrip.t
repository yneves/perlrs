#!/usr/bin/env perl
# META: module=stdlib class=parity title=Data::Dumper Dumper, OO Sortkeys/Terse/Indent, and eval round-trip
use strict;
use warnings;

use Data::Dumper;

print "1..5\n";
my $orig = { alpha => [1, 2, "three"], beta => { k => "v\n2", u => undef } };
my $d = Data::Dumper->new([$orig], ['res'])->Sortkeys(1)->Indent(0)->Dump();
my $res;
eval $d;
die "eval dump: $@" if $@;
print(($res->{alpha}[2] eq "three" && $res->{beta}{k} eq "v\n2" && !defined($res->{beta}{u}))
    ? "ok 1 - Data::Dumper eval round-trip exact\n" : "not ok 1\n");

my $arr_dump = Data::Dumper->new([[10, 20]], ['arr'])->Dump();
my $arr;
eval $arr_dump;
die $@ if $@;
print(ref($arr) eq "ARRAY" && $arr->[0] == 10 && $arr->[1] == 20 ? "ok 2 - OO named array eval round-trip\n" : "not ok 2\n");

my $s1 = Data::Dumper->new([{ z => 1, a => 2, m => 3 }])->Sortkeys(1)->Indent(0)->Dump();
my $ia = index($s1, "'a'");
my $im = index($s1, "'m'");
my $iz = index($s1, "'z'");
print(($ia >= 0 && $ia < $im && $im < $iz) ? "ok 3 - Sortkeys emits deterministic key order\n" : "not ok 3 - $s1\n");

my $def = Dumper([1, 2, 3]);
print($def =~ /\$VAR1/ ? "ok 4 - functional Dumper includes \$VAR1\n" : "not ok 4\n");

my $deep = { level1 => { level2 => [1, { k => "v" }, 3] } };
my $dd = Data::Dumper->new([$deep], ['d2'])->Sortkeys(1)->Indent(0)->Dump();
my $d2;
eval $dd;
die $@ if $@;
print($d2->{level1}{level2}[1]{k} eq "v" ? "ok 5 - deeply nested Data::Dumper round-trip exact\n" : "not ok 5\n");
