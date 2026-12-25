#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM JSON::PP encode/decode and Data::Dumper eval round-trip
use strict;
use warnings;

use JSON::PP qw(encode_json decode_json);
use Data::Dumper;

print "1..4\n";
my $obj = { nums => [1, 2, 3], meta => { ok => 1, name => "wasm" }, empty => undef };
my $j = JSON::PP->new->canonical(1)->encode($obj);
print($j eq '{"empty":null,"meta":{"name":"wasm","ok":1},"nums":[1,2,3]}'
    ? "ok 1 - canonical JSON::PP encode in WASM\n" : "not ok 1 - $j\n");

my $dec = decode_json($j);
print($dec->{meta}{name} eq "wasm" && $dec->{nums}[2] == 3 && !defined($dec->{empty})
    ? "ok 2 - JSON::PP decode round-trip\n" : "not ok 2\n");

my $dump = Data::Dumper->new([$obj], ['out'])->Sortkeys(1)->Indent(0)->Dump();
my $out;
eval $dump;
die $@ if $@;
print($out->{meta}{name} eq "wasm" && $out->{nums}[1] == 2 ? "ok 3 - Data::Dumper eval round-trip in WASM\n" : "not ok 3\n");
print(JSON::PP->new->decode('[true,false,42]')->[2] == 42 ? "ok 4 - OO JSON::PP decode\n" : "not ok 4\n");
