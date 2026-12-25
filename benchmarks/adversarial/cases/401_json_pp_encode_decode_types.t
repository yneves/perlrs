#!/usr/bin/env perl
# META: module=stdlib class=parity title=JSON::PP encode_json/decode_json, OO canonical/pretty, nested types
use strict;
use warnings;

use JSON::PP qw(encode_json decode_json);

print "1..6\n";
my $data = {
    z => [1, -42, 3.5, undef, "hello\n\"world\""],
    a => { nested => "ok", empty_arr => [], empty_obj => {} },
};
my $j = JSON::PP->new->canonical(1)->encode($data);
print($j =~ /^\{"a":\{.*"z":\[1,-42,3\.5,null,"hello\\n\\"world\\""\]\}$/ ? "ok 1 - canonical JSON encoding\n" : "not ok 1 - $j\n");

my $back = decode_json($j);
print($back->{a}{nested} eq "ok" && !defined($back->{z}[3]) ? "ok 2 - round-trip nested hash and null\n" : "not ok 2\n");
print($back->{z}[4] eq "hello\n\"world\"" ? "ok 3 - escaped newline and quotes round-trip\n" : "not ok 3\n");

my $pretty = JSON::PP->new->canonical(1)->pretty(1)->encode({ b => 2, a => 1 });
print($pretty =~ /\n/ && $pretty =~ /"a"/ && $pretty =~ /"b"/ ? "ok 4 - pretty JSON includes newlines\n" : "not ok 4\n");

my $bools = decode_json('[true, false, null, 0, ""]');
print(($bools->[0] && !$bools->[1] && !defined($bools->[2]) && $bools->[3] == 0 && $bools->[4] eq "")
    ? "ok 5 - JSON booleans, null, zero, empty string\n" : "not ok 5\n");

my $uni = decode_json('{"s":"caf\u00e9"}');
print($uni->{s} eq "caf\x{e9}" ? "ok 6 - \\u00e9 Unicode escape decoded\n" : "not ok 6\n");
