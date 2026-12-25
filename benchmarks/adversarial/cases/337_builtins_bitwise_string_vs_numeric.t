#!/usr/bin/env perl
# META: module=builtins class=parity title=feature bitwise string ops (&., |., ^., ~.) vs numeric ops (&, |, ^, ~)
use strict;
use warnings;
use feature 'bitwise';
no warnings 'experimental::bitwise';

print "1..6\n";

print +(("AB" |. "  ") eq "ab" ? "ok 1" : "not ok 1"), " - string |. sets bit 5 to lowercase ASCII\n";
print +(("ab" &. "__") eq "AB" ? "ok 2" : "not ok 2"), " - string &. clears bit 5 to uppercase ASCII\n";

my $plain = "Hello!";
my $key   = "K3y9!x";
my $enc   = $plain ^. $key;
my $dec   = $enc   ^. $key;
print +($enc ne $plain && $dec eq $plain ? "ok 3" : "not ok 3"), " - string ^. XOR roundtrips cleanly\n";

my $inv = ~. "\x00\xFF\xAA";
print +(unpack("H*", $inv) eq "ff0055" ? "ok 4" : "not ok 4"), " - string ~. inverts every byte\n";

# Under feature 'bitwise', bare &, |, ^ force numeric semantics even on strings!
print +(("12" & "10") == 8 && ("12" | "3") == 15 && ("15" ^ "5") == 10 ? "ok 5" : "not ok 5"), " - numeric &, |, ^ coerce string digits numerically\n";

my $s = "AB";
$s |.= "  ";
print +($s eq "ab" ? "ok 6" : "not ok 6"), " - compound |.= string bitwise assignment works\n";
