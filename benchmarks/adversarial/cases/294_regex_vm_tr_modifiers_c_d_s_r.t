#!/usr/bin/env perl
# META: module=regex_vm class=parity title=tr/// modifiers /c /d /s /r and combined /cds /cdsr
use strict;
use warnings;

print "1..6\n";

my $s1 = "aaabbbcccaaa";
$s1 =~ tr/a-z//s;
print +($s1 eq "abca" ? "ok 1" : "not ok 1"), " - tr///s squashes consecutive duplicates\n";

my $s2 = "abc123def456";
$s2 =~ tr/0-9//d;
print +($s2 eq "abcdef" ? "ok 2" : "not ok 2"), " - tr///d deletes matched chars\n";

my $s3 = "a1b2c3!@#";
$s3 =~ tr/a-z/_/c;
print +($s3 eq "a_b_c____" ? "ok 3" : "not ok 3"), " - tr///c replaces complement characters\n";

my $s4 = "hello!!!   world???";
$s4 =~ tr/a-z/ /cs;
print +($s4 eq "hello world " ? "ok 4" : "not ok 4"), " - tr///cs replaces and squashes non-letters\n";

my $s5 = "a1b22c333";
$s5 =~ tr/a-z//cd;
print +($s5 eq "abc" ? "ok 5" : "not ok 5"), " - tr///cd deletes everything not in a-z\n";

my $orig = "fog   bar";
my $out  = $orig =~ tr/a-z /A-Z_/sr;
print +($orig eq "fog   bar" && $out eq "FOG_BAR" ? "ok 6" : "not ok 6"), " - tr///sr is non-destructive and squashes spaces\n";
