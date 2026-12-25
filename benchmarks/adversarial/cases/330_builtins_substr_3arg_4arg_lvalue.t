#!/usr/bin/env perl
# META: module=builtins class=parity title=substr 2/3/4-arg, negative offsets, lvalue mutation, and UTF-8 char indexing
use strict;
use warnings;
use utf8;

print "1..6\n";

my $s = "abcdefghij";
print +(substr($s, 3) eq "defghij" && substr($s, 2, 4) eq "cdef" ? "ok 1" : "not ok 1"), " - 2-arg and 3-arg substr exact\n";
print +(substr($s, -4, 3) eq "ghi" && substr($s, 2, -2) eq "cdefgh" ? "ok 2" : "not ok 2"), " - negative offset and negative length exact\n";

my $old = substr($s, 3, 4, "XYZ");
print +($old eq "defg" && $s eq "abcXYZhij" ? "ok 3" : "not ok 3"), " - 4-arg substr replaces in place and returns old slice\n";

substr($s, 3, 3) = "12345";
print +($s eq "abc12345hij" ? "ok 4" : "not ok 4"), " - lvalue substr assignment grows string cleanly\n";

substr($s, 0, 0) = "START:";
print +($s eq "START:abc12345hij" ? "ok 5" : "not ok 5"), " - zero-length lvalue substr prepends cleanly\n";

my $u = "αβγδεζ";
my $uold = substr($u, 2, 2, "漢");
print +($uold eq "γδ" && $u eq "αβ漢εζ" ? "ok 6" : "not ok 6"), " - UTF-8 character-indexed 4-arg substr exact\n";
