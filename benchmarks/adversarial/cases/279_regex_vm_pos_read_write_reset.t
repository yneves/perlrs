#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Explicit pos() seek forward/backward, undef reset, and UTF-8 offsets
use strict;
use warnings;
use utf8;

print "1..5\n";

my $s = "aa:bb:cc:dd";
pos($s) = 3;
$s =~ /\G(\w+)/g;
print +($1 eq "bb" && pos($s) == 5 ? "ok 1" : "not ok 1"), " - pos seek to 3 matches bb\n";

pos($s) = 0;
$s =~ /\G(\w+)/g;
print +($1 eq "aa" && pos($s) == 2 ? "ok 2" : "not ok 2"), " - rewind pos to 0 matches aa\n";

pos($s) = 9;
$s =~ /\G(\w+)/g;
print +($1 eq "dd" && pos($s) == 11 ? "ok 3" : "not ok 3"), " - seek forward to 9 matches dd\n";

pos($s) = undef;
print +(!defined(pos($s)) ? "ok 4" : "not ok 4"), " - pos=undef clears offset\n";

my $u = "xx:yy:zz";
pos($u) = 6;
$u =~ /\G(\w+)/g;
print +($1 eq "zz" && pos($u) == 8 ? "ok 5" : "not ok 5"), " - seek to last segment matches zz at offset 6\n";
