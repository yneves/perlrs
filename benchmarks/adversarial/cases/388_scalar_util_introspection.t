#!/usr/bin/env perl
# META: module=stdlib class=parity title=Scalar::Util blessed, reftype, refaddr, looks_like_number, dualvar
use strict;
use warnings;

use Scalar::Util qw(blessed reftype refaddr looks_like_number dualvar);

print "1..6\n";
my $arr = [1, 2];
my $obj = bless { a => 1 }, "MyBox";
print((!defined(blessed($arr)) && blessed($obj) eq "MyBox") ? "ok 1 - blessed distinguishes objects\n" : "not ok 1\n");
print((reftype($arr) eq "ARRAY" && reftype($obj) eq "HASH" && !defined(reftype(42))) ? "ok 2 - reftype returns underlying type\n" : "not ok 2\n");
print((refaddr($obj) > 0 && refaddr($obj) == refaddr($obj) && refaddr($obj) != refaddr($arr)) ? "ok 3 - refaddr identity\n" : "not ok 3\n");
print((looks_like_number("3.14e-2") && looks_like_number(" -42 ") && !looks_like_number("12px") && !looks_like_number("abc"))
    ? "ok 4 - looks_like_number numeric vs non-numeric\n" : "not ok 4\n");

my $dv = dualvar(404, "Not Found");
print(($dv == 404 && "$dv" eq "Not Found") ? "ok 5 - dualvar holds independent num and str\n" : "not ok 5\n");
my $re = qr/abc/;
print(reftype($re) eq "REGEXP" ? "ok 6 - reftype(qr//) is REGEXP\n" : "not ok 6 - got " . (reftype($re)//"undef") . "\n");
