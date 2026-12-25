#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack nested groups (nC)3 and slash counted strings C/a* n/a* w/a*
use strict;
use warnings;

print "1..5\n";

my $grp = pack("(n C)3", 1000, 7, 2000, 8, 3000, 9);
my @g   = unpack("(n C)3", $grp);
print +(length($grp) == 9 && join(",", @g) eq "1000,7,2000,8,3000,9" ? "ok 1" : "not ok 1"), " - grouped (n C)3 pack/unpack exact\n";

my $cnt1 = pack("C/a* n/a*", "hello", "perlrs-runtime");
my ($s1, $s2) = unpack("C/a* n/a*", $cnt1);
print +($s1 eq "hello" && $s2 eq "perlrs-runtime" ? "ok 2" : "not ok 2"), " - C/a* and n/a* length-prefixed strings roundtrip\n";

my $big = "Z" x 300;
my $cntw = pack("w/a*", $big);
print +(length($cntw) == 302 && unpack("w/a*", $cntw) eq $big ? "ok 3" : "not ok 3"), " - BER w/a* counted string handles >127 byte payload\n";

my $list_pkt = pack("(C/a*)3", "alpha", "beta", "gamma");
my @items = unpack("(C/a*)3", $list_pkt);
print +(join("|", @items) eq "alpha|beta|gamma" ? "ok 4" : "not ok 4"), " - repeated counted group (C/a*)3 roundtrips\n";

my $empty_s = pack("n/a*", "");
print +(length($empty_s) == 2 && unpack("n/a*", $empty_s) eq "" ? "ok 5" : "not ok 5"), " - zero-length counted string packs 2-byte zero length\n";
