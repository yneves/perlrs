#!/usr/bin/env perl
# META: module=security class=parity title=adversarial sprintf format specifiers and pack/unpack edge templates safely handled
use strict;
use warnings;

no warnings;
print "1..5\n";
my $s1 = sprintf("%s-%d", "only_one");
print($s1 eq "only_one-0" ? "ok 1 - missing sprintf arg defaults safely to 0\n" : "not ok 1 - [$s1]\n");

my $s2 = sprintf("%2\$s:%1\$d", 42, "hi");
print($s2 eq "hi:42" ? "ok 2 - positional sprintf reordering works\n" : "not ok 2 - [$s2]\n");

my $s3 = sprintf("%%literal%% %d", 9);
print($s3 eq "%literal% 9" ? "ok 3 - escaped percent literal safe\n" : "not ok 3\n");

my $p1 = pack("a4", "ABCDEFGHIJ");
print($p1 eq "ABCD" ? "ok 4 - pack fixed width truncates without overflow\n" : "not ok 4\n");

my @u1 = unpack("N4", pack("N", 0x12345678));
print(@u1 == 1 && $u1[0] == 0x12345678 ? "ok 5 - unpack short buffer stops cleanly at EOF\n" : "not ok 5\n");
