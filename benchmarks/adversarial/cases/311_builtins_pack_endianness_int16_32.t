#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack endianness for 16-bit and 32-bit integers (n,N,v,V,s<,s>,l<,l>)
use strict;
use warnings;

print "1..5\n";

my $be16 = pack("n", 0x1234);
my $le16 = pack("v", 0x1234);
print +(unpack("H*", $be16) eq "1234" && unpack("H*", $le16) eq "3412" ? "ok 1" : "not ok 1"), " - n (BE16) and v (LE16) byte order exact\n";

my $be32 = pack("N", 0xDEADBEEF);
my $le32 = pack("V", 0xDEADBEEF);
print +(unpack("H*", $be32) eq "deadbeef" && unpack("H*", $le32) eq "efbeadde" ? "ok 2" : "not ok 2"), " - N (BE32) and V (LE32) byte order exact\n";

my ($u1, $u2) = unpack("N V", $be32 . $le32);
print +($u1 == 0xDEADBEEF && $u2 == 0xDEADBEEF ? "ok 3" : "not ok 3"), " - roundtrip unsigned 32-bit BE/LE exact\n";

my $signed = pack("s< s> l< l>", -12345, -12345, -1000000, -1000000);
my @svals  = unpack("s< s> l< l>", $signed);
print +(join(",", @svals) eq "-12345,-12345,-1000000,-1000000" ? "ok 4" : "not ok 4"), " - signed 16-bit and 32-bit endian modifiers roundtrip\n";

my @u16 = unpack("S< S>", pack("S< S>", 65535, 32768));
print +(join(",", @u16) eq "65535,32768" ? "ok 5" : "not ok 5"), " - unsigned S< and S> boundaries exact\n";
