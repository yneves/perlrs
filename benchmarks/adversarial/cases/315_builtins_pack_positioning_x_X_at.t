#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack positioning templates x (skip/null), X (backup), and @ (absolute)
use strict;
use warnings;

print "1..4\n";

my $buf = pack('C x2 C X C @6 C', 0x11, 0x22, 0x33, 0x44);
print +(unpack("H*", $buf) eq "11000033000044" ? "ok 1" : "not ok 1"), " - pack x2, X overwrite, and \@6 absolute pad exact\n";

my ($c0, $c3, $c6) = unpack('C x2 C x2 C', $buf);
print +($c0 == 0x11 && $c3 == 0x33 && $c6 == 0x44 ? "ok 2" : "not ok 2"), " - unpack x2 skips exact byte offsets\n";

my ($first, $again, $end) = unpack('C X C @6 C', $buf);
print +($first == 0x11 && $again == 0x11 && $end == 0x44 ? "ok 3" : "not ok 3"), " - unpack X re-reads byte and \@6 jumps to offset 6\n";

my ($a1, $a2) = unpack('@3 C @0 C', $buf);
print +($a1 == 0x33 && $a2 == 0x11 ? "ok 4" : "not ok 4"), " - unpack \@0 rewinds cursor to start\n";
