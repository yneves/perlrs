#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=4-arg select() bitmask readiness on pipe: empty timeout, readable, EOF
use strict;
use warnings;

pipe(my $r, my $w) or die "pipe: $!";
print "1..5\n";

my $rin = "";
vec($rin, fileno($r), 1) = 1;
my $n0 = select(my $rout = $rin, undef, undef, 0.02);
print(($n0 == 0 && vec($rout, fileno($r), 1) == 0)
    ? "ok 1 - empty pipe select times out with 0\n" : "not ok 1 - n0=$n0\n");

syswrite($w, "ready!\n");
my $n1 = select($rout = $rin, undef, undef, 1.0);
print(($n1 == 1 && vec($rout, fileno($r), 1) == 1)
    ? "ok 2 - pipe readable immediately after syswrite\n" : "not ok 2 - n1=$n1\n");

my $buf = "";
my $got = sysread($r, $buf, 64);
print(($got == 7 && $buf eq "ready!\n") ? "ok 3 - read exact payload\n" : "not ok 3\n");

close($w);
my $n2 = select($rout = $rin, undef, undef, 1.0);
print(($n2 == 1 && vec($rout, fileno($r), 1) == 1)
    ? "ok 4 - closed writer makes reader ready for EOF\n" : "not ok 4\n");

my $eof_n = sysread($r, $buf, 64);
print(($eof_n == 0) ? "ok 5 - sysread returns 0 on EOF\n" : "not ok 5\n");
close($r);
