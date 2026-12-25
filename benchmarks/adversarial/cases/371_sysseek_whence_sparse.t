#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=sysseek SEEK_SET/SEEK_CUR/SEEK_END, 0-but-true, and sparse NUL holes
use strict;
use warnings;

use Fcntl qw(O_RDWR O_CREAT O_TRUNC SEEK_SET SEEK_CUR SEEK_END);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/sparse.bin";

sysopen(my $fh, $f, O_RDWR | O_CREAT | O_TRUNC, 0644) or die $!;
print "1..6\n";
syswrite($fh, "ABCD");
my $p0 = sysseek($fh, 0, SEEK_SET);
print(($p0 && $p0 == 0) ? "ok 1 - sysseek to 0 is true and numerically 0\n" : "not ok 1 - p0=$p0\n");

my $p2 = sysseek($fh, 2, SEEK_CUR);
print($p2 == 2 ? "ok 2 - SEEK_CUR advances to 2\n" : "not ok 2\n");

my $pe = sysseek($fh, 0, SEEK_END);
print($pe == 4 ? "ok 3 - SEEK_END returns file length 4\n" : "not ok 3\n");

my $sp = sysseek($fh, 4, SEEK_END);
syswrite($fh, "ZZ");
print($sp == 8 ? "ok 4 - sparse seek past EOF to offset 8\n" : "not ok 4\n");

sysseek($fh, 0, SEEK_SET);
my $data = "";
my $n = sysread($fh, $data, 20);
print(($n == 10 && $data eq "ABCD\x00\x00\x00\x00ZZ") ? "ok 5 - sparse hole reads back as NUL bytes\n" : "not ok 5\n");

my $neg = sysseek($fh, -100, SEEK_SET);
print(!defined($neg) ? "ok 6 - negative SEEK_SET fails returning undef\n" : "not ok 6\n");
close $fh;
