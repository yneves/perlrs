#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=syswrite and sysread with explicit length, positive and negative offsets
use strict;
use warnings;

use Fcntl qw(O_RDWR O_CREAT O_TRUNC SEEK_SET);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/off.bin";

sysopen(my $fh, $f, O_RDWR | O_CREAT | O_TRUNC, 0644) or die $!;
print "1..6\n";
my $src = "0123456789ABCDEF";
my $w1 = syswrite($fh, $src, 4, 2);   # "2345"
my $w2 = syswrite($fh, $src, 3, -4);  # "CDE"
print(($w1 == 4 && $w2 == 3) ? "ok 1 - syswrite positive and negative offset counts\n" : "not ok 1\n");

sysseek($fh, 0, SEEK_SET);
my $buf = "XX";
my $r1 = sysread($fh, $buf, 4, 2);    # append at offset 2 => "XX2345"
print(($r1 == 4 && $buf eq "XX2345") ? "ok 2 - sysread at buffer offset 2 appends\n" : "not ok 2 - got $buf\n");

my $r2 = sysread($fh, $buf, 3, 1);    # overwrite from offset 1 => "XCDE"
print(($r2 == 3 && $buf eq "XCDE") ? "ok 3 - sysread mid-buffer truncates tail\n" : "not ok 3 - got $buf\n");

sysseek($fh, 0, SEEK_SET);
my $pad = "A";
my $r3 = sysread($fh, $pad, 2, 4);    # offset past end NUL-pads => "A\0\0\023"
print(($r3 == 2 && $pad eq "A\x00\x00\x0023") ? "ok 4 - sysread past buf end NUL-pads gap\n" : "not ok 4\n");

sysseek($fh, 0, SEEK_SET);
my $all = "";
sysread($fh, $all, 100);
print($all eq "2345CDE" ? "ok 5 - full file content exact\n" : "not ok 5 - got $all\n");

my $eof = sysread($fh, $all, 10);
print(($eof == 0 && $all eq "") ? "ok 6 - sysread at EOF returns 0 and empties buf\n" : "not ok 6\n");
close $fh;
