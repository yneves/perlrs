#!/usr/bin/env perl
# META: module=stdlib class=parity title=File::Copy copy (path and binary) and move across directories
use strict;
use warnings;

use File::Copy qw(copy move);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $src = "$dir/src.bin";
my $dst = "$dir/dst.bin";
my $mv  = "$dir/moved.bin";

my $data = pack("C*", 0..255) x 4;
open my $fh, ">:raw", $src or die $!;
print $fh $data;
close $fh;

print "1..5\n";
print(copy($src, $dst) ? "ok 1 - copy succeeds\n" : "not ok 1\n");
print((-f $src && -f $dst && -s $dst == 1024) ? "ok 2 - both src and dst exist with 1024 bytes\n" : "not ok 2\n");

open my $dfh, "<:raw", $dst or die $!;
my $read_dst = do { local $/; <$dfh> };
close $dfh;
print($read_dst eq $data ? "ok 3 - copied binary data is bit-exact\n" : "not ok 3\n");

print(move($dst, $mv) ? "ok 4 - move succeeds\n" : "not ok 4\n");
print((!-e $dst && -f $mv && -s $mv == 1024) ? "ok 5 - move relocated file cleanly\n" : "not ok 5\n");
