#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=ioctl safety on regular file and pipe returning clean error with $!
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/io.txt";
open my $fh, ">", $f or die $!;
print $fh "hello";
close $fh;

print "1..4\n";
open my $rfh, "<", $f or die $!;
my $buf = pack("I", 0);
# Bogus ioctl request on regular file must fail cleanly (ENOTTY/EINVAL) without crash
my $res = ioctl($rfh, 0x5401, $buf);
print(!defined($res) ? "ok 1 - invalid ioctl on regular file returns undef\n" : "not ok 1\n");
print($! != 0 ? "ok 2 - errno set on failed ioctl\n" : "not ok 2\n");
close $rfh;

pipe(my $pr, my $pw) or die $!;
my $buf2 = "\0" x 16;
my $res2 = ioctl($pr, 0xdeadbeef, $buf2);
print((!defined($res2) && $! != 0) ? "ok 3 - bogus ioctl on pipe fails cleanly with \$!\n" : "not ok 3\n");
close $pr;
close $pw;
print "ok 4 - interpreter survived invalid ioctl calls intact\n";
