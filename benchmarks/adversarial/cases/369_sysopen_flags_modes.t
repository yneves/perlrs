#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=sysopen O_CREAT|O_EXCL exclusivity, O_APPEND, O_TRUNC, and O_RDONLY
use strict;
use warnings;

use Fcntl qw(O_RDONLY O_WRONLY O_RDWR O_CREAT O_EXCL O_TRUNC O_APPEND);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/sysopen.dat";

print "1..6\n";
sysopen(my $fh1, $f, O_RDWR | O_CREAT | O_EXCL, 0644) or die "sysopen 1: $!";
syswrite($fh1, "HEAD");
close $fh1;
print(-f $f ? "ok 1 - O_CREAT|O_EXCL creates new file\n" : "not ok 1\n");

my $dup = sysopen(my $fh2, $f, O_RDWR | O_CREAT | O_EXCL, 0644);
print((!$dup && $!{EEXIST}) ? "ok 2 - second O_CREAT|O_EXCL fails with EEXIST\n" : "not ok 2\n");

sysopen(my $fh3, $f, O_WRONLY | O_APPEND) or die "append: $!";
syswrite($fh3, "_TAIL");
close $fh3;

sysopen(my $fh4, $f, O_RDONLY) or die "rdonly: $!";
my $buf = "";
sysread($fh4, $buf, 64);
print($buf eq "HEAD_TAIL" ? "ok 3 - O_APPEND appended to existing data\n" : "not ok 3 - got $buf\n");

my $wr_fail = syswrite($fh4, "bad");
print(!defined($wr_fail) ? "ok 4 - syswrite on O_RDONLY handle fails\n" : "not ok 4\n");
close $fh4;

sysopen(my $fh5, $f, O_WRONLY | O_TRUNC) or die "trunc: $!";
close $fh5;
print(-z $f ? "ok 5 - O_TRUNC zeroes file\n" : "not ok 5\n");
print((((stat($f))[2] & 0777) & 0600) == 0600 ? "ok 6 - mode bits honored\n" : "not ok 6\n");
