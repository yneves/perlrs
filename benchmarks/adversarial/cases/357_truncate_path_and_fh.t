#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=truncate on path and filehandle: shrink, zero, and NUL-padded extend
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/trunc.bin";
open my $fh, ">:raw", $f or die $!;
print $fh "0123456789ABCDEF";
close $fh;

print "1..6\n";
print(truncate($f, 6) ? "ok 1 - truncate path to 6 succeeds\n" : "not ok 1\n");
print((-s $f == 6) ? "ok 2 - file size shrunk to 6\n" : "not ok 2\n");

open my $rw, "+<:raw", $f or die $!;
print(truncate($rw, 10) ? "ok 3 - truncate fh extend to 10 succeeds\n" : "not ok 3\n");
seek($rw, 0, 0);
my $buf = "";
read($rw, $buf, 100);
print(length($buf) == 10 && $buf eq "012345\x00\x00\x00\x00" ? "ok 4 - extended region is NUL zero-filled\n" : "not ok 4\n");

print(truncate($rw, 0) ? "ok 5 - truncate fh to 0 succeeds\n" : "not ok 5\n");
close $rw;
print((-z $f && -s $f == 0) ? "ok 6 - file is now zero bytes\n" : "not ok 6\n");
