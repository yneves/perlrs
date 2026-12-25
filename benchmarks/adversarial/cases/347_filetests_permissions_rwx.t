#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=filetests -r -w -x -o and chmod permission mode transitions
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/perm.dat";
open my $fh, ">", $f or die $!;
print $fh "data";
close $fh;

print "1..6\n";
chmod 0644, $f or die $!;
print((-r $f && -w $f && !-x $f) ? "ok 1 - 0644 is rw not x\n" : "not ok 1\n");
chmod 0755, $f or die $!;
print((-r $f && -w $f && -x $f) ? "ok 2 - 0755 is rwx\n" : "not ok 2\n");
chmod 0444, $f or die $!;
print((-r $f && !-x $f) ? "ok 3 - 0444 is readable not executable\n" : "not ok 3\n");
print((-o $f && -O $f) ? "ok 4 - owned by effective and real uid\n" : "not ok 4\n");
chmod 0400, $f or die $!;
print((-r $f && !-x $f && (((stat($f))[2] & 0777) == 0400)) ? "ok 5 - 0400 owner-read-only verified\n" : "not ok 5\n");
chmod 0600, $f or die $!;
my $mode = (stat($f))[2] & 0777;
print($mode == 0600 ? "ok 6 - chmod 0600 reflected in stat mode\n" : "not ok 6 - got $mode\n");
