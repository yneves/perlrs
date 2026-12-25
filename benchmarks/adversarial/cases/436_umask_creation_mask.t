#!/usr/bin/env perl
# META: module=platform class=parity title=umask query, set, restore verified against created file and dir modes
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);

print "1..5\n";
my $orig = umask();
print(defined($orig) && $orig >= 0 && $orig <= 0777 ? "ok 1 - umask() returns current mask\n" : "not ok 1\n");

my $prev = umask(0077);
print($prev == $orig ? "ok 2 - umask(0077) returns previous mask\n" : "not ok 2\n");
open my $f1, ">", "$dir/private.txt" or die $!;
close $f1;
my $m1 = (stat("$dir/private.txt"))[2] & 0777;
print(($m1 & 0077) == 0 ? "ok 3 - umask 0077 stripped group/other bits on new file\n" : "not ok 3 - mode=$m1\n");

umask(0022);
mkdir "$dir/pubdir", 0777 or die $!;
my $m2 = (stat("$dir/pubdir"))[2] & 0777;
print($m2 == 0755 ? "ok 4 - umask 0022 created 0755 directory\n" : "not ok 4 - mode=$m2\n");

my $restored = umask($orig);
print($restored == 0022 && umask() == $orig ? "ok 5 - original umask restored cleanly\n" : "not ok 5\n");
