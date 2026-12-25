#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=filetests -M -A -C relative to current time with utime
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/ts.txt";
open my $fh, ">", $f or die $!;
print $fh "timestamps";
close $fh;

my $now = time();
my $two_days_ago = $now - 2 * 86400;
my $one_day_ago  = $now - 1 * 86400;
utime($one_day_ago, $two_days_ago, $f) or die "utime: $!";

print "1..5\n";
my $m = -M $f;
my $a = -A $f;
my $c = -C $f;
print(defined($m) && $m > 1.9 && $m < 2.1 ? "ok 1 - -M is ~2.0 days\n" : "not ok 1 - m=$m\n");
print(defined($a) && $a > 0.9 && $a < 1.1 ? "ok 2 - -A is ~1.0 days\n" : "not ok 2 - a=$a\n");
print(defined($c) && $c > -0.1 && $c < 0.1 ? "ok 3 - -C is near 0 days\n" : "not ok 3 - c=$c\n");

my $future = $now + 86400;
utime($future, $future, $f) or die "utime future: $!";
print((-M $f < -0.9 && -M $f > -1.1) ? "ok 4 - future mtime yields negative -M\n" : "not ok 4\n");
print((-A $f < -0.9 && -A $f > -1.1) ? "ok 5 - future atime yields negative -A\n" : "not ok 5\n");
