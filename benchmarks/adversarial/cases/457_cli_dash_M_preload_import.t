#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -M module preloading with default and explicit import lists
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
open my $w, ">", "$dir/QuickMath.pm" or die $!;
print $w <<'PM';
package QuickMath;
use Exporter 'import';
our @EXPORT = qw(dbl);
our @EXPORT_OK = qw(trp);
sub dbl { $_[0] * 2 }
sub trp { $_[0] * 3 }
1;
PM
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-MList::Util=sum,max", "-e", 'print sum(1..5), ":", max(3,9,2), "\n"' or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "15:9\n" ? "ok 1 - -MList::Util=sum,max imported multiple symbols\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-I$dir", "-MQuickMath", "-e", 'print dbl(21), "\n"' or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "42\n" ? "ok 2 - -MQuickMath imported default \@EXPORT\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-I$dir", "-MQuickMath=trp", "-e", 'print trp(14), "\n"' or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "42\n" ? "ok 3 - -MQuickMath=trp imported \@EXPORT_OK symbol\n" : "not ok 3 - [$o3]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
