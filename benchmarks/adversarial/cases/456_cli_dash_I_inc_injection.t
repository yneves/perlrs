#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -I @INC directory injection ordering and custom module loading
use strict;
use warnings;

use File::Temp qw(tempdir);
my $d1 = tempdir(CLEANUP => 1);
my $d2 = tempdir(CLEANUP => 1);

open my $w1, ">", "$d1/CustomMod.pm" or die $!;
print $w1 "package CustomMod; sub who { 'FROM_D1' } 1;\n";
close $w1;

open my $w2, ">", "$d2/CustomMod.pm" or die $!;
print $w2 "package CustomMod; sub who { 'FROM_D2' } 1;\n";
close $w2;

open my $w3, ">", "$d2/OnlyD2.pm" or die $!;
print $w3 "package OnlyD2; sub val { 909 } 1;\n";
close $w3;

print "1..4\n";
open my $fh1, "-|", $^X, "-I$d1", "-I$d2", "-e", 'use CustomMod; use OnlyD2; print CustomMod::who(), ":", OnlyD2::val(), "\n"' or die $!;
my $o1 = do { local $/; <$fh1> }; close $fh1;
print($o1 eq "FROM_D1:909\n" ? "ok 1 - first -I takes precedence and second -I resolves fallback\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-I", $d2, "-I", $d1, "-e", 'use CustomMod; print CustomMod::who(), "\n"' or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "FROM_D2\n" ? "ok 2 - separate-arg -I DIR reverses precedence\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-I$d1", "-e", 'print(($INC[0] eq $ARGV[0]) ? "FIRST\n" : "NO\n")', $d1 or die $!;
my $o3 = do { local $/; <$fh3> }; close $fh3;
print($o3 eq "FIRST\n" ? "ok 3 - -I prepends directory at \$INC[0]\n" : "not ok 3\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
