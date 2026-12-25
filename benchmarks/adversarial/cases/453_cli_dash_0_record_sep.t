#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -0 NUL, -0777 slurp, -00 paragraph, and -072 colon record separators
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);

my $fnul = "$dir/nul.bin";
open my $w, ">:raw", $fnul or die $!; print $w "rec1\x00rec2\x00rec3\x00"; close $w;

my $fpara = "$dir/para.txt";
open $w, ">", $fpara or die $!; print $w "p1a\np1b\n\n\np2a\np2b\n"; close $w;

my $fcol = "$dir/col.txt";
open $w, ">", $fcol or die $!; print $w "a:b:c:"; close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-0", "-ne", 'chomp; print "[$_]"', $fnul or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print($o1 eq "[rec1][rec2][rec3]" ? "ok 1 - -0 splits on NUL byte\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-0777", "-ne", 'print length($_), ":", (tr/\n/\n/), "\n"', $fpara or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
print($o2 eq "18:6\n" ? "ok 2 - -0777 slurps entire file as one record\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-00", "-ne", 's/\s+/ /g; print "<$_>"', $fpara or die $!;
my $o3 = do { local $/; <$fh3> };
close $fh3;
print($o3 eq "<p1a p1b ><p2a p2b >" ? "ok 3 - -00 paragraph mode yields 2 paragraphs\n" : "not ok 3 - [$o3]\n");

# 072 octal == 58 == ':'
open my $fh4, "-|", $^X, "-072", "-ne", 'chomp; print "($.)=$_;"', $fcol or die $!;
my $o4 = do { local $/; <$fh4> };
close $fh4;
print($o4 eq "(1)=a;(2)=b;(3)=c;" ? "ok 4 - -072 splits records on colon\n" : "not ok 4 - [$o4]\n");
