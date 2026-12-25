#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -l automatic chomp + ORS and custom octal -lNNN
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/lines.txt";
open my $w, ">", $f or die $!;
print $w "one\ntwo\nthree\n";
close $w;

print "1..4\n";
open my $fh1, "-|", $^X, "-le", 'print "a"; print "b"' or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print($o1 eq "a\nb\n" ? "ok 1 - -l sets \$\\ to newline\n" : "not ok 1 - [$o1]\n");

open my $fh2, "-|", $^X, "-lne", 'print "[$_]"', $f or die $!;
my $o2 = do { local $/; <$fh2> };
close $fh2;
print($o2 eq "[one]\n[two]\n[three]\n" ? "ok 2 - -ln auto-chomps \$_ and appends newline\n" : "not ok 2 - [$o2]\n");

open my $fh3, "-|", $^X, "-lpe", '$_ = length($_) . ":" . $_', $f or die $!;
my $o3 = do { local $/; <$fh3> };
close $fh3;
print($o3 eq "3:one\n3:two\n5:three\n" ? "ok 3 - -lp chomps before user body\n" : "not ok 3 - [$o3]\n");

open my $fh4, "-|", $^X, "-lne", 'print "$ARGV:$_"' , $f or die $!;
my $o4 = do { local $/; <$fh4> };
close $fh4;
print($o4 =~ /lines\.txt:one\n.*lines\.txt:three\n$/s ? "ok 4 - -ln preserves \$ARGV with chomped \$_\n" : "not ok 4 - [$o4]\n");
