#!/usr/bin/env perl
# META: module=cli class=parity title=<> diamond ARGV multi-file streaming, $ARGV tracking, and cumulative $.
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
for my $i (1..3) {
    open my $w, ">", "$dir/p$i.txt" or die $!;
    print $w "f${i}_a\nf${i}_b\n";
    close $w;
}

open my $fh, "-|", $^X, "-e", '
    my @seen;
    while (<>) {
        chomp;
        my ($b) = ($ARGV =~ m{([^/]+)$});
        push @seen, "$b:$.:$_";
    }
    print join("|", @seen), "\n";
', "$dir/p1.txt", "$dir/p2.txt", "$dir/p3.txt" or die $!;
my $out = do { local $/; <$fh> }; close $fh;

print "1..4\n";
print(($? >> 8) == 0 ? "ok 1 - diamond streaming exited 0\n" : "not ok 1\n");
print($out eq "p1.txt:1:f1_a|p1.txt:2:f1_b|p2.txt:3:f2_a|p2.txt:4:f2_b|p3.txt:5:f3_a|p3.txt:6:f3_b\n"
    ? "ok 2 - exact \$ARGV and cumulative \$. across 3 files\n" : "not ok 2 - [$out]\n");

# Track distinct $ARGV transitions across 3 files
open my $fh2, "-|", $^X, "-e", '
    my %seen;
    my @order;
    while (<>) {
        my ($b) = ($ARGV =~ m{([^/]+)$});
        push @order, $b unless $seen{$b}++;
    }
    print join(",", @order), "|", $., "\n";
', "$dir/p1.txt", "$dir/p2.txt", "$dir/p3.txt" or die $!;
my $o2 = do { local $/; <$fh2> }; close $fh2;
print($o2 eq "p1.txt,p2.txt,p3.txt|6\n" ? "ok 3 - \$ARGV transitions across all 3 files with 6 total lines\n" : "not ok 3 - [$o2]\n");
print(($? >> 8) == 0 ? "ok 4 - exited 0\n" : "not ok 4\n");
