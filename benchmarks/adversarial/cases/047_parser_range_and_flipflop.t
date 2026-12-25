#!/usr/bin/env perl
# META: module=parser class=parity title=List range (numeric and magical string) plus scalar .. vs ... flip-flops
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

is(join(",", 1..5), "1,2,3,4,5", "numeric list range");
is(join(",", 'x'..'ac'), "x,y,z,aa,ab,ac", "magical string range wrapping z->aa");

# Two-dot flip-flop: tests end condition on SAME iteration as start
my @ff2;
for my $i (1..6) {
    my $seq = ($i == 2 .. $i == 2);
    push @ff2, $seq ? "$i:$seq" : "-";
}
is(join(",", @ff2), "-,2:1E0,-,-,-,-", "two-dot .. flips off on same line with 1E0");

# Three-dot flip-flop: does NOT test end condition on start iteration
my @ff3;
for my $i (1..6) {
    my $seq = ($i == 2 ... ($i == 2 || $i == 4));
    push @ff3, $seq ? "$i:$seq" : "-";
}
is(join(",", @ff3), "-,2:1,3:2,4:3E0,-,-", "three-dot ... delays end check to next iteration");

# Multi-line range flip-flop
my @span;
for my $i (1..8) {
    push @span, $i if ($i == 3 .. $i == 5);
}
is(join(",", @span), "3,4,5", "flip-flop extracts contiguous slice 3..5");

finish();
