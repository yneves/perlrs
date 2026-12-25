#!/usr/bin/env perl
# META: module=vm class=parity title=Re-entrant sort comparators nesting sorts and preserving $a/$b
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

sub sort_str {
    my ($s) = @_;
    return join("", sort { $a cmp $b } split(//, $s));
}

my @words = qw(dcba zyxw badc wxyz aabb bbaa);
my @sorted = sort {
    my ($wa, $wb) = ($a, $b);
    my $ka = sort_str($wa);
    my $kb = sort_str($wb);
    $ka cmp $kb || $wa cmp $wb
} @words;

is(join(",", @sorted), "aabb,bbaa,badc,dcba,wxyz,zyxw", "re-entrant sort inside sort comparator");

# 3-level nested sort via helper sub
sub sort_nums {
    my ($aref) = @_;
    return sort { $a <=> $b } @$aref;
}
my @groups = ([3, 1, 2], [9, 7], [2, 1, 3], [5]);
my @gsorted = sort {
    my ($ga, $gb) = ($a, $b);
    my @sa = sort_nums($ga);
    my @sb = sort_nums($gb);
    ($sa[0] <=> $sb[0]) || (scalar(@sa) <=> scalar(@sb))
} @groups;

is(join("|", map { join(",", @$_) } @gsorted), "3,1,2|2,1,3|5|9,7", "nested sort preserves outer \$a/\$b refs");

# Schwartzian transform
my @recs = ("b:10", "a:2", "c:10", "a:1", "b:3");
my @st = map { $_->[0] }
         sort { $a->[2] <=> $b->[2] || $a->[1] cmp $b->[1] }
         map { [ $_, split(/:/, $_) ] } @recs;
is(join(",", @st), "a:1,a:2,b:3,b:10,c:10", "Schwartzian transform multi-key sort");

finish();
