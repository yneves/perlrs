#!/usr/bin/env perl
# META: module=parser class=parity title=Labelled next/last/redo across nested loops and continue blocks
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

my @trace;
OUTER: for my $i (1..4) {
    INNER: for my $j (1..4) {
        next INNER if $j == 2;
        next OUTER if $i == 2 && $j == 3;
        last OUTER if $i == 4 && $j == 1;
        push @trace, "$i$j";
    }
}
is(join(",", @trace), "11,13,14,21,31,33,34", "labelled next INNER, next OUTER, last OUTER");

my $i = 0;
my @c_log;
while ($i < 5) {
    next if $i == 2;
    push @c_log, $i;
} continue {
    $i++;
}
is(join(",", @c_log), "0,1,3,4", "continue block executes on next");

my $r_count = 0;
my $c_count = 0;
my $x = 0;
while ($x < 3) {
    $x++;
    if ($x == 2 && $r_count == 0) {
        $r_count++;
        redo;
    }
} continue {
    $c_count++;
}
is("$x:$r_count:$c_count", "3:1:2", "redo skips continue block and re-runs body");

my $bare = 0;
{
    $bare += 10;
    redo if $bare < 30;
} continue {
    $bare += 1;
}
is_num($bare, 31, "bare block with redo and continue");

finish();
