#!/usr/bin/env perl
# META: module=jit class=parity title=Hot loops with conditional next, early last, and bounded redo retries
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

my $sum = 0;
for (my $i = 1; $i <= 50000; $i++) {
    next if ($i % 3) == 0;
    last if $i > 30000;
    $sum += $i;
}
# sum(1..30000) - 3*sum(1..10000) = 450015000 - 3*50005000 = 300000000
is_num($sum, 300000000, "hot for loop with next and last exact (300000000)");

my $retries = 0;
my $completed = 0;
for (my $i = 0; $i < 10000; $i++) {
    if (($i & 7) == 0 && $retries < ($i >> 3) + 1) {
        $retries++;
        redo;
    }
    $completed++;
}
is_num($completed, 10000, "all 10,000 iterations completed with redo");
is_num($retries, 1250, "exact 1,250 redo retries executed");

finish();
