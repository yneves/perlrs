#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 250,000 cyclic hash/array reference rings reclaimed by GC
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

my $checksum = 0;
for my $i (1 .. 250000) {
    my $a = { id => $i, next => undef };
    my $b = { id => $i + 1, next => $a };
    $a->{next} = $b;
    $checksum += ($a->{next}{id} - $a->{id});
}
is_num($checksum, 250000, "250,000 2-node cyclic hash rings constructed and checksummed");

my $tri_sum = 0;
for my $i (1 .. 100000) {
    my $x = [$i, undef];
    my $y = [$i * 2, undef];
    my $z = [$i * 3, $x];
    $x->[1] = $y;
    $y->[1] = $z;
    $tri_sum += ($x->[1][1][0] - $x->[0]);
}
# For each i: 3*i - i = 2*i. Sum_{1..100000} 2*i = 100000 * 100001 = 10000100000
is_num($tri_sum, 10000100000, "100,000 3-node cyclic array rings exact checksum");
ok($checksum == 250000 && $tri_sum > 0, "cyclic GC churn completed flatly");

finish();
