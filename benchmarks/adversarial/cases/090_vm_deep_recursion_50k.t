#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 50,000-deep recursion with 4 lexicals per frame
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

no warnings 'recursion';

sub deep50k {
    my ($n) = @_;
    return 0 if $n <= 0;
    my $a = $n & 7;
    my $b = ($n >> 1) & 7;
    my $c = ($n >> 2) & 7;
    my $d = $a ^ $b ^ $c;
    return $d + deep50k($n - 1);
}

my $N = 50000;
my $got = deep50k($N);
my $exp = 0;
for my $i (1 .. $N) {
    my $a = $i & 7;
    my $b = ($i >> 1) & 7;
    my $c = ($i >> 2) & 7;
    $exp += ($a ^ $b ^ $c);
}
is_num($got, $exp, "50,000-deep 4-lexical recursion checksum exact ($exp)");
ok($exp > 100000, "checksum non-trivial");

sub deep_tail_check {
    my ($n, $acc) = @_;
    return $acc if $n <= 0;
    return deep_tail_check($n - 1, $acc + ($n & 3));
}
my $got2 = deep_tail_check(40000, 0);
is_num($got2, 60000, "40,000-deep accumulator recursion exact");

finish();
