#!/usr/bin/env perl
# META: module=vm class=parity title=Recursive factorial, mutual recursion to depth 400, and Ackermann(3,5)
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

sub fact {
    my ($n) = @_;
    return $n <= 1 ? 1 : $n * fact($n - 1);
}
is_num(fact(12), 479001600, "factorial(12) exact");

sub is_even { my ($n) = @_; $n == 0 ? 1 : is_odd($n - 1) }
sub is_odd  { my ($n) = @_; $n == 0 ? 0 : is_even($n - 1) }
my $mut_ok = (is_even(400) && !is_even(401) && is_odd(401)) ? 1 : 0;
ok($mut_ok, "mutual recursion to depth 400");

sub ack {
    my ($m, $n) = @_;
    return $n + 1 if $m == 0;
    return ack($m - 1, 1) if $n == 0;
    return ack($m - 1, ack($m, $n - 1));
}
is_num(ack(3, 5), 253, "Ackermann(3, 5) == 253");

sub tree_sum {
    my ($d, $v) = @_;
    return $v if $d == 0;
    return $v + tree_sum($d - 1, $v * 2) + tree_sum($d - 1, $v * 2 + 1);
}
is_num(tree_sum(8, 1), 130816, "binary tree recursion depth 8 exact sum");

finish();
