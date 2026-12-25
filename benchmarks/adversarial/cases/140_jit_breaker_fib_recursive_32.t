#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT/VM Crusher: Pure recursive Fibonacci fib(31) + iterative cross-check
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

sub fib {
    my ($n) = @_;
    return $n if $n < 2;
    return fib($n - 1) + fib($n - 2);
}

sub fib_iter {
    my ($n) = @_;
    my ($a, $b) = (0, 1);
    for (my $i = 0; $i < $n; $i++) {
        my $t = $a + $b;
        $a = $b;
        $b = $t;
    }
    return $a;
}

my $r30 = fib(30);
my $r31 = fib(31);
is_num($r30, 832040, "recursive fib(30) == 832040");
is_num($r31, 1346269, "recursive fib(31) == 1346269");
is_num($r31, fib_iter(31), "recursive fib(31) matches iterative fib_iter(31)");

finish();
