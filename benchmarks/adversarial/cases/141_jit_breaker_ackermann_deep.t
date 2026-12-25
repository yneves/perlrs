#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT/VM Crusher: Pure recursive Ackermann A(3,7) & A(3,8) + McCarthy 91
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

sub ack {
    my ($m, $n) = @_;
    return $n + 1 if $m == 0;
    return ack($m - 1, 1) if $n == 0;
    return ack($m - 1, ack($m, $n - 1));
}

sub mc91 {
    my ($n) = @_;
    return $n - 10 if $n > 100;
    return mc91(mc91($n + 11));
}

is_num(ack(3, 7), 1021, "Ackermann(3, 7) == 1021");
is_num(ack(3, 8), 2045, "Ackermann(3, 8) == 2045");

my $bad = 0;
for my $k (0 .. 100) {
    $bad++ if mc91($k) != 91;
}
is_num($bad, 0, "McCarthy 91 equals 91 for all inputs 0..100");

finish();
