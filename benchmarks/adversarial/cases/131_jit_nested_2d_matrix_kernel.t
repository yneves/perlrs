#!/usr/bin/env perl
# META: module=jit class=parity title=Nested 3-loop 28x28 matrix multiplication checking trace and Frobenius sum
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

my $N = 28;
my (@A, @B, @C);
for (my $i = 0; $i < $N; $i++) {
    for (my $j = 0; $j < $N; $j++) {
        $A[$i * $N + $j] = (($i + $j) % 7) - 3;
        $B[$i * $N + $j] = (($i * 2 - $j) % 5) - 2;
        $C[$i * $N + $j] = 0;
    }
}
for (my $i = 0; $i < $N; $i++) {
    my $row = $i * $N;
    for (my $k = 0; $k < $N; $k++) {
        my $aik = $A[$row + $k];
        my $brow = $k * $N;
        for (my $j = 0; $j < $N; $j++) {
            $C[$row + $j] += $aik * $B[$brow + $j];
        }
    }
}
my $trace = 0;
my $frob = 0;
for (my $i = 0; $i < $N; $i++) {
    $trace += $C[$i * $N + $i];
}
for (my $idx = 0; $idx < $N * $N; $idx++) {
    $frob += $C[$idx];
}
is_num($trace, -10, "28x28 matrix product trace exact");
is_num($frob, 0, "28x28 matrix product total sum exact");
is_num(scalar(@C), 784, "output matrix has 784 elements");

finish();
