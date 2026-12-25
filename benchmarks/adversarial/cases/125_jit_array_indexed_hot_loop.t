#!/usr/bin/env perl
# META: module=jit class=parity title=Hot dense numeric array loops: recurrence, dot product, prefix sum, reverse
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

my $N = 20000;
my @a;
$a[0] = 1;
$a[1] = 1;
for (my $i = 2; $i < $N; $i++) {
    $a[$i] = ($a[$i - 1] + $a[$i - 2]) % 1000000007;
}
is_num(scalar(@a), $N, "dense array recurrence filled $N elements");
is_num($a[10], 89, "Fibonacci recurrence index 10 == 89");

my @b;
for (my $i = 0; $i < 10000; $i++) {
    $b[$i] = ($i % 10) + 1;
}
my $dot = 0;
for (my $i = 0; $i < 10000; $i++) {
    $dot += $b[$i] * $b[9999 - $i];
}
# Per block of 10: sum_{k=1..10} k*(11-k) = 1*10+2*9+3*8+4*7+5*6+6*5+7*4+8*3+9*2+10*1 = 220
# 1000 blocks => 220000
is_num($dot, 220000, "10,000-element dot product exact (220000)");

# In-place reversal
for (my $i = 0; $i < 5000; $i++) {
    my $tmp = $b[$i];
    $b[$i] = $b[9999 - $i];
    $b[9999 - $i] = $tmp;
}
is("$b[0]:$b[9999]", "10:1", "in-place array reversal exact");

finish();
