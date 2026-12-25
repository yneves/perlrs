#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: Sieve of Eratosthenes up to 1,000,000 (78,498 primes)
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

my $LIMIT = 1000000;
my @is_comp;
$#is_comp = $LIMIT;
for (my $i = 2; $i * $i <= $LIMIT; $i++) {
    if (!$is_comp[$i]) {
        for (my $j = $i * $i; $j <= $LIMIT; $j += $i) {
            $is_comp[$j] = 1;
        }
    }
}
my $count = 0;
my $sum = 0;
for (my $i = 2; $i <= $LIMIT; $i++) {
    if (!$is_comp[$i]) {
        $count++;
        $sum += $i;
    }
}
is_num($count, 78498, "exact 78,498 primes <= 1,000,000");
is_num($sum, 37550402023, "sum of all primes <= 1,000,000 exact (37550402023)");
ok(!$is_comp[999983] && $is_comp[999999], "largest prime <1M verified");

finish();
