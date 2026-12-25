#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: Trial-division prime counter up to 300,000 (25,997 primes)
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

my $count = 1; # 2 is prime
my $last_p = 2;
for (my $n = 3; $n <= 300000; $n += 2) {
    my $is_p = 1;
    my $d = 3;
    while ($d * $d <= $n) {
        if (($n % $d) == 0) {
            $is_p = 0;
            last;
        }
        $d += 2;
    }
    if ($is_p) {
        $count++;
        $last_p = $n;
    }
}
is_num($count, 25997, "exact 25,997 primes <= 300,000 via trial division");
is_num($last_p, 299993, "largest prime <= 300,000 is 299993");
ok($count > 25000, "prime count verified");

finish();
