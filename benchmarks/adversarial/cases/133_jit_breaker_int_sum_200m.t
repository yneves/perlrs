#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: 200,000,000 integer loop iterations (20 x 10M)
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

sub run_sum_200m {
    my $grand = 0;
    for (my $round = 0; $round < 20; $round++) {
        my $s = 0;
        for (my $i = 1; $i <= 10000000; $i++) {
            $s += $i;
        }
        $grand += ($s % 1000000007);
    }
    return $grand;
}
my $grand = run_sum_200m();
my $one = (10000000 * 10000001 / 2) % 1000000007;
is_num($grand, 20 * $one, "200,000,000 integer loop iterations exact checksum");
is_num($grand, 93000000, "exact modulo checksum 93000000");
ok($grand > 0, "grand checksum positive");

finish();
