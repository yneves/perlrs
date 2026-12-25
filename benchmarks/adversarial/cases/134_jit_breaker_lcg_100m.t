#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: 60,000,000-step 48-bit-safe LCG bitwise PRNG loop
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

sub run_lcg_60m {
    my $state = 123456789;
    my $hits = 0;
    my $acc = 0;
    for (my $i = 0; $i < 60000000; $i++) {
        $state = ($state * 1103515245 + 12345) & 0x7fffffff;
        if (($state & 3) == 0) {
            $hits++;
        }
        $acc = ($acc + ($state & 0xff)) & 0x3fffffff;
    }
    return ($state, $hits, $acc);
}
my ($state, $hits, $acc) = run_lcg_60m();
ok($state >= 0 && $state <= 0x7fffffff, "60M-step LCG stayed in 31-bit mask");
is_num($hits, 15000000, "quadrant hits exact 15,000,000 of 60M");
is_num($acc, 133807232, "folded accumulator exact (133807232)");

finish();
