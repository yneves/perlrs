#!/usr/bin/env perl
# META: module=jit class=parity title=Hot loop transitioning mid-stream from pure int to float seamlessly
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

my $acc = 0;
for (my $i = 1; $i <= 20000; $i++) {
    if ($i == 10000) {
        $acc += 0.5;
    } else {
        $acc += 1;
    }
}
is_num($acc, 19999.5, "int-to-float transition at iter 10,000 exact");

my $prod = 1;
for (my $i = 1; $i <= 40; $i++) {
    if ($i <= 20) {
        $prod *= 2;
    } else {
        $prod *= 0.5;
    }
}
ok(abs($prod - 1.0) < 1e-12, "multiply by 2 then 0.5 returns to 1.0");

my $flip = 0;
for (my $i = 0; $i < 10000; $i++) {
    $flip += ($i % 4 == 0) ? 0.25 : 1;
}
# 2500 * 0.25 + 7500 * 1 = 625 + 7500 = 8125
is_num($flip, 8125, "periodic int/float mixed accumulation exact");

finish();
