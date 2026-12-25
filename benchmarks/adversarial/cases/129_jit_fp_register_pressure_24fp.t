#!/usr/bin/env perl
# META: module=jit class=parity title=Hot floating-point while loop with 24 live FP registers (>22 ARM64 FP pool)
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

my ($f0,$f1,$f2,$f3,$f4,$f5,$f6,$f7) = (0.0) x 8;
my ($f8,$f9,$f10,$f11,$f12,$f13,$f14,$f15) = (0.0) x 8;
my ($f16,$f17,$f18,$f19,$f20,$f21,$f22,$f23) = (0.0) x 8;

my $i = 0.0;
while ($i < 20000.0) {
    $f0 += 0.25; $f1 += 0.5; $f2 += 0.25; $f3 += 0.5;
    $f4 += 0.25; $f5 += 0.5; $f6 += 0.25; $f7 += 0.5;
    $f8 += 0.25; $f9 += 0.5; $f10 += 0.25; $f11 += 0.5;
    $f12 += 0.25; $f13 += 0.5; $f14 += 0.25; $f15 += 0.5;
    $f16 += 0.25; $f17 += 0.5; $f18 += 0.25; $f19 += 0.5;
    $f20 += 0.25; $f21 += 0.5; $f22 += 0.25; $f23 += 0.5;
    $i += 1.0;
}
my $tot = $f0+$f1+$f2+$f3+$f4+$f5+$f6+$f7+$f8+$f9+$f10+$f11
        + $f12+$f13+$f14+$f15+$f16+$f17+$f18+$f19+$f20+$f21+$f22+$f23;
# Per iter: 12*0.25 + 12*0.5 = 3 + 6 = 9.0; 20000 * 9.0 = 180000.0
is_num($tot, 180000.0, "24 live FP registers checksum exact (180000.0)");
is_num($f0, 5000.0, "f0 exact");
is_num($f23, 10000.0, "f23 exact");

finish();
