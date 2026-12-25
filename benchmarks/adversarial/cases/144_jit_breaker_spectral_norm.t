#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: Benchmarks-Game Spectral Norm (N=250, 10 power iters)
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

my $N = 250;

sub mul_Av {
    my ($v, $out) = @_;
    for (my $i = 0; $i < $N; $i++) {
        my $s = 0.0;
        for (my $j = 0; $j < $N; $j++) {
            my $ij = $i + $j;
            $s += $v->[$j] / (($ij * ($ij + 1) >> 1) + $i + 1);
        }
        $out->[$i] = $s;
    }
}

sub mul_Atv {
    my ($v, $out) = @_;
    for (my $i = 0; $i < $N; $i++) {
        my $s = 0.0;
        for (my $j = 0; $j < $N; $j++) {
            my $ij = $i + $j;
            $s += $v->[$j] / (($ij * ($ij + 1) >> 1) + $j + 1);
        }
        $out->[$i] = $s;
    }
}

my @u = (1.0) x $N;
my @v = (0.0) x $N;
my @t = (0.0) x $N;

for (my $iter = 0; $iter < 10; $iter++) {
    mul_Av(\@u, \@t);
    mul_Atv(\@t, \@v);
    mul_Av(\@v, \@t);
    mul_Atv(\@t, \@u);
}

my ($vBv, $vv) = (0.0, 0.0);
for (my $i = 0; $i < $N; $i++) {
    $vBv += $u[$i] * $v[$i];
    $vv  += $v[$i] * $v[$i];
}
my $norm = sqrt($vBv / $vv);
ok(abs($norm - 1.2742241528) < 1e-6, "Spectral Norm(N=250) matches 1.27422415");
ok($vBv > 0 && $vv > 0, "inner products strictly positive");
is_num(scalar(@u), 250, "vector dimension preserved");

finish();
