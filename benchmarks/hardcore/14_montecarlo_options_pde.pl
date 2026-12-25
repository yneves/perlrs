#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 14: Quantitative Finance — Black-Scholes Analytical Greeks +
# Explicit Finite-Difference PDE Solver + Box-Muller Monte Carlo European Call Pricer

my $PI = 3.14159265358979323846;

# Abramowitz & Stegun 7.1.26 erf approximation -> Normal CDF
sub norm_cdf {
    my ($x) = @_;
    my $sign = $x < 0 ? -1.0 : 1.0;
    my $ax = abs($x) / sqrt(2.0);
    my $t = 1.0 / (1.0 + 0.3275911 * $ax);
    my $y = 1.0 - (((((1.061405429 * $t - 1.453152027) * $t) + 1.421413741) * $t
        - 0.284496736) * $t + 0.254829592) * $t * exp(-$ax * $ax);
    return 0.5 * (1.0 + $sign * $y);
}

sub norm_pdf {
    my ($x) = @_;
    return exp(-0.5 * $x * $x) / sqrt(2.0 * $PI);
}

sub black_scholes_call {
    my ($S, $K, $r, $sigma, $T) = @_;
    my $sqT = sqrt($T);
    my $d1  = (log($S / $K) + ($r + 0.5 * $sigma * $sigma) * $T) / ($sigma * $sqT);
    my $d2  = $d1 - $sigma * $sqT;
    my $price = $S * norm_cdf($d1) - $K * exp(-$r * $T) * norm_cdf($d2);
    my $delta = norm_cdf($d1);
    my $gamma = norm_pdf($d1) / ($S * $sigma * $sqT);
    my $vega  = $S * norm_pdf($d1) * $sqT;
    return ($price, $delta, $gamma, $vega);
}

# 1. Analytical Black-Scholes surface (20 strikes x 10 vols = 200 options)
my ($bs_sum, $delta_sum) = (0.0, 0.0);
my ($p0, $d0, $g0, $v0) = black_scholes_call(100.0, 100.0, 0.05, 0.20, 1.0);
for my $ki (0..19) {
    my $K = 80.0 + $ki * 2.0;
    for my $vi (0..9) {
        my $sig = 0.12 + $vi * 0.03;
        my ($p, $d) = black_scholes_call(100.0, $K, 0.05, $sig, 1.0);
        $bs_sum += $p;
        $delta_sum += $d;
    }
}

# 2. Explicit Finite-Difference Black-Scholes PDE Grid (M=80 price steps, N=2000 time steps)
my ($Smax, $K, $r, $sigma, $T) = (200.0, 100.0, 0.05, 0.20, 1.0);
my ($M, $NT) = (80, 2000);
my $dS = $Smax / $M;
my $dt = $T / $NT;
my @V;
for (my $i = 0; $i <= $M; $i++) {
    my $S = $i * $dS;
    $V[$i] = ($S > $K) ? ($S - $K) : 0.0;
}
my @Vn = (0.0) x ($M + 1);
my $sig2 = $sigma * $sigma;
my (@a, @b, @c);
for (my $i = 1; $i < $M; $i++) {
    my $i2 = $i * $i;
    $a[$i] = 0.5 * $dt * ($sig2 * $i2 - $r * $i);
    $b[$i] = 1.0 - $dt * ($sig2 * $i2 + $r);
    $c[$i] = 0.5 * $dt * ($sig2 * $i2 + $r * $i);
}
for (my $n = 0; $n < $NT; $n++) {
    $Vn[0] = 0.0;
    $Vn[$M] = $Smax - $K * exp(-$r * ($n + 1) * $dt);
    for (my $i = 1; $i < $M; $i++) {
        $Vn[$i] = $a[$i] * $V[$i - 1] + $b[$i] * $V[$i] + $c[$i] * $V[$i + 1];
    }
    @V = @Vn;
}
my $pde_price = $V[int(100.0 / $dS)];

# 3. Deterministic Box-Muller Antithetic Monte Carlo (60,000 paths = 30,000 pairs)
my $state = 123456789;
my $drift = ($r - 0.5 * $sig2) * $T;
my $vol   = $sigma * sqrt($T);
my $payoff_sum = 0.0;
my $PAIRS = 30_000;
for (my $p = 0; $p < $PAIRS; $p++) {
    $state = ($state * 1103515245 + 12345) & 0x7FFFFFFF;
    my $u1 = ($state + 1.0) / 2147483649.0;
    $state = ($state * 1103515245 + 12345) & 0x7FFFFFFF;
    my $u2 = ($state + 1.0) / 2147483649.0;
    my $z = sqrt(-2.0 * log($u1)) * cos(2.0 * $PI * $u2);
    my $s1 = 100.0 * exp($drift + $vol * $z);
    my $s2 = 100.0 * exp($drift - $vol * $z);
    $payoff_sum += ($s1 > $K ? $s1 - $K : 0.0) + ($s2 > $K ? $s2 - $K : 0.0);
}
my $mc_price = exp(-$r * $T) * ($payoff_sum / (2.0 * $PAIRS));

printf "bs=%.4f delta=%.4f gamma=%.4f vega=%.4f pde=%.4f mc=%.4f surf=%.2f\n",
    $p0, $d0, $g0, $v0, $pde_price, $mc_price, $bs_sum;
