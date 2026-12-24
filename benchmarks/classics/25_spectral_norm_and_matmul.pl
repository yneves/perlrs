use strict;
use warnings;

# Classic 25 — Benchmarks Game Spectral-Norm + Dense Floating-Point MatMul
# 1) Spectral-Norm (N=120, 10 power iterations) verifying 9-decimal eigenvalue
# 2) Dense 72x72 floating-point matrix multiplication (C = A * B) + trace checksum

sub eval_A {
    my ($i, $j) = @_;
    my $s = $i + $j;
    return 1.0 / ($s * ($s + 1) / 2.0 + $i + 1.0);
}

sub mult_Av {
    my ($n, $v, $out) = @_;
    for (my $i = 0; $i < $n; $i++) {
        my $sum = 0.0;
        for (my $j = 0; $j < $n; $j++) {
            my $s = $i + $j;
            $sum += $v->[$j] / ($s * ($s + 1) * 0.5 + $i + 1.0);
        }
        $out->[$i] = $sum;
    }
}

sub mult_Atv {
    my ($n, $v, $out) = @_;
    for (my $i = 0; $i < $n; $i++) {
        my $sum = 0.0;
        for (my $j = 0; $j < $n; $j++) {
            my $s = $j + $i;
            $sum += $v->[$j] / ($s * ($s + 1) * 0.5 + $j + 1.0);
        }
        $out->[$i] = $sum;
    }
}

my $N = 120;
my @u = (1.0) x $N;
my @v = (0.0) x $N;
my @tmp = (0.0) x $N;

for (my $it = 0; $it < 10; $it++) {
    mult_Av($N, \@u, \@tmp);
    mult_Atv($N, \@tmp, \@v);
    mult_Av($N, \@v, \@tmp);
    mult_Atv($N, \@tmp, \@u);
}

my ($vBv, $vv) = (0.0, 0.0);
for (my $i = 0; $i < $N; $i++) {
    $vBv += $u[$i] * $v[$i];
    $vv  += $v[$i] * $v[$i];
}
my $spec = sqrt($vBv / $vv);

# Part 2: 72x72 dense matrix multiply
my $M = 72;
my (@A, @B);
for (my $i = 0; $i < $M; $i++) {
    for (my $j = 0; $j < $M; $j++) {
        $A[$i * $M + $j] = (($i * 3 + $j * 7) % 13) * 0.1;
        $B[$i * $M + $j] = (($i * 5 + $j * 11) % 17) * 0.1;
    }
}
my $trace = 0.0;
my $total = 0.0;
for (my $i = 0; $i < $M; $i++) {
    my $row_off = $i * $M;
    for (my $j = 0; $j < $M; $j++) {
        my $acc = 0.0;
        for (my $k = 0; $k < $M; $k++) {
            $acc += $A[$row_off + $k] * $B[$k * $M + $j];
        }
        $trace += $acc if $i == $j;
        $total += $acc;
    }
}

printf "linalg spectral_n=%d norm=%.9f matmul=%dx%d trace=%.4f sum=%.2f\n",
    $N, $spec, $M, $M, $trace, $total;
