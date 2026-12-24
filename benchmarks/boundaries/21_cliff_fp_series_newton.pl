use strict;
use warnings;

# Stage 21 — Cliff #14 (Float Nilakantha Series + Newton-Raphson Compute):
# 120,000,000 floating-point loop iterations computing the alternating Nilakantha
# pi series + 200,000 x 20 iterative Newton-Raphson square roots in hot float loops.
# Classic Perl 5 hits TIMEOUT (>8s); perlrs ARM64 F64 JIT executes native FMUL/FADD/FDIV.

my $pi_est = 3.0;
my $k = 1;
my $sign = 1.0;
while ($k <= 120_000_000) {
    my $d = 2.0 * $k;
    $pi_est += $sign * 4.0 / ($d * ($d + 1.0) * ($d + 2.0));
    $sign = -$sign;
    $k++;
}

my $sqrt_sum = 0.0;
for (my $n = 2; $n <= 200_000; $n++) {
    my $x = $n * 0.5;
    my $it = 0;
    while ($it < 20) {
        $x = 0.5 * ($x + $n / $x);
        $it++;
    }
    $sqrt_sum += $x;
}

printf "stage=21 pi=%.12f sqrt_sum=%.4f\n", $pi_est, $sqrt_sum;
