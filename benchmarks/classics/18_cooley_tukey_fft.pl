use strict;
use warnings;

# Classic 18 — Pure Perl 5 Cooley-Tukey Radix-2 Fast Fourier Transform (FFT)
# Runs forward + inverse 2048-point complex FFTs (12 rounds) on a multi-tone
# synthetic signal, identifies the dominant frequency bins, and asserts exact
# inverse-FFT reconstruction accuracy (< 1e-10).

my $PI = 3.14159265358979323846;

sub fft {
    my ($re, $im, $invert) = @_;
    my $n = scalar(@$re);

    # Bit-reversal permutation
    my $j = 0;
    for (my $i = 1; $i < $n; $i++) {
        my $bit = $n >> 1;
        while ($j & $bit) {
            $j ^= $bit;
            $bit >>= 1;
        }
        $j ^= $bit;
        if ($i < $j) {
            ($re->[$i], $re->[$j]) = ($re->[$j], $re->[$i]);
            ($im->[$i], $im->[$j]) = ($im->[$j], $im->[$i]);
        }
    }

    # Iterative Cooley-Tukey butterfly stages
    for (my $len = 2; $len <= $n; $len <<= 1) {
        my $ang = (2.0 * $PI / $len) * ($invert ? 1.0 : -1.0);
        my ($wlen_r, $wlen_i) = (cos($ang), sin($ang));
        my $half = $len >> 1;
        for (my $i = 0; $i < $n; $i += $len) {
            my ($wr, $wi) = (1.0, 0.0);
            for (my $k = 0; $k < $half; $k++) {
                my $u = $i + $k;
                my $v = $u + $half;
                my $ur = $re->[$u];
                my $ui = $im->[$u];
                my $vr = $re->[$v] * $wr - $im->[$v] * $wi;
                my $vi = $re->[$v] * $wi + $im->[$v] * $wr;
                $re->[$u] = $ur + $vr;
                $im->[$u] = $ui + $vi;
                $re->[$v] = $ur - $vr;
                $im->[$v] = $ui - $vi;
                my $nwr = $wr * $wlen_r - $wi * $wlen_i;
                $wi = $wr * $wlen_i + $wi * $wlen_r;
                $wr = $nwr;
            }
        }
    }

    if ($invert) {
        my $inv_n = 1.0 / $n;
        for (my $i = 0; $i < $n; $i++) {
            $re->[$i] *= $inv_n;
            $im->[$i] *= $inv_n;
        }
    }
}

my $N = 2048;
my (@orig_r, @orig_i);
for (my $k = 0; $k < $N; $k++) {
    my $t = 2.0 * $PI * $k / $N;
    $orig_r[$k] = 3.0 * cos(7.0 * $t) + 1.5 * sin(31.0 * $t) + 0.75 * cos(113.0 * $t);
    $orig_i[$k] = 0.0;
}

my ($peak_bin, $peak_mag, $max_err) = (0, 0.0, 0.0);
for (my $round = 0; $round < 8; $round++) {
    my @re = @orig_r;
    my @im = @orig_i;
    fft(\@re, \@im, 0);
    if ($round == 0) {
        for (my $k = 1; $k < $N / 2; $k++) {
            my $m = sqrt($re[$k]*$re[$k] + $im[$k]*$im[$k]);
            if ($m > $peak_mag) {
                $peak_mag = $m;
                $peak_bin = $k;
            }
        }
    }
    fft(\@re, \@im, 1);
    if ($round == 0) {
        for (my $k = 0; $k < $N; $k++) {
            my $err = abs($re[$k] - $orig_r[$k]);
            $max_err = $err if $err > $max_err;
        }
    }
}

my $accurate = ($max_err < 1e-10) ? 1 : 0;
printf "fft n=%d rounds=8 peak_bin=%d peak_mag=%.2f accurate=%d\n", $N, $peak_bin, $peak_mag, $accurate;
