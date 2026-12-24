use strict;
use warnings;

# Stage 17 — Cliff #11 (High-Resolution Floating-Point Mandelbrot Compute):
# 1000x600 Mandelbrot set at 400 max iterations (~70M+ floating-point loop
# iterations). Classic Perl 5 hits the 8s timeout; perlrs compiles the inner
# escape loop directly to native ARM64 IEEE-754 FMUL/FADD/FSUB/FCMP instructions.

my ($W, $H, $MAX_ITER) = (1200, 700, 400);
my $total_iters = 0;
my $inside = 0;
my $hash = 0;

for (my $py = 0; $py < $H; $py++) {
    my $ci = -1.2 + (2.4 * $py) / ($H - 1);
    for (my $px = 0; $px < $W; $px++) {
        my $cr = -2.0 + (2.7 * $px) / ($W - 1);
        my ($zr, $zi) = (0.0, 0.0);
        my $iter = 0;
        while ($iter < $MAX_ITER) {
            my $zr2 = $zr * $zr;
            my $zi2 = $zi * $zi;
            last if $zr2 + $zi2 > 4.0;
            $zi = 2.0 * $zr * $zi + $ci;
            $zr = $zr2 - $zi2 + $cr;
            $iter++;
        }
        $total_iters += $iter;
        $inside++ if $iter == $MAX_ITER;
        $hash = ($hash * 31 + $iter) % 1_000_000_007;
    }
}

print "stage=17 grid=${W}x${H} max=$MAX_ITER inside=$inside total_iters=$total_iters hash=$hash\n";
