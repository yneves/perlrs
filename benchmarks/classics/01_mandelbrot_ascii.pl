use strict;
use warnings;

# Classic 01 — ASCII Mandelbrot Fractal Renderer
# Computes a 360x180 Mandelbrot grid (max 120 iterations), tracks escape
# histogram, and emits a compact 36x14 ASCII preview + deterministic checksum.

my ($W, $H, $MAX_ITER) = (360, 180, 120);
my @palette = split //, ' .:-=+*#%@';
my $plen = scalar(@palette);

my $total_iters = 0;
my $inside = 0;
my $hash = 0;
my @preview;

for (my $py = 0; $py < $H; $py++) {
    my $ci = -1.2 + (2.4 * $py) / ($H - 1);
    my $row_str = "";
    my $sample_row = ($py % 13 == 0);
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
        if ($sample_row && ($px % 10 == 0)) {
            my $idx = $iter == $MAX_ITER ? $plen - 1 : int(($iter * ($plen - 1)) / $MAX_ITER);
            $row_str .= $palette[$idx];
        }
    }
    push @preview, $row_str if $sample_row;
}

print join("\n", @preview), "\n";
print "mandelbrot grid=${W}x${H} inside=$inside total_iters=$total_iters hash=$hash\n";
