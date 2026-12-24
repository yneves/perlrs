use strict;
use warnings;

# Classic 02 — Conway's Game of Life on a 64x64 Torus
# Seeds an R-pentomino, a glider, and a lightweight spaceship (LWSS), then
# evolves 220 generations on a wrap-around 64x64 grid.

my ($W, $H, $GENS) = (64, 64, 220);
my $N = $W * $H;
my @grid = (0) x $N;
my @next = (0) x $N;

sub set_cells {
    my ($ox, $oy, @pts) = @_;
    for my $p (@pts) {
        my $x = ($ox + $p->[0]) % $W;
        my $y = ($oy + $p->[1]) % $H;
        $grid[$y * $W + $x] = 1;
    }
}

# R-pentomino
set_cells(30, 30, [1,0], [2,0], [0,1], [1,1], [1,2]);
# Glider
set_cells(5, 5, [1,0], [2,1], [0,2], [1,2], [2,2]);
# Lightweight spaceship
set_cells(10, 48, [1,0], [4,0], [0,1], [0,2], [4,2], [0,3], [1,3], [2,3], [3,3]);

# Precompute wrapped row/col offsets
my (@xm, @xp, @ym, @yp);
for my $x (0 .. $W - 1) {
    $xm[$x] = ($x == 0) ? $W - 1 : $x - 1;
    $xp[$x] = ($x == $W - 1) ? 0 : $x + 1;
}
for my $y (0 .. $H - 1) {
    $ym[$y] = (($y == 0) ? $H - 1 : $y - 1) * $W;
    $yp[$y] = (($y == $H - 1) ? 0 : $y + 1) * $W;
}

my @checkpoints;
for (my $g = 1; $g <= $GENS; $g++) {
    my $alive = 0;
    for (my $y = 0; $y < $H; $y++) {
        my $ry  = $y * $W;
        my $rym = $ym[$y];
        my $ryp = $yp[$y];
        for (my $x = 0; $x < $W; $x++) {
            my $l = $xm[$x];
            my $r = $xp[$x];
            my $nb = $grid[$rym + $l] + $grid[$rym + $x] + $grid[$rym + $r]
                   + $grid[$ry  + $l]                    + $grid[$ry  + $r]
                   + $grid[$ryp + $l] + $grid[$ryp + $x] + $grid[$ryp + $r];
            my $cur = $grid[$ry + $x];
            my $nv  = ($nb == 3 || ($cur && $nb == 2)) ? 1 : 0;
            $next[$ry + $x] = $nv;
            $alive += $nv;
        }
    }
    my @tmp = @grid;
    @grid = @next;
    @next = @tmp;
    push @checkpoints, "g$g=$alive" if ($g % 55 == 0);
}

my $hash = 0;
for (my $i = 0; $i < $N; $i++) {
    $hash = ($hash * 131 + $grid[$i]) % 1_000_000_007 if $grid[$i];
}
print "life grid=${W}x${H} gens=$GENS ", join(" ", @checkpoints), " hash=$hash\n";
