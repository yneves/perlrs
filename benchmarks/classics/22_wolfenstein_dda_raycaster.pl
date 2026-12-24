use strict;
use warnings;

# Classic 22 — ASCII Wolfenstein 3D DDA Dungeon Raycaster
# Casts rays across a 16x16 tiled dungeon map across 40 camera frames
# (120 columns x 36 rows per frame = 4,800 DDA rays + shaded vertical slices),
# verifying hit distance checksum & final frame ASCII hash.

my @map_rows = (
    "1111111111111111",
    "1000000000000001",
    "1022000003300001",
    "1020000000300401",
    "1000002200000401",
    "1000002000000001",
    "1003000000440001",
    "1003000000400001",
    "1000000000000001",
    "1020003330002001",
    "1020003030002001",
    "1000000000000001",
    "1004400000220001",
    "1000000000000001",
    "1000000000000001",
    "1111111111111111",
);
my @map;
for my $row (@map_rows) {
    push @map, [ map { int($_) } split //, $row ];
}

my @shades = split //, '@%#*+=-:. ';
my ($SW, $SH) = (120, 36);
my $total_steps = 0;
my $pixel_hash = 0;

for (my $frame = 0; $frame < 40; $frame++) {
    my $ang = $frame * 0.15707963;
    my $px = 8.0 + 1.5 * cos($ang * 0.5);
    my $py = 8.0 + 1.5 * sin($ang * 0.5);
    my $dir_x = cos($ang);
    my $dir_y = sin($ang);
    my $plane_x = -$dir_y * 0.66;
    my $plane_y =  $dir_x * 0.66;

    for (my $x = 0; $x < $SW; $x++) {
        my $cam_x = 2.0 * $x / $SW - 1.0;
        my $rdx = $dir_x + $plane_x * $cam_x;
        my $rdy = $dir_y + $plane_y * $cam_x;

        my $mx = int($px);
        my $my = int($py);
        my $ddx = ($rdx == 0.0) ? 1e30 : abs(1.0 / $rdx);
        my $ddy = ($rdy == 0.0) ? 1e30 : abs(1.0 / $rdy);

        my ($step_x, $step_y, $sdx, $sdy);
        if ($rdx < 0.0) { $step_x = -1; $sdx = ($px - $mx) * $ddx; }
        else            { $step_x =  1; $sdx = ($mx + 1.0 - $px) * $ddx; }
        if ($rdy < 0.0) { $step_y = -1; $sdy = ($py - $my) * $ddy; }
        else            { $step_y =  1; $sdy = ($my + 1.0 - $py) * $ddy; }

        my ($hit, $side) = (0, 0);
        while (!$hit) {
            if ($sdx < $sdy) {
                $sdx += $ddx;
                $mx  += $step_x;
                $side = 0;
            } else {
                $sdy += $ddy;
                $my  += $step_y;
                $side = 1;
            }
            $total_steps++;
            last if $mx < 0 || $mx >= 16 || $my < 0 || $my >= 16;
            $hit = $map[$my][$mx];
        }

        my $dist = ($side == 0) ? ($sdx - $ddx) : ($sdy - $ddy);
        $dist = 0.05 if $dist < 0.05;
        my $line_h = int($SH / $dist);
        my $draw_s = int(-$line_h / 2 + $SH / 2);
        my $draw_e = int( $line_h / 2 + $SH / 2);
        $draw_s = 0 if $draw_s < 0;
        $draw_e = $SH - 1 if $draw_e >= $SH;
        my $sidx = int($dist * 1.1) + $side;
        $sidx = 9 if $sidx > 9;
        $pixel_hash = ($pixel_hash * 31 + $hit * 17 + $draw_s * 7 + $draw_e * 3 + $sidx) % 1_000_000_007;
    }
}

print "wolf3d frames=40 rays=", (40 * $SW), " dda_steps=$total_steps hash=$pixel_hash\n";
