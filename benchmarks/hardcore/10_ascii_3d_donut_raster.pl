#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 10: 3D Rotating Torus Software Rasterizer & Z-Buffer (Classic ASCII Donut)
# Pure floating-point trig, 3D rotation matrices, perspective projection, surface normals,
# Z-buffer occlusion across 24 frames (60x24 framebuffer) with deterministic checksum + render.

my ($W, $H) = (60, 24);
my $NPIX = $W * $H;
my @SHADE = split //, '.,-~:;=!*#$@';
my ($A, $B) = (0.0, 0.0);
my ($R1, $R2, $K2) = (1.0, 2.0, 5.0);
my $K1 = $W * $K2 * 3.0 / (8.0 * ($R1 + $R2));

my $fnv = 2166136261;
my $lit_pixels = 0;
my $last_frame = '';

for my $frame (1..24) {
    my @zbuf = (0.0) x $NPIX;
    my @out  = (' ') x $NPIX;
    my ($cosA, $sinA) = (cos($A), sin($A));
    my ($cosB, $sinB) = (cos($B), sin($B));

    for (my $theta = 0.0; $theta < 6.283185307; $theta += 0.07) {
        my ($cost, $sint) = (cos($theta), sin($theta));
        my $cx = $R2 + $R1 * $cost;
        my $cy = $R1 * $sint;
        for (my $phi = 0.0; $phi < 6.283185307; $phi += 0.02) {
            my ($cosp, $sinp) = (cos($phi), sin($phi));
            my $x = $cx * ($cosB * $cosp + $sinA * $sinB * $sinp) - $cy * $cosA * $sinB;
            my $y = $cx * ($sinB * $cosp - $sinA * $cosB * $sinp) + $cy * $cosA * $cosB;
            my $z = $K2 + $cosA * $cx * $sinp + $cy * $sinA;
            my $ooz = 1.0 / $z;
            my $xp = int($W / 2 + $K1 * $ooz * $x);
            my $yp = int($H / 2 - $K1 * 0.5 * $ooz * $y);
            next if $xp < 0 || $xp >= $W || $yp < 0 || $yp >= $H;
            my $L = $cosp * $cost * $sinB
                  - $cosA * $cost * $sinp
                  - $sinA * $sint
                  + $cosB * ($cosA * $sint - $cost * $sinA * $sinp);
            if ($L > 0.0) {
                my $idx = $yp * $W + $xp;
                if ($ooz > $zbuf[$idx]) {
                    $zbuf[$idx] = $ooz;
                    my $li = int($L * 8.0);
                    $li = 11 if $li > 11;
                    $out[$idx] = $SHADE[$li];
                }
            }
        }
    }

    for my $i (0..$NPIX-1) {
        my $ch = $out[$i];
        $lit_pixels++ if $ch ne ' ';
        $fnv = (($fnv ^ ord($ch)) * 16777619) & 0xFFFFFFFF;
    }
    if ($frame == 24) {
        for (my $y = 0; $y < $H; $y += 2) {
            $last_frame .= join('', @out[$y*$W .. ($y+1)*$W - 1]) . "\n";
        }
    }
    $A += 0.14;
    $B += 0.08;
}

printf "frames=24 lit_pixels=%d fnv=%08x\n", $lit_pixels, $fnv;
print $last_frame;
