use strict;
use warnings;

# Classic 13 — Pure Perl 5 3D Sphere Raytracer
# Renders 3 spheres + checkered floor with directional light, hard shadows,
# and specular highlights at 180x100 resolution, emitting an ASCII preview + RGB hash.

my ($W, $H) = (180, 100);

# Spheres: [cx, cy, cz, r, cr, cg, cb, spec]
my @spheres = (
    [ -1.1,  0.0, -4.2, 0.9,  0.90, 0.25, 0.20, 32 ],
    [  1.0,  0.2, -3.8, 0.85, 0.20, 0.75, 0.35, 64 ],
    [  0.0, -0.35,-2.7, 0.45, 0.25, 0.45, 0.95, 96 ],
);

# Normalized light direction
my ($lx, $ly, $lz) = (0.577350269, 0.577350269, 0.577350269);

sub trace_hit {
    my ($ox, $oy, $oz, $dx, $dy, $dz) = @_;
    my $best_t = 1e9;
    my $hit_idx = -1;

    for (my $i = 0; $i < @spheres; $i++) {
        my $s = $spheres[$i];
        my $ocx = $ox - $s->[0];
        my $ocy = $oy - $s->[1];
        my $ocz = $oz - $s->[2];
        my $b = $ocx*$dx + $ocy*$dy + $ocz*$dz;
        my $c = $ocx*$ocx + $ocy*$ocy + $ocz*$ocz - $s->[3]*$s->[3];
        my $disc = $b*$b - $c;
        if ($disc > 0.0) {
            my $t = -$b - sqrt($disc);
            if ($t > 0.001 && $t < $best_t) {
                $best_t = $t;
                $hit_idx = $i;
            }
        }
    }
    # Floor plane y = -0.9
    if ($dy < -1e-6) {
        my $tf = (-0.9 - $oy) / $dy;
        if ($tf > 0.001 && $tf < $best_t) {
            $best_t = $tf;
            $hit_idx = 99;
        }
    }
    return ($hit_idx, $best_t);
}

my @shades = split //, ' .:-=+*#%@';
my $rgb_sum = 0;
my $hits = 0;
my $shadows = 0;
my @preview;

for (my $py = 0; $py < $H; $py++) {
    my $vy = (1.0 - 2.0 * ($py + 0.5) / $H) * 0.55;
    my $row = "";
    my $want_row = ($py % 10 == 0);
    for (my $px = 0; $px < $W; $px++) {
        my $vx = (2.0 * ($px + 0.5) / $W - 1.0) * 0.99;
        my $vz = -1.0;
        my $inv = 1.0 / sqrt($vx*$vx + $vy*$vy + $vz*$vz);
        my ($dx, $dy, $dz) = ($vx*$inv, $vy*$inv, $vz*$inv);

        my ($hi, $t) = trace_hit(0.0, 0.1, 0.5, $dx, $dy, $dz);
        my ($r, $g, $b);
        if ($hi < 0) {
            my $sky = 0.5 * ($dy + 1.0);
            ($r, $g, $b) = (0.15 + 0.35*$sky, 0.25 + 0.45*$sky, 0.45 + 0.50*$sky);
        } else {
            $hits++;
            my ($hx, $hy, $hz) = ($dx*$t, 0.1 + $dy*$t, 0.5 + $dz*$t);
            my ($nx, $ny, $nz, $cr, $cg, $cb, $spec_p);
            if ($hi == 99) {
                ($nx, $ny, $nz) = (0.0, 1.0, 0.0);
                my $chk = (int($hx + 100.0) + int($hz + 100.0)) & 1;
                ($cr, $cg, $cb) = $chk ? (0.85, 0.85, 0.82) : (0.18, 0.20, 0.24);
                $spec_p = 8;
            } else {
                my $s = $spheres[$hi];
                my $ir = 1.0 / $s->[3];
                ($nx, $ny, $nz) = (($hx - $s->[0])*$ir, ($hy - $s->[1])*$ir, ($hz - $s->[2])*$ir);
                ($cr, $cg, $cb, $spec_p) = ($s->[4], $s->[5], $s->[6], $s->[7]);
            }
            my ($shi, $st) = trace_hit($hx + $nx*0.002, $hy + $ny*0.002, $hz + $nz*0.002, $lx, $ly, $lz);
            my $diff = $nx*$lx + $ny*$ly + $nz*$lz;
            $diff = 0.0 if $diff < 0.0;
            my $spec = 0.0;
            if ($shi >= 0) {
                $shadows++;
                $diff *= 0.15;
            } else {
                my ($hx2, $hy2, $hz2) = ($lx - $dx, $ly - $dy, $lz - $dz);
                my $hinv = 1.0 / sqrt($hx2*$hx2 + $hy2*$hy2 + $hz2*$hz2);
                my $nh = $nx*$hx2*$hinv + $ny*$hy2*$hinv + $nz*$hz2*$hinv;
                if ($nh > 0.0) {
                    $spec = $nh * $nh;
                    $spec = $spec * $spec;
                    $spec = $spec * $spec if $spec_p >= 32;
                }
            }
            my $lit = 0.12 + 0.88 * $diff;
            $r = $cr * $lit + 0.4 * $spec;
            $g = $cg * $lit + 0.4 * $spec;
            $b = $cb * $lit + 0.4 * $spec;
        }
        $r = 1.0 if $r > 1.0; $g = 1.0 if $g > 1.0; $b = 1.0 if $b > 1.0;
        my ($ri, $gi, $bi) = (int($r * 255), int($g * 255), int($b * 255));
        $rgb_sum = ($rgb_sum * 31 + $ri * 7 + $gi * 13 + $bi) % 1_000_000_007;
        if ($want_row && ($px % 5 == 0)) {
            my $lum = int((0.299*$ri + 0.587*$gi + 0.114*$bi) * 9 / 255);
            $lum = 9 if $lum > 9;
            $row .= $shades[$lum];
        }
    }
    push @preview, $row if $want_row;
}

print "raytracer grid=${W}x${H} hits=$hits shadows=$shadows rgb_hash=$rgb_sum\n";
