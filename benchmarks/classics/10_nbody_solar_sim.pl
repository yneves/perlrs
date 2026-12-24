use strict;
use warnings;

# Classic 10 — Benchmarks Game 5-Body Jovian Solar System Simulation
# Symplectic leapfrog N-body integrator for Sun + Jupiter + Saturn + Uranus +
# Neptune over 150,000 timesteps (dt = 0.01), checking exact energy conservation.

my $PI = 3.141592653589793;
my $SOLAR_MASS = 4 * $PI * $PI;
my $DAYS_PER_YEAR = 365.24;

my @xs = (0.0, 4.84143144246472090e+00, 8.34336671824457987e+00, 1.28943695621391310e+01, 1.53796971148509165e+01);
my @ys = (0.0, -1.16032004402742839e+00, 4.12479856412430479e+00, -1.51111514016986312e+01, -2.59193146099879641e+01);
my @zs = (0.0, -1.03622044471123109e-01, -4.03523417114321381e-01, -2.23307578892655734e-01, 1.79258772950371181e-01);

my @vxs = (0.0, 1.66007664274403694e-03 * $DAYS_PER_YEAR, -2.76742510726862411e-03 * $DAYS_PER_YEAR, 2.96460137564761618e-03 * $DAYS_PER_YEAR, 2.68067772490389322e-03 * $DAYS_PER_YEAR);
my @vys = (0.0, 7.69901118419740425e-03 * $DAYS_PER_YEAR, 4.99852801234917238e-03 * $DAYS_PER_YEAR, 2.37847173959480950e-03 * $DAYS_PER_YEAR, 1.62824170038242295e-03 * $DAYS_PER_YEAR);
my @vzs = (0.0, -6.90460016972063023e-05 * $DAYS_PER_YEAR, 2.30417297573763929e-05 * $DAYS_PER_YEAR, -2.96589568540237556e-05 * $DAYS_PER_YEAR, -9.51592254519715870e-05 * $DAYS_PER_YEAR);

my @mass = (
    $SOLAR_MASS,
    9.54791938424326609e-04 * $SOLAR_MASS,
    2.85885980666130812e-04 * $SOLAR_MASS,
    4.36624404335156298e-05 * $SOLAR_MASS,
    5.15138902046611451e-05 * $SOLAR_MASS,
);

# Offset Sun momentum
my ($px, $py, $pz) = (0.0, 0.0, 0.0);
for my $i (0 .. 4) {
    $px += $vxs[$i] * $mass[$i];
    $py += $vys[$i] * $mass[$i];
    $pz += $vzs[$i] * $mass[$i];
}
$vxs[0] = -$px / $SOLAR_MASS;
$vys[0] = -$py / $SOLAR_MASS;
$vzs[0] = -$pz / $SOLAR_MASS;

sub energy {
    my $e = 0.0;
    for my $i (0 .. 4) {
        $e += 0.5 * $mass[$i] * ($vxs[$i]*$vxs[$i] + $vys[$i]*$vys[$i] + $vzs[$i]*$vzs[$i]);
        for my $j ($i + 1 .. 4) {
            my $dx = $xs[$i] - $xs[$j];
            my $dy = $ys[$i] - $ys[$j];
            my $dz = $zs[$i] - $zs[$j];
            my $dist = sqrt($dx*$dx + $dy*$dy + $dz*$dz);
            $e -= ($mass[$i] * $mass[$j]) / $dist;
        }
    }
    return $e;
}

my $e0 = energy();
my $dt = 0.01;
my $steps = 150_000;

for (my $step = 0; $step < $steps; $step++) {
    for (my $i = 0; $i < 5; $i++) {
        my ($xi, $yi, $zi, $mi) = ($xs[$i], $ys[$i], $zs[$i], $mass[$i]);
        for (my $j = $i + 1; $j < 5; $j++) {
            my $dx = $xi - $xs[$j];
            my $dy = $yi - $ys[$j];
            my $dz = $zi - $zs[$j];
            my $dsq = $dx*$dx + $dy*$dy + $dz*$dz;
            my $mag = $dt / ($dsq * sqrt($dsq));
            my $mj_mag = $mass[$j] * $mag;
            my $mi_mag = $mi * $mag;
            $vxs[$i] -= $dx * $mj_mag;
            $vys[$i] -= $dy * $mj_mag;
            $vzs[$i] -= $dz * $mj_mag;
            $vxs[$j] += $dx * $mi_mag;
            $vys[$j] += $dy * $mi_mag;
            $vzs[$j] += $dz * $mi_mag;
        }
    }
    for (my $i = 0; $i < 5; $i++) {
        $xs[$i] += $dt * $vxs[$i];
        $ys[$i] += $dt * $vys[$i];
        $zs[$i] += $dt * $vzs[$i];
    }
}

my $e1 = energy();
printf "nbody steps=%d e0=%.9f e1=%.9f\n", $steps, $e0, $e1;
