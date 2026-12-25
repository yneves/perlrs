#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: 5-body solar system symplectic N-body integration (100k steps)
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

my $PI = 3.14159265358979323846;
my $SOLAR_MASS = 4 * $PI * $PI;
my $DAYS_PER_YEAR = 365.24;

my @x  = (0.0, 4.84143144246472090e+00, 8.34336671824457987e+00, 1.28943695621391310e+01, 1.53796971148509165e+01);
my @y  = (0.0, -1.16032004402742839e+00, 4.12479856412430479e+00, -1.51111514016986312e+01, -2.59193146099879641e+01);
my @z  = (0.0, -1.03622044471123109e-01, -4.03523417114321381e-01, -2.23307578892655734e-01, 1.79258772950371181e-01);
my @vx = (0.0, 1.66007664274403694e-03 * $DAYS_PER_YEAR, -2.76742510726862411e-03 * $DAYS_PER_YEAR, 2.96460137564761618e-03 * $DAYS_PER_YEAR, 2.68067772490389322e-03 * $DAYS_PER_YEAR);
my @vy = (0.0, 7.69901118419740425e-03 * $DAYS_PER_YEAR, 4.99852801234917238e-03 * $DAYS_PER_YEAR, 2.37847173959480950e-03 * $DAYS_PER_YEAR, 1.62824170038242295e-03 * $DAYS_PER_YEAR);
my @vz = (0.0, -6.90460016972063023e-05 * $DAYS_PER_YEAR, 2.30417297573763929e-05 * $DAYS_PER_YEAR, -2.96589568540237556e-05 * $DAYS_PER_YEAR, -9.51592254519715870e-05 * $DAYS_PER_YEAR);
my @m  = ($SOLAR_MASS, 9.54791938424326609e-04 * $SOLAR_MASS, 2.85885980666130812e-04 * $SOLAR_MASS, 4.36624404335156298e-05 * $SOLAR_MASS, 5.15138902046611451e-05 * $SOLAR_MASS);

# Offset sun momentum
my ($px, $py, $pz) = (0.0, 0.0, 0.0);
for my $i (0..4) { $px += $vx[$i]*$m[$i]; $py += $vy[$i]*$m[$i]; $pz += $vz[$i]*$m[$i]; }
$vx[0] = -$px / $SOLAR_MASS; $vy[0] = -$py / $SOLAR_MASS; $vz[0] = -$pz / $SOLAR_MASS;

sub energy {
    my $e = 0.0;
    for my $i (0..4) {
        $e += 0.5 * $m[$i] * ($vx[$i]*$vx[$i] + $vy[$i]*$vy[$i] + $vz[$i]*$vz[$i]);
        for my $j ($i+1 .. 4) {
            my $dx = $x[$i] - $x[$j];
            my $dy = $y[$i] - $y[$j];
            my $dz = $z[$i] - $z[$j];
            $e -= ($m[$i] * $m[$j]) / sqrt($dx*$dx + $dy*$dy + $dz*$dz);
        }
    }
    return $e;
}

my $e0 = energy();
my $dt = 0.01;
for (my $step = 0; $step < 60000; $step++) {
    for (my $i = 0; $i < 5; $i++) {
        for (my $j = $i + 1; $j < 5; $j++) {
            my $dx = $x[$i] - $x[$j];
            my $dy = $y[$i] - $y[$j];
            my $dz = $z[$i] - $z[$j];
            my $d2 = $dx*$dx + $dy*$dy + $dz*$dz;
            my $mag = $dt / ($d2 * sqrt($d2));
            my $mj = $m[$j] * $mag;
            my $mi = $m[$i] * $mag;
            $vx[$i] -= $dx * $mj; $vy[$i] -= $dy * $mj; $vz[$i] -= $dz * $mj;
            $vx[$j] += $dx * $mi; $vy[$j] += $dy * $mi; $vz[$j] += $dz * $mi;
        }
    }
    for (my $i = 0; $i < 5; $i++) {
        $x[$i] += $dt * $vx[$i];
        $y[$i] += $dt * $vy[$i];
        $z[$i] += $dt * $vz[$i];
    }
}
my $e1 = energy();
ok(abs($e0 - (-0.169075164)) < 1e-6, "initial solar system energy matches benchmark constant");
ok(abs($e1 - $e0) < 1e-4, "symplectic integrator conserves energy over 60,000 steps");
ok($e1 < 0, "bound gravitational system remains negative energy");

finish();
