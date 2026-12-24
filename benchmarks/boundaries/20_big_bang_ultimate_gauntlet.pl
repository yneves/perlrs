use strict;
use warnings;

# Stage 20 — THE BIG BANG (Ultimate 5-Cliff Gauntlet Finale):
# 1) 500M integer arithmetic loop (ARM64 Int JIT)
# 2) 500x300 x 300-iter floating-point Mandelbrot fractal (ARM64 F64 JIT)
# 3) 1,000,000 doubly-linked cyclic cache pairs + 500,000 self-closures (Cycle GC)
# 4) 8,000-char multi-pattern ReDoS bomb (Linear-time DFA)
# 5) 60 MB regex redaction s///g

# Phase 1: 500M integer sum
my $num = 0;
for (my $r = 0; $r < 50; $r++) {
    my $s = 0;
    for (my $i = 1; $i <= 10_000_000; $i++) {
        $s += $i;
    }
    $num = ($num + ($s % 1_000_000_007)) % 1_000_000_007;
}

# Phase 2: 500x300 x 300-iter floating-point Mandelbrot
my $m_inside = 0;
for (my $py = 0; $py < 300; $py++) {
    my $ci = -1.2 + (2.4 * $py) / 299.0;
    for (my $px = 0; $px < 500; $px++) {
        my $cr = -2.0 + (2.7 * $px) / 499.0;
        my ($zr, $zi) = (0.0, 0.0);
        my $it = 0;
        while ($it < 300) {
            my $zr2 = $zr * $zr;
            my $zi2 = $zi * $zi;
            last if $zr2 + $zi2 > 4.0;
            $zi = 2.0 * $zr * $zi + $ci;
            $zr = $zr2 - $zi2 + $cr;
            $it++;
        }
        $m_inside++ if $it == 300;
    }
}

# Phase 3: 1M cyclic LRU pairs + 500k self-capturing closures
my $cyc = 0;
for (my $i = 0; $i < 1_000_000; $i++) {
    my $a = { k => $i, buf => ("q" x 256) };
    my $b = { k => $i, prev => $a };
    $a->{next} = $b;
    $b->{next} = $a;
    $a->{prev} = $b;
    $cyc++;
}
for (my $i = 0; $i < 500_000; $i++) {
    my $fn;
    my $buf = "w" x 256;
    $fn = sub { return $fn ? length($buf) : 0 };
    $cyc++ if $fn->() == 256;
}

# Phase 4: 8,000-char ReDoS bomb
my $bomb = ("abcdefgh" x 1000) . "!";
my $r1 = ($bomb =~ /^([a-z]+\.?[a-z]+)+$/) ? 1 : 0;
my $r2 = ($bomb =~ /^([a-z]+-?[a-z]+)+$/)  ? 1 : 0;

# Phase 5: 60 MB log redaction
my $log = ("2026-12-24 WARN svc=auth key=deadbeef ok=1\n") x 1_400_000;
my $subs = ($log =~ s/key=[a-f0-9]{8}/key=REDACTED/g);

print "stage=20 num=$num mandel_in=$m_inside cyc=$cyc redos=$r1:$r2 subs=$subs\n";
