use strict;
use warnings;

# Stage 25 — HEAT DEATH FINAL BOSS (All 6 Architectural Cliffs Combined):
# 1) 500M integer sum (ARM64 Int JIT)
# 2) 60M floating-point Nilakantha pi series + 400x250 Mandelbrot (ARM64 F64 JIT)
# 3) 1,000,000 cyclic CFG/LRU graphs + 500,000 self-closures (Bacon-Rajan GC)
# 4) 10,000-char multi-pattern ReDoS bomb (Linear-time DFA)
# 5) 15,000,000 polymorphic OO method dispatches (Method IC + leaf fast path)
# 6) 65 MB regex redaction s///g

package W1;
sub new { bless { v => 0 }, $_[0] }
sub step { $_[0]->{v} += 1 }

package W2;
sub new { bless { v => 0 }, $_[0] }
sub step { $_[0]->{v} += 2 }

package main;

# 1) 500M Int JIT
my $num = 0;
for (my $r = 0; $r < 50; $r++) {
    my $s = 0;
    for (my $i = 1; $i <= 10_000_000; $i++) { $s += $i }
    $num = ($num + ($s % 1_000_000_007)) % 1_000_000_007;
}

# 2) F64 JIT: 60M Nilakantha pi + 400x250 Mandelbrot
my $pi = 3.0;
my $k = 1;
my $sgn = 1.0;
while ($k <= 60_000_000) {
    my $d = 2.0 * $k;
    $pi += $sgn * 4.0 / ($d * ($d + 1.0) * ($d + 2.0));
    $sgn = -$sgn;
    $k++;
}
my $m_in = 0;
for (my $py = 0; $py < 250; $py++) {
    my $ci = -1.2 + (2.4 * $py) / 249.0;
    for (my $px = 0; $px < 400; $px++) {
        my $cr = -2.0 + (2.7 * $px) / 399.0;
        my ($zr, $zi) = (0.0, 0.0);
        my $it = 0;
        while ($it < 250) {
            my $zr2 = $zr * $zr;
            my $zi2 = $zi * $zi;
            last if $zr2 + $zi2 > 4.0;
            $zi = 2.0 * $zr * $zi + $ci;
            $zr = $zr2 - $zi2 + $cr;
            $it++;
        }
        $m_in++ if $it == 250;
    }
}

# 3) 1M cyclic graphs + 500k self-closures
my $cyc = 0;
for (my $i = 0; $i < 1_000_000; $i++) {
    my $a = { id => $i, buf => ("k" x 256) };
    my $b = { id => $i, prev => $a };
    $a->{next} = $b;
    $b->{next} = $a;
    $a->{prev} = $b;
    $cyc++;
}
for (my $i = 0; $i < 500_000; $i++) {
    my $cb;
    my $b = "v" x 256;
    $cb = sub { return $cb ? length($b) : 0 };
    $cyc++ if $cb->() == 256;
}

# 4) 10,000-char ReDoS bomb
my $bomb = ("heatdeath9" x 1000) . "!";
my $r1 = ($bomb =~ /^([a-z0-9]+\.?[a-z0-9]+)+$/) ? 1 : 0;
my $r2 = ($bomb =~ /^([a-z0-9]+-?[a-z0-9]+)+$/)  ? 1 : 0;

# 5) 15M polymorphic OO calls
my @ws = (W1->new(), W2->new());
for (my $i = 0; $i < 15_000_000; $i++) {
    $ws[$i & 1]->step();
}
my $oo = $ws[0]->{v} + $ws[1]->{v};

# 6) 65 MB regex redaction
my $log = ("2026-12-24 ERR node=edge42 auth=cafebabe ms=12\n") x 1_400_000;
my $subs = ($log =~ s/auth=[a-f0-9]{8}/auth=REDACTED/g);

printf "stage=25 num=%d pi=%.10f mandel=%d cyc=%d redos=%d:%d oo=%d subs=%d\n",
    $num, $pi, $m_in, $cyc, $r1, $r2, $oo, $subs;
