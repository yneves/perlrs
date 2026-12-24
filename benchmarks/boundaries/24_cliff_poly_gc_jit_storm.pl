use strict;
use warnings;

# Stage 24 — Cliff #17 (Polymorphic OO + Cyclic Observer + Collatz + FP Storm):
# Combines 4 techniques simultaneously:
# 1) 1,000,000 Collatz integer sequences (ARM64 Int JIT)
# 2) 400x250 x 300-iter Mandelbrot fractal (ARM64 F64 JIT)
# 3) 1,250,000 polymorphic OO Broker <-> ObserverA/ObserverB cycles
# 4) 60 MB regex substitution s///g

package ObsA;
sub new { bless { id => $_[1], tag => "A", buf => ("a" x 160) }, $_[0] }
sub ping { return 1 }

package ObsB;
sub new { bless { id => $_[1], tag => "B", buf => ("b" x 160) }, $_[0] }
sub ping { return 2 }

package main;

# 1) Collatz
my $c_steps = 0;
for (my $s = 1; $s <= 1_000_000; $s++) {
    my $n = $s;
    while ($n != 1) {
        if (($n & 1) == 0) { $n = $n >> 1 }
        else               { $n = 3 * $n + 1 }
        $c_steps++;
    }
}

# 2) Mandelbrot
my $m_in = 0;
for (my $py = 0; $py < 250; $py++) {
    my $ci = -1.2 + (2.4 * $py) / 249.0;
    for (my $px = 0; $px < 400; $px++) {
        my $cr = -2.0 + (2.7 * $px) / 399.0;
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
        $m_in++ if $it == 300;
    }
}

# 3) Polymorphic cyclic observer graph
my $pings = 0;
for (my $i = 0; $i < 1_250_000; $i++) {
    my $obs = ($i & 1) ? ObsB->new($i) : ObsA->new($i);
    my $broker = { obs => $obs, meta => ("m" x 128) };
    $obs->{broker} = $broker;
    $pings += $obs->ping();
}

# 4) 60 MB regex substitution
my $txt = ("evt=login uid=9921 secret=abcd1234 status=ok\n") x 1_400_000;
my $subs = ($txt =~ s/secret=[a-z0-9]{8}/secret=REDACTED/g);

print "stage=24 collatz=$c_steps mandel=$m_in pings=$pings subs=$subs\n";
