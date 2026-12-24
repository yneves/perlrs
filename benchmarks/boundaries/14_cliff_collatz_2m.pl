use strict;
use warnings;

# Stage 14 — Cliff #9 (Collatz Branchy Integer Compute):
# Computes exact Collatz (3n+1) stopping times for 1..2,000,000 using pure
# tight integer arithmetic & branching. Classic Perl 5 hits the 8s timeout;
# perlrs Cranelift JIT compiles the hot loops to native ARM64 instructions.

my $total_steps = 0;
my $max_steps = 0;
my $max_n = 1;

for (my $start = 1; $start <= 2_000_000; $start++) {
    my $n = $start;
    my $steps = 0;
    while ($n != 1) {
        if (($n & 1) == 0) {
            $n = $n >> 1;
        } else {
            $n = 3 * $n + 1;
        }
        $steps++;
    }
    $total_steps += $steps;
    if ($steps > $max_steps) {
        $max_steps = $steps;
        $max_n = $start;
    }
}

print "stage=14 limit=2000000 total_steps=$total_steps max_steps=$max_steps max_n=$max_n\n";
