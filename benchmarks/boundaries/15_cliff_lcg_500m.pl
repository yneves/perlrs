use strict;
use warnings;

# Stage 15 — Cliff #10 (500M Integer LCG Monte Carlo / Hash Fold):
# 500,000,000-iteration integer LCG random stream folding into quadrant hits
# and XOR checksums. Classic Perl 5 cannot clear 500M dynamic op-tree steps
# within 8s; perlrs JIT compiles the arithmetic loop to native machine code.

my $state = 123456789;
my $hits = 0;
my $acc = 0;

for (my $i = 0; $i < 500_000_000; $i++) {
    $state = ($state * 1103515245 + 12345) & 0x7fffffff;
    if (($state & 3) == 0) {
        $hits++;
    }
    $acc = ($acc + ($state & 0xff)) & 0x3fffffff;
}

print "stage=15 iters=500000000 hits=$hits acc=$acc final=$state\n";
