use strict;
use warnings;

# Stage 5 (CLIFF #1 — Compute Timeout): 1,000,000,000 integer loop iterations.
# Closed-form check: 50 * sum(1..20_000_000) = 50 * 200_000_010_000_000 = 10_000_000_500_000_000
# Using exact 48-bit-safe outer accumulation of inner sums (sum(1..20M) = 200_000_010_000_000 > i48?
# Wait: i48 max is 140_737_488_355_327, so sum(1..10_000_000) = 50_000_005_000_000 fits strictly in i48!)
my $grand = 0;
for (my $round = 0; $round < 100; $round++) {
    my $s = 0;
    for (my $i = 1; $i <= 10_000_000; $i++) {
        $s += $i;
    }
    $grand += ($s % 1_000_000_007);
}
print "stage=05 iters=1000000000 checksum=$grand\n";
