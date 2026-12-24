use strict;
use warnings;

# Stage 6 (CLIFF #2 — Cyclic Graph OOM): 2,000,000 cyclic parent-child tree pairs (256B payloads).
# Classic Perl 5 leaks > 2.4 GB RSS (hits 1024 MB cap); perlrs reclaims continuously at flat ~8 MB.
my $acc = 0;
for (my $i = 0; $i < 2_000_000; $i++) {
    my $parent = { id => $i, pad => "x" x 256 };
    my $child  = { id => $i, up => $parent, pad => "y" x 256 };
    $parent->{down} = $child;
    $acc += ($i & 3);
}
print "stage=06 trees=2000000 acc=$acc\n";
