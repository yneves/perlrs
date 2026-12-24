use strict;
use warnings;

# Stage 7 (CLIFF #3 — Self-Capturing Closure OOM): 2,000,000 recursive closure cycles holding 512B buffers.
# Classic Perl 5 leaks > 2.0 GB RSS (hits 1024 MB cap); perlrs reclaims continuously at flat ~6 MB.
my $acc = 0;
for (my $i = 0; $i < 2_000_000; $i++) {
    my $buf = "z" x 512;
    my $fn;
    $fn = sub {
        my ($n) = @_;
        return length($buf) if $n <= 0;
        return $fn->($n - 1);
    };
    $acc += ($i & 3);
}
print "stage=07 closures=2000000 acc=$acc\n";
