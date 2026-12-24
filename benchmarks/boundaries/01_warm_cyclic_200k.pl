use strict;
use warnings;

# Stage 1 (Warmup): 200,000 cyclic hash pairs + self-capturing closures.
# Both runtimes finish cleanly; classic Perl 5 already leaks ~150+ MB.
my $sum = 0;
for (my $i = 0; $i < 200_000; $i++) {
    my $a = { id => $i, payload => "x" x 64 };
    my $b = { id => $i, peer => $a, payload => "y" x 64 };
    $a->{peer} = $b;
    $sum += ($i & 7);
}
for (my $i = 0; $i < 50_000; $i++) {
    my $buf = "z" x 64;
    my $f;
    $f = sub { return length($buf) if $_[0]; $f->(1) };
}
print "stage=01 pairs=200000 closures=50000 sum=$sum\n";
