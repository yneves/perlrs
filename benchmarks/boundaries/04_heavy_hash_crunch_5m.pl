use strict;
use warnings;

# Stage 4 (Heavy Hash Crunch): 5,000,000 dynamic hash inserts across 10,000 keys.
my %h;
for (my $i = 0; $i < 5_000_000; $i++) {
    $h{"k" . ($i % 10_000)}++;
}
my $keys = scalar keys %h;
my $total = 0;
$total += $_ for values %h;
print "stage=04 keys=$keys total=$total\n";
