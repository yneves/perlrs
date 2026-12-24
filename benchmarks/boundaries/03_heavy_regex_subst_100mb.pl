use strict;
use warnings;

# Stage 3 (Heavy Regex): ~100 MB in-memory text global regex substitution.
my $s = ("the quick brown fox jumps over 12345 lazy dogs\n") x 2_000_000;
my $n = ($s =~ s/\b[a-z]{4}\b/XXXX/g);
print "stage=03 bytes=", length($s), " replaced=$n\n";
