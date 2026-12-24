use strict;
use warnings;

# Stage 8 (CLIFF #4 — ReDoS / Catastrophic Regex Backtracking):
# Validates 20 realistic slug & identifier strings up to 5,000 chars against standard regexes.
# Classic Perl 5 NFA explodes super-linearly (> 8s timeout); perlrs Tier-1 Rust regex runs O(n).
my @inputs = (
    "hello-world",
    "perl-runtime-fast",
    "a-b-c-d-e-f",
    ("abc-" x 10) . "end",
    ("foo-" x 50) . "bar",
    ("a" x 100) . "!",
    ("a" x 500) . "!",
    ("a" x 1500) . "!",
    ("a" x 3000) . "!",
    ("a" x 5000) . "!",
);

my $valid = 0;
my $invalid = 0;
for my $s (@inputs) {
    if ($s =~ /^([a-z]+-?[a-z]+)+$/) {
        $valid++;
    } else {
        $invalid++;
    }
}

my @idents = (
    "var_one_two",
    "item_42_ok",
    "alpha_beta_gamma",
    ("k9_" x 20) . "z",
    ("x1_" x 40) . "y",
    ("a" x 100) . "!",
    ("a" x 500) . "!",
    ("a" x 1500) . "!",
    ("a" x 3000) . "!",
    ("a" x 5000) . "!",
);

for my $s (@idents) {
    if ($s =~ /^([a-z0-9]+_?[a-z0-9]+)+$/) {
        $valid++;
    } else {
        $invalid++;
    }
}

print "stage=08 checked=20 valid=$valid invalid=$invalid\n";
