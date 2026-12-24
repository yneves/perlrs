use strict;
use warnings;

# Stage 19 — Cliff #13 (HTTP Header & Log-Line ReDoS Bomb):
# Realistic HTTP header, cookie-token, and dotted-hostname validators tested
# against valid headers plus adversarial 8,000-char near-matches that trigger
# exponential NFA backtracking in classic Perl 5 while perlrs runs O(n).

my @good = (
    "api.service.prod.internal",
    "x-request-id-1234",
    "session_token_v2_prod",
);

my @bombs = (
    ("abcdef01" x 1000) . "!",
    ("hdrvalue" x 1000) . "@",
    ("tokendat" x 1000) . "#",
);

my ($ok, $bad) = (0, 0);

for my $s (@good, @bombs) {
    if ($s =~ /^([a-z0-9]+\.?[a-z0-9]+)+$/)  { $ok++ } else { $bad++ }
    if ($s =~ /^([a-z0-9]+-?[a-z0-9]+)+$/)   { $ok++ } else { $bad++ }
    if ($s =~ /^([a-z0-9]+_?[a-z0-9]+)+$/)   { $ok++ } else { $bad++ }
}

print "stage=19 checks=", ($ok + $bad), " ok=$ok bad=$bad\n";
