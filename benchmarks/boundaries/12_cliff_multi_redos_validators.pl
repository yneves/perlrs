use strict;
use warnings;

# Stage 12 — Cliff #7 (Multi-Pattern ReDoS Validator Pack):
# Real-world input validation regexes (nested path slugs, whitespace token
# lists, dashed/underscored identifiers) tested against both valid inputs and
# adversarial 3,500-5,000 char near-matches that trigger catastrophic NFA
# backtracking in classic Perl 5 while perlrs's DFA tier runs in O(n).

my @valid_paths = (
    "api/v1/users/profile",
    "docs/perl/regex/engine",
    "a/bc/def/ghij",
);
my @bad_paths = (
    ("abcd" x 1100) . "!",
    ("abcde" x 900) . "?",
);

my @valid_tokens = (
    "alpha beta gamma delta",
    "foo bar baz qux",
    "hello world",
);
my @bad_tokens = (
    ("abcdefgh" x 600) . "@",
    ("word1234" x 600) . "!",
);

my @valid_slugs = (
    "perl-rs-bench",
    "hello-world-2026",
    "fast-dfa-engine",
);
my @bad_slugs = (
    ("aabbccdd" x 600) . "#",
    ("xxyyzz" x 800) . "!",
);

my $ok = 0;
my $fail = 0;

for my $s (@valid_paths, @bad_paths) {
    if ($s =~ /^([a-z0-9]+\/?[a-z0-9]+)+$/) { $ok++ } else { $fail++ }
}
for my $s (@valid_tokens, @bad_tokens) {
    if ($s =~ /^([a-z0-9]+ ?[a-z0-9]+)+$/) { $ok++ } else { $fail++ }
}
for my $s (@valid_slugs, @bad_slugs) {
    if ($s =~ /^([a-z0-9]+-?[a-z0-9]+)+$/) { $ok++ } else { $fail++ }
}

print "stage=12 checked=", ($ok + $fail), " ok=$ok fail=$fail\n";
