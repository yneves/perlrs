use strict;
use warnings;

# Stage 23 — Cliff #16 (10,000-Char Multi-Field JSON/Log/JWT ReDoS Bomb):
# 3 realistic validators (dotted JSON/JWT path, kebab header, snake_case
# identifier) tested on 4 valid strings and 4 10,000-char adversarial
# near-matches (24 total checks). Classic Perl 5 hangs (TIMEOUT); perlrs DFA finishes in ~22 ms.

my @valid = (
    "user.profile.email",
    "eyjhbGci.eyJzdWIi.SflKxwRJ",
    "x-trace-parent-id",
    "order_item_unit_price",
);
my @bombs = (
    ("jsonkey123" x 1000) . "!",
    ("jwttoken99" x 1000) . "?",
    ("tracehdr42" x 1000) . "@",
    ("fieldval77" x 1000) . "#",
);

my ($ok, $fail) = (0, 0);
for my $s (@valid, @bombs) {
    if ($s =~ /^([A-Za-z0-9]+\.?[A-Za-z0-9]+)+$/)  { $ok++ } else { $fail++ }
    if ($s =~ /^([A-Za-z0-9]+-?[A-Za-z0-9]+)+$/)   { $ok++ } else { $fail++ }
    if ($s =~ /^([A-Za-z0-9]+_?[A-Za-z0-9]+)+$/)   { $ok++ } else { $fail++ }
}

print "stage=23 checks=", ($ok + $fail), " ok=$ok fail=$fail\n";
