#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ReDoS nested-quantifier URL slug validator on 4,000-char near-matches
use strict;
use warnings;

# Classic Perl 5 NFA explodes exponentially (TIMEOUT); perlrs Tier-1 DFA runs O(n)!
my @valid = ("hello-world", "perl-runtime-fast", "aa-bb-cc-dd", ("abc-" x 20) . "end");
my @bombs = (("a" x 1500) . "!", ("a" x 3000) . "!", ("a" x 4000) . "!");

my ($ok_v, $ok_b) = (0, 0);
for my $s (@valid) { $ok_v++ if $s =~ /^([a-z]+-?[a-z]+)+$/; }
for my $s (@bombs) { $ok_b++ if $s !~ /^([a-z]+-?[a-z]+)+$/; }

print "1..4\n";
print($ok_v == 4 ? "ok 1 - all 4 valid slugs matched\n" : "not ok 1 - ok_v=$ok_v\n");
print($ok_b == 3 ? "ok 2 - all 3 ReDoS near-match bombs rejected in O(n)\n" : "not ok 2\n");
my $huge = ("xyz" x 1500) . "!";
print(($huge !~ /^([a-z]+-?[a-z]+)+$/) ? "ok 3 - 4501-char slug bomb rejected linearly\n" : "not ok 3\n");
print(("good-slug-ok" =~ /^([a-z]+-?[a-z]+)+$/) ? "ok 4 - post-bomb valid match intact\n" : "not ok 4\n");
