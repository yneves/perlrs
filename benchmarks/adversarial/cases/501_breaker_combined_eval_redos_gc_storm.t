#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=combined eval-compiled ReDoS validators + 150k cyclic GC churn storm
use strict;
use warnings;

my $validator_src = q{
    sub {
        my ($s) = @_;
        return ($s =~ /^([a-z0-9]+-?[a-z0-9]+)+$/) ? 1 : 0;
    }
};
my $check = eval $validator_src;
die "eval failed: $@" if $@;

my $valid_ok = $check->("service-api-v2-prod");
my $bomb_rej = 0;
for my $len (1000, 2500, 4000) {
    my $bomb = ("a" x $len) . "!";
    $bomb_rej++ unless $check->($bomb);
}

my $acc = 0;
for (my $i = 0; $i < 150_000; $i++) {
    my $a = { id => $i, data => "E" x 512 };
    my $b = { back => $a, data => "F" x 512 };
    $a->{fwd} = $b;
    $acc += ($i & 1);
}

print "1..4\n";
print($valid_ok == 1 ? "ok 1 - eval-compiled validator accepted valid slug\n" : "not ok 1\n");
print($bomb_rej == 3 ? "ok 2 - eval-compiled validator rejected 3 ReDoS bombs in O(n)\n" : "not ok 2\n");
print($acc == 75_000 ? "ok 3 - 150k cyclic GC storm checksum exact\n" : "not ok 3\n");
print "ok 4 - combined eval + ReDoS + GC storm survived\n";
