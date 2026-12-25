#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=10,000-char JSON/JWT dotted path and snake_case ReDoS gauntlet
use strict;
use warnings;

my @valid = ("user.profile.email", "eyJhbGci.eyJzdWIi.SflKxwRJ", "order_item_unit_price");
my @bombs = (("jsonkey123" x 1000) . "!", ("jwttoken99" x 1000) . "?", ("fieldval77" x 1000) . "#");

my ($v_ok, $b_rej) = (0, 0);
$v_ok++ if $valid[0] =~ /^([A-Za-z0-9]+\.?[A-Za-z0-9]+)+$/;
$v_ok++ if $valid[1] =~ /^([A-Za-z0-9]+\.?[A-Za-z0-9]+)+$/;
$v_ok++ if $valid[2] =~ /^([A-Za-z0-9]+_?[A-Za-z0-9]+)+$/;

for my $b (@bombs) {
    $b_rej++ if $b !~ /^([A-Za-z0-9]+\.?[A-Za-z0-9]+)+$/;
    $b_rej++ if $b !~ /^([A-Za-z0-9]+_?[A-Za-z0-9]+)+$/;
}

print "1..4\n";
print($v_ok == 3 ? "ok 1 - valid JSON/JWT/snake_case keys matched\n" : "not ok 1\n");
print($b_rej == 6 ? "ok 2 - all 6 10k-char ReDoS bombs rejected\n" : "not ok 2\n");
print(length($bombs[0]) == 10001 ? "ok 3 - verified 10,001-char payload length\n" : "not ok 3\n");
print(("aa.bb.cc" =~ /^([A-Za-z0-9]+\.?[A-Za-z0-9]+)+$/) ? "ok 4 - post-gauntlet matching intact\n" : "not ok 4\n");
