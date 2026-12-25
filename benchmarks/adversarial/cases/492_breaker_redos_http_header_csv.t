#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ReDoS multi-validator HTTP header & CSV token 6,000-char bombs
use strict;
use warnings;

my @good_hdr = ("x-request-id-1234", "content_type_v2", "alpha beta gamma");
my @bombs    = (("hdrvalue" x 750) . "!", ("tokendat" x 750) . "@", ("csvfield" x 750) . "#");

my ($ok, $rej) = (0, 0);
$ok++ if $good_hdr[0] =~ /^([a-z0-9]+-?[a-z0-9]+)+$/;
$ok++ if $good_hdr[1] =~ /^([a-z0-9]+_?[a-z0-9]+)+$/;
$ok++ if $good_hdr[2] =~ /^([a-z0-9]+ ?[a-z0-9]+)+$/;

for my $b (@bombs) {
    $rej++ if $b !~ /^([a-z0-9]+-?[a-z0-9]+)+$/;
    $rej++ if $b !~ /^([a-z0-9]+_?[a-z0-9]+)+$/;
    $rej++ if $b !~ /^([a-z0-9]+ ?[a-z0-9]+)+$/;
}

print "1..4\n";
print($ok == 3 ? "ok 1 - all 3 valid HTTP/CSV tokens matched\n" : "not ok 1\n");
print($rej == 9 ? "ok 2 - all 9 6000-char ReDoS checks rejected linearly\n" : "not ok 2\n");
print(("aa-bb-cc" =~ /^([a-z0-9]+-?[a-z0-9]+)+$/) ? "ok 3 - regex cache healthy\n" : "not ok 3\n");
print((("z" x 6000 . "!") !~ /^([a-z0-9]+_?[a-z0-9]+)+$/) ? "ok 4 - final 6001-char bomb rejected\n" : "not ok 4\n");
