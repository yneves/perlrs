#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ReDoS dotted hostname and email validator on 5,000-char near-matches
use strict;
use warnings;

# Classic Perl 5 hangs (TIMEOUT); perlrs DFA finishes in milliseconds!
my @good_hosts = ("api.prod.internal", "cdn.edge.v2.example.org", "aa.bb.cc");
my @bad_hosts  = (("host1234" x 600) . "!", ("subdom99" x 650) . "?");
my @good_email = ('alice.smith@example.com', 'dev.ops.team@corp.io');
my @bad_email  = (("user99" x 700) . "!", ("mailtest" x 650) . "@");

my ($gh, $bh, $ge, $be) = (0, 0, 0, 0);
$gh++ for grep { /^([a-z0-9]+\.?[a-z0-9]+)+$/ } @good_hosts;
$bh++ for grep { !/^([a-z0-9]+\.?[a-z0-9]+)+$/ } @bad_hosts;
$ge++ for grep { /^([a-z0-9]+\.?[a-z0-9]+)+@[a-z0-9.-]+$/ } @good_email;
$be++ for grep { !/^([a-z0-9]+\.?[a-z0-9]+)+@[a-z0-9.-]+$/ } @bad_email;

print "1..4\n";
print($gh == 3 ? "ok 1 - valid hostnames matched\n" : "not ok 1\n");
print($bh == 2 ? "ok 2 - 5000-char hostname ReDoS bombs rejected\n" : "not ok 2\n");
print($ge == 2 ? "ok 3 - valid emails matched\n" : "not ok 3\n");
print($be == 2 ? "ok 4 - 5000-char email ReDoS bombs rejected linearly\n" : "not ok 4\n");
