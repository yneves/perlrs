#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ReDoS substitution s/// and path-segment validator on 5,000-char bombs
use strict;
use warnings;

my $s1 = ("abcd" x 1250) . "!";
my $s2 = ("seg1" x 1250) . "?";
my $good = "api/v1/users/profile";

my $m_good = ($good =~ /^([a-z0-9]+\/?[a-z0-9]+)+$/) ? 1 : 0;
my $m_bad1 = ($s1   =~ /^([a-z0-9]+\/?[a-z0-9]+)+$/) ? 1 : 0;
my $m_bad2 = ($s2   =~ /^([a-z0-9]+\/?[a-z0-9]+)+$/) ? 1 : 0;

my $sub_str = ("a" x 4000) . "!";
my $cnt = ($sub_str =~ s/^([a-z]+)+$/REPLACED/);

print "1..4\n";
print($m_good == 1 ? "ok 1 - valid slash path matched\n" : "not ok 1\n");
print($m_bad1 == 0 && $m_bad2 == 0 ? "ok 2 - 5000-char path ReDoS bombs rejected\n" : "not ok 2\n");
print(!$cnt && length($sub_str) == 4001 ? "ok 3 - s/^([a-z]+)+\$/ on 4001-char bomb finished O(n)\n" : "not ok 3\n");
my $ok_s = "hello";
$ok_s =~ s/^([a-z]+)+$/DONE/;
print($ok_s eq "DONE" ? "ok 4 - valid substitution still replaces\n" : "not ok 4\n");
