#!/usr/bin/env perl
# META: module=regex_vm class=parity title=Dynamic variable interpolation with \Q...\E inside hot loop without stale cache
use strict;
use warnings;

print "1..4\n";

my @needles = ('a+b', 'c*d', 'e?f', '[g]', '(h|i)', '$10.00', '^start$', 'x\\y');
my $matched = 0;
my $false_pos = 0;

for my $n (@needles) {
    my $good = "before $n after";
    my $bad  = "before DIFFERENT after";
    $matched++   if $good =~ /\Q$n\E/;
    $false_pos++ if $bad  =~ /\Q$n\E/;
}

print +($matched == scalar(@needles) ? "ok 1" : "not ok 1"), " - all metacharacter needles matched literally\n";
print +($false_pos == 0 ? "ok 2" : "not ok 2"), " - zero false positives across changing interpolated patterns\n";

my $alt_hits = 0;
for my $k (qw(alpha beta gamma delta)) {
    $alt_hits++ if "key=$k;" =~ /key=($k);/ && $1 eq $k;
}
print +($alt_hits == 4 ? "ok 3" : "not ok 3"), " - loop re-interpolated fresh pattern each iteration\n";

my $dyn = "bar";
print +("foobar" =~ /foo$dyn/ && "foobaz" !~ /foo$dyn/ ? "ok 4" : "not ok 4"), " - dynamic suffix interpolation accurate\n";
