#!/usr/bin/env perl
# META: module=security class=parity title=taint blocking across concat/sprintf/join/hash values and clean computation
use strict;
use warnings;

print "1..5\n";
open my $fh, "-|", $^X, "-T", "-e", '
    my $t = $ARGV[0];
    my $c1 = "prefix_" . $t;
    my $c2 = sprintf("fmt_%s", $t);
    my $c3 = join("-", "a", $t, "b");
    my %h  = (k => $t);
    my @res;
    for my $v ($c1, $c2, $c3, $h{k}) {
        eval { unlink $v };
        push @res, ($@ =~ /Insecure dependency/ ? "T" : "U");
    }
    my $calc = 21 * 2;
    push @res, ($calc == 42 ? "OK" : "ERR");
    print join(",", @res), "\n";
', "12345" or die $!;
my $out = do { local $/; <$fh> }; close $fh;
$out = "" unless defined $out;
chomp $out;
my @r = split /,/, $out;

print(($? >> 8) == 0 ? "ok 1 - -T sandbox child exited 0\n" : "not ok 1\n");
print(($r[0] // "") eq "T" ? "ok 2 - taint blocked unlink on concatenated string\n" : "not ok 2 - [$out]\n");
print(($r[1] // "") eq "T" ? "ok 3 - taint blocked unlink on sprintf string\n" : "not ok 3\n");
print(($r[2] // "") eq "T" && ($r[3] // "") eq "T" ? "ok 4 - taint blocked unlink on join and hash value\n" : "not ok 4\n");
print(($r[4] // "") eq "OK" ? "ok 5 - pure computation succeeds under -T\n" : "not ok 5\n");
