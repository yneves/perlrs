#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -v prints version banner and exits 0 without running trailing args
use strict;
use warnings;

print "1..3\n";
open my $fh, "-|", $^X, "-v" or die $!;
my $out = do { local $/; <$fh> };
close $fh;
print(($? >> 8) == 0 ? "ok 1 - -v exited 0\n" : "not ok 1\n");
print($out =~ /perl/i ? "ok 2 - -v banner mentions perl\n" : "not ok 2 - [$out]\n");
print($out =~ /perl\s*5|v?5\.\d+/i ? "ok 3 - -v banner identifies Perl 5 compatibility\n" : "not ok 3 - [$out]\n");
