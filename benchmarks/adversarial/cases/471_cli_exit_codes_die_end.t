#!/usr/bin/env perl
# META: module=cli class=parity title=exit codes, die non-zero status, and END { $? = N } override
use strict;
use warnings;

print "1..5\n";
system($^X, "-e", "exit 0");
print(($? >> 8) == 0 ? "ok 1 - exit 0 yields 0\n" : "not ok 1\n");

system($^X, "-e", "exit 73");
print(($? >> 8) == 73 ? "ok 2 - exit 73 yields 73\n" : "not ok 2\n");

my $d = qx("$^X" -e 'die "boom\n"' 2>&1);
print(($? >> 8) != 0 && $d eq "boom\n" ? "ok 3 - die exits non-zero with message\n" : "not ok 3\n");

system($^X, "-e", 'END { $? = 19 } exit 0');
print(($? >> 8) == 19 ? "ok 4 - END { \$? = 19 } overrides exit 0\n" : "not ok 4 - rc=" . ($? >> 8) . "\n");

system($^X, "-e", 'END { $? = 0 } die "soft\n" 2>/dev/null');
# Avoid shell; test END overriding die via list form
open my $fh, "-|", $^X, "-e", 'BEGIN { open STDERR, ">", "/dev/null" } END { $? = 29 } die "x\n"' or die $!;
my $ignore = do { local $/; <$fh> }; close $fh;
print(($? >> 8) == 29 ? "ok 5 - END { \$? = 29 } overrides die exit code\n" : "not ok 5 - rc=" . ($? >> 8) . "\n");
