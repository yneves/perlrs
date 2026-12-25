#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -c syntax check runs BEGIN, skips runtime body, rejects syntax errors
use strict;
use warnings;

print "1..5\n";
open my $fh1, "-|", $^X, "-c", "-e", 'BEGIN { print "IN_BEGIN\n" } print "RUNTIME_SHOULD_NOT_RUN\n"; my $x = 1 + 2;' or die $!;
my $o1 = do { local $/; <$fh1> };
close $fh1;
print(($? >> 8) == 0 ? "ok 1 - valid code passes -c with exit 0\n" : "not ok 1\n");
print($o1 =~ /IN_BEGIN/ ? "ok 2 - BEGIN block executed during -c\n" : "not ok 2\n");
print($o1 !~ /RUNTIME_SHOULD_NOT_RUN/ ? "ok 3 - runtime body skipped under -c\n" : "not ok 3\n");

my $err_out = qx["$^X" -c -e 'my \$x = 1;' 2>&1];
print($err_out =~ /syntax OK/ ? "ok 4 - -c reports 'syntax OK'\n" : "not ok 4 - [$err_out]\n");

my $bad_out = qx["$^X" -c -e 'sub broken { if (1' 2>&1];
print(($? >> 8) != 0 ? "ok 5 - invalid syntax fails -c with non-zero exit\n" : "not ok 5\n");
