#!/usr/bin/env perl
# META: module=platform class=parity title=system() list form vs shell form exit code decoding and arg safety
use strict;
use warnings;

print "1..5\n";
my $r0 = system($^X, "-e", "exit 0");
print($r0 == 0 && $? == 0 ? "ok 1 - list system exit 0\n" : "not ok 1\n");

my $r37 = system($^X, "-e", "exit 37");
print(($r37 >> 8) == 37 && ($? >> 8) == 37 ? "ok 2 - list system exit 37\n" : "not ok 2\n");

my $meta = 'ok; exit 99';
my $rsafe = system($^X, "-e", 'exit($ARGV[0] eq "ok; exit 99" ? 12 : 88)', $meta);
print(($rsafe >> 8) == 12 ? "ok 3 - list system prevents shell metacharacter injection\n" : "not ok 3\n");

my $rshell = system(qq{"$^X" -e "exit 7"});
print(($rshell >> 8) == 7 ? "ok 4 - single-string shell system exit 7\n" : "not ok 4\n");

my $r1 = system($^X, "-e", 'exit(scalar(@ARGV))', "x", "y", "z", "w");
print(($r1 >> 8) == 4 ? "ok 5 - list system passes exact argv count\n" : "not ok 5\n");
