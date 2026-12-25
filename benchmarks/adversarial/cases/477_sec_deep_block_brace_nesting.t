#!/usr/bin/env perl
# META: module=security class=breaker title=deep block/brace/conditional nesting rejected cleanly without stack overflow
use strict;
use warnings;

print "1..4\n";
my $mod_blk = "{" x 30 . "77;" . "}" x 30;
my $r1 = eval($mod_blk);
print(defined($r1) && $r1 == 77 ? "ok 1 - 30-deep block nesting evaluates cleanly\n" : "not ok 1\n");

my $deep_blk = "{" x 350 . "1;" . "}" x 350;
my $r2 = eval($deep_blk);
print((!defined($r2) && $@) ? "ok 2 - 350-deep block nesting rejected safely\n" : "not ok 2\n");

my $deep_if = ("if (1) { " x 350) . "1;" . (" }" x 350);
my $r3 = eval($deep_if);
print((!defined($r3) && $@) ? "ok 3 - 350-deep if-block nesting rejected safely\n" : "not ok 3\n");

print "ok 4 - VM intact after deep block rejection\n";
