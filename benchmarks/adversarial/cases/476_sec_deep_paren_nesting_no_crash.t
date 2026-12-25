#!/usr/bin/env perl
# META: module=security class=breaker title=deep expression parenthesis nesting rejected cleanly without SIGSEGV
use strict;
use warnings;

print "1..4\n";
my $r1 = eval("(" x 40 . "42" . ")" x 40);
print(defined($r1) && $r1 == 42 ? "ok 1 - moderate 40-deep parens evaluate to 42\n" : "not ok 1\n");

my $deep = "(" x 400 . "1" . ")" x 400;
my $ok2 = eval($deep);
print((!defined($ok2) && $@) ? "ok 2 - 400-deep paren nesting rejected safely in \$@\n" : "not ok 2\n");

my $deeper = "[" x 400 . "1" . "]" x 400;
my $ok3 = eval($deeper);
print((!defined($ok3) && $@) ? "ok 3 - 400-deep arrayref nesting rejected safely\n" : "not ok 3\n");

print "ok 4 - interpreter survived extreme nesting without SIGSEGV/SIGABRT\n";
