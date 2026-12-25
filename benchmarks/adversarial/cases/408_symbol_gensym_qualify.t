#!/usr/bin/env perl
# META: module=stdlib class=parity title=Symbol gensym anonymous globs, qualify, and qualify_to_ref
use strict;
use warnings;

use Symbol qw(gensym qualify qualify_to_ref);

print "1..6\n";
my $g1 = gensym();
my $g2 = gensym();
print(ref($g1) eq "GLOB" && ref($g2) eq "GLOB" && $g1 != $g2 ? "ok 1 - gensym creates distinct anonymous globs\n" : "not ok 1\n");

open($g1, "<", \"hello_gensym") or die $!;
my $line = <$g1>;
close($g1);
print($line eq "hello_gensym" ? "ok 2 - gensym works as lexical filehandle\n" : "not ok 2\n");

print(qualify("foo", "MyPkg") eq "MyPkg::foo" ? "ok 3 - qualify prepends package\n" : "not ok 3\n");
print(qualify("Other::bar", "MyPkg") eq "Other::bar" ? "ok 4 - qualify preserves already-qualified name\n" : "not ok 4\n");

my $qref = qualify_to_ref("baz", "SymTestPkg");
print(ref($qref) eq "GLOB" ? "ok 5 - qualify_to_ref returns globref\n" : "not ok 5\n");

print(qualify("local_sym") eq "main::local_sym" ? "ok 6 - qualify defaults to current package main\n" : "not ok 6\n");
