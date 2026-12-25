#!/usr/bin/env perl
# META: module=builtins class=parity title=defined, undef, scalar(), and ref() across all reference types
use strict;
use warnings;

print "1..5\n";

my $sv = 1;
my $sr = \$sv;
my $rr = \$sr;
my $ar = [1, 2];
my $hr = { a => 1 };
my $cr = sub { 1 };
my $qr = qr/abc/;
my $ob = bless {}, "MyType";

print +(ref($sv) eq "" && ref($sr) eq "SCALAR" && ref($rr) eq "REF" ? "ok 1" : "not ok 1"), " - ref() distinguishes plain, SCALAR, and REF\n";
print +(ref($ar) eq "ARRAY" && ref($hr) eq "HASH" && ref($cr) eq "CODE" ? "ok 2" : "not ok 2"), " - ref() reports ARRAY, HASH, CODE\n";
print +(ref($qr) eq "Regexp" && ref($ob) eq "MyType" ? "ok 3" : "not ok 3"), " - ref() reports Regexp and blessed package name\n";

my $u = undef;
print +(!defined($u) && defined("") && defined(0) ? "ok 4" : "not ok 4"), " - defined() is false for undef and true for empty string and 0\n";

my @three = (10, 20, 30);
print +(scalar(@three) == 3 && scalar(reverse "abc") eq "cba" ? "ok 5" : "not ok 5"), " - scalar() forces scalar context on arrays and expressions\n";
