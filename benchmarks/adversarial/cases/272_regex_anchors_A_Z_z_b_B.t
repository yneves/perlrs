#!/usr/bin/env perl
# META: module=regex_engine class=parity title=String anchors \A \Z \z vs ^ $ under /m and \b \B boundaries
use strict;
use warnings;

print "1..6\n";

my $s = "line1\nline2\n";
print +($s =~ /\Aline1/m && $s !~ /\Aline2/m ? "ok 1" : "not ok 1"), " - \\A anchors strictly to string start even under /m\n";
print +($s =~ /line2\Z/ && $s !~ /line2\z/ ? "ok 2" : "not ok 2"), " - \\Z allows trailing newline while \\z forbids it\n";
print +($s =~ /line2\n\z/ ? "ok 3" : "not ok 3"), " - \\z matches absolute end after trailing newline\n";
print +("cat scatter bobcat" =~ /\bcat\b/ && $& eq "cat" ? "ok 4" : "not ok 4"), " - \\b matches standalone word cat\n";

my @inner = ("cat scatter bobcat" =~ /\Bcat\B/g);
print +(scalar(@inner) == 1 ? "ok 5" : "not ok 5"), " - \\B matches only interior cat in scatter\n";
print +("foo_bar" =~ /\bfoo_bar\b/ && "foo_bar" !~ /\bfoo\b/ ? "ok 6" : "not ok 6"), " - underscore is a word character for \\b\n";
