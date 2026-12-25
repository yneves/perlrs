#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Positive and negative lookaheads including chained password checks
use strict;
use warnings;

print "1..6\n";

my $pw_re = qr/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?!.*\s).{8,}$/;
print +("Str0ngPass" =~ $pw_re ? "ok 1" : "not ok 1"), " - valid password passes chained lookaheads\n";
print +("weakpass1" !~ $pw_re ? "ok 2" : "not ok 2"), " - missing uppercase rejected by lookahead\n";
print +("Str0ng Pass" !~ $pw_re ? "ok 3" : "not ok 3"), " - whitespace rejected by negative lookahead\n";

my @words = ("foo1 bar2 foo3 baz" =~ /\bfoo(?=\d)/g);
print +(scalar(@words) == 2 && join(",", @words) eq "foo,foo" ? "ok 4" : "not ok 4"), " - positive lookahead does not consume digits\n";

my @no_bar = ("foobar foobaz fooqux" =~ /\bfoo(?!bar)\w+/g);
print +(join(",", @no_bar) eq "foobaz,fooqux" ? "ok 5" : "not ok 5"), " - negative lookahead filters foobar\n";

my $s = "1234567";
$s =~ s/(?<=\d)(?=(\d{3})+$)/,/g;
print +($s eq "1,234,567" ? "ok 6" : "not ok 6"), " - thousands separator via lookbehind+lookahead\n";
