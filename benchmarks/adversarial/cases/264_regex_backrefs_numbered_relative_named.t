#!/usr/bin/env perl
# META: module=regex_engine class=parity title=Numbered \1, relative \g{-1}, named \k<name>, and /i backrefs
use strict;
use warnings;

print "1..6\n";

print +("the the quick" =~ /\b(\w+)\s+\1\b/ && $1 eq "the" ? "ok 1" : "not ok 1"), " - numbered backref \\1 finds doubled word\n";
print +("abccba" =~ /^(.)(.)(.)\3\2\1$/ ? "ok 2" : "not ok 2"), " - palindrome matched with \\3\\2\\1\n";
print +("x-foo-foo" =~ /^([a-z])-(\w+)-\g{-1}$/ && $2 eq "foo" ? "ok 3" : "not ok 3"), " - relative backref \\g{-1} matches previous group\n";
print +("<b>hello</b>" =~ /^<(?<tag>[a-z]+)>([^<]+)<\/\k<tag>>$/ && $+{tag} eq "b" ? "ok 4" : "not ok 4"), " - named backref \\k<tag> matches HTML tag\n";
print +("<b>hello</i>" !~ /^<(?<tag>[a-z]+)>([^<]+)<\/\k<tag>>$/ ? "ok 5" : "not ok 5"), " - mismatched tag rejected by \\k<tag>\n";
print +("Foo-fOO" =~ /^(\w+)-\1$/i ? "ok 6" : "not ok 6"), " - case-insensitive backref /i matches mixed case\n";
