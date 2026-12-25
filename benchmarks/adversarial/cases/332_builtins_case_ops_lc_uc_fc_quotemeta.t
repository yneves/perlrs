#!/usr/bin/env perl
# META: module=builtins class=parity title=lc, uc, fc (casefold), lcfirst, ucfirst, and quotemeta on ASCII and Unicode
use strict;
use warnings;
use utf8;
use feature 'fc';

print "1..6\n";

print +(lc("HeLLo Ω") eq "hello ω" && uc("HeLLo ω") eq "HELLO Ω" ? "ok 1" : "not ok 1"), " - lc and uc handle ASCII and Greek Unicode\n";
print +(ucfirst("perlrs") eq "Perlrs" && lcfirst("PERLRS") eq "pERLRS" ? "ok 2" : "not ok 2"), " - ucfirst and lcfirst transform first char only\n";
print +(fc("Straße") eq "strasse" && fc("STRASSE") eq "strasse" ? "ok 3" : "not ok 3"), " - fc() folds sharp-s and SS identically\n";
print +(fc("ﬁle") eq "file" && fc("Σ") eq fc("ς") ? "ok 4" : "not ok 4"), " - fc() folds fi ligature and Greek sigma variants\n";

my $qm = quotemeta('a.b+c*d?e[f](g)$h^i');
print +($qm eq 'a\.b\+c\*d\?e\[f\]\(g\)\$h\^i' ? "ok 5" : "not ok 5"), " - quotemeta escapes all regex metacharacters\n";
print +('a.b+c*d?e[f](g)$h^i' =~ /^$qm$/ ? "ok 6" : "not ok 6"), " - quotemeta output matches original string literally\n";
