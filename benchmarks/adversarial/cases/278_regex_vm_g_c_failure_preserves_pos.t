#!/usr/bin/env perl
# META: module=regex_vm class=parity title=/gc preserves pos() on mismatch while bare /g resets pos()
use strict;
use warnings;

print "1..5\n";

my $s = "abc123def";
$s =~ /[a-z]+/g;
print +(pos($s) == 3 ? "ok 1" : "not ok 1"), " - initial /g sets pos to 3\n";

my $m_c = ($s =~ /\G[a-z]+/gc);
print +(!$m_c && defined(pos($s)) && pos($s) == 3 ? "ok 2" : "not ok 2"), " - failed /gc preserves pos == 3\n";

$s =~ /\G(\d+)/gc;
print +($1 eq "123" && pos($s) == 6 ? "ok 3" : "not ok 3"), " - subsequent /gc advances from preserved pos to 6\n";

my $m_noc = ($s =~ /\G\d+/g);
print +(!$m_noc && !defined(pos($s)) ? "ok 4" : "not ok 4"), " - failed /g without /c resets pos to undef\n";

$s =~ /(\w+)/g;
print +($1 eq "abc123def" && pos($s) == 9 ? "ok 5" : "not ok 5"), " - next /g restarts from offset 0 after reset\n";
