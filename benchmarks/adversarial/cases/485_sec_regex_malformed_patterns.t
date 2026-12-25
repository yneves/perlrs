#!/usr/bin/env perl
# META: module=security class=parity title=hostile and malformed regex patterns fail cleanly in eval without crashing
use strict;
use warnings;

print "1..6\n";
my @bad_pats = (
    '(unclosed',
    '[a-z',
    '*invalid',
    '((abc)',
    '+badquant',
    '\\k<nonexistent>',
);
my $i = 0;
for my $p (@bad_pats) {
    $i++;
    my $ok = eval { my $s = "abc"; $s =~ /$p/; 1 };
    print((!$ok && $@) ? "ok $i - malformed regex '$p' rejected in \$@\n" : "not ok $i - accepted $p\n");
}
