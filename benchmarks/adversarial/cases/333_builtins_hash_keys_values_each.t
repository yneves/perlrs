#!/usr/bin/env perl
# META: module=builtins class=parity title=Hash keys, values, each iteration, iterator reset, and safe delete during each
use strict;
use warnings;

print "1..5\n";

my %h = ( a => 10, b => 20, c => 30, d => 40 );
print +(scalar(keys %h) == 4 && scalar(values %h) == 4 ? "ok 1" : "not ok 1"), " - scalar keys and values both equal 4\n";

my $vsum = 0;
$vsum += $_ for values %h;
print +($vsum == 100 ? "ok 2" : "not ok 2"), " - values sum == 100\n";

# Partial each followed by keys reset
my ($k1, $v1) = each %h;
my $cnt_reset = keys %h;
my %seen;
while (my ($k, $v) = each %h) {
    $seen{$k} = $v;
}
print +(defined($k1) && $cnt_reset == 4 && scalar(keys %seen) == 4 ? "ok 3" : "not ok 3"), " - keys() resets hash iterator for complete each traversal\n";

# Safe snapshot deletion of matching entries
for my $k (keys %h) {
    delete $h{$k} if $h{$k} >= 30;
}
print +(join(",", sort keys %h) eq "a,b" ? "ok 4" : "not ok 4"), " - filtered key deletion leaves exact remaining keys\n";

my %empty_h;
my @ek = keys %empty_h;
print +(scalar(@ek) == 0 ? "ok 5" : "not ok 5"), " - keys on empty hash returns empty list\n";
