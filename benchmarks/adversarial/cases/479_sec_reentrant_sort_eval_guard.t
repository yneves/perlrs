#!/usr/bin/env perl
# META: module=security class=parity title=re-entrant sort inside sort, nested s///e, and eval exception unwinding
use strict;
use warnings;

print "1..5\n";
# Nested sort inside sort comparator
my @groups = ([3,1,2], [9,7,8], [6,4,5]);
my @sorted = sort {
    my ($ga, $gb) = ($a, $b);
    my @sa = sort { $a <=> $b } @$ga;
    my @sb = sort { $a <=> $b } @$gb;
    $sa[0] <=> $sb[0]
} @groups;
print(join(",", map { $_->[0] } @sorted) eq "3,6,9" ? "ok 1 - re-entrant sort inside comparator sorted groups cleanly\n" : "not ok 1\n");

# Nested s///e calling s///e
sub inner_sub {
    my ($t) = @_;
    $t =~ s/(\d+)/$1 * 2/ge;
    return $t;
}
my $txt = "a10 b20 c30";
$txt =~ s/([a-z]\d+)/inner_sub($1)/ge;
print($txt eq "a20 b40 c60" ? "ok 2 - re-entrant s///ge inside s///ge\n" : "not ok 2 - [$txt]\n");

# Exception thrown inside sort comparator caught cleanly
my @bad_sort = (1, 2, 3, 4);
eval {
    my @x = sort { die "SORT_ABORT\n" if $a == 2 || $b == 2; $a <=> $b } @bad_sort;
};
print($@ eq "SORT_ABORT\n" ? "ok 3 - die inside sort unwound cleanly\n" : "not ok 3\n");

# Post-unwind sort still works
my @ok_sort = sort { $b <=> $a } (1, 4, 2, 3);
print(join(",", @ok_sort) eq "4,3,2,1" ? "ok 4 - subsequent sort unaffected after unwind\n" : "not ok 4\n");

# Nested eval inside s///e
my $e_str = "x=2+3 y=4*5";
$e_str =~ s/(\d+[+*]\d+)/eval $1/ge;
print($e_str eq "x=5 y=20" ? "ok 5 - eval inside s///ge\n" : "not ok 5 - [$e_str]\n");
