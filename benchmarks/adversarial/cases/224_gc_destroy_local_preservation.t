#!/usr/bin/env perl
# META: module=gc class=parity title=DESTROY localizing $@ preserves caller exception message
use strict;
use warnings;

package SafeGuard;
our $ran = 0;
sub new { bless {}, $_[0] }
sub DESTROY {
    local $@;
    eval { die "internal_cleanup_error\n" };
    $ran++;
}

package main;
print "1..4\n";

eval {
    my $g = SafeGuard->new();
    die "primary_failure\n";
};
my $outer_err = $@;

print +($SafeGuard::ran == 1 ? "ok 1" : "not ok 1"), " - SafeGuard DESTROY executed during unwind\n";
print +($outer_err eq "primary_failure\n" ? "ok 2" : "not ok 2"), " - primary exception preserved when DESTROY localizes \$@\n";

$@ = "preexisting";
{
    my $g2 = SafeGuard->new();
}
print +($SafeGuard::ran == 2 ? "ok 3" : "not ok 3"), " - second SafeGuard DESTROY ran\n";
print +($@ eq "preexisting" ? "ok 4" : "not ok 4"), " - preexisting \$@ untouched by localized DESTROY\n";
