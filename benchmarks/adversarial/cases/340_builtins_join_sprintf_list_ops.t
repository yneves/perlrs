#!/usr/bin/env perl
# META: module=builtins class=parity title=join edge cases (empty/single/UTF-8) and wantarray list/scalar/void dispatch
use strict;
use warnings;
use utf8;

print "1..5\n";

print +(join(",", ()) eq "" && join(",", "only") eq "only" ? "ok 1" : "not ok 1"), " - join handles empty and single-element lists\n";
print +(join("", "a", "b", "c") eq "abc" && join("—", "α", "β", "γ") eq "α—β—γ" ? "ok 2" : "not ok 2"), " - join handles empty separator and UTF-8 em-dash\n";

sub ctx_probe {
    my $w = wantarray;
    return "VOID"   if !defined $w;
    return ("L", 2) if $w;
    return "SCALAR";
}

my $void_ok = 0;
sub void_tracker {
    $void_ok = 1 if !defined wantarray;
    return 123;
}
void_tracker();
my $sc = ctx_probe();
my @ls = ctx_probe();

print +($void_ok == 1 ? "ok 3" : "not ok 3"), " - wantarray returns undef in void context\n";
print +($sc eq "SCALAR" ? "ok 4" : "not ok 4"), " - wantarray returns false in scalar context\n";
print +(join(":", @ls) eq "L:2" ? "ok 5" : "not ok 5"), " - wantarray returns true in list context\n";
