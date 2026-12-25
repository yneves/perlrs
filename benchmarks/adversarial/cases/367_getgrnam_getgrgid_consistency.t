#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=getgrgid and getgrnam list/scalar round-trip consistency
use strict;
use warnings;

print "1..5\n";
my $gid = $( + 0;
my $gname = scalar getgrgid($gid);
print(defined($gname) && length($gname) > 0 ? "ok 1 - scalar getgrgid returns group name\n" : "not ok 1\n");

my @gr_gid = getgrgid($gid);
print(@gr_gid >= 3 && $gr_gid[0] eq $gname && $gr_gid[2] == $gid ? "ok 2 - list getgrgid matches name and gid\n" : "not ok 2\n");

my @gr_nam = getgrnam($gname);
print(@gr_nam >= 3 && $gr_nam[2] == $gid ? "ok 3 - getgrnam round-trips gid\n" : "not ok 3\n");

my $gid_sc = scalar getgrnam($gname);
print(defined($gid_sc) && $gid_sc == $gid ? "ok 4 - scalar getgrnam returns numeric gid\n" : "not ok 4\n");

my @none = getgrnam("__perlrs_no_such_group_99999__");
print(@none == 0 && !defined(scalar getgrnam("__perlrs_no_such_group_99999__"))
    ? "ok 5 - nonexistent group returns empty list / undef\n" : "not ok 5\n");
