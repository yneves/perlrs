#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=getpwuid and getpwnam list/scalar round-trip consistency
use strict;
use warnings;

print "1..6\n";
my $uname = scalar getpwuid($<);
print(defined($uname) && length($uname) > 0 ? "ok 1 - scalar getpwuid($<) returns username\n" : "not ok 1\n");

my @pw_uid = getpwuid($<);
print(@pw_uid >= 8 && $pw_uid[0] eq $uname && $pw_uid[2] == $< ? "ok 2 - list getpwuid matches name and uid\n" : "not ok 2\n");

my @pw_nam = getpwnam($uname);
print(@pw_nam >= 8 && $pw_nam[2] == $< && $pw_nam[3] == $pw_uid[3] ? "ok 3 - getpwnam round-trips uid and gid\n" : "not ok 3\n");

my $uid_scalar = scalar getpwnam($uname);
print(defined($uid_scalar) && $uid_scalar == $< ? "ok 4 - scalar getpwnam returns numeric uid\n" : "not ok 4\n");

print(defined($pw_nam[7]) && length($pw_nam[7]) > 0 ? "ok 5 - home directory field populated\n" : "not ok 5\n");

my @missing = getpwnam("__perlrs_no_such_user_99999__");
print(@missing == 0 && !defined(scalar getpwnam("__perlrs_no_such_user_99999__"))
    ? "ok 6 - nonexistent user returns empty list / undef\n" : "not ok 6\n");
