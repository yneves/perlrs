#!/usr/bin/env perl
# META: module=regex_engine class=breaker title=ReDoS SQL qualified identifier ^([a-z_]+\.?[a-z_]+)+$
use strict;
use warnings;

print "1..4\n";

my $re = qr/^([a-z_]+\.?[a-z_]+)+$/;
my $bad1 = ("tbl_col" x 300) . ";";
my $bad2 = ("schema" x 500) . "*";

print +("public.user_accounts.email_addr" =~ $re ? "ok 1" : "not ok 1"), " - valid SQL qualified column matches\n";
print +($bad1 !~ $re ? "ok 2" : "not ok 2"), " - 2100-char SQL bomb rejected linearly\n";
print +($bad2 !~ $re ? "ok 3" : "not ok 3"), " - 3000-char SQL bomb rejected linearly\n";
print +("id" =~ $re ? "ok 4" : "not ok 4"), " - short SQL identifier matches\n";
