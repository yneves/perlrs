#!/usr/bin/env perl
# META: module=stdlib class=parity title=re is_regexp and Unicode::UCD version and inversion map metadata
use strict;
use warnings;

use re qw(is_regexp);
use Unicode::UCD;

print "1..5\n";
my $rx = qr/foo\d+/i;
print(is_regexp($rx) && !is_regexp("foo123") ? "ok 1 - re::is_regexp distinguishes qr//\n" : "not ok 1\n");
print(!is_regexp([]) && !is_regexp({}) ? "ok 2 - re::is_regexp rejects non-regex refs\n" : "not ok 2\n");
print("FOO42" =~ $rx ? "ok 3 - compiled qr// matches case-insensitively\n" : "not ok 3\n");

my $uv = Unicode::UCD::UnicodeVersion();
print(defined($uv) && $uv =~ /^\d+\.\d+/ ? "ok 4 - Unicode::UCD::UnicodeVersion returns semver\n" : "not ok 4 - got $uv\n");

my $cf = Unicode::UCD::all_casefolds();
print(ref($cf) eq "HASH" && scalar(keys %$cf) > 50 ? "ok 5 - all_casefolds returns non-empty hash\n" : "not ok 5\n");
