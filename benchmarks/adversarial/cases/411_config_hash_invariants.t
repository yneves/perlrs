#!/usr/bin/env perl
# META: module=stdlib class=parity title=Config %Config platform metadata invariants
use strict;
use warnings;

use Config;

print "1..5\n";
print(defined($Config{osname}) && $Config{osname} eq $^O ? "ok 1 - Config{osname} matches \$^O\n" : "not ok 1\n");
print(defined($Config{ivsize}) && ($Config{ivsize} == 4 || $Config{ivsize} == 8) ? "ok 2 - ivsize is 4 or 8\n" : "not ok 2\n");
print(defined($Config{path_sep}) && length($Config{path_sep}) == 1 ? "ok 3 - path_sep is 1 char\n" : "not ok 3\n");
print(defined($Config{byteorder}) && $Config{byteorder} =~ /^[1-8]+$/ ? "ok 4 - byteorder populated\n" : "not ok 4\n");
print(defined($Config{archname}) && length($Config{archname}) > 0 ? "ok 5 - archname populated\n" : "not ok 5\n");
