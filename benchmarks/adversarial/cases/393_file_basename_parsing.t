#!/usr/bin/env perl
# META: module=stdlib class=parity title=File::Basename basename and dirname with suffixes and edge paths
use strict;
use warnings;

use File::Basename qw(basename dirname);

print "1..6\n";
print(basename("/usr/local/bin/perl") eq "perl" ? "ok 1 - standard basename\n" : "not ok 1\n");
print(dirname("/usr/local/bin/perl") eq "/usr/local/bin" ? "ok 2 - standard dirname\n" : "not ok 2\n");
print(basename("/path/to/archive.tar.gz") eq "archive.tar.gz" ? "ok 3 - dotted filename basename\n" : "not ok 3\n");
print(basename("/foo/bar/") eq "bar" ? "ok 4 - trailing slash stripped in basename\n" : "not ok 4\n");
print(dirname("plainfile.txt") eq "." ? "ok 5 - bare filename dirname is dot\n" : "not ok 5\n");
print(dirname("/top") eq "/" ? "ok 6 - root child dirname is /\n" : "not ok 6\n");
