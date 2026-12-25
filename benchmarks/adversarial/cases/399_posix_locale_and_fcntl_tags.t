#!/usr/bin/env perl
# META: module=stdlib class=parity title=POSIX :locale_h setlocale and :fcntl_h constants
use strict;
use warnings;

use POSIX qw(:locale_h :fcntl_h);

print "1..5\n";
my $cur = setlocale(LC_CTYPE);
print(defined($cur) && length($cur) > 0 ? "ok 1 - setlocale(LC_CTYPE) queries active locale\n" : "not ok 1\n");

my $c_loc = setlocale(LC_NUMERIC, "C");
print(defined($c_loc) && $c_loc eq "C" ? "ok 2 - setlocale(LC_NUMERIC, C) succeeds\n" : "not ok 2\n");

print(sprintf("%.2f", 1.5) eq "1.50" ? "ok 3 - C locale uses dot decimal separator\n" : "not ok 3\n");
print((O_RDONLY == 0 && O_WRONLY > 0 && O_RDWR > 0 && O_CREAT > 0) ? "ok 4 - POSIX :fcntl_h open flags valid\n" : "not ok 4\n");
print((SEEK_SET == 0 && SEEK_CUR == 1 && SEEK_END == 2) ? "ok 5 - POSIX :fcntl_h SEEK constants valid\n" : "not ok 5\n");
