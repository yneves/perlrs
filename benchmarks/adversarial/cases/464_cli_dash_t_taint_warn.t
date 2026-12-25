#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -t taint warning mode emits warning without aborting execution
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $missing = "$dir/not_here_t464";

my $out = qx("$^X" -t -e 'unlink \$ARGV[0]; print "CONTINUED_AFTER_WARN\n"' "$missing" 2>&1);
my $rc = $? >> 8;

print "1..3\n";
print($rc == 0 ? "ok 1 - -t exited 0 instead of dying\n" : "not ok 1 - rc=$rc\n");
print($out =~ /Insecure dependency.*-t/i ? "ok 2 - emitted taint warning for -t switch\n" : "not ok 2 - [$out]\n");
print($out =~ /CONTINUED_AFTER_WARN/ ? "ok 3 - script continued after taint warning\n" : "not ok 3\n");
