#!/usr/bin/env perl
# META: module=platform class=parity title=3-arg open '+>', undef creates anonymous unlinked temp filehandle
use strict;
use warnings;

print "1..4\n";
open(my $fh, "+>", undef) or die "anon open: $!";
print(defined(fileno($fh)) && fileno($fh) >= 0 ? "ok 1 - anonymous temp handle has real OS fd\n" : "not ok 1\n");

print $fh "secret_temp_payload\n12345\n";
seek($fh, 0, 0) or die "seek: $!";
my @lines = <$fh>;
print(@lines == 2 && $lines[0] eq "secret_temp_payload\n" && $lines[1] eq "12345\n"
    ? "ok 2 - write, rewind, and read back exact\n" : "not ok 2\n");

truncate($fh, 6) or die "truncate: $!";
seek($fh, 0, 0);
my $short = do { local $/; <$fh> };
print($short eq "secret" ? "ok 3 - truncate works on anonymous temp handle\n" : "not ok 3\n");
print(close($fh) ? "ok 4 - close releases anonymous temp file cleanly\n" : "not ok 4\n");
