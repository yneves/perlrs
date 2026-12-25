#!/usr/bin/env perl
# META: module=stdlib class=parity title=File::Temp tempfile and tempdir creation, uniqueness, and round-trip
use strict;
use warnings;

use File::Temp qw(tempfile tempdir);

print "1..5\n";
my $dir = tempdir(CLEANUP => 1);
print(-d $dir ? "ok 1 - tempdir created existing directory\n" : "not ok 1\n");

my ($fh, $fname) = tempfile(DIR => $dir, UNLINK => 1);
print((-f $fname) ? "ok 2 - tempfile created real file\n" : "not ok 2\n");

print $fh "temp_payload_42";
close $fh;
open my $rfh, "<", $fname or die $!;
my $got = do { local $/; <$rfh> };
close $rfh;
print($got eq "temp_payload_42" ? "ok 3 - tempfile write/read round-trip\n" : "not ok 3\n");

my ($fh2, $fname2) = tempfile(DIR => $dir, UNLINK => 1);
print($fname2 ne $fname && -f $fname2 ? "ok 4 - consecutive tempfiles are unique\n" : "not ok 4\n");
close $fh2;

my $anon_fh = tempfile();
print $anon_fh "anon_data";
seek($anon_fh, 0, 0);
my $ag = <$anon_fh>;
print($ag eq "anon_data" ? "ok 5 - scalar-context anonymous tempfile round-trip\n" : "not ok 5\n");
close $anon_fh;
