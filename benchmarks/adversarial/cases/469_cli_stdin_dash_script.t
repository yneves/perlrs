#!/usr/bin/env perl
# META: module=cli class=parity title=running $^X - reads script source from STDIN while passing trailing @ARGV
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $outf = "$dir/res.txt";

open my $w, "|-", $^X, "-", "alpha", "beta", $outf or die $!;
print $w <<'SRC';
use strict;
my $out = pop @ARGV;
open my $fh, ">", $out or die $!;
print $fh "STDIN_SCRIPT:", join(",", @ARGV), "\n";
close $fh;
SRC
my $ok = close $w;

open my $r, "<", $outf or die $!;
my $got = do { local $/; <$r> };
close $r;

print "1..3\n";
print($ok && $? == 0 ? "ok 1 - '$^X -' exited 0\n" : "not ok 1\n");
print($got eq "STDIN_SCRIPT:alpha,beta\n" ? "ok 2 - executed stdin script with trailing \@ARGV\n" : "not ok 2 - [$got]\n");
print(-f $outf ? "ok 3 - output file written\n" : "not ok 3\n");
