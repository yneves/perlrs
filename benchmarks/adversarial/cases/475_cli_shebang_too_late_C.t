#!/usr/bin/env perl
# META: module=cli class=parity title=shebang -CS rejected with 'Too late for "-CS" option' when omitted on CLI
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $sc = "$dir/u_shebang.pl";
open my $w, ">", $sc or die $!;
print $w "#!/usr/bin/perl -CS\nprint \"RAN_OK\\n\";\n";
close $w;

print "1..4\n";
my $err = qx{"$^X" "$sc" 2>&1};
my $rc1 = $? >> 8;
print($rc1 != 0 ? "ok 1 - invoking shebang -CS without CLI -CS fails non-zero\n" : "not ok 1\n");
print($err =~ /Too late for "-CS" option/ ? "ok 2 - emits exact 'Too late for \"-CS\" option' diagnostic\n" : "not ok 2 - [$err]\n");

open my $fh, "-|", $^X, "-CS", $sc or die $!;
my $ok_out = do { local $/; <$fh> };
close $fh;
print(($? >> 8) == 0 ? "ok 3 - invoking with matching CLI -CS succeeds\n" : "not ok 3\n");
print($ok_out eq "RAN_OK\n" ? "ok 4 - script ran cleanly under matching -CS\n" : "not ok 4\n");
