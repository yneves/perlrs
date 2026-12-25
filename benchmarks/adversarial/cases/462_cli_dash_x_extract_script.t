#!/usr/bin/env perl
# META: module=cli class=parity title=CLI -x skips arbitrary preamble until #!...perl line and runs script
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/email.txt";
open my $w, ">", $f or die $!;
print $w <<'DOC';
From: alice@example.com
Subject: Embedded script
This is NOT valid Perl syntax {{{{{ !!!

#!/usr/bin/env perl
use strict;
print "EXTRACTED:", join(",", @ARGV), "\n";
__END__
Trailing junk after __END__ {{{
DOC
close $w;

print "1..3\n";
open my $fh, "-|", $^X, "-x", $f, "arg1", "arg2" or die $!;
my $out = do { local $/; <$fh> };
close $fh;
print(($? >> 8) == 0 ? "ok 1 - -x exited 0\n" : "not ok 1\n");
print($out eq "EXTRACTED:arg1,arg2\n" ? "ok 2 - extracted only embedded perl script with \@ARGV\n" : "not ok 2 - [$out]\n");
print($out !~ /Subject:/ && $out !~ /Trailing/ ? "ok 3 - ignored preamble and __END__ trailer\n" : "not ok 3\n");
