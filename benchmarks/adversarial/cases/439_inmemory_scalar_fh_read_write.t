#!/usr/bin/env perl
# META: module=platform class=parity title=in-memory scalar filehandles (<, >, >>, +<) with seek/tell/eof and $/
use strict;
use warnings;

print "1..6\n";
my $buf = "";
open my $w, ">", \$buf or die $!;
print $w "first\nsecond\nthird\n";
close $w;
print($buf eq "first\nsecond\nthird\n" ? "ok 1 - write to scalar ref\n" : "not ok 1\n");

open my $a, ">>", \$buf or die $!;
print $a "fourth\n";
close $a;
print($buf eq "first\nsecond\nthird\nfourth\n" ? "ok 2 - append to scalar ref\n" : "not ok 2\n");

open my $r, "<", \$buf or die $!;
my $l1 = <$r>;
my $pos = tell($r);
print($l1 eq "first\n" && $pos == 6 ? "ok 3 - read first line and tell == 6\n" : "not ok 3\n");

seek($r, 0, 0);
my @all = <$r>;
print(@all == 4 && eof($r) ? "ok 4 - seek(0,0) reads all 4 lines and sets eof\n" : "not ok 4\n");
close $r;

my $rec = "a::b::c";
open my $rr, "<", \$rec or die $!;
local $/ = "::";
my @parts = <$rr>;
close $rr;
print(join("|", @parts) eq "a::|b::|c" ? "ok 5 - custom \$/ record sep on scalar fh\n" : "not ok 5 - @parts\n");

my $rw_buf = "ABCDEF";
open my $rw, "+<", \$rw_buf or die $!;
seek($rw, 2, 0);
print $rw "XY";
close $rw;
print($rw_buf eq "ABXYEF" ? "ok 6 - +< in-place overwrite on scalar ref\n" : "not ok 6 - got $rw_buf\n");
