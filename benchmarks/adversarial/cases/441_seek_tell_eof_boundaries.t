#!/usr/bin/env perl
# META: module=platform class=parity title=seek (SET/CUR/END), tell, eof transitions, and backward seek clearing eof
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/seek.txt";
open my $w, ">", $f or die $!;
print $w "0123456789\nABCDEFGHIJ\n";
close $w;

open my $r, "<", $f or die $!;
print "1..6\n";
print((tell($r) == 0 && !eof($r)) ? "ok 1 - initial tell==0 and not eof\n" : "not ok 1\n");

my $l1 = <$r>;
print(($l1 eq "0123456789\n" && tell($r) == 11) ? "ok 2 - after line 1 tell==11\n" : "not ok 2\n");

seek($r, -6, 2); # 6 bytes before EOF -> "FGHIJ\n"
my $tail = <$r>;
print($tail eq "FGHIJ\n" ? "ok 3 - SEEK_END -6 reads last 6 bytes\n" : "not ok 3 - got [$tail]\n");
print(eof($r) ? "ok 4 - eof true at end of file\n" : "not ok 4\n");

seek($r, 5, 0); # SEEK_SET to 5
print(!eof($r) && tell($r) == 5 ? "ok 5 - backward seek clears eof\n" : "not ok 5\n");

seek($r, 2, 1); # SEEK_CUR +2 -> 7
my $buf = "";
read($r, $buf, 3);
print($buf eq "789" && tell($r) == 10 ? "ok 6 - SEEK_CUR +2 reads '789' and tell==10\n" : "not ok 6\n");
close $r;
