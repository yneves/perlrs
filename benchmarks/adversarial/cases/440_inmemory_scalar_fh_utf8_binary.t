#!/usr/bin/env perl
# META: module=platform class=parity title=in-memory scalar filehandle with binary NULs and UTF-8 text
use strict;
use warnings;

print "1..4\n";
my $bin = "A\x00B\x00\xFF\xFE";
open my $rb, "<", \$bin or die $!;
my $chunk = "";
my $n = read($rb, $chunk, 100);
close $rb;
print(($n == 6 && $chunk eq $bin) ? "ok 1 - binary NULs read cleanly from scalar fh\n" : "not ok 1\n");

my $out = "";
open my $wb, ">", \$out or die $!;
print $wb pack("N", 0xDEADBEEF);
close $wb;
print((length($out) == 4 && unpack("N", $out) == 0xDEADBEEF) ? "ok 2 - packed binary written to scalar fh\n" : "not ok 2\n");

my $ubuf = "";
open my $wu, ">:utf8", \$ubuf or die $!;
print $wu "caf\x{e9}-\x{2603}\n";
close $wu;
open my $ru, "<:utf8", \$ubuf or die $!;
my $uline = <$ru>;
close $ru;
print($uline eq "caf\x{e9}-\x{2603}\n" ? "ok 3 - :utf8 scalar fh round-trips Unicode codepoints\n" : "not ok 3\n");
print(length($uline) == 7 ? "ok 4 - decoded UTF-8 line has character length 7\n" : "not ok 4\n");
