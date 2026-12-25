#!/usr/bin/env perl
# META: module=platform class=parity title=binmode :utf8 vs :raw character length vs byte length on multi-byte text
use strict;
use warnings;

use File::Temp qw(tempdir);
use utf8;
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/utf8.txt";
my $text = "日本語-café-☃"; # 3 + 1 + 4 + 1 + 1 = 10 chars; 9 + 1 + 5 + 1 + 3 = 19 UTF-8 bytes

open my $w, ">", $f or die $!;
binmode($w, ":utf8");
print $w $text;
close $w;

print "1..5\n";
print(-s $f == 19 ? "ok 1 - on-disk UTF-8 byte size is 19\n" : "not ok 1 - size=" . (-s $f) . "\n");

open my $r_raw, "<", $f or die $!;
binmode($r_raw, ":raw");
my $raw_str = do { local $/; <$r_raw> };
close $r_raw;
print(length($raw_str) == 19 ? "ok 2 - :raw read yields 19 octets\n" : "not ok 2\n");

open my $r_u8, "<", $f or die $!;
binmode($r_u8, ":utf8");
my $u8_str = do { local $/; <$r_u8> };
close $r_u8;
print(length($u8_str) == 10 ? "ok 3 - :utf8 read yields 10 characters\n" : "not ok 3\n");
print($u8_str eq $text ? "ok 4 - :utf8 decoded string matches original\n" : "not ok 4\n");
print(substr($u8_str, 0, 3) eq "日本語" && substr($u8_str, -1, 1) eq "☃" ? "ok 5 - character indexing on decoded UTF-8 exact\n" : "not ok 5\n");
