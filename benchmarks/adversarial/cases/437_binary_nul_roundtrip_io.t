#!/usr/bin/env perl
# META: module=platform class=parity title=binary I/O round-trip of all 256 byte values with NULs and CRLF under :raw
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/all256.bin";
my $payload = pack("C*", 0..255) . "\r\n\x00\x00\xFF\xFE\r\n" . pack("C*", reverse 0..255);

open my $w, ">:raw", $f or die $!;
print $w $payload;
close $w;

open my $r, "<:raw", $f or die $!;
my $got = do { local $/; <$r> };
close $r;

print "1..5\n";
print(length($got) == length($payload) ? "ok 1 - exact byte length preserved (" . length($payload) . ")\n" : "not ok 1\n");
print($got eq $payload ? "ok 2 - bit-for-bit binary identity\n" : "not ok 2\n");
print(index($got, "\r\n\x00\x00\xFF\xFE\r\n") == 256 ? "ok 3 - CRLF and embedded NULs untouched\n" : "not ok 3\n");
print(ord(substr($got, 0, 1)) == 0 && ord(substr($got, 255, 1)) == 255 ? "ok 4 - 0x00 and 0xFF intact\n" : "not ok 4\n");
print(ord(substr($got, -1, 1)) == 0 ? "ok 5 - trailing NUL byte preserved\n" : "not ok 5\n");
