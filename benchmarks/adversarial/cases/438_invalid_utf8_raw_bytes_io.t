#!/usr/bin/env perl
# META: module=platform class=parity title=invalid UTF-8 byte sequences survive :raw file and pipe round-trips
use strict;
use warnings;

use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/badutf8.bin";
# Overlong, surrogate half, lone continuation, 0xFE/0xFF invalid UTF-8 bytes
my $bad = "\x80\x81\xC0\xAF\xE0\x80\xAF\xED\xA0\x80\xF5\xFE\xFF\x00\xC2";

open my $w, ">:raw", $f or die $!;
print $w $bad;
close $w;

open my $r, "<:raw", $f or die $!;
my $from_file = do { local $/; <$r> };
close $r;

pipe(my $pr, my $pw) or die $!;
binmode($pr, ":raw");
binmode($pw, ":raw");
syswrite($pw, $bad);
close $pw;
my $from_pipe = "";
while (sysread($pr, my $c, 64)) { $from_pipe .= $c }
close $pr;

print "1..4\n";
print(length($from_file) == length($bad) ? "ok 1 - file byte length exact (" . length($bad) . ")\n" : "not ok 1\n");
print($from_file eq $bad ? "ok 2 - invalid UTF-8 bytes preserved in :raw file\n" : "not ok 2\n");
print($from_pipe eq $bad ? "ok 3 - invalid UTF-8 bytes preserved across pipe\n" : "not ok 3\n");
print(unpack("H*", $from_file) eq "8081c0afe080afeda080f5feff00c2" ? "ok 4 - hex digest bit-exact\n" : "not ok 4\n");
