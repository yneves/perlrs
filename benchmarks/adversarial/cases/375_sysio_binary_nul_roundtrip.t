#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=sysopen/syswrite/sysseek/sysread full 0x00..0xFF binary checksum
use strict;
use warnings;

use Fcntl qw(O_RDWR O_CREAT O_TRUNC SEEK_SET);
use File::Temp qw(tempdir);
my $dir = tempdir(CLEANUP => 1);
my $f = "$dir/bin256.dat";

my $block = pack("C*", 0..255);
my $payload = $block x 32; # 8192 bytes

print "1..5\n";
sysopen(my $fh, $f, O_RDWR | O_CREAT | O_TRUNC, 0644) or die $!;
my $off = 0;
while ($off < length($payload)) {
    my $w = syswrite($fh, $payload, length($payload) - $off, $off);
    die "syswrite: $!" unless defined $w && $w > 0;
    $off += $w;
}
print($off == 8192 ? "ok 1 - wrote all 8192 raw bytes\n" : "not ok 1\n");

sysseek($fh, 0, SEEK_SET);
my $got = "";
while (length($got) < 8192) {
    my $r = sysread($fh, my $chunk, 1024);
    last if !$r;
    $got .= $chunk;
}
close $fh;

print(length($got) == 8192 ? "ok 2 - read back exact 8192 bytes\n" : "not ok 2\n");
print($got eq $payload ? "ok 3 - byte-for-byte identity across 0x00..0xFF\n" : "not ok 3\n");
print(ord(substr($got, 0, 1)) == 0 && ord(substr($got, 255, 1)) == 255 ? "ok 4 - boundary bytes 0x00 and 0xFF intact\n" : "not ok 4\n");
print((-B $f && -s $f == 8192) ? "ok 5 - filetests confirm -B and size 8192\n" : "not ok 5\n");
