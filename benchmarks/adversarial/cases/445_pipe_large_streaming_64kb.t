#!/usr/bin/env perl
# META: module=platform class=parity title=128KB (> OS pipe buffer) concurrent fork+pipe streaming without deadlock
use strict;
use warnings;

$| = 1;
pipe(my $r, my $w) or die "pipe: $!";
binmode($r, ":raw");
binmode($w, ":raw");

my $chunks = 128;
my $chunk_sz = 1024; # 128 KB total > 64KB pipe buffer

my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    close $r;
    for my $i (0 .. $chunks - 1) {
        my $byte = chr(($i * 7 + 13) & 0xFF);
        my $block = $byte x $chunk_sz;
        my $off = 0;
        while ($off < $chunk_sz) {
            my $n = syswrite($w, $block, $chunk_sz - $off, $off);
            exit(2) unless defined $n && $n > 0;
            $off += $n;
        }
    }
    close $w;
    exit(0);
}
close $w;

my $total = "";
while (1) {
    my $n = sysread($r, my $buf, 4096);
    last if !defined($n) || $n == 0;
    $total .= $buf;
}
close $r;
waitpid($pid, 0);

my $expected_len = $chunks * $chunk_sz;
my $mismatches = 0;
for my $i (0 .. $chunks - 1) {
    my $exp = chr(($i * 7 + 13) & 0xFF);
    my $seg = substr($total, $i * $chunk_sz, $chunk_sz);
    $mismatches++ if $seg ne ($exp x $chunk_sz);
}

print "1..4\n";
print(($? >> 8) == 0 ? "ok 1 - writer child exited 0 without deadlock\n" : "not ok 1\n");
print(length($total) == $expected_len ? "ok 2 - received exact 131072 bytes\n" : "not ok 2\n");
print($mismatches == 0 ? "ok 3 - all 128 blocks verified byte-for-byte\n" : "not ok 3 - mismatches=$mismatches\n");
print(ord(substr($total, 0, 1)) == 13 ? "ok 4 - first byte matches seed 13\n" : "not ok 4\n");
