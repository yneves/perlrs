#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 13: Sliding-Window LZ77 Hash-Chain Compressor & Decompressor
# 4KB sliding window, 3-byte hash chains, greedy matching, binary token packing,
# and byte-exact roundtrip verification across 48 KB of structured log/code corpus.

sub lz77_compress {
    my ($data) = @_;
    my $len = length($data);
    my $WIN = 4096;
    my $MAX_LEN = 64;
    my %head;
    my @prev = (-1) x $len;
    my @tokens;
    my $i = 0;

    while ($i < $len) {
        my ($best_len, $best_dist) = (0, 0);
        if ($i + 3 <= $len) {
            my $tri = substr($data, $i, 3);
            my $pos = $head{$tri};
            my $chain = 0;
            while (defined($pos) && $pos >= 0 && ($i - $pos) <= $WIN && $chain < 16) {
                my $ml = 3;
                my $lim = $MAX_LEN;
                $lim = $len - $i if $i + $lim > $len;
                while ($ml < $lim && substr($data, $pos + $ml, 1) eq substr($data, $i + $ml, 1)) {
                    $ml++;
                }
                if ($ml > $best_len) {
                    $best_len = $ml;
                    $best_dist = $i - $pos;
                    last if $best_len == $lim;
                }
                $pos = $prev[$pos];
                $chain++;
            }
            $prev[$i] = defined($head{$tri}) ? $head{$tri} : -1;
            $head{$tri} = $i;
        }

        if ($best_len >= 3) {
            push @tokens, pack('CnC', 1, $best_dist, $best_len);
            # Insert intermediate positions into hash chain
            my $end = $i + $best_len;
            for (my $k = $i + 1; $k < $end && $k + 3 <= $len; $k++) {
                my $t2 = substr($data, $k, 3);
                $prev[$k] = defined($head{$t2}) ? $head{$t2} : -1;
                $head{$t2} = $k;
            }
            $i = $end;
        } else {
            push @tokens, pack('Ca', 0, substr($data, $i, 1));
            $i++;
        }
    }
    return join('', @tokens);
}

sub lz77_decompress {
    my ($blob) = @_;
    my $blen = length($blob);
    my $pos = 0;
    my $out = '';
    while ($pos < $blen) {
        my $tag = ord(substr($blob, $pos++, 1));
        if ($tag == 0) {
            $out .= substr($blob, $pos++, 1);
        } else {
            my ($dist, $ml) = unpack('nC', substr($blob, $pos, 3));
            $pos += 3;
            my $start = length($out) - $dist;
            if ($dist >= $ml) {
                $out .= substr($out, $start, $ml);
            } else {
                for (my $k = 0; $k < $ml; $k++) {
                    $out .= substr($out, $start + $k, 1);
                }
            }
        }
    }
    return $out;
}

# Build 48 KB realistic structured log + Perl source corpus
my @lines;
for my $i (0..599) {
    my $svc = ('api-gw', 'auth-svc', 'billing', 'search', 'cache-01')[$i % 5];
    my $st  = (200, 200, 200, 304, 404, 503)[$i % 6];
    push @lines, sprintf("2000-12-24T17:%02d:%02dZ [%s] GET /v1/items/%04d status=%d ms=%d ok\n",
        int($i / 60) % 60, $i % 60, $svc, ($i * 17) % 1000, $st, 5 + ($i * 13) % 90);
}
my $src = join('', @lines);
my $comp = lz77_compress($src);
my $back = lz77_decompress($comp);
my $ok   = ($back eq $src) ? 1 : 0;

my $fnv = 2166136261;
for my $b (unpack('C*', $comp)) {
    $fnv = (($fnv ^ $b) * 16777619) & 0xFFFFFFFF;
}
printf "raw=%d comp=%d ratio=%.3f roundtrip=%d fnv=%08x\n",
    length($src), length($comp), length($src) / length($comp), $ok, $fnv;
