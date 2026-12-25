#!/usr/bin/env perl
use strict;
use warnings;
use integer;

# Hardcore 01: Pure-Perl FIPS 180-4 SHA-256 + HMAC-SHA256 + Proof-of-Work Miner
# Zero dependencies; exact 32-bit bitwise arithmetic across official NIST vectors + mining.

my @K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
);

my $MASK = 0xFFFFFFFF;

sub rotr32 {
    no integer;
    my ($x, $n) = @_;
    return (($x >> $n) | (($x << (32 - $n)) & 0xFFFFFFFF)) & 0xFFFFFFFF;
}

sub sha256_bytes {
    no integer;
    my ($msg) = @_;
    my $len = length($msg);
    my $bit_len = $len * 8;
    my $pad = $msg . "\x80";
    my $rem = (56 - (length($pad) % 64)) % 64;
    $pad .= ("\x00" x $rem) . pack('NN', int($bit_len / 4294967296), $bit_len & 0xFFFFFFFF);

    my ($h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7) = (
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    );

    my $nblocks = length($pad) >> 6;
    my @w;
    for (my $blk = 0; $blk < $nblocks; $blk++) {
        @w = unpack('N16', substr($pad, $blk << 6, 64));
        for (my $i = 16; $i < 64; $i++) {
            my $w15 = $w[$i - 15];
            my $s0  = (($w15 >> 7) | (($w15 << 25) & $MASK))
                    ^ (($w15 >> 18) | (($w15 << 14) & $MASK))
                    ^ ($w15 >> 3);
            my $w2  = $w[$i - 2];
            my $s1  = (($w2 >> 17) | (($w2 << 15) & $MASK))
                    ^ (($w2 >> 19) | (($w2 << 13) & $MASK))
                    ^ ($w2 >> 10);
            $w[$i] = ($w[$i - 16] + $s0 + $w[$i - 7] + $s1) & $MASK;
        }
        my ($a, $b, $c, $d, $e, $f, $g, $h) = ($h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7);
        for (my $i = 0; $i < 64; $i++) {
            my $S1  = (($e >> 6) | (($e << 26) & $MASK))
                    ^ (($e >> 11) | (($e << 21) & $MASK))
                    ^ (($e >> 25) | (($e << 7) & $MASK));
            my $ch  = ($e & $f) ^ ((~$e & $MASK) & $g);
            my $t1  = ($h + $S1 + $ch + $K[$i] + $w[$i]) & $MASK;
            my $S0  = (($a >> 2) | (($a << 30) & $MASK))
                    ^ (($a >> 13) | (($a << 19) & $MASK))
                    ^ (($a >> 22) | (($a << 10) & $MASK));
            my $maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
            my $t2  = ($S0 + $maj) & $MASK;
            $h = $g; $g = $f; $f = $e;
            $e = ($d + $t1) & $MASK;
            $d = $c; $c = $b; $b = $a;
            $a = ($t1 + $t2) & $MASK;
        }
        $h0 = ($h0 + $a) & $MASK; $h1 = ($h1 + $b) & $MASK;
        $h2 = ($h2 + $c) & $MASK; $h3 = ($h3 + $d) & $MASK;
        $h4 = ($h4 + $e) & $MASK; $h5 = ($h5 + $f) & $MASK;
        $h6 = ($h6 + $g) & $MASK; $h7 = ($h7 + $h) & $MASK;
    }
    return pack('N8', $h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7);
}

sub sha256_hex { return unpack('H*', sha256_bytes($_[0])); }

sub hmac_sha256_hex {
    no integer;
    my ($key, $data) = @_;
    $key = sha256_bytes($key) if length($key) > 64;
    $key .= "\x00" x (64 - length($key));
    my ($ipad, $opad) = ('', '');
    for my $b (unpack('C64', $key)) {
        $ipad .= chr($b ^ 0x36);
        $opad .= chr($b ^ 0x5c);
    }
    return sha256_hex($opad . sha256_bytes($ipad . $data));
}

no integer;
# 1. Verify official FIPS 180-4 & RFC 4231 test vectors
my $v1 = sha256_hex('');
my $v2 = sha256_hex('abc');
my $v3 = sha256_hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq');
my $hm = hmac_sha256_hex('key', 'The quick brown fox jumps over the lazy dog');

# 2. Hash chain (400 iterations) + Proof-of-Work mining (prefix "000")
my $chain = 'perlrs-genesis-block-2000';
for (1..400) {
    $chain = sha256_hex($chain);
}
my ($nonce, $mined) = (0, '');
while (1) {
    my $h = sha256_hex("block:$chain:$nonce");
    if (substr($h, 0, 3) eq '000') {
        $mined = $h;
        last;
    }
    $nonce++;
}

print "empty=$v1\n";
print "abc=$v2\n";
print "long=$v3\n";
print "hmac=$hm\n";
print "chain400=$chain\n";
print "pow_nonce=$nonce pow_hash=$mined\n";
