#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 02: Pure-Perl FIPS-197 AES-128 Block Cipher + CTR Stream Encryption
# Zero dependencies; dynamic GF(2^8) S-Box generation, MixColumns, key expansion,
# official NIST test vector check + 32 KB CTR roundtrip & digest.

my @SBOX;
my @RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36);

# Build AES S-Box directly from GF(2^8) multiplicative inverse + affine transform
sub xtime { my $a = $_[0] << 1; return ($a & 0x100) ? (($a ^ 0x11b) & 0xff) : ($a & 0xff); }
sub gf_mul {
    my ($a, $b) = @_;
    my $p = 0;
    for (1..8) {
        $p ^= $a if $b & 1;
        $a = xtime($a);
        $b >>= 1;
    }
    return $p;
}
sub gf_inv {
    my ($a) = @_;
    return 0 if $a == 0;
    # a^254 in GF(2^8)
    my $r = 1;
    my $base = $a;
    my $e = 254;
    while ($e > 0) {
        $r = gf_mul($r, $base) if $e & 1;
        $base = gf_mul($base, $base);
        $e >>= 1;
    }
    return $r;
}
for my $x (0..255) {
    my $q = gf_inv($x);
    my $s = $q
        ^ ((($q << 1) | ($q >> 7)) & 0xff)
        ^ ((($q << 2) | ($q >> 6)) & 0xff)
        ^ ((($q << 3) | ($q >> 5)) & 0xff)
        ^ ((($q << 4) | ($q >> 4)) & 0xff)
        ^ 0x63;
    $SBOX[$x] = $s & 0xff;
}

# Precompute xtime(2*x) and xtime(3*x) tables for fast MixColumns
my (@MUL2, @MUL3);
for my $x (0..255) {
    $MUL2[$x] = xtime($x);
    $MUL3[$x] = $MUL2[$x] ^ $x;
}

sub expand_key_128 {
    my @k = unpack('C16', $_[0]);
    for (my $i = 16; $i < 176; $i += 4) {
        my ($t0, $t1, $t2, $t3) = ($k[$i-4], $k[$i-3], $k[$i-2], $k[$i-1]);
        if (($i & 15) == 0) {
            ($t0, $t1, $t2, $t3) = (
                $SBOX[$t1] ^ $RCON[$i >> 4],
                $SBOX[$t2],
                $SBOX[$t3],
                $SBOX[$t0],
            );
        }
        $k[$i]   = $k[$i-16] ^ $t0;
        $k[$i+1] = $k[$i-15] ^ $t1;
        $k[$i+2] = $k[$i-14] ^ $t2;
        $k[$i+3] = $k[$i-13] ^ $t3;
    }
    return \@k;
}

sub aes128_encrypt_block {
    my ($rk, $blk) = @_;
    my @s = unpack('C16', $blk);
    for (my $i = 0; $i < 16; $i++) { $s[$i] ^= $rk->[$i]; }

    for (my $r = 1; $r <= 9; $r++) {
        # SubBytes + ShiftRows
        my ($s0, $s1, $s2, $s3, $s4, $s5, $s6, $s7, $s8, $s9, $s10, $s11, $s12, $s13, $s14, $s15) = (
            $SBOX[$s[0]],  $SBOX[$s[5]],  $SBOX[$s[10]], $SBOX[$s[15]],
            $SBOX[$s[4]],  $SBOX[$s[9]],  $SBOX[$s[14]], $SBOX[$s[3]],
            $SBOX[$s[8]],  $SBOX[$s[13]], $SBOX[$s[2]],  $SBOX[$s[7]],
            $SBOX[$s[12]], $SBOX[$s[1]],  $SBOX[$s[6]],  $SBOX[$s[11]],
        );
        my $off = $r << 4;
        # MixColumns + AddRoundKey
        $s[0]  = $MUL2[$s0]  ^ $MUL3[$s1]  ^ $s2  ^ $s3  ^ $rk->[$off];
        $s[1]  = $s0  ^ $MUL2[$s1]  ^ $MUL3[$s2]  ^ $s3  ^ $rk->[$off+1];
        $s[2]  = $s0  ^ $s1  ^ $MUL2[$s2]  ^ $MUL3[$s3]  ^ $rk->[$off+2];
        $s[3]  = $MUL3[$s0]  ^ $s1  ^ $s2  ^ $MUL2[$s3]  ^ $rk->[$off+3];

        $s[4]  = $MUL2[$s4]  ^ $MUL3[$s5]  ^ $s6  ^ $s7  ^ $rk->[$off+4];
        $s[5]  = $s4  ^ $MUL2[$s5]  ^ $MUL3[$s6]  ^ $s7  ^ $rk->[$off+5];
        $s[6]  = $s4  ^ $s5  ^ $MUL2[$s6]  ^ $MUL3[$s7]  ^ $rk->[$off+6];
        $s[7]  = $MUL3[$s4]  ^ $s5  ^ $s6  ^ $MUL2[$s7]  ^ $rk->[$off+7];

        $s[8]  = $MUL2[$s8]  ^ $MUL3[$s9]  ^ $s10 ^ $s11 ^ $rk->[$off+8];
        $s[9]  = $s8  ^ $MUL2[$s9]  ^ $MUL3[$s10] ^ $s11 ^ $rk->[$off+9];
        $s[10] = $s8  ^ $s9  ^ $MUL2[$s10] ^ $MUL3[$s11] ^ $rk->[$off+10];
        $s[11] = $MUL3[$s8]  ^ $s9  ^ $s10 ^ $MUL2[$s11] ^ $rk->[$off+11];

        $s[12] = $MUL2[$s12] ^ $MUL3[$s13] ^ $s14 ^ $s15 ^ $rk->[$off+12];
        $s[13] = $s12 ^ $MUL2[$s13] ^ $MUL3[$s14] ^ $s15 ^ $rk->[$off+13];
        $s[14] = $s12 ^ $s13 ^ $MUL2[$s14] ^ $MUL3[$s15] ^ $rk->[$off+14];
        $s[15] = $MUL3[$s12] ^ $s13 ^ $s14 ^ $MUL2[$s15] ^ $rk->[$off+15];
    }

    # Final round (no MixColumns)
    my @out = (
        $SBOX[$s[0]]  ^ $rk->[160], $SBOX[$s[5]]  ^ $rk->[161], $SBOX[$s[10]] ^ $rk->[162], $SBOX[$s[15]] ^ $rk->[163],
        $SBOX[$s[4]]  ^ $rk->[164], $SBOX[$s[9]]  ^ $rk->[165], $SBOX[$s[14]] ^ $rk->[166], $SBOX[$s[3]]  ^ $rk->[167],
        $SBOX[$s[8]]  ^ $rk->[168], $SBOX[$s[13]] ^ $rk->[169], $SBOX[$s[2]]  ^ $rk->[170], $SBOX[$s[7]]  ^ $rk->[171],
        $SBOX[$s[12]] ^ $rk->[172], $SBOX[$s[1]]  ^ $rk->[173], $SBOX[$s[6]]  ^ $rk->[174], $SBOX[$s[11]] ^ $rk->[175],
    );
    return pack('C16', @out);
}

sub aes128_ctr {
    my ($rk, $nonce12, $data) = @_;
    my $len = length($data);
    my @chunks;
    my $ctr = 1;
    for (my $off = 0; $off < $len; $off += 16) {
        my $ks = aes128_encrypt_block($rk, $nonce12 . pack('N', $ctr++));
        my $pt = substr($data, $off, 16);
        $ks = substr($ks, 0, length($pt)) if length($pt) < 16;
        push @chunks, ($pt ^ $ks);
    }
    return join('', @chunks);
}

# 1. Official FIPS-197 Appendix B test vector
my $key_vec = pack('H*', '2b7e151628aed2a6abf7158809cf4f3c');
my $pt_vec  = pack('H*', '3243f6a8885a308d313198a2e0370734');
my $rk_vec  = expand_key_128($key_vec);
my $ct_vec  = unpack('H*', aes128_encrypt_block($rk_vec, $pt_vec));

# 2. 24 KB AES-128-CTR encrypt + decrypt roundtrip
my $nonce = pack('H*', 'f0f1f2f3f4f5f6f7f8f9fafb');
my $payload = ("Just Another Perl Hacker :: AES-128-CTR Benchmark 2000->2030!\n" x 400);
my $cipher  = aes128_ctr($rk_vec, $nonce, $payload);
my $plain   = aes128_ctr($rk_vec, $nonce, $cipher);
my $match   = ($plain eq $payload) ? 1 : 0;

# FNV-1a 32-bit checksum of ciphertext
my $fnv = 2166136261;
for my $b (unpack('C*', $cipher)) {
    $fnv = (($fnv ^ $b) * 16777619) & 0xFFFFFFFF;
}

printf "fips197=%s roundtrip=%d bytes=%d cipher_fnv=%08x\n", $ct_vec, $match, length($cipher), $fnv;
