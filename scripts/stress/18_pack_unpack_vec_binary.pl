use strict;
use warnings;
use bytes ();

# 1. Integer pack/unpack: C/c, s/S/s>/s</S>/S<, l/L/l>/l</L>/L<, q/Q/q>/q</Q>/Q<, n/N/v/V
my $c_bin = pack("C c", 250, -6);
my ($u8, $i8) = unpack("C c", $c_bin);
print "int8=$u8,$i8\n";

my $s_bin = pack("s S s> s< S> S<", -1234, 50000, -1234, -1234, 0x1234, 0x1234);
my @s_vals = unpack("s S s> s< S> S<", $s_bin);
my $s_hex = unpack("H*", pack("s> s<", -1234, -1234));
print "int16=", join(",", @s_vals), "|$s_hex\n";

my $l_bin = pack("l L l> l< L> L<", -100000, 3000000000, -100000, -100000, 0x11223344, 0x11223344);
my @l_vals = unpack("l L l> l< L> L<", $l_bin);
my $l_hex = unpack("H*", pack("L> L<", 0x11223344, 0x11223344));
print "int32=", join(",", @l_vals), "|$l_hex\n";

my ($q_bin, @q_vals, $q_hex);
{
    no warnings 'portable';
    $q_bin = pack("q Q q> q< Q> Q<", -5000000000, 9000000000000, -5000000000, -5000000000, 0x0102030405060708, 0x0102030405060708);
    @q_vals = unpack("q Q q> q< Q> Q<", $q_bin);
    $q_hex = unpack("H*", pack("Q> Q<", 0x0102030405060708, 0x0102030405060708));
}
print "int64=", join(",", @q_vals), "|$q_hex\n";

my $nv_bin = pack("n N v V", 0x1234, 0x12345678, 0x1234, 0x12345678);
my @nv_vals = unpack("n N v V", $nv_bin);
my $nv_hex = unpack("H*", $nv_bin);
print "nv=", join(",", @nv_vals), "|$nv_hex\n";

# 2. Floating-point f/d/f>/d>/f</d< (exact binary floats for deterministic cross-platform hex)
my $f_bin = pack("f d f> d> f< d<", 1.5, -2.25, 1.5, -2.25, 1.5, -2.25);
my @f_vals = unpack("f d f> d> f< d<", $f_bin);
my $f_hex = unpack("H*", pack("f> f< d> d<", 1.5, 1.5, -2.25, -2.25));
print "flt=", join(",", @f_vals), "|$f_hex\n";

# 3. Strings a/A/Z, H/h, B/b
my $str_bin = pack("a5 A5 Z5", "hi", "go", "ok");
my ($a_s, $A_s, $Z_s) = unpack("a5 A5 Z5", $str_bin);
my $a_hex = unpack("H*", $str_bin);
print "str=", unpack("H*", $a_s), ":<$A_s>:<$Z_s>|$a_hex\n";

my $nib = pack("H4 h4", "1a2b", "1a2b");
my ($H_out, $h_out) = unpack("H4 h4", $nib);
print "hex=$H_out|$h_out|" . unpack("H*", $nib) . "\n";

my $bits = pack("B8 b8", "10110001", "10110001");
my ($B_out, $b_out) = unpack("B8 b8", $bits);
print "bits=$B_out|$b_out|" . unpack("H*", $bits) . "\n";

# 4. BER compressed integers (w) & UTF-8 codepoints (U)
my $ber = pack("w*", 0, 127, 128, 16384, 2097152);
my @ber_out = unpack("w*", $ber);
print "ber=", join(",", @ber_out), "|", unpack("H*", $ber), "\n";

my $utf_str = pack("U*", 0x41, 0xE9, 0x65E5, 0x1F680);
my @utf_cp = unpack("U*", $utf_str);
print "utf8=len:", length($utf_str), ":blen:", bytes::length($utf_str), "|",
    join(",", map { sprintf("U+%X", $_) } @utf_cp), "\n";

# 5. Positioning x/X/@, (subtemplate)*, N/a* length-prefixed, %32C* checksums
my $pos_bin = pack("C x2 C X C @6 C", 0xAA, 0xBB, 0xCC, 0xDD);
print "pos=", unpack("H*", $pos_bin), "\n";

my $grp_bin = pack("N/a* N/a* N/a*", "alpha", "beta", "gamma");
my @grp_out = unpack("(N/a*)*", $grp_bin);
print "grp=", join("|", @grp_out), "|blen=", bytes::length($grp_bin), "\n";

my $csum_data = pack("C*", 10, 20, 30, 255, 128, 0, 1);
my $csum32 = unpack("%32C*", $csum_data);
my $csum8  = unpack("%8C*", $csum_data);
print "csum=$csum32|$csum8\n";

# 6. vec($buf, $i, 1/2/4/8/16/32) read & lvalue write
my $vbuf = "";
vec($vbuf, 0, 1) = 1;
vec($vbuf, 3, 1) = 1;
vec($vbuf, 7, 1) = 1;     # byte 0 = 0x89 (bits 0,3,7)
vec($vbuf, 4, 2) = 3;     # byte 1 bits 0..1 = 3
vec($vbuf, 5, 2) = 2;     # byte 1 bits 2..3 = 2 => low nibble 0b1011 = 0xB
vec($vbuf, 3, 4) = 0xA;   # byte 1 high nibble = 0xA => byte 1 = 0xAB
vec($vbuf, 2, 8) = 0xCD;
vec($vbuf, 2, 16) = 0x1234;
vec($vbuf, 2, 32) = 0xDEADBEEF;
my $v_reads = join(",",
    vec($vbuf, 0, 1), vec($vbuf, 3, 1), vec($vbuf, 7, 1),
    vec($vbuf, 4, 2), vec($vbuf, 5, 2), vec($vbuf, 3, 4),
    vec($vbuf, 2, 8), vec($vbuf, 2, 16), sprintf("%08x", vec($vbuf, 2, 32))
);
print "vec=$v_reads|", unpack("H*", $vbuf), "|blen=", bytes::length($vbuf), "\n";

# 7. bytes::length on binary NUL / 0x80..0xFF strings
my $bin_blob = join("", map { chr($_) } (0, 1, 127, 128, 200, 255));
print "blob=blen:", bytes::length($bin_blob), ":hex:", unpack("H*", $bin_blob), "\n";
