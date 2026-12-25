#!/usr/bin/env perl
# META: module=stdlib class=parity title=Encode encode/decode/encode_utf8/decode_utf8/is_utf8 across charsets
use strict;
use warnings;

use Encode qw(encode decode encode_utf8 decode_utf8 is_utf8);
use utf8;

print "1..6\n";
my $str = "café 日本語 ☃";
my $bytes = encode_utf8($str);
print((!is_utf8($bytes) && length($bytes) > length($str)) ? "ok 1 - encode_utf8 produces octet bytes\n" : "not ok 1\n");

my $back = decode_utf8($bytes);
print((is_utf8($back) && $back eq $str && length($back) == 10) ? "ok 2 - decode_utf8 round-trips codepoints\n" : "not ok 2\n");

my $lat = encode("ISO-8859-1", "caf\x{e9}");
print((length($lat) == 4 && ord(substr($lat, 3, 1)) == 0xE9) ? "ok 3 - ISO-8859-1 encodes e-acute as 0xE9\n" : "not ok 3\n");

my $lat_back = decode("ISO-8859-1", $lat);
print($lat_back eq "caf\x{e9}" ? "ok 4 - ISO-8859-1 decodes back cleanly\n" : "not ok 4\n");

my $utf8_enc = encode("UTF-8", "\x{2603}");
print((length($utf8_enc) == 3 && $utf8_enc eq "\xE2\x98\x83") ? "ok 5 - encode('UTF-8') snowman is E2 98 83\n" : "not ok 5\n");

my $asc = decode("ascii", "hello123");
print($asc eq "hello123" ? "ok 6 - ascii decode works\n" : "not ok 6\n");
