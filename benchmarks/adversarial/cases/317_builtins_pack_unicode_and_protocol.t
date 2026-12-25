#!/usr/bin/env perl
# META: module=builtins class=parity title=pack/unpack U* Unicode codepoints and binary TLV packet parser
use strict;
use warnings;

print "1..4\n";

my @cps = (0x41, 0x00E9, 0x03B1, 0x4E2D, 0x1F680);
my $utf = pack("U*", @cps);
my @back = unpack("U*", $utf);
print +(join(",", @back) eq join(",", @cps) ? "ok 1" : "not ok 1"), " - U* roundtrips ASCII, Latin-1, Greek, Han, and astral emoji\n";

# Build a binary framing packet: magic(4B) + version(u8) + flags(u8) + count(BE16) + TLVs(u8 type + BE16 len + payload)
my @tlvs = ( [1, "host.local"], [2, "8080"], [7, "tls1.3"] );
my $pkt = pack("a4 C C n", "PLRS", 1, 0x05, scalar(@tlvs));
for my $t (@tlvs) {
    $pkt .= pack("C n/a*", $t->[0], $t->[1]);
}

my ($magic, $ver, $flags, $cnt, $rest) = unpack("a4 C C n a*", $pkt);
print +($magic eq "PLRS" && $ver == 1 && $flags == 5 && $cnt == 3 ? "ok 2" : "not ok 2"), " - parsed binary packet header accurately\n";

my @parsed;
my $off = 0;
for (1 .. $cnt) {
    my ($type, $len) = unpack("\@$off C n", $rest);
    $off += 3;
    my $val = substr($rest, $off, $len);
    $off += $len;
    push @parsed, "$type=$val";
}
print +(join(";", @parsed) eq "1=host.local;2=8080;7=tls1.3" ? "ok 3" : "not ok 3"), " - decoded all 3 TLV records accurately\n";
print +($off == length($rest) ? "ok 4" : "not ok 4"), " - consumed exact payload byte length\n";
