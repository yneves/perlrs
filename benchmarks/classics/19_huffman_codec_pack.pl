use strict;
use warnings;

# Classic 19 — Pure Perl 5 Huffman Coding Compressor & Bitstream Decoder
# Builds a Huffman tree from symbol frequencies, packs variable-length bit
# codes via pack("B*", ...), unpacks & decodes bit-by-bit back to the exact
# original 60 KB text, and checks lossless roundtrip + compression ratio.

sub build_tree {
    my ($text) = @_;
    my %freq;
    my $len = length($text);
    for (my $i = 0; $i < $len; $i++) {
        $freq{ substr($text, $i, 1) }++;
    }
    my @nodes = map { [ $freq{$_}, $_, undef, undef ] } sort keys %freq;
    while (@nodes > 1) {
        @nodes = sort { $a->[0] <=> $b->[0] || (($a->[1] // "\xff") cmp ($b->[1] // "\xff")) } @nodes;
        my $l = shift @nodes;
        my $r = shift @nodes;
        push @nodes, [ $l->[0] + $r->[0], undef, $l, $r ];
    }
    return $nodes[0];
}

sub build_codes {
    my ($node, $prefix, $codes) = @_;
    if (defined $node->[1]) {
        $codes->{ $node->[1] } = length($prefix) ? $prefix : "0";
        return;
    }
    build_codes($node->[2], $prefix . "0", $codes);
    build_codes($node->[3], $prefix . "1", $codes);
}

my $src = (
    "Perl 5 excels at text munging, binary pack/unpack, regular expressions, " .
    "and rapid prototyping: Camel power! eeeee ttttt aaaaa ooooo iiiii nnnnn.\n"
) x 400;

my $tree = build_tree($src);
my %codes;
build_codes($tree, "", \%codes);

# Encode to bitstring and pack into bytes
my @bits;
my $slen = length($src);
for (my $i = 0; $i < $slen; $i++) {
    push @bits, $codes{ substr($src, $i, 1) };
}
my $bitstr = join("", @bits);
my $nbits = length($bitstr);
my $packed = pack("B*", $bitstr);

# Unpack and decode via Huffman tree
my $unpacked_bits = substr(unpack("B*", $packed), 0, $nbits);
my @decoded;
my $cur = $tree;
for (my $i = 0; $i < $nbits; $i++) {
    my $b = substr($unpacked_bits, $i, 1);
    $cur = ($b eq '0') ? $cur->[2] : $cur->[3];
    if (defined $cur->[1]) {
        push @decoded, $cur->[1];
        $cur = $tree;
    }
}
my $restored = join("", @decoded);
my $exact = ($restored eq $src) ? 1 : 0;
my $ratio = sprintf("%.2f", length($src) / length($packed));

print "huffman src_bytes=", length($src), " packed_bytes=", length($packed),
      " symbols=", scalar(keys %codes), " ratio=${ratio}x exact=$exact\n";
