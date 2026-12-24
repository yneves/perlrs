use strict;
use warnings;

# Classic 08 — Pure Perl 5 LZW Compressor & Decompressor Roundtrip
# Compresses a 120 KB structured corpus using hash-table LZW, decompresses
# back to exact original text, and verifies 100% lossless roundtrip + ratio.

sub lzw_compress {
    my ($data) = @_;
    my %dict;
    for my $i (0 .. 255) { $dict{ chr($i) } = $i }
    my $next_code = 256;
    my $w = "";
    my @codes;
    my $len = length($data);

    for (my $i = 0; $i < $len; $i++) {
        my $c = substr($data, $i, 1);
        my $wc = $w . $c;
        if (exists $dict{$wc}) {
            $w = $wc;
        } else {
            push @codes, $dict{$w};
            if ($next_code < 65536) {
                $dict{$wc} = $next_code++;
            }
            $w = $c;
        }
    }
    push @codes, $dict{$w} if length($w);
    return (\@codes, $next_code);
}

sub lzw_decompress {
    my ($codes) = @_;
    my @dict = map { chr($_) } (0 .. 255);
    my $next_code = 256;
    my $prev = $dict[ $codes->[0] ];
    my @out = ($prev);

    for (my $i = 1; $i < @$codes; $i++) {
        my $k = $codes->[$i];
        my $entry;
        if ($k < @dict && defined $dict[$k]) {
            $entry = $dict[$k];
        } elsif ($k == $next_code) {
            $entry = $prev . substr($prev, 0, 1);
        } else {
            die "Bad LZW code $k";
        }
        push @out, $entry;
        if ($next_code < 65536) {
            $dict[$next_code++] = $prev . substr($entry, 0, 1);
        }
        $prev = $entry;
    }
    return join("", @out);
}

my @lines;
for (my $i = 0; $i < 2000; $i++) {
    push @lines, sprintf(
        "rec=%04d region=us-east-%d status=%s latency=%03dms payload=camel_perl_lzw_%d\n",
        $i, ($i % 4), (($i % 5) ? "OK" : "RETRY"), (($i * 17) % 250), ($i % 13)
    );
}
my $src = join("", @lines);
my ($codes, $dict_size) = lzw_compress($src);
my $restored = lzw_decompress($codes);
my $exact = ($restored eq $src) ? 1 : 0;
my $ratio = sprintf("%.2f", length($src) / (scalar(@$codes) * 2));

print "lzw src_bytes=", length($src), " codes=", scalar(@$codes),
      " dict=$dict_size ratio=${ratio}x exact=$exact\n";
