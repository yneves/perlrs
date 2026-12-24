use strict;
use warnings;
use utf8;
use feature 'fc';

binmode STDOUT, ':utf8';

# 1. Multibyte UTF-8 literals & character vs bytes semantics
my $cafe   = "café";
my $jp     = "日本語";
my $rocket = "🚀";
my $mix    = "$cafe-$jp-$rocket";

print "chars_len=", length($cafe), ",", length($jp), ",", length($rocket), ",", length($mix), "\n";
print "chars_sub=", substr($mix, 0, 4), "|", substr($mix, 5, 3), "|", substr($mix, 9, 1), "\n";
print "chars_idx=", index($mix, "é"), ",", index($mix, "語"), ",", rindex($mix, "-"), "\n";
print "chars_rev=", scalar(reverse($cafe)), "|", scalar(reverse($jp)), "\n";
print "chars_split=", join(":", split //, $jp), "\n";

{
    use bytes;
    my $blen_cafe   = length($cafe);
    my $blen_jp     = length($jp);
    my $blen_rocket = length($rocket);
    my $blen_mix    = length($mix);
    my $bsub_hex    = unpack("H*", substr($cafe, 3, 2));
    my $bidx        = index($mix, "\xE6\x97\xA5"); # UTF-8 bytes of '日'
    print "bytes_len=$blen_cafe,$blen_jp,$blen_rocket,$blen_mix sub=$bsub_hex idx=$bidx\n";
}

# Explicit bytes:: calls outside lexical `use bytes`
require bytes;
print "bytes_fn=", bytes::length($mix), "|", unpack("H*", bytes::substr($rocket, 0, 4)), "\n";

# 2. Unicode case conversion & fc (foldcase)
my $sharp  = "straße";
my $lig    = "\x{FB01}le"; # ﬁle
my $greek  = "Δῆμος";
print "case=", uc($cafe), "|", lc("CAFÉ"), "|", ucfirst($cafe), "|", lcfirst("CAFÉ"), "\n";
print "fc=", fc($sharp), "|", fc($lig), "|", fc($greek), "\n";

# 3. \N{U+...}, \x{...}, chr/ord > 255
my $u_lit = "\N{U+1F680}\x{3042}\x{00E9}";
my @ords  = map { ord($_) } split //, $u_lit;
my $rebuilt = join("", map { chr($_) } @ords);
print "codepoints=", join(",", @ords), " eq=", ($rebuilt eq $u_lit ? 1 : 0), "\n";

# 4. utf8::encode / decode / upgrade / downgrade / is_utf8
my $s1 = "café🚀";
my $is1 = utf8::is_utf8($s1) ? 1 : 0;
utf8::encode($s1);
my $is2 = utf8::is_utf8($s1) ? 1 : 0;
my $enc_len = length($s1);
my $dec_ok = utf8::decode($s1) ? 1 : 0;
my $is3 = utf8::is_utf8($s1) ? 1 : 0;
my $dec_len = length($s1);

my $lat = "\x{E9}";
my $up_len = utf8::upgrade($lat);
my $is_up  = utf8::is_utf8($lat) ? 1 : 0;
my $dg_ok  = utf8::downgrade($lat, 1) ? 1 : 0;
my $wide   = "\x{2603}";
my $dg_fail = utf8::downgrade($wide, 1) ? 1 : 0;
print "utf8_api=$is1->$is2($enc_len)->$dec_ok:$is3($dec_len)|up=$up_len:$is_up|dg=$dg_ok:$dg_fail\n";

# 5. Regex Unicode properties (\p{Lu}, \p{Ll}, \p{Nd}, \p{Alphabetic}) and /i casefolding
my $sample = "Café123 Δέλτα45";
my @uppers = ($sample =~ /(\p{Lu})/g);
my @lowers = ($sample =~ /(\p{Ll})/g);
my @digits = ($sample =~ /(\p{Nd})/g);
my $alpha_cnt = () = ($sample =~ /\p{Alphabetic}/g);
print "props=U:", join("", @uppers), "|L:", join("", @lowers), "|D:", join("", @digits), "|A:$alpha_cnt\n";

my $ci_hits = join(",",
    ($sharp =~ /STRASSE/i ? 1 : 0),
    ($cafe  =~ /CAFÉ/i    ? 1 : 0),
    ($lig   =~ /FILE/i    ? 1 : 0),
    ("\x{03A3}" =~ /\x{03C3}/i ? 1 : 0),
);
print "ci=$ci_hits\n";

# 6. tr/// on Unicode characters
my $tr_str = "café αβγ café";
my $tr_cnt = ($tr_str =~ tr/éαβγ/ÉΑΒΓ/);
print "tr=$tr_cnt:$tr_str\n";
