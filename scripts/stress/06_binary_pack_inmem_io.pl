use strict;
use warnings;

# 1. Binary packet framing/unframing with pack/unpack
my $payload1 = "hello";
my $payload2 = "world!";
my $pkt = pack("N n C a* Z*", 0xDEADBEEF, 0x1234, 42, "ABCD", "nul");
my ($magic, $ver, $flag, $tag, $zstr) = unpack("N n C a4 Z*", $pkt);
print sprintf("pkt=%08x:%04x:%d:%s:%s\n", $magic, $ver, $flag, $tag, $zstr);

my $hex = unpack("H*", pack("V v x2", 0x11223344, 0x5566));
print "le_hex=$hex\n";

my $bits = unpack("B8", pack("C", 0xA5));
print "bits=$bits\n";

my $lp = pack("n/a* n/a*", $payload1, $payload2);
my @unp = unpack("(n/a*)*", $lp);
print "lenpfx=", join("|", @unp), "\n";

# 2. In-memory scalar filehandle write/read/seek/tell/eof
my $buf = "";
open my $wfh, ">", \$buf or die "open write failed: $!";
print $wfh "line1\nline2\n\npara2a\npara2b\n---END---";
close $wfh;
print "buf_len=", length($buf), "\n";

open my $rfh, "<", \$buf or die "open read failed: $!";
my $chunk = "";
my $nread = read($rfh, $chunk, 5);
my $pos1 = tell($rfh);
seek($rfh, 6, 0);
my $l2 = <$rfh>;
chomp $l2;
my $eof_mid = eof($rfh) ? 1 : 0;
seek($rfh, 0, 2);
my $eof_end = eof($rfh) ? 1 : 0;
close $rfh;
print "io=$nread:$chunk:$pos1:$l2:$eof_mid:$eof_end\n";

# 3. Paragraph mode ($/ = ""), slurp ($/ = undef), custom separator
my @paras;
{
    local $/ = "";
    open my $pfh, "<", \$buf or die $!;
    while (<$pfh>) {
        s/\n/;/g;
        push @paras, $_;
    }
    close $pfh;
}
print "paras=", scalar(@paras), ":", join("|", @paras), "\n";

my $slurped;
{
    local $/ = undef;
    open my $sfh, "<", \$buf or die $!;
    $slurped = <$sfh>;
    close $sfh;
}
print "slurp_eq=", ($slurped eq $buf ? 1 : 0), "\n";

my @custom;
{
    local $/ = "---";
    my $sep_src = "aa---bb---cc";
    open my $cfh, "<", \$sep_src or die $!;
    @custom = <$cfh>;
    close $cfh;
}
print "custom=", join("|", map { "<$_>" } @custom), "\n";

# 4. sprintf formatting edge cases
print sprintf(
    "fmt=%08x|%+-10.3f|%-8s|%*.*f|%8\$s:%7\$04d\n",
    0xBEEF, 3.1415926, "abc", 8, 2, 12.3456, 7, "seven"
);
