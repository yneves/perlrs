use strict;
use warnings;

# 1. Stateful /gc + \G + pos() tokenizer
my $expr = 'let foo_1 = (42 + 3.5) * "hi\\n" # comment';
my @toks;
pos($expr) = 0;
while (1) {
    if ($expr =~ /\G\s+/gc) {
        next;
    } elsif ($expr =~ /\G#.*$/mgc) {
        push @toks, "CMT";
    } elsif ($expr =~ /\G([a-zA-Z_]\w*)/gc) {
        push @toks, "ID:$1";
    } elsif ($expr =~ /\G(\d+(?:\.\d+)?)/gc) {
        push @toks, "NUM:$1";
    } elsif ($expr =~ /\G("(?:\\.|[^"\\])*")/gc) {
        push @toks, "STR:$1";
    } elsif ($expr =~ /\G([=+*()\/-])/gc) {
        push @toks, "OP:$1";
    } else {
        last;
    }
}
print "toks=", join("|", @toks), "\n";

# 2. Named captures + %+ + backreferences + lookaround
my $kv_src = "alpha=123 alpha; beta=456 gamma; delta=789 delta; eq=999 eq";
my @named;
while ($kv_src =~ /(?<key>[a-z]+)=(?<val>\d+)\s+\k<key>/g) {
    push @named, "$+{key}:$+{val}";
}
print "named=", join(",", @named), "\n";

my $backref = "ababa xyxy foo bar baz quux";
my @dups;
while ($backref =~ /\b(\w{2})\1\b/g) {
    push @dups, $1;
}
print "dups=", join(",", @dups), "\n";

my $la = "foo1 bar2 foo3 baz400";
my @la_hits = ($la =~ /(?<=foo)(\d+)|(?!foo)[a-z]+(?=\d{3})/g);
my @la_clean = map { defined $_ ? $_ : "-" } @la_hits;
print "look=", join(",", @la_clean), "\n";

# 3. s///ge with closure side effects & s///r non-destructive
my $n = 0;
my $text = "x=2 y=10 z=5 w=7";
my $replaced = ($text =~ s/([a-z])=(\d+)/do { $n++; "$1=" . ($2 * $n) }/ger);
print "orig=$text\n";
print "repl=$replaced count=$n\n";

# 4. /m /s /x and qr// composition + interpolation
my $re_word = qr/[a-z]+/i;
my $re_pair = qr/
    ^ \s*
    ($re_word)   # key
    \s* : \s*
    (.+?)        # val
    \s* $
/mx;
my $doc = "  Host : example.org\n  Port: 8080\n  Mode : fast  ";
my @pairs;
while ($doc =~ /$re_pair/g) {
    push @pairs, "$1=$2";
}
print "pairs=", join(",", @pairs), "\n";

my $multi = "BEGIN\nline1\nline2\nEND";
if ($multi =~ /BEGIN(.*?)END/s) {
    my $inner = $1;
    $inner =~ s/\n/;/g;
    print "dotall=$inner\n";
}

# 5. split with captures and negative/zero/positive limits
my $sp = "a,,b,c,,";
print "split_neg=", join("|", map { "<$_>" } split(/,/, $sp, -1)), "\n";
print "split_0=", join("|", map { "<$_>" } split(/,/, $sp, 0)), "\n";
print "split_2=", join("|", map { "<$_>" } split(/,/, $sp, 2)), "\n";
print "split_cap=", join("|", map { "<$_>" } split(/([+-])/, "1+2-3")), "\n";

# 6. tr/// with ranges, /c, /d, /s, /r
my $tr_in = "Hello,   WORLD!!! 12345";
print "tr_rot=", ($tr_in =~ tr/a-zA-Z/n-za-mN-ZA-M/r), "\n";
print "tr_cds=", ($tr_in =~ tr/a-zA-Z/ /csr), "\n";
print "tr_del=", ($tr_in =~ tr/0-9 //dr), "\n";
my $tr_cnt = ($tr_in =~ tr/lL/xX/);
print "tr_mod=$tr_in cnt=$tr_cnt\n";
