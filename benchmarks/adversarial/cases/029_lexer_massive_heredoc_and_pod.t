#!/usr/bin/env perl
# META: module=lexer class=breaker title=Lexing 1,500 interleaved POD blocks and 400 stacked heredocs
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

my @src = ("my \$tot = 0;");
my $exp_len = 0;
for my $i (1 .. 400) {
    my $tag = "EOF_$i";
    my $payload = "line_${i}_payload";
    push @src, "=pod\nignored pod block $i with {{{ garbage }}}\n=cut";
    push @src, "\$tot += length(<<'$tag');\n$payload\n$tag";
    $exp_len += length($payload) + 1;
}
for my $j (1 .. 1100) {
    push @src, "=head1 SEC_$j\ntext $j\n=cut";
}
push @src, "\$tot;";
my $got = eval join("\n", @src);
ok(!$@, "1,500 POD blocks + 400 heredocs lexed without error");
is_num($got, $exp_len, "total heredoc byte count exact ($exp_len)");
ok($exp_len > 5000, "non-trivial heredoc payload processed");

finish();
