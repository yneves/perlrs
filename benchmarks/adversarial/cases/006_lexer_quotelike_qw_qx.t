#!/usr/bin/env perl
# META: module=lexer class=parity title=Quote-like qw word lists with nested delimiters and qx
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

my @a = qw(alpha beta gamma);
is(join(",", @a), "alpha,beta,gamma", "basic qw()");

my @b = qw{ a{b} c{d{e}} f };
is(join("|", @b), "a{b}|c{d{e}}|f", "nested braces inside qw{}");

my @c = qw[ x[0] y[1] ];
is(join("|", @c), "x[0]|y[1]", "nested brackets inside qw[]");

my @d = qw! one two\!three four !;
is(join("|", @d), "one|two!three|four", "escaped delimiter in qw!!");

my @e = qw();
is_num(scalar(@e), 0, "empty qw() yields 0 elements");

my @f = qw/   lead   trail   /;
is(join(":", @f), "lead:trail", "leading and trailing whitespace trimmed in qw//");

my $out1 = qx'printf hello';
is($out1, "hello", "qx with single-quote delimiter");

my $word = "world";
my $out2 = qx(printf %s $word);
is($out2, "world", "qx() with interpolation");

finish();
