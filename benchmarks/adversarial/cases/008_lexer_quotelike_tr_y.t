#!/usr/bin/env perl
# META: module=lexer class=parity title=Transliteration tr/// and y/// with delimiters, ranges, and modifiers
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

my $s = "Hello, World! 123";
my $n = ($s =~ tr/a-z/A-Z/);
is($s, "HELLO, WORLD! 123", "tr/a-z/A-Z/ uppercases ASCII");
is_num($n, 8, "tr returns exact transliteration count");

my $s2 = "aaabbbcccddd";
my $n2 = ($s2 =~ tr|a-d|1-4|s);
is($s2, "1234", "tr|||s squashes duplicate replacements");
is_num($n2, 12, "tr/s returns pre-squash match count");

my $s3 = "abc123def456";
my $n3 = ($s3 =~ tr{0-9}{}cd);
is($s3, "123456", "tr{}{}cd complement-delete keeps digits only");
is_num($n3, 6, "tr/cd returns count of deleted characters");

my $s4 = "abcdef";
my $r4 = ($s4 =~ y(a-f)[A-F]r);
is("$s4:$r4", "abcdef:ABCDEF", "y()[]r non-destructive paired transliteration");

my $s5 = "ABC";
my $n5 = ($s5 =~ tr<\x41-\x43><x-z>);
is("$s5:$n5", "xyz:3", "tr<> with hex escape range");

finish();
