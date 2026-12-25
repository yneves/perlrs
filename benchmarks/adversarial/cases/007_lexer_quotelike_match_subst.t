#!/usr/bin/env perl
# META: module=lexer class=parity title=Quote-like m and s operators with diverse paired and unpaired delimiters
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

my $s = "foo/bar/baz";
ok($s =~ m!foo/bar!, "m!! avoids leaning toothpicks");
ok($s =~ m{foo/bar/baz}, "m{} paired braces");
ok($s =~ m(foo/(bar)), "m() paired parens with nested capture");
is($1, "bar", "nested capture inside m()");
ok($s =~ m<bar/baz>, "m<> paired angle brackets");

my $lit = 'foo/bar';
my $lit_ok = ($lit =~ m'foo/bar');
ok($lit_ok, "m'' single-quote delimiter matches literal slash");

my $t = "a1 b2 c3";
$t =~ s{([a-z])(\d)}{$2$1}g;
is($t, "1a 2b 3c", "s{}{} paired braces");

my $u = "hello world";
$u =~ s(hello)[HI];
is($u, "HI world", "s()[] asymmetric paired delimiters");

my $v = "one-two-three";
$v =~ s|two|TWO|;
is($v, "one-TWO-three", "s||| unpaired pipe delimiter");

my $w = "x=1";
my $r = $w =~ s<1><99>r;
is("$w:$r", "x=1:x=99", "s<><>r non-destructive paired substitution");

finish();
