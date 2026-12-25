#!/usr/bin/env perl
# META: module=parser class=parity title=Named unary operator precedence vs list operators and paren trap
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

is_num(length "abc" . "def", 6, "list/concat tighter or looser: length('abc'.'def') == 6");
is(length("abc") . "def", "3def", "length('abc') with parens binds only to 'abc'");
is_num(abs -5 + 2, 3, "abs(-5 + 2) == 3 because + binds tighter than named unary");
is_num(abs(-5) + 2, 7, "abs(-5) + 2 == 7 with explicit parens");
is_num(int 3.9 + 1.9, 5, "int(3.9 + 1.9) == 5");
is_num(int(3.9) + 1.9, 4.9, "int(3.9) + 1.9 == 4.9");

my @res = (1, 2, join("-", "a", "b"), 3);
is(join("|", @res), "1|2|a-b|3", "list operator inside list literal");

sub bump_v { $_[0] + 1 }
my $v = (bump_v(1), bump_v(2), bump_v(3));
is_num($v, 4, "comma operator in scalar context returns rightmost operand");

finish();
