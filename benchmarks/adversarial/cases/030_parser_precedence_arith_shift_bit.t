#!/usr/bin/env perl
# META: module=parser class=parity title=Deep arithmetic, power, unary, shift, and bitwise operator precedence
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

is_num(2 ** 3 ** 2, 512, "** is right-associative (2**(3**2))");
is_num(-2 ** 4, -16, "unary minus binds looser than ** (- (2**4))");
is_num((-2) ** 4, 16, "parenthesized negative base raised to even power");
is_num(2 + 3 * 4 ** 2, 50, "** > * > +");
is_num(100 - 20 - 5, 75, "subtraction is left-associative");
is_num(24 / 6 / 2, 2, "division is left-associative");
is_num(1 << 2 + 1, 8, "+ binds tighter than <<");
is_num(16 >> 1 + 1, 4, "+ binds tighter than >>");
is_num((7 & 3) | (8 & 12), 11, "bitwise & and |");
is_num(1 | 2 & 0, 1, "& binds tighter than |");
is_num(3 ^ 1 & 0, 3, "& binds tighter than ^");
is("a" x 2 . "b" x 3, "aabbb", "x binds tighter than .");

finish();
