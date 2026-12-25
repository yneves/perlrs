#!/usr/bin/env perl
# META: module=parser class=parity title=High vs low precedence logical ops, assignment associativity, and comma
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

my $a = 0 || 5;
is_num($a, 5, "|| binds tighter than =");

my $b = 0;
my $or_hit = 0;
my $c = ($b = 0) or ($or_hit = 99);
is_num($b, 0, "or binds looser than =");
is_num($c, 0, "lhs of or evaluated as assignment result");
is_num($or_hit, 99, "rhs of or executed because assignment returned 0");

my ($x, $y, $z) = (1, 2, 3);
$x = $y = $z = 42;
is("$x:$y:$z", "42:42:42", "chained = is right-associative");

my $v = 10;
$v += $v *= 2;
is_num($v, 40, "right-associative compound assignment");

is_num((1 || 0 && 0), 1, "&& binds tighter than ||");
is_num((0 && 1 || 7), 7, "&& evaluated before ||");
is_num((not 0 && 0), 1, "&& binds tighter than low-precedence not");
ok((1 xor 0) && !(1 xor 1) && !(0 xor 0), "low-precedence xor truth table");

finish();
