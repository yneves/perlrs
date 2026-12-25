#!/usr/bin/env perl
# META: module=parser class=parity title=Deeply nested right-associative and lvalue ternary expressions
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

sub classify {
    my ($n) = @_;
    return $n < 0  ? "neg"
         : $n == 0 ? "zero"
         : $n < 10 ? "small"
         : $n < 100 ? "med"
         : "large";
}
is(classify(-5), "neg", "chained ternary branch 1");
is(classify(0), "zero", "chained ternary branch 2");
is(classify(7), "small", "chained ternary branch 3");
is(classify(42), "med", "chained ternary branch 4");
is(classify(999), "large", "chained ternary default branch");

my ($p, $q) = (1, 2);
(1 ? $p : $q) = 100;
(0 ? $p : $q) = 200;
is("$p:$q", "100:200", "lvalue ternary selects assignable variable");

my @list = (1 ? (10, 20) : (30, 40));
is(join(",", @list), "10,20", "ternary in list context");

my $nested = (1 ? (0 ? 1 : (1 ? 77 : 88)) : 99);
is_num($nested, 77, "deeply nested ternary in true branch");

finish();
