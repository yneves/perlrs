#!/usr/bin/env perl
# META: module=parser class=parity title=Immediately invoked anonymous subs, curried closures, and __SUB__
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

use feature 'current_sub';

my $iife = sub { my ($a, $b) = @_; $a * $b + 1 }->(6, 7);
is_num($iife, 43, "immediately invoked anonymous sub");

my $curry4 = sub {
    my ($a) = @_;
    return sub {
        my ($b) = @_;
        return sub {
            my ($c) = @_;
            return sub {
                my ($d) = @_;
                return $a * 1000 + $b * 100 + $c * 10 + $d;
            };
        };
    };
};
is_num($curry4->(1)->(2)->(3)->(4), 1234, "4-level curried closure chain");

my $fact = sub {
    my ($n) = @_;
    return $n <= 1 ? 1 : $n * __SUB__->($n - 1);
};
is_num($fact->(7), 5040, "__SUB__ anonymous recursive factorial");

my ($even, $odd);
$even = sub { my $n = shift; $n == 0 ? 1 : $odd->($n - 1) };
$odd  = sub { my $n = shift; $n == 0 ? 0 : $even->($n - 1) };
my $mut_ok = ($even->(20) && !$even->(21) && $odd->(21)) ? 1 : 0;
ok($mut_ok, "mutually recursive anonymous closures");

finish();
