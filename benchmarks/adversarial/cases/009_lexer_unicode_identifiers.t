#!/usr/bin/env perl
# META: module=lexer class=parity title=UTF-8 Unicode identifiers for scalars, arrays, hashes, and subs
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

use utf8;
my $café = 10;
my $αβγ = 20;
my @日本語 = (1, 2, 3);
my %λ_map = (π => 314, δ => 42);

sub π_calc {
    my ($μ) = @_;
    return $μ * 2 + $café;
}

is_num($café + $αβγ, 30, "Unicode scalar identifiers arithmetic");
is_num(scalar(@日本語), 3, "CJK array identifier");
is_num($λ_map{π} + $λ_map{δ}, 356, "Greek hash identifier and keys");
is_num(π_calc(5), 20, "Greek subroutine identifier");

package ΩPkg;
sub νέος { return bless { val => $_[1] }, $_[0]; }
sub τιμή { return $_[0]->{val} * 3; }

package main;
my $obj = ΩPkg->νέος(11);
is_num($obj->τιμή(), 33, "Unicode package and method identifiers");

finish();
