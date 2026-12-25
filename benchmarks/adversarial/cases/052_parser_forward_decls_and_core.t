#!/usr/bin/env perl
# META: module=parser class=parity title=Forward sub declarations, stubs, CORE:: calls, and sub attributes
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

sub fwd_calc;
sub proto_fwd ($);

is_num(fwd_calc(6, 7), 42, "call to forward-declared sub before definition");
my @a = (1, 2, 3);
is_num(proto_fwd(@a), 3, 'forward-declared ($) prototype enforced before definition');

sub fwd_calc { $_[0] * $_[1] }
{
    no warnings 'prototype';
    sub proto_fwd ($) { $_[0] }
}

{
    sub length { return 999 }
    is_num(main::length("hi"), 999, "user sub overrides package length");
    is_num(CORE::length("hello"), 5, "CORE::length bypasses override");
}

my $x = 1;
sub attr_lv :lvalue { $x }
attr_lv() = 77;
is_num($x, 77, ":lvalue subroutine attribute works cleanly");

finish();
