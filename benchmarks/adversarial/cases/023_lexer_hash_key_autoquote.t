#!/usr/bin/env perl
# META: module=lexer class=parity title=Hash subscript autoquoting vs expressions and suppression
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

sub keyfn { return "DYN" }
my %h = (
    foo   => 10,
    -neg  => 20,
    shift => 30,
    DYN   => 40,
    3     => 50,
);
is_num($h{foo}, 10, "bareword hash key autoquoted");
is_num($h{-neg}, 20, "-bareword hash key autoquoted");
is_num($h{shift}, 30, "builtin name hash key autoquoted");
is_num($h{ +keyfn }, 40, "unary + suppresses hash key autoquoting");
is_num($h{ keyfn() }, 40, "parens force sub call in hash subscript");
is_num($h{ 1 + 2 }, 50, "arithmetic expression not autoquoted");

sub get_key {
    my $href = shift;
    return $href->{ shift() };
}
is_num(get_key(\%h, "foo"), 10, "shift() inside hash subscript calls shift");

finish();
