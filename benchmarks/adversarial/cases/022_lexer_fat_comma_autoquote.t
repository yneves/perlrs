#!/usr/bin/env perl
# META: module=lexer class=parity title=Fat comma => autoquoting rules, unary minus, and suppression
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

sub kw { return "CALLED" }
my %h = (
    foo    => 1,
    -bar   => 2,
    if     => 3,
    sub    => 4,
    for    => 5,
    kw()   => 6,
    Foo_1  => 7,
);
is_num($h{foo}, 1, "bareword before => autoquoted");
is_num($h{"-bar"}, 2, "-bareword before => autoquoted");
is_num($h{"if"}, 3, "keyword if before => autoquoted");
is_num($h{"sub"}, 4, "keyword sub before => autoquoted");
is_num($h{"for"}, 5, "keyword for before => autoquoted");
is_num($h{"CALLED"}, 6, "parens kw() before => call sub instead of autoquoting");
is_num($h{"Foo_1"}, 7, "mixed identifier before => autoquoted");

finish();
