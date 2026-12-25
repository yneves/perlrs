#!/usr/bin/env perl
# META: module=value class=parity title=Scalar::Util::dualvar numeric/string duality, truthiness, looks_like_number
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

use Scalar::Util qw(dualvar looks_like_number);

my $d1 = dualvar(42, "answer");
is_num($d1 + 0, 42, "dualvar numeric value == 42");
is("$d1", "answer", "dualvar string value eq 'answer'");
ok($d1 == 42 && $d1 eq "answer", "dualvar passes both == and eq");

my $d2 = dualvar(0, "nonzero_str");
ok($d2 ? 1 : 0, "dualvar(0, 'nonzero_str') is truthy (string governs bool)");
is_num($d2 + 1, 1, "dualvar(0, 'nonzero_str') + 1 == 1");

my $d3 = dualvar(1, "");
ok(!$d3, "dualvar(1, '') is falsy (empty string governs bool)");
is_num($d3 + 5, 6, "dualvar(1, '') + 5 == 6");

my $d4 = dualvar(1, "0");
ok(!$d4, "dualvar(1, '0') is falsy ('0' string governs bool)");

my $d5 = dualvar(42, "42");
ok(looks_like_number($d5), "looks_like_number true on numeric-string dualvar");
ok(looks_like_number("  -3.14e+2  "), "looks_like_number true on sci float string");
ok(!looks_like_number("hello"), "looks_like_number false on non-numeric string");

finish();
