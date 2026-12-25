#!/usr/bin/env perl
# META: module=parser class=parity title=try/catch exception syntax, nesting, rethrow, and lexical scoping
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

use feature 'try';
no warnings 'experimental::try';

my $caught = "";
try {
    die "boom1\n";
} catch ($e) {
    $caught = $e;
}
is($caught, "boom1\n", "basic try/catch captures exception");

my $ok_path = 0;
try {
    $ok_path = 77;
} catch ($e) {
    $ok_path = -1;
}
is_num($ok_path, 77, "non-throwing try skips catch");

my $outer_e = "";
my $inner_e = "";
try {
    try {
        die "inner_err\n";
    } catch ($e) {
        $inner_e = $e;
        die "rethrown:$e";
    }
} catch ($e) {
    $outer_e = $e;
}
is($inner_e, "inner_err\n", "inner catch saw inner_err");
is($outer_e, "rethrown:inner_err\n", "outer catch saw rethrown error");

sub ret_from_try {
    my ($flag) = @_;
    try {
        return "from_try" if !$flag;
        die "fail\n";
    } catch ($e) {
        return "from_catch";
    }
}
is(ret_from_try(0), "from_try", "return inside try exits enclosing sub");
is(ret_from_try(1), "from_catch", "return inside catch exits enclosing sub");

finish();
