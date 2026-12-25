#!/usr/bin/env perl
# META: module=vm class=parity title=local on array elements, hash elements (existing & missing), slices, and globs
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

our @A = (10, 20, 30, 40);
our %H = (a => 1, b => 2);

{
    local $A[1] = 200;
    local $A[3] = 400;
    local $H{a} = 100;
    local $H{ghost} = 999;
    local $H{b} = 200;
    local $H{ghost2} = 888;
    is(join(",", @A), "10,200,30,400", "localized array elements active inside block");
    is("$H{a}:$H{b}:$H{ghost}:$H{ghost2}", "100:200:999:888", "localized hash elements active");
}
is(join(",", @A), "10,20,30,40", "array elements restored on block exit");
is("$H{a}:$H{b}", "1:2", "existing hash elements restored");
ok(!exists($H{ghost}) && !exists($H{ghost2}), "localized non-existent hash keys deleted on exit");

sub glob_fn { "ORIGINAL" }
{
    no warnings 'redefine';
    local *glob_fn = sub { "MOCKED" };
    is(glob_fn(), "MOCKED", "local *glob_fn mocks subroutine in dynamic scope");
}
is(glob_fn(), "ORIGINAL", "local *glob_fn restored after scope exit");

finish();
