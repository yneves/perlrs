#!/usr/bin/env perl
# META: module=vm class=parity title=caller() across eval string, eval block, __ANON__ closures, and goto &sub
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

sub target_fn {
    my @c0 = caller(0);
    my @c1 = caller(1);
    return ($c0[3] // "") . "|" . ($c1[3] // "");
}
sub bounce_fn {
    goto &target_fn;
}
sub wrapper_fn {
    return bounce_fn();
}
is(wrapper_fn(), "main::target_fn|main::wrapper_fn", "goto &sub replaces bounce_fn frame in caller()");

my $anon_res = sub {
    my @c = caller(0);
    return $c[3];
}->();
is($anon_res, "main::__ANON__", "anonymous sub reports __ANON__ in caller()");

my $ev_blk = eval {
    my @c = caller(0);
    return $c[3];
};
is($ev_blk, "(eval)", "eval block reports (eval) in caller()");

my $ev_str = eval 'my @c = caller(0); ($c[3] // "") . ":" . ($c[6] // "")';
ok($ev_str =~ /^\(eval\):/, "eval string reports (eval) and evaltext in caller()");

finish();
