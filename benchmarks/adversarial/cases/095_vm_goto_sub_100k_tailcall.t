#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 100,000-hop goto &sub tail-call chain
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

sub tc_loop {
    my ($n, $acc) = @_;
    return $acc if $n <= 0;
    @_ = ($n - 1, $acc + ($n & 15));
    goto &tc_loop;
}

my $N = 100000;
my $got = tc_loop($N, 0);
my $exp = 0;
for my $i (1 .. $N) { $exp += ($i & 15); }
is_num($got, $exp, "100,000-hop goto &tc_loop exact checksum ($exp)");

my $depth_seen = 0;
sub tc_check_stack {
    my ($n) = @_;
    if ($n <= 0) {
        my $d = 0;
        $d++ while caller($d);
        $depth_seen = $d;
        return 42;
    }
    @_ = ($n - 1);
    goto &tc_check_stack;
}
is_num(tc_check_stack(20000), 42, "20,000-hop stack-check tail call returned 42");
ok($depth_seen <= 2, "caller() stack depth stayed O(1) ($depth_seen <= 2)");

finish();
