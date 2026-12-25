#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 100,000-hop mutual goto &ping / goto &pong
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

sub ping {
    my ($n, $a, $b) = @_;
    return $a + $b if $n <= 0;
    @_ = ($n - 1, $a + 1, $b + 2);
    goto &pong;
}
sub pong {
    my ($n, $a, $b) = @_;
    return $a - $b if $n <= 0;
    @_ = ($n - 1, $a + 3, $b + 1);
    goto &ping;
}

# 100,000 hops = 50,000 ping->pong + 50,000 pong->ping, lands on ping(0)
# Each pair adds (4, 3) => a=200000, b=150000 => a+b=350000
is_num(ping(100000, 0, 0), 350000, "100,000-hop mutual ping/pong exact");
# 99,999 hops lands on pong(0): 49999 pairs (199996, 149997) + 1 ping (199997, 149999) => a-b = 49998
is_num(ping(99999, 0, 0), 49998, "99,999-hop mutual ping/pong landing on pong exact");
is_num(pong(50000, 10, 5), 10 + 25000*4 - (5 + 25000*3), "50,000-hop starting at pong exact");

finish();
