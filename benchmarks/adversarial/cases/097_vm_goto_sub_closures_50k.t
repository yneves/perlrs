#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 50,000-hop dynamic closure tail-call state machine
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

my ($s0, $s1, $s2);
my $checksum = 0;

$s0 = sub {
    my ($n) = @_;
    return $checksum if $n <= 0;
    $checksum += 1;
    @_ = ($n - 1);
    goto &$s1;
};
$s1 = sub {
    my ($n) = @_;
    return $checksum if $n <= 0;
    $checksum += 2;
    @_ = ($n - 1);
    goto &$s2;
};
$s2 = sub {
    my ($n) = @_;
    return $checksum if $n <= 0;
    $checksum += 4;
    @_ = ($n - 1);
    goto &$s0;
};

# 60,000 steps = 20,000 cycles of (1+2+4=7) = 140,000
my $res = $s0->(60000);
is_num($res, 140000, "60,000-hop 3-state closure tail-call machine exact");

$checksum = 0;
my $res2 = $s1->(30000);
is_num($res2, 70000, "30,000-hop starting at s1 exact");
ok($res == $res2 * 2, "linear scaling verified");

finish();
