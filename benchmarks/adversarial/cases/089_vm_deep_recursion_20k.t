#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 20,000-deep recursion with frame state verification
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

no warnings 'recursion';

sub deep_sum {
    my ($n) = @_;
    return 0 if $n <= 0;
    my $local_v = ($n % 17) + 1;
    return $local_v + deep_sum($n - 1);
}

my $depth = 20000;
my $got = deep_sum($depth);
my $exp = 0;
for my $i (1 .. $depth) { $exp += ($i % 17) + 1; }
is_num($got, $exp, "20,000-deep recursion returned exact checksum ($exp)");

sub deep_depth {
    my ($n) = @_;
    return $n <= 0 ? 0 : 1 + deep_depth($n - 1);
}
is_num(deep_depth(25000), 25000, "25,000-deep linear recursion survived cleanly");
ok($got > 100000, "non-trivial accumulated value across 20k frames");

finish();
