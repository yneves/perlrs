#!/usr/bin/env perl
# META: module=compiler class=parity title=my vs our vs state persistence across calls and closure instances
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

use feature 'state';

sub counter {
    state $n = 0;
    return ++$n;
}
is(counter() . "," . counter() . "," . counter(), "1,2,3", "state persists across sub calls");

sub false_init {
    state $calls = 0;
    state $flag = 0;
    $calls++;
    return "$calls:$flag";
}
is(false_init() . "|" . false_init(), "1:0|2:0", "state initialized once even when value is 0");

sub make_acc {
    my ($step) = @_;
    return sub {
        state $total = 0;
        $total += $step;
        return $total;
    };
}
my $a1 = make_acc(3);
my $a2 = make_acc(10);
is($a1->() . "," . $a1->(), "3,6", "closure 1 state accumulates independently");
is($a2->() . "," . $a2->(), "10,20", "closure 2 has separate state pad");

our $shared = 5;
sub bump_shared {
    no warnings 'misc';
    our $shared;
    $shared += 7;
}
bump_shared();
is_num($shared, 12, "our aliases package global across blocks");

finish();
