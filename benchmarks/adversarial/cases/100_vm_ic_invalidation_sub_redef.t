#!/usr/bin/env perl
# META: module=vm class=parity title=Inline cache invalidation storm: redefining method 50 times mid-loop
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

package HotCls;
sub new { bless { x => $_[1] }, $_[0] }
sub compute { my ($s, $k) = @_; $s->{x} + $k }

package main;
my $obj = HotCls->new(10);
my $total = 0;
my $expected = 0;

for my $epoch (1 .. 50) {
    {
        no warnings 'redefine';
        no strict 'refs';
        my $mult = $epoch;
        *HotCls::compute = sub { my ($s, $k) = @_; $s->{x} * $mult + $k };
    }
    for my $i (1 .. 100) {
        $total += $obj->compute($i);
        $expected += 10 * $epoch + $i;
    }
}
is_num($total, $expected, "5,000 calls across 50 live method redefinitions exact ($expected)");
is_num($obj->compute(7), 507, "final redefined method active");
ok($obj->can("compute"), "can() reflects redefined method");

finish();
