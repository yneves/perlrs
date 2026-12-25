#!/usr/bin/env perl
# META: module=parser class=parity title=Block-scoped package { }, nested packages, versions, and ::main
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

our $top_var = 100;

package Alpha 1.23 {
    our $val = 10;
    sub get_v { $val }
    package Beta 2.5 {
        our $val = 20;
        sub get_v { $val + $Alpha::val + $::top_var }
    }
}

is(__PACKAGE__, "main", "package block restores outer package main");
is_num(Alpha::get_v(), 10, "Alpha package block sub");
is_num(Beta::get_v(), 130, "nested Beta package block accesses Alpha and ::main");
is($Alpha::VERSION, "1.23", "package Alpha 1.23 sets \$Alpha::VERSION");
is($Beta::VERSION, "2.5", "package Beta 2.5 sets \$Beta::VERSION");

finish();
