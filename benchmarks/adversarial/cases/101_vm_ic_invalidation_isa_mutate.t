#!/usr/bin/env perl
# META: module=vm class=parity title=Inline cache invalidation on live @ISA mutation mid-loop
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

package ParentA;
sub val { 10 }

package ParentB;
sub val { 200 }

package ParentC;
sub val { 3000 }

package DynamicChild;
our @ISA = ("ParentA");
sub new { bless {}, $_[0] }

package main;
my $c = DynamicChild->new();
my $sum = 0;

for my $round (1 .. 30) {
    if ($round % 3 == 1) { @DynamicChild::ISA = ("ParentA"); }
    elsif ($round % 3 == 2) { @DynamicChild::ISA = ("ParentB"); }
    else { @DynamicChild::ISA = ("ParentC"); }
    for (1 .. 50) {
        $sum += $c->val();
    }
}
# 10 rounds each of 50*(10 + 200 + 3000) = 10 * 50 * 3210 = 1,605,000
is_num($sum, 1605000, "1,500 calls across 30 live \@ISA mutations exact");
ok($c->isa("ParentC") && !$c->isa("ParentA"), "isa() updated after \@ISA mutation");
@DynamicChild::ISA = ("ParentA", "ParentB");
is_num($c->val(), 10, "multi-parent \@ISA picks first parent");

finish();
