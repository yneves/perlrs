#!/usr/bin/env perl
# META: module=vm class=parity title=Diamond inheritance DFS vs C3 MRO, SUPER::, next::method, can/isa/DOES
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

use mro;

package RootM;
sub who { "Root" }
sub chain { "Root" }

package LeftM;
our @ISA = ("RootM");
sub chain { my $s = shift; "Left>" . $s->next::method() }

package RightM;
our @ISA = ("RootM");
sub who { "Right" }
sub chain { my $s = shift; "Right>" . $s->next::method() }

package DiamDFS;
our @ISA = ("LeftM", "RightM");

package DiamC3;
our @ISA = ("LeftM", "RightM");
mro::set_mro("DiamC3", "c3");
sub chain { my $s = shift; "DiamC3>" . $s->next::method() }

package main;
is(DiamDFS->who, "Root", "DFS visits Root before Right");
is(DiamC3->who, "Right", "C3 visits Right before Root in diamond");
is(DiamC3->chain, "DiamC3>Left>Right>Root", "C3 next::method follows exact C3 linearization");
ok(DiamC3->isa("RootM") && DiamC3->isa("LeftM") && DiamC3->isa("RightM"), "isa() checks full hierarchy");
ok(defined(DiamC3->can("who")) && !defined(DiamC3->can("nonexistent_xyz")), "can() locates inherited methods");
ok(DiamC3->DOES("RootM"), "DOES() matches isa hierarchy");

finish();
