#!/usr/bin/env perl
# META: module=parser class=parity title=Direct, dynamic, coderef, SUPER::, and chained method call syntax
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

package BaseM;
sub new { bless { v => $_[1] }, $_[0] }
sub add { my ($s, $n) = @_; $s->{v} += $n; $s }
sub get { $_[0]->{v} }
sub tag { "Base" }

package ChildM;
our @ISA = ("BaseM");
sub tag { my $s = shift; $s->SUPER::tag() . "+Child" }
sub data { { arr => [10, 20, $_[0]->{v}] } }

package main;
my $o = ChildM->new(5)->add(10)->add(27);
is_num($o->get, 42, "chained method calls with and without parens");
is($o->tag, "Base+Child", "SUPER:: method dispatch");
is_num($o->data->{arr}[2], 42, "chained method->hash->array deref");

my $mname = "get";
is_num($o->$mname(), 42, "dynamic method name via scalar");

my $mcode = sub { my ($self, $mul) = @_; $self->{v} * $mul };
is_num($o->$mcode(2), 84, "method call via coderef scalar");

finish();
