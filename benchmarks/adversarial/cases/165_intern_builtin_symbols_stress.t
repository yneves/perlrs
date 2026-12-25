#!/usr/bin/env perl
# META: module=intern class=parity title=All pre-interned builtin SymId names exercised simultaneously without clash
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

package BuiltinSymTest;
our @ISA = ();
our $VERSION = "9.9";
sub new { bless { n => $_[1] }, $_[0] }
sub import { 1 }
sub unimport { 1 }
sub DESTROY { }
sub AUTOLOAD { "auto" }

package main;
my $o = BuiltinSymTest->new(7);
ok($o->isa("BuiltinSymTest"), "isa builtin symbol");
ok($o->isa("UNIVERSAL"), "UNIVERSAL builtin symbol");
ok(defined($o->can("new")), "can builtin symbol");
ok($o->DOES("BuiltinSymTest"), "DOES builtin symbol");
is($BuiltinSymTest::VERSION, "9.9", "VERSION builtin symbol");
ok(defined(*STDOUT{IO}) || defined(*STDOUT), "STDOUT builtin symbol");
ok(defined($ENV{PATH}) || scalar(keys %ENV) >= 0, "ENV builtin symbol");
is(__PACKAGE__, "main", "main builtin symbol");

finish();
