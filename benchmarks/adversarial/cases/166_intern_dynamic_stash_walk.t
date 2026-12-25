#!/usr/bin/env perl
# META: module=intern class=parity title=Dynamic symbol table %Pkg:: creation, enumeration, deletion, and nesting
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

no warnings 'once';
{
    no strict 'refs';
    for my $i (1 .. 20) {
        ${"WalkPkg::var_$i"} = $i * 10;
    }
    @{"WalkPkg::list"} = (1, 2, 3);
    %{"WalkPkg::map"}  = (a => 99);
    *{"WalkPkg::fn"}   = sub { $_[0] + 5 };
    ${"WalkPkg::Sub::deep_v"} = 777;
}

my @syms = grep { /^var_/ } keys %WalkPkg::;
is_num(scalar(@syms), 20, "20 dynamically interned scalar symbols present in %WalkPkg::");
is_num($WalkPkg::var_15, 150, "dynamically interned \$WalkPkg::var_15 == 150");
is_num(WalkPkg::fn(37), 42, "dynamically interned &WalkPkg::fn works");
is_num($WalkPkg::Sub::deep_v, 777, "nested stash WalkPkg::Sub:: isolated and reachable");
ok(exists($WalkPkg::{"Sub::"}), "sub-package stash entry 'Sub::' present in parent stash");

delete $WalkPkg::{var_1};
ok(!exists($WalkPkg::{var_1}), "deleting stash entry removes symbol from %WalkPkg::");

finish();
