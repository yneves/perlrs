#!/usr/bin/env perl
# META: module=compiler class=parity title=Short-circuit compilation of &&, ||, //, &&=, ||=, //= with side-effect checks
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

my $hits = 0;
sub bump { $hits++; return $_[0]; }

my $a = 0 && bump(99);
is_num($hits, 0, "0 && bump() skips RHS");
is_num($a, 0, "0 && ... preserves LHS value");

my $b = "truthy" || bump(99);
is_num($hits, 0, "truthy || bump() skips RHS");
is($b, "truthy", "truthy || ... preserves exact LHS string");

my $c = 0 // bump(99);
is_num($hits, 0, "0 // bump() skips RHS because 0 is defined");
is_num($c, 0, "0 // ... preserves 0");

my $d = undef // bump(42);
is_num($hits, 1, "undef // bump() evaluates RHS");
is_num($d, 42, "undef // 42 yields 42");

my $x = 0;
$x ||= bump(7);
$x ||= bump(8);
is("$x:$hits", "7:2", "||= evaluates RHS only while LHS falsy");

my $y = 0;
$y //= bump(9);
is("$y:$hits", "0:2", "//= does not overwrite defined 0");

my $z = 5;
$z &&= bump(11);
is("$z:$hits", "11:3", "&&= updates truthy LHS");

finish();
