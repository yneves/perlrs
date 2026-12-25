#!/usr/bin/env perl
# META: module=compiler class=parity title=substr lvalue compilation: grow, shrink, negative offsets, 4-arg, aliasing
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

my $s = "abcdefgh";
substr($s, 2, 3) = "XYZ";
is($s, "abXYZfgh", "equal-length substr lvalue replacement");

substr($s, 2, 3) = "12345";
is($s, "ab12345fgh", "growing substr lvalue replacement");

substr($s, 2, 5) = "!";
is($s, "ab!fgh", "shrinking substr lvalue replacement");

substr($s, -3, 2) = "FG";
is($s, "ab!FGh", "negative offset substr lvalue replacement");

substr($s, 0, 0) = "PRE:";
is($s, "PRE:ab!FGh", "zero-length prefix insertion via substr lvalue");

my $old = substr($s, 0, 4, "");
is("$old|$s", "PRE:|ab!FGh", "4-arg substr returns replaced slice and mutates");

my $t = "hello world";
for (substr($t, 6, 5)) {
    $_ = uc($_);
}
is($t, "hello WORLD", "foreach aliasing substr lvalue mutates underlying string");

finish();
