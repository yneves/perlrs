#!/usr/bin/env perl
# META: module=vm class=breaker title=Dynamic stash creation and redefinition storm across 200 packages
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

my $sum = 0;
for my $p (1 .. 200) {
    my $pkg = "DynPkg_$p";
    no strict 'refs';
    for my $m (1 .. 25) {
        my $val = $p * 100 + $m;
        *{"${pkg}::m_$m"} = sub { $val };
    }
    $sum += &{"${pkg}::m_1"}() + &{"${pkg}::m_25"}();
}
# For each p: (p*100 + 1) + (p*100 + 25) = 200*p + 26
# Sum_{1..200} (200*p + 26) = 200*20100 + 5200 = 4025200
is_num($sum, 4025200, "5,000 dynamic stash subs across 200 packages exact");

# Redefine m_1 in all 200 packages and verify immediate invalidation
my $sum2 = 0;
{
    no warnings 'redefine';
    no strict 'refs';
    for my $p (1 .. 200) {
        my $pkg = "DynPkg_$p";
        my $v = $p * 7;
        *{"${pkg}::m_1"} = sub { $v };
        $sum2 += $pkg->m_1();
    }
}
is_num($sum2, 7 * 20100, "200 stash method redefinitions all took effect immediately");
ok($sum > 4000000, "stash storm verified");

finish();
