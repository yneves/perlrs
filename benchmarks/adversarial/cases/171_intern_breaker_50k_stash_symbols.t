#!/usr/bin/env perl
# META: module=intern class=breaker title=Interner Storm: 50,000 dynamic package stash symbols created and read back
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
my $N = 50000;
{
    no strict 'refs';
    for (my $i = 0; $i < $N; $i++) {
        ${"StormSym::s_$i"} = $i;
    }
}

my $sum = 0;
{
    no strict 'refs';
    for (my $i = 0; $i < $N; $i++) {
        $sum += ${"StormSym::s_$i"};
    }
}
my $exp = $N * ($N - 1) / 2; # 1,249,975,000
is_num($sum, $exp, "50,000 dynamic stash scalars read back with exact sum ($exp)");

my $cnt = scalar(keys %StormSym::);
ok($cnt >= $N, "stash %StormSym:: holds >= 50,000 interned symbols ($cnt)");
is_num($StormSym::s_49999, 49999, "direct lexical-syntax access to last dynamic symbol works");

finish();
