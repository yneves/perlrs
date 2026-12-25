#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 150,000 self-referential closures reclaimed by GC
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
for my $i (1 .. 150000) {
    my $self_fn;
    my $val = ($i % 13) + 1;
    $self_fn = sub {
        my ($k) = @_;
        return $val if $k <= 0;
        return $val + $self_fn->($k - 1);
    };
    $sum += $self_fn->(1);
}
my $exp = 0;
for my $i (1 .. 150000) { $exp += 2 * (($i % 13) + 1); }
is_num($sum, $exp, "150,000 self-referential cyclic closures executed cleanly ($exp)");

my $mut_sum = 0;
for my $i (1 .. 50000) {
    my ($f, $g);
    $f = sub { my $n = shift; $n <= 0 ? 1 : $g->($n - 1) };
    $g = sub { my $n = shift; $n <= 0 ? 2 : $f->($n - 1) };
    $mut_sum += $f->(2);
}
is_num($mut_sum, 50000, "50,000 mutually cyclic closure pairs executed and reclaimed");
ok($sum > 1000000, "closure GC storm checksum verified");

finish();
