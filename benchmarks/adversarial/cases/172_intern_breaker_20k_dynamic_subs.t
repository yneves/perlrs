#!/usr/bin/env perl
# META: module=intern class=breaker title=Interner & Sub-Table Storm: 20,000 dynamically installed named subroutines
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

my $N = 20000;
{
    no strict 'refs';
    for (my $i = 0; $i < $N; $i++) {
        my $v = $i;
        *{"SubStorm::f_$i"} = sub { $v * 2 + 1 };
    }
}

my $sum = 0;
{
    no strict 'refs';
    for (my $i = 0; $i < $N; $i++) {
        $sum += &{"SubStorm::f_$i"}();
    }
}
# sum_{i=0..19999} (2*i + 1) = N^2 = 400,000,000
is_num($sum, 400000000, "20,000 dynamically interned subs invoked with exact sum (400000000)");
is_num(SubStorm::f_0(), 1, "first dynamic sub exact");
is_num(SubStorm::f_19999(), 39999, "last dynamic sub exact");

finish();
