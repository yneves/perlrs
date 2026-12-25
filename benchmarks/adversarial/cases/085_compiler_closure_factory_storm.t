#!/usr/bin/env perl
# META: module=compiler class=breaker title=50,000 closures capturing 8 lexicals each testing pad alloc and GC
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

sub make_bundle {
    my ($seed) = @_;
    my $a = $seed + 1;
    my $b = $seed + 2;
    my $c = $seed + 3;
    my $d = $seed + 4;
    my $e = $seed + 5;
    my $f = $seed + 6;
    my $g = $seed + 7;
    my $h = $seed + 8;
    return sub { $a + $b + $c + $d + $e + $f + $g + $h };
}

my $sum = 0;
my @keep;
for my $i (1 .. 50000) {
    my $fn = make_bundle($i);
    if ($i <= 1000) {
        push @keep, $fn;
    }
    $sum += $fn->();
}
# For each i: 8*i + 36. Sum_{i=1..50000} (8*i + 36) = 8*(50000*50001/2) + 36*50000
# = 4*2500050000 + 1800000 = 10000200000 + 1800000 = 10002000000
is_num($sum, 10002000000, "50,000 8-lexical closures evaluated with exact checksum");

my $k_sum = 0;
$k_sum += $_->() for @keep;
# Sum_{i=1..1000} (8*i + 36) = 8*500500 + 36000 = 4040000
is_num($k_sum, 4040000, "1,000 retained closures still intact after 49k churned");
ok(scalar(@keep) == 1000, "retained closure array size exact");

finish();
