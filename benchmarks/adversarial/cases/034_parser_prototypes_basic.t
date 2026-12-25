#!/usr/bin/env perl
# META: module=parser class=parity title=Subroutine prototypes (), ($), ($$), ($@), ($;$), and (_)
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

sub CONST_VAL () { 42 }
sub take_scalar ($) { my ($x) = @_; return $x; }
sub pair_and_rest ($$@) { my ($a, $b, @rest) = @_; return "$a:$b:" . scalar(@rest); }
sub opt_arg ($;$) { my ($a, $b) = @_; return $a + ($b // 10); }
sub under_proto (_) { my ($x) = @_; return uc($x); }

is_num(CONST_VAL + 8, 50, "empty prototype () takes zero args and folds");

my @arr = (10, 20, 30, 40);
is_num(take_scalar(@arr), 4, '($) prototype forces scalar context on @arr');
is(pair_and_rest(@arr, @arr, 9, 8), "4:4:2", '($$@) forces scalar on first two args');
is_num(opt_arg(5), 15, '($;$) allows omitting optional second arg');
is_num(opt_arg(5, 20), 25, '($;$) accepts optional second arg');

$_ = "default_topic";
is(under_proto(), "DEFAULT_TOPIC", '(_) prototype defaults to $_');
is(under_proto("explicit"), "EXPLICIT", '(_) prototype accepts explicit scalar');

finish();
