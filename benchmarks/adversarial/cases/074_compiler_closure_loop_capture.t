#!/usr/bin/env perl
# META: module=compiler class=parity title=Fresh per-iteration lexical pads vs shared outer lexical capture in closures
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

my @fresh;
for my $i (1..5) {
    my $sq = $i * $i;
    push @fresh, sub { my $d = shift // 0; $sq += $d; return "$i:$sq"; };
}
is($fresh[0]->() . "|" . $fresh[2]->() . "|" . $fresh[4]->(),
   "1:1|3:9|5:25", "each loop iteration gets distinct lexical pad");

is($fresh[0]->(10) . "|" . $fresh[1]->(0), "1:11|2:4", "mutating one closure pad does not affect siblings");

my $shared = 0;
my @linked;
for (1..3) {
    push @linked, sub { ++$shared };
}
is($linked[0]->() . "," . $linked[1]->() . "," . $linked[2]->(),
   "1,2,3", "closures over outer lexical share single pad slot");

finish();
