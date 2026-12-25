#!/usr/bin/env perl
# META: module=parser class=parity title=Anonymous hash { } vs block { } disambiguation (+{ } and {; })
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

my @hashes = map { +{ k => $_, v => $_ * 2 } } 1..3;
is_num(scalar(@hashes), 3, "map +{ ... } builds array of hashrefs");
is("$hashes[0]{k}:$hashes[2]{v}", "1:6", "hashref contents exact");

my @blocks = map {; my $t = $_ + 10; $t } 1..3;
is(join(",", @blocks), "11,12,13", "map {; ... } forces block parsing");

my $empty_h = {};
is(ref($empty_h), "HASH", "empty {} in scalar context is hashref");

my $trailing = [1, 2, 3,];
is_num(scalar(@$trailing), 3, "trailing comma in arrayref constructor");

my $h_trail = { a => 1, b => 2, };
is_num($h_trail->{a} + $h_trail->{b}, 3, "trailing comma in hashref constructor");

my $paren_deep = (((((42)))));
is_num($paren_deep, 42, "redundant nested parens");

finish();
