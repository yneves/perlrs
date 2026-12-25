#!/usr/bin/env perl
# META: module=parser class=parity title=Postfix statement modifiers if/unless/while/until/for and do-while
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

my $x = 0;
$x += 10 if 1;
$x += 100 if 0;
$x += 5 unless 0;
$x += 50 unless 1;
is_num($x, 15, "postfix if and unless");

my $w = 0;
$w++ while $w < 5;
is_num($w, 5, "postfix while");

$w-- until $w == 2;
is_num($w, 2, "postfix until");

my @nums = (1, 2, 3, 4);
$_ *= 10 for @nums;
is(join(",", @nums), "10,20,30,40", "postfix for aliases and mutates list elements");

my $runs = 0;
do { $runs++; } while 0;
is_num($runs, 1, "do { } while 0 executes body at least once");

my $runs2 = 0;
do { $runs2++; } until 1;
is_num($runs2, 1, "do { } until 1 executes body at least once");

sub early_ret {
    my ($n) = @_;
    return "zero" if $n == 0;
    return "pos" unless $n < 0;
    return "neg";
}
is(early_ret(0) . ":" . early_ret(3) . ":" . early_ret(-1), "zero:pos:neg", "return with statement modifiers");

finish();
