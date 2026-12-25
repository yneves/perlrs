#!/usr/bin/env perl
# META: module=parser class=parity title=List assignment destructuring, undef slots, swaps, slices, and scalar count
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

my ($a, undef, $b, @rest) = (10, 20, 30, 40, 50, 60);
is("$a:$b:" . join(",", @rest), "10:30:40,50,60", "undef skips slot and @rest slurps tail");

($a, $b) = ($b, $a);
is("$a:$b", "30:10", "parallel swap without temp variable");

my @arr = (1, 2, 3, 4);
@arr[3, 2, 1, 0] = @arr[0, 1, 2, 3];
is(join(",", @arr), "4,3,2,1", "in-place slice reversal via list assignment");

my $count = () = ("x", "y", "z", "w");
is_num($count, 4, "scalar-context empty list assignment counts RHS elements");

my $words = () = "one two three four five" =~ /\w+/g;
is_num($words, 5, "goatse =()= counts global regex matches");

my ($p, $q);
my $c2 = ($p, $q) = (7, 8, 9, 10, 11);
is("$p:$q:$c2", "7:8:5", "list assignment in scalar context returns RHS count");

finish();
