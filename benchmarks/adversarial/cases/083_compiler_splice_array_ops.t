#!/usr/bin/env perl
# META: module=compiler class=parity title=All forms of splice, push, pop, shift, unshift in scalar and list context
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

my @a = (1, 2, 3, 4, 5);
my @removed = splice(@a, 1, 2, 20, 30, 35);
is(join(",", @removed), "2,3", "splice returns removed slice in list context");
is(join(",", @a), "1,20,30,35,4,5", "splice grows array cleanly");

my $last_rem = splice(@a, -2, 2);
is_num($last_rem, 5, "splice in scalar context returns last removed element");
is(join(",", @a), "1,20,30,35", "negative offset splice shrinks tail");

my @tail = splice(@a, 2);
is(join(",", @tail) . "|" . join(",", @a), "30,35|1,20", "2-arg splice removes to end");

push @a, 99, 100;
unshift @a, -1, 0;
my $sh = shift @a;
my $po = pop @a;
is("$sh:$po|" . join(",", @a), "-1:100|0,1,20,99", "push/unshift/shift/pop round-trip");

finish();
