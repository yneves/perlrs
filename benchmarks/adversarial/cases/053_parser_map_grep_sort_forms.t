#!/usr/bin/env perl
# META: module=parser class=parity title=All syntactic forms of map, grep, and sort (BLOCK, EXPR, SUBNAME, $ref)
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

my @in = (5, 2, 8, 1, 9, 3);
my @m1 = map { $_ * 3 } @in;
my @m2 = map $_ * 3, @in;
is(join(",", @m1), join(",", @m2), "map BLOCK vs map EXPR equivalence");

my @g1 = grep { $_ > 3 } @in;
my @g2 = grep $_ > 3, @in;
is(join(",", @g1), "5,8,9", "grep BLOCK filters correctly");
is(join(",", @g1), join(",", @g2), "grep BLOCK vs grep EXPR equivalence");

sub by_desc { $b <=> $a }
my $cmp_ref = sub { $a <=> $b };

is(join(",", sort { $a <=> $b } @in), "1,2,3,5,8,9", "sort BLOCK");
is(join(",", sort by_desc @in), "9,8,5,3,2,1", "sort SUBNAME");
is(join(",", sort $cmp_ref @in), "1,2,3,5,8,9", "sort \$subref");
is(join(",", sort @in), "1,2,3,5,8,9", "default lexical sort");

finish();
