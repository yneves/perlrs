#!/usr/bin/env perl
# META: module=compiler class=parity title=Array and hash slices for reading, negative indices, assignment, and delete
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

my @a = qw(zero one two three four);
is(join(",", @a[1, 3, 0]), "one,three,zero", "array index slice");
is(join(",", @a[-1, -3]), "four,two", "negative index array slice");
is(join(",", @a[1..3]), "one,two,three", "range array slice");

@a[0, 4] = qw(ZERO FOUR);
is(join(",", @a), "ZERO,one,two,three,FOUR", "lvalue array slice assignment");

my %h = (a => 1, b => 2, c => 3, d => 4);
is(join(",", @h{qw(d b a)}), "4,2,1", "hash slice read preserves key order");

@h{qw(a e)} = (10, 50);
is("$h{a}:$h{e}", "10:50", "lvalue hash slice assignment");

my @del = delete @h{qw(b d)};
is(join(",", @del), "2,4", "delete hash slice returns deleted values");
is(join(",", sort keys %h), "a,c,e", "remaining hash keys exact");

finish();
