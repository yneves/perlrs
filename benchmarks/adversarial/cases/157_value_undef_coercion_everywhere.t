#!/usr/bin/env perl
# META: module=value class=parity title=undef coercion across arithmetic, concat, inc/dec, comparisons, and refs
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

no warnings 'uninitialized';

my $u = undef;
is_num($u + 5, 5, "undef + 5 == 5");
is_num($u * 9, 0, "undef * 9 == 0");
is($u . "abc", "abc", "undef . 'abc' eq 'abc'");
ok($u == 0 && $u eq "", "undef == 0 and undef eq ''");
is_num($u <=> 0, 0, "undef <=> 0 == 0");
is_num($u cmp "", 0, "undef cmp '' == 0");
is(ref($u), "", "ref(undef) eq ''");
ok(!defined(length($u)), "length(undef) returns undef");

my $inc_u;
$inc_u++;
is_num($inc_u, 1, "undef++ becomes 1");

my $dec_u;
$dec_u--;
is_num($dec_u, -1, "undef-- becomes -1");

my $cat_u;
$cat_u .= "hi";
is($cat_u, "hi", "undef .= 'hi' becomes 'hi'");

finish();
