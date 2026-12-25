#!/usr/bin/env perl
# META: module=value class=parity title=IEEE-754 Inf, -Inf, NaN arithmetic and comparison semantics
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

my $inf  = 9**9**9;
my $ninf = -$inf;
my $nan  = $inf - $inf;

ok($inf > 1e308, "Inf > 1e308");
ok($ninf < -1e308, "-Inf < -1e308");
ok($inf == $inf && $ninf == $ninf && $inf > $ninf, "Inf self-equality and ordering");
is_num(1.0 / $inf, 0.0, "1 / Inf == 0");
ok(($inf + 1000) == $inf, "Inf + 1000 == Inf");
ok(($ninf * -2) == $inf, "-Inf * -2 == Inf");

ok(!($nan == $nan), "NaN == NaN is false");
ok($nan != $nan, "NaN != NaN is true");
ok(!($nan < 0) && !($nan > 0) && !($nan <= 0) && !($nan >= 0), "all ordered comparisons with NaN are false");
ok(!defined($nan <=> $nan), "NaN <=> NaN returns undef");
ok(!defined($nan <=> 0), "NaN <=> 0 returns undef");
ok(($nan + 42) != ($nan + 42), "NaN propagates through arithmetic");

finish();
