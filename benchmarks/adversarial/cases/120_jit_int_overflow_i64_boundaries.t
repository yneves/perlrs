#!/usr/bin/env perl
# META: module=jit class=parity title=Hot loop crossing 2**53 and 2**61 via repeated shifts and additions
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

my $p = 1;
for (my $i = 0; $i < 61; $i++) {
    $p = $p + $p;
}
is_num($p, 1 << 61, "repeated doubling reaches 2**61 exact");
is("$p", "2305843009213693952", "2**61 decimal string exact");

my $base = (1 << 53) - 1000;
for (my $i = 0; $i < 2000; $i++) {
    $base += 1;
}
is_num($base, (1 << 53) + 1000, "exact integer increment across 2**53 without float precision loss");
is("$base", "9007199254741992", "2**53 + 1000 exact integer string");

finish();
