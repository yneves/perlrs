#!/usr/bin/env perl
# META: module=jit class=parity title=Hot string concatenation, substr, ord, and rolling hash loop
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

my $buf = "";
for (my $i = 0; $i < 10000; $i++) {
    $buf .= chr(65 + ($i % 26));
}
is_num(length($buf), 10000, "10,000-char string built in hot concat loop");
is(substr($buf, 0, 26), "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "first 26 chars A..Z exact");

my $hash = 0;
for (my $i = 0; $i < 10000; $i++) {
    $hash = ($hash * 31 + ord(substr($buf, $i, 1))) % 1000000007;
}
# Recompute using split to verify loop consistency
my $hash2 = 0;
for my $ch (split //, $buf) {
    $hash2 = ($hash2 * 31 + ord($ch)) % 1000000007;
}
is_num($hash, $hash2, "rolling polynomial hash via hot substr/ord matches split");

finish();
