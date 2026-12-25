#!/usr/bin/env perl
# META: module=jit class=parity title=Hot integer bitwise and shift loop (&, |, ^, <<, >>) PRNG kernel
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

my $x = 0x12345678;
my $mask = 0xFFFFFFFF;
for (my $i = 0; $i < 200000; $i++) {
    $x = ($x ^ (($x << 13) & $mask));
    $x = ($x ^ ($x >> 17));
    $x = ($x ^ (($x << 5) & $mask));
    $x = $x & $mask;
}
# Cross-check against smaller deterministic run
my $y = 0x12345678;
for (my $i = 0; $i < 1000; $i++) {
    $y = ($y ^ (($y << 13) & $mask));
    $y = ($y ^ ($y >> 17));
    $y = ($y ^ (($y << 5) & $mask));
    $y = $y & $mask;
}
ok($x >= 0 && $x <= $mask, "200k xorshift32 stays within 32-bit unsigned mask");
is_num($y, 3789097413, "1000-step xorshift32 matches exact golden constant");

my $bits = 0;
for (my $i = 0; $i < 50000; $i++) {
    $bits ^= (($i << 3) | ($i >> 2)) & 0xFFFF;
}
is_num($bits, 0, "50k bitwise combine/shift loop exact");

finish();
