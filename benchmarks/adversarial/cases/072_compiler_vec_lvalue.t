#!/usr/bin/env perl
# META: module=compiler class=parity title=vec lvalue compilation for 1/2/4/8/16/32-bit widths, auto-extend, compound ops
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

my $v = "";
vec($v, 0, 8) = 0x41;
vec($v, 1, 8) = 0x42;
vec($v, 2, 8) = 0x43;
is($v, "ABC", "8-bit vec writes ASCII bytes and auto-extends");

my $bits = "";
vec($bits, 0, 1) = 1;
vec($bits, 3, 1) = 1;
vec($bits, 7, 1) = 1;
is_num(ord($bits), 0b10001001, "1-bit vec sets individual bits in little-endian bit order");

my $nib = "";
vec($nib, 0, 4) = 0x5;
vec($nib, 1, 4) = 0xA;
is_num(ord($nib), 0xA5, "4-bit vec writes low and high nibbles");

vec($nib, 0, 4) += 2;
is_num(vec($nib, 0, 4), 7, "compound += on vec lvalue");

my $u16 = "";
vec($u16, 0, 16) = 0x1234;
vec($u16, 1, 16) = 0xABCD;
is(unpack("H*", $u16), "1234abcd", "16-bit vec writes big-endian uint16");

my $u32 = "";
vec($u32, 0, 32) = 0xDEADBEEF;
is_num(vec($u32, 0, 32), 0xDEADBEEF, "32-bit vec round-trip");

finish();
