#!/usr/bin/env perl
# META: module=value class=parity title=hex() and oct() builtin parsing edge cases including 0x, 0b, 0o, underscores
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

no warnings 'portable';
is_num(hex("0xdeadbeef"), 3735928559, "hex('0xdeadbeef')");
is_num(hex("FF"), 255, "hex('FF') without 0x prefix");
is_num(hex("0x1_00"), 256, "hex with underscore");
is_num(hex("0x2a"), 42, "lowercase hex '0x2a'");

is_num(oct("0755"), 493, "oct('0755')");
is_num(oct("  0755"), 493, "oct with leading whitespace");
is_num(oct("755"), 493, "oct('755') bare octal");
is_num(oct("0x10"), 16, "oct('0x10') dispatches to hex");
is_num(oct("0b101010"), 42, "oct('0b101010') dispatches to binary");
is_num(oct("0o777"), 511, "oct('0o777') Perl 5.34 prefix");
is_num(oct("0b1111_0000"), 240, "oct binary with underscore");
is_num(hex("0x1_0000_0000"), 4294967296, "64-bit hex > 32-bit");

finish();
