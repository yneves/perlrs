#!/usr/bin/env perl
# META: module=lexer class=parity title=Hex, binary, octal (0 and 0o), and underscore numeric literals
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

is_num(0xDEAD_BEEF, 3735928559, "uppercase hex with underscore");
is_num(0X0_0_f_f, 255, "0X prefix with multiple underscores");
is_num(0b1010_0101_1111_0000, 42480, "binary literal with underscores");
is_num(0B1111_1111, 255, "uppercase 0B binary literal");
is_num(0755, 493, "classic leading-zero octal");
is_num(07_7_7, 511, "classic octal with underscores");
is_num(0o755, 493, "Perl 5.34 0o octal literal");
is_num(0O1_2_3, 83, "uppercase 0O octal literal with underscores");
is_num(1_000_000_000, 1000000000, "decimal integer with underscores");
is_num(1_2.3_4e+0_2, 1234, "float with underscores in mantissa and exponent");

finish();
