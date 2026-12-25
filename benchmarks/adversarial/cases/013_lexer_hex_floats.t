#!/usr/bin/env perl
# META: module=lexer class=parity title=Hexadecimal floating-point literals (0x1.fp+3 etc)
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

is_num(0x1.fp+3, 15.5, "0x1.fp+3 == 15.5");
is_num(0x1.0p0, 1.0, "0x1.0p0 == 1.0");
is_num(0x1.8p-1, 0.75, "0x1.8p-1 == 0.75");
is_num(0x0.8p+4, 8.0, "0x0.8p+4 == 8.0");
is_num(-0x1.4p+2, -5.0, "-0x1.4p+2 == -5.0");
is_num(0X1p+10, 1024.0, "0X1p+10 == 1024");
is_num(0x1p-4, 0.0625, "0x1p-4 == 1/16");
is_num(0x1.0_0p+8, 256.0, "hex float with underscore");
ok(abs(0x1.921fb54442d18p+1 - 3.141592653589793) < 1e-15, "hex float pi exact IEEE-754");

finish();
