#!/usr/bin/env perl
# META: module=value class=parity title=sprintf format specifiers (%d,%u,%x,%o,%b,%f,%e,%.15g) and int() truncation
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

is(sprintf("%d|%u|%x|%X|%o|%b", -42, 42, 255, 255, 64, 13),
   "-42|42|ff|FF|100|1101", "integer sprintf formats exact");
is(sprintf("%.4f", 3.14159265), "3.1416", "sprintf %.4f rounds properly");
is(sprintf("%08d", 123), "00000123", "zero-padded width");
is(sprintf("%-6s|", "hi"), "hi    |", "left-justified string field");

is_num(int(3.9), 3, "int(3.9) truncates toward zero");
is_num(int(-3.9), -3, "int(-3.9) truncates toward zero (not floor)");
is_num(int(-0.9), 0, "int(-0.9) == 0");

my $pi = 3.141592653589793;
my $rt = sprintf("%.15g", $pi) + 0;
ok(abs($rt - $pi) < 1e-14, "float round-trip through %.15g preserves precision");

finish();
