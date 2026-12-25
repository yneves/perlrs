#!/usr/bin/env perl
# META: module=value class=parity title=48-bit inline NaN-box integer boundaries -(1<<47) .. (1<<47)-1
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

my $max48 = (1 << 47) - 1;  # 140737488355327
my $min48 = -(1 << 47);     # -140737488355328

is("$max48", "140737488355327", "INT48_MAX stringifies exact");
is("$min48", "-140737488355328", "INT48_MIN stringifies exact");

my $over = $max48 + 1;
my $under = $min48 - 1;
is("$over", "140737488355328", "INT48_MAX + 1 promotes exact");
is("$under", "-140737488355329", "INT48_MIN - 1 promotes exact");

is_num($over - 1, $max48, "INT48_MAX + 1 - 1 round-trips back to INT48_MAX");
is_num($under + 1, $min48, "INT48_MIN - 1 + 1 round-trips back to INT48_MIN");
ok($max48 < $over && $under < $min48, "comparisons across 48-bit inline/heap boundary");
is_num($max48 <=> $over, -1, "<=> across 48-bit boundary");
is_num($min48 + $max48, -1, "INT48_MIN + INT48_MAX == -1");

finish();
