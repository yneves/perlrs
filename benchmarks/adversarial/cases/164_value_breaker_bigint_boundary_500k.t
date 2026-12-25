#!/usr/bin/env perl
# META: module=value class=breaker title=INT48/BigInt oscillation stress: 300k transitions across +/-2**47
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

my $max48 = (1 << 47) - 1;
my $min48 = -(1 << 47);
my $v = $max48;
my $u = $min48;
my $crossings = 0;

for (my $i = 0; $i < 300000; $i++) {
    $v += 100;     # promotes to heap BigInt
    $v -= 100;     # demotes back to inline INT48
    $u -= 100;     # promotes below INT48_MIN
    $u += 100;     # demotes back to inline INT48
    $crossings++ if $v == $max48 && $u == $min48;
}
is_num($crossings, 300000, "300,000 round-trip INT48<->BigInt boundary crossings exact");
is("$v", "140737488355327", "INT48_MAX intact after 300k promotions/demotions");
is("$u", "-140737488355328", "INT48_MIN intact after 300k promotions/demotions");

finish();
