#!/usr/bin/env perl
# META: module=jit class=parity title=Hot JIT integer loop crossing INT48_MAX and INT48_MIN mid-loop cleanly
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

my $limit = (1 << 47) - 1; # 140737488355327
my $v = $limit - 5000;
for (my $i = 0; $i < 10000; $i++) {
    $v += 1;
}
is_num($v, $limit + 5000, "hot loop cleanly promotes across INT48_MAX (+10000)");
is("$v", "140737488360327", "promoted INT48_MAX+5000 stringifies exact");

my $neg_lim = -(1 << 47); # -140737488355328
my $nv = $neg_lim + 5000;
for (my $i = 0; $i < 10000; $i++) {
    $nv -= 1;
}
is_num($nv, $neg_lim - 5000, "hot loop cleanly promotes across INT48_MIN (-10000)");
is("$nv", "-140737488360328", "promoted INT48_MIN-5000 stringifies exact");

# Demote back into i48 range inside another hot loop
for (my $i = 0; $i < 10000; $i++) {
    $v -= 1;
}
is_num($v, $limit - 5000, "round-trip back below INT48_MAX exact");

finish();
