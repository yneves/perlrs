#!/usr/bin/env perl
# META: module=value class=parity title=Negative zero -0.0, subnormal floats, and overflow/underflow boundaries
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

my $pz = 0.0;
my $nz = -0.0;
ok($nz == $pz, "-0.0 == +0.0");
ok(!($nz < $pz) && !($nz > $pz), "-0.0 neither < nor > +0.0");
is_num($nz <=> $pz, 0, "-0.0 <=> +0.0 == 0");

my $sub = 1e-315;
ok($sub > 0.0 && $sub < 1e-308, "subnormal float 1e-315 strictly positive");

my $huge = 1e308;
my $ovf = $huge * 10.0;
ok($ovf > $huge && ($ovf == $ovf * 2), "1e308 * 10 overflows cleanly to +Inf");

my $und = 1e-300 * 1e-300;
is_num($und, 0.0, "1e-300 * 1e-300 underflows cleanly to 0");

finish();
