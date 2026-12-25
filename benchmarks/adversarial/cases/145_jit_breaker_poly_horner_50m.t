#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: 50,000,000 Horner-scheme polynomial evaluations in FloatWhile JIT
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

sub run_horner_50m {
    my $acc = 0.0;
    my $x = 0.0001;
    my $i = 0.0;
    while ($i < 50000000.0) {
        $acc += ((((0.125 * $x - 0.25) * $x + 0.5) * $x - 0.25) * $x + 1.0);
        $x += 0.00000001;
        $i += 1.0;
    }
    return ($acc, $x, $i);
}
my ($acc, $x, $i) = run_horner_50m();
ok($acc > 45000000.0 && $acc < 55000000.0, "50M Horner evaluations accumulated in expected band");
ok($x > 0.49 && $x < 0.51, "argument stepped smoothly across [0, 0.5]");
is_num($i, 50000000.0, "completed exact 50,000,000 FloatWhile JIT iterations");

finish();
