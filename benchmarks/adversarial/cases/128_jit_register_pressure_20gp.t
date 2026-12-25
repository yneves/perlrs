#!/usr/bin/env perl
# META: module=jit class=parity title=Hot integer loop with 20 simultaneously live GP registers (>17 ARM64 pool)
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

my ($v0,$v1,$v2,$v3,$v4,$v5,$v6,$v7,$v8,$v9) = (1..10);
my ($v10,$v11,$v12,$v13,$v14,$v15,$v16,$v17,$v18,$v19) = (11..20);

for (my $i = 0; $i < 20000; $i++) {
    $v0 += 1; $v1 += 2; $v2 += 3; $v3 += 4; $v4 += 5;
    $v5 += 1; $v6 += 2; $v7 += 3; $v8 += 4; $v9 += 5;
    $v10 += 1; $v11 += 2; $v12 += 3; $v13 += 4; $v14 += 5;
    $v15 += 1; $v16 += 2; $v17 += 3; $v18 += 4; $v19 += 5;
}
my $sum = $v0+$v1+$v2+$v3+$v4+$v5+$v6+$v7+$v8+$v9
        + $v10+$v11+$v12+$v13+$v14+$v15+$v16+$v17+$v18+$v19;
# Initial sum = 210; per iter adds 4*(1+2+3+4+5)=60; 20000*60 = 1,200,000 => 1,200,210
is_num($sum, 1200210, "20 live GP registers checksum exact (1200210)");
is_num($v0, 20001, "first register exact");
is_num($v19, 100020, "twentieth register exact");

finish();
