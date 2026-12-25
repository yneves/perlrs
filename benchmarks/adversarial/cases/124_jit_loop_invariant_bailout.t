#!/usr/bin/env perl
# META: module=jit class=parity title=Hot loop executing 30k pure numeric iters then bailing out to string/eval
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

my $sum = 0;
my $str = "";
for (my $i = 1; $i <= 40000; $i++) {
    if ($i == 30000) {
        $str = "hit:$sum";
    }
    $sum += $i;
}
is_num($sum, 800020000, "full 40k sum exact across mid-loop string bailout");
is($str, "hit:449985000", "mid-loop snapshot exact at iter 30,000");

my $div_caught = 0;
my $total = 0;
for (my $i = 1; $i <= 10000; $i++) {
    my $d = ($i == 7777) ? 0 : 1;
    if ($d == 0) {
        eval { my $z = 10 / $d; };
        $div_caught++ if $@;
    } else {
        $total += $i;
    }
}
is_num($div_caught, 1, "mid-loop division-by-zero bailout caught cleanly");
is_num($total, 50005000 - 7777, "post-bailout accumulation exact");

finish();
