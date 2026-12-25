#!/usr/bin/env perl
# META: module=vm class=parity title=Re-entrant s///e and s///ee preserving regex capture vars across recursion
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

sub expand_nested {
    my ($s) = @_;
    while ($s =~ s/\[([^\[\]]+)\]/eval_inner($1)/ge) {}
    return $s;
}
sub eval_inner {
    my ($chunk) = @_;
    $chunk =~ s/(\d+)\+(\d+)/$1 + $2/ge;
    $chunk =~ s/(\d+)\*(\d+)/$1 * $2/ge;
    return $chunk;
}

is(expand_nested("[2+[3*4]]"), "14", "re-entrant s///ge nested bracket evaluator");
is(expand_nested("[[1+2]*[3+4]]"), "21", "multi-branch nested s///ge");

my $outer = "alpha=10 beta=20";
my @seen;
$outer =~ s/(\w+)=(\d+)/
    my ($k, $v) = ($1, $2);
    my $tmp = "XX99";
    $tmp =~ m{(XX)(\d+)};
    push @seen, "$k:$v:$1:$2";
    "$k=" . ($v * 2)
/ge;
is($outer, "alpha=20 beta=40", "s///ge replacement mutated cleanly");
is(join("|", @seen), "alpha:10:XX:99|beta:20:XX:99", "inner regex match inside s///ge isolated");

my $ee = "3 4 5";
$ee =~ s/(\d+)/"$1 * $1"/gee;
is($ee, "9 16 25", "double-eval s///ee");

finish();
