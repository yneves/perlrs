#!/usr/bin/env perl
# META: module=compiler class=breaker title=Compiling and executing 1,500 distinct string eval chunks with lexical capture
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

my $acc = 0;
my $factor = 3;
my $errs = 0;
for my $i (1 .. 1500) {
    my $v = eval "\$acc += $i * \$factor; $i";
    $errs++ if $@ || !defined($v) || $v != $i;
}
is_num($errs, 0, "all 1,500 dynamic eval compilations succeeded");
# 3 * (1500 * 1501 / 2) = 3 * 1125750 = 3377250
is_num($acc, 3377250, "accumulated lexical mutations across 1,500 evals exact");

my $unwind_ok = 0;
no warnings 'once';
our $G_EV = 1;
for my $i (1 .. 200) {
    eval 'no warnings "once"; local $G_EV = 999; die "x" if 1;';
    $unwind_ok++ if $G_EV == 1;
}
is_num($unwind_ok, 200, "200 string-eval local unwinds all restored global");

finish();
