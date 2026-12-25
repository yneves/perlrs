#!/usr/bin/env perl
# META: module=jit class=parity title=Hot loop division and modulo with negative numbers and use integer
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

my $s_perl = 0;
for (my $i = -5000; $i <= 5000; $i++) {
    $s_perl += ($i % 7);
}
# Perl % always returns non-negative for positive divisor 7
ok($s_perl > 0, "default Perl modulo with negative dividends is non-negative");

my $s_int = 0;
{
    use integer;
    for (my $i = -5000; $i <= 5000; $i++) {
        $s_int += ($i % 7);
    }
}
is_num($s_int, 0, "use integer symmetric modulo over [-5000..5000] sums to 0");

my $q_sum = 0;
{
    use integer;
    for (my $i = 1; $i <= 10000; $i++) {
        $q_sum += ($i / 3);
    }
}
# Check exact integer division sum
my $exp = 0;
for my $i (1..10000) { $exp += int($i / 3); }
is_num($q_sum, $exp, "use integer division in hot loop exact");

finish();
