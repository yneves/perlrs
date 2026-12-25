#!/usr/bin/env perl
# META: module=parser class=parity title=C-style for loops with comma expressions, omitted clauses, and foreach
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
for (my ($i, $j) = (1, 10); $i <= 5; $i++, $j -= 2) {
    $sum += $i * $j;
}
# (1*10)+(2*8)+(3*6)+(4*4)+(5*2) = 10+16+18+16+10 = 70
is_num($sum, 70, "C-style for with multi-var init and comma step");

my $k = 0;
my $acc = 0;
for (;;) {
    $k++;
    $acc += $k;
    last if $k == 10;
}
is_num($acc, 55, "for (;;) infinite loop exited via last");

my $outer_topic = "KEEP";
$_ = $outer_topic;
my $s2 = 0;
for (1..5) {
    $s2 += $_;
}
is_num($s2, 15, "for (1..5) range loop");
is($_, "KEEP", "foreach localizes and restores outer \$_");

my @mut = (2, 4, 6);
foreach my $v (@mut) { $v += 1; }
is(join(",", @mut), "3,5,7", "foreach my \$v aliases array elements");

finish();
