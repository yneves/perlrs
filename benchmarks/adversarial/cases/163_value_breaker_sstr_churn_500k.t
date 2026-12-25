#!/usr/bin/env perl
# META: module=value class=breaker title=Small-string churn: 300k iterations crossing 6->7 byte inline/heap boundary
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

my @base = qw(a ab abc abcd abcde abcdef);
my $matches = 0;
my $tot_len = 0;
my %seen;

for (my $i = 0; $i < 300000; $i++) {
    my $idx = $i % 6;
    my $s = $base[$idx];
    my $ext = $s . "z"; # len 2..7: index 5 crosses 6->7!
    $tot_len += length($ext);
    if ($idx == 5) {
        $matches++ if $ext eq "abcdefz";
    }
    $seen{$s} = $idx;
}
# Avg len of 2,3,4,5,6,7 = 4.5 => 300000 * 4.5 = 1,350,000
is_num($tot_len, 1350000, "300k inline/heap string transitions total length exact");
is_num($matches, 50000, "50,000 exact 6->7 promotions verified");
is_num(scalar(keys %seen), 6, "all 6 inline small-string keys hashed cleanly");

finish();
