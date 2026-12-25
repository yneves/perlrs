#!/usr/bin/env perl
# META: module=intern class=parity title=Classic hash collision pairs, shared 64-byte prefixes, and stride-2^16 keys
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

my %h;
my @classic = qw(
    plumless buckeroo
    hetairas mentioner
    heliotropes neurospora
    depravement serafins
    stylist subgenera
    joyful synaphea
);
for my $i (0 .. $#classic) {
    $h{$classic[$i]} = $i + 1;
}
is_num(scalar(keys %h), scalar(@classic), "all classic collision-pair words stored distinctly");

my $pre = "A" x 64;
my $suf = "Z" x 64;
for my $i (0 .. 999) {
    $h{"${pre}${i}${suf}"} = $i;
    $h{"" . ($i << 16)} = $i + 10000;
}

my $ok_cnt = 0;
for my $i (0 .. 999) {
    $ok_cnt++ if $h{"${pre}${i}${suf}"} == $i && $h{"" . ($i << 16)} == $i + 10000;
}
is_num($ok_cnt, 1000, "all 2,000 prefix/suffix/stride-2^16 adversarial keys retrieved exact");
is_num($h{plumless} + $h{buckeroo}, 3, "collision pair values intact");

finish();
