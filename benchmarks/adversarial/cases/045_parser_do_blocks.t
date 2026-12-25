#!/usr/bin/env perl
# META: module=parser class=parity title=do { } blocks in scalar/list context, expression positions, and do {{ }}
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

my $s = do { my $a = 6; my $b = 7; $a * $b };
is_num($s, 42, "do block returns last expression in scalar context");

my @l = do { my $k = 3; ($k, $k * 2, $k * 3) };
is(join(",", @l), "3,6,9", "do block propagates list context");

my $expr = 10 + do { my $t = 5; $t * $t } * 2;
is_num($expr, 60, "do block inside arithmetic expression");

my $tern_do = 1 ? do { my $y = 4; $y * $y } : 0;
is_num($tern_do, 16, "do block inside ternary branch");

my $early = do {{
    my $v = 1;
    $v += 10;
    last if $v == 11;
    $v += 100;
}};
# Note: in Perl, last inside do {{ }} returns undef/empty unless value set outside
my $val = 0;
do {{
    $val = 11;
    last;
    $val = 999;
}};
is_num($val, 11, "do {{ }} allows last to exit early");

finish();
