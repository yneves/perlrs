#!/usr/bin/env perl
# META: module=value class=parity title=Perl magical string auto-increment ++ across letter, digit, and carry edges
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

my $s1 = "a";    $s1++; is($s1, "b", "'a'++ -> 'b'");
my $s2 = "z";    $s2++; is($s2, "aa", "'z'++ -> 'aa'");
my $s3 = "zz";   $s3++; is($s3, "aaa", "'zz'++ -> 'aaa'");
my $s4 = "a99";  $s4++; is($s4, "b00", "'a99'++ -> 'b00'");
my $s5 = "A9";   $s5++; is($s5, "B0", "'A9'++ -> 'B0'");
my $s6 = "Az";   $s6++; is($s6, "Ba", "'Az'++ -> 'Ba'");
my $s7 = "Z9";   $s7++; is($s7, "AA0", "'Z9'++ -> 'AA0'");
my $s8 = "a00";   $s8++; is($s8, "a01", "'a00'++ -> 'a01'");
my $s9 = "foo99"; $s9++; is($s9, "fop00", "'foo99'++ -> 'fop00'");

my $s10 = "a_b";
{
    no warnings 'numeric';
    $s10++;
}
is_num($s10, 1, "non-magical string 'a_b'++ falls back to numeric 0+1=1");

# Sequence aa..zz count check: 26*26 = 676
my $cur = "aa";
my $cnt = 1;
while ($cur ne "zz") {
    $cur++;
    $cnt++;
}
is_num($cnt, 676, "magical ++ traverses exact 676 strings from 'aa' to 'zz'");

finish();
