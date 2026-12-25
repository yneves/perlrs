#!/usr/bin/env perl
# META: module=value class=parity title=Small-string vs heap-string equality, cmp, hash keys, and embedded NUL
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

my $lit6 = "abcdef";
my $cat6 = "abc" . "def";
my $sub6 = substr("XXabcdefYY", 2, 6);
ok($lit6 eq $cat6 && $cat6 eq $sub6 && ($lit6 cmp $sub6) == 0, "6-byte inline strings equal regardless of origin");

my $lit7 = "abcdefg";
my $cat7 = $cat6 . "g";
my $sub7 = substr("XXabcdefgYY", 2, 7);
ok($lit7 eq $cat7 && $cat7 eq $sub7 && ($lit7 cmp $sub7) == 0, "7-byte heap strings equal regardless of origin");

my %h;
$h{$lit6} = 60;
$h{$lit7} = 70;
is_num($h{$sub6}, 60, "hash lookup with derived 6-byte key hits literal 6-byte key");
is_num($h{$sub7}, 70, "hash lookup with derived 7-byte key hits literal 7-byte key");

# Embedded NUL bytes inside 1..6 byte and 7+ byte strings
my $n1 = "a\0b";
my $n2 = "a\0c";
my $n3 = "a\0b\0c\0d\0e";
ok($n1 ne $n2, "3-byte inline strings differing after NUL are distinct");
is_num(length($n1), 3, "inline string with embedded NUL has length 3");
is_num(length($n3), 9, "heap string with embedded NULs has length 9");
my %nh = ($n1 => 1, $n2 => 2, "a" => 3, $n3 => 4);
is("$nh{$n1}:$nh{$n2}:$nh{a}:$nh{$n3}", "1:2:3:4", "hash distinguishes embedded NUL keys across inline/heap");

finish();
