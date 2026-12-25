#!/usr/bin/env perl
# META: module=value class=parity title=Value independence on mutation across inline (<=6) and heap (>=7) strings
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

# Inline <= 6 byte string independence
my $a = "hello";
my $b = $a;
$b .= "!";
is("$a|$b", "hello|hello!", "mutating copy of 5-byte string does not affect original");

my $c = "abcdef";
my $d = $c;
$d .= "g"; # crosses 6->7 byte boundary!
is("$c|$d", "abcdef|abcdefg", "crossing 6->7 boundary on copy preserves 6-byte original");

# Heap >= 7 byte string independence
my $h1 = "abcdefghijklmno";
my $h2 = $h1;
substr($h2, 2, 4) = "XXXX";
is("$h1|$h2", "abcdefghijklmno|abXXXXghijklmno", "substr mutation on heap copy preserves original");

my $h3 = $h1;
$h3 =~ tr/a-z/A-Z/;
is("$h1|$h3", "abcdefghijklmno|ABCDEFGHIJKLMNO", "tr/// on heap copy preserves original");

my $h4 = $h1;
chop($h4);
is_num(length($h1) - length($h4), 1, "chop on copy shortens only copy");

finish();
