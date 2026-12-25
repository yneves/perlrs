#!/usr/bin/env perl
# META: module=value class=parity title=Inline small-string (<=6 bytes) vs heap-string (>=7 bytes) transitions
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

# Lengths 0..10 crossing the 6-byte inline NaN-box boundary
my @s = map { "a" x $_ } 0..10;
for my $len (0..10) {
    die "len mismatch $len" if length($s[$len]) != $len;
}
ok(1, "all lengths 0..10 verified across 6/7-byte inline boundary");

my $s5 = "abcde";
my $s6 = $s5 . "f";
my $s7 = $s6 . "g";
is("$s5|$s6|$s7", "abcde|abcdef|abcdefg", "5->6 (inline) ->7 (heap) transitions exact");

# Shrink heap string back into inline <=6 bytes via substr
my $big = "0123456789abcdef";
my $sub6 = substr($big, 2, 6);
my $sub5 = substr($big, 2, 5);
is($sub6, "234567", "substr shrink 16->6 bytes exact");
is($sub5, "23456", "substr shrink 16->5 bytes exact");

# UTF-8 multi-byte chars crossing 6-byte inline boundary
use utf8;
my $u2 = "ééé";      # 3 chars = 6 UTF-8 bytes (exact inline max!)
my $u3 = "éééé";     # 4 chars = 8 UTF-8 bytes (heap!)
my $e2 = "😀a";      # 4 + 1 = 5 UTF-8 bytes (inline)
my $e3 = "😀abc";    # 4 + 3 = 7 UTF-8 bytes (heap)
is_num(length($u2), 3, "6-byte UTF-8 string length is 3 chars");
is_num(length($u3), 4, "8-byte UTF-8 string length is 4 chars");
is($e2 . "bc", $e3, "concat across 5->7 UTF-8 byte boundary equals literal");

finish();
