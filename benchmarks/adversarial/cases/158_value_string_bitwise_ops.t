#!/usr/bin/env perl
# META: module=value class=parity title=String bitwise &, |, ^, ~ vs numeric bitwise operations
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

is("abc" & "___", "ABC", "string bitwise & uppercases ASCII via 0x5F mask");
is("ABC" | "   ", "abc", "string bitwise | lowercases ASCII via 0x20 mask");
is("abc" ^ "abc", "\0\0\0", "string XOR with itself yields NUL bytes");
is("hello" ^ ("\0" x 5), "hello", "string XOR with NULs is identity");

# Different lengths
is("abcd" & "AB", "AB", "string & truncates to shorter operand");
is("AB" | "    ", "ab  ", "string | extends to longer operand");
is("A" ^ "   ", "a  ", "string ^ extends to longer operand");

# Numeric bitwise
is_num(0xF0 & 0x3C, 0x30, "numeric bitwise &");
is_num(0xF0 | 0x0F, 0xFF, "numeric bitwise |");
is_num(0xAA ^ 0x55, 0xFF, "numeric bitwise ^");
is_num("12" & 10, 8, "mixed string-num bitwise uses numeric semantics");

finish();
