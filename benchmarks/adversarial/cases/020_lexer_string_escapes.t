#!/usr/bin/env perl
# META: module=lexer class=parity title=Double-quoted string escapes including octal, hex, control, and case folds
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

is_num(ord("\n"), 10, "\\n is 10");
is_num(ord("\r"), 13, "\\r is 13");
is_num(ord("\t"), 9, "\\t is 9");
is_num(ord("\f"), 12, "\\f is 12");
is_num(ord("\b"), 8, "\\b is 8");
is_num(ord("\a"), 7, "\\a is 7");
is_num(ord("\e"), 27, "\\e is 27");
is_num(ord("\0"), 0, "\\0 is NUL");
is("\101\102\103", "ABC", "3-digit octal escapes");
is("\o{101}\o{102}", "AB", "\\o{...} octal escapes");
is("\x41\x42\x43", "ABC", "\\xNN hex escapes");
is_num(ord("\cA"), 1, "\\cA control char is 1");
is_num(ord("\c["), 27, "\\c[ control char is ESC");
is("\uhello \lWORLD \Uabc\E \LXYZ\E", "Hello wORLD ABC xyz", "case-folding escapes");
is("\Qfoo+bar(1)\E", 'foo\+bar\(1\)', "\\Q...\\E quotemeta escape");

finish();
