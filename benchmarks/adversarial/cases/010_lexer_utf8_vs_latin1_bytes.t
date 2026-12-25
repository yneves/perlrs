#!/usr/bin/env perl
# META: module=lexer class=parity title=UTF-8 character semantics under use utf8 vs raw byte semantics under no utf8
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

my $utf_str;
my $utf_len;
my $utf_ord;
{
    use utf8;
    $utf_str = "café";
    $utf_len = length($utf_str);
    $utf_ord = ord(substr($utf_str, 3, 1));
}
is_num($utf_len, 4, "use utf8 counts cafe-acute as 4 characters");
is_num($utf_ord, 0xE9, "use utf8 ord of e-acute is U+00E9");

my $byte_str;
my $byte_len;
{
    no utf8;
    $byte_str = "caf\xC3\xA9";
    $byte_len = length($byte_str);
}
is_num($byte_len, 5, "raw byte string has length 5");
is_num(ord(substr($byte_str, 3, 1)), 0xC3, "raw byte 3 is 0xC3");
is_num(ord(substr($byte_str, 4, 1)), 0xA9, "raw byte 4 is 0xA9");

my $wide = "\x{2603}\x{1F600}";
is_num(length($wide), 2, "\\x{...} wide codepoints count as 2 chars");
is_num(ord(substr($wide, 0, 1)), 0x2603, "snowman codepoint U+2603");
is_num(ord(substr($wide, 1, 1)), 0x1F600, "emoji codepoint U+1F600");

finish();
