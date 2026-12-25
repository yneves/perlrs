#!/usr/bin/env perl
# META: module=lexer class=parity title=Slash after prototyped subs, builtins, and // defined-or vs empty regex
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

use constant TEN => 10;
sub ten () { 10 }
sub id  ($) { $_[0] }

is_num(TEN / 2, 5, "use constant followed by / is division");
is_num(ten() / 2, 5, "nullary sub call ten() followed by / is division");
is_num(id(12) / 3, 4, "sub call with parens followed by / is division");
is_num(length("abcdef") / 2, 3, "builtin(arg) / num is division");

$_ = "123456";
is_num(length($_) / 2, 3, "length(\$_)/2 is division");

my $u = undef;
my $zero = 0;
my $empty = "";
is_num($u // 42, 42, "// after variable is defined-or");
is_num($zero // 42, 0, "0 // 42 keeps defined falsy 0");
is($empty // "fb", "", "empty string // fb keeps defined empty string");

my $chained = undef // undef // 99;
is_num($chained, 99, "chained defined-or");

my $t = "hello world";
my $m1 = ($t =~ /world/);
ok($m1, "match finds world");
my $quot = 10 / 2;
is_num($quot // 0, 5, "division combined with // defined-or");

finish();
