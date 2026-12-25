#!/usr/bin/env perl
# META: module=lexer class=parity title=Indented <<~ heredocs with mixed whitespace, interpolation, and quotes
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

my $who = "perl";
my $a = <<~EOF;
        line1
          line2 $who
        line3
    EOF
is($a, "    line1\n      line2 perl\n    line3\n", "4-space strip with deeper indent preserved");

my $b = <<~'LIT';
        raw $who \n
        \tliteral
        LIT
is($b, "raw \$who \\n\n\\tliteral\n", "single-quoted indented heredoc suppresses interpolation");

my $c = <<~"DQ";
    alpha

      beta
    DQ
is($c, "alpha\n\n  beta\n", "blank line inside indented heredoc preserved");

my $d = <<~EMPTY;
    EMPTY
is($d, "", "empty indented heredoc produces empty string");

my $e = <<~TAB;
		one
			two
		TAB
is($e, "one\n\ttwo\n", "tab-indented heredoc strips leading tabs");

finish();
