#!/usr/bin/env perl
# META: module=lexer class=parity title=Multiple stacked heredocs on a single statement line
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

my $v = 7;
my $joined = join("|", <<A, <<'B', <<~C);
first $v
A
second $v
B
    third $v
    C
is($joined, "first 7\n|second \$v\n|third 7\n", "three stacked heredocs with mixed quoting");

my @arr = (<<X . "!", uc(<<Y));
alpha
X
beta
Y
is($arr[0], "alpha\n!", "concatenation after heredoc introducer on same line");
is($arr[1], "BETA\n", "function wrapping second heredoc on same line");

my %h = (k1 => <<K1, k2 => <<'K2');
val1
K1
val2
K2
is("$h{k1}:$h{k2}", "val1\n:val2\n", "stacked heredocs as hash values");

finish();
