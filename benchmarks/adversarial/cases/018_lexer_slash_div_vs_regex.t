#!/usr/bin/env perl
# META: module=lexer class=parity title=Ambiguous slash disambiguation between division and regex match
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

my $a = 20;
my $b = 4;
my @arr = (10, 30);
my %h = (k => 50);

is_num($a / $b, 5, "scalar / scalar is division");
is_num(($a + 4) / 6, 4, "(expr) / num is division");
is_num($arr[1] / 3, 10, "array elem / num is division");
is_num($h{k} / 5, 10, "hash elem / num is division");

my $x = 8;
is_num($x++ / 2, 4, "post-inc / num is division");
is_num($x, 9, "post-inc incremented");

$_ = "abc123def";
ok(/123/ ? 1 : 0, "bare /regex/ in ternary condition");
my $m = 1 + /123/;
is_num($m, 2, "regex after binary + operator");

my @parts = split /,/, "a,b,c";
is(join(":", @parts), "a:b:c", "regex after split keyword");

my @hits = grep /b/, qw(aa ab ba cc);
is(join(",", @hits), "ab,ba", "regex after grep keyword");

my $div_then_re = (10 / 2) == 5 && /abc/;
ok($div_then_re, "division and regex in same expression");

finish();
