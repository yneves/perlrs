#!/usr/bin/env perl
# META: module=compiler class=parity title=Compile-time constant folding vs guarded runtime exceptions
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

use constant BASE => 10;
use constant MULT => BASE * 4 + 2;
sub INLINE_CONST () { 100 + 23 }

is_num(MULT, 42, "use constant folded expression");
is_num(INLINE_CONST, 123, "empty-proto sub constant folded");

my $dead_ran = 0;
if (0) {
    $dead_ran = 1;
    my $z = 1 / 0;
}
is_num($dead_ran, 0, "dead branch if (0) eliminated without runtime div-by-zero");

my $live_ok = 0;
if (1) {
    $live_ok = 1;
}
is_num($live_ok, 1, "constant true branch executes");

eval { my $d = 0; my $r = 10 / $d; };
ok($@ =~ /division by zero/i, "unguarded runtime division by zero throws");

is("abc" . "def" . "ghi", "abcdefghi", "constant string concatenation folded");

finish();
