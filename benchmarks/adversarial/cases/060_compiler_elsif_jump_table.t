#!/usr/bin/env perl
# META: module=compiler class=parity title=200-branch if/elsif/else dispatch testing long jump offset patching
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

my @src = ("sub dispatch200 { my \$k = shift; if (\$k == 0) { return 1000; }");
for my $i (1 .. 199) {
    push @src, "elsif (\$k == $i) { return " . (1000 + $i * 7) . "; }";
}
push @src, "else { return -99; } }";
eval join("\n", @src);
ok(!$@, "200-way if/elsif compiled cleanly");

my $all_ok = 1;
for my $i (0 .. 199) {
    if (dispatch200($i) != 1000 + $i * 7) {
        $all_ok = 0;
        last;
    }
}
ok($all_ok, "all 200 branches jump and return exact expected values");
is_num(dispatch200(200), -99, "else fallback reached");
is_num(dispatch200(-1), -99, "negative input reaches else fallback");

finish();
