#!/usr/bin/env perl
# META: module=compiler class=breaker title=Compiling a 2,000-way jump table and 500-node binary dispatch tree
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

my @lines = ("sub jt2000 { my \$x = shift; if (\$x == 0) { return 0; }");
for my $i (1 .. 1999) {
    push @lines, "elsif (\$x == $i) { return " . (($i * 13) % 997) . "; }";
}
push @lines, "else { return -1; } }";
eval join("\n", @lines);
ok(!$@, "2,000-way jump table compiled cleanly");

my $bad = 0;
for my $i (0, 1, 500, 999, 1000, 1500, 1998, 1999) {
    $bad++ if jt2000($i) != (($i * 13) % 997);
}
is_num($bad, 0, "spot checks across 2,000-way jump table exact");
is_num(jt2000(5000), -1, "else branch exact");

finish();
