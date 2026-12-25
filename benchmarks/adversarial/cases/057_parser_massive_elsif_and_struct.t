#!/usr/bin/env perl
# META: module=parser class=breaker title=Parsing 1,500-branch if/elsif chain and 1,000-entry structured literal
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

my @arms = ("sub big_switch { my \$n = shift; if (\$n == 0) { return 0; }");
for my $i (1 .. 1499) {
    push @arms, "elsif (\$n == $i) { return " . ($i * 3 + 1) . "; }";
}
push @arms, "else { return -1; } }";
eval join("\n", @arms);
ok(!$@, "1,500-branch if/elsif chain parsed and compiled");
is_num(big_switch(0), 0, "first branch");
is_num(big_switch(750), 2251, "middle branch 750");
is_num(big_switch(1499), 4498, "last branch 1499");
is_num(big_switch(9999), -1, "else branch");

my @items = map { "{ id => $_, tag => 't$_', vals => [$_, " . ($_+1) . "] }" } 0..999;
my $arr = eval "[" . join(",", @items) . "]";
ok(!$@, "1,000-object nested array/hash literal parsed");
is_num($arr->[999]{vals}[1], 1000, "last structured object exact");

finish();
