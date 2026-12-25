#!/usr/bin/env perl
# META: module=compiler class=parity title=Multi-level lexical shadowing and self-referencing my $x = $x + 1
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

my $x = 10;
my $outer_fn = sub { $x };

{
    my $x = $x + 5;
    is_num($x, 15, "RHS of my \$x = \$x + 5 sees outer \$x");
    my $mid_fn = sub { $x };
    {
        my $x = $x * 2;
        is_num($x, 30, "third-level shadow sees second-level \$x");
        $x += 1;
        is_num($x, 31, "mutation affects only innermost lexical");
    }
    is_num($x, 15, "second-level \$x unaffected by inner block");
    is_num($mid_fn->(), 15, "closure captured second-level \$x");
}

is_num($x, 10, "outermost \$x untouched");
is_num($outer_fn->(), 10, "outer closure still sees 10");

my $sum = 0;
for my $x (1..4) {
    $sum += $x;
}
is_num($sum, 10, "for my \$x shadows outer \$x");
is_num($x, 10, "outer \$x restored after for my \$x");

finish();
