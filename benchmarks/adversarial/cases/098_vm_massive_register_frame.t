#!/usr/bin/env perl
# META: module=vm class=parity title=120-lexical subroutine recursing 60 deep preserving all frame locals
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

my @decls = ("my (\$d) = \@_;", "return 0 if \$d <= 0;");
my @sum_terms;
for my $i (1 .. 120) {
    push @decls, "my \$r$i = \$d + $i;";
    push @sum_terms, "\$r$i";
}
push @decls, "my \$sub_res = big_rec(\$d - 1);";
push @decls, "my \$here = " . join(" + ", @sum_terms) . ";";
push @decls, "return \$here + \$sub_res;";

eval "sub big_rec {\n" . join("\n", @decls) . "\n}";
ok(!$@, "120-lexical recursive sub compiled cleanly");

my $D = 60;
my $got = big_rec($D);
# At depth d: sum_{i=1..120} (d + i) = 120*d + 7260
# Sum_{d=1..60} (120*d + 7260) = 120*(60*61/2) + 60*7260 = 219600 + 435600 = 655200
is_num($got, 655200, "60-deep recursion with 120 live lexicals per frame exact (655200)");
is_num(big_rec(1), 120 + 7260, "depth-1 base check exact");

finish();
