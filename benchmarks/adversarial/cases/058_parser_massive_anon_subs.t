#!/usr/bin/env perl
# META: module=parser class=breaker title=Parsing and compiling 1,500 anonymous closures with postfix deref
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

my @defs;
for my $i (1 .. 1500) {
    push @defs, "sub { my \$r = shift; \$r->[0] + $i }";
}
my $fns = eval "[" . join(",\n", @defs) . "]";
ok(!$@, "1,500 anonymous closures parsed cleanly");
is_num(scalar(@$fns), 1500, "1,500 closures created");

my $sum = 0;
my $box = [10];
for my $fn (@$fns) {
    $sum += $fn->($box);
}
# sum_{i=1..1500} (10 + i) = 15000 + 1500*1501/2 = 15000 + 1125750 = 1140750
is_num($sum, 1140750, "all 1,500 closures executed with exact checksum");

finish();
