#!/usr/bin/env perl
# META: module=compiler class=parity title=foreach aliasing mutation on mixed lists and read-only constant guard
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

my @a = (1, 2, 3);
for (@a) {
    $_ *= 3;
}
is(join(",", @a), "3,6,9", "foreach mutates array elements via \$_ alias");

$_ = "outer_topic";
my $inner_sum = 0;
for (10, 20, 30) {
    $inner_sum += $_;
}
is("$inner_sum:$_", "60:outer_topic", "foreach localizes and restores outer \$_");

my @copy = (10, 20, 30);
my $seen = "";
for my $x (@copy) {
    $x += 1;
    $seen .= "$x,";
}
is($seen . join("-", @copy), "11,21,31,11-21-31", "lexical iterator aliases array elements");

finish();
