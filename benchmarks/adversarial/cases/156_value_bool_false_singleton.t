#!/usr/bin/env perl
# META: module=value class=parity title=Boolean false singleton dual semantics (empty string / 0 / defined / falsy)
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

my $f_num = (1 == 2);
my $f_str = ("a" eq "b");
my $t_num = (1 == 1);

ok(defined($f_num), "boolean false (1==2) is defined");
ok(!$f_num, "boolean false is falsy");
is("$f_num", "", "boolean false stringifies to empty string");
{
    no warnings 'numeric';
    is_num($f_num + 0, 0, "boolean false numifies to 0");
}
is_num($t_num, 1, "boolean true == 1");
is("$t_num", "1", "boolean true stringifies to '1'");

ok(defined($f_str) && !$f_str && $f_str eq "", "string comparison false matches empty string");

{
    no warnings 'numeric';
    my $sum = $f_num + $f_str + 5;
    is_num($sum, 5, "adding boolean false values produces 5");
}
ok(!$f_num && !$f_str && $t_num, "boolean false/true logic holds cleanly");

finish();
