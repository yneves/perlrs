#!/usr/bin/env perl
# META: module=value class=parity title=String-to-number coercion edge cases including 0 but true, 0E0, inf, nan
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

my @warns;
local $SIG{__WARN__} = sub { push @warns, $_[0] };

my $zbt = "0 but true";
ok($zbt ? 1 : 0, "'0 but true' is boolean true");
{
    no warnings 'numeric';
    is_num($zbt + 0, 0, "'0 but true' numerically equals 0");
}

my $ze0 = "0E0";
ok($ze0 ? 1 : 0, "'0E0' is boolean true");
is_num($ze0 + 0, 0, "'0E0' numerically equals 0");
is_num(scalar(@warns), 0, "'0E0' produces zero numeric warnings");

is_num("  42.5  " + 0.5, 43.0, "leading/trailing whitespace trimmed in numeric coercion");
is_num("1e5" + 1, 100001, "scientific notation string coerces cleanly");

my $inf_s = "inf" + 0;
ok($inf_s > 1e308, "'inf' string coerces to +Inf");
my $ninf_s = "-Inf" + 0;
ok($ninf_s < -1e308, "'-Inf' string coerces to -Inf");
my $nan_s = "NaN" + 0;
ok($nan_s != $nan_s, "'NaN' string coerces to NaN");

{
    no warnings 'numeric';
    is_num("123xyz" + 7, 130, "partial numeric prefix '123xyz' coerces to 123");
    is_num("abc" + 5, 5, "non-numeric string coerces to 0");
}
is_num("00" ? 1 : 0, 1, "'00' is boolean true (unlike '0')");
is_num("0" ? 1 : 0, 0, "'0' is boolean false");

finish();
