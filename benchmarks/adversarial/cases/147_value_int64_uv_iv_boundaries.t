#!/usr/bin/env perl
# META: module=value class=parity title=64-bit IV/UV boundaries: 1<<53, 1<<62, (1<<63)-1, 1<<63, ~0, use integer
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

my $u64_max = ~0;
is("$u64_max", "18446744073709551615", "unsigned ~0 == 2**64 - 1");

my $bit63 = 1 << 63;
is("$bit63", "9223372036854775808", "1 << 63 == 2**63 unsigned");

my $iv_max = (1 << 63) - 1;
is("$iv_max", "9223372036854775807", "(1<<63) - 1 == INT64_MAX");

my $p53 = (1 << 53) + 1;
is("$p53", "9007199254740993", "(1<<53) + 1 retains exact integer precision (not float rounded)");

my $signed_not0;
{
    use integer;
    $signed_not0 = ~0;
}
is_num($signed_not0, -1, "use integer ~0 == -1");

is_num(($u64_max & 0xFF), 255, "bitwise & on 64-bit unsigned max");
ok($u64_max > $bit63 && $bit63 > $iv_max, "UV/IV ordering preserved");

finish();
