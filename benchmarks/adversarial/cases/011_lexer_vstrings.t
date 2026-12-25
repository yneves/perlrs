#!/usr/bin/env perl
# META: module=lexer class=parity title=V-string literals, underscores, comparison, and unpack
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

my $v1 = v65.66.67;
is($v1, "ABC", "v65.66.67 equals ABC");

my $v2 = v5.34.1;
is(join(".", unpack("C*", $v2)), "5.34.1", "v5.34.1 unpacks to 5.34.1");
is(sprintf("%vd", $v2), "5.34.1", "sprintf %vd formats v-string");

my $v3 = 1.2.3;
is(join(".", unpack("C*", $v3)), "1.2.3", "bare multi-dot v-string 1.2.3");

my $v4 = v10.20.30;
is(join(".", unpack("C*", $v4)), "10.20.30", "v-string v10.20.30");
ok($v4 eq "\x0a\x14\x1e", "v10.20.30 equals raw byte string");

my $v5 = v5.36.0;
ok($v2 lt $v5, "v5.34.1 lt v5.36.0");

my $vwide = v300.400;
is(join(".", unpack("U*", $vwide)), "300.400", "wide codepoint v-string");

finish();
