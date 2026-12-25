#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 200 throws across 500-deep recursion (100k frame unwinds)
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

no warnings 'recursion';
our $UNW_G = 0;

sub deep_throw {
    my ($d, $id) = @_;
    local $UNW_G = $d;
    die "err:$id:$d\n" if $d <= 1;
    deep_throw($d - 1, $id);
}

my $ok_cnt = 0;
for my $round (1 .. 200) {
    eval { deep_throw(500, $round); };
    if ($@ eq "err:$round:1\n" && $UNW_G == 0) {
        $ok_cnt++;
    }
}
is_num($ok_cnt, 200, "all 200 500-deep exceptions (100,000 frames) unwound cleanly");
is_num($UNW_G, 0, "localized global fully restored after 100,000 unwinds");
ok($ok_cnt == 200, "zero leaked state across deep exception storm");

finish();
