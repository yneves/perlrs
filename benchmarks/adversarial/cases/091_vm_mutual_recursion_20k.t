#!/usr/bin/env perl
# META: module=vm class=breaker title=Classic-perl-breaker: 20,000-deep 3-way mutual recursion (f->g->h->f)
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

sub mf { my ($n) = @_; $n <= 0 ? 0 : 1 + mg($n - 1) }
sub mg { my ($n) = @_; $n <= 0 ? 0 : 2 + mh($n - 1) }
sub mh { my ($n) = @_; $n <= 0 ? 0 : 3 + mf($n - 1) }

my $N = 20001; # divisible by 3 -> 6667 full cycles of (1+2+3=6)
my $got = mf($N);
is_num($got, 6667 * 6, "20,001-deep 3-way mutual recursion exact (40002)");
is_num(mg(15000), 5000 * 6, "15,000-deep entry at mg exact (30000)");
is_num(mh(15000), 5000 * 6, "15,000-deep entry at mh exact (30000)");

finish();
