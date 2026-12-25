#!/usr/bin/env perl
# META: module=vm class=parity title=200-deep recursive local $G save/restore on both normal return and die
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
our $G = 0;
my $seen_sum = 0;

sub rec_loc {
    my ($d) = @_;
    return if $d <= 0;
    local $G = $G + $d;
    $seen_sum += $G;
    rec_loc($d - 1);
    # After inner returns, $G must still be this frame's localized value
    die "corrupt at $d" if $G != (200 * 201 / 2) - (($d - 1) * $d / 2);
}

rec_loc(200);
is_num($G, 0, "\$G fully restored to 0 after 200 nested local frames");
ok($seen_sum > 0, "all 200 frames saw cumulative localized values");

our $H = "ROOT";
sub rec_die {
    my ($d) = @_;
    local $H = "D$d";
    die "abort\n" if $d == 1;
    rec_die($d - 1);
}
eval { rec_die(100); };
is($@, "abort\n", "exception propagated from depth 100");
is($H, "ROOT", "100 nested local \$H frames unwound cleanly on die");

finish();
