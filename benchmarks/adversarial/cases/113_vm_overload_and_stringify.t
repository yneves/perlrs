#!/usr/bin/env perl
# META: module=vm class=parity title=use overload for stringify, numify, +, *, <=>, cmp, bool, and fallback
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

package Vec2;
use overload
    '""'   => sub { "($_[0]->{x},$_[0]->{y})" },
    '0+'   => sub { $_[0]->{x} + $_[0]->{y} },
    'bool' => sub { $_[0]->{x} != 0 || $_[0]->{y} != 0 },
    '+'    => sub {
        my ($a, $b) = @_;
        if (ref($b)) {
            return bless { x => $a->{x} + $b->{x}, y => $a->{y} + $b->{y} }, "Vec2";
        }
        return ($a->{x} + $a->{y}) + $b;
    },
    '*'    => sub {
        my ($a, $b) = @_;
        my $s = ref($b) ? ($b->{x} + $b->{y}) : $b;
        bless { x => $a->{x} * $s, y => $a->{y} * $s }, "Vec2";
    },
    '<=>'  => sub {
        my ($a, $b, $swap) = @_;
        my $av = $a->{x} + $a->{y};
        my $bv = ref($b) ? ($b->{x} + $b->{y}) : $b;
        $swap ? ($bv <=> $av) : ($av <=> $bv);
    },
    fallback => 1;

sub new { bless { x => $_[1], y => $_[2] }, $_[0] }

package main;
my $v1 = Vec2->new(2, 3);
my $v2 = Vec2->new(4, 5);
my $v0 = Vec2->new(0, 0);

is("$v1", "(2,3)", "overloaded stringify \"\"");
is("" . ($v1 + $v2), "(6,8)", "overloaded +");
is("" . ($v1 * 3), "(6,9)", "overloaded * with scalar");
is_num($v1 + 0, 5, "overloaded 0+ numify");
ok($v1 && !$v0, "overloaded bool truthiness");
ok($v1 < $v2 && $v2 > $v1 && $v1 == 5, "overloaded <=> powers <, >, ==");

finish();
