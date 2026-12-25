#!/usr/bin/env perl
# META: module=vm class=breaker title=Megamorphic callsite stress: 400,000 method calls across 16 classes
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

my @objs;
for my $c (0 .. 15) {
    my $pkg = "MegaCls_$c";
    eval "package $pkg; sub new { bless { id => $c }, \$_[0] } sub step { \$_[0]->{id} + \$_[1] }";
    die $@ if $@;
    push @objs, $pkg->new();
}

my $sum = 0;
for (my $i = 0; $i < 400000; $i++) {
    my $o = $objs[$i & 15];
    $sum += $o->step($i & 7);
}
# Each block of 16 iterations: sum(id=0..15) = 120; sum(i&7 over 16) = 2*(0..7) = 56 => 176 per 16 iters
# 400000 / 16 = 25000 blocks => 25000 * 176 = 4,400,000
is_num($sum, 4400000, "400,000 megamorphic 16-class method calls exact");
is_num(scalar(@objs), 16, "16 distinct receiver classes instantiated");
is_num($objs[15]->step(10), 25, "final class method exact");

finish();
