#!/usr/bin/env perl
# META: module=vm class=parity title=caller(0..N) across 3 packages and 30 nested frames verifying metadata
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

package CallA;
sub step { my ($n) = @_; $n <= 0 ? main::inspect() : CallB::step($n - 1) }

package CallB;
sub step { my ($n) = @_; $n <= 0 ? main::inspect() : CallC::step($n - 1) }

package CallC;
sub step { my ($n) = @_; $n <= 0 ? main::inspect() : CallA::step($n - 1) }

package main;
sub inspect {
    my @frames;
    my $i = 0;
    while (my @c = caller($i)) {
        push @frames, [$c[0], $c[3], $c[4], $c[5]];
        $i++;
    }
    return \@frames;
}

my $fr = CallA::step(27);
is_num(scalar(@$fr), 29, "caller() reports exact 29 frames (inspect + 28 steps)");
is($fr->[0][1], "main::inspect", "frame 0 sub is main::inspect");
is($fr->[1][1], "CallA::step", "frame 1 sub is CallA::step");
is($fr->[2][1], "CallC::step", "frame 2 sub is CallC::step");
is($fr->[3][1], "CallB::step", "frame 3 sub is CallB::step");
ok($fr->[0][2] == 1, "hasargs is 1 for normal call");

sub check_wa {
    my @c = caller(0);
    return !defined($c[5]) ? "V" : $c[5] ? "L" : "S";
}
my $s = check_wa();
my ($l) = check_wa();
is("$s:$l", "S:L", "caller(0) wantarray field matches scalar vs list context");

finish();
