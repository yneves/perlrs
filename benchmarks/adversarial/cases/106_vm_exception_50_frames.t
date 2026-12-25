#!/usr/bin/env perl
# META: module=vm class=parity title=Blessed object exception unwinding across 50 frames with DESTROY and local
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

my @destroyed;
package GuardObj;
sub new { bless { id => $_[1] }, $_[0] }
sub DESTROY { push @destroyed, $_[0]->{id}; }

package ErrObj;
sub new { bless { code => $_[1], msg => $_[2] }, $_[0] }

package main;
our $DEPTH_TAG = "TOP";

sub unwind_frame {
    my ($d) = @_;
    local $DEPTH_TAG = "F$d";
    my $guard = GuardObj->new($d);
    if ($d <= 1) {
        die ErrObj->new(503, "deep_fault");
    }
    unwind_frame($d - 1);
}

eval { unwind_frame(50); };
my $err = $@;
ok(ref($err) eq "ErrObj", "blessed exception object preserved in \$@");
is("$err->{code}:$err->{msg}", "503:deep_fault", "exception object payload intact");
is($DEPTH_TAG, "TOP", "50 nested local frames restored");
is_num(scalar(@destroyed), 50, "all 50 lexical GuardObj DESTROY hooks fired on unwind");
is("$destroyed[0]:$destroyed[49]", "1:50", "DESTROY fired in exact inner-to-outer LIFO order");

finish();
