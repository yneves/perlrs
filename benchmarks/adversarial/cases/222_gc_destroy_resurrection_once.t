#!/usr/bin/env perl
# META: module=gc class=parity title=Object resurrection inside DESTROY keeps object alive and usable
use strict;
use warnings;

package Phoenix;
our @graveyard;
our $calls = 0;

sub new { bless { id => $_[1], revived => 0 }, $_[0] }
sub DESTROY {
    my ($self) = @_;
    $calls++;
    if (!$self->{revived}) {
        $self->{revived} = 1;
        push @graveyard, $self;
    }
}

package main;
print "1..5\n";

{
    my $p = Phoenix->new(77);
}

print +($Phoenix::calls == 1 ? "ok 1" : "not ok 1"), " - DESTROY ran on scope exit\n";
print +(scalar(@Phoenix::graveyard) == 1 ? "ok 2" : "not ok 2"), " - object resurrected into graveyard\n";
print +($Phoenix::graveyard[0]{id} == 77 && $Phoenix::graveyard[0]{revived} == 1 ? "ok 3" : "not ok 3"), " - resurrected object fields intact\n";
print +(ref($Phoenix::graveyard[0]) eq "Phoenix" ? "ok 4" : "not ok 4"), " - resurrected object class preserved\n";
@Phoenix::graveyard = ();
print +(scalar(@Phoenix::graveyard) == 0 ? "ok 5" : "not ok 5"), " - graveyard cleared cleanly without crash\n";
