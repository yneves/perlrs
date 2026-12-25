#!/usr/bin/env perl
# META: module=gc class=breaker title=Blessed self-referential hash DESTROY mid-execution proof
use strict;
use warnings;

package SelfObj;
our $destroyed = 0;
our $last_id   = 0;

sub new {
    my ($c, $id) = @_;
    my $self = bless { id => $id, data => "S" x 512 }, $c;
    $self->{me} = $self;
    return $self;
}

sub DESTROY {
    my ($self) = @_;
    $destroyed++;
    $last_id = $self->{id} if $self->{id} > $last_id;
}

package main;
print "1..4\n";

my $sentinel = SelfObj->new(-1);
for my $i (1 .. 20_000) {
    my $o = SelfObj->new($i);
}

print +($SelfObj::destroyed >= 8_000 ? "ok 1" : "not ok 1"), " - blessed self-cycles invoked DESTROY mid-run ($SelfObj::destroyed)\n";
print +($SelfObj::last_id > 0 ? "ok 2" : "not ok 2"), " - DESTROY saw valid object fields (max id $SelfObj::last_id)\n";
print +($sentinel->{id} == -1 ? "ok 3" : "not ok 3"), " - live sentinel object remained intact\n";
print +($sentinel->{me} == $sentinel ? "ok 4" : "not ok 4"), " - live sentinel self-link intact\n";
