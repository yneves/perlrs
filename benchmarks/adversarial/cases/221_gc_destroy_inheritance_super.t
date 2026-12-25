#!/usr/bin/env perl
# META: module=gc class=parity title=Subclass DESTROY chaining to SUPER::DESTROY
use strict;
use warnings;

package BaseRes;
our @trace;
sub new { bless { name => $_[1] }, $_[0] }
sub DESTROY { push @trace, "Base:" . $_[0]{name} }

package SubRes;
our @ISA = ('BaseRes');
sub DESTROY {
    my ($self) = @_;
    push @BaseRes::trace, "Sub:" . $self->{name};
    $self->SUPER::DESTROY();
}

package DeepRes;
our @ISA = ('SubRes');
sub DESTROY {
    my ($self) = @_;
    push @BaseRes::trace, "Deep:" . $self->{name};
    $self->SUPER::DESTROY();
}

package main;
print "1..4\n";

{ my $d = DeepRes->new("x"); }
print +(scalar(@BaseRes::trace) == 3 ? "ok 1" : "not ok 1"), " - all 3 DESTROY layers ran\n";
print +(join("->", @BaseRes::trace) eq "Deep:x->Sub:x->Base:x" ? "ok 2" : "not ok 2"), " - exact subclass-to-base SUPER::DESTROY order\n";

@BaseRes::trace = ();
{ my $s = SubRes->new("y"); }
print +(join("->", @BaseRes::trace) eq "Sub:y->Base:y" ? "ok 3" : "not ok 3"), " - 2-level SUPER::DESTROY order\n";

@BaseRes::trace = ();
{ my $b = BaseRes->new("z"); }
print +(join("->", @BaseRes::trace) eq "Base:z" ? "ok 4" : "not ok 4"), " - base class DESTROY directly\n";
