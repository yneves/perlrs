#!/usr/bin/env perl
# META: module=stdlib class=parity title=UNIVERSAL isa, can, DOES across inheritance, overrides, and non-objects
use strict;
use warnings;

{
    package Animal;
    sub speak { "generic" }
    sub DOES { my ($self, $role) = @_; return 1 if $role eq "Living"; $self->SUPER::DOES($role) }
}
{
    package Dog;
    our @ISA = qw(Animal);
    sub bark { "woof" }
}

print "1..7\n";
my $d = bless {}, "Dog";
print($d->isa("Dog") && $d->isa("Animal") && $d->isa("UNIVERSAL") ? "ok 1 - object isa chain\n" : "not ok 1\n");
print(!$d->isa("Cat") ? "ok 2 - negative isa\n" : "not ok 2\n");
my $sp = $d->can("speak");
print(ref($sp) eq "CODE" && $d->$sp() eq "generic" ? "ok 3 - inherited can() returns working coderef\n" : "not ok 3\n");
print(!defined($d->can("fly")) ? "ok 4 - missing method can() returns undef\n" : "not ok 4\n");
print($d->DOES("Living") && $d->DOES("Animal") && !$d->DOES("Vehicle") ? "ok 5 - custom DOES plus fallback\n" : "not ok 5\n");
print(UNIVERSAL::isa([], "ARRAY") && UNIVERSAL::isa({}, "HASH") ? "ok 6 - UNIVERSAL::isa on unblessed refs\n" : "not ok 6\n");
print(Dog->isa("Animal") && defined(Dog->can("bark")) ? "ok 7 - class-name isa and can\n" : "not ok 7\n");
