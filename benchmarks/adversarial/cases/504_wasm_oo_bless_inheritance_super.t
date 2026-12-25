#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM OOP bless, @ISA inheritance, SUPER::, UNIVERSAL, AUTOLOAD, DESTROY
use strict;
use warnings;

my @destroyed;
{
    package WBase;
    sub new   { my ($c, $name) = @_; bless { name => $name }, $c }
    sub desc  { "Base(" . $_[0]->{name} . ")" }
}
{
    package WDest;
    sub new     { my ($c, $name) = @_; bless { name => $name }, $c }
    sub DESTROY { push @destroyed, $_[0]->{name} }
}
{
    package WSub;
    our @ISA = qw(WBase);
    our $AUTOLOAD;
    sub desc { my $s = shift; "Sub->" . $s->SUPER::desc() }
    sub AUTOLOAD {
        my ($s, @args) = @_;
        (my $m = $AUTOLOAD) =~ s/.*:://;
        return if $m eq "DESTROY";
        return "$m:" . $s->{name} . ":" . join(",", @args);
    }
}

print "1..5\n";
{
    my $o = WSub->new("alpha");
    print($o->desc() eq "Sub->Base(alpha)" ? "ok 1 - SUPER:: dispatch works\n" : "not ok 1\n");
    print($o->isa("WBase") && $o->isa("WSub") && defined($o->can("desc")) ? "ok 2 - UNIVERSAL isa and can\n" : "not ok 2\n");
    print($o->DOES("WBase") ? "ok 3 - UNIVERSAL DOES\n" : "not ok 3\n");
    print($o->dyn_call(1, 2) eq "dyn_call:alpha:1,2" ? "ok 4 - AUTOLOAD dynamic method\n" : "not ok 4\n");
}
{
    my $b = WDest->new("beta");
}
print(join(",", @destroyed) eq "beta" ? "ok 5 - DESTROY fired deterministically on scope exit\n" : "not ok 5 - @destroyed\n");
