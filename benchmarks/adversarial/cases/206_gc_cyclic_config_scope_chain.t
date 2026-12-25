#!/usr/bin/env perl
# META: module=gc class=breaker title=Bidirectional outer/inner lexical scope frames with DESTROY
use strict;
use warnings;

package EnvFrame;
our $destroyed = 0;
sub new {
    my ($c, $outer, %vars) = @_;
    my $self = bless { outer => $outer, vars => \%vars, children => [] }, $c;
    push @{ $outer->{children} }, $self if defined $outer;
    return $self;
}
sub lookup {
    my ($self, $k) = @_;
    return $self->{vars}{$k} if exists $self->{vars}{$k};
    return defined($self->{outer}) ? $self->{outer}->lookup($k) : undef;
}
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $lookup_ok = 1;
for my $i (1 .. 10_000) {
    my $global = EnvFrame->new(undef, app => "perlrs", ver => $i);
    my $mod    = EnvFrame->new($global, mod => "gc");
    my $fn     = EnvFrame->new($mod, local => 42);
    if ($i <= 5) {
        $lookup_ok = 0 unless $fn->lookup("app") eq "perlrs"
                           && $fn->lookup("mod") eq "gc"
                           && $fn->lookup("local") == 42;
    }
}

print +($lookup_ok ? "ok 1" : "not ok 1"), " - nested scope lookup resolved all 3 levels\n";
print +($EnvFrame::destroyed >= 12_000 ? "ok 2" : "not ok 2"), " - cyclic scope frames destroyed ($EnvFrame::destroyed/30000)\n";
print +($EnvFrame::destroyed <= 30_000 ? "ok 3" : "not ok 3"), " - bounded frame DESTROY count\n";
my $f = EnvFrame->new(undef, k => "v");
print +($f->lookup("k") eq "v" ? "ok 4" : "not ok 4"), " - single frame lookup works\n";
