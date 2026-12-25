#!/usr/bin/env perl
# META: module=gc class=parity title=Non-cyclic closure extends captured object lifetime past lexical scope
use strict;
use warnings;

package Token;
our $destroyed = 0;
sub new { bless { secret => $_[1] }, $_[0] }
sub DESTROY { $destroyed++ }

package main;
print "1..5\n";

my $fn;
{
    my $tok = Token->new("xyz");
    $fn = sub {
        my ($clear) = @_;
        my $val = $tok->{secret};
        undef $tok if $clear;
        return $val;
    };
}

print +($Token::destroyed == 0 ? "ok 1" : "not ok 1"), " - captured object stays alive after lexical scope exit\n";
print +($fn->(0) eq "xyz" ? "ok 2" : "not ok 2"), " - closure reads captured object field\n";

my $fn2 = $fn;
undef $fn;
print +($Token::destroyed == 0 ? "ok 3" : "not ok 3"), " - object stays alive while second closure ref exists\n";
print +($fn2->(1) eq "xyz" ? "ok 4" : "not ok 4"), " - second closure ref reads and releases captured object\n";
print +($Token::destroyed == 1 ? "ok 5" : "not ok 5"), " - object destroyed immediately once closure releases capture\n";
