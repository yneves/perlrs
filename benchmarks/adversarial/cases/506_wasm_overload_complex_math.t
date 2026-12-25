#!/usr/bin/env perl
# META: module=wasm class=parity title=WASM overload complex number algebra (+, -, *, ==, string, bool)
use strict;
use warnings;

{
    package Complex;
    use overload
        "+"    => sub { Complex->new($_[0]->{r} + $_[1]->{r}, $_[0]->{i} + $_[1]->{i}) },
        "-"    => sub { Complex->new($_[0]->{r} - $_[1]->{r}, $_[0]->{i} - $_[1]->{i}) },
        "*"    => sub {
            my ($a, $b) = @_;
            Complex->new($a->{r}*$b->{r} - $a->{i}*$b->{i}, $a->{r}*$b->{i} + $a->{i}*$b->{r});
        },
        "=="   => sub { $_[0]->{r} == $_[1]->{r} && $_[0]->{i} == $_[1]->{i} },
        '""'   => sub { "$_[0]->{r}+$_[0]->{i}i" },
        "bool" => sub { $_[0]->{r} != 0 || $_[0]->{i} != 0 },
        fallback => 1;
    sub new { bless { r => $_[1], i => $_[2] }, $_[0] }
}

print "1..5\n";
my $a = Complex->new(3, 4);
my $b = Complex->new(1, -2);
my $z = Complex->new(0, 0);
print(($a + $b) == Complex->new(4, 2) ? "ok 1 - complex addition\n" : "not ok 1\n");
print(($a - $b) == Complex->new(2, 6) ? "ok 2 - complex subtraction\n" : "not ok 2\n");
print(($a * $b) == Complex->new(11, -2) ? "ok 3 - complex multiplication\n" : "not ok 3\n");
print("$a" eq "3+4i" ? "ok 4 - complex stringification\n" : "not ok 4\n");
print(($a && !$z) ? "ok 5 - complex bool overload\n" : "not ok 5\n");
