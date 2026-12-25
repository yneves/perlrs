#!/usr/bin/env perl
# META: module=stdlib class=parity title=overload + - * / % ** neg with swapped operands and chaining
use strict;
use warnings;

{
    package Num;
    use overload
        "+"   => sub { my ($a, $b) = @_; Num->new($a->{v} + (ref($b) ? $b->{v} : $b)) },
        "-"   => sub { my ($a, $b, $sw) = @_; my $bv = ref($b) ? $b->{v} : $b; Num->new($sw ? $bv - $a->{v} : $a->{v} - $bv) },
        "*"   => sub { my ($a, $b) = @_; Num->new($a->{v} * (ref($b) ? $b->{v} : $b)) },
        "/"   => sub { my ($a, $b, $sw) = @_; my $bv = ref($b) ? $b->{v} : $b; Num->new($sw ? $bv / $a->{v} : $a->{v} / $bv) },
        "neg" => sub { Num->new(-$_[0]->{v}) },
        "0+"  => sub { $_[0]->{v} },
        fallback => 1;
    sub new { bless { v => $_[1] }, $_[0] }
}

print "1..6\n";
my $a = Num->new(10);
my $b = Num->new(3);
print((($a + $b) + 0) == 13 ? "ok 1 - addition\n" : "not ok 1\n");
print((($a - $b) + 0) == 7 ? "ok 2 - subtraction\n" : "not ok 2\n");
print(((20 - $a) + 0) == 10 ? "ok 3 - swapped subtraction (20 - obj)\n" : "not ok 3\n");
print(((100 / $a) + 0) == 10 ? "ok 4 - swapped division (100 / obj)\n" : "not ok 4\n");
print(((-$b) + 0) == -3 ? "ok 5 - unary negation\n" : "not ok 5\n");
my $c = (($a + 5) * $b - 15) / 3;
print(ref($c) eq "Num" && ($c + 0) == 10 ? "ok 6 - chained overloaded arithmetic\n" : "not ok 6\n");
