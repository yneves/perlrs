#!/usr/bin/env perl
# META: module=stdlib class=parity title=overload mutators +=, ++, -- and chained compound operations
use strict;
use warnings;

{
    package Counter;
    use overload
        '+=' => sub { $_[0]->{n} += (ref($_[1]) ? $_[1]->{n} : $_[1]); $_[0] },
        '-=' => sub { $_[0]->{n} -= (ref($_[1]) ? $_[1]->{n} : $_[1]); $_[0] },
        '++' => sub { $_[0]->{n}++; $_[0] },
        '--' => sub { $_[0]->{n}--; $_[0] },
        '0+' => sub { $_[0]->{n} },
        fallback => 1;
    sub new   { bless { n => $_[1] }, $_[0] }
    sub clone { Counter->new($_[0]->{n}) }
}

print "1..5\n";
my $a = Counter->new(10);
my $b = $a->clone();
$a++;
print(($a + 0) == 11 && ($b + 0) == 10 ? "ok 1 - ++ mutates counter while clone stays 10\n" : "not ok 1 - a=$a b=$b\n");
$a += 5;
print(($a + 0) == 16 ? "ok 2 - += mutates counter to 16\n" : "not ok 2\n");
$a--;
print(($a + 0) == 15 ? "ok 3 - -- decrements to 15\n" : "not ok 3\n");
$a -= 3;
print(($a + 0) == 12 ? "ok 4 - -= decrements to 12\n" : "not ok 4\n");
my $c = Counter->new(15);
$c += Counter->new(25);
print(($c + 0) == 40 ? "ok 5 - += with another Counter object yields 40\n" : "not ok 5\n");
