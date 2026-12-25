#!/usr/bin/env perl
# META: module=stdlib class=parity title=Scalar::Util weaken, isweak, unweaken and weak cycle breaking
use strict;
use warnings;

use Scalar::Util qw(weaken isweak unweaken);

my $destroyed = 0;
{
    package Node;
    sub new { bless { name => $_[1] }, $_[0] }
    sub DESTROY { $destroyed++ }
}

print "1..5\n";
my $weak_copy;
{
    my $strong = Node->new("n1");
    $weak_copy = $strong;
    weaken($weak_copy);
    print(isweak($weak_copy) && !isweak($strong) ? "ok 1 - isweak true only on weakened ref\n" : "not ok 1\n");
    print($weak_copy->{name} eq "n1" ? "ok 2 - weak ref still dereferences while strong lives\n" : "not ok 2\n");
}
print(!defined($weak_copy) ? "ok 3 - weak ref becomes undef when referent freed\n" : "not ok 3\n");
print($destroyed == 1 ? "ok 4 - DESTROY ran promptly on scope exit\n" : "not ok 4 - destroyed=$destroyed\n");

{
    my $s = Node->new("n2");
    my $w = $s;
    weaken($w);
    unweaken($w);
    undef $s;
    print(defined($w) && !isweak($w) && $w->{name} eq "n2" ? "ok 5 - unweaken restores strong ownership\n" : "not ok 5\n");
}
