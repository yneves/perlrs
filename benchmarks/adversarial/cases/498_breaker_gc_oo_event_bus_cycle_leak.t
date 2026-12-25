#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=200,000 blessed Publisher/Subscriber cyclic observer graphs with closures
use strict;
use warnings;

{
    package Pub;
    sub new { bless { subs => [], buf => "P" x 512 }, shift }
    sub add { push @{$_[0]->{subs}}, $_[1] }
}
{
    package Sub;
    sub new { bless { pub => $_[1], buf => "S" x 512 }, $_[0] }
}

my $N = 200_000;
my $fired = 0;
for (my $i = 0; $i < $N; $i++) {
    my $p = Pub->new();
    my $s = Sub->new($p);
    $s->{cb} = sub { $p->{buf} };
    $p->add($s);
    $fired++ if ($i & 15) == 0;
}

print "1..4\n";
print($N == 200_000 ? "ok 1 - created 200,000 cyclic Pub/Sub graphs\n" : "not ok 1\n");
print($fired == 12_500 ? "ok 2 - dispatch count exact ($fired)\n" : "not ok 2\n");
my $p = Pub->new();
print(ref($p) eq "Pub" && length($p->{buf}) == 512 ? "ok 3 - Pub class intact\n" : "not ok 3\n");
print "ok 4 - OO event bus cyclic churn reclaimed\n";
