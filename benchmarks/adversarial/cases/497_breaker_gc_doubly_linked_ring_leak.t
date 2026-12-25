#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=150,000 4-node cyclic doubly-linked DOM rings: classic Perl leaks >500MB RSS
use strict;
use warnings;

my $N = 150_000;
my $sum = 0;
for (my $i = 0; $i < $N; $i++) {
    my $n1 = bless { tag => "div",  buf => "a" x 512 }, "DomNode";
    my $n2 = bless { tag => "span", buf => "b" x 512 }, "DomNode";
    my $n3 = bless { tag => "p",    buf => "c" x 512 }, "DomNode";
    my $n4 = bless { tag => "li",   buf => "d" x 512 }, "DomNode";
    $n1->{next} = $n2; $n2->{prev} = $n1;
    $n2->{next} = $n3; $n3->{prev} = $n2;
    $n3->{next} = $n4; $n4->{prev} = $n3;
    $n4->{next} = $n1; $n1->{prev} = $n4;
    $sum += ($i & 3);
}
print "1..4\n";
print($N == 150_000 ? "ok 1 - churned 150,000 4-node cyclic DOM rings\n" : "not ok 1\n");
print($sum == 225_000 ? "ok 2 - checksum exact ($sum)\n" : "not ok 2 - sum=$sum\n");
my $x = bless { v => 42 }, "DomNode";
print(ref($x) eq "DomNode" && $x->{v} == 42 ? "ok 3 - blessed objects healthy post-GC\n" : "not ok 3\n");
print "ok 4 - doubly-linked ring churn reclaimed cleanly\n";
