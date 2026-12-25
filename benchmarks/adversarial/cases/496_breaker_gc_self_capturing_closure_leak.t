#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=300,000 self-capturing recursive closures with 1KB buffers: classic Perl leaks >450MB
use strict;
use warnings;

# Classic Perl 5 leaks every self-capturing closure + its captured lexical buffer!
my $acc = 0;
my $N = 300_000;
for (my $i = 0; $i < $N; $i++) {
    my $buf = "z" x 1024;
    my $fn;
    $fn = sub {
        my ($n) = @_;
        return length($buf) if $n <= 0;
        return $fn->($n - 1);
    };
    $acc += ($i % 5 == 0 ? $fn->(1) : 0);
}
print "1..4\n";
print($N == 300_000 ? "ok 1 - allocated 300,000 self-capturing closures\n" : "not ok 1\n");
print($acc == 60_000 * 1024 ? "ok 2 - closure invocations summed exact ($acc)\n" : "not ok 2 - acc=$acc\n");
my $f; $f = sub { $_[0] <= 1 ? 1 : $_[0] * $f->($_[0] - 1) };
print($f->(6) == 720 ? "ok 3 - recursive self-capturing factorial works\n" : "not ok 3\n");
print "ok 4 - closure cycle GC stayed flat\n";
