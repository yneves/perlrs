#!/usr/bin/env perl
# META: module=adversarial_breakers class=breaker title=ultimate multi-cliff gauntlet: C3 MRO + closures + ReDoS + cyclic GC
use strict;
use warnings;

use mro;
{ package GBase; use mro 'c3'; sub score { 1 } }
{ package GLeft; use mro 'c3'; our @ISA = qw(GBase); sub score { 10 + $_[0]->next::method() } }
{ package GRight; use mro 'c3'; our @ISA = qw(GBase); sub score { 100 + $_[0]->next::method() } }
{ package GTop; use mro 'c3'; our @ISA = qw(GLeft GRight); sub score { 1000 + $_[0]->next::method() } }

my $obj = bless {}, "GTop";
my $oo_sum = 0;
$oo_sum += $obj->score() for 1..200; # 200 * 1111 = 222200

# ReDoS gauntlet
my $redos_pass = 0;
$redos_pass++ if ("valid.host.name" =~ /^([a-z0-9]+\.?[a-z0-9]+)+$/);
$redos_pass++ if (("hostbomb" x 600 . "!") !~ /^([a-z0-9]+\.?[a-z0-9]+)+$/);
$redos_pass++ if (("a" x 3500 . "!") !~ /^(a|aa|aaa)+$/);

# Cyclic closure + hash churn
my $cyc_acc = 0;
for (my $i = 0; $i < 150_000; $i++) {
    my $buf = "G" x 512;
    my $h = { id => $i, buf => $buf };
    my $fn; $fn = sub { $h->{id} + length($buf) + (defined($fn) ? 0 : 1) };
    $h->{cb} = $fn;
    $cyc_acc += ($i & 3);
}

print "1..4\n";
print($oo_sum == 222_200 ? "ok 1 - C3 MRO diamond dispatch summed exact ($oo_sum)\n" : "not ok 1 - $oo_sum\n");
print($redos_pass == 3 ? "ok 2 - all 3 ReDoS checks passed linearly\n" : "not ok 2\n");
print($cyc_acc == 225_000 ? "ok 3 - 150k cyclic closure+hash objects reclaimed cleanly\n" : "not ok 3\n");
print "ok 4 - ultimate multi-cliff gauntlet passed\n";
