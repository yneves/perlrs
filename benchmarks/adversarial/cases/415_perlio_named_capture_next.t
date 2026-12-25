#!/usr/bin/env perl
# META: module=stdlib class=parity title=PerlIO::get_layers, Tie::Hash::NamedCapture (%+/%-), and NEXT redispatch
use strict;
use warnings;

use PerlIO;
use NEXT;

{
    package NBase;
    sub run { my $s = shift; my $n = $s->NEXT::run(); defined($n) ? "Base+$n" : "Base" }
}
{
    package NLeft;
    our @ISA = qw(NBase);
    sub run { my $s = shift; "Left+" . ($s->NEXT::run() // "") }
}
{
    package NRight;
    our @ISA = qw(NBase);
    sub run { my $s = shift; "Right+" . ($s->NEXT::run() // "") }
}
{
    package NTop;
    our @ISA = qw(NLeft NRight);
    sub run { my $s = shift; "Top+" . ($s->NEXT::run() // "") }
}

print "1..5\n";
print("alice:42" =~ /(?<user>\w+):(?<id>\d+)/ && $+{user} eq "alice" && $+{id} eq "42"
    ? "ok 1 - named captures %+ populated\n" : "not ok 1\n");

my @k = sort keys %+;
print(join(",", @k) eq "id,user" ? "ok 2 - keys %+ enumerates capture names\n" : "not ok 2 - @k\n");

eval { $+{user} = "hack" };
print($@ ? "ok 3 - %+ is read-only\n" : "not ok 3\n");

my $obj = bless {}, "NTop";
my $chain = $obj->run();
print($chain =~ /^Top\+Left\+/ && $chain =~ /Right/ && $chain =~ /Base/ ? "ok 4 - NEXT traverses diamond\n" : "not ok 4 - $chain\n");

my @layers = PerlIO::get_layers(\*STDOUT);
print(@layers >= 1 ? "ok 5 - PerlIO::get_layers reports STDOUT layers\n" : "not ok 5\n");
