#!/usr/bin/env perl
# META: module=security class=parity title=use strict 'refs' blocks symbolic scalar/array/hash/code/glob derefs and eval
use strict;
use warnings;

our $SYM_S = "secret_scalar";
our @SYM_A = (1, 2, 3);
our %SYM_H = (k => "v");
sub SYM_F { "called" }

print "1..7\n";
my $ns = "SYM_S";
eval { my $v = $$ns };
print($@ =~ /strict refs/i ? "ok 1 - symbolic scalar deref blocked\n" : "not ok 1 - $@\n");

my $na = "SYM_A";
eval { my @v = @$na };
print($@ =~ /strict refs/i ? "ok 2 - symbolic array deref blocked\n" : "not ok 2 - $@\n");

my $nh = "SYM_H";
eval { my %v = %$nh };
print($@ =~ /strict refs/i ? "ok 3 - symbolic hash deref blocked\n" : "not ok 3 - $@\n");

my $nf = "SYM_F";
eval { my $v = &$nf() };
print($@ =~ /strict refs/i ? "ok 4 - symbolic code &\$x() blocked\n" : "not ok 4 - $@\n");

eval { my $v = $nf->() };
print($@ =~ /strict refs/i ? "ok 5 - symbolic code \$x->() blocked\n" : "not ok 5 - $@\n");

eval { my $g = *$ns };
print($@ =~ /strict refs/i ? "ok 6 - symbolic glob *\$x blocked\n" : "not ok 6 - $@\n");

eval 'my $z = "SYM_S"; my $q = $$z;';
print($@ =~ /strict refs/i ? "ok 7 - strict refs inherited inside string eval\n" : "not ok 7 - $@\n");
