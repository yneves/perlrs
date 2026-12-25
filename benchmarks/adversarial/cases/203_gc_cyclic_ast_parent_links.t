#!/usr/bin/env perl
# META: module=gc class=breaker title=Cyclic AST expression tree with parent back-links DESTROY
use strict;
use warnings;

package AstNode;
our $destroyed = 0;

sub lit {
    my ($c, $v) = @_;
    bless { kind => "lit", val => $v, parent => undef }, $c;
}
sub bin {
    my ($c, $op, $l, $r) = @_;
    my $n = bless { kind => "bin", op => $op, left => $l, right => $r, parent => undef }, $c;
    $l->{parent} = $n;
    $r->{parent} = $n;
    return $n;
}
sub eval_node {
    my ($self) = @_;
    return $self->{val} if $self->{kind} eq "lit";
    my ($lv, $rv) = ($self->{left}->eval_node(), $self->{right}->eval_node());
    return $self->{op} eq "+" ? $lv + $rv : $lv * $rv;
}
sub DESTROY { $destroyed++ }

package main;
print "1..4\n";

my $eval_check = 0;
for my $i (1 .. 6_000) {
    my $ast = AstNode->bin("*",
        AstNode->bin("+", AstNode->lit(2), AstNode->lit(3)),
        AstNode->bin("+", AstNode->lit(4), AstNode->lit(5))
    );
    $eval_check = $ast->eval_node() if $i == 1;
}

print +($eval_check == 45 ? "ok 1" : "not ok 1"), " - AST evaluated (2+3)*(4+5) == 45\n";
print +($AstNode::destroyed >= 15_000 ? "ok 2" : "not ok 2"), " - cyclic AST nodes destroyed ($AstNode::destroyed/42000)\n";
print +($AstNode::destroyed <= 42_000 ? "ok 3" : "not ok 3"), " - bounded AST DESTROY count\n";
my $t = AstNode->bin("+", AstNode->lit(10), AstNode->lit(20));
print +($t->{left}{parent} == $t && $t->eval_node() == 30 ? "ok 4" : "not ok 4"), " - AST parent link and eval intact\n";
