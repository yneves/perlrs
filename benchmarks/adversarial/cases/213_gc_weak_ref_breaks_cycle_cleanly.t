#!/usr/bin/env perl
# META: module=gc class=parity title=Weak parent back-pointer breaks cycle for immediate DESTROY
use strict;
use warnings;
use Scalar::Util qw(weaken isweak);

package TreeNode;
our @destroyed;
sub new { bless { name => $_[1], children => [] }, $_[0] }
sub add_child {
    my ($self, $child) = @_;
    push @{ $self->{children} }, $child;
    $child->{parent} = $self;
    Scalar::Util::weaken($child->{parent});
}
sub DESTROY { push @destroyed, $_[0]{name} }

package main;
print "1..4\n";

my ($parent_ok, $weak_ok) = (0, 0);
sub run_tree {
    my $root = TreeNode->new("root");
    my $c1   = TreeNode->new("c1");
    my $c2   = TreeNode->new("c2");
    $root->add_child($c1);
    $root->add_child($c2);
    $parent_ok = ($c1->{parent}{name} eq "root" && $c2->{parent}{name} eq "root") ? 1 : 0;
    $weak_ok   = (isweak($c1->{parent}) && isweak($c2->{parent})) ? 1 : 0;
}
run_tree();

my $joined = join(",", sort @TreeNode::destroyed);
print +($parent_ok ? "ok 1" : "not ok 1"), " - child sees parent via weak back-pointer\n";
print +($weak_ok ? "ok 2" : "not ok 2"), " - parent back-pointer is weak\n";
print +(scalar(@TreeNode::destroyed) == 3 ? "ok 3" : "not ok 3"), " - all 3 nodes destroyed immediately on scope exit\n";
print +($joined eq "c1,c2,root" ? "ok 4" : "not ok 4"), " - root, c1, c2 all ran DESTROY ($joined)\n";
