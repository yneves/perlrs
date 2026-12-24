use strict;
use warnings;

my $destroyed_pairs = 0;

{
    package CyclicNode;
    sub new {
        my ($cls, $id) = @_;
        bless { id => $id, payload => ("x" x 64) }, $cls;
    }
    sub DESTROY {
        $destroyed_pairs++;
    }
}

# Wave 1: 60,000 3-node hash rings
for my $i (1 .. 60000) {
    my $a = { id => $i, pad => "a" x 40 };
    my $b = { id => $i, pad => "b" x 40 };
    my $c = { id => $i, pad => "c" x 40 };
    $a->{next} = $b;
    $b->{next} = $c;
    $c->{next} = $a;
}

# Wave 2: 30,000 doubly-linked array/hash parent-child graphs
for my $i (1 .. 30000) {
    my $parent = { id => $i, children => [] };
    for my $j (0 .. 2) {
        my $child = { idx => $j, parent => $parent, data => "d" x 24 };
        push @{$parent->{children}}, $child;
    }
}

# Wave 3: 30,000 self-referencing closures
for my $i (1 .. 30000) {
    my $fn;
    $fn = sub {
        my ($x) = @_;
        return $x <= 0 ? $i : $fn->($x - 1);
    };
}

# Wave 4: 30,000 blessed cyclic pairs (60,000 objects total)
for my $i (1 .. 30000) {
    my $x = CyclicNode->new($i);
    my $y = CyclicNode->new($i);
    $x->{peer} = $y;
    $y->{peer} = $x;
}

print "done destroyed_gt0=", ($destroyed_pairs > 0 ? 1 : 0), " waves=4\n";
