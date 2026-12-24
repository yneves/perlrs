use strict;
use warnings;

# Stage 11 — Cliff #6 (Quad-Linked Cyclic DOM Leak):
# Builds 1,000,000 HTML/XML-style DOM fragments where every parent holds
# children, every child holds a back-pointer to parent, and siblings are
# doubly linked (prev <-> next). Classic Perl 5 refcounting leaks every node.

my $nodes_created = 0;
my $checksum = 0;

for (my $i = 0; $i < 1_000_000; $i++) {
    my $doc = {
        tag      => "article",
        id       => $i,
        attrs    => "class=card data-idx=$i",
        children => [],
    };
    my $h = {
        tag    => "h2",
        text   => ("Title payload block " x 6),
        parent => $doc,
    };
    my $p = {
        tag    => "p",
        text   => ("Body paragraph content for DOM fragment " x 5),
        parent => $doc,
        prev   => $h,
    };
    $h->{next} = $p;
    $doc->{children} = [$h, $p];

    $nodes_created += 3;
    $checksum += ($doc->{id} % 7);
}

print "stage=11 docs=1000000 nodes=$nodes_created checksum=$checksum\n";
