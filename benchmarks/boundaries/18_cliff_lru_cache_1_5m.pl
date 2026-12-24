use strict;
use warnings;

# Stage 18 — Cliff #12 (Doubly-Linked LRU Cache Eviction Leak):
# Realistic production cache pattern: an LRU ring of doubly-linked nodes
# (prev <-> next) carrying 256B cached payloads. Over 1,500,000 cache
# insertions/evictions, evicted pairs retain prev/next cycles so classic
# Perl 5 refcounting blows past 1 GB RSS in < 0.5s while perlrs stays flat.

my $evicted = 0;
my $hits = 0;

for (my $i = 0; $i < 1_500_000; $i++) {
    my $n1 = { key => $i,     val => ("cached-entry-payload-" x 12) };
    my $n2 = { key => $i + 1, val => ("cached-entry-payload-" x 12), prev => $n1 };
    $n1->{next} = $n2;
    $n2->{next} = $n1;
    $n1->{prev} = $n2;

    $evicted += 2;
    $hits++ if (($n1->{key} & 1) == 0);
}

print "stage=18 evicted=$evicted hits=$hits\n";
