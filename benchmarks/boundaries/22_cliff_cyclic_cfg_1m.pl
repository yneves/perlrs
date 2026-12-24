use strict;
use warnings;

# Stage 22 — Cliff #15 (Compiler IR / CFG Cyclic Basic-Block Graph Leak):
# Models 1,000,000 compiler CFG diamond subgraphs where entry <-> then/else <-> merge
# hold bidirectional preds/succs arrays plus pass visitor closures capturing the CFG.
# Classic Perl 5 leaks every basic block until OOM_CAP (>1 GB in <0.5s); perlrs stays flat.

my $blocks = 0;
my $visited = 0;

for (my $i = 0; $i < 1_000_000; $i++) {
    my $entry = { id => "bb_e_$i", ops => ("mov r0, r1; " x 8), preds => [], succs => [] };
    my $thenb = { id => "bb_t_$i", ops => ("add r0, r2; " x 8), preds => [$entry], succs => [] };
    my $merge = { id => "bb_m_$i", ops => ("ret r0;     " x 8), preds => [$thenb], succs => [$entry] };
    $entry->{succs} = [$thenb];
    $entry->{preds} = [$merge];
    $thenb->{succs} = [$merge];

    my $pass = sub { return scalar(@{ $entry->{succs} }) + scalar(@{ $merge->{preds} }) };
    $entry->{pass} = $pass;

    $blocks += 3;
    $visited += $pass->();
}

print "stage=22 cfgs=1000000 blocks=$blocks visited=$visited\n";
