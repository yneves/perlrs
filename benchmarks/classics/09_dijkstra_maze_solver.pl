use strict;
use warnings;

# Classic 09 — Binary-Heap Dijkstra Shortest-Path Terrain Solver
# Builds a deterministic weighted 80x80 grid (6,400 nodes, ~25,000 directed
# edges) and finds shortest paths from (0,0) across 8 runs using a hand-rolled
# binary min-heap in pure Perl 5.

my ($W, $H) = (80, 80);
my $N = $W * $H;
my @cost;
for (my $i = 0; $i < $N; $i++) {
    my $x = $i % $W;
    my $y = int($i / $W);
    my $w = 1 + ((($x * 17 + $y * 31 + ($x ^ $y) * 7) % 19));
    # Add high-cost mountain ridges with passes
    $w += 40 if ($x == 25 && ($y % 11) != 0);
    $w += 40 if ($x == 55 && ($y % 13) != 3);
    $cost[$i] = $w;
}

sub dijkstra {
    my ($start) = @_;
    my $INF = 1_000_000_000;
    my @dist = ($INF) x $N;
    $dist[$start] = 0;

    # Parallel binary heap arrays for speed
    my @hd = (0);
    my @hn = ($start);

    while (@hd) {
        my $d = $hd[0];
        my $u = $hn[0];
        my $last_d = pop @hd;
        my $last_n = pop @hn;
        if (@hd) {
            my ($i, $sz) = (0, scalar(@hd));
            while (1) {
                my $l = 2 * $i + 1;
                last if $l >= $sz;
                my $r = $l + 1;
                my $c = ($r < $sz && $hd[$r] < $hd[$l]) ? $r : $l;
                last if $last_d <= $hd[$c];
                $hd[$i] = $hd[$c];
                $hn[$i] = $hn[$c];
                $i = $c;
            }
            $hd[$i] = $last_d;
            $hn[$i] = $last_n;
        }
        next if $d > $dist[$u];

        my $x = $u % $W;
        my $y = int($u / $W);
        my @nbrs;
        push @nbrs, $u - 1 if $x > 0;
        push @nbrs, $u + 1 if $x + 1 < $W;
        push @nbrs, $u - $W if $y > 0;
        push @nbrs, $u + $W if $y + 1 < $H;

        for my $v (@nbrs) {
            my $nd = $d + $cost[$v];
            if ($nd < $dist[$v]) {
                $dist[$v] = $nd;
                push @hd, $nd;
                push @hn, $v;
                my $i = $#hd;
                while ($i > 0) {
                    my $p = ($i - 1) >> 1;
                    last if $hd[$p] <= $nd;
                    $hd[$i] = $hd[$p];
                    $hn[$i] = $hn[$p];
                    $i = $p;
                }
                $hd[$i] = $nd;
                $hn[$i] = $v;
            }
        }
    }
    return \@dist;
}

my $sum_goal = 0;
my $last_goal = 0;
for my $s (0, 79, 6320, 3240) {
    my $dist = dijkstra($s);
    $last_goal = $dist->[$N - 1];
    $sum_goal += $dist->[$N - 1] + $dist->[int($N / 2)];
}

print "dijkstra grid=${W}x${H} runs=4 goal=$last_goal checksum=$sum_goal\n";
