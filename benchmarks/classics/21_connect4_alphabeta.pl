use strict;
use warnings;

# Classic 21 — Connect-4 Alpha-Beta Minimax Solver with Transposition Table
# Pure Perl 5 game-tree search on a 7x6 board using packed column heights,
# win detection, alpha-beta pruning, and hash-table transposition memoization.

my ($W, $H) = (7, 6);
my @board = (0) x ($W * $H);
my @col_h = (0) x $W;
my @order = (3, 2, 4, 1, 5, 0, 6);
my %tt;
my $nodes = 0;

sub is_win {
    my ($p, $c, $r) = @_;
    for my $dir ([1,0], [0,1], [1,1], [1,-1]) {
        my ($dc, $dr) = @$dir;
        my $cnt = 1;
        for my $sgn (1, -1) {
            my ($nc, $nr) = ($c + $dc * $sgn, $r + $dr * $sgn);
            while ($nc >= 0 && $nc < $W && $nr >= 0 && $nr < $H && $board[$nr * $W + $nc] == $p) {
                $cnt++;
                $nc += $dc * $sgn;
                $nr += $dr * $sgn;
            }
        }
        return 1 if $cnt >= 4;
    }
    return 0;
}

sub eval_pos {
    my ($p) = @_;
    my $opp = 3 - $p;
    my $score = 0;
    # Center column control bonus
    for (my $r = 0; $r < $H; $r++) {
        my $v = $board[$r * $W + 3];
        $score += 3 if $v == $p;
        $score -= 3 if $v == $opp;
    }
    # Horizontal & vertical 3-in-a-row threats
    for (my $r = 0; $r < $H; $r++) {
        my $row = $r * $W;
        for (my $c = 0; $c <= $W - 4; $c++) {
            my ($mp, $mo) = (0, 0);
            for (my $k = 0; $k < 4; $k++) {
                my $v = $board[$row + $c + $k];
                $mp++ if $v == $p;
                $mo++ if $v == $opp;
            }
            $score += 5 if ($mp == 3 && $mo == 0);
            $score -= 5 if ($mo == 3 && $mp == 0);
            $score += 2 if ($mp == 2 && $mo == 0);
            $score -= 2 if ($mo == 2 && $mp == 0);
        }
    }
    return $score;
}

sub negamax {
    my ($depth, $alpha, $beta, $p) = @_;
    $nodes++;
    my $key = join("", @board) . ":$p:$depth";
    return $tt{$key} if exists $tt{$key};

    # Immediate winning move check
    for my $c (@order) {
        my $r = $col_h[$c];
        next if $r >= $H;
        $board[$r * $W + $c] = $p;
        my $w = is_win($p, $c, $r);
        $board[$r * $W + $c] = 0;
        if ($w) {
            my $sc = 1000 + $depth;
            $tt{$key} = $sc if scalar(keys %tt) < 40_000;
            return $sc;
        }
    }
    return eval_pos($p) if $depth == 0;

    my $best = -99999;
    my $moved = 0;
    for my $c (@order) {
        my $r = $col_h[$c];
        next if $r >= $H;
        $moved = 1;
        $board[$r * $W + $c] = $p;
        $col_h[$c]++;
        my $sc = -negamax($depth - 1, -$beta, -$alpha, 3 - $p);
        $col_h[$c]--;
        $board[$r * $W + $c] = 0;
        $best = $sc if $sc > $best;
        $alpha = $sc if $sc > $alpha;
        last if $alpha >= $beta;
    }
    $best = 0 unless $moved;
    $tt{$key} = $best if scalar(keys %tt) < 40_000;
    return $best;
}

# Seed a classic tactical midgame opening: 3, 3, 2, 4, 4, 2, 3, 5
my @opening = (3, 3, 2, 4, 4, 2, 3, 5);
my $turn = 1;
for my $c (@opening) {
    my $r = $col_h[$c]++;
    $board[$r * $W + $c] = $turn;
    $turn = 3 - $turn;
}

my $best_col = -1;
my $best_score = -99999;
for my $c (@order) {
    my $r = $col_h[$c];
    next if $r >= $H;
    $board[$r * $W + $c] = $turn;
    $col_h[$c]++;
    my $sc = -negamax(5, -99999, 99999, 3 - $turn);
    $col_h[$c]--;
    $board[$r * $W + $c] = 0;
    if ($sc > $best_score) {
        $best_score = $sc;
        $best_col = $c;
    }
}

print "connect4 best_col=$best_col score=$best_score nodes=$nodes tt=", scalar(keys %tt), "\n";
