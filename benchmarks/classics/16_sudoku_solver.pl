use strict;
use warnings;

# Classic 16 — Bitmask + MRV Backtracking Sudoku Solver
# Solves 5 classic hard Sudoku puzzles (including Arto Inkala's "World's
# Hardest Sudoku"), verifies every row/column/box constraint, and reports
# total backtracks + solution checksum.

my (@row_mask, @col_mask, @box_mask, @board, @box_of, @popcnt);
my $backtracks = 0;

for my $m (0 .. 511) {
    my ($c, $x) = (0, $m);
    while ($x) { $x &= ($x - 1); $c++; }
    $popcnt[$m] = $c;
}
for my $i (0 .. 80) {
    my $r = int($i / 9);
    my $c = $i % 9;
    $box_of[$i] = int($r / 3) * 3 + int($c / 3);
}

sub solve_rec {
    my $best_idx = -1;
    my $best_cnt = 10;
    my $best_avail = 0;

    for (my $i = 0; $i < 81; $i++) {
        next if $board[$i] != 0;
        my $r = int($i / 9);
        my $c = $i % 9;
        my $b = $box_of[$i];
        my $avail = 511 & ~($row_mask[$r] | $col_mask[$c] | $box_mask[$b]);
        return 0 if $avail == 0;
        my $cnt = $popcnt[$avail];
        if ($cnt < $best_cnt) {
            $best_cnt = $cnt;
            $best_idx = $i;
            $best_avail = $avail;
            last if $cnt == 1;
        }
    }
    return 1 if $best_idx == -1;

    my $r = int($best_idx / 9);
    my $c = $best_idx % 9;
    my $b = $box_of[$best_idx];

    for (my $d = 1; $d <= 9; $d++) {
        my $bit = 1 << ($d - 1);
        next unless ($best_avail & $bit);
        $board[$best_idx] = $d;
        $row_mask[$r] |= $bit;
        $col_mask[$c] |= $bit;
        $box_mask[$b] |= $bit;
        return 1 if solve_rec();
        $board[$best_idx] = 0;
        $row_mask[$r] &= ~$bit;
        $col_mask[$c] &= ~$bit;
        $box_mask[$b] &= ~$bit;
        $backtracks++;
    }
    return 0;
}

sub solve_puzzle {
    my ($str) = @_;
    @row_mask = (0) x 9;
    @col_mask = (0) x 9;
    @box_mask = (0) x 9;
    @board = (0) x 81;
    my @ch = split //, $str;
    for my $i (0 .. 80) {
        if ($ch[$i] =~ /[1-9]/) {
            my $d = int($ch[$i]);
            my $bit = 1 << ($d - 1);
            $board[$i] = $d;
            $row_mask[int($i / 9)] |= $bit;
            $col_mask[$i % 9]      |= $bit;
            $box_mask[$box_of[$i]] |= $bit;
        }
    }
    solve_rec() or die "unsolvable puzzle";
    # Verify all rows, cols, boxes == 511
    for my $k (0 .. 8) {
        die "invalid solution" if $row_mask[$k] != 511 || $col_mask[$k] != 511 || $box_mask[$k] != 511;
    }
    return join("", @board);
}

my @puzzles = (
    # World's Hardest Sudoku (Arto Inkala)
    '8..........36......7..9.2...5...7.......457.....1...3...1....68..85...1..9....4..',
    # Classic AI Escargot
    '1....7.9..3..2...8..96..5....53..9...1..8...26....4...3......1..4......7..7...3..',
    # Hard 17-clue classic
    '000000010400000000020000000000050407008000300001090000300400200050100000000806000',
    # Norvig hard #1
    '4.....8.5.3..........7......2.....6.....8.4......1.......6.3.7.5..2.....1.4......',
    # Norvig hard #2
    '52...6.........7.13...........4..8..6......5...........418.........3..2...87.....',
);

my $solved = 0;
my $first_sig = "";
for my $p (@puzzles) {
    my $sol = solve_puzzle($p);
    $solved++;
    $first_sig = substr($sol, 0, 9) if $solved == 1;
}

print "sudoku solved=$solved backtracks=$backtracks hardest_row1=$first_sig\n";
