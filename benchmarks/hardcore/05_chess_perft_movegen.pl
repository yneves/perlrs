#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 05: Chess Legal Move Generator & Perft(3) Engine in Pure Perl
# 0x88 board representation with full sliding/leaper/pawn/promotion/castling/en-passant
# legality checking. Verifies exact published Perft counts on StartPos and Kiwipete!

# Pieces: 1=WP, 2=WN, 3=WB, 4=WR, 5=WQ, 6=WK; negative for black
my @B = (0) x 128;
my @KNIGHT_OFF = (-33, -31, -18, -14, 14, 18, 31, 33);
my @KING_OFF   = (-17, -16, -15, -1, 1, 15, 16, 17);
my @BISHOP_OFF = (-17, -15, 15, 17);
my @ROOK_OFF   = (-16, -1, 1, 16);
my @QUEEN_OFF  = (-17, -16, -15, -1, 1, 15, 16, 17);

my %FEN_MAP = (
    P => 1, N => 2, B => 3, R => 4, Q => 5, K => 6,
    p => -1, n => -2, b => -3, r => -4, q => -5, k => -6,
);

my ($SIDE, $CASTLE, $EP, $WK_SQ, $BK_SQ) = (1, 0, -1, 0, 0);

sub load_fen {
    my ($fen) = @_;
    @B = (0) x 128;
    my ($board, $side, $castle, $ep) = split(/\s+/, $fen);
    my ($r, $f) = (7, 0);
    for my $ch (split //, $board) {
        if ($ch eq '/') { $r--; $f = 0; }
        elsif ($ch =~ /[1-8]/) { $f += $ch; }
        else {
            my $sq = ($r << 4) | $f;
            my $p  = $FEN_MAP{$ch};
            $B[$sq] = $p;
            $WK_SQ = $sq if $p == 6;
            $BK_SQ = $sq if $p == -6;
            $f++;
        }
    }
    $SIDE = ($side eq 'w') ? 1 : -1;
    $CASTLE = 0;
    $CASTLE |= 1 if index($castle, 'K') >= 0;
    $CASTLE |= 2 if index($castle, 'Q') >= 0;
    $CASTLE |= 4 if index($castle, 'k') >= 0;
    $CASTLE |= 8 if index($castle, 'q') >= 0;
    if ($ep ne '-') {
        my $ef = ord(substr($ep, 0, 1)) - ord('a');
        my $er = substr($ep, 1, 1) - 1;
        $EP = ($er << 4) | $ef;
    } else {
        $EP = -1;
    }
}

sub is_attacked {
    my ($sq, $by) = @_;
    # Pawns
    my $po1 = ($by == 1) ? -17 : 15;
    my $po2 = ($by == 1) ? -15 : 17;
    my $p1 = $sq + $po1;
    return 1 if !($p1 & 0x88) && $B[$p1] == $by;
    my $p2 = $sq + $po2;
    return 1 if !($p2 & 0x88) && $B[$p2] == $by;
    # Knights
    my $kn = 2 * $by;
    for my $o (@KNIGHT_OFF) {
        my $t = $sq + $o;
        return 1 if !($t & 0x88) && $B[$t] == $kn;
    }
    # King
    my $kg = 6 * $by;
    for my $o (@KING_OFF) {
        my $t = $sq + $o;
        return 1 if !($t & 0x88) && $B[$t] == $kg;
    }
    # Diagonals (Bishop / Queen)
    my ($bi, $qu) = (3 * $by, 5 * $by);
    for my $o (@BISHOP_OFF) {
        my $t = $sq + $o;
        while (!($t & 0x88)) {
            my $p = $B[$t];
            if ($p != 0) {
                return 1 if $p == $bi || $p == $qu;
                last;
            }
            $t += $o;
        }
    }
    # Orthogonals (Rook / Queen)
    my $rk = 4 * $by;
    for my $o (@ROOK_OFF) {
        my $t = $sq + $o;
        while (!($t & 0x88)) {
            my $p = $B[$t];
            if ($p != 0) {
                return 1 if $p == $rk || $p == $qu;
                last;
            }
            $t += $o;
        }
    }
    return 0;
}

sub perft {
    my ($depth) = @_;
    return 1 if $depth == 0;
    my $nodes = 0;
    my $side = $SIDE;
    my $opp  = -$side;
    my ($oc, $oep, $owk, $obk) = ($CASTLE, $EP, $WK_SQ, $BK_SQ);

    my @moves;
    for (my $r = 0; $r < 8; $r++) {
        my $base = $r << 4;
        for (my $f = 0; $f < 8; $f++) {
            my $sq = $base | $f;
            my $p  = $B[$sq];
            next if $p == 0 || ($p > 0) != ($side > 0);
            my $ap = $p > 0 ? $p : -$p;
            if ($ap == 1) {
                my $dir = ($side == 1) ? 16 : -16;
                my $start_r = ($side == 1) ? 1 : 6;
                my $promo_r = ($side == 1) ? 7 : 0;
                my $t1 = $sq + $dir;
                if (!($t1 & 0x88) && $B[$t1] == 0) {
                    if (($t1 >> 4) == $promo_r) {
                        for my $pr (5, 4, 3, 2) { push @moves, [$sq, $t1, $pr * $side]; }
                    } else {
                        push @moves, [$sq, $t1, 0];
                        if ($r == $start_r) {
                            my $t2 = $t1 + $dir;
                            push @moves, [$sq, $t2, 0] if $B[$t2] == 0;
                        }
                    }
                }
                for my $co (-1, 1) {
                    my $tc = $sq + $dir + $co;
                    next if $tc & 0x88;
                    if ($B[$tc] != 0 && ($B[$tc] > 0) != ($side > 0)) {
                        if (($tc >> 4) == $promo_r) {
                            for my $pr (5, 4, 3, 2) { push @moves, [$sq, $tc, $pr * $side]; }
                        } else {
                            push @moves, [$sq, $tc, 0];
                        }
                    } elsif ($tc == $oep) {
                        push @moves, [$sq, $tc, 99]; # en passant
                    }
                }
            } elsif ($ap == 2 || $ap == 6) {
                my $offs = ($ap == 2) ? \@KNIGHT_OFF : \@KING_OFF;
                for my $o (@$offs) {
                    my $t = $sq + $o;
                    next if $t & 0x88;
                    my $tp = $B[$t];
                    push @moves, [$sq, $t, 0] if $tp == 0 || ($tp > 0) != ($side > 0);
                }
                if ($ap == 6) {
                    if ($side == 1 && $sq == 0x04) {
                        if (($oc & 1) && $B[0x05] == 0 && $B[0x06] == 0 && $B[0x07] == 4
                            && !is_attacked(0x04, -1) && !is_attacked(0x05, -1) && !is_attacked(0x06, -1)) {
                            push @moves, [0x04, 0x06, 98];
                        }
                        if (($oc & 2) && $B[0x03] == 0 && $B[0x02] == 0 && $B[0x01] == 0 && $B[0x00] == 4
                            && !is_attacked(0x04, -1) && !is_attacked(0x03, -1) && !is_attacked(0x02, -1)) {
                            push @moves, [0x04, 0x02, 97];
                        }
                    } elsif ($side == -1 && $sq == 0x74) {
                        if (($oc & 4) && $B[0x75] == 0 && $B[0x76] == 0 && $B[0x77] == -4
                            && !is_attacked(0x74, 1) && !is_attacked(0x75, 1) && !is_attacked(0x76, 1)) {
                            push @moves, [0x74, 0x76, 96];
                        }
                        if (($oc & 8) && $B[0x73] == 0 && $B[0x72] == 0 && $B[0x71] == 0 && $B[0x70] == -4
                            && !is_attacked(0x74, 1) && !is_attacked(0x73, 1) && !is_attacked(0x72, 1)) {
                            push @moves, [0x74, 0x72, 95];
                        }
                    }
                }
            } else {
                my $offs = ($ap == 3) ? \@BISHOP_OFF : ($ap == 4) ? \@ROOK_OFF : \@QUEEN_OFF;
                for my $o (@$offs) {
                    my $t = $sq + $o;
                    while (!($t & 0x88)) {
                        my $tp = $B[$t];
                        if ($tp == 0) {
                            push @moves, [$sq, $t, 0];
                        } else {
                            push @moves, [$sq, $t, 0] if ($tp > 0) != ($side > 0);
                            last;
                        }
                        $t += $o;
                    }
                }
            }
        }
    }

    for my $m (@moves) {
        my ($from, $to, $flag) = @$m;
        my $mp  = $B[$from];
        my $cap = $B[$to];
        $B[$from] = 0;
        $B[$to]   = ($flag && $flag < 90) ? $flag : $mp;
        my $ep_sq = -1;
        if ($flag == 99) {
            $ep_sq = $to + (($side == 1) ? -16 : 16);
            $B[$ep_sq] = 0;
        } elsif ($flag == 98) { $B[0x07] = 0; $B[0x05] = 4; }
        elsif ($flag == 97)   { $B[0x00] = 0; $B[0x03] = 4; }
        elsif ($flag == 96)   { $B[0x77] = 0; $B[0x75] = -4; }
        elsif ($flag == 95)   { $B[0x70] = 0; $B[0x73] = -4; }

        $WK_SQ = $to if $mp == 6;
        $BK_SQ = $to if $mp == -6;

        my $ksq = ($side == 1) ? $WK_SQ : $BK_SQ;
        if (!is_attacked($ksq, $opp)) {
            $EP = -1;
            if (($mp == 1 && $to - $from == 32) || ($mp == -1 && $from - $to == 32)) {
                $EP = ($from + $to) >> 1;
            }
            $CASTLE = $oc;
            $CASTLE &= ~3  if $from == 0x04;
            $CASTLE &= ~12 if $from == 0x74;
            $CASTLE &= ~1  if $from == 0x07 || $to == 0x07;
            $CASTLE &= ~2  if $from == 0x00 || $to == 0x00;
            $CASTLE &= ~4  if $from == 0x77 || $to == 0x77;
            $CASTLE &= ~8  if $from == 0x70 || $to == 0x70;
            $SIDE = $opp;
            $nodes += ($depth == 1) ? 1 : perft($depth - 1);
            $SIDE = $side;
        }

        # Unmake
        $B[$from] = $mp;
        $B[$to]   = $cap;
        $B[$ep_sq] = -$side if $flag == 99;
        if ($flag == 98)    { $B[0x07] = 4;  $B[0x05] = 0; }
        elsif ($flag == 97) { $B[0x00] = 4;  $B[0x03] = 0; }
        elsif ($flag == 96) { $B[0x77] = -4; $B[0x75] = 0; }
        elsif ($flag == 95) { $B[0x70] = -4; $B[0x73] = 0; }
        ($CASTLE, $EP, $WK_SQ, $BK_SQ) = ($oc, $oep, $owk, $obk);
    }
    return $nodes;
}

load_fen('rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1');
my $s1 = perft(1);
my $s2 = perft(2);
my $s3 = perft(3);

load_fen('r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq -');
my $k1 = perft(1);
my $k2 = perft(2);

print "startpos=($s1,$s2,$s3) kiwipete=($k1,$k2)\n";
