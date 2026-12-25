#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 09: Procedural Dungeon Generator + Binary-Heap A* Pathfinder + Shadowcast LOS
# Generates 25 deterministic 64x32 dungeons with rooms & corridors, solves shortest paths
# with a pure-Perl binary min-heap A*, and computes visibility tiles via Bresenham rays.

my ($W, $H) = (64, 32);
my $SEED = 0x1337C0DE;
sub rng {
    $SEED = ($SEED * 1103515245 + 12345) & 0x7FFFFFFF;
    return $SEED;
}

sub heap_push {
    my ($h, $item) = @_;
    push @$h, $item;
    my $i = $#$h;
    while ($i > 0) {
        my $p = ($i - 1) >> 1;
        last if $h->[$p][0] <= $h->[$i][0];
        ($h->[$p], $h->[$i]) = ($h->[$i], $h->[$p]);
        $i = $p;
    }
}

sub heap_pop {
    my ($h) = @_;
    my $top = $h->[0];
    my $last = pop @$h;
    if (@$h) {
        $h->[0] = $last;
        my $n = scalar(@$h);
        my $i = 0;
        while (1) {
            my $l = ($i << 1) + 1;
            my $r = $l + 1;
            my $sm = $i;
            $sm = $l if $l < $n && $h->[$l][0] < $h->[$sm][0];
            $sm = $r if $r < $n && $h->[$r][0] < $h->[$sm][0];
            last if $sm == $i;
            ($h->[$i], $h->[$sm]) = ($h->[$sm], $h->[$i]);
            $i = $sm;
        }
    }
    return $top;
}

sub generate_dungeon {
    my @grid = (1) x ($W * $H); # 1 = wall, 0 = floor
    my @rooms;
    for (1..18) {
        my $rw = 4 + (rng() % 8);
        my $rh = 3 + (rng() % 5);
        my $rx = 1 + (rng() % ($W - $rw - 2));
        my $ry = 1 + (rng() % ($H - $rh - 2));
        for my $y ($ry .. $ry + $rh - 1) {
            for my $x ($rx .. $rx + $rw - 1) {
                $grid[$y * $W + $x] = 0;
            }
        }
        my $cx = $rx + ($rw >> 1);
        my $cy = $ry + ($rh >> 1);
        if (@rooms) {
            my ($px, $py) = @{$rooms[-1]};
            my ($x1, $x2) = $px < $cx ? ($px, $cx) : ($cx, $px);
            for my $x ($x1 .. $x2) { $grid[$py * $W + $x] = 0; }
            my ($y1, $y2) = $py < $cy ? ($py, $cy) : ($cy, $py);
            for my $y ($y1 .. $y2) { $grid[$y * $W + $cx] = 0; }
        }
        push @rooms, [$cx, $cy];
    }
    return (\@grid, $rooms[0], $rooms[-1]);
}

sub astar {
    my ($grid, $sx, $sy, $gx, $gy) = @_;
    my $start = $sy * $W + $sx;
    my $goal  = $gy * $W + $gx;
    my @gscore = (1_000_000) x ($W * $H);
    my @closed = (0) x ($W * $H);
    my @parent = (-1) x ($W * $H);
    $gscore[$start] = 0;
    my @open;
    heap_push(\@open, [abs($gx - $sx) + abs($gy - $sy), 0, $start]);
    my $expanded = 0;

    while (@open) {
        my $cur = heap_pop(\@open);
        my $u = $cur->[2];
        next if $closed[$u];
        $closed[$u] = 1;
        $expanded++;
        if ($u == $goal) {
            my @path;
            my $p = $goal;
            while ($p != -1) { push @path, $p; $p = $parent[$p]; }
            return (scalar(@path) - 1, $expanded, \@path);
        }
        my $ux = $u % $W;
        my $uy = int($u / $W);
        my $ng = $gscore[$u] + 1;
        for my $d ([-1,0],[1,0],[0,-1],[0,1]) {
            my ($nx, $ny) = ($ux + $d->[0], $uy + $d->[1]);
            next if $nx < 0 || $nx >= $W || $ny < 0 || $ny >= $H;
            my $v = $ny * $W + $nx;
            next if $grid->[$v] || $closed[$v];
            if ($ng < $gscore[$v]) {
                $gscore[$v] = $ng;
                $parent[$v] = $u;
                my $f = $ng + abs($gx - $nx) + abs($gy - $ny);
                heap_push(\@open, [$f, $ng, $v]);
            }
        }
    }
    return (-1, $expanded, []);
}

sub count_visible {
    my ($grid, $ox, $oy, $rad) = @_;
    my $vis = 0;
    for (my $y = $oy - $rad; $y <= $oy + $rad; $y++) {
        next if $y < 0 || $y >= $H;
        for (my $x = $ox - $rad; $x <= $ox + $rad; $x++) {
            next if $x < 0 || $x >= $W;
            next if $grid->[$y * $W + $x];
            my ($dx, $dy) = (abs($x - $ox), abs($y - $oy));
            next if $dx * $dx + $dy * $dy > $rad * $rad;
            my $sx = $ox < $x ? 1 : -1;
            my $sy = $oy < $y ? 1 : -1;
            my $err = $dx - $dy;
            my ($cx, $cy) = ($ox, $oy);
            my $blocked = 0;
            while ($cx != $x || $cy != $y) {
                my $e2 = $err * 2;
                if ($e2 > -$dy) { $err -= $dy; $cx += $sx; }
                if ($e2 <  $dx) { $err += $dx; $cy += $sy; }
                if (($cx != $x || $cy != $y) && $grid->[$cy * $W + $cx]) {
                    $blocked = 1;
                    last;
                }
            }
            $vis++ unless $blocked;
        }
    }
    return $vis;
}

my ($total_len, $total_exp, $total_vis) = (0, 0, 0);
my $last_preview = '';
for my $run (1..25) {
    my ($grid, $st, $gl) = generate_dungeon();
    my ($len, $exp, $path) = astar($grid, $st->[0], $st->[1], $gl->[0], $gl->[1]);
    my $vis = count_visible($grid, $st->[0], $st->[1], 10);
    $total_len += $len;
    $total_exp += $exp;
    $total_vis += $vis;
    if ($run == 25) {
        my %on_path = map { $_ => 1 } @$path;
        for my $y (0..7) {
            my $row = '';
            for my $x (0..31) {
                my $idx = $y * $W + $x;
                $row .= $on_path{$idx} ? '*' : ($grid->[$idx] ? '#' : '.');
            }
            $last_preview .= "$row\n";
        }
    }
}
print "dungeons=25 path_sum=$total_len expanded=$total_exp visible=$total_vis\n";
print $last_preview;
