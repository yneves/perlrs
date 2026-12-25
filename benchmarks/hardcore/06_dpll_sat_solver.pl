#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 06: DPLL Boolean SAT Solver (Unit Propagation + Backtracking)
# Solves graph 3-coloring (Petersen graph = SAT), Latin Square 4x4 (SAT),
# and Pigeonhole Principle PHP(6,5) (UNSAT proof) with node & propagation stats.

my $DECISIONS = 0;
my $UNIT_PROPS = 0;

sub dpll {
    my ($clauses, $assign, $nvars) = @_;

    # Unit propagation loop
    my %asg = %$assign;
    my @cls = @$clauses;
    while (1) {
        my $changed = 0;
        my @next_cls;
        for my $cl (@cls) {
            my $sat = 0;
            my @unassigned;
            for my $lit (@$cl) {
                my $v = $lit > 0 ? $lit : -$lit;
                if (exists $asg{$v}) {
                    if (($lit > 0 && $asg{$v}) || ($lit < 0 && !$asg{$v})) {
                        $sat = 1;
                        last;
                    }
                } else {
                    push @unassigned, $lit;
                }
            }
            next if $sat;
            return undef if !@unassigned; # Conflict!
            if (@unassigned == 1) {
                my $u = $unassigned[0];
                my $v = $u > 0 ? $u : -$u;
                my $val = $u > 0 ? 1 : 0;
                return undef if exists($asg{$v}) && $asg{$v} != $val;
                $asg{$v} = $val;
                $UNIT_PROPS++;
                $changed = 1;
            } else {
                push @next_cls, \@unassigned;
            }
        }
        @cls = @next_cls;
        last unless $changed;
    }

    return \%asg if !@cls;

    # Pick variable in shortest clause (MOM heuristic)
    my $best_cl = $cls[0];
    for my $c (@cls) {
        $best_cl = $c if @$c < @$best_cl;
        last if @$best_cl == 2;
    }
    my $lit = $best_cl->[0];
    my $var = $lit > 0 ? $lit : -$lit;
    $DECISIONS++;

    my %a1 = %asg; $a1{$var} = 1;
    my $r1 = dpll(\@cls, \%a1, $nvars);
    return $r1 if defined $r1;

    my %a0 = %asg; $a0{$var} = 0;
    return dpll(\@cls, \%a0, $nvars);
}

sub verify_model {
    my ($clauses, $model) = @_;
    return 0 unless defined $model;
    for my $cl (@$clauses) {
        my $ok = 0;
        for my $lit (@$cl) {
            my $v = $lit > 0 ? $lit : -$lit;
            my $val = $model->{$v} // 0;
            if (($lit > 0 && $val) || ($lit < 0 && !$val)) { $ok = 1; last; }
        }
        return 0 unless $ok;
    }
    return 1;
}

# 1. Petersen Graph 3-Coloring (10 vertices x 3 colors = 30 vars, 15 edges) -> SAT
my @p_edges = (
    [0,1],[1,2],[2,3],[3,4],[4,0],
    [5,7],[7,9],[9,6],[6,8],[8,5],
    [0,5],[1,6],[2,7],[3,8],[4,9],
);
my @pet_cls;
for my $v (0..9) {
    my ($a,$b,$c) = ($v*3+1, $v*3+2, $v*3+3);
    push @pet_cls, [$a,$b,$c], [-$a,-$b], [-$a,-$c], [-$b,-$c];
}
for my $e (@p_edges) {
    my ($u,$w) = @$e;
    for my $c (1..3) { push @pet_cls, [-($u*3+$c), -($w*3+$c)]; }
}
my $pet_m = dpll(\@pet_cls, {}, 30);
my $pet_ok = verify_model(\@pet_cls, $pet_m);

# 2. 4x4 Latin Square (64 vars) -> SAT
my @lat_cls;
my $lv = sub { my ($r,$c,$d) = @_; return $r*16 + $c*4 + $d + 1; };
for my $r (0..3) {
    for my $c (0..3) {
        push @lat_cls, [map { $lv->($r,$c,$_) } 0..3];
        for my $d1 (0..2) { for my $d2 ($d1+1..3) {
            push @lat_cls, [-$lv->($r,$c,$d1), -$lv->($r,$c,$d2)];
        }}
    }
}
for my $d (0..3) {
    for my $r (0..3) {
        push @lat_cls, [map { $lv->($r,$_,$d) } 0..3];
        for my $c1 (0..2) { for my $c2 ($c1+1..3) {
            push @lat_cls, [-$lv->($r,$c1,$d), -$lv->($r,$c2,$d)];
        }}
    }
    for my $c (0..3) {
        push @lat_cls, [map { $lv->($_,$c,$d) } 0..3];
        for my $r1 (0..2) { for my $r2 ($r1+1..3) {
            push @lat_cls, [-$lv->($r1,$c,$d), -$lv->($r2,$c,$d)];
        }}
    }
}
my $lat_m = dpll(\@lat_cls, {}, 64);
my $lat_ok = verify_model(\@lat_cls, $lat_m);

# 3. Pigeonhole Principle PHP(6,5): 6 pigeons into 5 holes (30 vars) -> UNSAT
my @php_cls;
my ($P, $H) = (6, 5);
for my $i (0..$P-1) {
    push @php_cls, [map { $i*$H + $_ + 1 } 0..$H-1];
}
for my $j (0..$H-1) {
    for my $i1 (0..$P-2) {
        for my $i2 ($i1+1..$P-1) {
            push @php_cls, [-($i1*$H+$j+1), -($i2*$H+$j+1)];
        }
    }
}
my $php_m = dpll(\@php_cls, {}, $P*$H);
my $php_unsat = defined($php_m) ? 0 : 1;

print "petersen_sat=$pet_ok latin4_sat=$lat_ok php65_unsat=$php_unsat decisions=$DECISIONS props=$UNIT_PROPS\n";
