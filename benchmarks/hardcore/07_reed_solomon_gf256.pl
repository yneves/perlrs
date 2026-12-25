#!/usr/bin/env perl
use strict;
use warnings;

# Hardcore 07: GF(256) Reed-Solomon Error-Correcting Codec (QR-code polynomial 0x11d)
# Encodes blocks with nsym=10 ECC bytes (corrects up to 5 arbitrary byte corruptions),
# injects burst errors, runs syndromes + Berlekamp-Massey + Chien search + Forney recovery!

my (@EXP, @LOG);
{
    my $x = 1;
    for my $i (0..254) {
        $EXP[$i] = $x;
        $LOG[$x] = $i;
        $x <<= 1;
        $x ^= 0x11d if $x & 0x100;
    }
    for my $i (255..511) { $EXP[$i] = $EXP[$i - 255]; }
    $LOG[0] = 0;
}

sub gf_mul { return ($_[0] == 0 || $_[1] == 0) ? 0 : $EXP[$LOG[$_[0]] + $LOG[$_[1]]]; }
sub gf_div { return $_[0] == 0 ? 0 : $EXP[($LOG[$_[0]] - $LOG[$_[1]] + 255) % 255]; }

sub poly_mul {
    my ($p, $q) = @_;
    my @r = (0) x (@$p + @$q - 1);
    for my $i (0..$#$p) {
        my $pi = $p->[$i];
        next if $pi == 0;
        for my $j (0..$#$q) {
            $r[$i + $j] ^= gf_mul($pi, $q->[$j]);
        }
    }
    return \@r;
}

sub poly_eval {
    my ($p, $x) = @_;
    my $y = $p->[0];
    for my $i (1..$#$p) {
        $y = gf_mul($y, $x) ^ $p->[$i];
    }
    return $y;
}

sub rs_generator {
    my ($nsym) = @_;
    my $g = [1];
    for my $i (0..$nsym-1) {
        $g = poly_mul($g, [1, $EXP[$i]]);
    }
    return $g;
}

sub rs_encode {
    my ($msg, $nsym, $gen) = @_;
    my @out = (@$msg, (0) x $nsym);
    my $mlen = scalar(@$msg);
    for my $i (0..$mlen-1) {
        my $coef = $out[$i];
        next if $coef == 0;
        for my $j (1..$#$gen) {
            $out[$i + $j] ^= gf_mul($gen->[$j], $coef);
        }
    }
    @out[0..$mlen-1] = @$msg;
    return \@out;
}

sub rs_correct {
    my ($cw, $nsym) = @_;
    my @c = @$cw;
    my $n = scalar(@c);

    # 1. Syndromes
    my @S;
    my $has_err = 0;
    for my $i (0..$nsym-1) {
        my $s = poly_eval(\@c, $EXP[$i]);
        push @S, $s;
        $has_err = 1 if $s != 0;
    }
    return \@c unless $has_err;

    # 2. Berlekamp-Massey for error locator polynomial
    my @err_loc = (1);
    my @old_loc = (1);
    for my $i (0..$nsym-1) {
        my $delta = $S[$i];
        for my $j (1..$#err_loc) {
            $delta ^= gf_mul($err_loc[$#err_loc - $j], $S[$i - $j]);
        }
        push @old_loc, 0;
        if ($delta != 0) {
            if (@old_loc > @err_loc) {
                my @new_loc = map { gf_mul($_, $delta) } @old_loc;
                my $inv_d = gf_div(1, $delta);
                @old_loc = map { gf_mul($_, $inv_d) } @err_loc;
                @err_loc = @new_loc;
            }
            my $diff = @err_loc - @old_loc;
            for my $j (0..$#old_loc) {
                $err_loc[$j + $diff] ^= gf_mul($delta, $old_loc[$j]);
            }
        }
    }
    shift @err_loc while @err_loc > 1 && $err_loc[0] == 0;
    my $errs = $#err_loc;
    die "Too many errors ($errs)\n" if $errs * 2 > $nsym;

    # 3. Chien search (find roots of reversed error locator)
    my @rev_loc = reverse @err_loc;
    my @pos;
    for my $i (0..$n-1) {
        if (poly_eval(\@rev_loc, $EXP[$i]) == 0) {
            push @pos, $n - 1 - $i;
        }
    }
    die "Locator root mismatch\n" unless @pos == $errs;

    # 4. Forney algorithm (error evaluator & formal derivative)
    my @S_rev = reverse @S;
    my $omega_full = poly_mul(\@S_rev, \@err_loc);
    my @omega = @$omega_full[(@$omega_full - $nsym) .. $#$omega_full];

    my @X = map { $EXP[$n - 1 - $_] } @pos;
    for my $k (0..$#pos) {
        my $xi = $X[$k];
        my $xi_inv = gf_div(1, $xi);
        my $denom = 1;
        for my $j (0..$#X) {
            next if $j == $k;
            $denom = gf_mul($denom, 1 ^ gf_mul($xi_inv, $X[$j]));
        }
        my $num = poly_eval(\@omega, $xi_inv);
        my $mag = gf_div($num, $denom);
        $c[$pos[$k]] ^= $mag;
    }
    return \@c;
}

my $NSYM = 10; # corrects up to 5 corrupted bytes per block
my $GEN  = rs_generator($NSYM);
my $recovered = 0;
my $total_corrupted = 0;
my $fnv = 2166136261;

for my $blk (0..199) {
    my $txt = sprintf("PERLRS-RS255-BLK-%04d:JustAnotherPerlHacker!", $blk);
    my @msg = unpack('C*', $txt);
    my $cw  = rs_encode(\@msg, $NSYM, $GEN);
    my @bad = @$cw;
    # Corrupt 5 distinct positions deterministically
    for my $e (0..4) {
        my $p = ($blk * 7 + $e * 9) % scalar(@bad);
        $bad[$p] ^= (0x37 + $e * 19);
        $total_corrupted++;
    }
    my $fixed = rs_correct(\@bad, $NSYM);
    my $got = pack('C*', @$fixed[0..$#msg]);
    $recovered++ if $got eq $txt;
    for my $b (@$cw) { $fnv = (($fnv ^ $b) * 16777619) & 0xFFFFFFFF; }
}

printf "blocks=200 recovered=%d corrupted_bytes=%d cw_fnv=%08x\n", $recovered, $total_corrupted, $fnv;
