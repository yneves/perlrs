#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: Iterative Cooley-Tukey Radix-2 FFT on 8,192 complex points
use strict;
use warnings;

our @RESULTS;
sub ok ($;$) {
    my ($cond, $msg) = @_;
    push @RESULTS, [$cond ? 1 : 0, $msg // ''];
}
sub is ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = (!defined($got) && !defined($exp))
          || (defined($got) && defined($exp) && $got eq $exp);
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub is_num ($$;$) {
    my ($got, $exp, $msg) = @_;
    my $ok = defined($got) && defined($exp) && $got == $exp;
    push @RESULTS, [$ok ? 1 : 0, $msg // ''];
}
sub finish {
    my $n = scalar(@RESULTS);
    print "1..$n\n";
    my $fail = 0;
    for my $i (0 .. $#RESULTS) {
        my $num = $i + 1;
        my ($pass, $msg) = @{$RESULTS[$i]};
        if ($pass) { print "ok $num - $msg\n"; }
        else       { print "not ok $num - $msg\n"; $fail++; }
    }
    exit($fail ? 1 : 0);
}

my $N = 8192;
my $PI = 3.14159265358979323846;

my (@re, @im, @orig);
for (my $i = 0; $i < $N; $i++) {
    my $v = sin(2.0 * $PI * 5.0 * $i / $N) + 0.5 * cos(2.0 * $PI * 17.0 * $i / $N);
    $re[$i] = $v;
    $orig[$i] = $v;
    $im[$i] = 0.0;
}

sub fft {
    my ($r, $im_arr, $n, $inv) = @_;
    # Bit-reversal permutation
    my $j = 0;
    for (my $i = 1; $i < $n; $i++) {
        my $bit = $n >> 1;
        while ($j & $bit) {
            $j ^= $bit;
            $bit >>= 1;
        }
        $j ^= $bit;
        if ($i < $j) {
            ($r->[$i], $r->[$j]) = ($r->[$j], $r->[$i]);
            ($im_arr->[$i], $im_arr->[$j]) = ($im_arr->[$j], $im_arr->[$i]);
        }
    }
    my $dir = $inv ? 1.0 : -1.0;
    for (my $len = 2; $len <= $n; $len <<= 1) {
        my $ang = $dir * 2.0 * $PI / $len;
        my $wlen_r = cos($ang);
        my $wlen_i = sin($ang);
        my $half = $len >> 1;
        for (my $i = 0; $i < $n; $i += $len) {
            my ($wr, $wi) = (1.0, 0.0);
            for (my $k = 0; $k < $half; $k++) {
                my $u_r = $r->[$i + $k];
                my $u_i = $im_arr->[$i + $k];
                my $v_r = $r->[$i + $k + $half] * $wr - $im_arr->[$i + $k + $half] * $wi;
                my $v_i = $r->[$i + $k + $half] * $wi + $im_arr->[$i + $k + $half] * $wr;
                $r->[$i + $k] = $u_r + $v_r;
                $im_arr->[$i + $k] = $u_i + $v_i;
                $r->[$i + $k + $half] = $u_r - $v_r;
                $im_arr->[$i + $k + $half] = $u_i - $v_i;
                my $nwr = $wr * $wlen_r - $wi * $wlen_i;
                $wi = $wr * $wlen_i + $wi * $wlen_r;
                $wr = $nwr;
            }
        }
    }
    if ($inv) {
        for (my $i = 0; $i < $n; $i++) {
            $r->[$i] /= $n;
            $im_arr->[$i] /= $n;
        }
    }
}

fft(\@re, \@im, $N, 0);
my $mag5  = sqrt($re[5]*$re[5] + $im[5]*$im[5]);
my $mag17 = sqrt($re[17]*$re[17] + $im[17]*$im[17]);
ok(abs($mag5 - $N / 2.0) < 1e-6, "FFT bin 5 peak magnitude exact (N/2)");
ok(abs($mag17 - $N / 4.0) < 1e-6, "FFT bin 17 peak magnitude exact (N/4)");

fft(\@re, \@im, $N, 1);
my $max_err = 0.0;
for (my $i = 0; $i < $N; $i++) {
    my $e = abs($re[$i] - $orig[$i]);
    $max_err = $e if $e > $max_err;
}
ok($max_err < 1e-9, "8,192-point forward+inverse FFT round-trip error < 1e-9");

finish();
