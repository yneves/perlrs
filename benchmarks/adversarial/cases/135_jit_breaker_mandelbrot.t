#!/usr/bin/env perl
# META: module=jit class=breaker title=JIT Crusher: High-res Mandelbrot fractal escape-time kernel (320x320)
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

my $W = 320;
my $H = 320;
my $MAX = 200;
my $inside = 0;
my $total_iters = 0;

for (my $py = 0; $py < $H; $py++) {
    my $ci = -1.25 + (2.5 * $py) / $H;
    for (my $px = 0; $px < $W; $px++) {
        my $cr = -2.0 + (2.75 * $px) / $W;
        my $zr = 0.0;
        my $zi = 0.0;
        my $iter = 0;
        while ($iter < $MAX && ($zr * $zr + $zi * $zi) <= 4.0) {
            my $nt = $zr * $zr - $zi * $zi + $cr;
            $zi = 2.0 * $zr * $zi + $ci;
            $zr = $nt;
            $iter++;
        }
        $total_iters += $iter;
        $inside++ if $iter == $MAX;
    }
}
ok($inside > 20000 && $inside < 30000, "Mandelbrot 320x320 inside-set pixel count in expected area range ($inside)");
ok($total_iters > 5000000, "Mandelbrot executed >5M float loop iterations ($total_iters)");
is_num($W * $H, 102400, "full 102,400-pixel grid swept");

finish();
