#!/usr/bin/env perl
# META: module=jit class=parity title=Hot hash-increment frequency counting loop over 80,000 items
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

my %freq;
for (my $i = 0; $i < 80000; $i++) {
    my $k = "bucket_" . ($i % 64);
    $freq{$k}++;
}
is_num(scalar(keys %freq), 64, "exact 64 distinct buckets created");
is_num($freq{bucket_0}, 1250, "bucket_0 hit exact 1,250 times");
is_num($freq{bucket_63}, 1250, "bucket_63 hit exact 1,250 times");

my $total = 0;
$total += $_ for values %freq;
is_num($total, 80000, "sum of all bucket counts == 80,000");

finish();
