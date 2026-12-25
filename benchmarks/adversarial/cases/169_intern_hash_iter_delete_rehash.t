#!/usr/bin/env perl
# META: module=intern class=parity title=Interleaved keys/values/each/delete across multi-stage hash resize cycles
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

my %h;
for my $i (0 .. 4095) {
    $h{"k_$i"} = $i;
}
is_num(scalar(keys %h), 4096, "hash grew to 4,096 entries");

# Delete 75% of keys
for my $i (0 .. 4095) {
    delete $h{"k_$i"} if ($i % 4) != 0;
}
is_num(scalar(keys %h), 1024, "exact 1,024 keys remain after 75% deletion");

# Iterate with each() and verify exact sum
my $esum = 0;
my $ecnt = 0;
while (my ($k, $v) = each %h) {
    $esum += $v;
    $ecnt++;
}
# Sum of 0, 4, 8, ..., 4092 = 4 * (1023 * 1024 / 2) = 2 * 1023 * 1024 = 2095104
is_num($ecnt, 1024, "each() visited all 1,024 remaining keys");
is_num($esum, 2095104, "each() value sum exact (2095104)");

# Re-grow to 4,096 with new keys
for my $i (0 .. 3071) {
    $h{"new_$i"} = $i * 2;
}
is_num(scalar(keys %h), 4096, "hash re-grew cleanly to 4,096 after deletion");

finish();
