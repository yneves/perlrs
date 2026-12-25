#!/usr/bin/env perl
# META: module=intern class=breaker title=Hash-DoS Stress: 100,000 adversarial long-prefix keys insert/query/delete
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

my $N = 100000;
my $prefix = "adversarial_hash_flood_prefix_0123456789_";
my %h;

for (my $i = 0; $i < $N; $i++) {
    $h{"$prefix$i"} = $i;
}
is_num(scalar(keys %h), $N, "100,000 long-prefix adversarial keys inserted");

my $qsum = 0;
for (my $i = 0; $i < $N; $i += 2) {
    $qsum += $h{"$prefix$i"};
}
# sum of even numbers 0, 2, ..., 99998 = 2 * (49999 * 50000 / 2) = 2,499,950,000
is_num($qsum, 2499950000, "50,000 lookups on 100k adversarial hash exact");

for (my $i = 1; $i < $N; $i += 2) {
    delete $h{"$prefix$i"};
}
is_num(scalar(keys %h), 50000, "50,000 deletions left exact 50,000 even keys");
is_num($h{"${prefix}99998"}, 99998, "surviving last even key intact");

finish();
