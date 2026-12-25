#!/usr/bin/env perl
# META: module=platform class=parity title=forking open '-|' pipe read streaming and child exit status reaping
use strict;
use warnings;

$| = 1;
print "1..5\n";
my $pid = open(my $fh, "-|");
die "open -|: $!" unless defined $pid;
if ($pid == 0) {
    for my $i (1..5) {
        print "row_$i:" . ($i * $i) . "\n";
    }
    exit(0);
}
my @lines;
while (my $l = <$fh>) { chomp $l; push @lines, $l; }
my $ok_close = close($fh);
print($pid > 0 ? "ok 1 - open '-|' returned child pid\n" : "not ok 1\n");
print($ok_close && $? == 0 ? "ok 2 - close reaped child cleanly with status 0\n" : "not ok 2\n");
print(@lines == 5 && $lines[0] eq "row_1:1" && $lines[4] eq "row_5:25" ? "ok 3 - all 5 streamed rows exact\n" : "not ok 3\n");

my $pid2 = open(my $fh2, "-|");
die $! unless defined $pid2;
if ($pid2 == 0) {
    print "failing_child\n";
    exit(5);
}
my $got = <$fh2>;
my $c2 = close($fh2);
print((!$c2 && ($? >> 8) == 5) ? "ok 4 - non-zero child exit causes close to return false with \$?>>8 == 5\n" : "not ok 4\n");
print($got eq "failing_child\n" ? "ok 5 - output received before non-zero exit\n" : "not ok 5\n");
