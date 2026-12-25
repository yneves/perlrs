#!/usr/bin/env perl
# META: module=platform class=parity title=forking open '|-' pipe write streaming and zombie-free reaping
use strict;
use warnings;

use File::Temp qw(tempdir);
$| = 1;
my $dir = tempdir(CLEANUP => 1);
my $outf = "$dir/sink.txt";

print "1..4\n";
my $pid = open(my $fh, "|-");
die "open |-: $!" unless defined $pid;
if ($pid == 0) {
    open my $w, ">", $outf or exit(2);
    my $n = 0;
    while (my $ln = <STDIN>) {
        chomp $ln;
        $n++;
        print $w "$n:" . reverse($ln) . "\n";
    }
    close $w;
    exit(0);
}
print $fh "alpha\nbeta\ngamma\n";
my $ok = close($fh);
print($pid > 0 ? "ok 1 - open '|-' returned child pid\n" : "not ok 1\n");
print($ok && $? == 0 ? "ok 2 - close reaped child with status 0\n" : "not ok 2\n");

open my $r, "<", $outf or die $!;
my @res = map { chomp; $_ } <$r>;
close $r;
print(@res == 3 ? "ok 3 - child processed all 3 lines\n" : "not ok 3\n");
print(join("|", @res) eq "1:ahpla|2:ateb|3:ammag" ? "ok 4 - transformed lines match\n" : "not ok 4 - @res\n");
