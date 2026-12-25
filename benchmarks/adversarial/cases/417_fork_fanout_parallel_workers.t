#!/usr/bin/env perl
# META: module=platform class=parity title=6-child parallel worker fan-out with per-worker pipes and exit codes
use strict;
use warnings;

$| = 1;
my (@readers, @pids);
for my $w (0..5) {
    pipe(my $r, my $wr) or die $!;
    my $pid = fork();
    die "fork $w: $!" unless defined $pid;
    if ($pid == 0) {
        close $r;
        close $_ for @readers;
        my $sum = 0;
        $sum += ($w * 10 + $_) for 1..20;
        print $wr "w$w:$sum\n";
        close $wr;
        exit(10 + $w);
    }
    close $wr;
    push @readers, $r;
    push @pids, $pid;
}

print "1..4\n";
my (@outs, @rcs);
for my $w (0..5) {
    my $line = readline($readers[$w]);
    $line = "" unless defined $line;
    chomp $line;
    close $readers[$w];
    my $rp = waitpid($pids[$w], 0);
    die "reap mismatch" if $rp != $pids[$w];
    push @outs, $line;
    push @rcs, ($? >> 8);
}
print(@outs == 6 ? "ok 1 - all 6 workers responded\n" : "not ok 1\n");
print($outs[0] eq "w0:210" && $outs[5] eq "w5:1210" ? "ok 2 - worker sums exact\n" : "not ok 2 - @outs\n");
print(join(",", @rcs) eq "10,11,12,13,14,15" ? "ok 3 - all 6 distinct exit codes preserved\n" : "not ok 3 - @rcs\n");
print(waitpid(-1, 0) == -1 ? "ok 4 - no unreaped zombies remain\n" : "not ok 4\n");
