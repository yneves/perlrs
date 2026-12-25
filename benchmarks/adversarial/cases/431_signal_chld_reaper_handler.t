#!/usr/bin/env perl
# META: module=platform class=parity title=SIGCHLD handler reaping exited children cleanly without zombies
use strict;
use warnings;

use POSIX qw(:sys_wait_h);
use Time::HiRes qw(usleep);
$| = 1;

my $reaped_count = 0;
local $SIG{CHLD} = sub {
    while ((my $c = waitpid(-1, WNOHANG)) > 0) {
        $reaped_count++;
    }
};

my @pids;
for my $i (1..3) {
    my $p = fork();
    die $! unless defined $p;
    if ($p == 0) {
        usleep($i * 10_000);
        exit(0);
    }
    push @pids, $p;
}

for (1..60) {
    last if $reaped_count >= 3;
    usleep(10_000);
}
# Drain any straggler if signal coalesced
while (waitpid(-1, WNOHANG) > 0) { $reaped_count++ }

print "1..3\n";
print(@pids == 3 ? "ok 1 - spawned 3 children\n" : "not ok 1\n");
print($reaped_count == 3 ? "ok 2 - all 3 children reaped\n" : "not ok 2 - reaped=$reaped_count\n");
print(waitpid(-1, WNOHANG) == -1 ? "ok 3 - no zombie processes left\n" : "not ok 3\n");
