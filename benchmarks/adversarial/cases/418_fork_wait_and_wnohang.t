#!/usr/bin/env perl
# META: module=platform class=parity title=POSIX::WNOHANG non-blocking waitpid polling and bare wait() reaping
use strict;
use warnings;

use POSIX qw(:sys_wait_h);
use Time::HiRes qw(usleep);

$| = 1;
print "1..5\n";
my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    usleep(40_000);
    exit(23);
}

my $saw_zero = 0;
my $reaped = 0;
for (1..100) {
    my $r = waitpid($pid, WNOHANG);
    if ($r == 0) {
        $saw_zero++;
        usleep(10_000);
    } elsif ($r == $pid) {
        $reaped = $r;
        last;
    }
}
print($saw_zero >= 1 ? "ok 1 - WNOHANG returned 0 while child was still running\n" : "not ok 1\n");
print($reaped == $pid ? "ok 2 - WNOHANG reaped child once exited\n" : "not ok 2\n");
print(WIFEXITED($?) && WEXITSTATUS($?) == 23 ? "ok 3 - exit status 23 decoded via POSIX macros\n" : "not ok 3\n");

my $p2 = fork();
die $! unless defined $p2;
exit(9) if $p2 == 0;
my $w = wait();
print(($w == $p2 && ($? >> 8) == 9) ? "ok 4 - bare wait() reaped second child with rc 9\n" : "not ok 4\n");
print(wait() == -1 ? "ok 5 - wait() returns -1 with no children\n" : "not ok 5\n");
