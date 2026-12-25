#!/usr/bin/env perl
# META: module=platform class=parity title=kill(0, pid) liveness check and SIGTERM child signal status decoding
use strict;
use warnings;

use POSIX qw(:sys_wait_h :signal_h);
$| = 1;

print "1..5\n";
print(kill(0, $$) == 1 ? "ok 1 - kill(0, \$\$) confirms own process alive\n" : "not ok 1\n");

pipe(my $r, my $w) or die $!;
my $pid = fork();
die $! unless defined $pid;
if ($pid == 0) {
    close $r;
    syswrite($w, "READY");
    close $w;
    sleep(10);
    exit(0);
}
close $w;
sysread($r, my $ready, 5);
close $r;

print($ready eq "READY" ? "ok 2 - child signaled readiness\n" : "not ok 2\n");
print(kill("TERM", $pid) == 1 ? "ok 3 - kill TERM sent to child\n" : "not ok 3\n");

my $reaped = waitpid($pid, 0);
print($reaped == $pid ? "ok 4 - terminated child reaped\n" : "not ok 4\n");
print(WIFSIGNALED($?) && WTERMSIG($?) == SIGTERM ? "ok 5 - status decoded as SIGTERM\n" : "not ok 5 - status=$?\n");
