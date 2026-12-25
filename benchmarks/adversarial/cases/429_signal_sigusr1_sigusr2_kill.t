#!/usr/bin/env perl
# META: module=platform class=parity title=SIGUSR1 and SIGUSR2 handlers triggered via self-kill and child-to-parent kill
use strict;
use warnings;

$| = 1;
my ($u1, $u2) = (0, 0);
local $SIG{USR1} = sub { $u1++ };
local $SIG{USR2} = sub { $u2++ };

print "1..4\n";
kill("USR1", $$);
kill("USR2", $$);
kill("USR1", $$);
print($u1 == 2 ? "ok 1 - self SIGUSR1 delivered twice\n" : "not ok 1 - u1=$u1\n");
print($u2 == 1 ? "ok 2 - self SIGUSR2 delivered once\n" : "not ok 2 - u2=$u2\n");

my $parent_pid = $$;
my $pid = fork();
die $! unless defined $pid;
if ($pid == 0) {
    kill("USR2", $parent_pid);
    exit(0);
}
waitpid($pid, 0);
print($u2 == 2 ? "ok 3 - child-to-parent SIGUSR2 delivered\n" : "not ok 3 - u2=$u2\n");
print(($? >> 8) == 0 ? "ok 4 - signaling child reaped cleanly\n" : "not ok 4\n");
