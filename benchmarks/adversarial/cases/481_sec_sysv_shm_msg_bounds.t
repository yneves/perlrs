#!/usr/bin/env perl
# META: module=security class=parity title=shmread, shmwrite, msgrcv, msgsnd invalid ID and bounds safety
use strict;
use warnings;

print "1..5\n";
my $buf = "initial";
my $r1 = eval { shmread(-1, $buf, 0, 16) };
print((!$r1) ? "ok 1 - shmread(-1) safely rejected\n" : "not ok 1\n");

my $r2 = eval { shmwrite(-1, "payload", 0, 7) };
print((!$r2) ? "ok 2 - shmwrite(-1) safely rejected\n" : "not ok 2\n");

my $r3 = eval { shmread(99999999, $buf, -5, 16) };
print((!$r3) ? "ok 3 - shmread negative pos safely rejected\n" : "not ok 3\n");

my $mbuf = "";
my $r4 = eval { msgrcv(-1, $mbuf, 64, 0, 0) };
print((!$r4) ? "ok 4 - msgrcv(-1) safely rejected\n" : "not ok 4\n");

my $r5 = eval { msgsnd(-1, pack("l!a*", 1, "hi"), 0) };
print((!$r5) ? "ok 5 - msgsnd(-1) safely rejected without crash\n" : "not ok 5\n");
