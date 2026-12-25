#!/usr/bin/env perl
# META: module=platform class=parity title=SIGALRM handler delivery, alarm(0) cancellation, and eval timeout
use strict;
use warnings;

print "1..4\n";
my $fired = 0;
local $SIG{ALRM} = sub { $fired++; die "ALARM_TRIPPED\n" };

alarm(5);
my $rem = alarm(0);
print($rem >= 1 && $rem <= 5 ? "ok 1 - alarm(0) cancels pending timer and returns remaining ($rem)\n" : "not ok 1 - rem=$rem\n");
print($fired == 0 ? "ok 2 - cancelled alarm did not fire\n" : "not ok 2\n");

# Trigger SIGALRM immediately via kill ALRM to stay well under 0.5s budget!
eval {
    kill("ALRM", $$);
    select(undef, undef, undef, 0.05);
};
print($fired == 1 ? "ok 3 - SIGALRM handler invoked\n" : "not ok 3 - fired=$fired\n");
print($@ eq "ALARM_TRIPPED\n" ? "ok 4 - die inside SIGALRM unwound eval cleanly\n" : "not ok 4 - $@\n");
