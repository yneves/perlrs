#!/usr/bin/env perl
# META: module=builtins class=parity title=sprintf positional %2$s reordering and %v / %*v vector formatting
use strict;
use warnings;

print "1..5\n";

print +(sprintf('%2$s=%1$d', 42, "answer") eq "answer=42" ? "ok 1" : "not ok 1"), " - positional %2\$s and %1\$d reorder args\n";
print +(sprintf('%1$s-%1$s-%2$03d', "ok", 7) eq "ok-ok-007" ? "ok 2" : "not ok 2"), " - positional arg reuse works cleanly\n";

my $ip = pack("C4", 192, 168, 1, 254);
print +(sprintf("%vd", $ip) eq "192.168.1.254" ? "ok 3" : "not ok 3"), " - %vd formats packed IPv4 bytes\n";

my $mac = pack("C4", 10, 0, 255, 1);
print +(sprintf("%vd", $mac) eq "10.0.255.1" ? "ok 4" : "not ok 4"), " - %vd formats packed 4-octet network bytes\n";
print +(sprintf("%vd", "ABC") eq "65.66.67" ? "ok 5" : "not ok 5"), " - %vd formats ASCII character ordinals\n";
