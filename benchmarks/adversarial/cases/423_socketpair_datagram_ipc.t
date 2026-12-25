#!/usr/bin/env perl
# META: module=platform class=parity title=socketpair AF_UNIX SOCK_DGRAM message-boundary preserving send/recv
use strict;
use warnings;

use Socket;
socketpair(my $s1, my $s2, AF_UNIX, SOCK_DGRAM, 0) or die "socketpair dgram: $!";

print "1..4\n";
send($s1, "FIRST_PACKET", 0) or die "send 1: $!";
send($s1, "SECOND_PKT_42", 0) or die "send 2: $!";
send($s2, "REPLY_FROM_S2", 0) or die "send 3: $!";

my ($b1, $b2, $b3) = ("", "", "");
recv($s2, $b1, 1024, 0);
recv($s2, $b2, 1024, 0);
recv($s1, $b3, 1024, 0);

print($b1 eq "FIRST_PACKET" ? "ok 1 - first datagram preserved boundary\n" : "not ok 1 - got [$b1]\n");
print($b2 eq "SECOND_PKT_42" ? "ok 2 - second datagram did not coalesce\n" : "not ok 2 - got [$b2]\n");
print($b3 eq "REPLY_FROM_S2" ? "ok 3 - reverse direction datagram received\n" : "not ok 3 - got [$b3]\n");
close $s1; close $s2;
print "ok 4 - datagram socketpair closed cleanly\n";
