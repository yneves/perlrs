#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=fcntl F_GETFL, F_SETFL, O_NONBLOCK toggle and F_DUPFD safety
use strict;
use warnings;

use Fcntl qw(F_GETFL F_SETFL F_DUPFD O_NONBLOCK);
pipe(my $r, my $w) or die "pipe: $!";

print "1..5\n";
my $flags = fcntl($r, F_GETFL, 0);
print(defined($flags) ? "ok 1 - F_GETFL returns defined flags\n" : "not ok 1\n");

my $set_ok = fcntl($r, F_SETFL, $flags | O_NONBLOCK);
print(defined($set_ok) ? "ok 2 - F_SETFL sets O_NONBLOCK\n" : "not ok 2\n");

my $flags2 = fcntl($r, F_GETFL, 0);
print(($flags2 & O_NONBLOCK) != 0 ? "ok 3 - O_NONBLOCK bit persisted in F_GETFL\n" : "not ok 3\n");

my $buf = "";
my $nr = sysread($r, $buf, 16);
print((!defined($nr) && ($!{EAGAIN} || $!{EWOULDBLOCK})) ? "ok 4 - nonblocking empty pipe sysread fails with EAGAIN\n" : "not ok 4\n");

fcntl($r, F_SETFL, $flags & ~O_NONBLOCK);
my $flags3 = fcntl($r, F_GETFL, 0);
print(($flags3 & O_NONBLOCK) == 0 ? "ok 5 - O_NONBLOCK cleared cleanly\n" : "not ok 5\n");
close $r;
close $w;
