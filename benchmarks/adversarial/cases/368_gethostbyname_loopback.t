#!/usr/bin/env perl
# META: module=perlfunc_ext class=parity title=gethostbyname localhost, getprotobyname tcp/udp, getservbyname
use strict;
use warnings;

use Socket qw(inet_ntoa AF_INET);
print "1..6\n";
my @h = gethostbyname("localhost");
print(@h >= 5 ? "ok 1 - gethostbyname(localhost) returns >= 5 fields\n" : "not ok 1\n");
print($h[2] == AF_INET ? "ok 2 - addrtype is AF_INET\n" : "not ok 2\n");
print($h[3] == 4 ? "ok 3 - IPv4 address length is 4\n" : "not ok 3\n");
print(inet_ntoa($h[4]) eq "127.0.0.1" ? "ok 4 - localhost resolves to 127.0.0.1\n" : "not ok 4 - got " . inet_ntoa($h[4]) . "\n");

my @tcp = getprotobyname("tcp");
print(@tcp >= 3 && $tcp[2] == 6 ? "ok 5 - getprotobyname(tcp) returns proto 6\n" : "not ok 5\n");

my @http = getservbyname("http", "tcp");
print(@http >= 4 && $http[2] == 80 ? "ok 6 - getservbyname(http, tcp) returns port 80\n" : "not ok 6\n");
