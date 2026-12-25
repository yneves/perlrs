#!/usr/bin/env perl
# META: module=platform class=parity title=low-level Socket socket/setsockopt/bind/listen/accept/connect/getsockname
use strict;
use warnings;

use Socket;
$| = 1;

socket(my $srv, PF_INET, SOCK_STREAM, getprotobyname("tcp")) or die "socket: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, pack("l", 1)) or die "setsockopt: $!";
bind($srv, sockaddr_in(0, INADDR_LOOPBACK)) or die "bind: $!";
listen($srv, 8) or die "listen: $!";

my ($port, $addr) = sockaddr_in(getsockname($srv));

my $pid = fork();
die $! unless defined $pid;
if ($pid == 0) {
    close $srv;
    socket(my $cli, PF_INET, SOCK_STREAM, getprotobyname("tcp")) or exit(1);
    connect($cli, sockaddr_in($port, INADDR_LOOPBACK)) or exit(2);
    syswrite($cli, "LOWLEVEL_OK");
    shutdown($cli, 1);
    my $buf = "";
    sysread($cli, $buf, 64);
    close $cli;
    exit($buf eq "PONG" ? 0 : 3);
}

accept(my $conn, $srv) or die "accept: $!";
my ($peer_port, $peer_addr) = sockaddr_in(getpeername($conn));
my $got = "";
sysread($conn, $got, 64);
syswrite($conn, "PONG");
close $conn;
close $srv;
waitpid($pid, 0);

print "1..5\n";
print($port > 0 && inet_ntoa($addr) eq "127.0.0.1" ? "ok 1 - getsockname returned 127.0.0.1:$port\n" : "not ok 1\n");
print($peer_port > 0 && inet_ntoa($peer_addr) eq "127.0.0.1" ? "ok 2 - getpeername returned loopback client\n" : "not ok 2\n");
print($got eq "LOWLEVEL_OK" ? "ok 3 - low-level accept received payload\n" : "not ok 3\n");
print(($? >> 8) == 0 ? "ok 4 - client received PONG reply\n" : "not ok 4\n");
print(inet_ntoa(inet_aton("127.0.0.1")) eq "127.0.0.1" ? "ok 5 - inet_aton/inet_ntoa round-trip\n" : "not ok 5\n");
