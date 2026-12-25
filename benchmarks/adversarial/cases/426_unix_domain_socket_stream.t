#!/usr/bin/env perl
# META: module=platform class=parity title=IO::Socket::UNIX stream server/client bidirectional IPC and cleanup
use strict;
use warnings;

use IO::Socket::UNIX;
use File::Temp qw(tempdir);
$| = 1;
my $dir = tempdir(CLEANUP => 1);
my $sock_path = "$dir/test.sock";

my $srv = IO::Socket::UNIX->new(
    Local  => $sock_path,
    Type   => 1,
    Listen => 4,
) or die "unix listen: $!";

my $pid = fork();
die $! unless defined $pid;
if ($pid == 0) {
    close $srv;
    my $cli = IO::Socket::UNIX->new(Peer => $sock_path) or exit(10);
    syswrite($cli, "hello_unix\n");
    shutdown($cli, 1);
    my $buf = "";
    while (sysread($cli, my $c, 64)) { $buf .= $c }
    close $cli;
    exit($buf eq "UNIX_ACK:hello_unix\n" ? 0 : 11);
}

my $conn = $srv->accept() or die "accept: $!";
my $req = "";
while (sysread($conn, my $c, 64)) { $req .= $c }
chomp $req;
syswrite($conn, "UNIX_ACK:$req\n");
close $conn;
close $srv;
waitpid($pid, 0);

print "1..4\n";
print(-S $sock_path ? "ok 1 - unix socket file created (-S true)\n" : "not ok 1\n");
print($req eq "hello_unix" ? "ok 2 - server received client message\n" : "not ok 2\n");
print(($? >> 8) == 0 ? "ok 3 - client received exact UNIX_ACK\n" : "not ok 3\n");
unlink $sock_path;
print(!-e $sock_path ? "ok 4 - socket file unlinked cleanly\n" : "not ok 4\n");
