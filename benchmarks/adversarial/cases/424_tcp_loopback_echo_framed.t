#!/usr/bin/env perl
# META: module=platform class=parity title=IO::Socket::INET 127.0.0.1:0 binary length-prefixed framing and shutdown
use strict;
use warnings;

use IO::Socket::INET;
$| = 1;

sub read_n {
    my ($fh, $n) = @_;
    my $buf = "";
    while (length($buf) < $n) {
        my $r = sysread($fh, my $c, $n - length($buf));
        last if !defined($r) || $r == 0;
        $buf .= $c;
    }
    return $buf;
}

my $srv = IO::Socket::INET->new(
    LocalAddr => "127.0.0.1",
    LocalPort => 0,
    Proto     => "tcp",
    Listen    => 8,
    ReuseAddr => 1,
) or die "listen: $!";
my $port = $srv->sockport();

my $pid = fork();
die $! unless defined $pid;
if ($pid == 0) {
    close $srv;
    my $cli = IO::Socket::INET->new(
        PeerAddr => "127.0.0.1",
        PeerPort => $port,
        Proto    => "tcp",
    ) or exit(10);
    for my $m ("alpha", "beta\x00nul", "gamma-99") {
        syswrite($cli, pack("N/a*", $m));
    }
    shutdown($cli, 1);
    my @res;
    while (1) {
        my $h = read_n($cli, 4);
        last if length($h) < 4;
        push @res, read_n($cli, unpack("N", $h));
    }
    close $cli;
    exit(join("|", @res) eq "ALPHA|BETA\x00NUL|GAMMA-99" ? 0 : 2);
}

my $conn = $srv->accept() or die "accept: $!";
my @seen;
while (1) {
    my $h = read_n($conn, 4);
    last if length($h) < 4;
    my $body = read_n($conn, unpack("N", $h));
    push @seen, $body;
    syswrite($conn, pack("N/a*", uc($body)));
}
close $conn;
close $srv;
waitpid($pid, 0);

print "1..4\n";
print($port > 0 ? "ok 1 - ephemeral loopback port assigned ($port)\n" : "not ok 1\n");
print(@seen == 3 ? "ok 2 - server received 3 framed messages\n" : "not ok 2\n");
print($seen[1] eq "beta\x00nul" ? "ok 3 - embedded NUL survived TCP binary framing\n" : "not ok 3\n");
print(($? >> 8) == 0 ? "ok 4 - client verified all uppercase echoes\n" : "not ok 4 - rc=" . ($? >> 8) . "\n");
