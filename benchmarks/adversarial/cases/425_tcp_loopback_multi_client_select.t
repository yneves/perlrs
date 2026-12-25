#!/usr/bin/env perl
# META: module=platform class=parity title=IO::Socket::INET server multiplexing 4 concurrent clients via 4-arg select
use strict;
use warnings;

use IO::Socket::INET;
$| = 1;

my $srv = IO::Socket::INET->new(
    LocalAddr => "127.0.0.1",
    LocalPort => 0,
    Proto     => "tcp",
    Listen    => 16,
    ReuseAddr => 1,
) or die "listen: $!";
my $port = $srv->sockport();

my @cpids;
for my $id (1..4) {
    my $pid = fork();
    die $! unless defined $pid;
    if ($pid == 0) {
        close $srv;
        my $c = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $port, Proto => "tcp") or exit(11);
        syswrite($c, "client$id\n");
        shutdown($c, 1);
        my $resp = "";
        while (sysread($c, my $ch, 64)) { $resp .= $ch }
        close $c;
        exit($resp eq "OK:client$id\n" ? 0 : 12);
    }
    push @cpids, $pid;
}

my @conns;
for (1..4) {
    my $c = $srv->accept() or die "accept: $!";
    push @conns, $c;
}

my %active = map { fileno($_) => $_ } @conns;
my %bufs   = map { fileno($_) => "" } @conns;
my @handled;

while (keys %active) {
    my $rin = "";
    vec($rin, $_, 1) = 1 for keys %active;
    my $n = select(my $rout = $rin, undef, undef, 3.0);
    last if $n <= 0;
    for my $fd (keys %active) {
        next unless vec($rout, $fd, 1);
        my $fh = $active{$fd};
        my $got = sysread($fh, my $chunk, 128);
        if (!$got) {
            my $msg = $bufs{$fd};
            $msg =~ s/\n$//;
            syswrite($fh, "OK:$msg\n");
            push @handled, $msg;
            close $fh;
            delete $active{$fd};
        } else {
            $bufs{$fd} .= $chunk;
        }
    }
}
close $srv;

my $bad = 0;
for my $p (@cpids) { waitpid($p, 0); $bad++ if ($? >> 8) != 0; }

print "1..4\n";
print(@handled == 4 ? "ok 1 - multiplexed all 4 clients via select()\n" : "not ok 1\n");
print(join(",", sort @handled) eq "client1,client2,client3,client4" ? "ok 2 - all client payloads exact\n" : "not ok 2\n");
print($bad == 0 ? "ok 3 - all 4 clients verified server replies\n" : "not ok 3 - bad=$bad\n");
print(keys(%active) == 0 ? "ok 4 - all client sockets closed cleanly\n" : "not ok 4\n");
