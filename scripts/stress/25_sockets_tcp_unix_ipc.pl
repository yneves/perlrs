use strict;
use warnings;
use Socket;
use IO::Socket::INET;
use IO::Socket::UNIX;

$| = 1;

my $parent_pid    = $$;
my $sock_path     = "/tmp/perlrs_sock_$$.sock";
my $sock_path_low = "/tmp/perlrs_sock_low_$$.sock";

END {
    if ($$ == $parent_pid) {
        unlink $sock_path     if defined $sock_path     && -e $sock_path;
        unlink $sock_path_low if defined $sock_path_low && -e $sock_path_low;
    }
}

$SIG{ALRM} = sub { die "timeout in 25_sockets\n" };
alarm(15);

sub read_exact {
    my ($fh, $n) = @_;
    my $buf = "";
    while (length($buf) < $n) {
        my $got = sysread($fh, my $chunk, $n - length($buf));
        if (!defined $got) {
            next if $!{EINTR};
            die "sysread failed: $!";
        }
        last if $got == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub write_exact {
    my ($fh, $data) = @_;
    my $off = 0;
    my $len = length($data);
    while ($off < $len) {
        my $w = syswrite($fh, $data, $len - $off, $off);
        if (!defined $w) {
            next if $!{EINTR};
            die "syswrite failed: $!";
        }
        $off += $w;
    }
}

# 1. IO::Socket::INET loopback (LocalPort => 0) + binary pack/unpack framing + shutdown
{
    my $srv = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'tcp',
        Listen    => 8,
        ReuseAddr => 1,
    ) or die "INET listen: $!";

    my $port = $srv->sockport();
    my $pid = fork();
    die "fork tcp1: $!" unless defined $pid;

    if ($pid == 0) {
        close $srv;
        my $cli = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $port,
            Proto    => 'tcp',
        ) or die "INET connect: $!";
        for my $m ("alpha", "beta-42", "gamma") {
            write_exact($cli, pack("N/a*", $m));
        }
        shutdown($cli, 1);
        my @echoes;
        while (1) {
            my $hdr = read_exact($cli, 4);
            last if length($hdr) < 4;
            my $len = unpack("N", $hdr);
            push @echoes, read_exact($cli, $len);
        }
        close $cli;
        exit(join(",", @echoes) eq "ALPHA,BETA-42,GAMMA" ? 0 : 2);
    }

    my $conn = $srv->accept() or die "INET accept: $!";
    my @msgs;
    while (1) {
        my $hdr = read_exact($conn, 4);
        last if length($hdr) < 4;
        my $len = unpack("N", $hdr);
        my $body = read_exact($conn, $len);
        push @msgs, $body;
        write_exact($conn, pack("N/a*", uc($body)));
    }
    close $conn;
    close $srv;
    waitpid($pid, 0);
    my $rc = $? >> 8;
    print "tcp_frame=rc:$rc:", join(",", @msgs), "\n";
}

# 2. 4-arg select() multiplexing across 3 concurrent TCP client sockets
{
    my $srv = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'tcp',
        Listen    => 16,
        ReuseAddr => 1,
    ) or die "INET select listen: $!";
    my $port = $srv->sockport();

    my @cpids;
    for my $id (1 .. 3) {
        my $pid = fork();
        die "fork mux $id: $!" unless defined $pid;
        if ($pid == 0) {
            close $srv;
            my $c = IO::Socket::INET->new(
                PeerAddr => '127.0.0.1',
                PeerPort => $port,
                Proto    => 'tcp',
            ) or die "mux connect $id: $!";
            write_exact($c, "c$id:hello\n");
            my $r1 = read_exact($c, 6); # "ack:$id\n" -> 6 bytes
            write_exact($c, "c$id:bye\n");
            shutdown($c, 1);
            my $r2 = read_exact($c, 6);
            close $c;
            exit(($r1 eq "ack:$id\n" && $r2 eq "fin:$id\n") ? 0 : 3);
        }
        push @cpids, $pid;
    }

    my $srv_fd = fileno($srv);
    my $rin = '';
    vec($rin, $srv_fd, 1) = 1;

    my %conns;      # fd => socket
    my %inbuf;      # fd => buffer
    my @received;
    my $accepted = 0;
    my $closed   = 0;

    while ($closed < 3) {
        my $nready = select(my $rout = $rin, undef, undef, 5.0);
        die "select error/timeout" unless defined $nready && $nready > 0;

        if (vec($rout, $srv_fd, 1)) {
            my $c = $srv->accept();
            if ($c) {
                my $cfd = fileno($c);
                $conns{$cfd} = $c;
                $inbuf{$cfd} = "";
                vec($rin, $cfd, 1) = 1;
                $accepted++;
            }
        }

        for my $cfd (sort { $a <=> $b } keys %conns) {
            next unless vec($rout, $cfd, 1);
            my $n = sysread($conns{$cfd}, my $chunk, 1024);
            if (!defined $n) {
                next if $!{EINTR};
                die "mux sysread: $!";
            }
            if ($n == 0) {
                vec($rin, $cfd, 1) = 0;
                close $conns{$cfd};
                delete $conns{$cfd};
                delete $inbuf{$cfd};
                $closed++;
                next;
            }
            $inbuf{$cfd} .= $chunk;
            while ($inbuf{$cfd} =~ s/^([^\n]*)\n//) {
                my $line = $1;
                push @received, $line;
                if ($line =~ /^c(\d+):hello$/) {
                    write_exact($conns{$cfd}, "ack:$1\n");
                } elsif ($line =~ /^c(\d+):bye$/) {
                    write_exact($conns{$cfd}, "fin:$1\n");
                }
            }
        }
    }
    close $srv;

    my @rcs;
    for my $p (@cpids) {
        waitpid($p, 0);
        push @rcs, ($? >> 8);
    }
    print "tcp_mux=acc:$accepted|rcs:", join(",", @rcs), "|msgs:", join(",", sort @received), "\n";
}

# 3. IO::Socket::UNIX stream socket (/tmp/perlrs_sock_$$.sock)
{
    unlink $sock_path if -e $sock_path;
    my $usrv = IO::Socket::UNIX->new(
        Local  => $sock_path,
        Type   => SOCK_STREAM,
        Listen => 5,
    ) or die "UNIX listen: $!";

    my $pid = fork();
    die "fork unix: $!" unless defined $pid;
    if ($pid == 0) {
        close $usrv;
        my $ucli = IO::Socket::UNIX->new(
            Peer => $sock_path,
            Type => SOCK_STREAM,
        ) or die "UNIX connect: $!";
        write_exact($ucli, pack("n/a*", "unix_ping"));
        my $hdr = read_exact($ucli, 2);
        my $len = unpack("n", $hdr);
        my $rep = read_exact($ucli, $len);
        close $ucli;
        exit($rep eq "UNIX_PONG" ? 0 : 4);
    }

    my $uconn = $usrv->accept() or die "UNIX accept: $!";
    my $hdr = read_exact($uconn, 2);
    my $len = unpack("n", $hdr);
    my $req = read_exact($uconn, $len);
    write_exact($uconn, pack("n/a*", "UNIX_PONG"));
    close $uconn;
    close $usrv;
    waitpid($pid, 0);
    my $rc = $? >> 8;
    unlink $sock_path if -e $sock_path;
    print "unix_io=rc:$rc|$req\n";
}

# 4. Low-level Socket builtins: socket/bind/listen/accept/connect/setsockopt/getsockname/shutdown
{
    # 4a. Low-level TCP
    socket(my $lsock, PF_INET, SOCK_STREAM, getprotobyname('tcp') || 0) or die "socket inet: $!";
    setsockopt($lsock, SOL_SOCKET, SO_REUSEADDR, pack("l", 1)) or die "setsockopt: $!";
    bind($lsock, pack_sockaddr_in(0, inet_aton('127.0.0.1'))) or die "bind inet: $!";
    listen($lsock, 5) or die "listen inet: $!";
    my ($lport, $laddr) = unpack_sockaddr_in(getsockname($lsock));

    my $pid = fork();
    die "fork low tcp: $!" unless defined $pid;
    if ($pid == 0) {
        close $lsock;
        socket(my $cs, PF_INET, SOCK_STREAM, getprotobyname('tcp') || 0) or die "cli socket: $!";
        connect($cs, pack_sockaddr_in($lport, $laddr)) or die "cli connect: $!";
        write_exact($cs, pack("n/a*", "low_tcp_req"));
        shutdown($cs, 1);
        my $len = unpack("n", read_exact($cs, 2));
        my $ack = read_exact($cs, $len);
        close $cs;
        exit($ack eq "low_tcp_ack" ? 0 : 5);
    }

    accept(my $peer, $lsock) or die "accept inet: $!";
    my ($pport, $paddr) = unpack_sockaddr_in(getpeername($peer));
    my $peer_ok = (inet_ntoa($paddr) eq '127.0.0.1' && $pport > 0) ? 1 : 0;
    my $rlen = unpack("n", read_exact($peer, 2));
    my $rreq = read_exact($peer, $rlen);
    write_exact($peer, pack("n/a*", "low_tcp_ack"));
    close $peer;
    close $lsock;
    waitpid($pid, 0);
    my $rc_tcp = $? >> 8;

    # 4b. Low-level UNIX
    unlink $sock_path_low if -e $sock_path_low;
    socket(my $us, PF_UNIX, SOCK_STREAM, 0) or die "socket unix: $!";
    bind($us, pack_sockaddr_un($sock_path_low)) or die "bind unix: $!";
    listen($us, 5) or die "listen unix: $!";

    my $upid = fork();
    die "fork low unix: $!" unless defined $upid;
    if ($upid == 0) {
        close $us;
        socket(my $ucs, PF_UNIX, SOCK_STREAM, 0) or die "cli unix sock: $!";
        connect($ucs, pack_sockaddr_un($sock_path_low)) or die "cli unix conn: $!";
        write_exact($ucs, pack("n/a*", "low_unix_req"));
        shutdown($ucs, 1);
        my $len = unpack("n", read_exact($ucs, 2));
        my $ack = read_exact($ucs, $len);
        close $ucs;
        exit($ack eq "low_unix_ack" ? 0 : 6);
    }

    accept(my $upeer, $us) or die "accept unix: $!";
    my $ulen = unpack("n", read_exact($upeer, 2));
    my $ureq = read_exact($upeer, $ulen);
    write_exact($upeer, pack("n/a*", "low_unix_ack"));
    close $upeer;
    close $us;
    waitpid($upid, 0);
    my $rc_unix = $? >> 8;
    unlink $sock_path_low if -e $sock_path_low;

    print "low_sock=tcp:$rc_tcp:$peer_ok:$rreq|unix:$rc_unix:$ureq\n";
}

alarm(0);
