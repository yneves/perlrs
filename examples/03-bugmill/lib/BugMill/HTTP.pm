package BugMill::HTTP;

use strict;
use warnings;
use IO::Socket::INET;
use Socket;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(decode_json);
use Time::HiRes qw(time);

my %STATUS_TEXT = (
    200 => 'OK',
    201 => 'Created',
    204 => 'No Content',
    302 => 'Found',
    303 => 'See Other',
    400 => 'Bad Request',
    404 => 'Not Found',
    405 => 'Method Not Allowed',
    409 => 'Conflict',
    413 => 'Payload Too Large',
    500 => 'Internal Server Error',
);

my $MAX_HEADER_BYTES = 32768;
my $MAX_BODY_BYTES   = 1048576;
my $IDLE_TIMEOUT_SEC = 30;
my $MAX_CONNS        = 256;

sub new {
    my ($class, %args) = @_;
    my $self = {
        host         => defined $args{host} ? $args{host} : '127.0.0.1',
        port         => defined $args{port} ? $args{port} : 8083,
        handler      => $args{handler} || die("BugMill::HTTP requires handler"),
        max_requests => defined $args{max_requests} ? int($args{max_requests}) : 0,
        idle_timeout => defined $args{idle_timeout} ? $args{idle_timeout} : $IDLE_TIMEOUT_SEC,
        listen_sock  => undef,
        listen_fd    => undef,
        conns        => {},
        rin          => '',
        win          => '',
        total_reqs   => 0,
        stop         => 0,
        last_sweep   => time(),
    };
    return bless $self, $class;
}

sub status_reason {
    my ($code) = @_;
    return $STATUS_TEXT{$code} || 'Unknown';
}

sub url_decode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return $s;
}

sub parse_query {
    my ($qs) = @_;
    my %out;
    return \%out unless defined $qs && length($qs);
    for my $pair (split /&/, $qs) {
        next unless length($pair);
        my ($k, $v) = split /=/, $pair, 2;
        $k = url_decode($k);
        $v = defined $v ? url_decode($v) : '';
        next unless length($k);
        if (exists $out{$k}) {
            $out{$k} = $out{$k} . ',' . $v;
        } else {
            $out{$k} = $v;
        }
    }
    return \%out;
}

sub http_response {
    my ($status, $content_type, $body, $extra_headers) = @_;
    $status       = 200 unless defined $status;
    $content_type = 'text/plain; charset=utf-8' unless defined $content_type;
    $body         = '' unless defined $body;
    return {
        status       => $status,
        content_type => $content_type,
        body         => $body,
        headers      => $extra_headers || {},
    };
}

sub start {
    my ($self) = @_;
    $SIG{PIPE} = 'IGNORE';
    my $sock = IO::Socket::INET->new(
        LocalAddr => $self->{host},
        LocalPort => $self->{port},
        Proto     => 'tcp',
        Listen    => 128,
        ReuseAddr => 1,
    ) or die "Cannot bind $self->{host}:$self->{port}: $!\n";

    $sock->blocking(0);
    my $fd = fileno($sock);
    $self->{listen_sock} = $sock;
    $self->{listen_fd}   = $fd;
    $self->{port}        = $sock->sockport;
    $self->{rin}         = '';
    $self->{win}         = '';
    vec($self->{rin}, $fd, 1) = 1;
    return $self->{port};
}

sub port {
    my ($self) = @_;
    return $self->{port};
}

sub stop {
    my ($self) = @_;
    $self->{stop} = 1;
}

sub close_all {
    my ($self) = @_;
    for my $fd (keys %{ $self->{conns} }) {
        $self->_close_conn($fd);
    }
    if ($self->{listen_sock}) {
        close($self->{listen_sock});
        $self->{listen_sock} = undef;
        $self->{listen_fd}   = undef;
    }
    $self->{rin} = '';
    $self->{win} = '';
}

sub _close_conn {
    my ($self, $fd) = @_;
    my $c = delete $self->{conns}{$fd};
    return unless $c;
    vec($self->{rin}, $fd, 1) = 0;
    vec($self->{win}, $fd, 1) = 0;
    eval { close($c->{sock}); };
}

sub _accept_pending {
    my ($self) = @_;
    return if $self->{stop};
    my $listen = $self->{listen_sock};
    return unless $listen;

    while (1) {
        my $client = $listen->accept();
        if (!$client) {
            last;
        }
        if (scalar(keys %{ $self->{conns} }) >= $MAX_CONNS) {
            eval { close($client); };
            last;
        }
        $client->blocking(0);
        eval {
            setsockopt($client, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), pack('I', 1));
        };
        my $cfd = fileno($client);
        next unless defined $cfd && $cfd >= 0;
        $self->{conns}{$cfd} = {
            sock        => $client,
            fd          => $cfd,
            rbuf        => '',
            wbuf        => '',
            woff        => 0,
            close_after => 0,
            last_active => time(),
            reqs        => 0,
        };
        vec($self->{rin}, $cfd, 1) = 1;
    }
}

sub _queue_response {
    my ($self, $c, $resp, $keep_alive) = @_;
    my $status = $resp->{status} || 200;
    my $reason = status_reason($status);
    my $body   = defined $resp->{body} ? $resp->{body} : '';
    my $ctype  = $resp->{content_type} || 'text/plain; charset=utf-8';
    my $conn_h = $keep_alive ? 'keep-alive' : 'close';
    my $blen   = length($body);

    my $hdr = "HTTP/1.1 $status $reason\r\n"
            . "Server: BugMill/2.16\r\n"
            . "Content-Type: $ctype\r\n"
            . "Content-Length: $blen\r\n"
            . "Connection: $conn_h\r\n";

    if ($resp->{headers} && ref($resp->{headers}) eq 'HASH') {
        for my $k (sort keys %{ $resp->{headers} }) {
            my $v = $resp->{headers}{$k};
            next unless defined $v;
            $v =~ s/[\r\n]+/ /g;
            $hdr .= "$k: $v\r\n";
        }
    }
    $hdr .= "\r\n";

    # Coalesce header + body into a single write buffer for one-syscall flush
    if ($c->{woff} > 0 && $c->{woff} >= length($c->{wbuf})) {
        $c->{wbuf} = $hdr . $body;
        $c->{woff} = 0;
    } else {
        $c->{wbuf} .= $hdr . $body;
    }

    if (!$keep_alive) {
        $c->{close_after} = 1;
    }

    $self->_flush_conn($c);
}

sub _flush_conn {
    my ($self, $c) = @_;
    my $fd = $c->{fd};
    my $total = length($c->{wbuf});
    while ($c->{woff} < $total) {
        my $rem = $total - $c->{woff};
        my $n = syswrite($c->{sock}, $c->{wbuf}, $rem, $c->{woff});
        if (defined $n && $n > 0) {
            $c->{woff} += $n;
            $c->{last_active} = time();
        } elsif (!defined $n) {
            if ($! == EAGAIN || $! == EINTR) {
                vec($self->{win}, $fd, 1) = 1;
                return 0;
            }
            $self->_close_conn($fd);
            return -1;
        } else {
            $self->_close_conn($fd);
            return -1;
        }
    }
    # Write buffer completely drained
    $c->{wbuf} = '';
    $c->{woff} = 0;
    vec($self->{win}, $fd, 1) = 0;
    if ($c->{close_after}) {
        $self->_close_conn($fd);
        return 1;
    }
    return 1;
}

sub _process_buffer {
    my ($self, $c) = @_;
    my $fd = $c->{fd};

    while (1) {
        last unless exists $self->{conns}{$fd};
        my $hdr_end = index($c->{rbuf}, "\r\n\r\n");
        if ($hdr_end < 0) {
            if (length($c->{rbuf}) > $MAX_HEADER_BYTES) {
                $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Header too large\n"), 0);
            }
            return;
        }

        my $hdr_block = substr($c->{rbuf}, 0, $hdr_end);
        my @lines = split /\r\n/, $hdr_block;
        my $req_line = shift @lines;
        if (!defined $req_line || $req_line !~ m{^([A-Z]+)\s+(\S+)\s+HTTP/(1\.[01])$}) {
            $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Malformed request line\n"), 0);
            return;
        }
        my ($method, $target, $http_ver) = ($1, $2, $3);

        my %headers;
        for my $line (@lines) {
            my ($hk, $hv) = split /:\s*/, $line, 2;
            next unless defined $hk && defined $hv;
            $headers{lc($hk)} = $hv;
        }

        my $clen = 0;
        if (defined $headers{'content-length'}) {
            if ($headers{'content-length'} !~ /^\d+$/) {
                $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Invalid Content-Length\n"), 0);
                return;
            }
            $clen = int($headers{'content-length'});
            if ($clen > $MAX_BODY_BYTES) {
                $self->_queue_response($c, http_response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0);
                return;
            }
        }

        my $need = $hdr_end + 4 + $clen;
        return if length($c->{rbuf}) < $need;

        my $body = $clen > 0 ? substr($c->{rbuf}, $hdr_end + 4, $clen) : '';
        substr($c->{rbuf}, 0, $need, '');

        my ($path, $qs) = split /\?/, $target, 2;
        $path = '/' unless defined $path && length($path);
        $qs   = ''  unless defined $qs;

        my $query = parse_query($qs);
        my $ctype = lc($headers{'content-type'} || '');
        my $form  = {};
        my $json  = undef;
        my $json_err = undef;

        if ($clen > 0) {
            if (index($ctype, 'application/json') >= 0) {
                $json = eval { decode_json($body) };
                if ($@) {
                    $json_err = "$@";
                }
            } elsif (index($ctype, 'application/x-www-form-urlencoded') >= 0 || $method eq 'POST') {
                $form = parse_query($body);
            }
        }

        my $conn_hdr = lc($headers{'connection'} || '');
        my $keep_alive;
        if ($http_ver eq '1.1') {
            $keep_alive = ($conn_hdr eq 'close') ? 0 : 1;
        } else {
            $keep_alive = ($conn_hdr eq 'keep-alive') ? 1 : 0;
        }

        $self->{total_reqs}++;
        $c->{reqs}++;
        if ($self->{max_requests} > 0 && $self->{total_reqs} >= $self->{max_requests}) {
            $keep_alive = 0;
            $self->{stop} = 1;
        }

        my $req = {
            method     => $method,
            target     => $target,
            path       => $path,
            query_str  => $qs,
            query      => $query,
            http_ver   => $http_ver,
            headers    => \%headers,
            body       => $body,
            form       => $form,
            json       => $json,
            json_error => $json_err,
        };

        my $resp = eval { $self->{handler}->($req) };
        if ($@ || !ref($resp)) {
            my $err = $@ || 'Handler returned empty response';
            $resp = http_response(500, 'text/plain; charset=utf-8', "Internal Server Error: $err\n");
        }

        $self->_queue_response($c, $resp, $keep_alive);
        last if !$keep_alive;
    }
}

sub tick {
    my ($self, $timeout) = @_;
    $timeout = 0.05 unless defined $timeout;

    my $rout = $self->{rin};
    my $wout = $self->{win};
    my $n = select($rout, $wout, undef, $timeout);
    if (!defined $n || $n < 0) {
        return 0 if $! == EINTR;
        return 0;
    }

    if ($n > 0) {
        my $lfd = $self->{listen_fd};
        if (defined $lfd && vec($rout, $lfd, 1)) {
            $self->_accept_pending();
        }

        my @fds = keys %{ $self->{conns} };
        for my $fd (@fds) {
            my $c = $self->{conns}{$fd};
            next unless $c;
            if (vec($rout, $fd, 1)) {
                my $chunk = '';
                my $r = sysread($c->{sock}, $chunk, 16384);
                if (defined $r && $r > 0) {
                    $c->{rbuf} .= $chunk;
                    $c->{last_active} = time();
                    $self->_process_buffer($c);
                } elsif (defined $r && $r == 0) {
                    if ($c->{woff} < length($c->{wbuf})) {
                        $c->{close_after} = 1;
                        vec($self->{rin}, $fd, 1) = 0;
                    } else {
                        $self->_close_conn($fd);
                    }
                    next;
                } else {
                    if ($! != EAGAIN && $! != EINTR) {
                        $self->_close_conn($fd);
                        next;
                    }
                }
            }
            $c = $self->{conns}{$fd};
            next unless $c;
            if (vec($wout, $fd, 1)) {
                $self->_flush_conn($c);
            }
        }
    }

    # Periodic idle connection sweep
    my $now = time();
    if ($now - $self->{last_sweep} >= 5) {
        $self->{last_sweep} = $now;
        for my $fd (keys %{ $self->{conns} }) {
            my $c = $self->{conns}{$fd};
            next unless $c;
            if (($now - $c->{last_active}) > $self->{idle_timeout}) {
                $self->_close_conn($fd);
            }
        }
    }

    return $n;
}

sub run {
    my ($self) = @_;
    while (!$self->{stop} || scalar(keys %{ $self->{conns} }) > 0) {
        if ($self->{stop} && defined $self->{listen_fd}) {
            # Stop accepting new connections while draining remaining write buffers
            vec($self->{rin}, $self->{listen_fd}, 1) = 0;
            my $pending_writes = 0;
            for my $fd (keys %{ $self->{conns} }) {
                my $c = $self->{conns}{$fd};
                if ($c && $c->{woff} < length($c->{wbuf})) {
                    $pending_writes++;
                } else {
                    $self->_close_conn($fd);
                }
            }
            last if $pending_writes == 0;
        }
        $self->tick(0.2);
    }
    $self->close_all();
}

1;
