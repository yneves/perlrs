package SlashBBS::HTTP;

use strict;
use warnings;
use IO::Socket::INET;
use Socket;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(decode_json);
use Time::HiRes;

my $MAX_HEADER_BYTES = 16384;
my $MAX_BODY_BYTES   = 262144;
my $IDLE_TIMEOUT_SEC = 15.0;
my $READ_CHUNK_BYTES = 16384;

my %STATUS_TEXT = (
    200 => 'OK',
    201 => 'Created',
    204 => 'No Content',
    301 => 'Moved Permanently',
    302 => 'Found',
    303 => 'See Other',
    304 => 'Not Modified',
    400 => 'Bad Request',
    404 => 'Not Found',
    405 => 'Method Not Allowed',
    411 => 'Length Required',
    413 => 'Payload Too Large',
    500 => 'Internal Server Error',
);

sub new {
    my ($class, %args) = @_;
    my $self = {
        host          => defined($args{host}) ? $args{host} : '127.0.0.1',
        port          => defined($args{port}) ? $args{port} : 8081,
        listen        => $args{listen}        || 128,
        handler       => $args{handler}       || sub { return [404, [], 'Not Found'] },
        max_requests  => $args{max_requests}  || 0,
        idle_timeout  => $args{idle_timeout}  || $IDLE_TIMEOUT_SEC,
        on_ready      => $args{on_ready},
        server_sock   => $args{server_sock},
        running       => 0,
        served        => 0,
    };
    return bless $self, $class;
}

sub listen_socket {
    my ($self) = @_;
    return $self->{server_sock} if defined $self->{server_sock};

    my $srv = IO::Socket::INET->new(
        LocalAddr => $self->{host},
        LocalPort => $self->{port},
        Proto     => 'tcp',
        Listen    => $self->{listen},
        ReuseAddr => 1,
    ) or die "SlashBBS::HTTP: failed to bind $self->{host}:$self->{port}: $!\n";

    $srv->blocking(0);
    $self->{server_sock} = $srv;
    $self->{port}        = $srv->sockport;
    return $srv;
}

sub port {
    my ($self) = @_;
    $self->listen_socket() unless defined $self->{server_sock};
    return $self->{server_sock}->sockport;
}

sub stop {
    my ($self) = @_;
    $self->{running} = 0;
}

sub _try_tcp_nodelay {
    my ($sock) = @_;
    eval {
        my $proto = Socket::IPPROTO_TCP();
        my $opt   = Socket::TCP_NODELAY();
        if (defined $proto && defined $opt) {
            setsockopt($sock, $proto, $opt, pack('i', 1));
        }
    };
}

sub url_decode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    return $s;
}

sub parse_urlencoded {
    my ($qs) = @_;
    my %params;
    return \%params unless defined $qs && length($qs);
    for my $pair (split /&/, $qs) {
        next unless length($pair);
        my ($k, $v) = split /=/, $pair, 2;
        $k = url_decode($k);
        $v = defined($v) ? url_decode($v) : '';
        $params{$k} = $v;
    }
    return \%params;
}

sub _format_response {
    my ($status, $extra_headers, $body, $keep_alive, $render_us) = @_;
    $status = 200 unless defined $status;
    my $reason = $STATUS_TEXT{$status} || 'OK';
    $body = '' unless defined $body;

    my $has_ct   = 0;
    my $has_conn = 0;
    my $has_cl   = 0;
    my $hdr_buf  = "HTTP/1.1 $status $reason\r\n";

    if (ref($extra_headers) eq 'ARRAY') {
        for (my $i = 0; $i + 1 < scalar(@$extra_headers); $i += 2) {
            my $hk = $extra_headers->[$i];
            my $hv = $extra_headers->[$i + 1];
            next unless defined $hk && defined $hv;
            my $lc = lc($hk);
            $has_ct   = 1 if $lc eq 'content-type';
            $has_conn = 1 if $lc eq 'connection';
            $has_cl   = 1 if $lc eq 'content-length';
            $hdr_buf .= "$hk: $hv\r\n";
        }
    }

    $hdr_buf .= "Content-Type: text/html; charset=utf-8\r\n" unless $has_ct;
    $hdr_buf .= "Content-Length: " . length($body) . "\r\n"  unless $has_cl;
    $hdr_buf .= "Connection: " . ($keep_alive ? "keep-alive" : "close") . "\r\n" unless $has_conn;
    $hdr_buf .= "X-Powered-By: SlashBBS/2000\r\n";
    $hdr_buf .= "X-Render-Us: " . int($render_us) . "\r\n";
    $hdr_buf .= "\r\n";

    # Coalesce headers + body into a single buffer so syswrite emits one syscall
    # and avoids TCP Nagle / delayed-ACK stalls on loopback and WAN links.
    return $hdr_buf . $body;
}

sub _try_parse_request {
    my ($conn) = @_;
    my $buf = $conn->{rbuf};
    my $hdr_end = index($buf, "\r\n\r\n");

    if ($hdr_end < 0) {
        if (length($buf) > $MAX_HEADER_BYTES) {
            return { error => 413, message => 'Request headers too large' };
        }
        return undef;
    }
    if ($hdr_end > $MAX_HEADER_BYTES) {
        return { error => 413, message => 'Request headers too large' };
    }

    my $hdr_block = substr($buf, 0, $hdr_end);
    my @lines     = split /\r\n/, $hdr_block;
    my $req_line  = shift @lines;
    return { error => 400, message => 'Empty request line' } unless defined $req_line;

    my ($method, $target, $version) = split / /, $req_line, 3;
    if (!defined($method) || !defined($target) || !defined($version) || $version !~ m{^HTTP/1\.[01]$}) {
        return { error => 400, message => 'Malformed HTTP request line' };
    }

    my %headers;
    for my $line (@lines) {
        my $colon = index($line, ':');
        next if $colon <= 0;
        my $k = lc(substr($line, 0, $colon));
        my $v = substr($line, $colon + 1);
        $v =~ s/^\s+//;
        $v =~ s/\s+$//;
        $headers{$k} = $v;
    }

    my $content_len = 0;
    if (defined $headers{'content-length'}) {
        if ($headers{'content-length'} !~ /^\d+$/) {
            return { error => 400, message => 'Invalid Content-Length' };
        }
        $content_len = 0 + $headers{'content-length'};
        if ($content_len > $MAX_BODY_BYTES) {
            return { error => 413, message => 'Request body too large' };
        }
    }

    my $total_needed = $hdr_end + 4 + $content_len;
    if (length($buf) < $total_needed) {
        return undef;    # Need more body bytes
    }

    my $raw_body = $content_len > 0 ? substr($buf, $hdr_end + 4, $content_len) : '';
    substr($conn->{rbuf}, 0, $total_needed, '');

    my ($path, $qs) = split /\?/, $target, 2;
    $path = '/' unless defined $path && length($path);
    $qs   = ''  unless defined $qs;

    my $query_params = parse_urlencoded($qs);
    my $body_params  = {};
    my $json_body    = undef;

    my $ct = lc($headers{'content-type'} || '');
    if ($content_len > 0) {
        if (index($ct, 'application/json') >= 0) {
            my $parsed = eval { decode_json($raw_body) };
            if ($@ || ref($parsed) ne 'HASH') {
                return { error => 400, message => 'Malformed JSON request body' };
            }
            $json_body   = $parsed;
            $body_params = $parsed;
        } elsif (index($ct, 'application/x-www-form-urlencoded') >= 0) {
            $body_params = parse_urlencoded($raw_body);
        } else {
            # Attempt form parse if it looks like key=val, else leave raw_body accessible
            if (index($raw_body, '=') >= 0 && index($raw_body, '{') != 0) {
                $body_params = parse_urlencoded($raw_body);
            }
        }
    }

    my $conn_hdr = lc($headers{'connection'} || '');
    my $keep_alive;
    if ($version eq 'HTTP/1.1') {
        $keep_alive = ($conn_hdr eq 'close') ? 0 : 1;
    } else {
        $keep_alive = ($conn_hdr eq 'keep-alive') ? 1 : 0;
    }

    return {
        method       => uc($method),
        target       => $target,
        path         => $path,
        query_string => $qs,
        query        => $query_params,
        headers      => \%headers,
        body         => $raw_body,
        params       => $body_params,
        json         => $json_body,
        version      => $version,
        keep_alive   => $keep_alive,
    };
}

sub run {
    my ($self) = @_;
    local $SIG{PIPE} = 'IGNORE';

    my $srv = $self->listen_socket();
    $srv->blocking(0);
    my $srv_fd = fileno($srv);

    $self->{running} = 1;
    my $stop_accepting = 0;

    local $SIG{TERM} = sub { $self->{running} = 0; };
    local $SIG{INT}  = sub { $self->{running} = 0; };

    if (ref($self->{on_ready}) eq 'CODE') {
        $self->{on_ready}->($self->{host}, $self->{port});
    }

    my %conns;    # fd => { sock, fd, rbuf, wbuf, close_after_write, last_active }
    my $rin = '';
    my $win = '';
    vec($rin, $srv_fd, 1) = 1;

    my $last_reap = Time::HiRes::time();

    my $close_conn = sub {
        my ($fd) = @_;
        my $c = delete $conns{$fd};
        return unless $c;
        vec($rin, $fd, 1) = 0;
        vec($win, $fd, 1) = 0;
        eval { close($c->{sock}) };
    };

    my $flush_conn = sub {
        my ($c) = @_;
        my $fd = $c->{fd};
        while (length($c->{wbuf}) > 0) {
            my $n = syswrite($c->{sock}, $c->{wbuf});
            if (defined $n) {
                if ($n == 0) {
                    $close_conn->($fd);
                    return 0;
                }
                substr($c->{wbuf}, 0, $n, '');
                $c->{last_active} = Time::HiRes::time();
            } else {
                my $err = 0 + $!;
                if ($err == EAGAIN || $err == EINTR) {
                    vec($win, $fd, 1) = 1;
                    return 1;
                }
                $close_conn->($fd);
                return 0;
            }
        }
        vec($win, $fd, 1) = 0;
        if ($c->{close_after_write}) {
            $close_conn->($fd);
            return 0;
        }
        return 1;
    };

    while ($self->{running}) {
        if ($stop_accepting && scalar(keys %conns) == 0) {
            last;
        }

        my $rout = $rin;
        my $wout = $win;
        my $nready = select($rout, $wout, undef, 0.25);

        if (!defined($nready) || $nready < 0) {
            my $err = 0 + $!;
            next if $err == EINTR;
            last unless $self->{running};
            next;
        }

        my $now = Time::HiRes::time();

        # 1. Accept pending incoming connections
        if (!$stop_accepting && vec($rout, $srv_fd, 1)) {
            while (1) {
                my $client = $srv->accept();
                if (!defined $client) {
                    my $err = 0 + $!;
                    last if $err == EAGAIN || $err == EINTR || $err == 0;
                    last;
                }
                $client->blocking(0);
                _try_tcp_nodelay($client);
                my $cfd = fileno($client);
                if (!defined $cfd || $cfd < 0) {
                    close($client);
                    next;
                }
                $conns{$cfd} = {
                    sock              => $client,
                    fd                => $cfd,
                    rbuf              => '',
                    wbuf              => '',
                    close_after_write => 0,
                    last_active       => $now,
                };
                vec($rin, $cfd, 1) = 1;
            }
        }

        # 2. Service readable and writable client sockets
        my @fds = keys %conns;
        for my $fd (@fds) {
            my $c = $conns{$fd};
            next unless $c;

            # Flush writable buffers first
            if (vec($wout, $fd, 1)) {
                next unless $flush_conn->($c);
            }

            # Read incoming bytes
            if (vec($rout, $fd, 1)) {
                my $closed_eof = 0;
                while (1) {
                    my $chunk = '';
                    my $n = sysread($c->{sock}, $chunk, $READ_CHUNK_BYTES);
                    if (defined $n) {
                        if ($n == 0) {
                            $closed_eof = 1;
                            last;
                        }
                        $c->{rbuf} .= $chunk;
                        $c->{last_active} = $now;
                        last if length($c->{rbuf}) > ($MAX_HEADER_BYTES + $MAX_BODY_BYTES + 1024);
                    } else {
                        my $err = 0 + $!;
                        if ($err == EAGAIN || $err == EINTR) {
                            last;
                        }
                        $closed_eof = 1;
                        last;
                    }
                }

                # Parse and dispatch all complete pipelined/keep-alive requests in rbuf
                while ($conns{$fd} && !$c->{close_after_write}) {
                    my $t0  = Time::HiRes::time();
                    my $req = _try_parse_request($c);
                    last unless defined $req;

                    my ($status, $hdrs, $body, $keep_alive);
                    if ($req->{error}) {
                        $status     = $req->{error};
                        $hdrs       = [ 'Content-Type' => 'text/plain; charset=utf-8' ];
                        $body       = $req->{message} . "\n";
                        $keep_alive = 0;
                    } else {
                        my $res = eval { $self->{handler}->($req) };
                        if ($@ || ref($res) ne 'ARRAY') {
                            $status     = 500;
                            $hdrs       = [ 'Content-Type' => 'text/plain; charset=utf-8' ];
                            $body       = "Internal Server Error\n";
                            $keep_alive = 0;
                        } else {
                            ($status, $hdrs, $body) = @$res;
                            $keep_alive = $req->{keep_alive};
                        }
                    }

                    $self->{served}++;
                    if ($self->{max_requests} > 0 && $self->{served} >= $self->{max_requests}) {
                        $keep_alive     = 0;
                        $stop_accepting = 1;
                        vec($rin, $srv_fd, 1) = 0;
                    }

                    my $render_us = (Time::HiRes::time() - $t0) * 1_000_000;
                    $render_us = 1 if $render_us < 1;

                    $c->{wbuf} .= _format_response($status, $hdrs, $body, $keep_alive, $render_us);
                    $c->{close_after_write} = 1 unless $keep_alive;
                    last unless $flush_conn->($c);
                }

                if ($closed_eof && $conns{$fd}) {
                    if (length($c->{wbuf}) == 0) {
                        $close_conn->($fd);
                    } else {
                        $c->{close_after_write} = 1;
                        vec($rin, $fd, 1) = 0;
                    }
                }
            }
        }

        # 3. Reap idle connections periodically
        if ($now - $last_reap >= 1.0) {
            $last_reap = $now;
            my $cutoff = $now - $self->{idle_timeout};
            for my $fd (keys %conns) {
                my $c = $conns{$fd};
                next unless $c;
                if ($c->{last_active} < $cutoff && length($c->{wbuf}) == 0) {
                    $close_conn->($fd);
                }
            }
        }
    }

    for my $fd (keys %conns) {
        $close_conn->($fd);
    }
    eval { close($srv) };
    $self->{server_sock} = undef;
    return $self->{served};
}

1;
