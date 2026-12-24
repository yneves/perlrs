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
    501 => 'Not Implemented',
);

my $MAX_HEADER_BYTES = 32768;
my $MAX_BODY_BYTES   = 1048576;
my $IDLE_TIMEOUT_SEC = 30;
my $MAX_CONNS        = 256;

my $EMPTY_HASH = {};

sub new {
    my ($class, %args) = @_;
    my $self = {
        host         => defined $args{host} ? $args{host} : '127.0.0.1',
        port         => defined $args{port} ? $args{port} : 8083,
        handler      => $args{handler} || die("BugMill::HTTP requires handler"),
        max_requests => defined $args{max_requests} ? int($args{max_requests}) : 0,
        idle_timeout => defined $args{idle_timeout} ? $args{idle_timeout} : $IDLE_TIMEOUT_SEC,
        lazy_query   => $args{lazy_query} ? 1 : 0,
        listen_sock  => undef,
        listen_fd    => undef,
        conns        => {},
        fd_list      => [],
        fds_dirty    => 0,
        rin          => '',
        win          => '',
        win_cnt      => 0,
        total_reqs   => 0,
        stop         => 0,
        last_sweep   => time(),
        _get_req     => {
            method     => 'GET',
            target     => '/',
            path       => '/',
            query_str  => '',
            query      => $EMPTY_HASH,
            http_ver   => '1.1',
            headers    => $EMPTY_HASH,
            body       => '',
            form       => $EMPTY_HASH,
            json       => undef,
            json_error => undef,
        },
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
    $s =~ tr/+/ / if index($s, '+') >= 0;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg if index($s, '%') >= 0;
    return $s;
}

sub parse_query {
    my ($qs) = @_;
    my %out;
    return \%out unless defined $qs && length($qs);
    if (index($qs, '&') < 0) {
        my $eq = index($qs, '=');
        my ($k, $v);
        if ($eq >= 0) {
            $k = substr($qs, 0, $eq);
            $v = substr($qs, $eq + 1);
        } else {
            $k = $qs;
            $v = '';
        }
        $k = url_decode($k) if index($k, '+') >= 0 || index($k, '%') >= 0;
        $v = url_decode($v) if index($v, '+') >= 0 || index($v, '%') >= 0;
        $out{$k} = $v if length($k);
        return \%out;
    }
    for my $pair (split /&/, $qs) {
        next unless length($pair);
        my $eq = index($pair, '=');
        my ($k, $v);
        if ($eq >= 0) {
            $k = substr($pair, 0, $eq);
            $v = substr($pair, $eq + 1);
        } else {
            $k = $pair;
            $v = '';
        }
        $k = url_decode($k) if index($k, '+') >= 0 || index($k, '%') >= 0;
        $v = url_decode($v) if index($v, '+') >= 0 || index($v, '%') >= 0;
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
    $self->{win_cnt}     = 0;
    $self->{fd_list}     = [];
    $self->{fds_dirty}   = 0;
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
    $self->{rin}       = '';
    $self->{win}       = '';
    $self->{win_cnt}   = 0;
    $self->{fd_list}   = [];
    $self->{fds_dirty} = 0;
}

sub _close_conn {
    my ($self, $fd) = @_;
    my $c = delete $self->{conns}{$fd};
    return unless $c;
    vec($self->{rin}, $fd, 1) = 0;
    if ($c->{in_win}) {
        $c->{in_win} = 0;
        vec($self->{win}, $fd, 1) = 0;
        $self->{win_cnt}-- if $self->{win_cnt} > 0;
    }
    $self->{fds_dirty} = 1;
    eval { close($c->{sock}); };
}

sub _accept_pending {
    my ($self, $now) = @_;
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
            in_win      => 0,
            close_after => 0,
            last_active => defined $now ? $now : $self->{last_sweep},
            reqs        => 0,
        };
        vec($self->{rin}, $cfd, 1) = 1;
        $self->{fds_dirty} = 1;
    }
}

sub _build_wire {
    my ($resp, $keep_alive) = @_;
    my $status = $resp->{status} || 200;
    my $reason = $STATUS_TEXT{$status} || 'Unknown';
    my $body   = defined $resp->{body} ? $resp->{body} : '';
    my $ctype  = $resp->{content_type} || 'text/plain; charset=utf-8';
    my $conn_h = $keep_alive ? 'keep-alive' : 'close';
    my $blen   = length($body);

    my $hdr = "HTTP/1.1 $status $reason\r\n"
            . "Server: BugMill/2.16\r\n"
            . "Content-Type: $ctype\r\n"
            . "Content-Length: $blen\r\n"
            . "Connection: $conn_h\r\n";

    my $extra = $resp->{headers};
    if ($extra && ref($extra) eq 'HASH' && scalar(keys %$extra)) {
        for my $k (sort keys %$extra) {
            my $v = $extra->{$k};
            next unless defined $v;
            $v =~ s/[\r\n]+/ /g if index($v, "\r") >= 0 || index($v, "\n") >= 0;
            $hdr .= "$k: $v\r\n";
        }
    }
    return $hdr . "\r\n" . $body;
}

sub _queue_response {
    my ($self, $c, $resp, $keep_alive, $now) = @_;
    my $wire;
    if ($keep_alive) {
        $wire = $resp->{_wire_ka};
        if (!defined $wire) {
            $wire = _build_wire($resp, 1);
            $resp->{_wire_ka} = $wire if $resp->{_cacheable};
        }
    } else {
        $wire = $resp->{_wire_close};
        if (!defined $wire) {
            $wire = _build_wire($resp, 0);
            $resp->{_wire_close} = $wire if $resp->{_cacheable};
        }
    }

    # Fast-path single-buffer coalesced syswrite inline when no backlog exists
    if ($c->{wbuf} eq '') {
        my $wlen = length($wire);
        my $n = syswrite($c->{sock}, $wire, $wlen, 0);
        if (defined $n && $n == $wlen) {
            $c->{last_active} = $now if defined $now;
            if (!$keep_alive) {
                $self->_close_conn($c->{fd});
            }
            return;
        }
        my $fd = $c->{fd};
        if (defined $n && $n > 0) {
            $c->{wbuf} = $wire;
            $c->{woff} = $n;
            $c->{last_active} = $now if defined $now;
            $c->{close_after} = 1 if !$keep_alive;
            if (!$c->{in_win}) {
                $c->{in_win} = 1;
                vec($self->{win}, $fd, 1) = 1;
                $self->{win_cnt}++;
            }
            return;
        }
        if (!defined $n && ($! == EAGAIN || $! == EINTR)) {
            $c->{wbuf} = $wire;
            $c->{woff} = 0;
            $c->{close_after} = 1 if !$keep_alive;
            if (!$c->{in_win}) {
                $c->{in_win} = 1;
                vec($self->{win}, $fd, 1) = 1;
                $self->{win_cnt}++;
            }
            return;
        }
        $self->_close_conn($fd);
        return;
    }

    if ($c->{woff} > 0 && $c->{woff} >= length($c->{wbuf})) {
        $c->{wbuf} = $wire;
        $c->{woff} = 0;
    } else {
        $c->{wbuf} .= $wire;
    }

    if (!$keep_alive) {
        $c->{close_after} = 1;
    }

    $self->_flush_conn($c, $now);
}

sub _flush_conn {
    my ($self, $c, $now) = @_;
    my $fd = $c->{fd};
    my $total = length($c->{wbuf});
    while ($c->{woff} < $total) {
        my $rem = $total - $c->{woff};
        my $n = syswrite($c->{sock}, $c->{wbuf}, $rem, $c->{woff});
        if (defined $n && $n > 0) {
            $c->{woff} += $n;
            $c->{last_active} = $now if defined $now;
        } elsif (!defined $n) {
            if ($! == EAGAIN || $! == EINTR) {
                if (!$c->{in_win}) {
                    $c->{in_win} = 1;
                    vec($self->{win}, $fd, 1) = 1;
                    $self->{win_cnt}++;
                }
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
    if ($c->{in_win}) {
        $c->{in_win} = 0;
        vec($self->{win}, $fd, 1) = 0;
        $self->{win_cnt}-- if $self->{win_cnt} > 0;
    }
    if ($c->{close_after}) {
        $self->_close_conn($fd);
        return 1;
    }
    return 1;
}

sub _process_buffer {
    my ($self, $c, $now) = @_;
    my $fd         = $c->{fd};
    my $conns      = $self->{conns};
    my $handler    = $self->{handler};
    my $lazy_query = $self->{lazy_query};
    my $max_reqs   = $self->{max_requests};
    my $get_req    = $self->{_get_req};

    while (exists $conns->{$fd}) {
        my $rbuf     = $c->{rbuf};
        my $rbuf_len = length($rbuf);
        return if $rbuf_len == 0;

        my $hdr_end = index($rbuf, "\r\n\r\n");
        if ($hdr_end < 0) {
            if ($rbuf_len > $MAX_HEADER_BYTES) {
                $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Header too large\n"), 0, $now);
            }
            return;
        }
        if ($hdr_end > $MAX_HEADER_BYTES) {
            $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Header too large\n"), 0, $now);
            return;
        }

        my $rl_end = index($rbuf, "\r\n");
        my $sp1    = index($rbuf, ' ');
        if ($sp1 <= 0 || $sp1 >= $rl_end) {
            $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Malformed request line\n"), 0, $now);
            return;
        }
        my $method = substr($rbuf, 0, $sp1);
        my $sp2    = index($rbuf, ' ', $sp1 + 1);
        if ($sp2 <= $sp1 + 1 || $sp2 >= $rl_end) {
            $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Malformed request line\n"), 0, $now);
            return;
        }
        my $target  = substr($rbuf, $sp1 + 1, $sp2 - $sp1 - 1);
        my $ver_str = substr($rbuf, $sp2 + 1, $rl_end - $sp2 - 1);
        my $http_ver;
        if ($ver_str eq 'HTTP/1.1') {
            $http_ver = '1.1';
        } elsif ($ver_str eq 'HTTP/1.0') {
            $http_ver = '1.0';
        } else {
            $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Malformed request line\n"), 0, $now);
            return;
        }

        # Ultra-fast zero-regex, zero-header-split path for simple GET requests
        if ($method eq 'GET') {
            my $is_simple_get = 1;
            my $keep_alive;
            if ($rl_end < $hdr_end) {
                # Case-insensitive check for Content-Length or Transfer-Encoding on GET fast path
                my $hdr_lc = lc(substr($rbuf, $rl_end, $hdr_end - $rl_end));
                if (index($hdr_lc, "\r\ncontent-length:") >= 0
                    || index($hdr_lc, "\r\ntransfer-encoding:") >= 0)
                {
                    $is_simple_get = 0;
                } else {
                    my $ka_pos = ($http_ver eq '1.1') ? index($rbuf, "\r\nConnection: keep-alive\r\n", $rl_end) : -1;
                    if ($ka_pos >= 0 && $ka_pos < $hdr_end) {
                        $keep_alive = 1;
                    } else {
                        my $cpos = index($hdr_lc, "\r\nconnection:");
                        if ($cpos >= 0) {
                            my $vstart = $cpos + 13;
                            my $vend   = index($hdr_lc, "\r\n", $vstart);
                            my $cval   = ($vend >= 0)
                                ? substr($hdr_lc, $vstart, $vend - $vstart)
                                : substr($hdr_lc, $vstart);
                            $keep_alive = ($http_ver eq '1.1')
                                ? (index($cval, 'close') >= 0 ? 0 : 1)
                                : (index($cval, 'keep-alive') >= 0 ? 1 : 0);
                        } else {
                            $keep_alive = ($http_ver eq '1.1') ? 1 : 0;
                        }
                    }
                }
            } else {
                $keep_alive = ($http_ver eq '1.1') ? 1 : 0;
            }

            if ($is_simple_get) {
                my $need = $hdr_end + 4;
                if ($rbuf_len == $need) {
                    $c->{rbuf} = '';
                } else {
                    $c->{rbuf} = substr($rbuf, $need);
                }

                my $qpos = index($target, '?');
                my ($path, $qs);
                if ($qpos >= 0) {
                    $path = substr($target, 0, $qpos);
                    $qs   = substr($target, $qpos + 1);
                } else {
                    $path = $target;
                    $qs   = '';
                }
                $path = '/' unless length($path);

                $self->{total_reqs}++;
                $c->{reqs}++;
                if ($max_reqs > 0 && $self->{total_reqs} >= $max_reqs) {
                    $keep_alive = 0;
                    $self->{stop} = 1;
                }

                $get_req->{target}    = $target;
                $get_req->{path}      = $path;
                $get_req->{query_str} = $qs;
                $get_req->{query}     = ($qs eq '') ? $EMPTY_HASH : ($lazy_query ? undef : parse_query($qs));
                $get_req->{http_ver}  = $http_ver;

                my $resp = eval { $handler->($get_req) };
                if ($@ || !ref($resp)) {
                    my $err = $@ || 'Handler returned empty response';
                    $resp = http_response(500, 'text/plain; charset=utf-8', "Internal Server Error: $err\n");
                }

                $self->_queue_response($c, $resp, $keep_alive, $now);
                last if !$keep_alive;
                next;
            }
        }

        # Full header + Content-Length + JSON/form body parser for POST / non-simple requests
        my %headers;
        if ($rl_end < $hdr_end) {
            my $hdr_rest = substr($rbuf, $rl_end + 2, $hdr_end - $rl_end - 2);
            for my $line (split /\r\n/, $hdr_rest) {
                my $colon = index($line, ':');
                next if $colon <= 0;
                my $hk = lc(substr($line, 0, $colon));
                my $hv = substr($line, $colon + 1);
                $hv =~ s/^\s+//;
                $hv =~ s/\s+$//;
                $headers{$hk} = $hv;
            }
        }

        if (exists $headers{'transfer-encoding'}) {
            $c->{rbuf} = '';
            $self->_queue_response($c, http_response(501, 'text/plain; charset=utf-8', "Transfer-Encoding Not Implemented\n"), 0, $now);
            return;
        }

        my $clen = 0;
        if (defined $headers{'content-length'}) {
            if ($headers{'content-length'} !~ /^\d+$/) {
                $self->_queue_response($c, http_response(400, 'text/plain; charset=utf-8', "Invalid Content-Length\n"), 0, $now);
                return;
            }
            $clen = int($headers{'content-length'});
            if ($clen > $MAX_BODY_BYTES) {
                $self->_queue_response($c, http_response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0, $now);
                return;
            }
        }

        my $need = $hdr_end + 4 + $clen;
        return if $rbuf_len < $need;

        my $body = $clen > 0 ? substr($rbuf, $hdr_end + 4, $clen) : '';
        if ($rbuf_len == $need) {
            $c->{rbuf} = '';
        } else {
            $c->{rbuf} = substr($rbuf, $need);
        }

        my $qpos = index($target, '?');
        my ($path, $qs);
        if ($qpos >= 0) {
            $path = substr($target, 0, $qpos);
            $qs   = substr($target, $qpos + 1);
        } else {
            $path = $target;
            $qs   = '';
        }
        $path = '/' unless length($path);

        my $query = ($qs eq '') ? {} : parse_query($qs);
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
        if ($max_reqs > 0 && $self->{total_reqs} >= $max_reqs) {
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

        my $resp = eval { $handler->($req) };
        if ($@ || !ref($resp)) {
            my $err = $@ || 'Handler returned empty response';
            $resp = http_response(500, 'text/plain; charset=utf-8', "Internal Server Error: $err\n");
        }

        $self->_queue_response($c, $resp, $keep_alive, $now);
        last if !$keep_alive;
    }
}

sub tick {
    my ($self, $timeout) = @_;
    $timeout = 0.05 unless defined $timeout;

    my $rout    = $self->{rin};
    my $has_win = $self->{win_cnt} > 0 ? 1 : 0;
    my $wout;
    my $n;
    if ($has_win) {
        $wout = $self->{win};
        $n = select($rout, $wout, undef, $timeout);
    } else {
        $n = select($rout, undef, undef, $timeout);
    }
    if (!defined $n || $n < 0) {
        return 0 if $! == EINTR;
        return 0;
    }

    # Call Time::HiRes::time() at most once per select() tick
    my $now = time();

    if ($n > 0) {
        my $rem = $n;
        my $lfd = $self->{listen_fd};
        if (defined $lfd && vec($rout, $lfd, 1)) {
            $self->_accept_pending($now);
            $rem--;
        }

        if ($rem > 0) {
            my $conns = $self->{conns};
            if ($self->{fds_dirty}) {
                $self->{fd_list}   = [ keys %$conns ];
                $self->{fds_dirty} = 0;
            }
            my $fds = $self->{fd_list};
            for my $fd (@$fds) {
                my $c = $conns->{$fd};
                next unless $c;
                if (vec($rout, $fd, 1)) {
                    $rem--;
                    my $chunk = '';
                    my $r = sysread($c->{sock}, $chunk, 16384);
                    if (defined $r && $r > 0) {
                        if ($c->{rbuf} eq '') {
                            $c->{rbuf} = $chunk;
                        } else {
                            $c->{rbuf} .= $chunk;
                        }
                        $c->{last_active} = $now;
                        $self->_process_buffer($c, $now);
                    } elsif (defined $r && $r == 0) {
                        if ($c->{woff} < length($c->{wbuf})) {
                            $c->{close_after} = 1;
                            vec($self->{rin}, $fd, 1) = 0;
                        } else {
                            $self->_close_conn($fd);
                        }
                        last if $rem <= 0 && !$has_win;
                        next;
                    } else {
                        if ($! != EAGAIN && $! != EINTR) {
                            $self->_close_conn($fd);
                            last if $rem <= 0 && !$has_win;
                            next;
                        }
                    }
                    last if $rem <= 0 && !$has_win;
                }
                if ($has_win) {
                    $c = $conns->{$fd};
                    next unless $c;
                    if (vec($wout, $fd, 1)) {
                        $rem--;
                        $self->_flush_conn($c, $now);
                        last if $rem <= 0;
                    }
                }
            }
        }
    }

    # Periodic idle connection sweep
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
