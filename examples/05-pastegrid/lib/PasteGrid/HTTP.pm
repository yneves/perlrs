package PasteGrid::HTTP;

use strict;
use warnings;

use IO::Socket::INET;
use Socket;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(encode_json decode_json);
use Time::HiRes ();

use constant {
    MAX_HEADER_BYTES => 16384,
    MAX_BODY_BYTES   => 1048576,
    READ_CHUNK       => 16384,
    IDLE_TIMEOUT_SEC => 30,
    DEFAULT_RING_CAP => 512,
};

my %STATUS_TEXT = (
    200 => 'OK',
    201 => 'Created',
    204 => 'No Content',
    301 => 'Moved Permanently',
    302 => 'Found',
    303 => 'See Other',
    304 => 'Not Modified',
    400 => 'Bad Request',
    403 => 'Forbidden',
    404 => 'Not Found',
    405 => 'Method Not Allowed',
    410 => 'Gone',
    413 => 'Payload Too Large',
    500 => 'Internal Server Error',
    501 => 'Not Implemented',
    503 => 'Service Unavailable',
);

my @LAT_BUCKET_LABELS = (
    '<0.5ms',
    '0.5-1ms',
    '1-2ms',
    '2-5ms',
    '5-10ms',
    '>10ms',
);

# 100-bin sliding HDR histogram lookup table (0..49: 10us, 50..74: 100us, 75..98: 1ms, 99: >=27ms)
my @HDR_BIN_MS;
for my $i (0 .. 49) { $HDR_BIN_MS[$i] = ($i * 10) / 1000.0; }
for my $i (50 .. 74) { $HDR_BIN_MS[$i] = (500 + ($i - 50) * 100) / 1000.0; }
for my $i (75 .. 98) { $HDR_BIN_MS[$i] = 3.0 + ($i - 75); }
$HDR_BIN_MS[99] = 27.0;

my $EMPTY_HASH = {};

sub build_keepalive_wire {
    my ($status, $resp_ctype, $resp_body, $extra_hdrs) = @_;
    $status     ||= 200;
    $resp_ctype ||= 'text/plain; charset=utf-8';
    $resp_body    = '' unless defined $resp_body;
    my $status_text = $STATUS_TEXT{$status} || 'OK';
    my $body_len    = length($resp_body);
    if (!defined $extra_hdrs) {
        return "HTTP/1.1 $status $status_text\r\n"
             . "Content-Type: $resp_ctype\r\n"
             . "Content-Length: $body_len\r\n"
             . "Connection: keep-alive\r\n"
             . "X-Powered-By: PasteGrid/1.0\r\n\r\n"
             . $resp_body;
    }
    my $head = "HTTP/1.1 $status $status_text\r\n"
             . "Content-Type: $resp_ctype\r\n"
             . "Content-Length: $body_len\r\n"
             . "Connection: keep-alive\r\n"
             . "X-Powered-By: PasteGrid/1.0\r\n";
    for my $hk (sort keys %$extra_hdrs) {
        $head .= "$hk: $extra_hdrs->{$hk}\r\n";
    }
    return $head . "\r\n" . $resp_body;
}

sub new {
    my ($class, %args) = @_;
    my $ring_cap = $args{ring_capacity} || DEFAULT_RING_CAP;
    $ring_cap = 16 if $ring_cap < 16;

    my $self = bless {
        host             => defined $args{host} ? $args{host} : '127.0.0.1',
        port             => defined $args{port} ? $args{port} : 8085,
        handler          => $args{handler} || sub { return [404, 'text/plain', 'Not Found'] },
        route_normalizer => $args{route_normalizer} || sub {
            my ($m, $p) = @_;
            return "$m $p";
        },
        max_requests     => $args{max_requests} || 0,
        server_sock      => undef,
        actual_port      => undef,
        stop_flag        => 0,
        conns            => {},
        fd_list          => [],
        fds_dirty        => 0,
        pending_writes   => 0,
        _get_req         => {
            method       => 'GET',
            target       => '/',
            path         => '/',
            query_string => '',
            query        => $EMPTY_HASH,
            http_version => '1.1',
            headers      => $EMPTY_HASH,
            body         => '',
            keep_alive   => 1,
        },

        # Fixed-size ring-buffer telemetry (zero unbounded memory growth)
        started_at       => Time::HiRes::time(),
        total_requests   => 0,
        total_bytes      => 0,
        active_conns     => 0,
        peak_conns       => 0,
        status_counts    => {},
        route_counts     => {},
        route_lat_sum    => {},
        route_lat_max    => {},
        lat_buckets      => [0, 0, 0, 0, 0, 0],

        ring_cap         => $ring_cap,
        ring_head        => 0,
        ring_filled      => 0,
        ring_ts          => [],
        ring_method      => [],
        ring_path        => [],
        ring_route       => [],
        ring_status      => [],
        ring_lat_ms      => [],
        ring_lat_us      => [],
        ring_hdr_bin     => [],
        ring_hdr_bins    => [(0) x 100],
        ring_us_sum      => 0,
        ring_bytes       => [],
    }, $class;

    return $self;
}

sub listen {
    my ($self) = @_;
    return $self->{server_sock} if defined $self->{server_sock};

    $SIG{PIPE} = 'IGNORE';

    my $srv = IO::Socket::INET->new(
        LocalAddr => $self->{host},
        LocalPort => $self->{port},
        Proto     => 'tcp',
        Listen    => 128,
        ReuseAddr => 1,
    ) or die "PasteGrid::HTTP cannot bind $self->{host}:$self->{port}: $!\n";

    $srv->blocking(0);
    $self->{server_sock} = $srv;
    $self->{actual_port} = $srv->sockport();
    return $srv;
}

sub port {
    my ($self) = @_;
    return $self->{actual_port};
}

sub server_socket {
    my ($self) = @_;
    return $self->{server_sock};
}

sub stop {
    my ($self) = @_;
    $self->{stop_flag} = 1;
}

sub close_server {
    my ($self) = @_;
    if (defined $self->{server_sock}) {
        close($self->{server_sock});
        $self->{server_sock} = undef;
    }
    my $conns = $self->{conns};
    for my $fd (keys %$conns) {
        my $c = delete $conns->{$fd};
        close($c->{sock}) if $c && defined $c->{sock};
    }
    $self->{active_conns}   = 0;
    $self->{pending_writes} = 0;
}

sub run {
    my ($self) = @_;
    $self->listen() unless defined $self->{server_sock};
    $SIG{PIPE} = 'IGNORE';

    my $srv     = $self->{server_sock};
    my $srv_fd  = fileno($srv);
    my $conns   = $self->{conns};
    my $max_req = $self->{max_requests};

    my $rbits = '';
    my $wbits = '';
    vec($rbits, $srv_fd, 1) = 1;

    my $last_sweep = int(time());

    while (!$self->{stop_flag}) {
        # Exit cleanly once max_requests reached AND all queued responses flushed
        if ($max_req > 0 && $self->{total_requests} >= $max_req) {
            last unless $self->{pending_writes} > 0;
        }

        my $rin = $rbits;
        my ($nfound, $win);
        if ($self->{pending_writes} > 0) {
            $win = $wbits;
            $nfound = select($rin, $win, undef, 0.25);
        } else {
            $nfound = select($rin, undef, undef, 0.25);
        }

        if (!defined $nfound || $nfound < 0) {
            next if $! == EINTR;
            last;
        }

        my $now_int;
        if ($nfound > 0) {
            my $t_cur = Time::HiRes::time();
            $now_int  = int($t_cur);
            my $rem   = $nfound;

            # Accept new connections (unless we already hit max_requests)
            if (vec($rin, $srv_fd, 1)) {
                $rem--;
                while (1) {
                    if ($max_req > 0 && $self->{total_requests} >= $max_req) {
                        last;
                    }
                    my $cli = $srv->accept();
                    last unless defined $cli;
                    $cli->blocking(0);
                    eval { setsockopt($cli, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), pack('I', 1)); };
                    my $cfd = fileno($cli);
                    if (!defined $cfd || $cfd < 0) {
                        close($cli);
                        next;
                    }
                    $conns->{$cfd} = {
                        sock        => $cli,
                        fd          => $cfd,
                        rbuf        => '',
                        wbuf        => '',
                        woff        => 0,
                        wqueued     => 0,
                        close_after => 0,
                        last_active => $now_int,
                        req_count   => 0,
                    };
                    vec($rbits, $cfd, 1) = 1;
                    $self->{fds_dirty} = 1;
                    $self->{active_conns}++;
                    if ($self->{active_conns} > $self->{peak_conns}) {
                        $self->{peak_conns} = $self->{active_conns};
                    }
                }
            }

            if ($rem > 0) {
                if ($self->{fds_dirty}) {
                    $self->{fd_list}   = [ keys %$conns ];
                    $self->{fds_dirty} = 0;
                }
                # Process ready client descriptors
                my $has_writes = $self->{pending_writes} > 0;
                my $fds = $self->{fd_list};
                for my $fd (@$fds) {
                    my $c = $conns->{$fd};
                    next unless defined $c;

                    # Writable first to drain queued responses quickly
                    if ($has_writes && $c->{wqueued} && vec($win, $fd, 1)) {
                        $rem--;
                        $self->_flush_write($c, \$rbits, \$wbits);
                        if (!exists $conns->{$fd}) {
                            last if $rem <= 0;
                            next;
                        }
                    }

                    # Readable
                    if (vec($rin, $fd, 1)) {
                        $rem--;
                        $self->_handle_read($c, \$rbits, \$wbits, $now_int, \$t_cur);
                    }
                    last if $rem <= 0;
                }
            }
        } else {
            $now_int = int(time());
        }

        # Periodic idle connection sweep
        if ($now_int - $last_sweep >= 5) {
            $last_sweep = $now_int;
            for my $fd (keys %$conns) {
                my $c = $conns->{$fd};
                if ($now_int - $c->{last_active} > IDLE_TIMEOUT_SEC) {
                    $self->_drop_conn($c, \$rbits, \$wbits);
                }
            }
        }
    }

    $self->close_server();
    return $self->{total_requests};
}

sub _drop_conn {
    my ($self, $c, $rbits_ref, $wbits_ref) = @_;
    my $fd = $c->{fd};
    vec($$rbits_ref, $fd, 1) = 0;
    if ($c->{wqueued}) {
        vec($$wbits_ref, $fd, 1) = 0;
        $c->{wqueued} = 0;
        $self->{pending_writes}-- if $self->{pending_writes} > 0;
    }
    close($c->{sock}) if defined $c->{sock};
    delete $self->{conns}{$fd};
    $self->{fds_dirty} = 1;
    $self->{active_conns}-- if $self->{active_conns} > 0;
}

sub _flush_write {
    my ($self, $c, $rbits_ref, $wbits_ref) = @_;
    my $buf_len = length($c->{wbuf});
    while ($c->{woff} < $buf_len) {
        my $rem = $buf_len - $c->{woff};
        my $written = syswrite($c->{sock}, $c->{wbuf}, $rem, $c->{woff});
        if (!defined $written) {
            if ($! == EAGAIN || $! == EINTR) {
                if (!$c->{wqueued}) {
                    vec($$wbits_ref, $c->{fd}, 1) = 1;
                    $c->{wqueued} = 1;
                    $self->{pending_writes}++;
                }
                return;
            }
            $self->_drop_conn($c, $rbits_ref, $wbits_ref);
            return;
        }
        last if $written == 0;
        $c->{woff} += $written;
    }

    if ($c->{woff} >= $buf_len) {
        $c->{wbuf} = '';
        $c->{woff} = 0;
        if ($c->{wqueued}) {
            vec($$wbits_ref, $c->{fd}, 1) = 0;
            $c->{wqueued} = 0;
            $self->{pending_writes}-- if $self->{pending_writes} > 0;
        }
        if ($c->{close_after}) {
            $self->_drop_conn($c, $rbits_ref, $wbits_ref);
        }
    } elsif (!$c->{wqueued}) {
        vec($$wbits_ref, $c->{fd}, 1) = 1;
        $c->{wqueued} = 1;
        $self->{pending_writes}++;
    }
}

sub _handle_read {
    my ($self, $c, $rbits_ref, $wbits_ref, $now_int, $t_ref) = @_;
    my $chunk = '';
    my $n = sysread($c->{sock}, $chunk, READ_CHUNK);

    if (!defined $n) {
        return if $! == EAGAIN || $! == EINTR;
        $self->_drop_conn($c, $rbits_ref, $wbits_ref);
        return;
    }
    if ($n == 0) {
        # Peer closed write side
        if (length($c->{wbuf}) > $c->{woff}) {
            $c->{close_after} = 1;
            vec($$rbits_ref, $c->{fd}, 1) = 0;
        } else {
            $self->_drop_conn($c, $rbits_ref, $wbits_ref);
        }
        return;
    }

    my $rbuf = ($c->{rbuf} eq '') ? $chunk : ($c->{rbuf} . $chunk);
    $c->{last_active} = $now_int;

    my $handler = $self->{handler};
    my $norm    = $self->{route_normalizer};
    my $max_req = $self->{max_requests};

    # Drain all complete HTTP requests in buffer (supports keep-alive & pipelining)
    while (1) {
        my $hdr_end = index($rbuf, "\r\n\r\n");
        if ($hdr_end < 0) {
            if (length($rbuf) > MAX_HEADER_BYTES) {
                $c->{rbuf} = $rbuf;
                $self->_queue_raw_error($c, 400, 'Header Too Large', $rbits_ref, $wbits_ref);
                return;
            }
            last;
        }

        # Zero-regex request-line parse via index() + substr()
        my $eol = index($rbuf, "\r\n");
        my $sp1 = index($rbuf, ' ');
        if ($sp1 <= 0 || $sp1 >= $eol) {
            $c->{rbuf} = $rbuf;
            $self->_queue_raw_error($c, 400, 'Malformed Request Line', $rbits_ref, $wbits_ref);
            return;
        }
        my $sp2 = index($rbuf, ' ', $sp1 + 1);
        if ($sp2 <= $sp1 + 1 || $sp2 >= $eol) {
            $c->{rbuf} = $rbuf;
            $self->_queue_raw_error($c, 400, 'Malformed Request Line', $rbits_ref, $wbits_ref);
            return;
        }

        my $method  = substr($rbuf, 0, $sp1);
        my $target  = substr($rbuf, $sp1 + 1, $sp2 - $sp1 - 1);
        my $ver_str = substr($rbuf, $sp2 + 1, $eol - $sp2 - 1);
        if ($ver_str ne 'HTTP/1.1' && $ver_str ne 'HTTP/1.0') {
            $c->{rbuf} = $rbuf;
            $self->_queue_raw_error($c, 400, 'Malformed Request Line', $rbits_ref, $wbits_ref);
            return;
        }
        my $http_ver = ($ver_str eq 'HTTP/1.1') ? '1.1' : '1.0';

        my ($path, $qs, $query, $keep_alive, $req);
        my $use_fast_get = ($method eq 'GET' || $method eq 'HEAD') ? 1 : 0;
        my $hdr_lc;
        if ($use_fast_get && $hdr_end > $eol) {
            $hdr_lc = lc(substr($rbuf, $eol, $hdr_end - $eol));
            if (index($hdr_lc, "\r\ncontent-length:") >= 0
                || index($hdr_lc, "\r\ntransfer-encoding:") >= 0)
            {
                $use_fast_get = 0;
            }
        }

        if ($use_fast_get) {
            if (defined $hdr_lc) {
                my $lcpos = index($hdr_lc, "\r\nconnection:");
                if ($lcpos >= 0) {
                    my $vstart = $lcpos + 13;
                    my $vend   = index($hdr_lc, "\r\n", $vstart);
                    my $cval   = $vend >= 0 ? substr($hdr_lc, $vstart, $vend - $vstart) : substr($hdr_lc, $vstart);
                    $keep_alive = ($http_ver eq '1.1')
                        ? (index($cval, 'close') < 0 ? 1 : 0)
                        : (index($cval, 'keep-alive') >= 0 ? 1 : 0);
                } else {
                    $keep_alive = ($http_ver eq '1.1') ? 1 : 0;
                }
            } else {
                $keep_alive = ($http_ver eq '1.1') ? 1 : 0;
            }

            my $total_needed = $hdr_end + 4;
            if (length($rbuf) == $total_needed) {
                $rbuf = '';
            } else {
                substr($rbuf, 0, $total_needed, '');
            }

            # Split '?' via index(); skip parse_query when empty
            my $qpos = index($target, '?');
            if ($qpos >= 0) {
                $path  = substr($target, 0, $qpos);
                $qs    = substr($target, $qpos + 1);
                $query = (length($qs) > 0) ? parse_query($qs) : $EMPTY_HASH;
            } else {
                $path  = $target;
                $qs    = '';
                $query = $EMPTY_HASH;
            }

            if ($max_req > 0 && ($self->{total_requests} + 1) >= $max_req) {
                $keep_alive = 0;
            }

            $req = $self->{_get_req};
            $req->{method}       = $method;
            $req->{target}       = $target;
            $req->{path}         = $path;
            $req->{query_string} = $qs;
            $req->{query}        = $query;
            $req->{http_version} = $http_ver;
            $req->{keep_alive}   = $keep_alive;
        } else {
            # Full header + Content-Length + JSON/form body parsing for POST and other methods
            if ($method =~ tr/A-Z//c) {
                $c->{rbuf} = $rbuf;
                $self->_queue_raw_error($c, 400, 'Malformed Request Line', $rbits_ref, $wbits_ref);
                return;
            }

            my %headers;
            if ($hdr_end > $eol + 2) {
                my $hdr_block = substr($rbuf, $eol + 2, $hdr_end - $eol - 2);
                for my $line (split(/\r\n/, $hdr_block)) {
                    my $colon = index($line, ':');
                    next if $colon <= 0;
                    my $k = lc(substr($line, 0, $colon));
                    my $v = substr($line, $colon + 1);
                    $v =~ s/^\s+//;
                    $v =~ s/\s+$//;
                    $headers{$k} = $v;
                }
            }

            if (exists $headers{'transfer-encoding'}) {
                $c->{rbuf} = '';
                $self->_queue_raw_error($c, 501, 'Transfer-Encoding Not Implemented', $rbits_ref, $wbits_ref);
                return;
            }

            my $content_len = 0;
            if (exists $headers{'content-length'}) {
                if ($headers{'content-length'} !~ /^\d+$/) {
                    $c->{rbuf} = $rbuf;
                    $self->_queue_raw_error($c, 400, 'Invalid Content-Length', $rbits_ref, $wbits_ref);
                    return;
                }
                $content_len = int($headers{'content-length'});
                if ($content_len > MAX_BODY_BYTES) {
                    $c->{rbuf} = $rbuf;
                    $self->_queue_raw_error($c, 413, 'Payload Too Large', $rbits_ref, $wbits_ref);
                    return;
                }
            }

            my $total_needed = $hdr_end + 4 + $content_len;
            if (length($rbuf) < $total_needed) {
                last;
            }

            my $body = $content_len > 0 ? substr($rbuf, $hdr_end + 4, $content_len) : '';
            if (length($rbuf) == $total_needed) {
                $rbuf = '';
            } else {
                substr($rbuf, 0, $total_needed, '');
            }

            my $qpos = index($target, '?');
            if ($qpos >= 0) {
                $path  = substr($target, 0, $qpos);
                $qs    = substr($target, $qpos + 1);
                $query = (length($qs) > 0) ? parse_query($qs) : $EMPTY_HASH;
            } else {
                $path  = $target;
                $qs    = '';
                $query = $EMPTY_HASH;
            }

            my $conn_hdr = lc($headers{'connection'} || '');
            $keep_alive = ($http_ver eq '1.1')
                ? ($conn_hdr ne 'close')
                : ($conn_hdr eq 'keep-alive');

            if ($max_req > 0 && ($self->{total_requests} + 1) >= $max_req) {
                $keep_alive = 0;
            }

            $req = {
                method       => $method,
                target       => $target,
                path         => $path,
                query_string => $qs,
                query        => $query,
                http_version => $http_ver,
                headers      => \%headers,
                body         => $body,
                keep_alive   => $keep_alive,
            };

            my $ctype = lc($headers{'content-type'} || '');
            if ($content_len > 0) {
                if (index($ctype, 'application/json') >= 0) {
                    my $parsed = eval { decode_json($body) };
                    if (defined $parsed && ref($parsed) eq 'HASH') {
                        $req->{json} = $parsed;
                    }
                } elsif (index($ctype, 'application/x-www-form-urlencoded') >= 0) {
                    $req->{form} = parse_query($body);
                }
            }
        }

        my $res_ref;
        my $ok = eval {
            $res_ref = $handler->($req, $self);
            1;
        };

        my ($status, $wire_resp, $cached_route);
        if ($ok && ref($res_ref) eq 'ARRAY') {
            $status = $res_ref->[0] || 200;
            if ($keep_alive && $method eq 'GET' && defined $res_ref->[4]) {
                $wire_resp    = $res_ref->[4];
                $cached_route = $res_ref->[5];
            } else {
                my $resp_ctype  = $res_ref->[1] || 'text/plain; charset=utf-8';
                my $resp_body   = defined($res_ref->[2]) ? $res_ref->[2] : '';
                my $extra_hdrs  = $res_ref->[3];
                my $status_text = $STATUS_TEXT{$status} || 'OK';
                my $body_len    = length($resp_body);
                my $conn_val    = $keep_alive ? 'keep-alive' : 'close';

                my $head = "HTTP/1.1 $status $status_text\r\n"
                         . "Content-Type: $resp_ctype\r\n"
                         . "Content-Length: $body_len\r\n"
                         . "Connection: $conn_val\r\n"
                         . "X-Powered-By: PasteGrid/1.0\r\n";

                if (defined $extra_hdrs && ref($extra_hdrs) eq 'HASH') {
                    for my $hk (sort keys %$extra_hdrs) {
                        $head .= "$hk: $extra_hdrs->{$hk}\r\n";
                    }
                }
                $head .= "\r\n";
                $wire_resp = ($method eq 'HEAD') ? $head : ($head . $resp_body);
            }
        } else {
            my $err = $ok ? 'invalid handler response' : ($@ || 'Internal Server Error');
            $status = 500;
            my $resp_body = "500 Internal Server Error: $err\n";
            my $body_len  = length($resp_body);
            my $conn_val  = $keep_alive ? 'keep-alive' : 'close';
            my $head = "HTTP/1.1 500 Internal Server Error\r\n"
                     . "Content-Type: text/plain; charset=utf-8\r\n"
                     . "Content-Length: $body_len\r\n"
                     . "Connection: $conn_val\r\n"
                     . "X-Powered-By: PasteGrid/1.0\r\n\r\n";
            $wire_resp = ($method eq 'HEAD') ? $head : ($head . $resp_body);
        }

        my $wire_len = length($wire_resp);

        # Lightweight single-timestamp ring-buffer telemetry (never sorts on writes)
        my $t1 = Time::HiRes::time();
        my $lat_ms = ($t1 - $$t_ref) * 1000.0;
        $lat_ms = 0.0 if $lat_ms < 0.0;
        $$t_ref = $t1;
        my $route_key = defined($cached_route) ? $cached_route : $norm->($method, $path);
        $self->record_telemetry($method, $path, $route_key, $status, $lat_ms, $wire_len, $now_int);

        $c->{req_count}++;

        # Immediate coalesced single-buffer syswrite inline
        if ($c->{wbuf} eq '') {
            my $written = syswrite($c->{sock}, $wire_resp);
            if (defined $written && $written == $wire_len) {
                if (!$keep_alive) {
                    $c->{rbuf} = $rbuf;
                    $self->_drop_conn($c, $rbits_ref, $wbits_ref);
                    return;
                }
            } elsif (defined $written && $written > 0) {
                $c->{wbuf}        = $wire_resp;
                $c->{woff}        = $written;
                $c->{close_after} = 1 unless $keep_alive;
                if (!$c->{wqueued}) {
                    vec($$wbits_ref, $c->{fd}, 1) = 1;
                    $c->{wqueued} = 1;
                    $self->{pending_writes}++;
                }
                last unless $keep_alive;
            } elsif (!defined $written && ($! == EAGAIN || $! == EINTR)) {
                $c->{wbuf}        = $wire_resp;
                $c->{woff}        = 0;
                $c->{close_after} = 1 unless $keep_alive;
                if (!$c->{wqueued}) {
                    vec($$wbits_ref, $c->{fd}, 1) = 1;
                    $c->{wqueued} = 1;
                    $self->{pending_writes}++;
                }
                last unless $keep_alive;
            } else {
                $c->{rbuf} = $rbuf;
                $self->_drop_conn($c, $rbits_ref, $wbits_ref);
                return;
            }
        } else {
            $c->{wbuf} .= $wire_resp;
            $c->{close_after} = 1 unless $keep_alive;
            $self->_flush_write($c, $rbits_ref, $wbits_ref);
            return unless exists $self->{conns}{$c->{fd}};
            last if $c->{close_after};
        }

        last if $rbuf eq '';
    }

    $c->{rbuf} = $rbuf;
}

sub _queue_raw_error {
    my ($self, $c, $status, $msg, $rbits_ref, $wbits_ref) = @_;
    my $st = $STATUS_TEXT{$status} || 'Bad Request';
    my $body = "$status $st: $msg\n";
    my $len  = length($body);
    my $resp = "HTTP/1.1 $status $st\r\n"
             . "Content-Type: text/plain; charset=utf-8\r\n"
             . "Content-Length: $len\r\n"
             . "Connection: close\r\n\r\n"
             . $body;
    $c->{wbuf} .= $resp;
    $c->{close_after} = 1;
    $c->{rbuf} = '';
    $self->_flush_write($c, $rbits_ref, $wbits_ref);
}

# ---------------------------------------------------------------------------
# Fixed-Size Ring-Buffer Telemetry
# ---------------------------------------------------------------------------

sub record_telemetry {
    my ($self, $method, $path, $route_key, $status, $lat_ms, $bytes, $now_int) = @_;

    $self->{total_requests}++;
    $self->{total_bytes} += $bytes;
    $self->{status_counts}{$status}++;
    $self->{route_counts}{$route_key}++;
    $self->{route_lat_sum}{$route_key} += $lat_ms;
    my $rmax = $self->{route_lat_max};
    if (!defined $rmax->{$route_key} || $lat_ms > $rmax->{$route_key}) {
        $rmax->{$route_key} = $lat_ms;
    }

    # Latency histogram bucket
    my $b = $self->{lat_buckets};
    if    ($lat_ms < 0.5)  { $b->[0]++; }
    elsif ($lat_ms < 1.0)  { $b->[1]++; }
    elsif ($lat_ms < 2.0)  { $b->[2]++; }
    elsif ($lat_ms < 5.0)  { $b->[3]++; }
    elsif ($lat_ms < 10.0) { $b->[4]++; }
    else                   { $b->[5]++; }

    # O(1) sliding-window HDR bin & exact integer microsecond sum
    my $us = int($lat_ms * 1000.0 + 0.5);
    $us = 0 if $us < 0;
    my $hbin;
    if    ($us < 500)   { $hbin = int($us / 10); }
    elsif ($us < 3000)  { $hbin = 50 + int(($us - 500) / 100); }
    elsif ($us < 27000) { $hbin = 75 + int(($us - 3000) / 1000); }
    else                { $hbin = 99; }

    # Write into bounded circular ring buffer (O(1), fixed memory, zero sorting on write)
    my $idx = $self->{ring_head};
    my $cap = $self->{ring_cap};
    my $hdr_bins = $self->{ring_hdr_bins};
    if ($self->{ring_filled} == $cap) {
        $self->{ring_us_sum} -= $self->{ring_lat_us}[$idx];
        $hdr_bins->[$self->{ring_hdr_bin}[$idx]]--;
    } else {
        $self->{ring_filled}++;
    }
    $self->{ring_us_sum} += $us;
    $hdr_bins->[$hbin]++;

    $self->{ring_ts}[$idx]      = defined($now_int) ? $now_int : int(time());
    $self->{ring_method}[$idx]  = $method;
    $self->{ring_path}[$idx]    = $path;
    $self->{ring_route}[$idx]   = $route_key;
    $self->{ring_status}[$idx]  = $status;
    $self->{ring_lat_ms}[$idx]  = $lat_ms;
    $self->{ring_lat_us}[$idx]  = $us;
    $self->{ring_hdr_bin}[$idx] = $hbin;
    $self->{ring_bytes}[$idx]   = $bytes;

    my $next_head = $idx + 1;
    $next_head = 0 if $next_head >= $cap;
    $self->{ring_head} = $next_head;
}

sub _ring_percentiles {
    my ($self) = @_;
    my $n = $self->{ring_filled};
    return (0, 0, 0, 0, 0, 0) unless $n > 0;

    my $bins = $self->{ring_hdr_bins};
    my $t50  = int(($n - 1) * 0.50);
    my $t95  = int(($n - 1) * 0.95);
    my $t99  = int(($n - 1) * 0.99);
    my ($acc, $min_b, $max_b, $b50, $b95, $b99) = (0, -1, 0, 0, 0, 0);

    for (my $i = 0; $i < 100; $i++) {
        my $c = $bins->[$i];
        next unless $c;
        $min_b = $i if $min_b < 0;
        $max_b = $i;
        my $prev = $acc;
        $acc += $c;
        $b50 = $i if $prev <= $t50 && $t50 < $acc;
        $b95 = $i if $prev <= $t95 && $t95 < $acc;
        $b99 = $i if $prev <= $t99 && $t99 < $acc;
    }

    my $avg_l = ($self->{ring_us_sum} / $n) / 1000.0;
    return (
        $min_b >= 0 ? $HDR_BIN_MS[$min_b] : 0,
        $HDR_BIN_MS[$b50],
        $HDR_BIN_MS[$b95],
        $HDR_BIN_MS[$b99],
        $HDR_BIN_MS[$max_b],
        $avg_l,
    );
}

sub stats_snapshot {
    my ($self, $recent_limit) = @_;
    $recent_limit ||= 15;

    my $now    = Time::HiRes::time();
    my $uptime = $now - $self->{started_at};
    $uptime    = 0.001 if $uptime < 0.001;

    my $filled = $self->{ring_filled};
    my $cap    = $self->{ring_cap};

    my ($min_l, $p50_l, $p95_l, $p99_l, $max_l, $avg_l) = $self->_ring_percentiles();

    # Build recent samples newest-first from ring buffer
    my @recent;
    my $take = $filled < $recent_limit ? $filled : $recent_limit;
    my $head = $self->{ring_head};
    my $r_ts = $self->{ring_ts};
    my $r_m  = $self->{ring_method};
    my $r_p  = $self->{ring_path};
    my $r_r  = $self->{ring_route};
    my $r_s  = $self->{ring_status};
    my $r_l  = $self->{ring_lat_ms};
    my $r_b  = $self->{ring_bytes};
    for (my $k = 0; $k < $take; $k++) {
        my $pos = $head - 1 - $k;
        $pos += $cap if $pos < 0;
        my $ts = $r_ts->[$pos];
        push @recent, {
            ts     => $ts,
            utc    => format_utc($ts),
            method => $r_m->[$pos],
            path   => $r_p->[$pos],
            route  => $r_r->[$pos],
            status => $r_s->[$pos],
            lat_ms => _round3($r_l->[$pos]),
            bytes  => $r_b->[$pos],
        };
    }

    my %route_avg;
    my %route_max;
    my $rc_ref   = $self->{route_counts};
    my $rsum_ref = $self->{route_lat_sum};
    my $rmax_ref = $self->{route_lat_max};
    for my $rk (keys %$rc_ref) {
        my $cnt = $rc_ref->{$rk} || 1;
        $route_avg{$rk} = _round3(($rsum_ref->{$rk} || 0) / $cnt);
        $route_max{$rk} = _round3($rmax_ref->{$rk} || 0);
    }

    my $lb = $self->{lat_buckets};
    my @buckets;
    for my $i (0 .. $#LAT_BUCKET_LABELS) {
        push @buckets, {
            label => $LAT_BUCKET_LABELS[$i],
            count => $lb->[$i] || 0,
        };
    }

    return {
        total_requests  => $self->{total_requests},
        bytes_served    => $self->{total_bytes},
        uptime_sec      => _round3($uptime),
        req_per_sec     => _round3($self->{total_requests} / $uptime),
        active_conns    => $self->{active_conns},
        peak_conns      => $self->{peak_conns},
        ring_capacity   => $cap,
        ring_filled     => $filled,
        latency_ms      => {
            min => _round3($min_l),
            p50 => _round3($p50_l),
            p95 => _round3($p95_l),
            p99 => _round3($p99_l),
            max => _round3($max_l),
            avg => _round3($avg_l),
        },
        latency_buckets => \@buckets,
        route_counts    => { %$rc_ref },
        route_avg_ms    => \%route_avg,
        route_max_ms    => \%route_max,
        status_counts   => { %{ $self->{status_counts} } },
        recent          => \@recent,
    };
}

sub _json_str {
    my ($s) = @_;
    return '""' unless defined $s;
    if ($s =~ /[\\"\x00-\x1f]/) {
        $s =~ s/\\/\\\\/g;
        $s =~ s/"/\\"/g;
        $s =~ s/\n/\\n/g;
        $s =~ s/\r/\\r/g;
        $s =~ s/\t/\\t/g;
        $s =~ s/([\x00-\x1f])/sprintf('\\u%04x', ord($1))/ge;
    }
    return '"' . $s . '"';
}

# Zero-JSON::PP direct serializer for /api/stats (zero intermediate recent hashrefs)
sub stats_json_parts {
    my ($self, $recent_limit) = @_;
    $recent_limit ||= 20;

    my $now    = Time::HiRes::time();
    my $uptime = $now - $self->{started_at};
    $uptime    = 0.001 if $uptime < 0.001;

    my $filled = $self->{ring_filled};
    my $cap    = $self->{ring_cap};
    my ($min_l, $p50_l, $p95_l, $p99_l, $max_l, $avg_l) = $self->_ring_percentiles();

    my $lat_json = '{"min":' . _round3($min_l)
                 . ',"p50":' . _round3($p50_l)
                 . ',"p95":' . _round3($p95_l)
                 . ',"p99":' . _round3($p99_l)
                 . ',"max":' . _round3($max_l)
                 . ',"avg":' . _round3($avg_l) . '}';

    my $rc_ref   = $self->{route_counts};
    my $rsum_ref = $self->{route_lat_sum};
    my $rmax_ref = $self->{route_lat_max};
    my $rk_cache = ($self->{_rk_json} ||= {});
    my $rc_json   = '{';
    my $ravg_json = '{';
    my $rmax_json = '{';
    my $first = 1;
    for my $rk (keys %$rc_ref) {
        my $cnt = $rc_ref->{$rk} || 0;
        my $k_j = $rk_cache->{$rk};
        if (!defined $k_j) {
            $k_j = _json_str($rk);
            $rk_cache->{$rk} = $k_j;
        }
        if (!$first) { $rc_json .= ','; $ravg_json .= ','; $rmax_json .= ','; }
        $first = 0;
        my $avg_v = ($rsum_ref->{$rk} || 0) / ($cnt || 1);
        my $max_v = $rmax_ref->{$rk} || 0;
        $rc_json   .= $k_j . ':' . $cnt;
        $ravg_json .= $k_j . ':' . (int($avg_v * 1000 + 0.5) / 1000);
        $rmax_json .= $k_j . ':' . (int($max_v * 1000 + 0.5) / 1000);
    }
    $rc_json .= '}'; $ravg_json .= '}'; $rmax_json .= '}';

    my $sc_ref  = $self->{status_counts};
    my $sc_json = '{';
    $first = 1;
    for my $sc (keys %$sc_ref) {
        $sc_json .= ',' unless $first;
        $first = 0;
        $sc_json .= '"' . $sc . '":' . ($sc_ref->{$sc} || 0);
    }
    $sc_json .= '}';

    my $lb = $self->{lat_buckets};
    my $b_json = '[{"label":"<0.5ms","count":' . ($lb->[0] || 0)
               . '},{"label":"0.5-1ms","count":' . ($lb->[1] || 0)
               . '},{"label":"1-2ms","count":' . ($lb->[2] || 0)
               . '},{"label":"2-5ms","count":' . ($lb->[3] || 0)
               . '},{"label":"5-10ms","count":' . ($lb->[4] || 0)
               . '},{"label":">10ms","count":' . ($lb->[5] || 0) . '}]';

    my $rec_json = '[';
    my $take = $filled < $recent_limit ? $filled : $recent_limit;
    my $head = $self->{ring_head};
    my $r_ts = $self->{ring_ts};
    my $r_m  = $self->{ring_method};
    my $r_p  = $self->{ring_path};
    my $r_r  = $self->{ring_route};
    my $r_s  = $self->{ring_status};
    my $r_l  = $self->{ring_lat_ms};
    my $r_b  = $self->{ring_bytes};
    my $pj_cache = ($self->{_pj_json} ||= {});
    my $last_ts  = -1;
    my $last_utc = '';
    for (my $k = 0; $k < $take; $k++) {
        my $pos = $head - 1 - $k;
        $pos += $cap if $pos < 0;
        my $ts = $r_ts->[$pos];
        if ($ts != $last_ts) {
            $last_ts  = $ts;
            $last_utc = format_utc($ts);
        }
        my $rk  = $r_r->[$pos];
        my $rkj = $rk_cache->{$rk};
        if (!defined $rkj) {
            $rkj = _json_str($rk);
            $rk_cache->{$rk} = $rkj;
        }
        my $p_s = $r_p->[$pos];
        my $p_j = $pj_cache->{$p_s};
        if (!defined $p_j) {
            $p_j = !($p_s =~ tr/\x00-\x1f\\"//)
                ? ('"' . $p_s . '"')
                : _json_str($p_s);
            if (scalar(keys %$pj_cache) < 256) {
                $pj_cache->{$p_s} = $p_j;
            }
        }
        my $lm = int($r_l->[$pos] * 1000 + 0.5) / 1000;
        my $m  = $r_m->[$pos];
        my $st = $r_s->[$pos];
        my $bt = $r_b->[$pos];
        $rec_json .= ',' if $k > 0;
        $rec_json .= "{\"ts\":$ts,\"utc\":\"$last_utc\",\"method\":\"$m\",\"path\":$p_j,\"route\":$rkj,\"status\":$st,\"lat_ms\":$lm,\"bytes\":$bt}";
    }
    $rec_json .= ']';

    my $total_req   = $self->{total_requests};
    my $total_bytes = $self->{total_bytes};
    my $tel_json = '{"total_requests":' . $total_req
                 . ',"bytes_served":' . $total_bytes
                 . ',"uptime_sec":' . _round3($uptime)
                 . ',"req_per_sec":' . _round3($total_req / $uptime)
                 . ',"active_conns":' . $self->{active_conns}
                 . ',"peak_conns":' . $self->{peak_conns}
                 . ',"ring_capacity":' . $cap
                 . ',"ring_filled":' . $filled
                 . ',"latency_ms":' . $lat_json
                 . ',"latency_buckets":' . $b_json
                 . ',"route_counts":' . $rc_json
                 . ',"route_avg_ms":' . $ravg_json
                 . ',"route_max_ms":' . $rmax_json
                 . ',"status_counts":' . $sc_json
                 . ',"recent":' . $rec_json . '}';

    return ($total_req, $total_bytes, $rc_json, $lat_json, $tel_json);
}

sub _round3 {
    my ($v) = @_;
    return 0 unless defined $v;
    return int($v * 1000 + ($v >= 0 ? 0.5 : -0.5)) / 1000;
}

# ---------------------------------------------------------------------------
# Pure-Perl HTTP & Time Utilities
# ---------------------------------------------------------------------------

sub url_decode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge if index($s, '%') >= 0;
    return $s;
}

sub parse_query {
    my ($qs) = @_;
    my %out;
    return \%out unless defined $qs && length($qs) > 0;
    for my $pair (split /&/, $qs) {
        next if $pair eq '';
        my $eq = index($pair, '=');
        if ($eq >= 0) {
            my $k = url_decode(substr($pair, 0, $eq));
            my $v = url_decode(substr($pair, $eq + 1));
            $out{$k} = $v;
        } else {
            $out{url_decode($pair)} = '';
        }
    }
    return \%out;
}

my $_LAST_UTC_EP  = -1;
my $_LAST_UTC_STR = '';

sub format_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    return $_LAST_UTC_STR if $epoch == $_LAST_UTC_EP;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    $_LAST_UTC_EP  = $epoch;
    $_LAST_UTC_STR = sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
    return $_LAST_UTC_STR;
}

my $_LAST_ISO_EP  = -1;
my $_LAST_ISO_STR = '';

sub format_iso_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    return $_LAST_ISO_STR if $epoch == $_LAST_ISO_EP;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    $_LAST_ISO_EP  = $epoch;
    $_LAST_ISO_STR = sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
    return $_LAST_ISO_STR;
}

sub escape_html {
    my ($s) = @_;
    return '' unless defined $s;
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

1;
