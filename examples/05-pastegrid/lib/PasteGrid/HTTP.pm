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
    $self->{active_conns} = 0;
}

sub run {
    my ($self) = @_;
    $self->listen() unless defined $self->{server_sock};
    $SIG{PIPE} = 'IGNORE';

    my $srv    = $self->{server_sock};
    my $srv_fd = fileno($srv);
    my $conns  = $self->{conns};
    my $max_req = $self->{max_requests};

    my $rbits = '';
    my $wbits = '';
    vec($rbits, $srv_fd, 1) = 1;

    my $last_sweep = time();

    while (!$self->{stop_flag}) {
        # Exit cleanly once max_requests reached AND all queued responses flushed
        if ($max_req > 0 && $self->{total_requests} >= $max_req) {
            my $pending = 0;
            for my $fd (keys %$conns) {
                if (length($conns->{$fd}{wbuf}) > 0) {
                    $pending = 1;
                    last;
                }
            }
            last unless $pending;
        }

        my $rin  = $rbits;
        my $win  = $wbits;
        my $nfound = select($rin, $win, undef, 0.25);

        if (!defined $nfound || $nfound < 0) {
            next if $! == EINTR;
            last;
        }

        my $now_int = time();

        if ($nfound > 0) {
            # Accept new connections (unless we already hit max_requests)
            if (vec($rin, $srv_fd, 1)) {
                while (1) {
                    if ($max_req > 0 && $self->{total_requests} >= $max_req) {
                        last;
                    }
                    my $cli = $srv->accept();
                    last unless defined $cli;
                    $cli->blocking(0);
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
                        close_after => 0,
                        last_active => $now_int,
                        req_count   => 0,
                    };
                    vec($rbits, $cfd, 1) = 1;
                    $self->{active_conns}++;
                    if ($self->{active_conns} > $self->{peak_conns}) {
                        $self->{peak_conns} = $self->{active_conns};
                    }
                }
            }

            # Process ready client descriptors
            my @fds = keys %$conns;
            for my $fd (@fds) {
                my $c = $conns->{$fd};
                next unless defined $c;

                # Writable first to drain responses quickly
                if (length($c->{wbuf}) > $c->{woff} && vec($win, $fd, 1)) {
                    $self->_flush_write($c, \$rbits, \$wbits);
                    next unless exists $conns->{$fd};
                }

                # Readable
                if (vec($rin, $fd, 1)) {
                    $self->_handle_read($c, \$rbits, \$wbits, $now_int);
                    next unless exists $conns->{$fd};
                }
            }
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
    vec($$wbits_ref, $fd, 1) = 0;
    close($c->{sock}) if defined $c->{sock};
    delete $self->{conns}{$fd};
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
                vec($$wbits_ref, $c->{fd}, 1) = 1;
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
        vec($$wbits_ref, $c->{fd}, 1) = 0;
        if ($c->{close_after}) {
            $self->_drop_conn($c, $rbits_ref, $wbits_ref);
        }
    } else {
        vec($$wbits_ref, $c->{fd}, 1) = 1;
    }
}

sub _handle_read {
    my ($self, $c, $rbits_ref, $wbits_ref, $now_int) = @_;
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

    $c->{rbuf} .= $chunk;
    $c->{last_active} = $now_int;

    # Drain all complete HTTP requests in buffer (supports keep-alive & pipelining)
    while (1) {
        my $hdr_end = index($c->{rbuf}, "\r\n\r\n");
        if ($hdr_end < 0) {
            if (length($c->{rbuf}) > MAX_HEADER_BYTES) {
                $self->_queue_raw_error($c, 400, 'Header Too Large', $rbits_ref, $wbits_ref);
            }
            last;
        }

        my $hdr_block = substr($c->{rbuf}, 0, $hdr_end);
        my @lines = split(/\r\n/, $hdr_block);
        my $req_line = shift @lines;
        if (!defined $req_line || $req_line !~ /^([A-Z]+)\s+(\S+)\s+HTTP\/(1\.[01])$/) {
            $self->_queue_raw_error($c, 400, 'Malformed Request Line', $rbits_ref, $wbits_ref);
            last;
        }
        my ($method, $target, $http_ver) = ($1, $2, $3);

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
        if (exists $headers{'content-length'}) {
            if ($headers{'content-length'} !~ /^\d+$/) {
                $self->_queue_raw_error($c, 400, 'Invalid Content-Length', $rbits_ref, $wbits_ref);
                last;
            }
            $content_len = int($headers{'content-length'});
            if ($content_len > MAX_BODY_BYTES) {
                $self->_queue_raw_error($c, 413, 'Payload Too Large', $rbits_ref, $wbits_ref);
                last;
            }
        }

        my $total_needed = $hdr_end + 4 + $content_len;
        if (length($c->{rbuf}) < $total_needed) {
            # Wait for remaining body bytes
            last;
        }

        my $body = $content_len > 0 ? substr($c->{rbuf}, $hdr_end + 4, $content_len) : '';
        substr($c->{rbuf}, 0, $total_needed, '');

        my $t0 = Time::HiRes::time();

        # Split path and query string
        my ($path, $qs) = ($target, '');
        my $qpos = index($target, '?');
        if ($qpos >= 0) {
            $path = substr($target, 0, $qpos);
            $qs   = substr($target, $qpos + 1);
        }

        my $conn_hdr = lc($headers{'connection'} || '');
        my $keep_alive = ($http_ver eq '1.1')
            ? ($conn_hdr ne 'close')
            : ($conn_hdr eq 'keep-alive');

        my $max_req = $self->{max_requests};
        if ($max_req > 0 && ($self->{total_requests} + 1) >= $max_req) {
            $keep_alive = 0;
        }

        my $req = {
            method       => $method,
            target       => $target,
            path         => $path,
            query_string => $qs,
            query        => parse_query($qs),
            http_version => $http_ver,
            headers      => \%headers,
            body         => $body,
            keep_alive   => $keep_alive,
        };

        # Parse form or JSON body on demand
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

        my ($status, $resp_ctype, $resp_body, $extra_hdrs);
        my $res_ref;
        my $ok = eval {
            $res_ref = $self->{handler}->($req, $self);
            1;
        };
        if ($ok && ref($res_ref) eq 'ARRAY') {
            ($status, $resp_ctype, $resp_body, $extra_hdrs) = @$res_ref;
        } elsif (!$ok) {
            my $err = $@ || 'Internal Server Error';
            $status     = 500;
            $resp_ctype = 'text/plain; charset=utf-8';
            $resp_body  = "500 Internal Server Error: $err\n";
            $extra_hdrs = undef;
        } else {
            $status     = 500;
            $resp_ctype = 'text/plain; charset=utf-8';
            $resp_body  = "500 Internal Server Error: invalid handler response\n";
            $extra_hdrs = undef;
        }

        $status     ||= 200;
        $resp_ctype ||= 'text/plain; charset=utf-8';
        $resp_body    = '' unless defined $resp_body;

        my $status_text = $STATUS_TEXT{$status} || 'OK';
        my $body_len    = length($resp_body);
        my $conn_val    = $keep_alive ? 'keep-alive' : 'close';

        # Coalesced single-buffer response assembly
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

        my $wire_resp = ($method eq 'HEAD') ? $head : ($head . $resp_body);
        my $wire_len  = length($wire_resp);

        my $lat_ms = (Time::HiRes::time() - $t0) * 1000.0;
        $lat_ms = 0.0 if $lat_ms < 0.0;
        my $route_key = $self->{route_normalizer}->($method, $path);
        $self->record_telemetry($method, $path, $route_key, $status, $lat_ms, $wire_len);

        $c->{wbuf} .= $wire_resp;
        $c->{req_count}++;
        $c->{close_after} = 1 unless $keep_alive;

        # Attempt immediate coalesced single-buffer syswrite
        $self->_flush_write($c, $rbits_ref, $wbits_ref);
        last unless exists $self->{conns}{$c->{fd}};
        last if $c->{close_after};
    }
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
    my ($self, $method, $path, $route_key, $status, $lat_ms, $bytes) = @_;

    $self->{total_requests}++;
    $self->{total_bytes} += $bytes;
    $self->{status_counts}{$status}++;
    $self->{route_counts}{$route_key}++;
    $self->{route_lat_sum}{$route_key} += $lat_ms;
    if (!defined $self->{route_lat_max}{$route_key} || $lat_ms > $self->{route_lat_max}{$route_key}) {
        $self->{route_lat_max}{$route_key} = $lat_ms;
    }

    # Latency histogram bucket
    my $b = $self->{lat_buckets};
    if    ($lat_ms < 0.5)  { $b->[0]++; }
    elsif ($lat_ms < 1.0)  { $b->[1]++; }
    elsif ($lat_ms < 2.0)  { $b->[2]++; }
    elsif ($lat_ms < 5.0)  { $b->[3]++; }
    elsif ($lat_ms < 10.0) { $b->[4]++; }
    else                   { $b->[5]++; }

    # Write into bounded circular ring buffer (O(1), fixed memory)
    my $idx = $self->{ring_head};
    $self->{ring_ts}[$idx]     = int(time());
    $self->{ring_method}[$idx] = $method;
    $self->{ring_path}[$idx]   = $path;
    $self->{ring_route}[$idx]  = $route_key;
    $self->{ring_status}[$idx] = $status;
    $self->{ring_lat_ms}[$idx] = $lat_ms;
    $self->{ring_bytes}[$idx]  = $bytes;

    $self->{ring_head} = ($idx + 1) % $self->{ring_cap};
    $self->{ring_filled}++ if $self->{ring_filled} < $self->{ring_cap};
}

sub stats_snapshot {
    my ($self, $recent_limit) = @_;
    $recent_limit ||= 15;

    my $now    = Time::HiRes::time();
    my $uptime = $now - $self->{started_at};
    $uptime    = 0.001 if $uptime < 0.001;

    my $filled = $self->{ring_filled};
    my @lats;
    for (my $i = 0; $i < $filled; $i++) {
        push @lats, $self->{ring_lat_ms}[$i];
    }

    my ($min_l, $p50_l, $p95_l, $p99_l, $max_l, $avg_l) = (0, 0, 0, 0, 0, 0);
    if (@lats) {
        my @sorted = sort { $a <=> $b } @lats;
        my $n = scalar(@sorted);
        $min_l = $sorted[0];
        $max_l = $sorted[$n - 1];
        $p50_l = $sorted[int(($n - 1) * 0.50)];
        $p95_l = $sorted[int(($n - 1) * 0.95)];
        $p99_l = $sorted[int(($n - 1) * 0.99)];
        my $sum = 0;
        $sum += $_ for @sorted;
        $avg_l = $sum / $n;
    }

    # Build recent samples newest-first from ring buffer
    my @recent;
    my $take = $filled < $recent_limit ? $filled : $recent_limit;
    my $cap  = $self->{ring_cap};
    for (my $k = 0; $k < $take; $k++) {
        my $pos = ($self->{ring_head} - 1 - $k) % $cap;
        $pos += $cap if $pos < 0;
        push @recent, {
            ts     => $self->{ring_ts}[$pos],
            utc    => format_utc($self->{ring_ts}[$pos]),
            method => $self->{ring_method}[$pos],
            path   => $self->{ring_path}[$pos],
            route  => $self->{ring_route}[$pos],
            status => $self->{ring_status}[$pos],
            lat_ms => _round3($self->{ring_lat_ms}[$pos]),
            bytes  => $self->{ring_bytes}[$pos],
        };
    }

    my %route_avg;
    my %route_max;
    for my $rk (keys %{ $self->{route_counts} }) {
        my $cnt = $self->{route_counts}{$rk} || 1;
        $route_avg{$rk} = _round3(($self->{route_lat_sum}{$rk} || 0) / $cnt);
        $route_max{$rk} = _round3($self->{route_lat_max}{$rk} || 0);
    }

    my @buckets;
    for my $i (0 .. $#LAT_BUCKET_LABELS) {
        push @buckets, {
            label => $LAT_BUCKET_LABELS[$i],
            count => $self->{lat_buckets}[$i] || 0,
        };
    }

    return {
        total_requests  => $self->{total_requests},
        bytes_served    => $self->{total_bytes},
        uptime_sec      => _round3($uptime),
        req_per_sec     => _round3($self->{total_requests} / $uptime),
        active_conns    => $self->{active_conns},
        peak_conns      => $self->{peak_conns},
        ring_capacity   => $self->{ring_cap},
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
        route_counts    => { %{ $self->{route_counts} } },
        route_avg_ms    => \%route_avg,
        route_max_ms    => \%route_max,
        status_counts   => { %{ $self->{status_counts} } },
        recent          => \@recent,
    };
}

sub _round3 {
    my ($v) = @_;
    return 0 + sprintf('%.3f', defined($v) ? $v : 0);
}

# ---------------------------------------------------------------------------
# Pure-Perl HTTP & Time Utilities
# ---------------------------------------------------------------------------

sub url_decode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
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

sub format_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
}

sub format_iso_utc {
    my ($epoch) = @_;
    $epoch = 0 unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec);
}

sub escape_html {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

1;
