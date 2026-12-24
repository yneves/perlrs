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

my $EMPTY_HASH = {};

my $HDR_KA_SUFFIX_PRE = "\r\nConnection: keep-alive\r\nX-Powered-By: SlashBBS/2000\r\nX-Render-Us: ";
my $HDR_CL_SUFFIX_PRE = "\r\nConnection: close\r\nX-Powered-By: SlashBBS/2000\r\nX-Render-Us: ";
my $HDR_200_HTML  = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";
my $HDR_200_JSON  = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ";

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
    501 => 'Not Implemented',
);

sub new {
    my ($class, %args) = @_;
    my $self = {
        host          => defined($args{host}) ? $args{host} : '127.0.0.1',
        port          => defined($args{port}) ? $args{port} : 8081,
        listen        => $args{listen}        || 128,
        handler       => $args{handler}       || sub { return [404, 'text/plain; charset=utf-8', 'Not Found', undef] },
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
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge if index($s, '%') >= 0;
    return $s;
}

sub parse_urlencoded {
    my ($qs) = @_;
    my %params;
    return \%params unless defined $qs && length($qs);
    for my $pair (split /&/, $qs) {
        next unless length($pair);
        my $eq = index($pair, '=');
        if ($eq < 0) {
            $params{url_decode($pair)} = '';
        } else {
            my $k = url_decode(substr($pair, 0, $eq));
            my $v = url_decode(substr($pair, $eq + 1));
            $params{$k} = $v;
        }
    }
    return \%params;
}

sub _format_response_slow {
    my ($status, $ctype_or_hdrs, $body, $extra_headers, $keep_alive, $render_us) = @_;
    $status = 200 unless defined $status;
    my $reason = $STATUS_TEXT{$status} || 'OK';
    $body = '' unless defined $body;
    $render_us = 0 unless defined $render_us;

    if (ref($ctype_or_hdrs) eq 'ARRAY') {
        my $has_ct   = 0;
        my $has_conn = 0;
        my $has_cl   = 0;
        my $hdr_buf  = "HTTP/1.1 $status $reason\r\n";
        for (my $i = 0; $i + 1 < scalar(@$ctype_or_hdrs); $i += 2) {
            my $hk = $ctype_or_hdrs->[$i];
            my $hv = $ctype_or_hdrs->[$i + 1];
            next unless defined $hk && defined $hv;
            my $lc = lc($hk);
            $has_ct   = 1 if $lc eq 'content-type';
            $has_conn = 1 if $lc eq 'connection';
            $has_cl   = 1 if $lc eq 'content-length';
            $hdr_buf .= "$hk: $hv\r\n";
        }
        $hdr_buf .= "Content-Type: text/html; charset=utf-8\r\n" unless $has_ct;
        $hdr_buf .= "Content-Length: " . length($body) . "\r\n"  unless $has_cl;
        $hdr_buf .= "Connection: " . ($keep_alive ? "keep-alive" : "close") . "\r\n" unless $has_conn;
        $hdr_buf .= "X-Powered-By: SlashBBS/2000\r\nX-Render-Us: $render_us\r\n\r\n";
        return $hdr_buf . $body;
    }

    my $ctype   = defined($ctype_or_hdrs) ? $ctype_or_hdrs : 'text/html; charset=utf-8';
    my $hdr_buf = "HTTP/1.1 $status $reason\r\nContent-Type: $ctype\r\n";
    if (ref($extra_headers) eq 'ARRAY') {
        for (my $i = 0; $i + 1 < scalar(@$extra_headers); $i += 2) {
            my $hk = $extra_headers->[$i];
            my $hv = $extra_headers->[$i + 1];
            next unless defined $hk && defined $hv;
            $hdr_buf .= "$hk: $hv\r\n";
        }
    }
    $hdr_buf .= "Content-Length: " . length($body) . ($keep_alive ? $HDR_KA_SUFFIX_PRE : $HDR_CL_SUFFIX_PRE) . "$render_us\r\n\r\n";
    return $hdr_buf . $body;
}

sub _parse_non_get {
    my ($rbuf_ref, $hdr_end) = @_;
    my $buf      = $$rbuf_ref;
    my $line_end = index($buf, "\r\n");
    return { error => 400, message => 'Empty request line' } if $line_end <= 0;

    my $sp1 = index($buf, ' ');
    my $sp2 = ($sp1 > 0) ? index($buf, ' ', $sp1 + 1) : -1;
    if ($sp1 <= 0 || $sp2 <= $sp1 + 1 || $sp2 >= $line_end) {
        return { error => 400, message => 'Malformed HTTP request line' };
    }
    my $method  = uc(substr($buf, 0, $sp1));
    my $target  = substr($buf, $sp1 + 1, $sp2 - $sp1 - 1);
    my $version = substr($buf, $sp2 + 1, $line_end - $sp2 - 1);
    if ($version ne 'HTTP/1.1' && $version ne 'HTTP/1.0') {
        return { error => 400, message => 'Malformed HTTP request line' };
    }

    my %headers;
    my $pos = $line_end + 2;
    while ($pos < $hdr_end) {
        my $eol = index($buf, "\r\n", $pos);
        $eol = $hdr_end if $eol < 0 || $eol > $hdr_end;
        my $colon = index($buf, ':', $pos);
        if ($colon > $pos && $colon < $eol) {
            my $k = lc(substr($buf, $pos, $colon - $pos));
            my $v_start = $colon + 1;
            while ($v_start < $eol) {
                my $ch = substr($buf, $v_start, 1);
                last unless $ch eq ' ' || $ch eq "\t";
                $v_start++;
            }
            my $v_end = $eol;
            while ($v_end > $v_start) {
                my $ch = substr($buf, $v_end - 1, 1);
                last unless $ch eq ' ' || $ch eq "\t";
                $v_end--;
            }
            $headers{$k} = substr($buf, $v_start, $v_end - $v_start);
        }
        $pos = $eol + 2;
    }

    if (exists $headers{'transfer-encoding'}) {
        return { error => 501, message => 'Transfer-Encoding not supported' };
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
        return undef;
    }

    my $raw_body = $content_len > 0 ? substr($buf, $hdr_end + 4, $content_len) : '';
    if ($total_needed == length($buf)) {
        $$rbuf_ref = '';
    } else {
        substr($$rbuf_ref, 0, $total_needed, '');
    }

    my $qpos = index($target, '?');
    my ($path, $qs, $query_params);
    if ($qpos < 0) {
        $path         = length($target) ? $target : '/';
        $qs           = '';
        $query_params = $EMPTY_HASH;
    } else {
        $path         = $qpos > 0 ? substr($target, 0, $qpos) : '/';
        $qs           = substr($target, $qpos + 1);
        $query_params = length($qs) ? parse_urlencoded($qs) : $EMPTY_HASH;
    }

    my $body_params = $EMPTY_HASH;
    my $json_body   = undef;

    if ($content_len > 0) {
        my $ct = lc($headers{'content-type'} || '');
        if (index($ct, 'application/json') >= 0) {
            my $parsed = eval { decode_json($raw_body) };
            if ($@ || ref($parsed) ne 'HASH') {
                return { error => 400, message => 'Malformed JSON request body' };
            }
            $json_body   = $parsed;
            $body_params = $parsed;
        } elsif (index($ct, 'application/x-www-form-urlencoded') >= 0) {
            $body_params = parse_urlencoded($raw_body);
        } elsif (index($raw_body, '=') >= 0 && index($raw_body, '{') != 0) {
            $body_params = parse_urlencoded($raw_body);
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
        method       => $method,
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

    my $handler      = $self->{handler};
    my $max_requests = $self->{max_requests};
    my $idle_timeout = $self->{idle_timeout};
    my $max_rbuf     = $MAX_HEADER_BYTES + $MAX_BODY_BYTES + 1024;

    my %conns;    # fd => { sock, fd, rbuf, wbuf, close_after_write, in_win, last_active }
    my @fd_list;
    my $fds_dirty = 0;
    my $rin    = '';
    my $win    = '';
    my $wcount = 0;
    vec($rin, $srv_fd, 1) = 1;

    my $last_reap = Time::HiRes::time();

    # Reusable GET request hash to avoid per-request hash allocation on the hot path
    my $get_req = {
        method       => 'GET',
        target       => '/',
        path         => '/',
        query_string => '',
        query        => $EMPTY_HASH,
        headers      => $EMPTY_HASH,
        body         => '',
        params       => $EMPTY_HASH,
        json         => undef,
        version      => 'HTTP/1.1',
        keep_alive   => 1,
    };

    while ($self->{running}) {
        if ($stop_accepting && scalar(keys %conns) == 0) {
            last;
        }

        my $rout = $rin;
        my $wout;
        my $nready;
        if ($wcount > 0) {
            $wout   = $win;
            $nready = select($rout, $wout, undef, 0.25);
        } else {
            $nready = select($rout, undef, undef, 0.25);
        }

        if (!defined($nready) || $nready < 0) {
            my $err = 0 + $!;
            next if $err == EINTR;
            last unless $self->{running};
            next;
        }

        # Coarse per-select-tick timestamp (never per-request!)
        my $now = Time::HiRes::time();

        if ($nready > 0) {
            my $rem = $nready;
            # 1. Accept pending incoming connections
            if (!$stop_accepting && vec($rout, $srv_fd, 1)) {
                $rem--;
                while (1) {
                    my $client = $srv->accept();
                    if (!defined $client) {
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
                        in_win            => 0,
                        last_active       => $now,
                    };
                    vec($rin, $cfd, 1) = 1;
                    $fds_dirty = 1;
                }
            }

            if ($rem > 0) {
                if ($fds_dirty) {
                    @fd_list   = keys %conns;
                    $fds_dirty = 0;
                }
                # 2. Service readable and writable client sockets
                for my $fd (@fd_list) {
                    my $is_w = ($wcount > 0 && vec($wout, $fd, 1));
                    my $is_r = vec($rout, $fd, 1);
                    next unless $is_r || $is_w;
                    $rem -= ($is_r ? 1 : 0) + ($is_w ? 1 : 0);

                    my $c = $conns{$fd};
                    next unless $c;
                    my $sock = $c->{sock};

                # Flush pending write buffer first
                if ($is_w) {
                    my $closed = 0;
                    while (length($c->{wbuf}) > 0) {
                        my $nw = syswrite($sock, $c->{wbuf});
                        if (defined $nw) {
                            if ($nw == 0) {
                                $closed = 1;
                                last;
                            }
                            if ($nw == length($c->{wbuf})) {
                                $c->{wbuf} = '';
                            } else {
                                substr($c->{wbuf}, 0, $nw, '');
                            }
                            $c->{last_active} = $now;
                        } else {
                            my $err = 0 + $!;
                            if ($err == EAGAIN || $err == EINTR) {
                                last;
                            }
                            $closed = 1;
                            last;
                        }
                    }
                    if ($closed) {
                        delete $conns{$fd};
                        $fds_dirty = 1;
                        vec($rin, $fd, 1) = 0;
                        if ($c->{in_win}) {
                            vec($win, $fd, 1) = 0;
                            $wcount--;
                        }
                        eval { close($sock) };
                        last if $rem <= 0;
                        next;
                    }
                    if (length($c->{wbuf}) == 0) {
                        if ($c->{in_win}) {
                            vec($win, $fd, 1) = 0;
                            $c->{in_win} = 0;
                            $wcount--;
                        }
                        if ($c->{close_after_write}) {
                            delete $conns{$fd};
                            $fds_dirty = 1;
                            vec($rin, $fd, 1) = 0;
                            eval { close($sock) };
                            last if $rem <= 0;
                            next;
                        }
                    }
                }

                # Read incoming bytes & dispatch complete requests
                if ($is_r) {
                    my $rbuf       = $c->{rbuf};
                    my $closed_eof = 0;
                    while (1) {
                        my $chunk = '';
                        my $nr = sysread($sock, $chunk, $READ_CHUNK_BYTES);
                        if (defined $nr) {
                            if ($nr == 0) {
                                $closed_eof = 1;
                                last;
                            }
                            $rbuf .= $chunk;
                            $c->{last_active} = $now;
                            last if $nr < $READ_CHUNK_BYTES || length($rbuf) > $max_rbuf;
                        } else {
                            my $err = 0 + $!;
                            if ($err == EAGAIN || $err == EINTR) {
                                last;
                            }
                            $closed_eof = 1;
                            last;
                        }
                    }

                    my $close_now = 0;
                    while (!$c->{close_after_write}) {
                        my $hdr_end = index($rbuf, "\r\n\r\n");
                        if ($hdr_end < 0) {
                            if (length($rbuf) > $MAX_HEADER_BYTES) {
                                my $resp = _format_response_slow(413, 'text/plain; charset=utf-8', "Request headers too large\n", undef, 0);
                                my $w = syswrite($sock, $resp);
                                if (!defined($w) || $w < length($resp)) {
                                    if (defined($w) && $w > 0) {
                                        $c->{wbuf} .= substr($resp, $w);
                                    } elsif (!defined($w) && ($! == EAGAIN || $! == EINTR)) {
                                        $c->{wbuf} .= $resp;
                                    } else {
                                        $close_now = 1;
                                        last;
                                    }
                                    if (!$c->{in_win}) { vec($win, $fd, 1) = 1; $c->{in_win} = 1; $wcount++; }
                                    $c->{close_after_write} = 1;
                                } else {
                                    $close_now = 1;
                                }
                                $rbuf = '';
                                last;
                            }
                            last;
                        }
                        if ($hdr_end > $MAX_HEADER_BYTES) {
                            my $resp = _format_response_slow(413, 'text/plain; charset=utf-8', "Request headers too large\n", undef, 0);
                            syswrite($sock, $resp);
                            $close_now = 1;
                            $rbuf = '';
                            last;
                        }

                        my $req;
                        my $keep_alive = 1;

                        # Ultra-fast zero-regex GET path
                        if (substr($rbuf, 0, 4) eq 'GET ') {
                            my $line_end = index($rbuf, "\r\n");
                            my $sp2      = index($rbuf, ' ', 4);
                            if ($sp2 > 4 && $sp2 < $line_end) {
                                my $ver = substr($rbuf, $sp2 + 1, $line_end - $sp2 - 1);
                                if ($ver eq 'HTTP/1.1' || $ver eq 'HTTP/1.0') {
                                    my $target = substr($rbuf, 4, $sp2 - 4);
                                    $keep_alive = ($ver eq 'HTTP/1.1') ? 1 : 0;

                                    my $use_fast = 1;
                                    if ($hdr_end > $line_end) {
                                        # Fall back to full parser if request carries Content-Length,
                                        # Transfer-Encoding, or Accept (for content negotiation).
                                        my $lc_h = lc(substr($rbuf, $line_end, $hdr_end - $line_end));
                                        if (index($lc_h, "\r\naccept:") >= 0
                                            || index($lc_h, "\r\ncontent-length:") >= 0
                                            || index($lc_h, "\r\ntransfer-encoding:") >= 0)
                                        {
                                            $use_fast = 0;
                                        } else {
                                            my $cp = index($lc_h, "\r\nconnection:");
                                            if ($cp >= 0) {
                                                my $ce = index($lc_h, "\r\n", $cp + 13);
                                                my $cv = $ce >= 0 ? substr($lc_h, $cp + 13, $ce - $cp - 13) : substr($lc_h, $cp + 13);
                                                $keep_alive = ($ver eq 'HTTP/1.1')
                                                    ? (index($cv, 'close') >= 0 ? 0 : 1)
                                                    : (index($cv, 'keep-alive') >= 0 ? 1 : 0);
                                            }
                                        }
                                    }

                                    if ($use_fast) {
                                        my $req_end = $hdr_end + 4;
                                        if ($req_end == length($rbuf)) {
                                            $rbuf = '';
                                        } else {
                                            substr($rbuf, 0, $req_end, '');
                                        }

                                        my $qpos = index($target, '?');
                                        my ($path, $qs, $qparams);
                                        if ($qpos < 0) {
                                            $path    = length($target) ? $target : '/';
                                            $qs      = '';
                                            $qparams = $EMPTY_HASH;
                                        } else {
                                            $path    = $qpos > 0 ? substr($target, 0, $qpos) : '/';
                                            $qs      = substr($target, $qpos + 1);
                                            $qparams = length($qs) ? parse_urlencoded($qs) : $EMPTY_HASH;
                                        }

                                        $get_req->{target}       = $target;
                                        $get_req->{path}         = $path;
                                        $get_req->{query_string} = $qs;
                                        $get_req->{query}        = $qparams;
                                        $get_req->{version}      = $ver;
                                        $get_req->{keep_alive}   = $keep_alive;
                                        $req = $get_req;
                                    }
                                }
                            }
                        }

                        if (!defined $req) {
                            $req = _parse_non_get(\$rbuf, $hdr_end);
                            last unless defined $req;
                            $keep_alive = $req->{keep_alive} || 0;
                        }

                        my ($res, $status, $ctype_or_hdrs, $body, $extra, $render_us);
                        if ($req->{error}) {
                            $status        = $req->{error};
                            $ctype_or_hdrs = 'text/plain; charset=utf-8';
                            $body          = $req->{message} . "\n";
                            $extra         = undef;
                            $keep_alive    = 0;
                            $render_us     = 0;
                        } else {
                            my $t0 = $req->{method} eq 'GET' ? undef : Time::HiRes::time();
                            $res = eval { $handler->($req) };
                            if ($@ || ref($res) ne 'ARRAY') {
                                $res           = undef;
                                $status        = 500;
                                $ctype_or_hdrs = 'text/plain; charset=utf-8';
                                $body          = "Internal Server Error\n";
                                $extra         = undef;
                                $keep_alive    = 0;
                                $render_us     = defined($t0) ? int((Time::HiRes::time() - $t0) * 1_000_000) : 0;
                            } else {
                                $status        = $res->[0];
                                $ctype_or_hdrs = $res->[1];
                                $body          = $res->[2];
                                $extra         = $res->[3];
                                if (!defined($res->[4])) {
                                    $render_us = defined($res->[5]) ? $res->[5]
                                               : defined($t0)       ? int((Time::HiRes::time() - $t0) * 1_000_000)
                                               : 0;
                                }
                            }
                        }

                        $self->{served}++;
                        if ($max_requests > 0 && $self->{served} >= $max_requests) {
                            $keep_alive     = 0;
                            $stop_accepting = 1;
                            vec($rin, $srv_fd, 1) = 0;
                        }

                        # Coalesce status line + headers + body in one minimal concatenation
                        # (and reuse memoized keep-alive wire buffer on cached 200 responses).
                        my $resp;
                        if ($status == 200 && !defined($extra) && $keep_alive && !ref($ctype_or_hdrs)) {
                            if (defined($res) && defined($res->[4])) {
                                $resp = $res->[4];
                            } else {
                                my $ru = defined($render_us) ? $render_us : 0;
                                if ($ctype_or_hdrs eq 'text/html; charset=utf-8') {
                                    $resp = $HDR_200_HTML . length($body) . $HDR_KA_SUFFIX_PRE . "$ru\r\n\r\n" . $body;
                                } elsif ($ctype_or_hdrs eq 'application/json; charset=utf-8') {
                                    $resp = $HDR_200_JSON . length($body) . $HDR_KA_SUFFIX_PRE . "$ru\r\n\r\n" . $body;
                                } else {
                                    $resp = "HTTP/1.1 200 OK\r\nContent-Type: $ctype_or_hdrs\r\nContent-Length: " . length($body) . $HDR_KA_SUFFIX_PRE . "$ru\r\n\r\n" . $body;
                                }
                                $res->[4] = $resp if defined $res;
                            }
                        } else {
                            $resp = _format_response_slow($status, $ctype_or_hdrs, $body, $extra, $keep_alive, $render_us);
                        }

                        # Attempt immediate inline syswrite before touching $win
                        if (length($c->{wbuf}) == 0) {
                            my $rlen = length($resp);
                            my $nw   = syswrite($sock, $resp);
                            if (defined $nw) {
                                if ($nw == $rlen) {
                                    if (!$keep_alive) {
                                        $close_now = 1;
                                        last;
                                    }
                                } elsif ($nw == 0) {
                                    $close_now = 1;
                                    last;
                                } else {
                                    $c->{wbuf} = substr($resp, $nw);
                                    if (!$c->{in_win}) { vec($win, $fd, 1) = 1; $c->{in_win} = 1; $wcount++; }
                                    if (!$keep_alive) {
                                        $c->{close_after_write} = 1;
                                        last;
                                    }
                                }
                            } else {
                                my $err = 0 + $!;
                                if ($err == EAGAIN || $err == EINTR) {
                                    $c->{wbuf} = $resp;
                                    if (!$c->{in_win}) { vec($win, $fd, 1) = 1; $c->{in_win} = 1; $wcount++; }
                                    if (!$keep_alive) {
                                        $c->{close_after_write} = 1;
                                        last;
                                    }
                                } else {
                                    $close_now = 1;
                                    last;
                                }
                            }
                        } else {
                            $c->{wbuf} .= $resp;
                            if (!$c->{in_win}) { vec($win, $fd, 1) = 1; $c->{in_win} = 1; $wcount++; }
                            if (!$keep_alive) {
                                $c->{close_after_write} = 1;
                                last;
                            }
                        }
                    }

                    $c->{rbuf} = $rbuf;

                    if ($close_now) {
                        delete $conns{$fd};
                        $fds_dirty = 1;
                        vec($rin, $fd, 1) = 0;
                        if ($c->{in_win}) {
                            vec($win, $fd, 1) = 0;
                            $wcount--;
                        }
                        eval { close($sock) };
                    } elsif ($closed_eof) {
                        if (length($c->{wbuf}) == 0) {
                            delete $conns{$fd};
                            $fds_dirty = 1;
                            vec($rin, $fd, 1) = 0;
                            if ($c->{in_win}) {
                                vec($win, $fd, 1) = 0;
                                $wcount--;
                            }
                            eval { close($sock) };
                        } else {
                            $c->{close_after_write} = 1;
                            vec($rin, $fd, 1) = 0;
                        }
                    }
                }
                last if $rem <= 0;
            }
            }
        }

        # 3. Reap idle connections periodically
        if ($now - $last_reap >= 1.0) {
            $last_reap = $now;
            my $cutoff = $now - $idle_timeout;
            for my $fd (keys %conns) {
                my $c = $conns{$fd};
                next unless $c;
                if ($c->{last_active} < $cutoff && length($c->{wbuf}) == 0) {
                    delete $conns{$fd};
                    $fds_dirty = 1;
                    vec($rin, $fd, 1) = 0;
                    if ($c->{in_win}) {
                        vec($win, $fd, 1) = 0;
                        $wcount--;
                    }
                    eval { close($c->{sock}) };
                }
            }
        }
    }

    for my $fd (keys %conns) {
        my $c = delete $conns{$fd};
        next unless $c;
        eval { close($c->{sock}) };
    }
    eval { close($srv) };
    $self->{server_sock} = undef;
    return $self->{served};
}

1;
