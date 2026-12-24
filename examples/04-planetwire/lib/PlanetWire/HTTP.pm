package PlanetWire::HTTP;

use strict;
use warnings;

use IO::Socket::INET;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(EAGAIN EINTR);
use Time::HiRes qw(time);

my @WDAY = qw(Sun Mon Tue Wed Thu Fri Sat);
my @MON  = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);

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
    413 => 'Payload Too Large',
    500 => 'Internal Server Error',
    501 => 'Not Implemented',
);

my $MAX_HEADER_BYTES = 65536;
my $MAX_BODY_BYTES   = 4 * 1024 * 1024;
my $IDLE_TIMEOUT_SEC = 30;
my $READ_CHUNK_SIZE  = 32768;

sub new {
    my ($class, %args) = @_;
    my $handler = $args{handler} or die "PlanetWire::HTTP requires handler callback\n";
    my $self = {
        host         => defined $args{host} ? $args{host} : '127.0.0.1',
        port         => defined $args{port} ? $args{port} : 8084,
        handler      => $handler,
        max_requests => defined $args{max_requests} ? int($args{max_requests}) : 0,
        on_ready     => $args{on_ready},
        idle_timeout => defined $args{idle_timeout} ? $args{idle_timeout} : $IDLE_TIMEOUT_SEC,
        server       => undef,
        server_fd    => undef,
        actual_port  => undef,
        conns        => {},
        rin          => '',
        win          => '',
        win_count    => 0,
        total_reqs   => 0,
        running      => 0,
    };
    return bless $self, $class;
}

sub format_utc {
    my ($epoch) = @_;
    $epoch = int(defined $epoch ? $epoch : CORE::time());
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf(
        '%04d-%02d-%02dT%02d:%02d:%02dZ',
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec
    );
}

my $CACHED_DATE_SEC = -1;
my $CACHED_DATE_STR = '';

sub format_http_date {
    my ($epoch) = @_;
    my $sec_int = int(defined $epoch ? $epoch : CORE::time());
    return $CACHED_DATE_STR if $sec_int == $CACHED_DATE_SEC;
    my ($sec, $min, $hour, $mday, $mon, $year, $wday) = gmtime($sec_int);
    $CACHED_DATE_SEC = $sec_int;
    $CACHED_DATE_STR = sprintf(
        '%s, %02d %s %04d %02d:%02d:%02d GMT',
        $WDAY[$wday], $mday, $MON[$mon], $year + 1900, $hour, $min, $sec
    );
    return $CACHED_DATE_STR;
}

sub url_decode {
    my ($str) = @_;
    return '' unless defined $str;
    return $str if index($str, '+') < 0 && index($str, '%') < 0;
    $str =~ tr/+/ /;
    $str =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg if index($str, '%') >= 0;
    return $str;
}

sub parse_query {
    my ($qs) = @_;
    my %params;
    return \%params if !defined $qs || $qs eq '';
    if (index($qs, '&') < 0) {
        my $eq = index($qs, '=');
        if ($eq < 0) {
            $params{ url_decode($qs) } = '';
        } else {
            my $k = substr($qs, 0, $eq);
            my $v = substr($qs, $eq + 1);
            $k = url_decode($k) if index($k, '+') >= 0 || index($k, '%') >= 0;
            $v = url_decode($v) if index($v, '+') >= 0 || index($v, '%') >= 0;
            $params{$k} = $v;
        }
        return \%params;
    }
    my $pos = 0;
    my $len = length($qs);
    while ($pos < $len) {
        my $amp = index($qs, '&', $pos);
        my $end = ($amp < 0) ? $len : $amp;
        if ($end > $pos) {
            my $eq = index($qs, '=', $pos);
            if ($eq < 0 || $eq >= $end) {
                my $k = substr($qs, $pos, $end - $pos);
                $k = url_decode($k) if index($k, '+') >= 0 || index($k, '%') >= 0;
                $params{$k} = '';
            } else {
                my $k = substr($qs, $pos, $eq - $pos);
                my $v = substr($qs, $eq + 1, $end - $eq - 1);
                $k = url_decode($k) if index($k, '+') >= 0 || index($k, '%') >= 0;
                $v = url_decode($v) if index($v, '+') >= 0 || index($v, '%') >= 0;
                $params{$k} = $v;
            }
        }
        last if $amp < 0;
        $pos = $amp + 1;
    }
    return \%params;
}

sub etag_matches {
    my ($if_none_match, $etag) = @_;
    return 0 if !defined $if_none_match || $if_none_match eq '' || !defined $etag || $etag eq '';
    return 1 if $if_none_match eq $etag || $if_none_match eq '*';
    my $target = _strip_weak($etag);
    for my $part (split /,/, $if_none_match) {
        $part =~ s/^\s+//;
        $part =~ s/\s+$//;
        return 1 if $part eq '*';
        return 1 if _strip_weak($part) eq $target;
    }
    return 0;
}

sub _strip_weak {
    my ($v) = @_;
    $v =~ s/^\s+//;
    $v =~ s/\s+$//;
    $v =~ s/^W\///;
    return $v;
}

sub _trim_ows {
    my ($s) = @_;
    my $len = length($s);
    return $s if $len == 0;
    my $i = 0;
    while ($i < $len) {
        my $c = substr($s, $i, 1);
        last if $c ne ' ' && $c ne "\t";
        $i++;
    }
    my $j = $len;
    while ($j > $i) {
        my $c = substr($s, $j - 1, 1);
        last if $c ne ' ' && $c ne "\t";
        $j--;
    }
    return ($i == 0 && $j == $len) ? $s : substr($s, $i, $j - $i);
}

sub start {
    my ($self) = @_;
    $SIG{PIPE} = 'IGNORE';

    my $server = IO::Socket::INET->new(
        LocalAddr => $self->{host},
        LocalPort => $self->{port},
        Proto     => 'tcp',
        Listen    => 128,
        ReuseAddr => 1,
    ) or die "PlanetWire::HTTP bind failed on $self->{host}:$self->{port}: $!\n";

    $server->blocking(0);
    my $fd = fileno($server);
    die "PlanetWire::HTTP failed to get listener fileno\n" unless defined $fd;

    $self->{server}      = $server;
    $self->{server_fd}   = $fd;
    $self->{actual_port} = $server->sockport();
    $self->{rin}         = '';
    $self->{win}         = '';
    $self->{win_count}   = 0;
    $self->{conns}       = {};
    $self->{fd_list}     = [];
    $self->{fds_dirty}   = 0;
    $self->{running}     = 1;

    vec($self->{rin}, $fd, 1) = 1;

    if ($self->{on_ready}) {
        $self->{on_ready}->($self->{host}, $self->{actual_port}, $self);
    }

    return $self->{actual_port};
}

sub port {
    my ($self) = @_;
    return $self->{actual_port};
}

sub stop {
    my ($self) = @_;
    $self->{running} = 0;
}

sub shutdown {
    my ($self) = @_;
    for my $fd (keys %{ $self->{conns} }) {
        $self->_close_conn($fd);
    }
    if ($self->{server}) {
        close($self->{server});
        $self->{server}    = undef;
        $self->{server_fd} = undef;
    }
    $self->{rin}       = '';
    $self->{win}       = '';
    $self->{win_count} = 0;
    $self->{running}   = 0;
}

sub _enable_write {
    my ($self, $c) = @_;
    if (!$c->{want_write}) {
        vec($self->{win}, $c->{fd}, 1) = 1;
        $c->{want_write} = 1;
        $self->{win_count}++;
    }
}

sub _disable_write {
    my ($self, $c) = @_;
    if ($c->{want_write}) {
        vec($self->{win}, $c->{fd}, 1) = 0;
        $c->{want_write} = 0;
        $self->{win_count}--;
    }
}

sub run {
    my ($self) = @_;
    $self->start() unless $self->{server};

    my $last_sweep = time();

    while ($self->{running}) {
        # If max_requests reached, stop accepting new connections and exit once all
        # queued responses have drained.
        if ($self->{max_requests} > 0 && $self->{total_reqs} >= $self->{max_requests}) {
            if (defined $self->{server_fd}) {
                vec($self->{rin}, $self->{server_fd}, 1) = 0;
            }
            if ($self->{win_count} == 0) {
                $self->{running} = 0;
                last;
            }
        }

        my $rout = $self->{rin};
        my $wout;
        my $nfound;
        if ($self->{win_count} > 0) {
            $wout   = $self->{win};
            $nfound = select($rout, $wout, undef, 0.25);
        } else {
            $nfound = select($rout, undef, undef, 0.25);
        }

        if (!defined $nfound || $nfound < 0) {
            next if $! == EINTR;
            last;
        }

        # Call Time::HiRes::time() at most once per select() tick
        my $now = time();

        if ($nfound > 0) {
            my $rem = $nfound;
            # Accept pending connections
            if (defined $self->{server_fd} && vec($rout, $self->{server_fd}, 1)) {
                $rem--;
                $self->_accept_ready($now);
            }

            if ($rem > 0) {
                if ($self->{fds_dirty}) {
                    $self->{fd_list}   = [ keys %{ $self->{conns} } ];
                    $self->{fds_dirty} = 0;
                }
                # Process readable and writable client sockets
                my $check_w = ($self->{win_count} > 0 && defined $wout) ? 1 : 0;
                my $conns   = $self->{conns};
                my $fds     = $self->{fd_list};
                for my $fd (@$fds) {
                    if (vec($rout, $fd, 1)) {
                        $rem--;
                        $self->_on_readable($fd, $now);
                    }
                    if ($check_w && vec($wout, $fd, 1) && exists $conns->{$fd}) {
                        $rem--;
                        $self->_on_writable($fd, $now);
                    }
                    last if $rem <= 0;
                }
            }
        }

        if ($now - $last_sweep >= 5.0) {
            $self->_sweep_idle($now);
            $last_sweep = $now;
        }
    }

    $self->shutdown();
    return $self->{total_reqs};
}

sub _accept_ready {
    my ($self, $now) = @_;
    my $server = $self->{server};
    return unless $server;

    while (1) {
        my $client = $server->accept();
        if (!defined $client) {
            last if $! == EAGAIN || $! == EINTR;
            last;
        }

        $client->blocking(0);
        eval { setsockopt($client, IPPROTO_TCP, TCP_NODELAY, pack('l', 1)); };

        my $fd = fileno($client);
        if (!defined $fd) {
            close($client);
            next;
        }

        $self->{conns}{$fd} = {
            sock              => $client,
            fd                => $fd,
            inbuf             => '',
            outbuf            => '',
            want_write        => 0,
            close_after_write => 0,
            last_active       => $now,
            reqs              => 0,
        };
        vec($self->{rin}, $fd, 1) = 1;
        $self->{fds_dirty} = 1;
    }
}

sub _on_readable {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (1) {
        my $chunk = '';
        my $n = sysread($c->{sock}, $chunk, $READ_CHUNK_SIZE);
        if (defined $n) {
            if ($n == 0) {
                # EOF from peer
                if (length($c->{outbuf}) == 0) {
                    $self->_close_conn($fd);
                } else {
                    $c->{close_after_write} = 1;
                    vec($self->{rin}, $fd, 1) = 0;
                }
                return;
            }
            if ($c->{inbuf} eq '') {
                $c->{inbuf} = $chunk;
            } else {
                $c->{inbuf} .= $chunk;
            }
            $c->{last_active} = $now;
            if (length($c->{inbuf}) > $MAX_HEADER_BYTES + $MAX_BODY_BYTES) {
                $self->_queue_response($c, {
                    status  => 413,
                    headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
                    body    => "Payload Too Large\n",
                }, 0, int($now));
                $c->{close_after_write} = 1;
                vec($self->{rin}, $fd, 1) = 0;
                $self->_try_flush($fd, $now);
                return;
            }
            last if $n < $READ_CHUNK_SIZE;
        } else {
            last if $! == EAGAIN || $! == EINTR;
            $self->_close_conn($fd);
            return;
        }
    }

    $self->_process_requests($fd, $now);
}

sub _process_requests {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    my $now_sec = int($now);

    while (1) {
        my ($state, $req) = _try_parse_request($c);
        if ($state == 0) {
            # Need more bytes
            last;
        }
        if ($state < 0) {
            my $code = ($state == -413) ? 413 : ($state == -501) ? 501 : 400;
            $self->_queue_response($c, {
                status  => $code,
                headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
                body    => ($STATUS_TEXT{$code} || 'Bad Request') . "\n",
            }, 0, $now_sec);
            $c->{close_after_write} = 1;
            vec($self->{rin}, $fd, 1) = 0;
            last;
        }

        $c->{reqs}++;
        $self->{total_reqs}++;

        my $keep_alive;
        if (defined $req->{_keep_alive}) {
            $keep_alive = $req->{_keep_alive};
        } else {
            my $conn_hdr = lc($req->{headers}{'connection'} || '');
            if ($req->{version} eq '1.0') {
                $keep_alive = (index($conn_hdr, 'keep-alive') >= 0) ? 1 : 0;
            } else {
                $keep_alive = (index($conn_hdr, 'close') >= 0) ? 0 : 1;
            }
        }

        if ($self->{max_requests} > 0 && $self->{total_reqs} >= $self->{max_requests}) {
            $keep_alive = 0;
        }

        my $res;
        my $ok = eval {
            $res = $self->{handler}->($req);
            1;
        };
        if (!$ok || ref($res) ne 'HASH') {
            my $err = $@ || 'Internal error';
            $res = {
                status  => 500,
                headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
                body    => "Internal Server Error: $err\n",
            };
        }

        # Single-buffer coalesced syswrite inline immediately when no prior output is buffered
        if ($c->{outbuf} eq '' && ($c->{inbuf} eq '' || !$keep_alive)) {
            my $written;
            my $wlen;
            my $use_cached_wire = ($keep_alive && defined $res->{_wire_ka_tail} && $req->{method} ne 'HEAD') ? 1 : 0;
            my $wire;

            if ($use_cached_wire) {
                if (!defined $res->{_wire_ka_sec} || $res->{_wire_ka_sec} != $now_sec) {
                    $res->{_wire_ka_full} = "HTTP/1.1 200 OK\r\nDate: "
                                          . format_http_date($now_sec)
                                          . "\r\n"
                                          . $res->{_wire_ka_tail};
                    $res->{_wire_ka_len}  = length($res->{_wire_ka_full});
                    $res->{_wire_ka_sec}  = $now_sec;
                }
                $wlen    = $res->{_wire_ka_len};
                $written = syswrite($c->{sock}, $res->{_wire_ka_full});
            } else {
                $wire    = $self->_build_wire_response($res, $keep_alive, $now_sec, $req->{method});
                $wlen    = length($wire);
                $written = syswrite($c->{sock}, $wire);
            }

            if (defined $written) {
                if ($written == $wlen) {
                    $c->{last_active} = $now;
                    if (!$keep_alive) {
                        $self->_close_conn($fd);
                        return;
                    }
                    last if $c->{inbuf} eq '';
                    next;
                }
                my $full = $use_cached_wire ? $res->{_wire_ka_full} : $wire;
                $c->{outbuf} = $written > 0 ? substr($full, $written) : $full;
                $c->{last_active} = $now if $written > 0;
                $self->_enable_write($c);
            } elsif ($! == EAGAIN || $! == EINTR) {
                $c->{outbuf} = $use_cached_wire ? $res->{_wire_ka_full} : $wire;
                $self->_enable_write($c);
            } else {
                $self->_close_conn($fd);
                return;
            }

            if (!$keep_alive) {
                $c->{close_after_write} = 1;
                vec($self->{rin}, $fd, 1) = 0;
                last;
            }
            last if $c->{inbuf} eq '';
            next;
        }

        $self->_queue_response($c, $res, $keep_alive, $now_sec, $req->{method});

        if (!$keep_alive) {
            $c->{close_after_write} = 1;
            vec($self->{rin}, $fd, 1) = 0;
            last;
        }
    }

    # Immediately attempt non-blocking coalesced flush for any remaining queued bytes
    if ($self->{conns}{$fd} && length($c->{outbuf}) > 0) {
        $self->_try_flush($fd, $now);
    }
}

sub _try_parse_request {
    my ($c) = @_;
    my $buf = $c->{inbuf};
    my $hdr_end = index($buf, "\r\n\r\n");
    my $sep_len = 4;

    if ($hdr_end >= 0) {
        return (-400, undef) if $hdr_end > $MAX_HEADER_BYTES;

        # Zero-regex fast path for HTTP/1.1 & HTTP/1.0 GET / HEAD
        my $first4 = substr($buf, 0, 4);
        if ($first4 eq 'GET ' || ($first4 eq 'HEAD' && substr($buf, 4, 1) eq ' ')) {
            my $sp1 = ($first4 eq 'GET ') ? 3 : 4;
            my $sp2 = index($buf, ' ', $sp1 + 1);
            my $eol = index($buf, "\r\n", $sp1 + 1);
            if ($sp2 > $sp1 + 1 && $eol > $sp2 && $eol <= $hdr_end) {
                my $ver_str = substr($buf, $sp2 + 1, $eol - $sp2 - 1);
                if ($ver_str eq 'HTTP/1.1' || $ver_str eq 'HTTP/1.0') {
                    my $ver        = ($ver_str eq 'HTTP/1.1') ? '1.1' : '1.0';
                    my $method     = ($sp1 == 3) ? 'GET' : 'HEAD';
                    my $target     = substr($buf, $sp1 + 1, $sp2 - $sp1 - 1);
                    my $keep_alive = ($ver eq '1.1') ? 1 : 0;
                    my %headers;
                    my $fallback = 0;

                    if ($hdr_end > $eol) {
                        my $lc_hdr = lc(substr($buf, $eol, $hdr_end - $eol));
                        if (index($lc_hdr, "\r\ncontent-length:") >= 0
                            || index($lc_hdr, "\r\ntransfer-encoding:") >= 0)
                        {
                            $fallback = 1;
                        } else {
                            # Connection header: only inspect when close (1.1) or keep-alive (1.0) appears
                            if ($ver eq '1.1') {
                                if (index($lc_hdr, 'close') >= 0) {
                                    my $cpos = index($lc_hdr, "\r\nconnection:");
                                    if ($cpos >= 0) {
                                        my $vs = $cpos + 13;
                                        my $ve = index($lc_hdr, "\r\n", $vs);
                                        my $cv = ($ve < 0) ? substr($lc_hdr, $vs) : substr($lc_hdr, $vs, $ve - $vs);
                                        $keep_alive = 0 if index($cv, 'close') >= 0;
                                        $headers{'connection'} = _trim_ows($cv);
                                    }
                                }
                            } else {
                                if (index($lc_hdr, 'keep-alive') >= 0) {
                                    my $cpos = index($lc_hdr, "\r\nconnection:");
                                    if ($cpos >= 0) {
                                        my $vs = $cpos + 13;
                                        my $ve = index($lc_hdr, "\r\n", $vs);
                                        my $cv = ($ve < 0) ? substr($lc_hdr, $vs) : substr($lc_hdr, $vs, $ve - $vs);
                                        $keep_alive = 1 if index($cv, 'keep-alive') >= 0;
                                        $headers{'connection'} = _trim_ows($cv);
                                    }
                                }
                            }

                            # If-None-Match (case-insensitive header name, case-preserving ETag value)
                            my $ipos = index($lc_hdr, "\r\nif-none-match:");
                            while ($ipos >= 0) {
                                my $vs   = $ipos + 16;
                                my $ve   = index($lc_hdr, "\r\n", $vs);
                                my $vlen = ($ve < 0) ? (length($lc_hdr) - $vs) : ($ve - $vs);
                                my $iv   = _trim_ows(substr($buf, $eol + $vs, $vlen));
                                if (exists $headers{'if-none-match'}) {
                                    $headers{'if-none-match'} .= ', ' . $iv;
                                } else {
                                    $headers{'if-none-match'} = $iv;
                                }
                                last if $ve < 0;
                                $ipos = index($lc_hdr, "\r\nif-none-match:", $ve);
                            }

                            # Host header (used by /planet.xml)
                            my $hpos = index($lc_hdr, "\r\nhost:");
                            if ($hpos >= 0) {
                                my $vs   = $hpos + 7;
                                my $ve   = index($lc_hdr, "\r\n", $vs);
                                my $vlen = ($ve < 0) ? (length($lc_hdr) - $vs) : ($ve - $vs);
                                if ($vlen > 0 && substr($buf, $eol + $vs, 1) eq ' ') {
                                    $vs++;
                                    $vlen--;
                                }
                                my $hv = substr($buf, $eol + $vs, $vlen);
                                if ($vlen > 0 && (substr($hv, 0, 1) eq ' ' || substr($hv, 0, 1) eq "\t"
                                    || substr($hv, $vlen - 1, 1) eq ' ' || substr($hv, $vlen - 1, 1) eq "\t"))
                                {
                                    $hv = _trim_ows($hv);
                                }
                                $headers{'host'} = $hv;
                            }
                        }
                    }

                    if (!$fallback) {
                        my $consumed = $hdr_end + 4;
                        if ($consumed == length($buf)) {
                            $c->{inbuf} = '';
                        } else {
                            $c->{inbuf} = substr($buf, $consumed);
                        }

                        my $qpos = index($target, '?');
                        my ($path, $qs, $query);
                        if ($qpos < 0) {
                            $path  = ($target eq '') ? '/' : $target;
                            $qs    = '';
                            $query = {};
                        } else {
                            $path  = ($qpos == 0) ? '/' : substr($target, 0, $qpos);
                            $qs    = substr($target, $qpos + 1);
                            $query = ($qs eq '') ? {} : parse_query($qs);
                        }

                        return (1, {
                            method       => $method,
                            target       => $target,
                            path         => $path,
                            query_string => $qs,
                            query        => $query,
                            version      => $ver,
                            headers      => \%headers,
                            body         => '',
                            form         => {},
                            _keep_alive  => $keep_alive,
                        });
                    }
                }
            }
        }
    } else {
        # Tolerate bare LF in dev tools
        my $lf_end = index($buf, "\n\n");
        if ($lf_end >= 0) {
            $hdr_end = $lf_end;
            $sep_len = 2;
        } else {
            return (-400, undef) if length($buf) > $MAX_HEADER_BYTES;
            return (0, undef);
        }
    }
    return (-400, undef) if $hdr_end > $MAX_HEADER_BYTES;

    my $raw_hdr = substr($buf, 0, $hdr_end);
    my @lines = split /\r?\n/, $raw_hdr;
    my $req_line = shift @lines;
    return (-400, undef) unless defined $req_line;

    my ($method, $target, $ver) = ($req_line =~ /^([A-Z]+)\s+(\S+)\s+HTTP\/(1\.[01])$/);
    return (-400, undef) unless defined $method;

    my %headers;
    for my $line (@lines) {
        next if $line eq '';
        my ($k, $v) = split /:\s*/, $line, 2;
        next unless defined $k && defined $v;
        $k = lc($k);
        $v =~ s/\s+$//;
        if (exists $headers{$k}) {
            $headers{$k} .= ', ' . $v;
        } else {
            $headers{$k} = $v;
        }
    }

    my $body_start = $hdr_end + $sep_len;
    my $body = '';
    my $total_consumed = $body_start;

    my $te = lc($headers{'transfer-encoding'} || '');
    if (length($te)) {
        return (-501, undef) unless $te =~ /(?:^|,)\s*chunked\s*$/;
        my $pos = $body_start;
        my $len = length($buf);
        my $decoded = '';
        while (1) {
            my $crlf = index($buf, "\r\n", $pos);
            return (0, undef) if $crlf < 0;
            my $size_line = substr($buf, $pos, $crlf - $pos);
            $size_line =~ s/;.*$//;
            $size_line =~ s/\s+//g;
            return (-400, undef) unless $size_line =~ /^[0-9A-Fa-f]+$/;
            my $chunk_len = hex($size_line);
            $pos = $crlf + 2;
            if ($chunk_len == 0) {
                # Consume trailing CRLF
                return (0, undef) if $len < $pos + 2;
                $total_consumed = $pos + 2;
                last;
            }
            return (-413, undef) if length($decoded) + $chunk_len > $MAX_BODY_BYTES;
            return (0, undef) if $len < $pos + $chunk_len + 2;
            $decoded .= substr($buf, $pos, $chunk_len);
            $pos += $chunk_len + 2;
        }
        $body = $decoded;
    } elsif (defined $headers{'content-length'}) {
        my $cl = $headers{'content-length'};
        return (-400, undef) unless $cl =~ /^\d+$/;
        return (-413, undef) if $cl > $MAX_BODY_BYTES;
        return (0, undef) if length($buf) < $body_start + $cl;
        $body = substr($buf, $body_start, $cl);
        $total_consumed = $body_start + $cl;
    }

    if ($total_consumed == length($buf)) {
        $c->{inbuf} = '';
    } else {
        $c->{inbuf} = substr($buf, $total_consumed);
    }

    my $qpos = index($target, '?');
    my ($path, $qs, $query);
    if ($qpos < 0) {
        $path  = ($target eq '') ? '/' : $target;
        $qs    = '';
        $query = {};
    } else {
        $path  = ($qpos == 0) ? '/' : substr($target, 0, $qpos);
        $qs    = substr($target, $qpos + 1);
        $query = ($qs eq '') ? {} : parse_query($qs);
    }

    my $form  = {};
    my $ct    = lc($headers{'content-type'} || '');
    if (length($body) > 0 && $ct =~ m{^application/x-www-form-urlencoded}) {
        $form = parse_query($body);
    }

    my $req = {
        method       => $method,
        target       => $target,
        path         => $path,
        query_string => $qs,
        query        => $query,
        version      => $ver,
        headers      => \%headers,
        body         => $body,
        form         => $form,
    };
    return (1, $req);
}

sub _build_wire_response {
    my ($self, $res, $keep_alive, $now_sec, $method) = @_;
    my $status  = int($res->{status} || 200);
    my $no_body = ($status == 304 || $status == 204 || (defined $method && $method eq 'HEAD'));

    if ($keep_alive && !$no_body && defined $res->{_wire_ka_tail}) {
        if (!defined $res->{_wire_ka_sec} || $res->{_wire_ka_sec} != $now_sec) {
            $res->{_wire_ka_full} = "HTTP/1.1 200 OK\r\nDate: "
                                  . format_http_date($now_sec)
                                  . "\r\n"
                                  . $res->{_wire_ka_tail};
            $res->{_wire_ka_len}  = length($res->{_wire_ka_full});
            $res->{_wire_ka_sec}  = $now_sec;
        }
        return $res->{_wire_ka_full};
    }

    my $reason = $STATUS_TEXT{$status} || 'OK';
    my $body   = defined $res->{body} ? $res->{body} : '';
    my $hdrs   = $res->{headers} || {};

    my $has_date = 0;
    my $has_srv  = 0;
    my $has_ct   = 0;
    my $out = "HTTP/1.1 $status $reason\r\n";

    for my $k (sort keys %$hdrs) {
        my $v = $hdrs->{$k};
        next unless defined $v;
        my $lk = lc($k);
        next if $lk eq 'content-length' || $lk eq 'connection' || $lk eq 'transfer-encoding';
        $has_date = 1 if $lk eq 'date';
        $has_srv  = 1 if $lk eq 'server';
        $has_ct   = 1 if $lk eq 'content-type';
        $out .= "$k: $v\r\n";
    }

    if (!$has_date) {
        $out .= 'Date: ' . format_http_date($now_sec) . "\r\n";
    }
    if (!$has_srv) {
        $out .= "Server: PlanetWire/1.0\r\n";
    }
    if (!$no_body) {
        if (!$has_ct) {
            $out .= "Content-Type: text/html; charset=utf-8\r\n";
        }
        $out .= 'Content-Length: ' . length($body) . "\r\n";
    }
    $out .= $keep_alive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    $out .= $body unless $no_body;

    return $out;
}

sub _queue_response {
    my ($self, $c, $res, $keep_alive, $now_sec, $method) = @_;
    my $wire = $self->_build_wire_response($res, $keep_alive, $now_sec, $method);
    if ($c->{outbuf} eq '') {
        $c->{outbuf} = $wire;
    } else {
        $c->{outbuf} .= $wire;
    }
    $self->_enable_write($c);
}

sub _on_writable {
    my ($self, $fd, $now) = @_;
    $self->_try_flush($fd, $now);
}

sub _try_flush {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (length($c->{outbuf}) > 0) {
        my $written = syswrite($c->{sock}, $c->{outbuf});
        if (defined $written && $written > 0) {
            if ($written == length($c->{outbuf})) {
                $c->{outbuf} = '';
            } else {
                substr($c->{outbuf}, 0, $written, '');
            }
            $c->{last_active} = $now;
        } elsif (defined $written && $written == 0) {
            last;
        } else {
            last if $! == EAGAIN || $! == EINTR;
            $self->_close_conn($fd);
            return;
        }
    }

    if (length($c->{outbuf}) == 0) {
        $self->_disable_write($c);
        if ($c->{close_after_write}) {
            $self->_close_conn($fd);
        }
    }
}

sub _sweep_idle {
    my ($self, $now) = @_;
    my $timeout = $self->{idle_timeout};
    for my $fd (keys %{ $self->{conns} }) {
        my $c = $self->{conns}{$fd};
        next unless $c;
        if ($now - $c->{last_active} > $timeout) {
            $self->_close_conn($fd);
        }
    }
}

sub _close_conn {
    my ($self, $fd) = @_;
    my $c = delete $self->{conns}{$fd};
    $self->{fds_dirty} = 1;
    vec($self->{rin}, $fd, 1) = 0;
    vec($self->{win}, $fd, 1) = 0;
    if ($c) {
        if ($c->{want_write}) {
            $c->{want_write} = 0;
            $self->{win_count}-- if $self->{win_count} > 0;
        }
        if ($c->{sock}) {
            close($c->{sock});
        }
    }
}

1;
