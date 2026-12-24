package C2Wiki::HTTP;

use strict;
use warnings;
use IO::Socket::INET;
use Socket;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(encode_json decode_json);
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
    413 => 'Payload Too Large',
    500 => 'Internal Server Error',
    501 => 'Not Implemented',
);

my $MAX_HEADER_BYTES = 32 * 1024;
my $MAX_BODY_BYTES   = 2 * 1024 * 1024;
my $IDLE_TIMEOUT_SEC = 30;

sub new {
    my ($class, %opts) = @_;
    my $host    = defined $opts{host} ? $opts{host} : '127.0.0.1';
    my $port    = defined $opts{port} ? $opts{port} : 8080;
    my $handler = $opts{handler} or die "C2Wiki::HTTP requires handler coderef\n";

    $SIG{PIPE} = 'IGNORE';

    my $server = IO::Socket::INET->new(
        LocalAddr => $host,
        LocalPort => $port,
        Proto     => 'tcp',
        Listen    => 128,
        ReuseAddr => 1,
    ) or die "Failed to bind $host:$port: $!\n";
    $server->blocking(0);

    my $rin = '';
    my $sfd = fileno($server);
    vec($rin, $sfd, 1) = 1 if defined $sfd;

    my $self = {
        host           => $host,
        port           => $server->sockport(),
        server         => $server,
        server_fd      => $sfd,
        handler        => $handler,
        max_requests   => $opts{max_requests} || 0,
        idle_timeout   => $opts{idle_timeout} || $IDLE_TIMEOUT_SEC,
        handled        => 0,
        conns          => {},
        rin            => $rin,
        pending_writes => 0,
        stopping       => 0,
        last_sweep     => time(),
    };
    return bless $self, $class;
}

sub port    { return $_[0]->{port}; }
sub host    { return $_[0]->{host}; }
sub handled { return $_[0]->{handled}; }

sub stop {
    my ($self) = @_;
    $self->{stopping} = 1;
}

sub close {
    my ($self) = @_;
    for my $fd (keys %{ $self->{conns} }) {
        my $c = delete $self->{conns}{$fd};
        CORE::close($c->{sock}) if $c && $c->{sock};
    }
    if ($self->{server}) {
        CORE::close($self->{server});
        $self->{server} = undef;
    }
    $self->{rin} = '';
    $self->{pending_writes} = 0;
}

sub run {
    my ($self) = @_;
    while (!$self->{stopping}) {
        $self->step(0.10);
        if ($self->{max_requests} > 0 && $self->{handled} >= $self->{max_requests}) {
            # Drain any pending outgoing responses before exit
            last if $self->{pending_writes} == 0;
        }
    }
    $self->close();
}

sub step {
    my ($self, $timeout) = @_;
    $timeout = 0.05 unless defined $timeout;

    my $accepting = !$self->{stopping}
        && ($self->{max_requests} == 0 || $self->{handled} < $self->{max_requests});

    if (!$accepting && defined $self->{server_fd}) {
        vec($self->{rin}, $self->{server_fd}, 1) = 0;
    }

    my $rout = $self->{rin};
    my ($wout, $nready);
    if ($self->{pending_writes} > 0) {
        my $win = '';
        for my $fd (keys %{ $self->{conns} }) {
            vec($win, $fd, 1) = 1 if length($self->{conns}{$fd}{wbuf}) > 0;
        }
        $wout = $win;
        $nready = select($rout, $wout, undef, $timeout);
    } else {
        $nready = select($rout, undef, undef, $timeout);
    }

    if (!defined $nready || $nready < 0) {
        return 0 if $! == EINTR;
        return 0;
    }

    # Call Time::HiRes::time() at most once per select() tick
    my $now = time();

    if ($nready > 0) {
        my $rem = $nready;
        if ($accepting && defined $self->{server_fd} && vec($rout, $self->{server_fd}, 1)) {
            $rem--;
            $self->_accept_clients($now);
        }

        if ($rem > 0) {
            my $conns = $self->{conns};
            if ($self->{fds_dirty} || !defined $self->{fd_list}) {
                $self->{fd_list}   = [ keys %$conns ];
                $self->{fds_dirty} = 0;
            }
            my $fds = $self->{fd_list};
            for my $fd (@$fds) {
                my $c = $conns->{$fd};
                next unless $c;

                if (vec($rout, $fd, 1)) {
                    $rem--;
                    $self->_handle_read($fd, $now);
                    $c = $conns->{$fd};
                    if (!$c) {
                        last if $rem <= 0;
                        next;
                    }
                }

                if (defined $wout && vec($wout, $fd, 1) && length($c->{wbuf}) > 0) {
                    $rem--;
                    $self->_handle_write($fd, $now);
                }
                last if $rem <= 0;
            }
        }
    }

    if ($now - $self->{last_sweep} >= 5.0) {
        $self->{last_sweep} = $now;
        $self->_sweep_idle($now);
    }

    return $nready;
}

sub _accept_clients {
    my ($self, $now) = @_;
    my $srv = $self->{server};
    return unless $srv;

    for (1 .. 32) {
        my $client = $srv->accept();
        last unless $client;
        $client->blocking(0);
        eval { setsockopt($client, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), pack('I', 1)); };
        my $fd = fileno($client);
        if (!defined $fd) {
            CORE::close($client);
            next;
        }
        $self->{conns}{$fd} = {
            sock              => $client,
            fd                => $fd,
            rbuf              => '',
            wbuf              => '',
            last_active       => $now,
            close_after_write => 0,
            req_count         => 0,
        };
        vec($self->{rin}, $fd, 1) = 1;
        $self->{fds_dirty} = 1;
    }
}

sub _handle_read {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (1) {
        my $chunk = '';
        my $n = sysread($c->{sock}, $chunk, 16384);
        if (defined $n) {
            if ($n == 0) {
                # Client closed write side
                if (length($c->{wbuf}) == 0) {
                    $self->_close_conn($fd);
                    return;
                }
                $c->{close_after_write} = 1;
                vec($self->{rin}, $fd, 1) = 0;
                last;
            }
            $c->{rbuf} .= $chunk;
            $c->{last_active} = $now;
            if (length($c->{rbuf}) > $MAX_HEADER_BYTES + $MAX_BODY_BYTES) {
                $self->_send_response($c, response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0, $now);
                $c->{rbuf} = '';
                return;
            }
            last if $n < 16384;
        } else {
            if ($! == EAGAIN || $! == EINTR) {
                last;
            }
            $self->_close_conn($fd);
            return;
        }
    }

    $self->_process_buffer($fd, $now);
}

sub _process_buffer {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    my $rbuf = $c->{rbuf};
    my $max_reqs = $self->{max_requests};

    while (length($rbuf) > 0 && !$c->{close_after_write}) {
        my $hdr_end = index($rbuf, "\r\n\r\n");
        if ($hdr_end < 0) {
            if (length($rbuf) > $MAX_HEADER_BYTES) {
                $c->{rbuf} = '';
                $self->_send_response($c, response(400, 'text/plain; charset=utf-8', "Header too large\n"), 0, $now);
                return;
            }
            $c->{rbuf} = $rbuf;
            return;
        }

        # Ultra-fast zero-regex GET fast path
        my $sp1 = index($rbuf, ' ');
        if ($sp1 == 3 && substr($rbuf, 0, 3) eq 'GET') {
            my $first_crlf = index($rbuf, "\r\n");
            my $sp2        = index($rbuf, ' ', 4);
            if ($sp2 > 4 && $sp2 < $first_crlf) {
                my $proto = substr($rbuf, $sp2 + 1, $first_crlf - $sp2 - 1);
                if ($proto eq 'HTTP/1.1' || $proto eq 'HTTP/1.0') {
                    my $version = ($proto eq 'HTTP/1.1') ? '1.1' : '1.0';
                    my $target  = substr($rbuf, 4, $sp2 - 4);
                    my $is_simple_get = 1;
                    my $keep_alive;
                    if ($first_crlf == $hdr_end) {
                        $keep_alive = ($version eq '1.1') ? 1 : 0;
                    } else {
                        my $hdr_lc = lc(substr($rbuf, $first_crlf, $hdr_end - $first_crlf + 2));
                        if (index($hdr_lc, "\r\ncontent-length:") >= 0
                            || index($hdr_lc, "\r\ntransfer-encoding:") >= 0)
                        {
                            $is_simple_get = 0;
                        } else {
                            my $ka_pos = index($rbuf, "\r\nConnection: keep-alive\r\n", $first_crlf);
                            if ($ka_pos >= 0 && $ka_pos < $hdr_end) {
                                $keep_alive = 1;
                            } elsif ($version eq '1.1') {
                                my $cl_pos = index($rbuf, "\r\nConnection: close\r\n", $first_crlf);
                                if ($cl_pos >= 0 && $cl_pos < $hdr_end) {
                                    $keep_alive = 0;
                                } else {
                                    my $c_pos = index($hdr_lc, "\r\nconnection:");
                                    if ($c_pos >= 0) {
                                        my $eol = index($hdr_lc, "\r\n", $c_pos + 13);
                                        my $val = substr($hdr_lc, $c_pos + 13, $eol - $c_pos - 13);
                                        $keep_alive = (index($val, 'close') >= 0) ? 0 : 1;
                                    } else {
                                        $keep_alive = 1;
                                    }
                                }
                            } else {
                                my $c_pos = index($hdr_lc, "\r\nconnection:");
                                if ($c_pos >= 0) {
                                    my $eol = index($hdr_lc, "\r\n", $c_pos + 13);
                                    my $val = substr($hdr_lc, $c_pos + 13, $eol - $c_pos - 13);
                                    $keep_alive = (index($val, 'keep-alive') >= 0) ? 1 : 0;
                                } else {
                                    $keep_alive = 0;
                                }
                            }
                        }
                    }

                    if ($is_simple_get) {
                        if ($max_reqs > 0 && ($self->{handled} + 1) >= $max_reqs) {
                            $keep_alive = 0;
                        }

                        my $total_needed = $hdr_end + 4;
                        if (length($rbuf) == $total_needed) {
                            $rbuf = '';
                        } else {
                            substr($rbuf, 0, $total_needed, '');
                        }

                        my $qpos = index($target, '?');
                        my ($raw_path, $raw_query, $query);
                        if ($qpos >= 0) {
                            $raw_path  = substr($target, 0, $qpos);
                            $raw_query = substr($target, $qpos + 1);
                            # Defer parse_query until needed (skips regexes on cached GET hits)
                            $query     = length($raw_query) > 0 ? undef : {};
                        } else {
                            $raw_path  = $target;
                            $raw_query = '';
                            $query     = {};
                        }

                        my $path = (index($raw_path, '%') >= 0 || index($raw_path, '+') >= 0)
                            ? url_decode($raw_path)
                            : $raw_path;

                        my $req = ($self->{_get_req} ||= {
                            method     => 'GET',
                            headers    => {},
                            body       => '',
                            form       => {},
                            json       => undef,
                        });
                        $req->{target}     = $target;
                        $req->{path}       = $path;
                        $req->{raw_path}   = $raw_path;
                        $req->{raw_query}  = $raw_query;
                        $req->{query}      = $query;
                        $req->{version}    = $version;
                        $req->{keep_alive} = $keep_alive;

                        my $res = eval { $self->{handler}->($req) };
                        if ($@) {
                            my $err = $@;
                            $res = response(500, 'text/plain; charset=utf-8', "Internal Server Error: $err\n");
                            $keep_alive = 0;
                        }

                        $self->{handled}++;
                        $c->{req_count}++;
                        $self->_send_response($c, $res, $keep_alive, $now);
                        return unless $self->{conns}{$fd};
                        next;
                    }
                }
            }
        }

        # Full RFC HTTP/1.1 header + Content-Length + JSON/form body parser (POST, etc.)
        my $raw_hdr = substr($rbuf, 0, $hdr_end);
        my @lines = split /\r\n/, $raw_hdr;
        my $req_line = shift @lines;
        if (!defined $req_line || $req_line !~ /^([A-Z]+)\s+(\S+)\s+HTTP\/(1\.[01])$/) {
            $c->{rbuf} = '';
            $self->_send_response($c, response(400, 'text/plain; charset=utf-8', "Bad Request\n"), 0, $now);
            return;
        }
        my ($method, $target, $version) = ($1, $2, $3);

        my %headers;
        for my $line (@lines) {
            if ($line =~ /^([^:]+):\s*(.*)$/) {
                my ($k, $v) = (lc($1), $2);
                $v =~ s/\s+$//;
                $headers{$k} = $v;
            }
        }

        if (exists $headers{'transfer-encoding'}) {
            $c->{rbuf} = '';
            $self->_send_response($c, response(501, 'text/plain; charset=utf-8', "Transfer-Encoding Not Implemented\n"), 0, $now);
            return;
        }

        my $content_length = 0;
        if (defined $headers{'content-length'}) {
            if ($headers{'content-length'} =~ /^(\d+)$/) {
                $content_length = $1 + 0;
            } else {
                $c->{rbuf} = '';
                $self->_send_response($c, response(400, 'text/plain; charset=utf-8', "Invalid Content-Length\n"), 0, $now);
                return;
            }
        }

        if ($content_length > $MAX_BODY_BYTES) {
            $c->{rbuf} = '';
            $self->_send_response($c, response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0, $now);
            return;
        }

        my $total_needed = $hdr_end + 4 + $content_length;
        if (length($rbuf) < $total_needed) {
            $c->{rbuf} = $rbuf;
            return;
        }

        my $body = $content_length > 0
            ? substr($rbuf, $hdr_end + 4, $content_length)
            : '';
        if (length($rbuf) == $total_needed) {
            $rbuf = '';
        } else {
            substr($rbuf, 0, $total_needed, '');
        }

        my $conn_hdr = lc($headers{'connection'} || '');
        my $keep_alive;
        if ($version eq '1.1') {
            $keep_alive = ($conn_hdr eq 'close') ? 0 : 1;
        } else {
            $keep_alive = ($conn_hdr eq 'keep-alive') ? 1 : 0;
        }
        if ($max_reqs > 0 && ($self->{handled} + 1) >= $max_reqs) {
            $keep_alive = 0;
        }

        my $qpos = index($target, '?');
        my ($raw_path, $raw_query, $query);
        if ($qpos >= 0) {
            $raw_path  = substr($target, 0, $qpos);
            $raw_query = substr($target, $qpos + 1);
            $query     = length($raw_query) > 0 ? parse_query($raw_query) : {};
        } else {
            $raw_path  = $target;
            $raw_query = '';
            $query     = {};
        }
        my $path = (index($raw_path, '%') >= 0 || index($raw_path, '+') >= 0)
            ? url_decode($raw_path)
            : $raw_path;

        my $ctype = lc($headers{'content-type'} || '');
        my $form  = {};
        my $json  = undef;
        if (length($body) > 0) {
            if ($ctype =~ m{application/x-www-form-urlencoded}) {
                $form = parse_query($body);
            } elsif ($ctype =~ m{application/json}) {
                my $decoded = eval { decode_json($body) };
                $json = $decoded if !$@ && ref($decoded);
            }
        }

        my $req = {
            method       => $method,
            target       => $target,
            path         => $path,
            raw_path     => $raw_path,
            raw_query    => $raw_query,
            query        => $query,
            version      => $version,
            headers      => \%headers,
            body         => $body,
            form         => $form,
            json         => $json,
            keep_alive   => $keep_alive,
        };

        my $res = eval { $self->{handler}->($req) };
        if ($@) {
            my $err = $@;
            $res = response(500, 'text/plain; charset=utf-8', "Internal Server Error: $err\n");
            $keep_alive = 0;
        }

        $self->{handled}++;
        $c->{req_count}++;
        $self->_send_response($c, $res, $keep_alive, $now);
        return unless $self->{conns}{$fd};
    }

    $c->{rbuf} = $rbuf;
}

sub _send_response {
    my ($self, $c, $res, $keep_alive, $now) = @_;

    my $wire;
    if ($keep_alive && defined $res->{_wire_ka}) {
        $wire = $res->{_wire_ka};
    } elsif (!$keep_alive && defined $res->{_wire_close}) {
        $wire = $res->{_wire_close};
    } else {
        my $status  = $res->{status} || 200;
        my $reason  = $STATUS_TEXT{$status} || 'OK';
        my $body    = defined $res->{body} ? $res->{body} : '';
        my $headers = $res->{headers};
        my $ctype   = $res->{content_type} || ($headers && $headers->{'Content-Type'}) || 'text/html; charset=utf-8';
        my $len     = length($body);

        my $conn_val = $keep_alive ? 'keep-alive' : 'close';
        $wire = "HTTP/1.1 $status $reason\r\n"
              . "Server: C2Wiki-Perl5/1.0\r\n"
              . "Content-Type: $ctype\r\n"
              . "Content-Length: $len\r\n"
              . "Connection: $conn_val\r\n";

        if ($headers && %$headers) {
            for my $k (sort keys %$headers) {
                my $lk = lc($k);
                next if $lk eq 'content-type' || $lk eq 'content-length' || $lk eq 'connection';
                $wire .= "$k: $headers->{$k}\r\n";
            }
        }
        $wire .= "\r\n" . $body;

        if ($res->{_cacheable}) {
            if ($keep_alive) {
                $res->{_wire_ka} = $wire;
            } else {
                $res->{_wire_close} = $wire;
            }
        }
    }

    if (!$keep_alive) {
        $c->{close_after_write} = 1;
        vec($self->{rin}, $c->{fd}, 1) = 0;
    }

    if (length($c->{wbuf}) == 0) {
        my $wlen = length($wire);
        my $n = syswrite($c->{sock}, $wire);
        if (defined $n) {
            if ($n == $wlen) {
                $c->{last_active} = $now if defined $now;
                if ($c->{close_after_write}) {
                    $self->_close_conn($c->{fd});
                }
                return;
            } elsif ($n > 0) {
                $c->{wbuf} = substr($wire, $n);
                $self->{pending_writes}++;
                $c->{last_active} = $now if defined $now;
                return;
            }
        } elsif ($! != EAGAIN && $! != EINTR) {
            $self->_close_conn($c->{fd});
            return;
        }
        $c->{wbuf} = $wire;
        $self->{pending_writes}++;
    } else {
        $c->{wbuf} .= $wire;
    }
}

sub _handle_write {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (length($c->{wbuf}) > 0) {
        my $n = syswrite($c->{sock}, $c->{wbuf});
        if (defined $n && $n > 0) {
            if ($n == length($c->{wbuf})) {
                $c->{wbuf} = '';
                $self->{pending_writes}--;
            } else {
                substr($c->{wbuf}, 0, $n, '');
            }
            $c->{last_active} = $now;
        } elsif (!defined $n && ($! == EAGAIN || $! == EINTR)) {
            last;
        } else {
            $self->_close_conn($fd);
            return;
        }
    }

    if (length($c->{wbuf}) == 0 && $c->{close_after_write}) {
        $self->_close_conn($fd);
    }
}

sub _sweep_idle {
    my ($self, $now) = @_;
    my $limit = $self->{idle_timeout};
    for my $fd (keys %{ $self->{conns} }) {
        my $c = $self->{conns}{$fd};
        if ($now - $c->{last_active} > $limit) {
            $self->_close_conn($fd);
        }
    }
}

sub _close_conn {
    my ($self, $fd) = @_;
    my $c = delete $self->{conns}{$fd};
    $self->{fds_dirty} = 1;
    if ($c) {
        vec($self->{rin}, $fd, 1) = 0;
        if (length($c->{wbuf}) > 0) {
            $self->{pending_writes}--;
            $c->{wbuf} = '';
        }
        CORE::close($c->{sock}) if $c->{sock};
    }
}

sub response {
    my ($status, $content_type, $body, $headers) = @_;
    return {
        status       => $status,
        content_type => $content_type,
        body         => defined $body ? $body : '',
        headers      => $headers || {},
    };
}

sub json_response {
    my ($status, $data, $headers) = @_;
    my $payload = encode_json($data);
    return response($status, 'application/json; charset=utf-8', $payload, $headers);
}

sub redirect {
    my ($location, $status) = @_;
    $status = 303 unless defined $status;
    return response(
        $status,
        'text/plain; charset=utf-8',
        "Redirecting to $location\n",
        { Location => $location },
    );
}

sub url_decode {
    my ($s) = @_;
    return '' unless defined $s;
    return $s if index($s, '+') < 0 && index($s, '%') < 0;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg if index($s, '%') >= 0;
    return $s;
}

sub url_encode {
    my ($s) = @_;
    return '' unless defined $s;
    return $s if $s !~ /[^A-Za-z0-9\-_.~]/;
    $s =~ s/([^A-Za-z0-9\-_.~])/sprintf("%%%02X", ord($1))/eg;
    return $s;
}

sub parse_query {
    my ($qs) = @_;
    my %out;
    return \%out unless defined $qs && length($qs) > 0;
    for my $pair (split /&/, $qs) {
        next unless length($pair) > 0;
        my ($k, $v) = split /=/, $pair, 2;
        $k = url_decode($k);
        $v = defined $v ? url_decode($v) : '';
        $out{$k} = $v;
    }
    return \%out;
}

sub format_utc {
    my ($epoch) = @_;
    $epoch = int(time()) unless defined $epoch;
    my ($sec, $min, $hour, $mday, $mon, $year) = gmtime($epoch);
    return sprintf(
        "%04d-%02d-%02d %02d:%02d:%02d UTC",
        $year + 1900, $mon + 1, $mday, $hour, $min, $sec
    );
}

1;
