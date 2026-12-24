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

sub format_http_date {
    my ($epoch) = @_;
    $epoch = int(defined $epoch ? $epoch : CORE::time());
    my ($sec, $min, $hour, $mday, $mon, $year, $wday) = gmtime($epoch);
    return sprintf(
        '%s, %02d %s %04d %02d:%02d:%02d GMT',
        $WDAY[$wday], $mday, $MON[$mon], $year + 1900, $hour, $min, $sec
    );
}

sub url_decode {
    my ($str) = @_;
    return '' unless defined $str;
    $str =~ tr/+/ /;
    $str =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return $str;
}

sub parse_query {
    my ($qs) = @_;
    my %params;
    return \%params if !defined $qs || $qs eq '';
    for my $pair (split /&/, $qs) {
        next if $pair eq '';
        my ($k, $v) = split /=/, $pair, 2;
        $k = url_decode($k);
        $v = defined $v ? url_decode($v) : '';
        $params{$k} = $v;
    }
    return \%params;
}

sub etag_matches {
    my ($if_none_match, $etag) = @_;
    return 0 if !defined $if_none_match || $if_none_match eq '' || !defined $etag || $etag eq '';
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
    $self->{conns}       = {};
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
    $self->{rin}     = '';
    $self->{win}     = '';
    $self->{running} = 0;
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
            my $pending = 0;
            for my $c (values %{ $self->{conns} }) {
                if (length($c->{outbuf}) > 0) {
                    $pending = 1;
                    last;
                }
            }
            if (!$pending) {
                $self->{running} = 0;
                last;
            }
        }

        my $rout = $self->{rin};
        my $wout = $self->{win};
        my $nfound = select($rout, $wout, undef, 0.25);

        if (!defined $nfound || $nfound < 0) {
            next if $! == EINTR;
            last;
        }

        my $now = time();

        if ($nfound > 0) {
            # Accept pending connections
            if (defined $self->{server_fd} && vec($rout, $self->{server_fd}, 1)) {
                $self->_accept_ready($now);
            }

            # Process readable and writable client sockets
            my @fds = keys %{ $self->{conns} };
            for my $fd (@fds) {
                my $c = $self->{conns}{$fd};
                next unless $c;

                if (vec($rout, $fd, 1)) {
                    $self->_on_readable($fd, $now);
                }

                $c = $self->{conns}{$fd};
                next unless $c;

                if (vec($wout, $fd, 1)) {
                    $self->_on_writable($fd, $now);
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
            close_after_write => 0,
            last_active       => $now,
            reqs              => 0,
        };
        vec($self->{rin}, $fd, 1) = 1;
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
            $c->{inbuf} .= $chunk;
            $c->{last_active} = $now;
            if (length($c->{inbuf}) > $MAX_HEADER_BYTES + $MAX_BODY_BYTES) {
                $self->_queue_response($c, {
                    status  => 413,
                    headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
                    body    => "Payload Too Large\n",
                }, 0, $now);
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

    while (1) {
        my ($state, $req) = _try_parse_request(\$c->{inbuf});
        if ($state == 0) {
            # Need more bytes
            last;
        }
        if ($state < 0) {
            my $code = ($state == -413) ? 413 : 400;
            $self->_queue_response($c, {
                status  => $code,
                headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
                body    => ($STATUS_TEXT{$code} || 'Bad Request') . "\n",
            }, 0, $now);
            $c->{close_after_write} = 1;
            vec($self->{rin}, $fd, 1) = 0;
            last;
        }

        $c->{reqs}++;
        $self->{total_reqs}++;

        my $conn_hdr = lc($req->{headers}{'connection'} || '');
        my $keep_alive = 1;
        if ($req->{version} eq '1.0') {
            $keep_alive = ($conn_hdr =~ /\bkeep-alive\b/) ? 1 : 0;
        } else {
            $keep_alive = ($conn_hdr =~ /\bclose\b/) ? 0 : 1;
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

        $self->_queue_response($c, $res, $keep_alive, $now, $req->{method});

        if (!$keep_alive) {
            $c->{close_after_write} = 1;
            vec($self->{rin}, $fd, 1) = 0;
            last;
        }
    }

    # Immediately attempt non-blocking coalesced flush to minimize latency
    if ($self->{conns}{$fd} && length($c->{outbuf}) > 0) {
        $self->_try_flush($fd, $now);
    }
}

sub _try_parse_request {
    my ($buf_ref) = @_;
    my $hdr_end = index($$buf_ref, "\r\n\r\n");
    my $sep_len = 4;
    if ($hdr_end < 0) {
        # Tolerate bare LF in dev tools
        my $lf_end = index($$buf_ref, "\n\n");
        if ($lf_end >= 0) {
            $hdr_end = $lf_end;
            $sep_len = 2;
        } else {
            return (-400, undef) if length($$buf_ref) > $MAX_HEADER_BYTES;
            return (0, undef);
        }
    }
    return (-400, undef) if $hdr_end > $MAX_HEADER_BYTES;

    my $raw_hdr = substr($$buf_ref, 0, $hdr_end);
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
    if ($te =~ /\bchunked\b/) {
        my $pos = $body_start;
        my $len = length($$buf_ref);
        my $decoded = '';
        while (1) {
            my $crlf = index($$buf_ref, "\r\n", $pos);
            return (0, undef) if $crlf < 0;
            my $size_line = substr($$buf_ref, $pos, $crlf - $pos);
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
            $decoded .= substr($$buf_ref, $pos, $chunk_len);
            $pos += $chunk_len + 2;
        }
        $body = $decoded;
    } elsif (defined $headers{'content-length'}) {
        my $cl = $headers{'content-length'};
        return (-400, undef) unless $cl =~ /^\d+$/;
        return (-413, undef) if $cl > $MAX_BODY_BYTES;
        return (0, undef) if length($$buf_ref) < $body_start + $cl;
        $body = substr($$buf_ref, $body_start, $cl);
        $total_consumed = $body_start + $cl;
    }

    substr($$buf_ref, 0, $total_consumed, '');

    my ($path, $qs) = split /\?/, $target, 2;
    $path = '/' if !defined $path || $path eq '';
    $qs   = ''  if !defined $qs;

    my $query = parse_query($qs);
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

sub _queue_response {
    my ($self, $c, $res, $keep_alive, $now, $method) = @_;
    my $status = int($res->{status} || 200);
    my $reason = $STATUS_TEXT{$status} || 'OK';
    my $body   = defined $res->{body} ? $res->{body} : '';
    my $hdrs   = $res->{headers} || {};

    my $no_body = ($status == 304 || $status == 204 || (defined $method && $method eq 'HEAD'));

    my %lower_seen;
    my $out = "HTTP/1.1 $status $reason\r\n";

    for my $k (sort keys %$hdrs) {
        my $v = $hdrs->{$k};
        next unless defined $v;
        my $lk = lc($k);
        next if $lk eq 'content-length' || $lk eq 'connection' || $lk eq 'transfer-encoding';
        $lower_seen{$lk} = 1;
        $out .= "$k: $v\r\n";
    }

    if (!$lower_seen{'date'}) {
        $out .= 'Date: ' . format_http_date($now) . "\r\n";
    }
    if (!$lower_seen{'server'}) {
        $out .= "Server: PlanetWire/1.0\r\n";
    }
    if (!$no_body) {
        if (!$lower_seen{'content-type'}) {
            $out .= "Content-Type: text/html; charset=utf-8\r\n";
        }
        $out .= 'Content-Length: ' . length($body) . "\r\n";
    }
    $out .= 'Connection: ' . ($keep_alive ? 'keep-alive' : 'close') . "\r\n";
    $out .= "\r\n";
    $out .= $body unless $no_body;

    $c->{outbuf} .= $out;
    vec($self->{win}, $c->{fd}, 1) = 1;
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
            substr($c->{outbuf}, 0, $written, '');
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
        vec($self->{win}, $fd, 1) = 0;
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
    vec($self->{rin}, $fd, 1) = 0;
    vec($self->{win}, $fd, 1) = 0;
    if ($c && $c->{sock}) {
        close($c->{sock});
    }
}

1;
