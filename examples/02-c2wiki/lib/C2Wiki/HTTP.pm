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

    my $self = {
        host          => $host,
        port          => $server->sockport(),
        server        => $server,
        server_fd     => fileno($server),
        handler       => $handler,
        max_requests  => $opts{max_requests} || 0,
        idle_timeout  => $opts{idle_timeout} || $IDLE_TIMEOUT_SEC,
        handled       => 0,
        conns         => {},
        stopping      => 0,
        last_sweep    => time(),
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
}

sub run {
    my ($self) = @_;
    while (!$self->{stopping}) {
        $self->step(0.10);
        if ($self->{max_requests} > 0 && $self->{handled} >= $self->{max_requests}) {
            # Drain any pending outgoing responses before exit
            my $pending = 0;
            for my $c (values %{ $self->{conns} }) {
                $pending++ if length($c->{wbuf}) > 0;
            }
            last if $pending == 0;
        }
    }
    $self->close();
}

sub step {
    my ($self, $timeout) = @_;
    $timeout = 0.05 unless defined $timeout;

    my $rin = '';
    my $win = '';
    my $accepting = !$self->{stopping}
        && ($self->{max_requests} == 0 || $self->{handled} < $self->{max_requests});

    if ($accepting && defined $self->{server_fd}) {
        vec($rin, $self->{server_fd}, 1) = 1;
    }

    for my $fd (keys %{ $self->{conns} }) {
        my $c = $self->{conns}{$fd};
        if (!$c->{close_after_write}) {
            vec($rin, $fd, 1) = 1;
        }
        if (length($c->{wbuf}) > 0) {
            vec($win, $fd, 1) = 1;
        }
    }

    my $rout = $rin;
    my $wout = $win;
    my $nready = select($rout, $wout, undef, $timeout);
    if (!defined $nready || $nready < 0) {
        return 0 if $! == EINTR;
        return 0;
    }

    my $now = time();

    if ($nready > 0) {
        if ($accepting && defined $self->{server_fd} && vec($rout, $self->{server_fd}, 1)) {
            $self->_accept_clients($now);
        }

        my @fds = keys %{ $self->{conns} };
        for my $fd (@fds) {
            my $c = $self->{conns}{$fd};
            next unless $c;

            if (vec($rout, $fd, 1)) {
                $self->_handle_read($fd, $now);
            }

            $c = $self->{conns}{$fd};
            next unless $c;

            if (vec($wout, $fd, 1) || length($c->{wbuf}) > 0) {
                $self->_handle_write($fd, $now);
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
        if (!$client) {
            last;
        }
        $client->blocking(0);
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
                last;
            }
            $c->{rbuf} .= $chunk;
            $c->{last_active} = $now;
            if (length($c->{rbuf}) > $MAX_HEADER_BYTES + $MAX_BODY_BYTES) {
                $self->_queue_response($c, response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0);
                $c->{rbuf} = '';
                return;
            }
        } else {
            if ($! == EAGAIN || $! == EINTR) {
                last;
            }
            $self->_close_conn($fd);
            return;
        }
    }

    $self->_process_buffer($fd);
}

sub _process_buffer {
    my ($self, $fd) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (length($c->{rbuf}) > 0 && !$c->{close_after_write}) {
        my $hdr_end = index($c->{rbuf}, "\r\n\r\n");
        if ($hdr_end < 0) {
            if (length($c->{rbuf}) > $MAX_HEADER_BYTES) {
                $self->_queue_response($c, response(400, 'text/plain; charset=utf-8', "Header too large\n"), 0);
                $c->{rbuf} = '';
            }
            return;
        }

        my $raw_hdr = substr($c->{rbuf}, 0, $hdr_end);
        my @lines = split /\r\n/, $raw_hdr;
        my $req_line = shift @lines;
        if (!defined $req_line || $req_line !~ /^([A-Z]+)\s+(\S+)\s+HTTP\/(1\.[01])$/) {
            $self->_queue_response($c, response(400, 'text/plain; charset=utf-8', "Bad Request\n"), 0);
            $c->{rbuf} = '';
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

        my $content_length = 0;
        if (defined $headers{'content-length'}) {
            if ($headers{'content-length'} =~ /^(\d+)$/) {
                $content_length = $1 + 0;
            } else {
                $self->_queue_response($c, response(400, 'text/plain; charset=utf-8', "Invalid Content-Length\n"), 0);
                $c->{rbuf} = '';
                return;
            }
        }

        if ($content_length > $MAX_BODY_BYTES) {
            $self->_queue_response($c, response(413, 'text/plain; charset=utf-8', "Payload Too Large\n"), 0);
            $c->{rbuf} = '';
            return;
        }

        my $total_needed = $hdr_end + 4 + $content_length;
        return if length($c->{rbuf}) < $total_needed;

        my $body = $content_length > 0
            ? substr($c->{rbuf}, $hdr_end + 4, $content_length)
            : '';
        substr($c->{rbuf}, 0, $total_needed, '');

        my $conn_hdr = lc($headers{'connection'} || '');
        my $keep_alive;
        if ($version eq '1.1') {
            $keep_alive = ($conn_hdr eq 'close') ? 0 : 1;
        } else {
            $keep_alive = ($conn_hdr eq 'keep-alive') ? 1 : 0;
        }
        if ($self->{max_requests} > 0 && ($self->{handled} + 1) >= $self->{max_requests}) {
            $keep_alive = 0;
        }

        my ($raw_path, $raw_query) = split /\?/, $target, 2;
        $raw_query = '' unless defined $raw_query;
        my $path = url_decode($raw_path);
        my $query = parse_query($raw_query);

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
        $self->_queue_response($c, $res, $keep_alive);
    }
}

sub _queue_response {
    my ($self, $c, $res, $keep_alive) = @_;
    my $status  = $res->{status} || 200;
    my $reason  = $STATUS_TEXT{$status} || 'OK';
    my $body    = defined $res->{body} ? $res->{body} : '';
    my $headers = $res->{headers} || {};
    my $ctype   = $res->{content_type} || $headers->{'Content-Type'} || 'text/html; charset=utf-8';
    my $len     = length($body);

    my $conn_val = $keep_alive ? 'keep-alive' : 'close';
    my $wire = "HTTP/1.1 $status $reason\r\n"
             . "Server: C2Wiki-Perl5/1.0\r\n"
             . "Content-Type: $ctype\r\n"
             . "Content-Length: $len\r\n"
             . "Connection: $conn_val\r\n";

    for my $k (sort keys %$headers) {
        next if lc($k) eq 'content-type' || lc($k) eq 'content-length' || lc($k) eq 'connection';
        $wire .= "$k: $headers->{$k}\r\n";
    }
    $wire .= "\r\n" . $body;

    $c->{wbuf} .= $wire;
    $c->{close_after_write} = 1 unless $keep_alive;
}

sub _handle_write {
    my ($self, $fd, $now) = @_;
    my $c = $self->{conns}{$fd};
    return unless $c;

    while (length($c->{wbuf}) > 0) {
        my $n = syswrite($c->{sock}, $c->{wbuf});
        if (defined $n && $n > 0) {
            substr($c->{wbuf}, 0, $n, '');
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
    if ($c && $c->{sock}) {
        CORE::close($c->{sock});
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
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return $s;
}

sub url_encode {
    my ($s) = @_;
    return '' unless defined $s;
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
