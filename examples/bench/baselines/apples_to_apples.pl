#!/usr/bin/env perl
use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(encode_json);

$SIG{PIPE} = 'IGNORE';
$| = 1;

my $host = '127.0.0.1';
my $port = 0;
for (my $i = 0; $i < @ARGV; $i++) {
    if    ($ARGV[$i] eq '--host' && defined $ARGV[$i + 1]) { $host = $ARGV[++$i]; }
    elsif ($ARGV[$i] eq '--port' && defined $ARGV[$i + 1]) { $port = int($ARGV[++$i]); }
}

my @TOPICS = ('Linux', 'Perl', 'Hardware', 'BSD', 'AskSlashBBS');
my @STORIES;
for my $i (1 .. 25) {
    my $topic = $TOPICS[($i - 1) % 5];
    push @STORIES, {
        id       => $i,
        title    => "Y2K Dispatch #$i: $topic Runtime & Kernel Benchmarks",
        author   => "cmdr_$i",
        topic    => $topic,
        score    => 10 + ($i % 7),
        comments => 8,
        body     => "Zero-dependency classic Perl 5 and non-blocking select() multiplexing deliver 2030 throughput on story $i.",
    };
}

sub render_home {
    my $out = '<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff">'
            . '<table width="100%" bgcolor="#006666"><tr><td><font color="#ffffff"><b>SlashBBS</b></font></td></tr></table>';
    for my $s (@STORIES) {
        my $ti = $s->{title};  if ($ti =~ /[&<>"]/) { $ti =~ s/&/&amp;/g; $ti =~ s/</&lt;/g; $ti =~ s/>/&gt;/g; $ti =~ s/"/&quot;/g; }
        my $au = $s->{author}; if ($au =~ /[&<>"]/) { $au =~ s/&/&amp;/g; $au =~ s/</&lt;/g; $au =~ s/>/&gt;/g; $au =~ s/"/&quot;/g; }
        my $to = $s->{topic};  if ($to =~ /[&<>"]/) { $to =~ s/&/&amp;/g; $to =~ s/</&lt;/g; $to =~ s/>/&gt;/g; $to =~ s/"/&quot;/g; }
        my $bo = $s->{body};   if ($bo =~ /[&<>"]/) { $bo =~ s/&/&amp;/g; $bo =~ s/</&lt;/g; $bo =~ s/>/&gt;/g; $bo =~ s/"/&quot;/g; }
        $out .= "<table width=\"100%\" border=\"1\"><tr><td bgcolor=\"#006666\"><font color=\"#ffffff\"><b>$ti</b></font></td></tr><tr><td>Posted by $au [$to] (Score:$s->{score}, $s->{comments} comments)</td></tr><tr><td>$bo</td></tr></table>";
    }
    $out .= '</body></html>';
    return $out;
}

my $HDR_HTML_PREFIX = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: keep-alive\r\nContent-Length: ";
my $HDR_JSON_PREFIX = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: ";
my $RESP_HEALTH     = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: 28\r\n\r\n{\"status\":\"ok\",\"stories\":25}";
my $RESP_404        = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nContent-Length: 9\r\n\r\nNot Found";

my $srv = IO::Socket::INET->new(
    LocalAddr => $host,
    LocalPort => $port,
    Proto     => 'tcp',
    Listen    => 128,
    ReuseAddr => 1,
) or die "listen: $!";
$srv->blocking(0);
my $actual_port = $srv->sockport();
print "READY http://$host:$actual_port\n";

my $sfd = fileno($srv);
my $rin = '';
vec($rin, $sfd, 1) = 1;
my %socks;
my %rbufs;
my @fds;
my $fds_dirty = 0;

while (1) {
    my $rout = $rin;
    my $nready = select($rout, undef, undef, 1.0);
    next if !defined($nready) || $nready <= 0;

    my $rem = $nready;
    if (vec($rout, $sfd, 1)) {
        $rem--;
        while (my $c = $srv->accept()) {
            $c->blocking(0);
            eval { setsockopt($c, IPPROTO_TCP, TCP_NODELAY, pack('I', 1)); };
            my $fd = fileno($c);
            $socks{$fd} = $c;
            $rbufs{$fd} = '';
            vec($rin, $fd, 1) = 1;
            $fds_dirty = 1;
        }
    }
    next if $rem <= 0;
    if ($fds_dirty) {
        @fds = keys %socks;
        $fds_dirty = 0;
    }

    for my $fd (@fds) {
        next unless vec($rout, $fd, 1);
        $rem--;
        my $sock = $socks{$fd};
        my $chunk = '';
        my $got = sysread($sock, $chunk, 16384);
        if (!defined($got) || $got == 0) {
            if (!defined($got) && ($! == EAGAIN || $! == EINTR)) {
                last if $rem <= 0;
                next;
            }
            vec($rin, $fd, 1) = 0;
            close($sock);
            delete $socks{$fd};
            delete $rbufs{$fd};
            $fds_dirty = 1;
            last if $rem <= 0;
            next;
        }
        my $rbuf = ($rbufs{$fd} eq '') ? $chunk : ($rbufs{$fd} . $chunk);
        while (1) {
            my $end = index($rbuf, "\r\n\r\n");
            last if $end < 0;
            my $sp1 = index($rbuf, ' ');
            my $sp2 = index($rbuf, ' ', $sp1 + 1);
            my $path = ($sp1 > 0 && $sp2 > $sp1) ? substr($rbuf, $sp1 + 1, $sp2 - $sp1 - 1) : '/';
            my $need = $end + 4;
            if (length($rbuf) == $need) {
                $rbuf = '';
            } else {
                $rbuf = substr($rbuf, $need);
            }

            my $resp;
            if ($path eq '/health') {
                $resp = $RESP_HEALTH;
            } elsif ($path eq '/') {
                my $body = render_home();
                $resp = $HDR_HTML_PREFIX . length($body) . "\r\n\r\n" . $body;
            } elsif ($path eq '/api/stories') {
                my $body = encode_json({ stories => \@STORIES });
                $resp = $HDR_JSON_PREFIX . length($body) . "\r\n\r\n" . $body;
            } else {
                $resp = $RESP_404;
            }

            my $w = syswrite($sock, $resp);
            if (!defined($w)) {
                vec($rin, $fd, 1) = 0;
                close($sock);
                delete $socks{$fd};
                delete $rbufs{$fd};
                $fds_dirty = 1;
                $rbuf = '';
                last;
            }
            if ($w < length($resp)) {
                my $off = $w;
                my $len = length($resp);
                while ($off < $len) {
                    my $nw = syswrite($sock, $resp, $len - $off, $off);
                    if (defined $nw && $nw > 0) {
                        $off += $nw;
                    } elsif (!defined($nw) && ($! == EAGAIN || $! == EINTR)) {
                        my $wb = ''; vec($wb, $fd, 1) = 1;
                        select(undef, $wb, undef, 0.1);
                    } else {
                        last;
                    }
                }
            }
            last if $rbuf eq '';
        }
        $rbufs{$fd} = $rbuf if exists $socks{$fd};
        last if $rem <= 0;
    }
}
