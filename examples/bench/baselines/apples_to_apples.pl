#!/usr/bin/env perl
use strict;
use warnings;
use IO::Socket::INET;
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

sub esc {
    my $s = $_[0];
    if ($s =~ /[&<>"]/) {
        $s =~ s/&/&amp;/g;
        $s =~ s/</&lt;/g;
        $s =~ s/>/&gt;/g;
        $s =~ s/"/&quot;/g;
    }
    return $s;
}

sub render_home {
    my @parts = (
        '<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff">',
        '<table width="100%" bgcolor="#006666"><tr><td><font color="#ffffff"><b>SlashBBS</b></font></td></tr></table>',
    );
    for my $s (@STORIES) {
        push @parts,
            '<table width="100%" border="1"><tr><td bgcolor="#006666"><font color="#ffffff"><b>',
            esc($s->{title}),
            '</b></font></td></tr><tr><td>Posted by ',
            esc($s->{author}), ' [', esc($s->{topic}), '] (Score:', $s->{score}, ', ', $s->{comments},
            ' comments)</td></tr><tr><td>',
            esc($s->{body}),
            '</td></tr></table>';
    }
    push @parts, '</body></html>';
    return join('', @parts);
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

while (1) {
    my $rout = $rin;
    my $nready = select($rout, undef, undef, 1.0);
    next if !defined($nready) || $nready <= 0;

    if (vec($rout, $sfd, 1)) {
        while (my $c = $srv->accept()) {
            $c->blocking(0);
            my $fd = fileno($c);
            $socks{$fd} = $c;
            $rbufs{$fd} = '';
            vec($rin, $fd, 1) = 1;
        }
    }

    for my $fd (keys %socks) {
        next unless vec($rout, $fd, 1);
        my $sock = $socks{$fd};
        my $got = sysread($sock, my $chunk, 16384);
        if (!defined($got) || $got == 0) {
            if (!defined($got) && ($! == EAGAIN || $! == EINTR)) {
                next;
            }
            vec($rin, $fd, 1) = 0;
            close($sock);
            delete $socks{$fd};
            delete $rbufs{$fd};
            next;
        }
        $rbufs{$fd} .= $chunk;
        while (1) {
            my $end = index($rbufs{$fd}, "\r\n\r\n");
            last if $end < 0;
            my $sp1 = index($rbufs{$fd}, ' ');
            my $sp2 = index($rbufs{$fd}, ' ', $sp1 + 1);
            my $path = ($sp1 > 0 && $sp2 > $sp1) ? substr($rbufs{$fd}, $sp1 + 1, $sp2 - $sp1 - 1) : '/';
            substr($rbufs{$fd}, 0, $end + 4, '');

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
        }
    }
}
