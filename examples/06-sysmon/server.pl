#!/usr/bin/env perl
use strict;
use warnings;

my $ROOT;
BEGIN {
    $ROOT = $0;
    $ROOT =~ s{[^/\\]+$}{};
    $ROOT = '.' if $ROOT eq '';
    $ROOT =~ s{/$}{};
    unshift @INC, "$ROOT/lib";
}

use IO::Socket::INET;
use JSON::PP qw(encode_json);
use Time::HiRes qw(time);
use SysMon::PosixDB;
use SysMon::Report;
use SysMon::TextMath;
require SysMon::LowLevel;

my $HOST      = '127.0.0.1';
my $PORT      = 8086;
my $SELF_TEST = 0;
my $DATA_DIR  = "/tmp/sysmon_data_$$";

for (my $i = 0; $i < @ARGV; $i++) {
    if ($ARGV[$i] eq '--host' && defined $ARGV[$i + 1]) {
        $HOST = $ARGV[++$i];
    } elsif ($ARGV[$i] eq '--port' && defined $ARGV[$i + 1]) {
        $PORT = int($ARGV[++$i]);
    } elsif ($ARGV[$i] eq '--data-dir' && defined $ARGV[$i + 1]) {
        $DATA_DIR = $ARGV[++$i];
    } elsif ($ARGV[$i] eq '--no-cache') {
        # Dynamic live probe server; accepted for benchmark harness CLI parity
    } elsif ($ARGV[$i] eq '--self-test') {
        $SELF_TEST = 1;
    }
}

# Read embedded Y2K ASCII banner & host catalog from __DATA__ (exercises LoadDataHandle)
my $BANNER_TXT = '';
my @SEED_HOSTS;
while (my $line = <DATA>) {
    if ($line =~ /^HOST\|([^|]+)\|([0-9.]+)\|(\S+)/) {
        push @SEED_HOSTS, { host => $1, load => $2 + 0.0, status => $3 };
    } else {
        $BANNER_TXT .= $line;
    }
}

sub html_esc {
    my ($s) = @_;
    $s //= '';
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    return $s;
}

sub render_dashboard_html {
    my $snap   = SysMon::PosixDB::process_snapshot();
    my $users  = SysMon::PosixDB::collect_users(6);
    my $protos = SysMon::PosixDB::collect_protocols(6);
    my $svcs   = SysMon::PosixDB::collect_services(6);
    my $ascii  = SysMon::Report::render_ascii_report(\@SEED_HOSTS);

    my $u_rows = '';
    for my $u (@$users) {
        $u_rows .= sprintf(
            "<tr><td>%s</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td></tr>\n",
            html_esc($u->{name}), $u->{uid}, $u->{gid}, html_esc($u->{dir}), html_esc($u->{shell})
        );
    }
    my $s_rows = '';
    for my $sv (@$svcs) {
        $s_rows .= sprintf(
            "<tr><td>%s</td><td>%d</td><td>%s</td></tr>\n",
            html_esc($sv->{name}), $sv->{port}, html_esc($sv->{proto})
        );
    }

    my $pre_html = html_esc($BANNER_TXT . $ascii);
    return <<"HTML";
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
<title>SysMon 2000 -- Unix Ops Console</title>
<style type="text/css">
body { background:#e4e8ec; color:#111; font-family:Verdana,Arial,sans-serif; font-size:12px; margin:0; }
.top { background:#003366; color:#fff; padding:8px 14px; font-weight:bold; }
.wrap { padding:12px 14px; }
table { border-collapse:collapse; width:100%; background:#fff; margin-bottom:12px; }
th { background:#336699; color:#fff; text-align:left; padding:4px 6px; font-size:11px; }
td { border:1px solid #ccc; padding:4px 6px; font-size:11px; }
pre { background:#102030; color:#99ff99; padding:8px; font-size:11px; }
</style>
</head>
<body>
<div class="top">SysMon 2000 :: Zero-Dependency Unix Ops Console (PID $snap->{pid} | PPID $snap->{ppid} | PGRP $snap->{pgrp})</div>
<div class="wrap">
<pre>$pre_html</pre>
<table>
<tr><th>User</th><th>UID</th><th>GID</th><th>Home</th><th>Shell</th></tr>
$u_rows
</table>
<table>
<tr><th>Service</th><th>Port</th><th>Proto</th></tr>
$s_rows
</table>
<p>TCP=$snap->{tcp_proto} | HTTP=$snap->{http_svc} | Localhost=$snap->{localhost} | Tag=$snap->{cred_tag}</p>
</div>
</body>
</html>
HTML
}

sub handle_request {
    my ($method, $path) = @_;
    if ($path eq '/health') {
        return (200, 'application/json', encode_json({ status => 'ok', app => '06-sysmon' }));
    }
    if ($path eq '/api/snapshot') {
        my $snap = SysMon::PosixDB::process_snapshot();
        my $users = SysMon::PosixDB::collect_users(8);
        my $groups = SysMon::PosixDB::collect_groups(8);
        my ($hosts, $nets) = SysMon::PosixDB::collect_hosts_and_nets();
        return (200, 'application/json', encode_json({
            snapshot => $snap,
            users    => $users,
            groups   => $groups,
            hosts    => $hosts,
            nets     => $nets,
            protos   => SysMon::PosixDB::collect_protocols(8),
            services => SysMon::PosixDB::collect_services(8),
        }));
    }
    if ($path eq '/report.txt') {
        return (200, 'text/plain; charset=utf-8', SysMon::Report::render_ascii_report(\@SEED_HOSTS));
    }
    if ($path eq '/') {
        return (200, 'text/html; charset=utf-8', render_dashboard_html());
    }
    return (404, 'text/plain', "Not Found\n");
}

sub run_self_test {
    mkdir($DATA_DIR, 0755) unless -d $DATA_DIR;
    my $snap = SysMon::PosixDB::process_snapshot();
    my $u0   = SysMon::PosixDB::lookup_user(0);
    my $u_nm = $u0 ? SysMon::PosixDB::lookup_user($u0->{name}) : undef;
    my $g0   = SysMon::PosixDB::lookup_group(0);
    my $g_nm = $g0 ? SysMon::PosixDB::lookup_group($g0->{name}) : undef;
    my $fs   = SysMon::PosixDB::inspect_dir_and_fs($DATA_DIR);
    my $wb   = SysMon::Report::run_workbench_checks($DATA_DIR);
    my $tm   = SysMon::TextMath::run_analytics();
    my $ll   = SysMon::LowLevel::run_io_and_sockets($DATA_DIR);

    my ($code, $ct, $body) = handle_request('GET', '/');
    my ($ac, $act, $abody) = handle_request('GET', '/api/snapshot');
    my ($rc, $rct, $rbody) = handle_request('GET', '/report.txt');
    rmdir($DATA_DIR);

    die "PosixDB fs check failed"   unless $fs->{ok};
    die "Report workbench failed"   unless $wb->{ok};
    die "TextMath analytics failed" unless $tm->{ok};
    die "LowLevel IO/socket failed" unless $ll->{ok};
    die "HTTP dashboard failed"     unless $code == 200 && $body =~ /SysMon 2000/;
    die "HTTP snapshot failed"      unless $ac == 200 && $abody =~ /"snapshot"/;
    die "HTTP report failed"        unless $rc == 200 && $rbody =~ /SYSMON 2000 OPS REPORT/;
    die "User/Group lookup failed"  unless $u_nm && $g_nm && defined $snap->{cred_tag};

    print "SELF_TEST_OK 06-sysmon (users/groups/netdb/format/dbm/tie/overload/c3/sockets/ipc/http)\n";
    return 0;
}

if ($SELF_TEST) {
    exit(run_self_test());
}

my %HTTP_REASON = (
    200 => 'OK',
    404 => 'Not Found',
    405 => 'Method Not Allowed',
);

my $server = IO::Socket::INET->new(
    LocalHost => $HOST,
    LocalPort => $PORT,
    Proto     => 'tcp',
    Listen    => 128,
    ReuseAddr => 1,
) or die "Cannot bind $HOST:$PORT: $!\n";

my $actual_port = $server->sockport() || $PORT;
$| = 1;
print "READY http://$HOST:$actual_port\n";

while (my $client = $server->accept()) {
    my $buf = '';
    while (1) {
        while (index($buf, "\r\n\r\n") < 0) {
            my $chunk = '';
            my $n = sysread($client, $chunk, 4096);
            last unless defined($n) && $n > 0;
            $buf .= $chunk;
        }
        my $hdr_end = index($buf, "\r\n\r\n");
        last if $hdr_end < 0;
        my $req_hdr = substr($buf, 0, $hdr_end);
        $buf = substr($buf, $hdr_end + 4);
        last unless $req_hdr =~ m{^(GET|HEAD)\s+(\S+)\s+HTTP/1\.([01])};
        my ($method, $path, $minor) = ($1, $2, $3);
        my $close = ($minor eq '0' || $req_hdr =~ /^Connection:\s*close\b/mi) ? 1 : 0;
        my ($status, $ct, $body) = handle_request($method, $path);
        my $reason = $HTTP_REASON{$status} || 'OK';
        my $len = do { use bytes; length($body) };
        my $conn_hdr = $close ? 'close' : 'keep-alive';
        my $hdr = "HTTP/1.1 $status $reason\r\nContent-Type: $ct\r\nContent-Length: $len\r\nConnection: $conn_hdr\r\n\r\n";
        my $wire = ($method eq 'HEAD') ? $hdr : ($hdr . $body);
        my $w = syswrite($client, $wire);
        last if $close || !defined($w);
    }
    close($client);
}

__DATA__
==============================================================
  SYSMON 2000 :: ZERO-DEPENDENCY UNIX OPS CONSOLE (PERL 5)
==============================================================
HOST|web01.ops.local|0.42|ONLINE
HOST|db01.ops.local|1.18|ONLINE
HOST|mx01.ops.local|0.09|ONLINE
HOST|backup01.ops.local|2.75|BUSY
