#!/usr/bin/env perl

use strict;
use warnings;
use File::Basename qw(dirname);
use File::Path qw(make_path);
use Cwd qw(abs_path);

my $SCRIPT_DIR;
BEGIN {
    $SCRIPT_DIR = dirname(abs_path($0));
    unshift @INC, "$SCRIPT_DIR/lib";
}

use Fcntl qw(O_RDWR O_APPEND SEEK_END);
use IO::Socket::INET;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(encode_json decode_json);
use Time::HiRes qw(time);
use C2Wiki::HTTP;
use C2Wiki::Diff;
use C2Wiki::Index;
use C2Wiki::DB;
use C2Wiki::Render;
use C2Wiki::App;

$| = 1;

my $host         = '127.0.0.1';
my $port         = 8082;
my $data_dir     = "$SCRIPT_DIR/data";
my $max_requests = 0;
my $no_cache     = 0;
my $self_test    = 0;

my @args = @ARGV;
while (@args) {
    my $arg = shift @args;
    if ($arg eq '--host') {
        $host = shift @args;
        die "Missing value for --host\n" unless defined $host;
    } elsif ($arg eq '--port') {
        $port = shift @args;
        die "Missing value for --port\n" unless defined $port && $port =~ /^\d+$/;
    } elsif ($arg eq '--data-dir') {
        $data_dir = shift @args;
        die "Missing value for --data-dir\n" unless defined $data_dir;
    } elsif ($arg eq '--max-requests') {
        $max_requests = shift @args;
        die "Missing value for --max-requests\n" unless defined $max_requests && $max_requests =~ /^\d+$/;
    } elsif ($arg eq '--no-cache') {
        $no_cache = 1;
    } elsif ($arg eq '--self-test') {
        $self_test = 1;
    } elsif ($arg eq '--help' || $arg eq '-h') {
        print_usage();
        exit 0;
    } else {
        die "Unknown option: $arg\n";
    }
}

if ($self_test) {
    run_self_test();
    exit 0;
}

my $db  = C2Wiki::DB->new(data_dir => $data_dir);
my $app = C2Wiki::App->new(db => $db, no_cache => $no_cache);
my $srv = C2Wiki::HTTP->new(
    host         => $host,
    port         => $port,
    max_requests => $max_requests,
    handler      => sub { $app->handle($_[0]) },
);

$SIG{INT}  = sub { $srv->stop(); };
$SIG{TERM} = sub { $srv->stop(); };

my $actual_port = $srv->port();
my $ready_host  = ($host eq '0.0.0.0') ? '127.0.0.1' : $host;
print "READY http://$ready_host:$actual_port\n";

$srv->run();
$db->close();
exit 0;

sub print_usage {
    print <<'USAGE';
Usage: perl server.pl [options]

Options:
  --host <addr>          Bind address (default: 127.0.0.1)
  --port <port>          TCP port, 0 for ephemeral (default: 8082)
  --data-dir <dir>       Directory for wiki.revlog (default: ./data)
  --max-requests <n>     Exit after handling N HTTP requests (default: 0 = unlimited)
  --no-cache             Disable epoch-validated GET response cache
  --self-test            Run end-to-end verification suite and exit
  --help, -h             Show this help message
USAGE
}

sub _assert {
    my ($cond, $msg) = @_;
    die "SELF_TEST FAILED: $msg\n" unless $cond;
}

sub _cleanup_dir {
    my ($dir) = @_;
    return unless defined $dir && -d $dir;
    if (opendir(my $dh, $dir)) {
        while (my $entry = readdir($dh)) {
            next if $entry eq '.' || $entry eq '..';
            my $p = "$dir/$entry";
            if (-d $p) {
                _cleanup_dir($p);
            } else {
                unlink($p);
            }
        }
        closedir($dh);
    }
    rmdir($dir);
}

sub _http_exchange {
    my ($srv, $sock, $raw_req) = @_;

    my $written = 0;
    my $total   = length($raw_req);
    my $deadline = time() + 5.0;
    while ($written < $total) {
        $srv->step(0.01);
        my $n = syswrite($sock, substr($raw_req, $written));
        if (defined $n && $n > 0) {
            $written += $n;
        } elsif (!defined $n && ($! == EAGAIN || $! == EINTR)) {
            die "Timed out writing test request\n" if time() > $deadline;
        } else {
            die "Socket write failed in self-test: $!\n";
        }
    }

    my $buf = '';
    my ($status, %headers, $body);
    my $hdr_end = -1;
    my $need_len = -1;

    while (1) {
        $srv->step(0.01);
        my $chunk = '';
        my $n = sysread($sock, $chunk, 16384);
        if (defined $n) {
            if ($n > 0) {
                $buf .= $chunk;
            } elsif ($n == 0) {
                last if $hdr_end >= 0 && $need_len < 0;
                last if $hdr_end >= 0 && length($buf) >= $hdr_end + 4 + $need_len;
                die "Unexpected EOF from server in self-test\n";
            }
        } elsif ($! != EAGAIN && $! != EINTR) {
            die "Socket read failed in self-test: $!\n";
        }

        if ($hdr_end < 0) {
            $hdr_end = index($buf, "\r\n\r\n");
            if ($hdr_end >= 0) {
                my $raw_hdr = substr($buf, 0, $hdr_end);
                my @lines = split /\r\n/, $raw_hdr;
                my $status_line = shift @lines;
                _assert($status_line =~ m{^HTTP/1\.1\s+(\d{3})\s+}, "valid HTTP/1.1 status line: $status_line");
                $status = $1 + 0;
                for my $line (@lines) {
                    if ($line =~ /^([^:]+):\s*(.*)$/) {
                        my ($k, $v) = (lc($1), $2);
                        $v =~ s/\s+$//;
                        $headers{$k} = $v;
                    }
                }
                if (defined $headers{'content-length'}) {
                    $need_len = $headers{'content-length'} + 0;
                }
            }
        }

        if ($hdr_end >= 0 && $need_len >= 0 && length($buf) >= $hdr_end + 4 + $need_len) {
            $body = substr($buf, $hdr_end + 4, $need_len);
            last;
        }

        die "Timed out waiting for HTTP response in self-test\n" if time() > $deadline;
    }

    $body = substr($buf, $hdr_end + 4) unless defined $body;
    return {
        status  => $status,
        headers => \%headers,
        body    => $body,
    };
}

sub _decode_body {
    my ($res) = @_;
    my $raw = $res->{body};
    return decode_json($raw);
}

sub run_self_test {
    my $tmp_dir = "/tmp/c2wiki-selftest-$$-" . int(time() * 1000);
    my $ok = 0;

    eval {
        # 1. Diff + Delta round-trip verification
        my $old_doc = "Alpha\nBeta\nGamma\nDelta\nEpsilon\nZeta\n";
        my $new_doc = "Alpha\nBeta modified\nGamma\nInserted line\nDelta\nZeta";
        my $delta   = C2Wiki::Diff::compute_delta($old_doc, $new_doc);
        my $rebuilt = C2Wiki::Diff::apply_delta($old_doc, $delta);
        _assert($rebuilt eq $new_doc, "delta round-trip exact match (with no trailing newline)");

        my $hunks = C2Wiki::Diff::unified_hunks($old_doc, $new_doc, 1);
        _assert(scalar(@$hunks) >= 1, "unified diff produces hunks");
        my $sbs = C2Wiki::Diff::side_by_side($old_doc, $new_doc, 1);
        _assert(scalar(@$sbs) >= 4, "side-by-side diff produces aligned rows");
        my $stats_d = C2Wiki::Diff::diff_stats(C2Wiki::Diff::diff_ops($old_doc, $new_doc));
        _assert($stats_d->{added} == 3 && $stats_d->{deleted} == 3, "diff stats counts accurate");

        # Empty-to-nonempty and identical delta edge cases
        my $d_empty = C2Wiki::Diff::compute_delta('', "One\nTwo\n");
        _assert(C2Wiki::Diff::apply_delta('', $d_empty) eq "One\nTwo\n", "empty->text delta");
        my $d_same  = C2Wiki::Diff::compute_delta($old_doc, $old_doc);
        _assert(C2Wiki::Diff::apply_delta($old_doc, $d_same) eq $old_doc, "identical text delta");

        # 2. DB seeding, persistence, delta reload, and crash-safe tail replay
        my $db = C2Wiki::DB->new(data_dir => $tmp_dir);
        my $st = $db->stats();
        _assert($st->{pages} == 30, "seeded exactly 30 initial pages (got $st->{pages})");
        _assert($st->{revisions} >= 50, "seeded multi-revision history (got $st->{revisions})");
        _assert($st->{terms} >= 200, "indexed rich vocabulary (got $st->{terms})");

        # Verify BM25 ranking & BackLinks on seeded corpus
        my $bm_hits = $db->index()->search('Okapi BM25 inverted index', 5);
        _assert(scalar(@$bm_hits) >= 2, "BM25 returns hits for Okapi query");
        _assert(
            $bm_hits->[0]{title} eq 'OkapiScoring' || $bm_hits->[0]{title} eq 'InvertedIndex',
            "BM25 ranks OkapiScoring/InvertedIndex first (got $bm_hits->[0]{title})"
        );

        my $title_hits = $db->index()->search('PerlFive', 5);
        _assert($title_hits->[0]{title} eq 'PerlFive', "title boost ranks PerlFive #1");

        my $pf_bl = $db->index()->backlinks('PerlFive');
        my %bl_map = map { $_ => 1 } @$pf_bl;
        _assert($bl_map{FrontPage} && $bl_map{WardCunningham}, "BackLinks graph captures FrontPage and WardCunningham -> PerlFive");

        # Bare URL rendering check (must preserve letters l, t, g inside URL)
        my $url_html = C2Wiki::Render::render_markup("See https://example.com/perl/test today.\n", sub { 0 });
        _assert(
            index($url_html, '<a href="https://example.com/perl/test" rel="nofollow">https://example.com/perl/test</a>') >= 0,
            "bare URL with l/t/g rendered intact: $url_html"
        );

        # Save a new page + a second delta revision, then reload from disk
        $db->save_page(
            title   => 'PersistenceCheck',
            author  => 'TestRunner',
            summary => 'v1 initial',
            body    => "First line linking PerlFive.\nSecond line.\n",
        );
        $db->save_page(
            title   => 'PersistenceCheck',
            author  => 'TestRunner',
            summary => 'v2 delta edit',
            body    => "First line linking PerlFive and SelectEventLoop.\nSecond line.\nThird line added.\n",
        );
        my $revlog_path = $db->revlog_path();
        $db->close();

        # Append truncated garbage tail to test crash-safe replay
        sysopen(my $tfh, $revlog_path, O_RDWR | O_APPEND) or die "append garbage: $!";
        syswrite($tfh, "C2W1\x00\x00\x09");
        close($tfh);

        my $db2 = C2Wiki::DB->new(data_dir => $tmp_dir);
        _assert($db2->corrupt_tail_bytes() == 7, "crash-safe replay detected 7 corrupt tail bytes");
        my $pc_page = $db2->get_page('PersistenceCheck');
        _assert($pc_page && $pc_page->{version} == 2, "reloaded PersistenceCheck at v2");
        my $pc_v1 = $db2->get_revision('PersistenceCheck', 1);
        my $pc_v2 = $db2->get_revision('PersistenceCheck', 2);
        _assert($pc_v1->{body} eq "First line linking PerlFive.\nSecond line.\n", "v1 exact after reload");
        _assert($pc_v2->{body} eq "First line linking PerlFive and SelectEventLoop.\nSecond line.\nThird line added.\n", "v2 delta exact after reload");

        # 3. Live HTTP/1.1 Keep-Alive integration test across ALL routes
        my $app = C2Wiki::App->new(db => $db2);
        my $srv = C2Wiki::HTTP->new(
            host    => '127.0.0.1',
            port    => 0,
            handler => sub { $app->handle($_[0]) },
        );
        my $port = $srv->port();
        _assert($port > 0, "ephemeral port bound ($port)");

        my $cli = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $port,
            Proto    => 'tcp',
        ) or die "Failed connecting to self-test server on $port: $!\n";
        $cli->blocking(0);

        # Request 1: GET /health (keep-alive)
        my $r = _http_exchange($srv, $cli, "GET /health HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200, "GET /health -> 200");
        _assert(lc($r->{headers}{connection} || '') eq 'keep-alive', "HTTP/1.1 keep-alive active");
        my $hj = _decode_body($r);
        _assert($hj->{status} eq 'ok' && $hj->{app} eq 'c2wiki' && $hj->{pages} == 31, "/health JSON valid");

        # Request 2 (same socket): GET /
        $r = _http_exchange($srv, $cli, "GET / HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'FrontPage') >= 0, "GET / renders FrontPage");

        # Request 3 (same socket): GET /wiki/PerlFive
        $r = _http_exchange($srv, $cli, "GET /wiki/PerlFive HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'BackLinks') >= 0 && index($r->{body}, 'Swiss Army chainsaw') >= 0, "GET /wiki/PerlFive renders content and backlinks");

        # Request 4 (same socket): GET /edit/PerlFive
        $r = _http_exchange($srv, $cli, "GET /edit/PerlFive HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, '<textarea') >= 0, "GET /edit/PerlFive renders editor");

        # Request 5 (same socket): GET /history/PerlFive
        $r = _http_exchange($srv, $cli, "GET /history/PerlFive HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'v3') >= 0 && index($r->{body}, 'delta') >= 0, "GET /history/PerlFive shows revisions");

        # Request 6 (same socket): GET /diff/PerlFive?from=1&to=3
        $r = _http_exchange($srv, $cli, "GET /diff/PerlFive?from=1&to=3 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'diff-table') >= 0, "GET /diff/PerlFive renders side-by-side diff");

        # Request 7 (same socket): GET /search?q=select+event+loop
        $r = _http_exchange($srv, $cli, "GET /search?q=select+event+loop HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'SelectEventLoop') >= 0 && index($r->{body}, 'BM25') >= 0, "GET /search renders BM25 cards");

        # Request 8 (same socket): GET /recent
        $r = _http_exchange($srv, $cli, "GET /recent HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'RecentChanges') >= 0 && index($r->{body}, 'PersistenceCheck') >= 0, "GET /recent renders RecentChanges table");

        # Request 9 (same socket): Pre-warm cache for missing page & search before POST
        $r = _http_exchange($srv, $cli, "GET /wiki/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 404, "GET /wiki/LiveCreatedPage before creation -> 404 (cached)");

        # Request 10 (same socket): Pre-warm search cache before POST
        $r = _http_exchange($srv, $cli, "GET /api/search?q=zxqtoken9942 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && _decode_body($r)->{total} == 0, "GET /api/search before creation -> 0 hits (cached)");

        # Request 11 (same socket): POST /wiki/LiveCreatedPage (JSON)
        my $epoch_before = $db2->epoch();
        my $jbody = encode_json({
            author  => 'ApiBot',
            summary => 'Created via JSON API',
            body    => "== Overview ==\nTesting live creation with zxqtoken9942 linking PerlFive and MissingTargetWord.\n",
        });
        $r = _http_exchange(
            $srv, $cli,
            "POST /wiki/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nContent-Length: "
            . length($jbody) . "\r\n\r\n" . $jbody
        );
        _assert($r->{status} == 201, "POST /wiki/LiveCreatedPage (JSON) -> 201");
        _assert($db2->epoch() == $epoch_before + 1, "POST bumped DB epoch monotonically");
        my $pj = _decode_body($r);
        _assert($pj->{version} == 1 && $pj->{title} eq 'LiveCreatedPage', "POST JSON response valid");

        # Request 12 (same socket): Verify GET /wiki/LiveCreatedPage immediately reflects v1 (0ms staleness)
        $r = _http_exchange($srv, $cli, "GET /wiki/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'zxqtoken9942') >= 0, "GET /wiki/LiveCreatedPage immediately updated after POST v1");

        # Request 13 (same socket): Verify GET /api/search immediately reflects v1 (0ms staleness)
        $r = _http_exchange($srv, $cli, "GET /api/search?q=zxqtoken9942 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200, "GET /api/search -> 200");
        my $sj = _decode_body($r);
        _assert($sj->{total} == 1 && $sj->{hits}[0]{title} eq 'LiveCreatedPage', "real-time BM25 finds newly posted page immediately (cache invalidated)");

        # Request 14 (same socket): POST /wiki/LiveCreatedPage (URL-encoded form -> rev 2)
        my $fbody = 'author=FormUser&summary=Form+edit+v2&body='
            . C2Wiki::HTTP::url_encode("== Overview ==\nTesting live creation with zxqtoken9942 linking PerlFive and MissingTargetWord.\n* Added second bullet line with cachebust7788 for diff test.\n");
        $r = _http_exchange(
            $srv, $cli,
            "POST /wiki/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
            . length($fbody) . "\r\n\r\n" . $fbody
        );
        _assert($r->{status} == 303 && ($r->{headers}{location} || '') eq '/wiki/LiveCreatedPage', "POST form -> 303 redirect");
        _assert($db2->epoch() == $epoch_before + 2, "second POST bumped DB epoch again");

        # Request 15 (same socket): Verify GET /wiki/LiveCreatedPage immediately reflects v2 (0ms staleness)
        $r = _http_exchange($srv, $cli, "GET /wiki/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200 && index($r->{body}, 'cachebust7788') >= 0, "GET /wiki/LiveCreatedPage immediately updated after POST v2");

        # Request 16 (same socket): Verify GET /api/search immediately finds v2 token
        $r = _http_exchange($srv, $cli, "GET /api/search?q=cachebust7788 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        my $sj2 = _decode_body($r);
        _assert($r->{status} == 200 && $sj2->{total} == 1 && $sj2->{hits}[0]{title} eq 'LiveCreatedPage', "GET /api/search immediately updated after POST v2");

        # Request 17 (same socket): GET /api/page/LiveCreatedPage
        $r = _http_exchange($srv, $cli, "GET /api/page/LiveCreatedPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200, "GET /api/page/LiveCreatedPage -> 200");
        my $page_json = _decode_body($r);
        _assert($page_json->{version} == 2 && index($page_json->{html}, 'wiki-create') >= 0, "rendered HTML contains ? create link for MissingTargetWord");

        # Request 18 (same socket): GET /api/diff/LiveCreatedPage?from=1&to=2
        $r = _http_exchange($srv, $cli, "GET /api/diff/LiveCreatedPage?from=1&to=2 HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        _assert($r->{status} == 200, "GET /api/diff/LiveCreatedPage -> 200");
        my $dj = _decode_body($r);
        _assert($dj->{stats}{added} == 1 && scalar(@{ $dj->{hunks} }) == 1, "JSON diff reports exact added line");

        # Request 19 (same socket): Verify backlink updated on PerlFive (invalidated from earlier GET /wiki/PerlFive)
        $r = _http_exchange($srv, $cli, "GET /api/page/PerlFive HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n");
        my $pfj = _decode_body($r);
        my %pf_bl_live = map { $_ => 1 } @{ $pfj->{backlinks} };
        _assert($pf_bl_live{LiveCreatedPage}, "LiveCreatedPage added to PerlFive backlinks in real time");

        # Request 20 (same socket with Connection: close): 404 check
        $r = _http_exchange($srv, $cli, "GET /api/page/NoSuchWikiPage HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n");
        _assert($r->{status} == 404 && lc($r->{headers}{connection} || '') eq 'close', "404 JSON + Connection: close honored");

        _assert($srv->handled() == 20, "reactor handled all 20 keep-alive requests on one connection (got " . $srv->handled() . ")");

        # Verify --no-cache mode works directly
        my $app_nc = C2Wiki::App->new(db => $db2, no_cache => 1);
        my $nc_res = $app_nc->handle({ method => 'GET', target => '/health', path => '/health', query => {} });
        _assert($nc_res->{status} == 200 && index($nc_res->{body}, '"c2wiki"') >= 0, "no_cache mode serves valid responses");

        close($cli);
        $srv->close();
        $db2->close();
        $ok = 1;
    };

    my $err = $@;
    _cleanup_dir($tmp_dir);
    die $err unless $ok;
    print "SELF_TEST_OK\n";
}
