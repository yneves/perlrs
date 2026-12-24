#!/usr/bin/env perl
use strict;
use warnings;

use File::Basename qw(dirname);
use Cwd qw(abs_path);

BEGIN {
    my $d = dirname(abs_path($0));
    unshift @INC, "$d/lib";
}

use IO::Socket::INET;
use JSON::PP qw(decode_json);
use Time::HiRes qw(time);

use PlanetWire::HTTP;
use PlanetWire::XML;
use PlanetWire::DB;
use PlanetWire::Render;
use PlanetWire::App;

$| = 1;

my $SCRIPT_DIR = dirname(abs_path($0));

my $host         = '127.0.0.1';
my $port         = 8084;
my $data_dir     = "$SCRIPT_DIR/data";
my $max_requests = 0;
my $no_cache     = 0;
my $self_test    = 0;

while (@ARGV) {
    my $arg = shift @ARGV;
    if ($arg eq '--host') {
        $host = shift @ARGV;
    } elsif ($arg eq '--port') {
        $port = int(shift @ARGV);
    } elsif ($arg eq '--data-dir') {
        $data_dir = shift @ARGV;
    } elsif ($arg eq '--max-requests') {
        $max_requests = int(shift @ARGV);
    } elsif ($arg eq '--no-cache') {
        $no_cache = 1;
    } elsif ($arg eq '--self-test') {
        $self_test = 1;
    } elsif ($arg eq '--help' || $arg eq '-h') {
        print "Usage: $0 [--host 127.0.0.1] [--port 8084] [--data-dir PATH] [--max-requests N] [--no-cache] [--self-test]\n";
        exit 0;
    } else {
        die "Unknown argument: $arg\n";
    }
}

if ($self_test) {
    run_self_test();
    exit 0;
}

my $db  = PlanetWire::DB->new(data_dir => $data_dir);
my $app = PlanetWire::App->new(db => $db, no_cache => $no_cache);

my $http = PlanetWire::HTTP->new(
    host         => $host,
    port         => $port,
    max_requests => $max_requests,
    handler      => sub {
        my ($req) = @_;
        return $app->handle($req);
    },
    on_ready     => sub {
        my ($bind_host, $actual_port) = @_;
        print "READY http://$bind_host:$actual_port\n";
    },
);

$SIG{INT}  = sub { $http->stop(); };
$SIG{TERM} = sub { $http->stop(); };

$http->run();
$db->close();
exit 0;

# ==============================================================================
# Self-Test Suite (verifies XML, dedup, vec() persistence, HTTP/1.1 keep-alive,
# ETag/304 conditional GET, RSS 2.0 & OPML 1.0 emission, clean teardown)
# ==============================================================================
sub _assert {
    my ($cond, $msg) = @_;
    die "SELF_TEST_FAIL: $msg\n" unless $cond;
}

sub _parse_json_str {
    my ($raw) = @_;
    return decode_json($raw);
}

sub _http_request_keepalive {
    my ($sock, $method, $path, $headers, $body) = @_;
    $headers ||= {};
    $body    = defined $body ? $body : '';

    my $req = "$method $path HTTP/1.1\r\n";
    $req .= "Host: 127.0.0.1\r\n";
    $req .= "Connection: keep-alive\r\n";
    for my $k (sort keys %$headers) {
        $req .= "$k: $headers->{$k}\r\n";
    }
    if (length($body) > 0 || $method eq 'POST') {
        $req .= 'Content-Length: ' . length($body) . "\r\n";
    }
    $req .= "\r\n";
    $req .= $body;

    my $off = 0;
    while ($off < length($req)) {
        my $n = syswrite($sock, $req, length($req) - $off, $off);
        die "client syswrite failed: $!\n" unless defined $n && $n > 0;
        $off += $n;
    }

    my $buf = '';
    my $hdr_end = -1;
    while ($hdr_end < 0) {
        my $chunk = '';
        my $n = sysread($sock, $chunk, 16384);
        die "client sysread EOF before headers\n" unless defined $n && $n > 0;
        $buf .= $chunk;
        $hdr_end = index($buf, "\r\n\r\n");
    }

    my $raw_hdr = substr($buf, 0, $hdr_end);
    my $rest    = substr($buf, $hdr_end + 4);

    my @lines = split /\r\n/, $raw_hdr;
    my $status_line = shift @lines;
    my ($status) = ($status_line =~ /^HTTP\/1\.[01]\s+(\d{3})\b/);
    die "Bad status line: $status_line\n" unless defined $status;

    my %resp_hdrs;
    for my $l (@lines) {
        my ($k, $v) = split /:\s*/, $l, 2;
        next unless defined $k && defined $v;
        $resp_hdrs{lc($k)} = $v;
    }

    my $resp_body = '';
    if ($status == 304 || $status == 204 || $method eq 'HEAD') {
        $resp_body = '';
    } elsif (defined $resp_hdrs{'content-length'}) {
        my $want = int($resp_hdrs{'content-length'});
        while (length($rest) < $want) {
            my $chunk = '';
            my $n = sysread($sock, $chunk, $want - length($rest));
            die "client sysread EOF before body complete\n" unless defined $n && $n > 0;
            $rest .= $chunk;
        }
        $resp_body = substr($rest, 0, $want);
    }

    return {
        status  => int($status),
        headers => \%resp_hdrs,
        body    => $resp_body,
    };
}

sub _cleanup_dir {
    my ($dir) = @_;
    return unless defined $dir && -d $dir;
    for my $f ('wire.bin', 'state.bit', 'state.bit.tmp') {
        unlink("$dir/$f") if -e "$dir/$f";
    }
    rmdir($dir);
}

sub run_self_test {
    my $tmp_dir = sprintf('/tmp/planetwire-selftest-%d-%d', $$, int(time() * 1000) % 100000);
    my $child_pid;

    my $ok = eval {
        # 1. XML streaming parser unit checks (RSS 2.0 + CDATA + entities + namespaces + Atom 1.0)
        my $sample_rss = <<'END_RSS';
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>Test &amp; Verify RSS</title>
    <link>http://example.org/</link>
    <description>Entities: &lt;tag&gt; &quot;quoted&quot; &apos;single&apos; &#65; &#x42;</description>
    <item>
      <title>CDATA &amp; Namespace Item</title>
      <link>http://example.org/1</link>
      <guid>urn:test:rss:1</guid>
      <dc:creator>Ada</dc:creator>
      <pubDate>Tue, 14 Nov 2000 18:30:00 GMT</pubDate>
      <category>perl</category>
      <description><![CDATA[Raw <markup> & ampersand inside CDATA]]></description>
      <content:encoded><![CDATA[Full encoded <code>body</code>]]></content:encoded>
    </item>
  </channel>
</rss>
END_RSS

        my $prss = PlanetWire::XML::parse_feed($sample_rss);
        _assert($prss && $prss->{format} eq 'rss', 'parse RSS format');
        _assert($prss->{channel}{title} eq 'Test & Verify RSS', 'RSS channel entity decode');
        _assert($prss->{channel}{description} eq qq{Entities: <tag> "quoted" 'single' A B}, 'RSS numeric & named entities');
        _assert(scalar(@{ $prss->{items} }) == 1, 'RSS item count');
        _assert($prss->{items}[0]{author} eq 'Ada', 'RSS dc:creator');
        _assert($prss->{items}[0]{summary} eq 'Raw <markup> & ampersand inside CDATA', 'RSS CDATA preserved');
        _assert($prss->{items}[0]{content} eq 'Full encoded <code>body</code>', 'RSS content:encoded');
        _assert(PlanetWire::XML::format_utc($prss->{items}[0]{published_epoch}) eq '2000-11-14T18:30:00Z', 'RFC822 date -> UTC');

        my $sample_atom = <<'END_ATOM';
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Test Atom Wire</title>
  <subtitle>Atom 1.0 Parser Check</subtitle>
  <link rel="alternate" href="http://atom.example.org/"/>
  <link rel="self" href="http://atom.example.org/feed.atom"/>
  <updated>2000-11-17T09:00:00Z</updated>
  <entry>
    <id>urn:test:atom:1</id>
    <title>First Atom Entry</title>
    <link rel="alternate" href="http://atom.example.org/e1"/>
    <author><name>Grace</name></author>
    <published>2000-11-17T08:00:00Z</published>
    <category term="compilers"/>
    <summary>Atom summary one</summary>
    <content><![CDATA[Atom full content one]]></content>
  </entry>
  <entry>
    <id>urn:test:atom:2</id>
    <title>Second Atom Entry</title>
    <link rel="alternate" href="http://atom.example.org/e2"/>
    <author><name>Alan</name></author>
    <published>2000-11-17T09:00:00Z</published>
    <summary>Atom summary two</summary>
  </entry>
</feed>
END_ATOM

        my $patom = PlanetWire::XML::parse_feed($sample_atom);
        _assert($patom && $patom->{format} eq 'atom', 'parse Atom format');
        _assert($patom->{channel}{title} eq 'Test Atom Wire', 'Atom title');
        _assert(scalar(@{ $patom->{items} }) == 2, 'Atom entry count');
        _assert($patom->{items}[0]{author} eq 'Grace', 'Atom author/name');
        _assert($patom->{items}[0]{link} eq 'http://atom.example.org/e1', 'Atom link href');
        _assert(PlanetWire::XML::format_utc($patom->{items}[0]{published_epoch}) eq '2000-11-17T08:00:00Z', 'ISO8601 date -> UTC');

        # 2. DB bootstrap, content-addressed dedup, and vec() persistence across reload
        my $db1 = PlanetWire::DB->new(data_dir => $tmp_dir);
        my $st1 = $db1->stats();
        _assert($st1->{feeds} == 8, "seeded 8 feeds (got $st1->{feeds})");
        _assert($st1->{items} == 64, "seeded 64 items (got $st1->{items})");
        _assert($st1->{unread} == 58, "seeded 58 unread (got $st1->{unread})");
        _assert($st1->{starred} == 4, "seeded 4 starred (got $st1->{starred})");

        # Ingest Atom feed twice to verify O(1) dedup
        my $ing1 = $db1->ingest_xml($sample_atom);
        _assert($ing1 && $ing1->{added} == 2 && $ing1->{duplicates} == 0, 'Atom ingest added 2');
        my $ing2 = $db1->ingest_xml($sample_atom);
        _assert($ing2 && $ing2->{added} == 0 && $ing2->{duplicates} == 2, 'Atom re-ingest deduped 2');

        # Flip vec() read & star bits
        my $new_id1 = $ing1->{added_ids}[0];
        my $new_id2 = $ing1->{added_ids}[1];
        _assert($db1->is_read($new_id1) == 0, 'new item starts unread');
        _assert($db1->toggle_read($new_id1) == 1, 'toggle_read -> 1');
        _assert($db1->toggle_starred($new_id2) == 1, 'toggle_starred -> 1');
        my $etag_before_reload = $db1->etag_version();
        my $unread_before_reload = $db1->stats()->{unread};
        $db1->close();

        # Reload fresh DB instance from disk and assert exact persistence
        my $db2 = PlanetWire::DB->new(data_dir => $tmp_dir, auto_seed => 0);
        my $st2 = $db2->stats();
        _assert($st2->{feeds} == 9, 'reloaded 9 feeds');
        _assert($st2->{items} == 66, 'reloaded 66 items');
        _assert($st2->{unread} == $unread_before_reload, 'reloaded unread matches');
        _assert($db2->is_read($new_id1) == 1, 'vec() read bit persisted across reload');
        _assert($db2->is_read($new_id2) == 0, 'vec() unread bit persisted across reload');
        _assert($db2->is_starred($new_id2) == 1, 'vec() star bit persisted across reload');
        _assert($db2->etag_version() == $etag_before_reload, 'etag_version persisted across reload');
        $db2->close();

        # 3. Live HTTP/1.1 keep-alive + ETag/304 + ingest + toggle + RSS/OPML integration test
        pipe(my $pr, my $pw) or die "pipe failed: $!\n";
        $child_pid = fork();
        die "fork failed: $!\n" unless defined $child_pid;

        if ($child_pid == 0) {
            close($pr);
            my $sdb  = PlanetWire::DB->new(data_dir => $tmp_dir, auto_seed => 0);
            my $sapp = PlanetWire::App->new(db => $sdb);
            my $srv  = PlanetWire::HTTP->new(
                host         => '127.0.0.1',
                port         => 0,
                max_requests => 15,
                handler      => sub { return $sapp->handle($_[0]); },
                on_ready     => sub {
                    my ($h, $p) = @_;
                    syswrite($pw, "READY $p\n");
                    close($pw);
                },
            );
            $srv->run();
            $sdb->close();
            exit 0;
        }

        close($pw);
        my $ready_line = <$pr>;
        close($pr);
        _assert(defined $ready_line && $ready_line =~ /^READY (\d+)/, 'server printed READY port');
        my $srv_port = int($1);

        my $sock = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $srv_port,
            Proto    => 'tcp',
            Timeout  => 5,
        ) or die "connect to 127.0.0.1:$srv_port failed: $!\n";

        # Req 1: GET /health
        my $r1 = _http_request_keepalive($sock, 'GET', '/health');
        _assert($r1->{status} == 200, 'GET /health 200');
        my $health = _parse_json_str($r1->{body});
        _assert($health->{status} eq 'ok' && $health->{app} eq 'planetwire', '/health payload');
        _assert($health->{feeds} == 9 && $health->{items} == 66, '/health counts');

        # Req 2: GET / (HTML 3-pane Bloglines UI + ETag)
        my $r2 = _http_request_keepalive($sock, 'GET', '/');
        _assert($r2->{status} == 200, 'GET / 200');
        my $etag1 = $r2->{headers}{'etag'};
        _assert(defined $etag1 && $etag1 =~ /^"pw-\d+"$/, 'GET / ETag format');
        _assert(index($r2->{body}, '#ff6600') >= 0 && index($r2->{body}, '#f4f4f0') >= 0, 'Bloglines palette present');
        _assert(index($r2->{body}, 'use.perl.org') >= 0, 'Seed feed rendered');

        # Req 3: GET / with If-None-Match -> 304 Not Modified
        my $r3 = _http_request_keepalive($sock, 'GET', '/', { 'If-None-Match' => $etag1 });
        _assert($r3->{status} == 304, 'GET / conditional 304');
        _assert($r3->{body} eq '', '304 empty body');

        # Req 4: GET /planet.xml (Aggregated RSS 2.0)
        my $r4 = _http_request_keepalive($sock, 'GET', '/planet.xml');
        _assert($r4->{status} == 200, 'GET /planet.xml 200');
        my $rss_roundtrip = PlanetWire::XML::parse_feed($r4->{body});
        _assert($rss_roundtrip && $rss_roundtrip->{format} eq 'rss' && scalar(@{ $rss_roundtrip->{items} }) == 66, 'planet.xml roundtrip valid RSS');

        # Req 5: GET /planet.xml with If-None-Match -> 304 Not Modified
        my $r5 = _http_request_keepalive($sock, 'GET', '/planet.xml', { 'If-None-Match' => $r4->{headers}{'etag'} });
        _assert($r5->{status} == 304, 'GET /planet.xml conditional 304');

        # Req 6: GET /subscriptions.opml
        my $r6 = _http_request_keepalive($sock, 'GET', '/subscriptions.opml');
        _assert($r6->{status} == 200, 'GET /subscriptions.opml 200');
        _assert(index($r6->{body}, '<opml version="1.0">') >= 0 && index($r6->{body}, 'type="rss"') >= 0, 'OPML 1.0 valid');

        # Req 7: GET /api/feeds
        my $r7 = _http_request_keepalive($sock, 'GET', '/api/feeds');
        _assert($r7->{status} == 200, 'GET /api/feeds 200');
        my $feeds_json = _parse_json_str($r7->{body});
        _assert($feeds_json->{count} == 9, '/api/feeds count == 9');

        # Req 8: GET /api/items
        my $r8 = _http_request_keepalive($sock, 'GET', '/api/items');
        _assert($r8->{status} == 200, 'GET /api/items 200');
        my $items_json = _parse_json_str($r8->{body});
        _assert($items_json->{count} == 66, '/api/items count == 66');

        # Req 9: GET /api/items with If-None-Match -> 304
        my $r9 = _http_request_keepalive($sock, 'GET', '/api/items', { 'If-None-Match' => $r8->{headers}{'etag'} });
        _assert($r9->{status} == 304, 'GET /api/items conditional 304');

        # Req 10: POST /ingest with raw RSS XML -> adds 1
        my $r10 = _http_request_keepalive(
            $sock, 'POST', '/ingest',
            { 'Content-Type' => 'application/rss+xml', 'Accept' => 'application/json' },
            $sample_rss
        );
        _assert($r10->{status} == 200, 'POST /ingest 200');
        my $ing_res = _parse_json_str($r10->{body});
        _assert($ing_res->{added} == 1 && $ing_res->{duplicates} == 0, 'POST /ingest added 1');

        # Req 11: Repeat POST /ingest -> dedupes 1
        my $r11 = _http_request_keepalive(
            $sock, 'POST', '/ingest',
            { 'Content-Type' => 'application/rss+xml', 'Accept' => 'application/json' },
            $sample_rss
        );
        _assert($r11->{status} == 200, 'POST /ingest repeat 200');
        my $ing_dup = _parse_json_str($r11->{body});
        _assert($ing_dup->{added} == 0 && $ing_dup->{duplicates} == 1, 'POST /ingest duplicate 1');

        # Req 12: POST /item/1/read -> flips bitset & bumps ETag
        my $r12 = _http_request_keepalive(
            $sock, 'POST', '/item/1/read',
            { 'Accept' => 'application/json' },
            ''
        );
        _assert($r12->{status} == 200, 'POST /item/1/read 200');
        my $read_res = _parse_json_str($r12->{body});
        _assert($read_res->{read} == 1 && $read_res->{etag} ne $etag1, 'read toggled & ETag bumped');

        # Req 13: GET / with STALE ETag -> 200 OK (invalidated!)
        my $r13 = _http_request_keepalive($sock, 'GET', '/', { 'If-None-Match' => $etag1 });
        _assert($r13->{status} == 200, 'GET / stale ETag returns 200');
        _assert($r13->{headers}{'etag'} eq $read_res->{etag}, 'GET / new ETag matches');

        # Req 14: POST /item/2/star -> flips star bit & bumps ETag
        my $r14 = _http_request_keepalive(
            $sock, 'POST', '/item/2/star',
            { 'Accept' => 'application/json' },
            ''
        );
        _assert($r14->{status} == 200, 'POST /item/2/star 200');
        my $star_res = _parse_json_str($r14->{body});
        _assert($star_res->{starred} == 1 && $star_res->{etag} ne $read_res->{etag}, 'star toggled & ETag bumped');

        # Req 15: GET /item/1 -> SSR single article view (triggers max_requests=15 graceful exit)
        my $r15 = _http_request_keepalive($sock, 'GET', '/item/1');
        _assert($r15->{status} == 200, 'GET /item/1 200');
        _assert(index($r15->{body}, 'read=1') >= 0, '/item/1 shows updated read=1 bit');

        # Negative XSS guard: javascript: link/site URLs must never emit clickable href="javascript:
        my $xss_item = {
            id => 999, feed_slug => 'xss', feed_title => 'XSSFeed',
            title => 'Unsafe Link', author => 'mallory',
            published_at => 954547200, ingested_at => 954547200,
            guid => 'xss-1', hash => '0000', read => 0, starred => 0,
            link => 'javascript:alert(1)', summary => 'safe', content => 'safe',
        };
        my $xss_stats = { feeds => 1, items => 1, unread => 1, starred => 0, read_bytes => 1, star_bytes => 1, etag => '"pw-1"' };
        my $xss_page = PlanetWire::Render::render_item_page(
            feeds => [], stats => $xss_stats,
            item  => $xss_item,
        );
        _assert(index($xss_page, 'href="javascript:') < 0, 'Render emitted unsafe javascript: href in item page');
        my $xss_reader = PlanetWire::Render::render_home(
            feeds         => [{ id => 1, slug => 'xss', title => 'XSSFeed', format => 'rss', site_url => 'javascript:alert(2)', unread_count => 1, unread => 1, total => 1 }],
            items         => [$xss_item],
            selected_item => $xss_item,
            active_feed   => { id => 1, slug => 'xss', title => 'XSSFeed', format => 'rss', site_url => 'javascript:alert(2)', unread_count => 1, description => 'test' },
            active_filter => 'all',
            stats         => $xss_stats,
            self_url      => '/',
        );
        _assert(index($xss_reader, 'href="javascript:') < 0, 'Render emitted unsafe javascript: href in reader page');

        close($sock);
        waitpid($child_pid, 0);
        $child_pid = undef;

        # Verify bounded etag_version cache hit, 304 before cached 200, instant invalidation, and no_cache => 1
        my $db3 = PlanetWire::DB->new(data_dir => $tmp_dir, auto_seed => 0);
        my $app_cached = PlanetWire::App->new(db => $db3);
        my $c1 = $app_cached->handle({ method => 'GET', target => '/', path => '/', query => {}, headers => {} });
        _assert($c1->{status} == 200 && $app_cached->{cache_count} == 1, 'cache populates on GET /');
        my $c_304 = $app_cached->handle({ method => 'GET', target => '/', path => '/', query => {}, headers => { 'if-none-match' => $c1->{headers}{'ETag'} } });
        _assert($c_304->{status} == 304 && $c_304->{body} eq '', 'cached GET preserves 304 Not Modified');
        my $c2 = $app_cached->handle({ method => 'GET', target => '/', path => '/', query => {}, headers => {} });
        _assert($c2 == $c1, 'cache hit returns cached response object');
        $app_cached->handle({ method => 'POST', target => '/item/1/read', path => '/item/1/read', query => {}, form => {}, headers => { accept => 'application/json' } });
        _assert($app_cached->{cache_count} == 0, 'POST mutation flushes cache immediately');
        my $c3 = $app_cached->handle({ method => 'GET', target => '/', path => '/', query => {}, headers => {} });
        _assert($c3->{headers}{'ETag'} ne $c1->{headers}{'ETag'}, 'GET after POST returns fresh ETag');

        my $app_nocache = PlanetWire::App->new(db => $db3, no_cache => 1);
        my $nc1 = $app_nocache->handle({ method => 'GET', target => '/health', path => '/health', query => {}, headers => {} });
        _assert($nc1->{status} == 200 && $app_nocache->{cache_count} == 0, 'no_cache => 1 bypasses cache');
        $db3->close();

        1;
    };

    my $err = $@;
    if (defined $child_pid) {
        kill('TERM', $child_pid);
        waitpid($child_pid, 0);
    }
    _cleanup_dir($tmp_dir);

    die $err if !$ok;
    print "SELF_TEST_OK\n";
}
