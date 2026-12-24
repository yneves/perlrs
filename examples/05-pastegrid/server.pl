#!/usr/bin/env perl
use strict;
use warnings;

use File::Basename qw(dirname);
use File::Path qw(make_path);
use Cwd qw(abs_path);
use IO::Socket::INET;
use JSON::PP qw(encode_json decode_json);

BEGIN {
    my $d = dirname(abs_path($0));
    unshift @INC, "$d/lib";
}

use PasteGrid::HTTP;
use PasteGrid::Highlight;
use PasteGrid::DB;
use PasteGrid::Render;
use PasteGrid::App;

my $SCRIPT_DIR   = dirname(abs_path($0));

# ---------------------------------------------------------------------------
# Comprehensive End-to-End Self-Test
# ---------------------------------------------------------------------------

sub _assert {
    my ($cond, $msg) = @_;
    die "SELF_TEST FAILED: $msg\n" unless $cond;
}

sub _json_body {
    my ($resp) = @_;
    my $s = defined($resp->{body}) ? $resp->{body} : '';
    return decode_json($s);
}

sub _cleanup_dir {
    my ($dir) = @_;
    return unless defined $dir && -d $dir;
    if (opendir(my $dh, $dir)) {
        while (my $entry = readdir($dh)) {
            next if $entry eq '.' || $entry eq '..';
            unlink("$dir/$entry");
        }
        closedir($dh);
    }
    rmdir($dir);
}

sub _http_request {
    my ($sock, $method, $path, $headers_ref, $body) = @_;
    $body = '' unless defined $body;
    my %hdrs = (
        Host       => '127.0.0.1',
        Connection => 'keep-alive',
        %{ $headers_ref || {} },
    );
    if (length($body) > 0 || $method eq 'POST') {
        $hdrs{'Content-Length'} = length($body);
    }

    my $req = "$method $path HTTP/1.1\r\n";
    for my $k (sort keys %hdrs) {
        $req .= "$k: $hdrs{$k}\r\n";
    }
    $req .= "\r\n" . $body;

    my $off = 0;
    my $len = length($req);
    while ($off < $len) {
        my $w = syswrite($sock, $req, $len - $off, $off);
        die "client syswrite failed: $!\n" unless defined $w && $w > 0;
        $off += $w;
    }

    # Read response headers
    my $raw = '';
    my $hdr_end = -1;
    while ($hdr_end < 0) {
        my $chunk = '';
        my $r = sysread($sock, $chunk, 4096);
        die "client sysread EOF before headers\n" unless defined $r && $r > 0;
        $raw .= $chunk;
        $hdr_end = index($raw, "\r\n\r\n");
    }

    my $hdr_str = substr($raw, 0, $hdr_end);
    my $rest    = substr($raw, $hdr_end + 4);

    my @lines = split(/\r\n/, $hdr_str);
    my $status_line = shift @lines;
    $status_line =~ m{^HTTP/1\.[01]\s+(\d{3})} or die "Bad status line: $status_line\n";
    my $status = int($1);

    my %rh;
    for my $l (@lines) {
        my $c = index($l, ':');
        next if $c <= 0;
        my $k = lc(substr($l, 0, $c));
        my $v = substr($l, $c + 1);
        $v =~ s/^\s+|\s+$//g;
        $rh{$k} = $v;
    }

    my $clen = defined $rh{'content-length'} ? int($rh{'content-length'}) : 0;
    while (length($rest) < $clen) {
        my $chunk = '';
        my $r = sysread($sock, $chunk, $clen - length($rest));
        die "client sysread EOF mid-body\n" unless defined $r && $r > 0;
        $rest .= $chunk;
    }
    my $resp_body = substr($rest, 0, $clen);

    return {
        status  => $status,
        headers => \%rh,
        body    => $resp_body,
    };
}

sub run_self_test {
    my $tmp_dir = "/tmp/pastegrid-selftest-$$";
    _cleanup_dir($tmp_dir);
    make_path($tmp_dir);

    my $child_pid;
    my $ok = eval {
        # -------------------------------------------------------------------
        # 1. Lexical Syntax Highlighter Tests (all 5 languages + plain + cache)
        # -------------------------------------------------------------------
        my %samples = (
            perl => "my \$count = 42; # comment\nprint \"hi <script>\\n\";\n",
            rust => "/* block\ncomment */ pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
            c    => "#include <stdio.h>\n/* c */ int main(void) { return 0x10; }\n",
            js   => "const msg = `hello`; // js\nexport function run(x) { return x === 1; }\n",
            sql  => "-- sql\nSELECT COUNT(*) FROM pastes WHERE id >= 1000 AND lang = 'perl';\n",
            plain => "plain <raw> & text\nline 2\n",
        );

        my $hl_pl = PasteGrid::Highlight::highlight($samples{perl}, 'perl');
        _assert($hl_pl->{html} =~ /<span class="tk-kw">my<\/span>/, 'perl keyword');
        _assert($hl_pl->{html} =~ /<span class="tk-var">\$count<\/span>/, 'perl sigil var');
        _assert($hl_pl->{html} =~ /<span class="tk-num">42<\/span>/, 'perl num');
        _assert($hl_pl->{html} =~ /<span class="tk-cm"># comment<\/span>/, 'perl comment');
        _assert($hl_pl->{html} =~ /&lt;script&gt;/, 'perl html escape');
        _assert($hl_pl->{html} =~ /<td class="ln"><a href="#L1">1<\/a><\/td>/, 'perl line gutter');
        _assert($hl_pl->{lines} == 2, 'perl line count');

        my $hl_rs = PasteGrid::Highlight::highlight($samples{rust}, 'rust');
        _assert($hl_rs->{html} =~ /<span class="tk-kw">fn<\/span>/, 'rust keyword');
        _assert($hl_rs->{html} =~ /<span class="tk-ty">u32<\/span>/, 'rust type');
        _assert($hl_rs->{html} =~ /<tr id="L1">.*<span class="tk-cm">\/\* block<\/span>/, 'rust multiline comment L1');
        _assert($hl_rs->{html} =~ /<tr id="L2">.*<span class="tk-cm">comment \*\/<\/span>/, 'rust multiline comment L2');

        my $hl_c = PasteGrid::Highlight::highlight($samples{c}, 'c');
        _assert($hl_c->{html} =~ /<span class="tk-var">#include<\/span>/, 'c preprocessor');
        _assert($hl_c->{html} =~ /<span class="tk-ty">int<\/span>/, 'c type');
        _assert($hl_c->{html} =~ /<span class="tk-kw">return<\/span>/, 'c keyword');
        _assert($hl_c->{html} =~ /<span class="tk-num">0x10<\/span>/, 'c hex literal');

        my $hl_js = PasteGrid::Highlight::highlight($samples{js}, 'js');
        _assert($hl_js->{html} =~ /<span class="tk-kw">const<\/span>/, 'js keyword');
        _assert($hl_js->{html} =~ /<span class="tk-str">`hello`<\/span>/, 'js template literal');
        _assert($hl_js->{html} =~ /<span class="tk-op">===<\/span>/, 'js operator');

        my $hl_sql = PasteGrid::Highlight::highlight($samples{sql}, 'sql');
        _assert($hl_sql->{html} =~ /<span class="tk-kw">SELECT<\/span>/, 'sql keyword');
        _assert($hl_sql->{html} =~ /<span class="tk-ty">COUNT<\/span>/, 'sql type/fn');
        _assert($hl_sql->{html} =~ /<span class="tk-str">&#39;perl&#39;<\/span>/, 'sql string');
        _assert($hl_sql->{html} =~ /<span class="tk-cm">-- sql<\/span>/, 'sql comment');

        my $hl_txt = PasteGrid::Highlight::highlight($samples{plain}, 'plain');
        _assert($hl_txt->{html} =~ /&lt;raw&gt; &amp; text/, 'plain html escape');

        # Cache hit verification
        my $hl_engine = PasteGrid::Highlight->new();
        my ($r1, $h1) = $hl_engine->highlight_cached(99, 'perl', $samples{perl}, 12345);
        my ($r2, $h2) = $hl_engine->highlight_cached(99, 'perl', $samples{perl}, 12345);
        _assert($h1 == 0 && $h2 == 1 && $r1->{html} eq $r2->{html}, 'highlight cache hit');

        # -------------------------------------------------------------------
        # 2. Binary Slab Persistence, Base36 Slugs, Reload & TTL Compaction
        # -------------------------------------------------------------------
        _assert(PasteGrid::DB::id_to_slug(1000) eq 'rs', 'base36 1000 -> rs');
        _assert(PasteGrid::DB::slug_to_id('rs') == 1000, 'base36 rs -> 1000');
        _assert(PasteGrid::DB::crc32('123456789') == 0xcbf43926, 'IEEE CRC32 check vector');

        my $db = PasteGrid::DB->new(data_dir => $tmp_dir);
        _assert($db->active_count() == 20, '20 seeded pastes');
        my $ep0 = $db->epoch();
        _assert($ep0 >= 1, 'db epoch initialized');

        my $now = int(time());
        my $p_live = $db->create_paste(
            title  => 'Persistent Unit Test Paste',
            lang   => 'rust',
            author => 'tester',
            ttl    => 0,
            code   => "fn main() { println!(\"ok\"); }\n",
            now    => $now,
        );
        _assert($db->epoch() == $ep0 + 1, 'create_paste increments epoch');
        my $p_exp = $db->create_paste(
            title  => 'Short TTL Paste',
            lang   => 'c',
            author => 'tester',
            ttl    => 5,
            code   => "int x = 1;\n",
            now    => $now,
        );
        my $p_burn = $db->create_paste(
            title  => 'Burn Secret',
            lang   => 'plain',
            author => 'spy',
            burn   => 1,
            code   => "top-secret-token\n",
            now    => $now,
        );
        _assert($db->active_count($now) == 23, '23 active pastes before reload');

        # Close and reload from binary slab on disk
        $db->close_db();
        my $db2 = PasteGrid::DB->new(data_dir => $tmp_dir);
        _assert($db2->active_count($now) == 23, '23 active pastes after reload');
        my ($reloaded_live, $st_live) = $db2->get_by_slug($p_live->{slug}, now => $now);
        _assert($st_live eq 'ok' && $reloaded_live->{code} eq $p_live->{code}, 'reloaded paste content matches');

        # Consume burn-after-read paste
        my $ep_pre_burn = $db2->epoch();
        my ($b1, $bst1) = $db2->get_by_slug($p_burn->{slug}, now => $now);
        _assert($bst1 eq 'burned_now' && $b1->{code} eq "top-secret-token\n", 'burn-after-read first read');
        _assert($db2->epoch() == $ep_pre_burn + 1, 'burn-after-read increments epoch');
        my ($b2, $bst2) = $db2->get_by_slug($p_burn->{slug}, now => $now);
        _assert($bst2 eq 'gone' && !defined($b2), 'burn-after-read second read is gone');

        # Advance logical clock to expire short-TTL paste & compact slab
        my $future = $now + 30;
        my ($ex_check, $ex_st) = $db2->get_by_slug($p_exp->{slug}, now => $future);
        _assert($ex_st eq 'gone' && !defined($ex_check), 'TTL paste expired at future timestamp');

        my $ep_pre_comp = $db2->epoch();
        my $comp = $db2->compact($future);
        _assert($comp->{ok} == 1, 'compaction ok');
        _assert($db2->epoch() == $ep_pre_comp + 1, 'compact increments epoch');
        _assert($comp->{live_records} == 21, 'compaction kept 21 live pastes');
        _assert($comp->{expired_purged} >= 2, 'compaction purged expired + burned');
        _assert($comp->{after_bytes} < $comp->{before_bytes}, 'slab shrank after compaction');

        # Reload compacted slab from disk to verify atomic rename integrity
        $db2->close_db();
        my $db3 = PasteGrid::DB->new(data_dir => $tmp_dir);
        _assert($db3->active_count($future) == 21, '21 live pastes after compacted reload');
        _assert($db3->slab_stats($future)->{corrupt_records} == 0, 'zero corrupt records after compaction');
        $db3->close_db();

        # -------------------------------------------------------------------
        # 3. Live HTTP/1.1 Keep-Alive Reactor Integration Test (All Routes)
        # -------------------------------------------------------------------
        my $http_dir = "$tmp_dir/http_data";
        make_path($http_dir);

        my $srv_db  = PasteGrid::DB->new(data_dir => $http_dir);
        my $srv_hl  = PasteGrid::Highlight->new();
        my $srv_app = PasteGrid::App->new(db => $srv_db, hl => $srv_hl);
        my $total_test_reqs = 17;

        my $server = PasteGrid::HTTP->new(
            host             => '127.0.0.1',
            port             => 0,
            max_requests     => $total_test_reqs,
            route_normalizer => \&PasteGrid::App::normalize_route,
            handler          => sub { my ($req, $s) = @_; return $srv_app->handle($req, $s); },
        );
        $server->listen();
        my $test_port = $server->port();
        _assert(defined $test_port && $test_port > 0, 'ephemeral port assigned');

        my $pid = fork();
        die "fork failed: $!\n" unless defined $pid;

        if ($pid == 0) {
            # Child runs real production select() reactor loop
            $server->run();
            $srv_db->close_db();
            exit 0;
        }
        $child_pid = $pid;

        # Parent closes its copy of server socket & database handle
        $server->close_server();
        $srv_db->close_db();

        my $cli = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $test_port,
            Proto    => 'tcp',
            Timeout  => 5,
        ) or die "client connect failed: $!\n";

        # Req 1: GET /health
        my $r_health = _http_request($cli, 'GET', '/health');
        _assert($r_health->{status} == 200, 'GET /health 200');
        my $j_health = _json_body($r_health);
        _assert($j_health->{status} eq 'ok' && $j_health->{app} eq 'pastegrid'
             && $j_health->{pastes} == 20 && $j_health->{slab_bytes} > 0, 'health json payload');

        # Req 2: GET /
        my $r_idx = _http_request($cli, 'GET', '/');
        _assert($r_idx->{status} == 200 && $r_idx->{body} =~ /PASTEGRID/ && $r_idx->{body} =~ /#rs/, 'GET / SSR');

        # Req 3: GET /?lang=perl
        my $r_pl = _http_request($cli, 'GET', '/?lang=perl');
        _assert($r_pl->{status} == 200
             && $r_pl->{body} =~ /class="badge badge-perl"/
             && $r_pl->{body} !~ /class="badge badge-rust"/, 'GET /?lang=perl filter');

        # Req 4: GET /api/pastes
        my $r_ap = _http_request($cli, 'GET', '/api/pastes');
        _assert($r_ap->{status} == 200, 'GET /api/pastes 200');
        my $j_ap = _json_body($r_ap);
        _assert($j_ap->{count} == 20, 'GET /api/pastes count == 20');

        # Req 5: POST /paste (JSON) -> invalidates epoch cache immediately
        my $json_body = encode_json({
            title  => 'KeepAlive JSON Paste',
            lang   => 'perl',
            author => 'selftest',
            ttl    => 0,
            code   => "my \$v = 123;\nprint \"ok\\n\";\n",
        });
        my $r_pj = _http_request($cli, 'POST', '/paste',
            { 'Content-Type' => 'application/json' }, $json_body);
        _assert($r_pj->{status} == 201, 'POST /paste JSON 201');
        my $j_pj = _json_body($r_pj);
        my $slug_j = $j_pj->{slug};
        _assert(defined $slug_j && $slug_j =~ /^[0-9a-z]+$/, 'POST /paste JSON slug');

        # Req 5b: Verify 0ms staleness on previously cached GET /health
        my $r_health2 = _http_request($cli, 'GET', '/health');
        _assert($r_health2->{status} == 200 && _json_body($r_health2)->{pastes} == 21, 'epoch cache invalidated after POST /paste');

        # Req 6: POST /paste (form-urlencoded) -> 303 redirect
        my $form_body = 'title=Form+Rust+Snippet&lang=rust&author=bot&ttl=0&code=pub+fn+hi()+%7B+%7D';
        my $r_pf = _http_request($cli, 'POST', '/paste',
            { 'Content-Type' => 'application/x-www-form-urlencoded' }, $form_body);
        _assert($r_pf->{status} == 303 && ($r_pf->{headers}{location} || '') =~ m{^/p/([0-9a-z]+)$}, 'POST /paste form 303');
        my $slug_f = $1;

        # Req 7: GET /p/:slug (SSR syntax highlighted)
        my $r_view = _http_request($cli, 'GET', "/p/$slug_j");
        _assert($r_view->{status} == 200
             && $r_view->{body} =~ /<span class="tk-kw">my<\/span>/
             && $r_view->{body} =~ /<span class="tk-var">\$v<\/span>/
             && $r_view->{body} =~ /<td class="ln">/, 'GET /p/:slug highlighted');

        # Req 8: GET /raw/:slug
        my $r_raw = _http_request($cli, 'GET', "/raw/$slug_j");
        _assert($r_raw->{status} == 200
             && index($r_raw->{headers}{'content-type'} || '', 'text/plain') == 0
             && $r_raw->{body} eq "my \$v = 123;\nprint \"ok\\n\";\n", 'GET /raw/:slug exact');

        # Req 9: GET /api/p/:slug
        my $r_api_p = _http_request($cli, 'GET', "/api/p/$slug_f");
        _assert($r_api_p->{status} == 200, 'GET /api/p/:slug 200');
        my $j_api_p = _json_body($r_api_p);
        _assert($j_api_p->{code} eq 'pub fn hi() { }'
             && $j_api_p->{highlighted_html} =~ /<span class="tk-kw">fn<\/span>/, 'GET /api/p/:slug payload');

        # Req 10: POST /paste (burn=1 JSON)
        my $burn_body = encode_json({
            title => 'Burn Over HTTP',
            lang  => 'plain',
            burn  => 1,
            code  => "burn-me-once\n",
        });
        my $r_pb = _http_request($cli, 'POST', '/paste',
            { 'Content-Type' => 'application/json' }, $burn_body);
        _assert($r_pb->{status} == 201, 'POST burn paste 201');
        my $slug_b = _json_body($r_pb)->{slug};

        # Req 11: First GET /raw/:burn_slug -> 200
        my $r_b1 = _http_request($cli, 'GET', "/raw/$slug_b");
        _assert($r_b1->{status} == 200 && $r_b1->{body} eq "burn-me-once\n", 'burn paste 1st GET 200');

        # Req 12: Second GET /raw/:burn_slug -> 410 Gone
        my $r_b2 = _http_request($cli, 'GET', "/raw/$slug_b");
        _assert($r_b2->{status} == 410, 'burn paste 2nd GET 410 Gone');

        # Req 13: POST /admin/compact
        my $r_cmp = _http_request($cli, 'POST', '/admin/compact');
        _assert($r_cmp->{status} == 200, 'POST /admin/compact 200');
        my $j_cmp = _json_body($r_cmp);
        _assert($j_cmp->{ok} == 1 && $j_cmp->{live_records} == 22 && $j_cmp->{after_bytes} < $j_cmp->{before_bytes}, 'HTTP compact stats');

        # Req 14: GET /p/zzzzz -> 404
        my $r_404 = _http_request($cli, 'GET', '/p/zzzzz');
        _assert($r_404->{status} == 404, 'GET unknown slug 404');

        # Req 15: GET /stats -> 200 SSR ASCII bars
        my $r_st = _http_request($cli, 'GET', '/stats');
        _assert($r_st->{status} == 200
             && $r_st->{body} =~ /LATENCY HISTOGRAM/
             && $r_st->{body} =~ /ROUTE HIT DISTRIBUTION/, 'GET /stats SSR dashboard');

        # Req 16 (final): GET /api/stats with Connection: close
        my $r_as = _http_request($cli, 'GET', '/api/stats', { Connection => 'close' });
        _assert($r_as->{status} == 200, 'GET /api/stats 200');
        my $j_as = _json_body($r_as);
        _assert($j_as->{total_requests} >= 15, 'api/stats total_requests >= 15');
        _assert($j_as->{bytes_served} > 0, 'api/stats bytes_served > 0');
        _assert(defined $j_as->{latency_ms}{p50} && defined $j_as->{latency_ms}{p95}, 'api/stats latency p50/p95');
        _assert($j_as->{telemetry}{ring_capacity} == 512, 'api/stats ring_capacity');
        _assert($j_as->{slab}{compactions} == 1, 'api/stats slab compactions == 1');

        close($cli);
        waitpid($pid, 0);
        $child_pid = undef;
        my $child_exit = $? >> 8;
        _assert($child_exit == 0, "server child exited cleanly ($child_exit)");

        _cleanup_dir($http_dir);
        1;
    };

    my $err = $@;
    if (defined $child_pid) {
        kill 'TERM', $child_pid;
        waitpid($child_pid, 0);
    }
    _cleanup_dir("$tmp_dir/http_data");
    _cleanup_dir($tmp_dir);

    die $err unless $ok;
    print "SELF_TEST_OK\n";
}

# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

my $host         = '127.0.0.1';
my $port         = 8085;
my $data_dir     = "$SCRIPT_DIR/data";
my $max_requests = 0;
my $no_cache     = 0;
my $self_test    = 0;

while (@ARGV) {
    my $arg = shift @ARGV;
    if ($arg eq '--host') {
        $host = shift @ARGV;
    } elsif ($arg eq '--port') {
        $port = shift @ARGV;
    } elsif ($arg eq '--data-dir') {
        $data_dir = shift @ARGV;
    } elsif ($arg eq '--max-requests') {
        $max_requests = int(shift @ARGV);
    } elsif ($arg eq '--no-cache') {
        $no_cache = 1;
    } elsif ($arg eq '--self-test') {
        $self_test = 1;
    } elsif ($arg eq '--help' || $arg eq '-h') {
        print "Usage: perl server.pl [--host 127.0.0.1] [--port 8085] [--data-dir PATH] [--max-requests N] [--no-cache] [--self-test]\n";
        exit 0;
    } else {
        die "Unknown argument: $arg\n";
    }
}

if ($self_test) {
    run_self_test();
    exit 0;
}

my $db   = PasteGrid::DB->new(data_dir => $data_dir);
my $hl   = PasteGrid::Highlight->new();
my $app  = PasteGrid::App->new(db => $db, hl => $hl, no_cache => $no_cache);
my $http = PasteGrid::HTTP->new(
    host             => $host,
    port             => $port,
    max_requests     => $max_requests,
    route_normalizer => \&PasteGrid::App::normalize_route,
    handler          => sub { my ($req, $srv) = @_; return $app->handle($req, $srv); },
);

$http->listen();
my $actual_port = $http->port();
$| = 1;
print "READY http://$host:$actual_port\n";

$http->run();
$db->close_db();
exit 0;
