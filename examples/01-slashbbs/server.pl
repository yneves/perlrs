#!/usr/bin/env perl
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname);
my $SCRIPT_DIR;
BEGIN {
    $SCRIPT_DIR = dirname(abs_path($0));
    unshift @INC, "$SCRIPT_DIR/lib";
}

use IO::Socket::INET;
use Fcntl qw(O_RDWR O_CREAT O_APPEND SEEK_END);
use JSON::PP qw(encode_json decode_json);
use File::Path qw(make_path);
use SlashBBS::DB;
use SlashBBS::HTTP;
use SlashBBS::App;

$| = 1;

my $host         = '127.0.0.1';
my $port         = 8081;
my $data_dir     = "$SCRIPT_DIR/data";
my $max_requests = 0;
my $no_cache     = 0;
my $self_test    = 0;

while (@ARGV) {
    my $arg = shift @ARGV;
    if ($arg eq '--host') {
        $host = shift @ARGV;
        die "--host requires a value\n" unless defined $host;
    } elsif ($arg eq '--port') {
        $port = shift @ARGV;
        die "--port requires a numeric value\n" unless defined $port && $port =~ /^\d+$/;
    } elsif ($arg eq '--data-dir') {
        $data_dir = shift @ARGV;
        die "--data-dir requires a value\n" unless defined $data_dir;
    } elsif ($arg eq '--max-requests') {
        $max_requests = shift @ARGV;
        die "--max-requests requires a numeric value\n" unless defined $max_requests && $max_requests =~ /^\d+$/;
    } elsif ($arg eq '--no-cache') {
        $no_cache = 1;
    } elsif ($arg eq '--self-test') {
        $self_test = 1;
    } elsif ($arg eq '--help' || $arg eq '-h') {
        print "Usage: $0 [--host 127.0.0.1] [--port 8081] [--data-dir ./data] [--max-requests N] [--no-cache] [--self-test]\n";
        exit 0;
    } else {
        die "Unknown argument: $arg\n";
    }
}

if ($self_test) {
    run_self_test();
    exit 0;
}

my $db  = SlashBBS::DB->new(data_dir => $data_dir);
my $app = SlashBBS::App->new(db => $db, no_cache => $no_cache);
my $srv = SlashBBS::HTTP->new(
    host         => $host,
    port         => $port,
    max_requests => $max_requests,
    handler      => sub { my ($req) = @_; return $app->handle($req); },
    on_ready     => sub {
        my ($h, $p) = @_;
        print "READY http://$h:$p\n";
    },
);

$srv->run();
$db->close();
exit 0;

sub _cleanup_dir {
    my ($dir) = @_;
    return unless defined $dir && -d $dir;
    if (opendir(my $dh, $dir)) {
        my @entries = readdir($dh);
        closedir($dh);
        for my $e (@entries) {
            next if $e eq '.' || $e eq '..';
            my $p = "$dir/$e";
            if (-d $p) {
                _cleanup_dir($p);
            } else {
                unlink($p);
            }
        }
    }
    rmdir($dir);
}

sub _http_roundtrip {
    my ($sock, $raw_req) = @_;
    my $len = length($raw_req);
    my $off = 0;
    while ($off < $len) {
        my $w = syswrite($sock, $raw_req, $len - $off, $off);
        die "self-test: syswrite failed: $!\n" unless defined $w && $w > 0;
        $off += $w;
    }

    my $buf = '';
    my $hdr_end = -1;
    while ($hdr_end < 0) {
        my $chunk = '';
        my $r = sysread($sock, $chunk, 8192);
        die "self-test: unexpected EOF reading headers\n" unless defined $r && $r > 0;
        $buf .= $chunk;
        $hdr_end = index($buf, "\r\n\r\n");
    }

    my $hdr_block = substr($buf, 0, $hdr_end);
    my $body      = substr($buf, $hdr_end + 4);
    my @lines     = split /\r\n/, $hdr_block;
    my $status_line = shift @lines;
    my ($ver, $code) = $status_line =~ m{^(HTTP/1\.[01])\s+(\d{3})};
    die "self-test: bad status line: $status_line\n" unless defined $code;

    my %hdrs;
    for my $l (@lines) {
        my $c = index($l, ':');
        next if $c <= 0;
        my $k = lc(substr($l, 0, $c));
        my $v = substr($l, $c + 1);
        $v =~ s/^\s+//;
        $v =~ s/\s+$//;
        $hdrs{$k} = $v;
    }

    my $cl = defined($hdrs{'content-length'}) ? int($hdrs{'content-length'}) : 0;
    while (length($body) < $cl) {
        my $chunk = '';
        my $r = sysread($sock, $chunk, $cl - length($body));
        die "self-test: unexpected EOF reading body\n" unless defined $r && $r > 0;
        $body .= $chunk;
    }
    $body = substr($body, 0, $cl) if length($body) > $cl;

    return {
        status  => int($code),
        headers => \%hdrs,
        body    => $body,
    };
}

sub _decode_json_str {
    my ($s) = @_;
    return decode_json($s);
}

sub _assert {
    my ($cond, $msg) = @_;
    die "SELF_TEST_FAIL: $msg\n" unless $cond;
}

sub run_self_test {
    my $tmp_root = "/tmp/slashbbs_selftest_$$" . "_" . int(rand(1000000));
    my $wal_dir  = "$tmp_root/wal_test";
    my $srv_dir  = "$tmp_root/srv_test";
    make_path($wal_dir);
    make_path($srv_dir);

    my $ok = eval {
        # 1. Verify CRC32 standard test vector
        my $vec_crc = SlashBBS::DB::crc32('123456789');
        _assert($vec_crc == 0xCBF43926, sprintf('CRC32 mismatch: got 0x%08x', $vec_crc));

        # 2. Verify initial deterministic seed & secondary indexes
        my $db1 = SlashBBS::DB->new(data_dir => $wal_dir);
        my $init_stories  = $db1->story_count();
        my $init_comments = $db1->comment_count();
        _assert($init_stories == 25, "expected 25 seeded stories, got $init_stories");
        _assert($init_comments >= 180, "expected >= 180 seeded comments, got $init_comments");

        my $tc = $db1->topic_counts();
        for my $t (SlashBBS::DB::topics()) {
            _assert(($tc->{$t} || 0) == 5, "expected 5 stories in topic $t");
        }

        # 3. Append story + nested comment + moderation to WAL
        my $s_new = $db1->create_story(
            title  => 'SelfTest: Classic Perl 5 WAL Durability',
            author => 'tester',
            topic  => 'Perl',
            dept   => 'from-the-ci-green-dept',
            body   => 'Testing binary WAL persistence and CRC32 framing.',
        );
        _assert(defined($s_new) && $s_new->{id} == 26, 'failed to create story #26');

        my $c_new = $db1->create_comment(
            story_id  => $s_new->{id},
            parent_id => 0,
            author    => 'tester',
            subject   => 'WAL Frame Check',
            body      => 'Should survive restart and compaction.',
        );
        _assert(defined($c_new), 'failed to create comment on story #26');

        my $c_mod = $db1->moderate_comment(
            comment_id => $c_new->{id},
            delta      => 1,
            tag        => 'Insightful',
        );
        _assert($c_mod->{score} == 2 && $c_mod->{mod_tag} eq 'Insightful', 'moderation update failed');
        $db1->close();

        # 4. Append garbage truncated tail bytes to stories.wal and verify recovery on reload
        my $wal_file = "$wal_dir/stories.wal";
        sysopen(my $gfh, $wal_file, O_RDWR | O_APPEND, 0644) or die "open wal for tail test: $!";
        binmode($gfh);
        syswrite($gfh, "SBW1\x01\x00\x00\x00\x01BROKEN_TAIL");
        close($gfh);

        my $db2 = SlashBBS::DB->new(data_dir => $wal_dir);
        _assert($db2->{recovered_tail} > 0, 'expected truncated tail recovery');
        _assert($db2->story_count() == 26, 'story count mismatch after tail recovery');
        _assert($db2->comment_count() == $init_comments + 1, 'comment count mismatch after tail recovery');
        my $reloaded_c = $db2->get_comment($c_new->{id});
        _assert(defined($reloaded_c) && $reloaded_c->{score} == 2 && $reloaded_c->{mod_tag} eq 'Insightful',
            'moderated comment did not survive WAL replay');

        # 5. Verify compaction shrinks WAL (by collapsing OP_MODERATE) and preserves exact state
        my $pre_compact_bytes = $db2->{wal_bytes};
        $db2->moderate_comment(comment_id => $c_new->{id}, delta => 1, tag => 'Informative');
        $db2->moderate_comment(comment_id => $c_new->{id}, delta => 1, tag => 'Insightful');
        my $grown_bytes = $db2->{wal_bytes};
        _assert($grown_bytes > $pre_compact_bytes, 'WAL should grow after moderation ops');

        my $cmp = $db2->compact();
        _assert($cmp->{bytes} < $grown_bytes, 'compacted WAL should be smaller than uncompacted WAL');
        $db2->close();

        my $db3 = SlashBBS::DB->new(data_dir => $wal_dir);
        _assert($db3->story_count() == 26, 'story count mismatch after compaction reload');
        my $post_c = $db3->get_comment($c_new->{id});
        _assert($post_c->{score} == 4 && $post_c->{mod_tag} eq 'Insightful',
            'comment score/tag mismatch after compaction reload');
        $db3->close();

        # 6. Live loopback HTTP/1.1 keep-alive integration test (pre-bound socket -> race-free fork)
        my $listen_sock = IO::Socket::INET->new(
            LocalAddr => '127.0.0.1',
            LocalPort => 0,
            Proto     => 'tcp',
            Listen    => 32,
            ReuseAddr => 1,
        ) or die "self-test bind: $!\n";
        $listen_sock->blocking(0);
        my $ephemeral_port = $listen_sock->sockport;

        my $expected_requests = 13;
        my $pid = fork();
        die "self-test fork failed: $!\n" unless defined $pid;

        if ($pid == 0) {
            my $sdb  = SlashBBS::DB->new(data_dir => $srv_dir);
            my $sapp = SlashBBS::App->new(db => $sdb);
            my $ssrv = SlashBBS::HTTP->new(
                host         => '127.0.0.1',
                port         => $ephemeral_port,
                server_sock  => $listen_sock,
                max_requests => $expected_requests,
                handler      => sub { my ($req) = @_; return $sapp->handle($req); },
            );
            $ssrv->run();
            $sdb->close();
            exit(0);
        }

        close($listen_sock);

        my $cli = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $ephemeral_port,
            Proto    => 'tcp',
        ) or die "self-test connect to 127.0.0.1:$ephemeral_port failed: $!\n";

        # Req 1: GET /health (keep-alive)
        my $r1 = _http_roundtrip($cli,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r1->{status} == 200, "GET /health status $r1->{status}");
        _assert(($r1->{headers}{'x-powered-by'} || '') eq 'SlashBBS/2000', 'missing X-Powered-By header');
        _assert(defined($r1->{headers}{'x-render-us'}) && $r1->{headers}{'x-render-us'} =~ /^\d+$/, 'missing X-Render-Us header');
        my $h1 = _decode_json_str($r1->{body});
        _assert($h1->{status} eq 'ok' && $h1->{app} eq 'slashbbs', 'invalid /health JSON');
        _assert($h1->{stories} == 25 && $h1->{comments} >= 180 && $h1->{wal_bytes} > 0, 'invalid /health counters');
        my $base_comments = $h1->{comments};

        # Req 2: GET / (same keep-alive TCP socket)
        my $r2 = _http_roundtrip($cli,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r2->{status} == 200, "GET / status $r2->{status}");
        _assert(index($r2->{body}, '#006666') >= 0, 'GET / missing retro teal CSS');
        _assert(index($r2->{body}, 'SlashBBS') >= 0, 'GET / missing masthead');

        # Req 3: GET /?topic=Perl&sort=new
        my $r3 = _http_roundtrip($cli,
            "GET /?topic=Perl&sort=new HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r3->{status} == 200, "GET /?topic=Perl status $r3->{status}");
        _assert(index($r3->{body}, 'Perl 5.6.0 Released') >= 0, 'GET /?topic=Perl missing Perl story');

        # Req 4: GET /story/1
        my $r4 = _http_roundtrip($cli,
            "GET /story/1?threshold=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r4->{status} == 200, "GET /story/1 status $r4->{status}");
        _assert(index($r4->{body}, 'Threshold:') >= 0 && index($r4->{body}, 'Score:') >= 0,
            'GET /story/1 missing comment thread/threshold UI');

        # Req 5: GET /api/stories
        my $r5 = _http_roundtrip($cli,
            "GET /api/stories HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r5->{status} == 200, "GET /api/stories status $r5->{status}");
        my $s_list = _decode_json_str($r5->{body});
        _assert($s_list->{count} == 25 && ref($s_list->{stories}) eq 'ARRAY', 'invalid /api/stories JSON');

        # Req 6: GET /api/story/1
        my $r6 = _http_roundtrip($cli,
            "GET /api/story/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r6->{status} == 200, "GET /api/story/1 status $r6->{status}");
        my $s_det = _decode_json_str($r6->{body});
        _assert($s_det->{story}{id} == 1 && ref($s_det->{comments}) eq 'ARRAY' && scalar(@{$s_det->{comments}}) > 0,
            'invalid /api/story/1 JSON');

        # Req 6b: GET /nonexistent with Accept: application/json returns JSON 404 (not HTML)
        my $r6b = _http_roundtrip($cli,
            "GET /nonexistent HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n");
        _assert($r6b->{status} == 404, "GET /nonexistent JSON status $r6b->{status}");
        _assert(index(lc($r6b->{headers}{'content-type'} || ''), 'application/json') >= 0,
            'GET /nonexistent with Accept: application/json must return JSON');

        # Req 7: POST /story (JSON)
        my $post_story_json = encode_json({
            title  => 'HTTP SelfTest Story',
            author => 'http_bot',
            topic  => 'BSD',
            body   => 'Posted over persistent HTTP/1.1 keep-alive connection.',
        });
        my $r7 = _http_roundtrip($cli,
            "POST /story HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            . "Accept: application/json\r\nContent-Length: " . length($post_story_json)
            . "\r\nConnection: keep-alive\r\n\r\n" . $post_story_json);
        _assert($r7->{status} == 201, "POST /story status $r7->{status}");
        my $ps_res = _decode_json_str($r7->{body});
        _assert($ps_res->{story}{id} == 26, 'POST /story did not assign id 26');

        # Req 8: Cache-invalidation check on GET / immediately after POST /story
        my $r7b = _http_roundtrip($cli,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r7b->{status} == 200, "post-write GET / status $r7b->{status}");
        _assert(index($r7b->{body}, 'HTTP SelfTest Story') >= 0,
            'POST /story did not invalidate cached GET /');
        _assert(index($r7b->{body}, 'Stories:26') >= 0,
            'POST /story did not refresh story count in cached GET /');

        # Req 9: Cache-invalidation check on GET /api/stories immediately after POST /story
        my $r7c = _http_roundtrip($cli,
            "GET /api/stories HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        _assert($r7c->{status} == 200, "post-write GET /api/stories status $r7c->{status}");
        my $s_list2 = _decode_json_str($r7c->{body});
        _assert($s_list2->{count} == 26,
            'POST /story did not invalidate cached GET /api/stories');

        # Req 10: POST /story/1/comment (application/x-www-form-urlencoded -> 303 redirect)
        my $form_body = 'parent_id=1&author=keepalive_user&subject=Nested+Reply&body=Testing+form+POST+reply';
        my $r8 = _http_roundtrip($cli,
            "POST /story/1/comment HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            . "Content-Type: application/x-www-form-urlencoded\r\n"
            . "Content-Length: " . length($form_body)
            . "\r\nConnection: keep-alive\r\n\r\n" . $form_body);
        _assert($r8->{status} == 303, "POST /story/1/comment status $r8->{status}");
        _assert(index($r8->{headers}{location} || '', '/story/1#c') == 0, 'missing 303 Location header');

        # Req 9: POST /comment/1/moderate (JSON)
        my $mod_json = encode_json({ delta => 1, tag => 'Insightful', moderator => 'mod_bot' });
        my $r9 = _http_roundtrip($cli,
            "POST /comment/1/moderate HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            . "Content-Type: application/json\r\nAccept: application/json\r\n"
            . "Content-Length: " . length($mod_json)
            . "\r\nConnection: keep-alive\r\n\r\n" . $mod_json);
        _assert($r9->{status} == 200, "POST /comment/1/moderate status $r9->{status}");
        my $mod_res = _decode_json_str($r9->{body});
        _assert($mod_res->{comment}{id} == 1 && $mod_res->{comment}{mod_tag} eq 'Insightful',
            'POST /comment/1/moderate response mismatch');

        # Req 10: GET /health (Connection: close; triggers --max-requests 10 clean shutdown)
        my $r10 = _http_roundtrip($cli,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        _assert($r10->{status} == 200, "final GET /health status $r10->{status}");
        my $h2 = _decode_json_str($r10->{body});
        _assert($h2->{stories} == 26 && $h2->{comments} == $base_comments + 1,
            'final /health counters did not increment after POSTs');

        close($cli);
        waitpid($pid, 0);
        _assert($? == 0, "server child exited with status $?");

        # 7. Reload server data_dir from disk to verify HTTP writes are durable in stories.wal
        my $verify_db = SlashBBS::DB->new(data_dir => $srv_dir);
        _assert($verify_db->story_count() == 26, 'HTTP-created story not durable in WAL');
        _assert($verify_db->comment_count() == $base_comments + 1, 'HTTP-created comment not durable in WAL');
        my $s26 = $verify_db->get_story(26);
        _assert(defined($s26) && $s26->{title} eq 'HTTP SelfTest Story', 'reloaded story #26 mismatch');

        # 8. Negative XSS guard: javascript: URLs must be rejected/never emitted as href
        my $xss_story = $verify_db->create_story(
            title => 'XSS Guard Test',
            topic => 'Perl',
            body  => 'Checking URL scheme validation.',
            url   => 'javascript:alert(1)',
        );
        _assert(defined($xss_story) && $xss_story->{url} eq '', 'javascript: URL was not stripped by create_story');
        my $xss_html = SlashBBS::Render::render_story_detail($verify_db, { %$xss_story, url => 'javascript:alert(1)' }, 0);
        _assert(index($xss_html, 'href="javascript:') < 0, 'Render emitted unsafe javascript: href');
        $verify_db->close();

        1;
    };
    my $err = $@;
    _cleanup_dir($tmp_root);
    die $err unless $ok;

    print "SELF_TEST_OK\n";
}
