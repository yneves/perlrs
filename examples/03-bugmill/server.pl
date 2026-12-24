#!/usr/bin/env perl
use strict;
use warnings;
use File::Basename qw(dirname);
use File::Path qw(make_path);
use Cwd qw(abs_path);
use IO::Socket::INET;
use POSIX qw(EAGAIN EINTR);
use JSON::PP qw(encode_json decode_json);

BEGIN {
    my $d = dirname(abs_path($0));
    unshift @INC, "$d/lib";
}

use BugMill::HTTP;
use BugMill::DB;
use BugMill::Query;
use BugMill::Render;
use BugMill::App;

my $script_dir   = dirname(abs_path($0));
my $host         = '127.0.0.1';
my $port         = 8083;
my $data_dir     = "$script_dir/data";
my $max_requests = 0;
my $self_test    = 0;
my $no_cache     = 0;

my $i = 0;
while ($i < scalar(@ARGV)) {
    my $arg = $ARGV[$i++];
    if ($arg eq '--host') {
        $host = $ARGV[$i++];
    } elsif ($arg eq '--port') {
        $port = int($ARGV[$i++]);
    } elsif ($arg eq '--data-dir') {
        $data_dir = $ARGV[$i++];
    } elsif ($arg eq '--max-requests') {
        $max_requests = int($ARGV[$i++]);
    } elsif ($arg eq '--no-cache') {
        $no_cache = 1;
    } elsif ($arg eq '--self-test') {
        $self_test = 1;
    } elsif ($arg eq '--help' || $arg eq '-h') {
        print "Usage: perl server.pl [--host 127.0.0.1] [--port 8083] [--data-dir ./data] [--max-requests N] [--no-cache] [--self-test]\n";
        exit 0;
    } else {
        die "Unknown argument: $arg\n";
    }
}

if ($self_test) {
    run_self_test();
    exit 0;
}

my $db   = BugMill::DB->new(data_dir => $data_dir);
my $app  = BugMill::App->new(db => $db, no_cache => $no_cache);
my $http = BugMill::HTTP->new(
    host         => $host,
    port         => $port,
    max_requests => $max_requests,
    lazy_query   => 1,
    handler      => sub { $app->handle($_[0]) },
);

my $actual_port = $http->start();
$| = 1;
print "READY http://$host:$actual_port\n";
$http->run();
$db->close();
exit 0;

# --- Self-Test Suite (zero-fork cooperative reactor + real TCP keep-alive) ---

sub _assert {
    my ($cond, $msg) = @_;
    die "SELF_TEST_FAIL: $msg\n" unless $cond;
}

sub _parse_json {
    my ($raw) = @_;
    my $copy = defined $raw ? "$raw" : '';
    return decode_json($copy);
}

sub _http_exchange {
    my ($http, $cli, $raw_req) = @_;
    my $woff = 0;
    my $wlen = length($raw_req);
    my $rbuf = '';

    for my $iter (1 .. 2000) {
        if ($woff < $wlen) {
            my $n = syswrite($cli, $raw_req, $wlen - $woff, $woff);
            if (defined $n && $n > 0) {
                $woff += $n;
            } elsif (!defined $n && $! != EAGAIN && $! != EINTR) {
                die "Client syswrite failed: $!\n";
            }
        }

        $http->tick(0.005);

        my $chunk = '';
        my $r = sysread($cli, $chunk, 65536);
        if (defined $r && $r > 0) {
            $rbuf .= $chunk;
        }

        my $hdr_end = index($rbuf, "\r\n\r\n");
        if ($hdr_end >= 0) {
            my $hdr_block = substr($rbuf, 0, $hdr_end);
            my $clen = 0;
            if ($hdr_block =~ /Content-Length:\s*(\d+)/i) {
                $clen = int($1);
            }
            if (length($rbuf) >= $hdr_end + 4 + $clen) {
                my @lines = split /\r\n/, $hdr_block;
                my $status_line = shift @lines;
                $status_line =~ m{^HTTP/1\.[01]\s+(\d+)\s+(.*)$}
                    or die "Bad HTTP response line: $status_line\n";
                my $status = int($1);
                my %hdrs;
                for my $l (@lines) {
                    my ($k, $v) = split /:\s*/, $l, 2;
                    $hdrs{lc($k)} = $v if defined $k && defined $v;
                }
                my $body = substr($rbuf, $hdr_end + 4, $clen);
                return {
                    status  => $status,
                    headers => \%hdrs,
                    body    => $body,
                };
            }
        }
    }
    die "SELF_TEST_FAIL: Timed out waiting for HTTP response\n";
}

sub _cleanup_dir {
    my ($dir) = @_;
    return unless defined $dir && -d $dir;
    for my $f ('bugs.bin', 'audit.wal') {
        unlink("$dir/$f") if -f "$dir/$f";
    }
    rmdir($dir);
}

sub run_self_test {
    my $tmp_dir = "/tmp/bugmill-selftest-$$";
    _cleanup_dir($tmp_dir);
    make_path($tmp_dir);

    my $ok = eval {
        # 1. Seed & Index verification
        my $db = BugMill::DB->new(data_dir => $tmp_dir);
        _assert($db->total_count() == 120, "Expected 120 seeded bugs, got " . $db->total_count());
        _assert($db->open_count() > 0 && $db->open_count() < 120, "Open count out of range");

        my $mat = $db->report_matrix();
        for my $c (BugMill::DB::components()) {
            _assert(($mat->{comp_totals}{$c} || 0) == 20, "Component $c should have 20 seeded bugs");
        }
        for my $p (BugMill::DB::priorities()) {
            _assert(($mat->{prio_totals}{$p} || 0) > 0, "Priority $p missing from seed");
        }
        for my $sv (BugMill::DB::severities()) {
            _assert(($mat->{sev_totals}{$sv} || 0) > 0, "Severity $sv missing from seed");
        }

        # 2. Binary persistence, CRC32 reload, workflow state machine & audit WAL
        my ($created, $cerr) = $db->create_bug({
            title       => 'Custom "quoted, comma" memory leak in VM JIT stub',
            component   => 'VM',
            priority    => 'P1',
            severity    => 'blocker',
            assignee    => 'sarah',
            reporter    => 'larry',
            milestone   => '2.0-rc1',
            tags        => 'memory,leak,jit',
            description => "Reproducer triggers unbounded growth.\nSecond line.",
            ts          => 962000000,
        });
        _assert(!$cerr && $created && $created->{id} == 121, "Create bug #121 failed");

        # Reject invalid state jump NEW -> CLOSED
        my ($bad_tr, $bad_err) = $db->transition_bug(121, { status => 'CLOSED', actor => 'larry' });
        _assert(!$bad_tr && defined $bad_err && $bad_err =~ /Invalid workflow transition/, "Invalid transition NEW->CLOSED must be rejected");

        # Valid transitions: NEW -> ASSIGNED -> RESOLVED
        my ($tr1, $err1) = $db->transition_bug(121, {
            status   => 'ASSIGNED',
            assignee => 'nick',
            actor    => 'sarah',
            comment  => 'Taking ownership of JIT memory leak.',
            ts       => 962000100,
        });
        _assert(!$err1 && $tr1->{status} eq 'ASSIGNED' && $tr1->{assignee} eq 'nick', "Transition NEW->ASSIGNED failed");

        my ($tr2, $err2) = $db->transition_bug(121, {
            status   => 'RESOLVED',
            priority => 'P2',
            actor    => 'nick',
            comment  => 'Fixed pad release on exit.',
            ts       => 962000200,
        });
        _assert(!$err2 && $tr2->{status} eq 'RESOLVED' && $tr2->{priority} eq 'P2', "Transition ASSIGNED->RESOLVED failed");

        $db->close();

        # Reopen fresh instance from binary files & verify full parity
        my $db2 = BugMill::DB->new(data_dir => $tmp_dir);
        _assert($db2->total_count() == 121, "Reloaded DB should have 121 bugs");
        my $reloaded = $db2->get_bug(121);
        _assert($reloaded && $reloaded->{status} eq 'RESOLVED', "Reloaded bug #121 status mismatch");
        _assert($reloaded->{priority} eq 'P2', "Reloaded bug #121 priority mismatch");
        _assert($reloaded->{assignee} eq 'nick', "Reloaded bug #121 assignee mismatch");
        _assert(scalar(@{ $reloaded->{comments} }) == 2, "Reloaded bug #121 comments count mismatch");
        my $audit121 = $db2->get_audit(121);
        _assert(scalar(@$audit121) == 5, "Reloaded bug #121 expected 5 audit WAL entries, got " . scalar(@$audit121));
        _assert(!exists $db2->{idx}{status}{NEW}{121}, "Old status NEW index entry not removed after reload");
        _assert(exists $db2->{idx}{status}{RESOLVED}{121}, "New status RESOLVED index entry missing");

        # 3. Query DSL & cost-ordered index intersection vs brute-force oracle
        my $qstr = 'status:NEW,ASSIGNED prio:P1,P2 component:VM -severity:enhancement "memory leak" sort:priority';
        my $qres = BugMill::Query::execute($db2, $qstr, {});
        _assert($qres->{total} >= 4, "Expected >= 4 VM memory leak bugs, got $qres->{total}");

        # Verify planner ordered posting sets by ascending cardinality
        my $plan = $qres->{plan};
        _assert(scalar(@$plan) >= 4, "Expected >= 4 indexed plan steps");
        for (my $pi = 1; $pi < scalar(@$plan); $pi++) {
            _assert($plan->[$pi - 1]{cardinality} <= $plan->[$pi]{cardinality},
                "Index planner did not sort posting sets ascending by cardinality");
        }

        # Brute-force oracle cross-check
        my %expected_ids;
        for my $b (values %{ $db2->all_bugs() }) {
            next unless ($b->{status} eq 'NEW' || $b->{status} eq 'ASSIGNED');
            next unless ($b->{priority} eq 'P1' || $b->{priority} eq 'P2');
            next unless $b->{component} eq 'VM';
            next if $b->{severity} eq 'enhancement';
            my $hay = lc($b->{title} . ' ' . join(' ', @{ $b->{tags} || [] }));
            next if index($hay, 'memory leak') < 0;
            $expected_ids{ $b->{id} } = 1;
        }
        my @got_ids = map { $_->{id} } @{ $qres->{bugs} };
        _assert(scalar(@got_ids) == scalar(keys %expected_ids), "Query DSL count mismatch vs brute-force oracle");
        for my $gid (@got_ids) {
            _assert(exists $expected_ids{$gid}, "Unexpected bug #$gid from Query DSL");
        }

        # 4. RFC-4180 CSV export check (verify quoted comma + doubled quotes + CRLF)
        my $csv = BugMill::Render::render_csv([ $reloaded ]);
        _assert(index($csv, "\r\n") >= 0, "CSV missing CRLF line endings");
        _assert(index($csv, '"Custom ""quoted, comma"" memory leak in VM JIT stub"') >= 0,
            "CSV RFC-4180 quote/comma escaping failed");

        # 5. Live HTTP/1.1 Keep-Alive Reactor over real TCP loopback across ALL routes
        my $app  = BugMill::App->new(db => $db2);
        my $http = BugMill::HTTP->new(
            host       => '127.0.0.1',
            port       => 0,
            lazy_query => 1,
            handler    => sub { $app->handle($_[0]) },
        );
        my $port = $http->start();
        _assert($port > 0, "Ephemeral port bind failed");

        my $cli = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $port,
            Proto    => 'tcp',
        ) or die "Connect to 127.0.0.1:$port failed: $!\n";
        $cli->blocking(0);

        # (a) GET /health
        my $r_health = _http_exchange($http, $cli, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_health->{status} == 200, "GET /health expected 200");
        _assert(lc($r_health->{headers}{connection} || '') eq 'keep-alive', "Expected keep-alive header");
        my $jh = _parse_json($r_health->{body});
        _assert($jh->{status} eq 'ok' && $jh->{app} eq 'bugmill' && $jh->{bugs} == 121, "Health JSON mismatch");

        # (b) GET /
        my $r_root = _http_exchange($http, $cli, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_root->{status} == 200 && index($r_root->{body}, 'BugMill 2.16') >= 0, "GET / SSR mismatch");

        # (c) GET /bugs?q=...
        my $r_bugs = _http_exchange($http, $cli,
            "GET /bugs?q=status:NEW,ASSIGNED+prio:P1,P2+component:VM+-severity:enhancement+%22memory+leak%22&sort=priority HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        _assert($r_bugs->{status} == 200 && index($r_bugs->{body}, 'Matched <b>' . scalar(@got_ids) . '</b>') >= 0,
            "GET /bugs query SSR count mismatch");

        # (d) GET /api/bugs?q=...
        my $r_abugs = _http_exchange($http, $cli,
            "GET /api/bugs?q=component:VM+prio:P1 HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        _assert($r_abugs->{status} == 200, "GET /api/bugs expected 200");
        my $jab = _parse_json($r_abugs->{body});
        _assert($jab->{total} > 0 && defined $jab->{elapsed_us} && ref($jab->{facets}) eq 'HASH', "GET /api/bugs JSON shape mismatch");

        # (e) GET /bug/121 & GET /api/bug/121
        my $r_b121 = _http_exchange($http, $cli, "GET /bug/121 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_b121->{status} == 200 && index($r_b121->{body}, 'Audit Trail (audit.wal)') >= 0, "GET /bug/121 SSR mismatch");

        my $r_ab121 = _http_exchange($http, $cli, "GET /api/bug/121 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_ab121->{status} == 200, "GET /api/bug/121 expected 200");
        my $jab121 = _parse_json($r_ab121->{body});
        _assert($jab121->{bug}{id} == 121 && scalar(@{ $jab121->{audit} }) == 5, "GET /api/bug/121 JSON mismatch");

        # (f) GET /reports
        my $r_rep = _http_exchange($http, $cli, "GET /reports HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_rep->{status} == 200 && index($r_rep->{body}, 'Component &times; Priority') >= 0, "GET /reports SSR mismatch");

        # (f2) GET /health with mixed-case CONTENT-LENGTH body must consume body without stream desync
        my $r_cl = _http_exchange($http, $cli, "GET /health HTTP/1.1\r\nHost: localhost\r\nCONTENT-LENGTH: 5\r\n\r\nhello");
        _assert($r_cl->{status} == 200, "GET /health with CONTENT-LENGTH expected 200");
        my $r_after_cl = _http_exchange($http, $cli, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_after_cl->{status} == 200, "Follow-up GET /health after CONTENT-LENGTH must not desync");

        # (f3) Transfer-Encoding: chunked must be rejected with 501 + Connection: close (no smuggling)
        my $cli_te = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1',
            PeerPort => $port,
            Proto    => 'tcp',
        ) or die "Connect for TE test failed: $!\n";
        $cli_te->blocking(0);
        my $r_te = _http_exchange($http, $cli_te, "GET /health HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        _assert($r_te->{status} == 501 && lc($r_te->{headers}{connection} || '') eq 'close',
            "Transfer-Encoding: chunked expected 501 + Connection: close, got $r_te->{status}");
        close($cli_te);

        # (g) GET /export.csv?q=component:VM
        my $r_csv = _http_exchange($http, $cli, "GET /export.csv?q=component:VM HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_csv->{status} == 200 && index($r_csv->{headers}{'content-type'} || '', 'text/csv') >= 0, "GET /export.csv header mismatch");
        _assert(index($r_csv->{body}, "id,status,priority,severity,component") == 0, "GET /export.csv header row mismatch");

        # Prime epoch cache on GET /bugs and GET /api/bugs before mutations
        my $ep_before_post = $db2->epoch();
        my $r_bugs_pre = _http_exchange($http, $cli, "GET /bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_bugs_pre->{status} == 200 && index($r_bugs_pre->{body}, 'Matched <b>121</b>') >= 0,
            "Pre-POST GET /bugs count mismatch");
        my $r_abugs_pre = _http_exchange($http, $cli, "GET /api/bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_abugs_pre->{status} == 200, "Pre-POST GET /api/bugs expected 200");
        my $jab_pre = _parse_json($r_abugs_pre->{body});
        _assert($jab_pre->{total} == 121, "Pre-POST GET /api/bugs expected 121, got $jab_pre->{total}");

        # (h) POST /bugs (JSON) -> 201 Created + 0ms epoch cache invalidation
        my $post_json = encode_json({
            title       => 'HTTP keep-alive write buffer coalescing check',
            component   => 'Networking',
            priority    => 'P2',
            severity    => 'major',
            assignee    => 'gisle',
            reporter    => 'sarah',
            milestone   => '2.0-rc1',
            tags        => 'http,keepalive',
            description => 'Created via JSON API over keep-alive socket.',
        });
        my $r_pjson = _http_exchange($http, $cli,
            "POST /bugs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " . length($post_json) . "\r\n\r\n" . $post_json
        );
        _assert($r_pjson->{status} == 201, "POST /bugs JSON expected 201, got $r_pjson->{status}");
        my $jpnew = _parse_json($r_pjson->{body});
        my $new_id = $jpnew->{id};
        _assert($new_id == 122, "Expected new bug id 122, got $new_id");
        _assert($db2->epoch() > $ep_before_post, "DB epoch must increment on create_bug");

        # Verify POST /bugs immediately reflects in GET /bugs and GET /api/bugs (0ms staleness)
        my $r_bugs_post = _http_exchange($http, $cli, "GET /bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_bugs_post->{status} == 200
            && index($r_bugs_post->{body}, 'Matched <b>122</b>') >= 0
            && index($r_bugs_post->{body}, 'HTTP keep-alive write buffer coalescing check') >= 0,
            "POST /bugs did not immediately invalidate GET /bugs cache");
        my $r_abugs_post = _http_exchange($http, $cli, "GET /api/bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_abugs_post->{status} == 200, "Post-POST GET /api/bugs expected 200");
        my $jab_post = _parse_json($r_abugs_post->{body});
        _assert($jab_post->{total} == 122, "POST /bugs did not immediately invalidate GET /api/bugs cache");
        my ($b122_pre) = grep { $_->{id} == 122 } @{ $jab_post->{bugs} };
        _assert($b122_pre && $b122_pre->{status} eq 'NEW', "Bug #122 in GET /api/bugs should be NEW before transition");

        # (i) POST /bug/122/transition (JSON valid NEW -> ASSIGNED) -> 200 + 0ms epoch invalidation
        my $ep_before_tr = $db2->epoch();
        my $tr_ok_body = encode_json({
            status  => 'ASSIGNED',
            actor   => 'gisle',
            comment => 'Assigned via HTTP JSON transition.',
        });
        my $r_trok = _http_exchange($http, $cli,
            "POST /bug/$new_id/transition HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " . length($tr_ok_body) . "\r\n\r\n" . $tr_ok_body
        );
        _assert($r_trok->{status} == 200, "Valid transition expected 200");
        my $jtrok = _parse_json($r_trok->{body});
        _assert($jtrok->{bug}{status} eq 'ASSIGNED', "Bug #$new_id should now be ASSIGNED");
        _assert($db2->epoch() > $ep_before_tr, "DB epoch must increment on transition_bug");

        # Verify POST /bug/122/transition immediately reflects in GET /bugs and GET /api/bugs (0ms staleness)
        my $r_bugs_tr = _http_exchange($http, $cli, "GET /bugs?q=id:122 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_bugs_tr->{status} == 200 && index($r_bugs_tr->{body}, 'st-ASSIGNED') >= 0,
            "POST /bug/122/transition did not immediately reflect in GET /bugs?q=id:122");
        my $r_bugs_all_tr = _http_exchange($http, $cli, "GET /bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_bugs_all_tr->{status} == 200 && index($r_bugs_all_tr->{body}, 'href="/bug/122"><b>#122</b></a></td><td><span class="st-badge st-ASSIGNED">ASSIGNED</span>') >= 0,
            "POST /bug/122/transition did not immediately invalidate GET /bugs cache");
        my $r_abugs_tr = _http_exchange($http, $cli, "GET /api/bugs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        _assert($r_abugs_tr->{status} == 200, "Post-transition GET /api/bugs expected 200");
        my $jab_tr = _parse_json($r_abugs_tr->{body});
        my ($b122_post) = grep { $_->{id} == 122 } @{ $jab_tr->{bugs} };
        _assert($b122_post && $b122_post->{status} eq 'ASSIGNED',
            "POST /bug/122/transition did not immediately invalidate GET /api/bugs cache");

        # Verify no_cache => 1 option works cleanly
        my $app_nc = BugMill::App->new(db => $db2, no_cache => 1);
        my $nc_resp = $app_nc->handle({ method => 'GET', target => '/health', path => '/health', query_str => '', query => {}, headers => {} });
        _assert($nc_resp->{status} == 200 && !exists $app_nc->{cache}{'/health'}, "no_cache => 1 should not populate cache");

        # (j) POST /bug/122/transition (JSON invalid ASSIGNED -> CLOSED) -> 400
        my $tr_bad_body = encode_json({ status => 'CLOSED', actor => 'gisle' });
        my $r_trbad = _http_exchange($http, $cli,
            "POST /bug/$new_id/transition HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " . length($tr_bad_body) . "\r\n\r\n" . $tr_bad_body
        );
        _assert($r_trbad->{status} == 400, "Invalid transition ASSIGNED->CLOSED expected 400");

        # (k) POST /bugs (form-urlencoded) -> 303 See Other
        my $form_body = "title=Form+filed+bug&component=Stdlib&priority=P3&severity=normal&assignee=jarkko&reporter=triager&milestone=2.0-final&tags=form,ssr&description=Filed+via+HTML+form";
        my $r_pform = _http_exchange($http, $cli,
            "POST /bugs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " . length($form_body) . "\r\n\r\n" . $form_body
        );
        _assert($r_pform->{status} == 303 && ($r_pform->{headers}{location} || '') eq '/bug/123',
            "POST /bugs form expected 303 -> /bug/123");

        # (l) Final GET /health with Connection: close
        my $r_h2 = _http_exchange($http, $cli, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        _assert($r_h2->{status} == 200 && lc($r_h2->{headers}{connection} || '') eq 'close', "Final Connection: close mismatch");
        my $jh2 = _parse_json($r_h2->{body});
        _assert($jh2->{bugs} == 123, "Final bug count should be 123, got $jh2->{bugs}");

        close($cli);
        $http->close_all();
        $db2->close();
        1;
    };
    my $err = $@;
    _cleanup_dir($tmp_dir);
    die $err unless $ok;

    print "SELF_TEST_OK\n";
}
