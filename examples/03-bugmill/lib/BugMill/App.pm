package BugMill::App;

use strict;
use warnings;
use JSON::PP qw(encode_json);
use BugMill::HTTP;
use BugMill::DB;
use BugMill::Query;
use BugMill::Render;

my $CACHE_MAX_ENTRIES = 256;

sub new {
    my ($class, %args) = @_;
    my $db = $args{db} || die("BugMill::App requires db");
    return bless {
        db          => $db,
        no_cache    => $args{no_cache} ? 1 : 0,
        cache_epoch => $db->epoch(),
        cache       => {},
        cache_size  => 0,
    }, $class;
}

sub _flush_cache {
    my ($self) = @_;
    $self->{cache}       = {};
    $self->{cache_size}  = 0;
    $self->{cache_epoch} = $self->{db}->epoch();
}

sub _get_query {
    my ($req) = @_;
    return $req->{query} if defined $req->{query};
    my $qs = defined $req->{query_str} ? $req->{query_str} : '';
    my $q  = ($qs eq '') ? {} : BugMill::HTTP::parse_query($qs);
    $req->{query} = $q;
    return $q;
}

sub _json_resp {
    my ($status, $data, $extra_headers) = @_;
    return BugMill::HTTP::http_response(
        $status,
        'application/json; charset=utf-8',
        encode_json($data),
        $extra_headers,
    );
}

sub _html_resp {
    my ($status, $html, $extra_headers) = @_;
    return BugMill::HTTP::http_response(
        $status,
        'text/html; charset=utf-8',
        $html,
        $extra_headers,
    );
}

sub _wants_json {
    my ($req) = @_;
    my $ct  = lc($req->{headers}{'content-type'} || '');
    my $acc = lc($req->{headers}{'accept'}       || '');
    return 1 if index($ct, 'application/json') >= 0;
    return 1 if index($acc, 'application/json') >= 0 && index($acc, 'text/html') < 0;
    return 0;
}

sub _dispatch_get {
    my ($self, $req, $db) = @_;
    my $path = $req->{path};

    # Normalize trailing slash except for root (zero-regex)
    if (length($path) > 1 && substr($path, -1) eq '/') {
        $path = substr($path, 0, length($path) - 1);
    }

    # GET /health
    if ($path eq '/health') {
        return _json_resp(200, {
            status => 'ok',
            app    => 'bugmill',
            bugs   => $db->total_count(),
            open   => $db->open_count(),
        });
    }

    # GET / or GET /bugs
    if ($path eq '/' || $path eq '/bugs') {
        my $qp    = _get_query($req);
        my $q     = defined $qp->{q}      ? $qp->{q}      : '';
        my $sort  = defined $qp->{sort}   ? $qp->{sort}   : '';
        my $limit = defined $qp->{limit}  ? $qp->{limit}  : 0;
        my $off   = defined $qp->{offset} ? $qp->{offset} : 0;

        my $res = BugMill::Query::execute($db, $q, {
            sort   => $sort,
            limit  => $limit,
            offset => $off,
        });
        my $html = BugMill::Render::render_bug_list($db, $res);
        return _html_resp(200, $html);
    }

    # GET /reports
    if ($path eq '/reports') {
        my $mat = $db->report_matrix();
        return _html_resp(200, BugMill::Render::render_reports($db, $mat));
    }

    # GET /api/bugs
    if ($path eq '/api/bugs') {
        my $qp    = _get_query($req);
        my $q     = defined $qp->{q}      ? $qp->{q}      : '';
        my $sort  = defined $qp->{sort}   ? $qp->{sort}   : '';
        my $limit = defined $qp->{limit}  ? $qp->{limit}  : 0;
        my $off   = defined $qp->{offset} ? $qp->{offset} : 0;

        my $res = BugMill::Query::execute($db, $q, {
            sort   => $sort,
            limit  => $limit,
            offset => $off,
        });

        my @ser = map { $db->serialize_bug($_) } @{ $res->{bugs} };
        return _json_resp(200, {
            query              => $res->{query},
            sort               => $res->{sort},
            sort_dir           => $res->{sort_dir},
            total              => $res->{total},
            returned           => $res->{returned},
            elapsed_us         => $res->{elapsed_us},
            candidates_scanned => $res->{candidates_scanned},
            plan               => $res->{plan},
            facets             => $res->{facets},
            bugs               => \@ser,
        });
    }

    # GET /export.csv
    if ($path eq '/export.csv') {
        my $qp   = _get_query($req);
        my $q    = defined $qp->{q}    ? $qp->{q}    : '';
        my $sort = defined $qp->{sort} ? $qp->{sort} : 'id';
        my $res  = BugMill::Query::execute($db, $q, { sort => $sort });
        my $csv  = BugMill::Render::render_csv($res->{bugs});
        return BugMill::HTTP::http_response(
            200,
            'text/csv; charset=utf-8',
            $csv,
            { 'Content-Disposition' => 'attachment; filename="bugmill-export.csv"' },
        );
    }

    # GET /bug/:id
    if (index($path, '/bug/') == 0 && $path =~ m{^/bug/(\d+)$}) {
        my $id  = int($1);
        my $bug = $db->get_bug($id);
        if (!$bug) {
            return _html_resp(404, BugMill::Render::render_error($db, 404, "Bug #$id not found"));
        }
        my $audit = $db->get_audit($id);
        return _html_resp(200, BugMill::Render::render_bug_detail($db, $bug, $audit));
    }

    # GET /api/bug/:id
    if (index($path, '/api/bug/') == 0 && $path =~ m{^/api/bug/(\d+)$}) {
        my $id  = int($1);
        my $bug = $db->get_bug($id);
        if (!$bug) {
            return _json_resp(404, { error => "Bug #$id not found" });
        }
        my @audit = map {
            {
                bug_id  => $_->{bug_id},
                ts      => $_->{ts},
                utc     => BugMill::DB::format_utc($_->{ts}),
                actor   => $_->{actor},
                field   => $_->{field},
                old_val => $_->{old_val},
                new_val => $_->{new_val},
                note    => $_->{note},
            }
        } @{ $db->get_audit($id) };

        return _json_resp(200, {
            bug                 => $db->serialize_bug($bug),
            allowed_transitions => BugMill::DB::allowed_transitions($bug->{status}),
            audit               => \@audit,
        });
    }

    # 404 fallback
    if (index($path, '/api/') == 0) {
        return _json_resp(404, { error => "Route not found: GET $path" });
    }
    return _html_resp(404, BugMill::Render::render_error($db, 404, "Route not found: GET $path"));
}

sub handle {
    my ($self, $req) = @_;
    my $db     = $self->{db};
    my $method = $req->{method};

    # Fast-path GET with write-invalidated bounded epoch cache (0ms staleness)
    if ($method eq 'GET') {
        if (!$self->{no_cache}) {
            my $cur_epoch = $db->epoch();
            if ($self->{cache_epoch} != $cur_epoch) {
                $self->{cache}       = {};
                $self->{cache_size}  = 0;
                $self->{cache_epoch} = $cur_epoch;
            }
            my $key = defined $req->{target}
                ? $req->{target}
                : ($req->{path} . (defined $req->{query_str} && length($req->{query_str}) ? '?' . $req->{query_str} : ''));
            my $hit = $self->{cache}{$key};
            return $hit if defined $hit;

            my $resp = $self->_dispatch_get($req, $db);
            if ($resp && $resp->{status} == 200) {
                if ($self->{cache_size} >= $CACHE_MAX_ENTRIES) {
                    $self->{cache}      = {};
                    $self->{cache_size} = 0;
                }
                $resp->{_cacheable}  = 1;
                $self->{cache}{$key} = $resp;
                $self->{cache_size}++;
            }
            return $resp;
        }
        return $self->_dispatch_get($req, $db);
    }

    my $path = $req->{path};
    if (length($path) > 1 && substr($path, -1) eq '/') {
        $path = substr($path, 0, length($path) - 1);
    }

    # POST /bugs
    if ($method eq 'POST' && $path eq '/bugs') {
        my $wants_json = _wants_json($req);
        if (defined $req->{json_error}) {
            return _json_resp(400, { error => "Malformed JSON: $req->{json_error}" });
        }
        my $payload = (defined $req->{json} && ref($req->{json}) eq 'HASH')
            ? $req->{json}
            : ($req->{form} || {});

        my ($bug, $err) = $db->create_bug($payload);
        if ($err) {
            if ($wants_json) {
                return _json_resp(400, { error => $err });
            }
            my $res = BugMill::Query::execute($db, '', {});
            return _html_resp(400, BugMill::Render::render_bug_list($db, $res, $err));
        }

        $self->_flush_cache() unless $self->{no_cache};

        if ($wants_json) {
            return _json_resp(201, {
                id  => $bug->{id},
                bug => $db->serialize_bug($bug),
            }, { Location => "/bug/$bug->{id}" });
        }
        return _html_resp(303, "Created bug #$bug->{id}\n", { Location => "/bug/$bug->{id}" });
    }

    # POST /bug/:id/transition
    if ($method eq 'POST' && $path =~ m{^/bug/(\d+)/transition$}) {
        my $id         = int($1);
        my $wants_json = _wants_json($req);
        if (defined $req->{json_error}) {
            return _json_resp(400, { error => "Malformed JSON: $req->{json_error}" });
        }
        my $existing = $db->get_bug($id);
        if (!$existing) {
            if ($wants_json) {
                return _json_resp(404, { error => "Bug #$id not found" });
            }
            return _html_resp(404, BugMill::Render::render_error($db, 404, "Bug #$id not found"));
        }

        my $payload = (defined $req->{json} && ref($req->{json}) eq 'HASH')
            ? $req->{json}
            : ($req->{form} || {});

        my ($bug, $err) = $db->transition_bug($id, $payload);
        if ($err) {
            if ($wants_json) {
                return _json_resp(400, { error => $err });
            }
            my $audit = $db->get_audit($id);
            return _html_resp(400, BugMill::Render::render_bug_detail($db, $existing, $audit, $err));
        }

        $self->_flush_cache() unless $self->{no_cache};

        if ($wants_json) {
            return _json_resp(200, {
                bug                 => $db->serialize_bug($bug),
                allowed_transitions => BugMill::DB::allowed_transitions($bug->{status}),
                audit               => $db->get_audit($id),
            });
        }
        return _html_resp(303, "Updated bug #$id\n", { Location => "/bug/$id" });
    }

    # 404 fallback
    if (index($path, '/api/') == 0) {
        return _json_resp(404, { error => "Route not found: $method $path" });
    }
    return _html_resp(404, BugMill::Render::render_error($db, 404, "Route not found: $method $path"));
}

1;
