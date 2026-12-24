package BugMill::App;

use strict;
use warnings;
use JSON::PP qw(encode_json);
use BugMill::HTTP;
use BugMill::DB;
use BugMill::Query;
use BugMill::Render;

sub new {
    my ($class, %args) = @_;
    my $db = $args{db} || die("BugMill::App requires db");
    return bless { db => $db }, $class;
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

sub handle {
    my ($self, $req) = @_;
    my $db     = $self->{db};
    my $method = $req->{method};
    my $path   = $req->{path};

    # Normalize trailing slash except for root
    $path =~ s{/$}{} if length($path) > 1;

    # GET /health
    if ($method eq 'GET' && $path eq '/health') {
        return _json_resp(200, {
            status => 'ok',
            app    => 'bugmill',
            bugs   => $db->total_count(),
            open   => $db->open_count(),
        });
    }

    # GET / or GET /bugs
    if ($method eq 'GET' && ($path eq '/' || $path eq '/bugs')) {
        my $q     = defined $req->{query}{q}      ? $req->{query}{q}      : '';
        my $sort  = defined $req->{query}{sort}   ? $req->{query}{sort}   : '';
        my $limit = defined $req->{query}{limit}  ? $req->{query}{limit}  : 0;
        my $off   = defined $req->{query}{offset} ? $req->{query}{offset} : 0;

        my $res = BugMill::Query::execute($db, $q, {
            sort   => $sort,
            limit  => $limit,
            offset => $off,
        });
        my $html = BugMill::Render::render_bug_list($db, $res);
        return _html_resp(200, $html);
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

        if ($wants_json) {
            return _json_resp(201, {
                id  => $bug->{id},
                bug => $db->serialize_bug($bug),
            }, { Location => "/bug/$bug->{id}" });
        }
        return _html_resp(303, "Created bug #$bug->{id}\n", { Location => "/bug/$bug->{id}" });
    }

    # GET /bug/:id
    if ($method eq 'GET' && $path =~ m{^/bug/(\d+)$}) {
        my $id  = int($1);
        my $bug = $db->get_bug($id);
        if (!$bug) {
            return _html_resp(404, BugMill::Render::render_error($db, 404, "Bug #$id not found"));
        }
        my $audit = $db->get_audit($id);
        return _html_resp(200, BugMill::Render::render_bug_detail($db, $bug, $audit));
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

        if ($wants_json) {
            return _json_resp(200, {
                bug                 => $db->serialize_bug($bug),
                allowed_transitions => BugMill::DB::allowed_transitions($bug->{status}),
                audit               => $db->get_audit($id),
            });
        }
        return _html_resp(303, "Updated bug #$id\n", { Location => "/bug/$id" });
    }

    # GET /reports
    if ($method eq 'GET' && $path eq '/reports') {
        my $mat = $db->report_matrix();
        return _html_resp(200, BugMill::Render::render_reports($db, $mat));
    }

    # GET /export.csv
    if ($method eq 'GET' && $path eq '/export.csv') {
        my $q    = defined $req->{query}{q}    ? $req->{query}{q}    : '';
        my $sort = defined $req->{query}{sort} ? $req->{query}{sort} : 'id';
        my $res  = BugMill::Query::execute($db, $q, { sort => $sort });
        my $csv  = BugMill::Render::render_csv($res->{bugs});
        return BugMill::HTTP::http_response(
            200,
            'text/csv; charset=utf-8',
            $csv,
            { 'Content-Disposition' => 'attachment; filename="bugmill-export.csv"' },
        );
    }

    # GET /api/bugs
    if ($method eq 'GET' && $path eq '/api/bugs') {
        my $q     = defined $req->{query}{q}      ? $req->{query}{q}      : '';
        my $sort  = defined $req->{query}{sort}   ? $req->{query}{sort}   : '';
        my $limit = defined $req->{query}{limit}  ? $req->{query}{limit}  : 0;
        my $off   = defined $req->{query}{offset} ? $req->{query}{offset} : 0;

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

    # GET /api/bug/:id
    if ($method eq 'GET' && $path =~ m{^/api/bug/(\d+)$}) {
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
    if ($path =~ m{^/api/}) {
        return _json_resp(404, { error => "Route not found: $method $path" });
    }
    return _html_resp(404, BugMill::Render::render_error($db, 404, "Route not found: $method $path"));
}

1;
