package C2Wiki::App;

use strict;
use warnings;
use Time::HiRes qw(time);
use C2Wiki::HTTP;
use C2Wiki::Diff;
use C2Wiki::Render;

my $CACHE_MAX_ENTRIES = 256;

sub new {
    my ($class, %opts) = @_;
    my $db = $opts{db} or die "C2Wiki::App requires db\n";
    C2Wiki::Render::clear_markup_cache();
    return bless {
        db          => $db,
        no_cache    => $opts{no_cache} ? 1 : 0,
        cache       => {},
        cache_epoch => $db->epoch(),
        cache_count => 0,
        cache_max   => $CACHE_MAX_ENTRIES,
    }, $class;
}

sub _valid_title {
    my ($title) = @_;
    return (defined $title && $title =~ /^[A-Za-z][A-Za-z0-9_]{0,79}$/) ? 1 : 0;
}

sub handle {
    my ($self, $req) = @_;
    my $method = $req->{method};
    my $db     = $self->{db};

    if ($method eq 'GET') {
        if (!$self->{no_cache}) {
            my $epoch = $db->epoch();
            if ($epoch != $self->{cache_epoch}) {
                $self->{cache}       = {};
                $self->{cache_count} = 0;
                $self->{cache_epoch} = $epoch;
            }
            my $key    = $req->{target};
            my $cached = $self->{cache}{$key};
            return $cached if defined $cached;

            my $res = $self->_handle_get($req, $db);
            if (defined $res && ref($res) eq 'HASH' && ($res->{status} || 0) == 200) {
                $res->{_cacheable} = 1;
                if ($self->{cache_count} >= $self->{cache_max}) {
                    $self->{cache}       = {};
                    $self->{cache_count} = 0;
                }
                $self->{cache}{$key} = $res;
                $self->{cache_count}++;
            }
            return $res;
        }
        return $self->_handle_get($req, $db);
    }

    my $path = $req->{path};

    # POST /wiki/:title
    if ($method eq 'POST' && substr($path, 0, 6) eq '/wiki/') {
        my $title = substr($path, 6);
        if (length($title) > 0 && index($title, '/') < 0) {
            my $res = $self->_save_wiki_page($title, $req);
            my $epoch = $db->epoch();
            if ($epoch != $self->{cache_epoch}) {
                $self->{cache}       = {};
                $self->{cache_count} = 0;
                $self->{cache_epoch} = $epoch;
            }
            return $res;
        }
    }

    my $html = C2Wiki::Render::render_not_found($path, $db->stats());
    return C2Wiki::HTTP::response(404, 'text/html; charset=utf-8', $html);
}

sub _handle_get {
    my ($self, $req, $db) = @_;
    my $path  = $req->{path};
    my $stats = $db->stats();

    # GET /health
    if ($path eq '/health') {
        return C2Wiki::HTTP::json_response(200, {
            status    => 'ok',
            app       => 'c2wiki',
            pages     => $stats->{pages},
            revisions => $stats->{revisions},
            terms     => $stats->{terms},
        });
    }

    # GET / -> FrontPage
    if ($path eq '/' || $path eq '') {
        return $self->_serve_wiki_page('FrontPage');
    }

    # GET /recent
    if ($path eq '/recent') {
        my $changes = $db->recent_changes(60);
        my $html = C2Wiki::Render::render_recent($changes, $stats);
        return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
    }

    # GET /search
    if ($path eq '/search') {
        my $query = defined $req->{query} ? $req->{query}
                  : ($req->{query} = length($req->{raw_query} || '') ? C2Wiki::HTTP::parse_query($req->{raw_query}) : {});
        my $q = defined $query->{q} ? $query->{q} : '';
        my $t0 = time();
        my $hits = length($q) ? $db->index()->search($q, 30) : [];
        my $elapsed_ms = (time() - $t0) * 1000.0;
        my $html = C2Wiki::Render::render_search($q, $hits, $elapsed_ms, $stats);
        return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
    }

    # GET /api/search?q=...
    if ($path eq '/api/search') {
        my $query = defined $req->{query} ? $req->{query}
                  : ($req->{query} = length($req->{raw_query} || '') ? C2Wiki::HTTP::parse_query($req->{raw_query}) : {});
        my $q = defined $query->{q} ? $query->{q} : '';
        my $t0 = time();
        my $hits = length($q) ? $db->index()->search($q, 30) : [];
        my $elapsed_ms = sprintf('%.3f', (time() - $t0) * 1000.0) + 0.0;
        for my $hit (@$hits) {
            my $p = $db->get_page($hit->{title});
            $hit->{version} = $p ? $p->{version} : 0;
        }
        return C2Wiki::HTTP::json_response(200, {
            query      => $q,
            total      => scalar(@$hits),
            elapsed_ms => $elapsed_ms,
            hits       => $hits,
        });
    }

    # GET /wiki/:title
    if (substr($path, 0, 6) eq '/wiki/') {
        my $title = substr($path, 6);
        if (length($title) > 0 && index($title, '/') < 0) {
            return $self->_serve_wiki_page($title);
        }
    }

    # GET /api/page/:title
    if (substr($path, 0, 10) eq '/api/page/') {
        my $title = substr($path, 10);
        if (length($title) > 0 && index($title, '/') < 0) {
            my $page = $db->get_page($title);
            if (!$page) {
                return C2Wiki::HTTP::json_response(404, {
                    error => 'Page not found',
                    title => $title,
                });
            }
            my $exists_cb = sub { $db->page_exists($_[0]) };
            my $html = $self->{no_cache}
                ? C2Wiki::Render::render_markup($page->{body}, $exists_cb)
                : C2Wiki::Render::render_markup_cached(
                    $title, $page->{rev_id}, $db->epoch(), $page->{body}, $exists_cb
                );
            return C2Wiki::HTTP::json_response(200, {
                title          => $page->{title},
                version        => $page->{version},
                rev_id         => $page->{rev_id},
                updated_at     => $page->{ts},
                updated_utc    => $page->{updated_utc},
                author         => $page->{author},
                summary        => $page->{summary},
                revision_count => $page->{revision_count},
                body           => $page->{body},
                html           => $html,
                backlinks      => $db->index()->backlinks($title),
                outlinks       => $db->index()->outlinks($title),
            });
        }
    }

    # GET /api/diff/:title?from=1&to=2
    if (substr($path, 0, 10) eq '/api/diff/') {
        my $title = substr($path, 10);
        if (length($title) > 0 && index($title, '/') < 0) {
            my $query = defined $req->{query} ? $req->{query}
                      : ($req->{query} = length($req->{raw_query} || '') ? C2Wiki::HTTP::parse_query($req->{raw_query}) : {});
            my ($err, $from_rev, $to_rev) = $self->_resolve_diff_revisions($title, $query);
            if ($err) {
                return C2Wiki::HTTP::json_response($err->{status}, { error => $err->{msg}, title => $title });
            }
            my $ops    = C2Wiki::Diff::diff_ops($from_rev->{body}, $to_rev->{body});
            my $hunks  = C2Wiki::Diff::unified_hunks($ops, undef, 3);
            my $rows   = C2Wiki::Diff::side_by_side($from_rev->{body}, $to_rev->{body}, 3);
            my $dstats = C2Wiki::Diff::diff_stats($ops);
            return C2Wiki::HTTP::json_response(200, {
                title        => $title,
                from         => $from_rev->{version},
                to           => $to_rev->{version},
                stats        => $dstats,
                hunks        => $hunks,
                side_by_side => $rows,
            });
        }
    }

    # GET /edit/:title
    if (substr($path, 0, 6) eq '/edit/') {
        my $title = substr($path, 6);
        if (length($title) > 0 && index($title, '/') < 0) {
            if (!_valid_title($title)) {
                return C2Wiki::HTTP::response(400, 'text/plain; charset=utf-8', "Invalid page title\n");
            }
            my $page = $db->get_page($title);
            my $body = $page ? $page->{body} : "Describe '''$title''' here.\n";
            my $html = C2Wiki::Render::render_edit($title, $body, $page ? 1 : 0, undef, $stats);
            return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
        }
    }

    # GET /history/:title
    if (substr($path, 0, 9) eq '/history/') {
        my $title = substr($path, 9);
        if (length($title) > 0 && index($title, '/') < 0) {
            my $page = $db->get_page($title);
            if (!$page) {
                my $html = C2Wiki::Render::render_missing_page($title, $db->index()->backlinks($title), $stats);
                return C2Wiki::HTTP::response(404, 'text/html; charset=utf-8', $html);
            }
            my $html = C2Wiki::Render::render_history($page, $stats);
            return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
        }
    }

    # GET /diff/:title?from=1&to=2
    if (substr($path, 0, 6) eq '/diff/') {
        my $title = substr($path, 6);
        if (length($title) > 0 && index($title, '/') < 0) {
            my $query = defined $req->{query} ? $req->{query}
                      : ($req->{query} = length($req->{raw_query} || '') ? C2Wiki::HTTP::parse_query($req->{raw_query}) : {});
            my ($err, $from_rev, $to_rev) = $self->_resolve_diff_revisions($title, $query);
            if ($err) {
                my $html = C2Wiki::Render::render_not_found($path, $stats);
                return C2Wiki::HTTP::response($err->{status}, 'text/html; charset=utf-8', $html);
            }
            my $ops    = C2Wiki::Diff::diff_ops($from_rev->{body}, $to_rev->{body});
            my $rows   = C2Wiki::Diff::side_by_side($from_rev->{body}, $to_rev->{body}, 3);
            my $dstats = C2Wiki::Diff::diff_stats($ops);
            my $html   = C2Wiki::Render::render_diff($title, $from_rev, $to_rev, $rows, $dstats, $stats);
            return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
        }
    }

    my $html = C2Wiki::Render::render_not_found($path, $stats);
    return C2Wiki::HTTP::response(404, 'text/html; charset=utf-8', $html);
}

sub _serve_wiki_page {
    my ($self, $title) = @_;
    my $db    = $self->{db};
    my $stats = $db->stats();
    my $page  = $db->get_page($title);

    if (!$page) {
        my $html = C2Wiki::Render::render_missing_page($title, $db->index()->backlinks($title), $stats);
        return C2Wiki::HTTP::response(404, 'text/html; charset=utf-8', $html);
    }

    my $exists_cb = sub { $db->page_exists($_[0]) };
    my $html_body = $self->{no_cache}
        ? C2Wiki::Render::render_markup($page->{body}, $exists_cb)
        : C2Wiki::Render::render_markup_cached(
            $title, $page->{rev_id}, $db->epoch(), $page->{body}, $exists_cb
        );
    my $backlinks = $db->index()->backlinks($title);
    my $html      = C2Wiki::Render::render_page($page, $html_body, $backlinks, $stats);
    return C2Wiki::HTTP::response(200, 'text/html; charset=utf-8', $html);
}

sub _save_wiki_page {
    my ($self, $title, $req) = @_;
    my $db = $self->{db};
    my $wants_json = (($req->{headers}{'content-type'} || '') =~ m{application/json}i
                   || ($req->{headers}{'accept'}       || '') =~ m{application/json}i) ? 1 : 0;

    if (!_valid_title($title)) {
        if ($wants_json) {
            return C2Wiki::HTTP::json_response(400, { error => 'Invalid page title', title => $title });
        }
        return C2Wiki::HTTP::response(400, 'text/plain; charset=utf-8', "Invalid page title\n");
    }

    my ($body, $author, $summary);
    if (ref($req->{json}) eq 'HASH') {
        $body    = $req->{json}{body};
        $author  = $req->{json}{author};
        $summary = $req->{json}{summary};
    } else {
        $body    = $req->{form}{body};
        $author  = $req->{form}{author};
        $summary = $req->{form}{summary};
    }

    if (!defined $body || $body !~ /\S/) {
        if ($wants_json) {
            return C2Wiki::HTTP::json_response(400, { error => 'Page body cannot be empty' });
        }
        my $html = C2Wiki::Render::render_edit($title, '', $db->page_exists($title), 'Page body cannot be empty.', $db->stats());
        return C2Wiki::HTTP::response(400, 'text/html; charset=utf-8', $html);
    }

    my $saved = $db->save_page(
        title   => $title,
        body    => $body,
        author  => $author,
        summary => $summary,
    );

    if ($wants_json) {
        return C2Wiki::HTTP::json_response(201, {
            status  => 'ok',
            title   => $saved->{title},
            version => $saved->{version},
            rev_id  => $saved->{rev_id},
            author  => $saved->{author},
            summary => $saved->{summary},
        });
    }

    my $enc = C2Wiki::HTTP::url_encode($title);
    return C2Wiki::HTTP::redirect("/wiki/$enc", 303);
}

sub _resolve_diff_revisions {
    my ($self, $title, $query) = @_;
    my $db   = $self->{db};
    my $page = $db->get_page($title);
    if (!$page) {
        return ({ status => 404, msg => 'Page not found' }, undef, undef);
    }

    my $latest = $page->{version};
    my $to_v   = defined $query->{to}   && $query->{to}   =~ /^\d+$/ ? ($query->{to} + 0)   : $latest;
    my $from_v = defined $query->{from} && $query->{from} =~ /^\d+$/ ? ($query->{from} + 0) : ($to_v > 1 ? $to_v - 1 : 1);

    my $from_rev = $db->get_revision($title, $from_v);
    my $to_rev   = $db->get_revision($title, $to_v);
    if (!$from_rev || !$to_rev) {
        return ({ status => 400, msg => 'Requested revision out of range' }, undef, undef);
    }
    return (undef, $from_rev, $to_rev);
}

1;
