package PasteGrid::App;

use strict;
use warnings;

use JSON::PP qw(encode_json);

use PasteGrid::HTTP;
use PasteGrid::Highlight;
use PasteGrid::Render;

use constant RESP_CACHE_MAX => 256;

my %GET_STATIC_ROUTES = (
    '/'           => 'GET /',
    '/stats'      => 'GET /stats',
    '/api/pastes' => 'GET /api/pastes',
    '/api/stats'  => 'GET /api/stats',
    '/health'     => 'GET /health',
);

my %ALL_STATIC_ROUTES = (
    '/'              => 1,
    '/paste'         => 1,
    '/stats'         => 1,
    '/admin/compact' => 1,
    '/api/pastes'    => 1,
    '/api/stats'     => 1,
    '/health'        => 1,
);

sub new {
    my ($class, %args) = @_;
    my $self = bless {
        db            => $args{db} || die("PasteGrid::App requires db\n"),
        hl            => $args{hl} || PasteGrid::Highlight->new(),
        no_cache      => $args{no_cache} ? 1 : 0,
        resp_cache    => {},
        resp_cache_n  => 0,
        resp_cache_ep => 0,
    }, $class;

    # Pre-warm highlight cache for initial active pastes (skipped under --no-cache)
    if (!$self->{no_cache}) {
        my $initial = $self->{db}->list_pastes(limit => 64);
        for my $p (@$initial) {
            $self->{hl}->highlight_cached($p->{id}, $p->{lang}, $p->{code}, $p->{crc32});
        }
    }

    return $self;
}

# Normalize dynamic paths so ring-buffer route telemetry never grows unbounded
sub normalize_route {
    my ($method, $path) = @_;
    if ($method eq 'GET') {
        my $rk = $GET_STATIC_ROUTES{$path};
        return $rk if defined $rk;
        if (index($path, '/p/') == 0 && length($path) > 3) {
            my $s = substr($path, 3);
            return 'GET /p/:slug' unless ($s =~ tr/0-9a-zA-Z//c);
        } elsif (index($path, '/raw/') == 0 && length($path) > 5) {
            my $s = substr($path, 5);
            return 'GET /raw/:slug' unless ($s =~ tr/0-9a-zA-Z//c);
        } elsif (index($path, '/api/p/') == 0 && length($path) > 7) {
            my $s = substr($path, 7);
            return 'GET /api/p/:slug' unless ($s =~ tr/0-9a-zA-Z//c);
        }
        return 'GET /other';
    }
    return "$method $path" if $ALL_STATIC_ROUTES{$path};
    if (index($path, '/p/') == 0 && length($path) > 3) {
        my $s = substr($path, 3);
        return "$method /p/:slug" unless ($s =~ tr/0-9a-zA-Z//c);
    } elsif (index($path, '/raw/') == 0 && length($path) > 5) {
        my $s = substr($path, 5);
        return "$method /raw/:slug" unless ($s =~ tr/0-9a-zA-Z//c);
    } elsif (index($path, '/api/p/') == 0 && length($path) > 7) {
        my $s = substr($path, 7);
        return "$method /api/p/:slug" unless ($s =~ tr/0-9a-zA-Z//c);
    }
    return "$method /other";
}

sub _cache_put {
    my ($self, $target, $res, $route_key) = @_;
    return $res if $self->{no_cache};
    my $ep = $self->{db}->epoch();
    if ($ep != $self->{resp_cache_ep}) {
        $self->{resp_cache}    = {};
        $self->{resp_cache_n}  = 0;
        $self->{resp_cache_ep} = $ep;
    }
    if (!exists $self->{resp_cache}{$target}) {
        if ($self->{resp_cache_n} >= RESP_CACHE_MAX) {
            $self->{resp_cache}   = {};
            $self->{resp_cache_n} = 0;
        }
        $self->{resp_cache_n}++;
    }
    $res->[4] = PasteGrid::HTTP::build_keepalive_wire($res->[0], $res->[1], $res->[2], $res->[3]);
    $res->[5] = $route_key if defined $route_key;
    $self->{resp_cache}{$target} = $res;
    return $res;
}

sub handle {
    my ($self, $req, $http) = @_;
    my $m = $req->{method};
    my $p = $req->{path};

    # Write-invalidated bounded epoch cache for non-burn GET responses (NEVER /stats or /api/stats)
    if ($m eq 'GET' && !$self->{no_cache} && $p ne '/stats' && $p ne '/api/stats') {
        my $ep = $self->{db}->epoch();
        if ($ep != $self->{resp_cache_ep}) {
            $self->{resp_cache}    = {};
            $self->{resp_cache_n}  = 0;
            $self->{resp_cache_ep} = $ep;
        } elsif (defined(my $cached = $self->{resp_cache}{$req->{target}})) {
            return $cached;
        }
    }

    if ($m eq 'GET' || $m eq 'HEAD') {
        my $can_cache = ($m eq 'GET' && !$self->{no_cache});

        if ($p eq '/health') {
            my $res = $self->_handle_health();
            return $can_cache ? $self->_cache_put($req->{target}, $res, 'GET /health') : $res;
        }
        if ($p eq '/') {
            my ($res, $cacheable) = $self->_handle_index($req);
            return ($can_cache && $cacheable) ? $self->_cache_put($req->{target}, $res, 'GET /') : $res;
        }
        if ($p eq '/api/pastes') {
            my $res = $self->_handle_api_pastes($req);
            return $can_cache ? $self->_cache_put($req->{target}, $res, 'GET /api/pastes') : $res;
        }
        if ($p eq '/api/stats') {
            return $self->_handle_api_stats($http);
        }
        if ($p eq '/stats') {
            return $self->_handle_stats_html($http);
        }
        if (index($p, '/p/') == 0 && length($p) > 3) {
            my $slug = substr($p, 3);
            if (!($slug =~ tr/0-9a-zA-Z//c)) {
                my ($res, $cacheable) = $self->_handle_view_paste($slug);
                return ($can_cache && $cacheable) ? $self->_cache_put($req->{target}, $res, 'GET /p/:slug') : $res;
            }
        }
        if (index($p, '/raw/') == 0 && length($p) > 5) {
            my $slug = substr($p, 5);
            if (!($slug =~ tr/0-9a-zA-Z//c)) {
                my ($res, $cacheable) = $self->_handle_raw_paste($slug);
                return ($can_cache && $cacheable) ? $self->_cache_put($req->{target}, $res, 'GET /raw/:slug') : $res;
            }
        }
        if (index($p, '/api/p/') == 0 && length($p) > 7) {
            my $slug = substr($p, 7);
            if (!($slug =~ tr/0-9a-zA-Z//c)) {
                my ($res, $cacheable) = $self->_handle_api_paste($slug);
                return ($can_cache && $cacheable) ? $self->_cache_put($req->{target}, $res, 'GET /api/p/:slug') : $res;
            }
        }
    } elsif ($m eq 'POST') {
        if ($p eq '/paste') {
            return $self->_handle_create_paste($req);
        }
        if ($p eq '/admin/compact') {
            return $self->_handle_compact();
        }
    }

    if (index($p, '/api/') == 0) {
        return [404, 'application/json; charset=utf-8', encode_json({
            error => 'not_found',
            path  => $p,
        })];
    }

    return [404, 'text/html; charset=utf-8',
        PasteGrid::Render::render_error(404, 'Not Found', "No route matches $m $p")];
}

sub _handle_health {
    my ($self) = @_;
    my $slab = $self->{db}->slab_stats();
    my $json = encode_json({
        status     => 'ok',
        app        => 'pastegrid',
        pastes     => $slab->{live_pastes},
        slab_bytes => $slab->{slab_bytes},
    });
    return [200, 'application/json; charset=utf-8', $json];
}

sub _handle_index {
    my ($self, $req) = @_;
    my $q = $req->{query} || {};
    my $lang = defined $q->{lang} && $q->{lang} ne ''
        ? PasteGrid::Highlight::normalize_lang($q->{lang})
        : '';
    my $limit = (defined $q->{limit} && $q->{limit} =~ /^\d+$/ && $q->{limit} > 0)
        ? int($q->{limit})
        : 50;
    $limit = 200 if $limit > 200;

    my $fork_paste;
    if (defined $q->{fork} && $q->{fork} =~ /^[0-9a-zA-Z]+$/) {
        my ($fp, $st) = $self->{db}->get_by_slug($q->{fork}, consume => 0);
        $fork_paste = $fp if $st eq 'ok';
    }

    my $pastes = $self->{db}->list_pastes(lang => $lang, limit => $limit);
    my $counts = $self->{db}->lang_counts();
    my $slab   = $self->{db}->slab_stats();

    my $html = PasteGrid::Render::render_index(
        pastes      => $pastes,
        lang_filter => $lang,
        lang_counts => $counts,
        slab        => $slab,
        fork_paste  => $fork_paste,
    );
    my $cacheable = !($fork_paste && $fork_paste->{burn});
    return ([200, 'text/html; charset=utf-8', $html], $cacheable);
}

sub _handle_create_paste {
    my ($self, $req) = @_;
    my $ctype  = lc($req->{headers}{'content-type'} || '');
    my $accept = lc($req->{headers}{'accept'} || '');
    my $wants_json = (index($ctype, 'application/json') >= 0)
                  || (index($accept, 'application/json') >= 0);

    my $in = $req->{json} || $req->{form};
    if (!defined $in) {
        # Fallback: attempt query-style decode of raw body if non-empty
        $in = PasteGrid::HTTP::parse_query($req->{body} || '');
    }

    my $code = defined $in->{code} ? $in->{code} : '';
    if ($code eq '' || $code !~ /\S/) {
        if ($wants_json) {
            return [400, 'application/json; charset=utf-8', encode_json({
                error => 'code_required',
                message => 'Paste code must be non-empty',
            })];
        }
        my $html = PasteGrid::Render::render_index(
            pastes      => $self->{db}->list_pastes(limit => 50),
            lang_counts => $self->{db}->lang_counts(),
            slab        => $self->{db}->slab_stats(),
            error_msg   => 'Cannot create an empty paste. Please provide source code.',
        );
        return [400, 'text/html; charset=utf-8', $html];
    }

    my $ttl = defined $in->{ttl} && $in->{ttl} =~ /^\d+$/ ? int($in->{ttl}) : 0;
    my $exp = defined $in->{expires_at} && $in->{expires_at} =~ /^\d+$/ ? int($in->{expires_at}) : 0;
    my $burn = ($in->{burn} && $in->{burn} ne '0' && lc($in->{burn}) ne 'false') ? 1 : 0;

    my $rec = $self->{db}->create_paste(
        title       => $in->{title},
        lang        => $in->{lang},
        author      => $in->{author},
        ttl         => $ttl,
        expires_at  => $exp,
        burn        => $burn,
        parent_slug => $in->{parent_slug},
        code        => $code,
    );

    # Pre-warm highlight cache immediately
    $self->{hl}->highlight_cached($rec->{id}, $rec->{lang}, $rec->{code}, $rec->{crc32});

    if ($wants_json) {
        my $payload = encode_json({
            ok         => 1,
            id         => $rec->{id},
            slug       => $rec->{slug},
            title      => $rec->{title},
            lang       => $rec->{lang},
            author     => $rec->{author},
            burn       => $rec->{burn},
            created_at => $rec->{created_at},
            expires_at => $rec->{expires_at},
            lines      => $rec->{lines},
            bytes      => $rec->{bytes},
            crc32      => sprintf('%08x', $rec->{crc32}),
            url        => '/p/' . $rec->{slug},
            raw_url    => '/raw/' . $rec->{slug},
        });
        return [201, 'application/json; charset=utf-8', $payload, {
            Location => '/p/' . $rec->{slug},
        }];
    }

    return [303, 'text/plain; charset=utf-8', "Redirecting to /p/$rec->{slug}\n", {
        Location => '/p/' . $rec->{slug},
    }];
}

sub _handle_view_paste {
    my ($self, $slug) = @_;
    my ($rec, $state) = $self->{db}->get_by_slug($slug, consume => 1);

    if ($state eq 'gone') {
        return ([410, 'text/html; charset=utf-8',
            PasteGrid::Render::render_error(410, 'Paste Expired or Burned',
                "Paste #$slug has expired or was consumed by burn-after-read.")], 0);
    }
    if (!defined $rec) {
        return ([404, 'text/html; charset=utf-8',
            PasteGrid::Render::render_error(404, 'Paste Not Found',
                "No paste with slug #$slug exists in the slab store.")], 0);
    }

    my ($hl, $hit) = $self->{no_cache}
        ? (PasteGrid::Highlight::highlight($rec->{code}, PasteGrid::Highlight::normalize_lang($rec->{lang})), 0)
        : $self->{hl}->highlight_cached($rec->{id}, $rec->{lang}, $rec->{code}, $rec->{crc32});
    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    my $html = PasteGrid::Render::render_paste(
        paste      => $rec,
        highlight  => $hl,
        cache_hit  => $hit,
        burned_now => ($state eq 'burned_now' ? 1 : 0),
    );
    my $cacheable = (!$rec->{burn} && $state eq 'ok') ? 1 : 0;
    return ([200, 'text/html; charset=utf-8', $html], $cacheable);
}

sub _handle_raw_paste {
    my ($self, $slug) = @_;
    my ($rec, $state) = $self->{db}->get_by_slug($slug, consume => 1);

    if ($state eq 'gone') {
        return ([410, 'text/plain; charset=utf-8', "410 Gone: paste #$slug expired or burned\n"], 0);
    }
    if (!defined $rec) {
        return ([404, 'text/plain; charset=utf-8', "404 Not Found: paste #$slug\n"], 0);
    }

    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    my $ext = PasteGrid::Highlight::lang_ext($rec->{lang});
    my $crc_hex = defined($rec->{crc32_hex}) ? $rec->{crc32_hex} : sprintf('%08x', $rec->{crc32});
    my $cacheable = (!$rec->{burn} && $state eq 'ok') ? 1 : 0;
    return ([200, 'text/plain; charset=utf-8', $rec->{code}, {
        'Content-Disposition' => qq{inline; filename="$rec->{slug}.$ext"},
        'X-Paste-CRC32'       => $crc_hex,
    }], $cacheable);
}

sub _handle_compact {
    my ($self) = @_;
    my $res = $self->{db}->compact(time());
    if (defined $res->{purged_ids}) {
        for my $pid (@{ $res->{purged_ids} }) {
            $self->{hl}->evict_paste($pid);
        }
    }
    return [200, 'application/json; charset=utf-8', encode_json($res)];
}

sub _handle_stats_html {
    my ($self, $http) = @_;
    my $tel  = $http->stats_snapshot(15);
    my $slab = $self->{db}->slab_stats();
    my $hlc  = $self->{hl}->cache_stats();

    my $html = PasteGrid::Render::render_stats(
        telemetry => $tel,
        slab      => $slab,
        hl_cache  => $hlc,
    );
    return [200, 'text/html; charset=utf-8', $html];
}

sub _handle_api_pastes {
    my ($self, $req) = @_;
    my $q = $req->{query} || {};
    my $lang = defined $q->{lang} && $q->{lang} ne ''
        ? PasteGrid::Highlight::normalize_lang($q->{lang})
        : '';
    my $limit = (defined $q->{limit} && $q->{limit} =~ /^\d+$/ && $q->{limit} > 0)
        ? int($q->{limit})
        : 50;
    $limit = 200 if $limit > 200;

    my $pastes = $self->{db}->list_pastes(lang => $lang, limit => $limit);
    my @out;
    for my $p (@$pastes) {
        push @out, {
            id          => $p->{id},
            slug        => $p->{slug},
            title       => $p->{title},
            lang        => $p->{lang},
            author      => $p->{author},
            burn        => $p->{burn},
            lines       => $p->{lines},
            bytes       => $p->{bytes},
            created_at  => $p->{created_at},
            created_utc => defined($p->{created_iso_str}) ? $p->{created_iso_str} : PasteGrid::HTTP::format_iso_utc($p->{created_at}),
            expires_at  => $p->{expires_at},
            crc32       => defined($p->{crc32_hex}) ? $p->{crc32_hex} : sprintf('%08x', $p->{crc32}),
            url         => '/p/' . $p->{slug},
            raw_url     => '/raw/' . $p->{slug},
        };
    }

    return [200, 'application/json; charset=utf-8', encode_json({
        count  => scalar(@out),
        lang   => ($lang eq '' ? 'all' : $lang),
        pastes => \@out,
    })];
}

sub _handle_api_paste {
    my ($self, $slug) = @_;
    my ($rec, $state) = $self->{db}->get_by_slug($slug, consume => 1);

    if ($state eq 'gone') {
        return ([410, 'application/json; charset=utf-8', encode_json({
            error => 'gone',
            slug  => $slug,
        })], 0);
    }
    if (!defined $rec) {
        return ([404, 'application/json; charset=utf-8', encode_json({
            error => 'not_found',
            slug  => $slug,
        })], 0);
    }

    my ($hl, $hit) = $self->{no_cache}
        ? (PasteGrid::Highlight::highlight($rec->{code}, PasteGrid::Highlight::normalize_lang($rec->{lang})), 0)
        : $self->{hl}->highlight_cached($rec->{id}, $rec->{lang}, $rec->{code}, $rec->{crc32});
    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    my $cacheable = (!$rec->{burn} && $state eq 'ok') ? 1 : 0;
    return ([200, 'application/json; charset=utf-8', encode_json({
        id               => $rec->{id},
        slug             => $rec->{slug},
        title            => $rec->{title},
        lang             => $rec->{lang},
        author           => $rec->{author},
        burn             => $rec->{burn},
        burned_now       => ($state eq 'burned_now' ? 1 : 0),
        parent_slug      => $rec->{parent_slug},
        created_at       => $rec->{created_at},
        created_utc      => defined($rec->{created_iso_str}) ? $rec->{created_iso_str} : PasteGrid::HTTP::format_iso_utc($rec->{created_at}),
        expires_at       => $rec->{expires_at},
        lines            => $hl->{lines},
        tokens           => $hl->{tokens},
        bytes            => $rec->{bytes},
        crc32            => defined($rec->{crc32_hex}) ? $rec->{crc32_hex} : sprintf('%08x', $rec->{crc32}),
        cache_hit        => $hit,
        code             => $rec->{code},
        highlighted_html => $hl->{html},
    })], $cacheable);
}

sub _handle_api_stats {
    my ($self, $http) = @_;
    my ($total_req, $total_bytes, $rc_json, $lat_json, $tel_json) = $http->stats_json_parts(20);
    my $slab = $self->{db}->slab_stats();
    my $hlc  = $self->{hl}->cache_stats();

    my $json = '{"total_requests":' . $total_req
             . ',"bytes_served":' . $total_bytes
             . ',"route_counts":' . $rc_json
             . ',"latency_ms":' . $lat_json
             . ',"telemetry":' . $tel_json
             . ',"slab":{"slab_path":' . PasteGrid::HTTP::_json_str($slab->{slab_path})
             . ',"slab_bytes":' . $slab->{slab_bytes}
             . ',"total_records":' . $slab->{total_records}
             . ',"live_pastes":' . $slab->{live_pastes}
             . ',"dead_records":' . $slab->{dead_records}
             . ',"corrupt_records":' . $slab->{corrupt_records}
             . ',"compactions":' . $slab->{compactions}
             . ',"last_compacted_at":' . $slab->{last_compacted_at}
             . ',"reclaimed_bytes":' . $slab->{reclaimed_bytes}
             . ',"expired_purged":' . $slab->{expired_purged}
             . ',"next_id":' . $slab->{next_id}
             . ',"next_slug":"' . $slab->{next_slug} . '"}'
             . ',"highlight_cache":{"entries":' . $hlc->{entries}
             . ',"capacity":' . $hlc->{capacity}
             . ',"hits":' . $hlc->{hits}
             . ',"misses":' . $hlc->{misses}
             . ',"hit_pct":' . $hlc->{hit_pct} . '}}';

    return [200, 'application/json; charset=utf-8', $json];
}

1;
