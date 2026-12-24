package PasteGrid::App;

use strict;
use warnings;

use JSON::PP qw(encode_json);

use PasteGrid::HTTP;
use PasteGrid::Highlight;
use PasteGrid::Render;

sub new {
    my ($class, %args) = @_;
    my $self = bless {
        db => $args{db} || die("PasteGrid::App requires db\n"),
        hl => $args{hl} || PasteGrid::Highlight->new(),
    }, $class;

    # Pre-warm highlight cache for initial active pastes so first reads hit RAM
    my $initial = $self->{db}->list_pastes(limit => 64);
    for my $p (@$initial) {
        $self->{hl}->highlight_cached($p->{id}, $p->{lang}, $p->{code}, $p->{crc32});
    }

    return $self;
}

# Normalize dynamic paths so ring-buffer route telemetry never grows unbounded
sub normalize_route {
    my ($method, $path) = @_;
    return "$method /p/:slug"      if $path =~ m{^/p/[0-9a-zA-Z]+$};
    return "$method /raw/:slug"    if $path =~ m{^/raw/[0-9a-zA-Z]+$};
    return "$method /api/p/:slug"  if $path =~ m{^/api/p/[0-9a-zA-Z]+$};
    return "$method /"             if $path eq '/';
    return "$method /paste"        if $path eq '/paste';
    return "$method /stats"        if $path eq '/stats';
    return "$method /admin/compact" if $path eq '/admin/compact';
    return "$method /api/pastes"   if $path eq '/api/pastes';
    return "$method /api/stats"    if $path eq '/api/stats';
    return "$method /health"       if $path eq '/health';
    return "$method /other";
}

sub handle {
    my ($self, $req, $http) = @_;
    my $m = $req->{method};
    my $p = $req->{path};

    if (($m eq 'GET' || $m eq 'HEAD') && $p eq '/health') {
        return $self->_handle_health();
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p eq '/') {
        return $self->_handle_index($req);
    }
    if ($m eq 'POST' && $p eq '/paste') {
        return $self->_handle_create_paste($req);
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p =~ m{^/p/([0-9a-zA-Z]+)$}) {
        return $self->_handle_view_paste($1);
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p =~ m{^/raw/([0-9a-zA-Z]+)$}) {
        return $self->_handle_raw_paste($1);
    }
    if ($m eq 'POST' && $p eq '/admin/compact') {
        return $self->_handle_compact();
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p eq '/stats') {
        return $self->_handle_stats_html($http);
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p eq '/api/pastes') {
        return $self->_handle_api_pastes($req);
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p =~ m{^/api/p/([0-9a-zA-Z]+)$}) {
        return $self->_handle_api_paste($1);
    }
    if (($m eq 'GET' || $m eq 'HEAD') && $p eq '/api/stats') {
        return $self->_handle_api_stats($http);
    }

    if ($p =~ m{^/api/}) {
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
    return [200, 'text/html; charset=utf-8', $html];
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
        return [410, 'text/html; charset=utf-8',
            PasteGrid::Render::render_error(410, 'Paste Expired or Burned',
                "Paste #$slug has expired or was consumed by burn-after-read.")];
    }
    if (!defined $rec) {
        return [404, 'text/html; charset=utf-8',
            PasteGrid::Render::render_error(404, 'Paste Not Found',
                "No paste with slug #$slug exists in the slab store.")];
    }

    my ($hl, $hit) = $self->{hl}->highlight_cached($rec->{id}, $rec->{lang}, $rec->{code}, $rec->{crc32});
    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    my $html = PasteGrid::Render::render_paste(
        paste      => $rec,
        highlight  => $hl,
        cache_hit  => $hit,
        burned_now => ($state eq 'burned_now' ? 1 : 0),
    );
    return [200, 'text/html; charset=utf-8', $html];
}

sub _handle_raw_paste {
    my ($self, $slug) = @_;
    my ($rec, $state) = $self->{db}->get_by_slug($slug, consume => 1);

    if ($state eq 'gone') {
        return [410, 'text/plain; charset=utf-8', "410 Gone: paste #$slug expired or burned\n"];
    }
    if (!defined $rec) {
        return [404, 'text/plain; charset=utf-8', "404 Not Found: paste #$slug\n"];
    }

    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    my $ext = PasteGrid::Highlight::lang_ext($rec->{lang});
    return [200, 'text/plain; charset=utf-8', $rec->{code}, {
        'Content-Disposition' => qq{inline; filename="$rec->{slug}.$ext"},
        'X-Paste-CRC32'       => sprintf('%08x', $rec->{crc32}),
    }];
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
            created_utc => PasteGrid::HTTP::format_iso_utc($p->{created_at}),
            expires_at  => $p->{expires_at},
            crc32       => sprintf('%08x', $p->{crc32}),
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
        return [410, 'application/json; charset=utf-8', encode_json({
            error => 'gone',
            slug  => $slug,
        })];
    }
    if (!defined $rec) {
        return [404, 'application/json; charset=utf-8', encode_json({
            error => 'not_found',
            slug  => $slug,
        })];
    }

    my ($hl, $hit) = $self->{hl}->highlight_cached($rec->{id}, $rec->{lang}, $rec->{code}, $rec->{crc32});
    if ($state eq 'burned_now') {
        $self->{hl}->evict_paste($rec->{id});
    }

    return [200, 'application/json; charset=utf-8', encode_json({
        id               => $rec->{id},
        slug             => $rec->{slug},
        title            => $rec->{title},
        lang             => $rec->{lang},
        author           => $rec->{author},
        burn             => $rec->{burn},
        burned_now       => ($state eq 'burned_now' ? 1 : 0),
        parent_slug      => $rec->{parent_slug},
        created_at       => $rec->{created_at},
        created_utc      => PasteGrid::HTTP::format_iso_utc($rec->{created_at}),
        expires_at       => $rec->{expires_at},
        lines            => $hl->{lines},
        tokens           => $hl->{tokens},
        bytes            => $rec->{bytes},
        crc32            => sprintf('%08x', $rec->{crc32}),
        cache_hit        => $hit,
        code             => $rec->{code},
        highlighted_html => $hl->{html},
    })];
}

sub _handle_api_stats {
    my ($self, $http) = @_;
    my $tel  = $http->stats_snapshot(20);
    my $slab = $self->{db}->slab_stats();
    my $hlc  = $self->{hl}->cache_stats();

    return [200, 'application/json; charset=utf-8', encode_json({
        total_requests => $tel->{total_requests},
        bytes_served   => $tel->{bytes_served},
        route_counts   => $tel->{route_counts},
        latency_ms     => $tel->{latency_ms},
        telemetry      => $tel,
        slab           => $slab,
        highlight_cache => $hlc,
    })];
}

1;
