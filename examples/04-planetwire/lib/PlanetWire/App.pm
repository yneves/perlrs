package PlanetWire::App;

use strict;
use warnings;

use JSON::PP ();
my $JSON = JSON::PP->new;
use PlanetWire::HTTP;
use PlanetWire::XML;
use PlanetWire::Render;

my $MAX_CACHE_ENTRIES = 256;

sub new {
    my ($class, %args) = @_;
    my $db = $args{db} or die "PlanetWire::App requires db\n";
    return bless {
        db          => $db,
        no_cache    => $args{no_cache} ? 1 : 0,
        cache       => {},
        cache_count => 0,
        cache_ver   => $db->etag_version(),
    }, $class;
}

sub _flush_cache {
    my ($self) = @_;
    $self->{cache}       = {};
    $self->{cache_count} = 0;
    $self->{cache_ver}   = $self->{db}->etag_version();
}

sub _store_cache {
    my ($self, $key, $res, $cond_etag) = @_;
    return unless !$self->{no_cache} && ref($res) eq 'HASH' && ($res->{status} || 0) == 200;

    my $cur_ver = $self->{db}->etag_version();
    if ($cur_ver != $self->{cache_ver}) {
        $self->{cache}       = {};
        $self->{cache_count} = 0;
        $self->{cache_ver}   = $cur_ver;
    } elsif (!exists $self->{cache}{$key} && $self->{cache_count} >= $MAX_CACHE_ENTRIES) {
        $self->{cache}       = {};
        $self->{cache_count} = 0;
    }

    # Pre-build keep-alive HTTP/1.1 wire tail (headers + body) for zero-copy inline syswrite
    my $hdrs   = $res->{headers} || {};
    my $tail   = '';
    my $has_ct = 0;
    for my $k (sort keys %$hdrs) {
        my $v = $hdrs->{$k};
        next unless defined $v;
        my $lk = lc($k);
        next if $lk eq 'content-length' || $lk eq 'connection' || $lk eq 'transfer-encoding' || $lk eq 'date' || $lk eq 'server';
        $has_ct = 1 if $lk eq 'content-type';
        $tail .= "$k: $v\r\n";
    }
    $tail .= "Server: PlanetWire/1.0\r\n";
    $tail .= "Content-Type: text/html; charset=utf-8\r\n" unless $has_ct;
    my $body = defined $res->{body} ? $res->{body} : '';
    $tail .= 'Content-Length: ' . length($body) . "\r\n"
           . "Connection: keep-alive\r\n\r\n"
           . $body;

    $res->{_wire_ka_tail} = $tail;
    $res->{_cond_etag}    = $cond_etag if defined $cond_etag;

    if (!exists $self->{cache}{$key}) {
        $self->{cache_count}++;
    }
    $self->{cache}{$key} = $res;
}

sub handle {
    my ($self, $req) = @_;
    my $method = $req->{method} || 'GET';
    my $path   = $req->{path}   || '/';

    if ($method eq 'GET' || $method eq 'HEAD') {
        my $use_cache = !$self->{no_cache};
        my $cache_key;
        if ($use_cache) {
            my $cur_ver = $self->{db}->etag_version();
            if ($cur_ver != $self->{cache_ver}) {
                $self->{cache}       = {};
                $self->{cache_count} = 0;
                $self->{cache_ver}   = $cur_ver;
            }

            my $target = defined $req->{target} ? $req->{target} : $path;
            $cache_key = ($path eq '/planet.xml')
                ? ($target . "\0" . ($req->{headers}{'host'} || '127.0.0.1:8084'))
                : $target;

            my $cached = $self->{cache}{$cache_key};
            if (defined $cached) {
                # Preserve 304 Not Modified BEFORE returning cached 200!
                my $inm = $req->{headers}{'if-none-match'};
                if (defined $inm && $inm ne '' && defined $cached->{_cond_etag}) {
                    if (PlanetWire::HTTP::etag_matches($inm, $cached->{_cond_etag})) {
                        return {
                            status  => 304,
                            headers => {
                                'ETag'          => $cached->{_cond_etag},
                                'Cache-Control' => 'no-cache',
                            },
                            body    => '',
                        };
                    }
                }
                return $cached;
            }
        }

        my ($res, $cond_etag);
        if ($path eq '/' || $path eq '/index.html') {
            ($res, $cond_etag) = $self->_route_home($req);
        } elsif ($path eq '/api/feeds') {
            ($res, $cond_etag) = $self->_route_api_feeds($req);
        } elsif ($path eq '/api/items') {
            ($res, $cond_etag) = $self->_route_api_items($req);
        } elsif ($path eq '/health') {
            $res = $self->_route_health($req);
        } elsif ($path eq '/planet.xml') {
            ($res, $cond_etag) = $self->_route_planet_xml($req);
        } elsif ($path eq '/subscriptions.opml') {
            ($res, $cond_etag) = $self->_route_opml($req);
        } elsif (substr($path, 0, 6) eq '/item/') {
            my $id_str = substr($path, 6);
            if ($id_str =~ /\A[0-9]+\z/) {
                ($res, $cond_etag) = $self->_route_item($req, int($id_str));
            } else {
                return _not_found($path);
            }
        } else {
            return _not_found($path);
        }

        if ($use_cache && ref($res) eq 'HASH' && ($res->{status} || 0) == 200) {
            $self->_store_cache($cache_key, $res, $cond_etag);
        }
        return $res;
    }

    if ($method eq 'POST') {
        if ($path eq '/ingest') {
            my $res = $self->_route_ingest($req);
            $self->_flush_cache() unless $self->{no_cache};
            return $res;
        }
        if ($path =~ m{^/item/(\d+)/read$}) {
            my $res = $self->_route_toggle_read($req, int($1));
            $self->_flush_cache() unless $self->{no_cache};
            return $res;
        }
        if ($path =~ m{^/item/(\d+)/star$}) {
            my $res = $self->_route_toggle_star($req, int($1));
            $self->_flush_cache() unless $self->{no_cache};
            return $res;
        }
        return _not_found($path);
    }

    return {
        status  => 405,
        headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
        body    => "Method Not Allowed\n",
    };
}

sub _not_found {
    my ($path) = @_;
    return {
        status  => 404,
        headers => { 'Content-Type' => 'text/plain; charset=utf-8' },
        body    => "Not Found: $path\n",
    };
}

sub _json_res {
    my ($status, $data, $extra_headers) = @_;
    my %hdrs = (
        'Content-Type' => 'application/json; charset=utf-8',
        %{ $extra_headers || {} },
    );
    return {
        status  => $status,
        headers => \%hdrs,
        body    => $JSON->encode($data),
    };
}

sub _check_not_modified {
    my ($req, $etag) = @_;
    my $inm = $req->{headers}{'if-none-match'};
    if (PlanetWire::HTTP::etag_matches($inm, $etag)) {
        return {
            status  => 304,
            headers => {
                'ETag'          => $etag,
                'Cache-Control' => 'no-cache',
            },
            body    => '',
        };
    }
    return undef;
}

sub _wants_json {
    my ($req) = @_;
    my $fmt = lc($req->{query}{format} || $req->{form}{format} || '');
    return 1 if $fmt eq 'json';
    my $accept = lc($req->{headers}{'accept'} || '');
    return 1 if $accept =~ m{application/json} && $accept !~ m{text/html};
    return 0;
}

sub _safe_redirect {
    my ($req, $fallback) = @_;
    my $r = $req->{form}{redirect};
    $r = $req->{query}{redirect} if !defined $r || $r eq '';
    if (defined $r && $r =~ m{^/} && $r !~ m{^//} && $r !~ /[\r\n]/) {
        return $r;
    }
    return $fallback || '/';
}

sub _route_home {
    my ($self, $req) = @_;
    my $db = $self->{db};

    my $feed_param   = defined $req->{query}{feed}   ? $req->{query}{feed}   : '';
    my $filter_param = lc(defined $req->{query}{filter} ? $req->{query}{filter} : 'all');
    $filter_param    = 'all' unless ($filter_param eq 'all' || $filter_param eq 'unread' || $filter_param eq 'starred');
    my $item_param   = defined $req->{query}{item} && $req->{query}{item} =~ /^\d+$/ ? int($req->{query}{item}) : 0;

    my $scope = '';
    if ($feed_param ne '' || $filter_param ne 'all' || $item_param > 0) {
        $scope = $feed_param . '-' . $filter_param . '-' . $item_param;
        $scope =~ s/[^A-Za-z0-9_-]//g;
    }
    my $etag = $db->etag($scope);
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $active_feed = ($feed_param ne '' && $feed_param ne 'all') ? $db->find_feed($feed_param) : undef;
    my $feeds       = $db->list_feeds();
    my $items       = $db->query_items(feed => $feed_param, filter => $filter_param);
    my $selected    = $item_param > 0 ? $db->get_item($item_param) : undef;
    my $stats       = $db->stats();

    my $html = PlanetWire::Render::render_home(
        feeds         => $feeds,
        items         => $items,
        stats         => $stats,
        active_feed   => $active_feed,
        filter        => $filter_param,
        selected_item => $selected,
    );

    return ({
        status  => 200,
        headers => {
            'Content-Type'  => 'text/html; charset=utf-8',
            'ETag'          => $etag,
            'Cache-Control' => 'no-cache',
        },
        body    => $html,
    }, $etag);
}

sub _route_item {
    my ($self, $req, $id) = @_;
    my $db   = $self->{db};
    my $item = $db->get_item($id);
    return (_not_found("/item/$id"), undef) unless $item;

    my $etag = $db->etag("item-$id");
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $html = PlanetWire::Render::render_item_page(
        feeds => $db->list_feeds(),
        stats => $db->stats(),
        item  => $item,
    );

    return ({
        status  => 200,
        headers => {
            'Content-Type'  => 'text/html; charset=utf-8',
            'ETag'          => $etag,
            'Cache-Control' => 'no-cache',
        },
        body    => $html,
    }, $etag);
}

sub _route_ingest {
    my ($self, $req) = @_;
    my $db = $self->{db};

    my $xml       = '';
    my $feed_hint = '';
    my $feed_url  = '';
    my $is_form   = 0;

    if (defined $req->{form}{xml} && $req->{form}{xml} ne '') {
        $xml       = $req->{form}{xml};
        $feed_hint = $req->{form}{feed} || $req->{form}{slug} || '';
        $feed_url  = $req->{form}{feed_url} || '';
        $is_form   = 1;
    } else {
        $xml       = defined $req->{body} ? $req->{body} : '';
        $feed_hint = $req->{query}{feed} || $req->{query}{slug} || '';
        $feed_url  = $req->{query}{feed_url} || '';
    }

    if ($xml !~ /</) {
        return _json_res(400, {
            status => 'error',
            error  => 'Missing or invalid RSS/Atom XML payload',
        });
    }

    my $result = $db->ingest_xml(
        $xml,
        slug     => $feed_hint,
        feed_url => $feed_url,
    );

    if (!$result) {
        return _json_res(400, {
            status => 'error',
            error  => 'Unable to parse feed XML (expected RSS 2.0 or Atom 1.0)',
        });
    }

    my $want_redir = ($req->{form}{redirect} || $req->{query}{redirect} || '');
    if ($want_redir eq '1' || ($is_form && !_wants_json($req))) {
        return {
            status  => 303,
            headers => {
                'Location' => '/?feed=' . PlanetWire::Render::url_encode($result->{feed_slug}),
                'ETag'     => $result->{etag},
            },
            body    => '',
        };
    }

    return _json_res(200, {
        status     => 'ok',
        feed_id    => $result->{feed_id},
        feed_slug  => $result->{feed_slug},
        feed_title => $result->{feed_title},
        format     => $result->{format},
        parsed     => $result->{parsed},
        added      => $result->{added},
        duplicates => $result->{duplicates},
        added_ids  => $result->{added_ids},
        etag       => $result->{etag},
    }, { 'ETag' => $result->{etag} });
}

sub _route_toggle_read {
    my ($self, $req, $id) = @_;
    my $db = $self->{db};
    my $state_param = defined $req->{form}{state} ? $req->{form}{state} : $req->{query}{state};
    my $val;
    if (defined $state_param && ($state_param eq '0' || $state_param eq '1')) {
        $val = $db->set_read($id, int($state_param));
    } else {
        $val = $db->toggle_read($id);
    }
    return _not_found("/item/$id") unless defined $val;

    my $stats = $db->stats();
    if (_wants_json($req)) {
        return _json_res(200, {
            status => 'ok',
            id     => $id,
            read   => $val,
            unread => $stats->{unread},
            etag   => $stats->{etag},
        }, { 'ETag' => $stats->{etag} });
    }

    return {
        status  => 303,
        headers => {
            'Location' => _safe_redirect($req, '/'),
            'ETag'     => $stats->{etag},
        },
        body    => '',
    };
}

sub _route_toggle_star {
    my ($self, $req, $id) = @_;
    my $db = $self->{db};
    my $state_param = defined $req->{form}{state} ? $req->{form}{state} : $req->{query}{state};
    my $val;
    if (defined $state_param && ($state_param eq '0' || $state_param eq '1')) {
        $val = $db->set_starred($id, int($state_param));
    } else {
        $val = $db->toggle_starred($id);
    }
    return _not_found("/item/$id") unless defined $val;

    my $stats = $db->stats();
    if (_wants_json($req)) {
        return _json_res(200, {
            status  => 'ok',
            id      => $id,
            starred => $val,
            total   => $stats->{starred},
            etag    => $stats->{etag},
        }, { 'ETag' => $stats->{etag} });
    }

    return {
        status  => 303,
        headers => {
            'Location' => _safe_redirect($req, '/'),
            'ETag'     => $stats->{etag},
        },
        body    => '',
    };
}

sub _route_planet_xml {
    my ($self, $req) = @_;
    my $db   = $self->{db};
    my $etag = $db->etag();
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $items = $db->query_items(filter => 'all', limit => 100);
    my $host  = $req->{headers}{'host'} || '127.0.0.1:8084';
    my $xml   = PlanetWire::XML::emit_rss(
        {
            title         => 'PlanetWire Aggregated Wire',
            link          => "http://$host/",
            description   => 'Unified RSS 2.0 stream aggregated by PlanetWire (Classic Perl 5)',
            updated_epoch => (@$items ? $items->[0]{published_at} : CORE::time()),
        },
        $items,
    );

    return ({
        status  => 200,
        headers => {
            'Content-Type'  => 'application/rss+xml; charset=utf-8',
            'ETag'          => $etag,
            'Cache-Control' => 'no-cache',
        },
        body    => $xml,
    }, $etag);
}

sub _route_opml {
    my ($self, $req) = @_;
    my $db   = $self->{db};
    my $etag = $db->etag();
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $xml = PlanetWire::XML::emit_opml(
        {
            title         => 'PlanetWire OPML Subscriptions',
            updated_epoch => CORE::time(),
        },
        $db->list_feeds(),
    );

    return ({
        status  => 200,
        headers => {
            'Content-Type'  => 'text/x-opml; charset=utf-8',
            'ETag'          => $etag,
            'Cache-Control' => 'no-cache',
        },
        body    => $xml,
    }, $etag);
}

sub _route_api_feeds {
    my ($self, $req) = @_;
    my $db   = $self->{db};
    my $etag = $db->etag();
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $feeds = $db->list_feeds();
    my @payload;
    for my $f (@$feeds) {
        push @payload, {
            id           => $f->{id},
            slug         => $f->{slug},
            title        => $f->{title},
            site_url     => $f->{site_url},
            feed_url     => $f->{feed_url},
            format       => $f->{format},
            description  => $f->{description},
            item_count   => $f->{item_count},
            unread_count => $f->{unread_count},
        };
    }

    return (_json_res(200, {
        etag  => $etag,
        count => scalar(@payload),
        feeds => \@payload,
    }, { 'ETag' => $etag, 'Cache-Control' => 'no-cache' }), $etag);
}

sub _route_api_items {
    my ($self, $req) = @_;
    my $db = $self->{db};

    my $feed   = defined $req->{query}{feed}   ? $req->{query}{feed}   : '';
    my $filter = lc(defined $req->{query}{filter} ? $req->{query}{filter} : 'all');
    my $limit  = (defined $req->{query}{limit} && $req->{query}{limit} =~ /^\d+$/) ? int($req->{query}{limit}) : 0;

    my $scope = '';
    if ($feed ne '' || $filter ne 'all' || $limit > 0) {
        $scope = "api-$feed-$filter-$limit";
        $scope =~ s/[^A-Za-z0-9_-]//g;
    }
    my $etag = $db->etag($scope);
    if (my $nm = _check_not_modified($req, $etag)) {
        return ($nm, undef);
    }

    my $items = $db->query_items(feed => $feed, filter => $filter, limit => $limit);
    my @payload;
    for my $it (@$items) {
        push @payload, {
            id            => $it->{id},
            feed_id       => $it->{feed_id},
            feed_slug     => $it->{feed_slug},
            feed_title    => $it->{feed_title},
            guid          => $it->{guid},
            title         => $it->{title},
            link          => $it->{link},
            author        => $it->{author},
            published_at  => $it->{published_at},
            published_utc => PlanetWire::XML::format_utc($it->{published_at}),
            summary       => $it->{summary},
            categories    => $it->{categories},
            hash          => $it->{hash},
            read          => $it->{read},
            starred       => $it->{starred},
        };
    }

    return (_json_res(200, {
        etag  => $etag,
        count => scalar(@payload),
        items => \@payload,
    }, { 'ETag' => $etag, 'Cache-Control' => 'no-cache' }), $etag);
}

sub _route_health {
    my ($self, $req) = @_;
    my $stats = $self->{db}->stats();
    return _json_res(200, {
        status => 'ok',
        app    => 'planetwire',
        feeds  => $stats->{feeds},
        items  => $stats->{items},
        unread => $stats->{unread},
        etag   => $stats->{etag},
    }, { 'ETag' => $stats->{etag} });
}

1;
