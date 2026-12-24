package SlashBBS::App;

use strict;
use warnings;
use JSON::PP qw(encode_json);
use Time::HiRes ();
use SlashBBS::DB;
use SlashBBS::Render;

my $MAX_CACHE_ENTRIES = 256;
my $CT_JSON = 'application/json; charset=utf-8';
my $CT_HTML = 'text/html; charset=utf-8';
my $CT_TEXT = 'text/plain; charset=utf-8';

sub new {
    my ($class, %args) = @_;
    my $db = $args{db} or die "SlashBBS::App: db required\n";
    return bless {
        db          => $db,
        no_cache    => $args{no_cache} ? 1 : 0,
        cache       => {},
        cache_epoch => $db->epoch(),
        cache_size  => 0,
    }, $class;
}

sub _wants_json {
    my ($req) = @_;
    return 1 if defined $req->{json};
    my $hdrs = $req->{headers};
    if ($hdrs) {
        my $accept = lc($hdrs->{accept} || '');
        return 1 if index($accept, 'application/json') >= 0;
        my $ct = lc($hdrs->{'content-type'} || '');
        return 1 if index($ct, 'application/json') >= 0;
    }
    return 0;
}

sub _json_resp {
    my ($status, $data) = @_;
    return [ $status, $CT_JSON, encode_json($data), undef ];
}

sub _html_resp {
    my ($status, $html) = @_;
    return [ $status, $CT_HTML, $html, undef ];
}

sub _redirect {
    my ($location) = @_;
    return [ 303, $CT_TEXT, "See Other: $location\n", [ 'Location' => $location ] ];
}

sub _cache_store {
    my ($self, $key, $res) = @_;
    return $res if $self->{no_cache} || $res->[0] != 200;
    if ($self->{cache_size} >= $MAX_CACHE_ENTRIES) {
        %{$self->{cache}} = ();
        $self->{cache_size} = 0;
    }
    $self->{cache}{$key} = $res;
    $self->{cache_size}++;
    return $res;
}

sub handle {
    my ($self, $req) = @_;
    my $method = $req->{method};
    my $db     = $self->{db};

    if ($method eq 'GET') {
        my $key = $req->{target};
        if (!$self->{no_cache}) {
            my $ep = $db->epoch();
            if ($ep != $self->{cache_epoch}) {
                %{$self->{cache}} = ();
                $self->{cache_size}  = 0;
                $self->{cache_epoch} = $ep;
            }
            my $hit = $self->{cache}{$key};
            return $hit if defined $hit;
        }

        # Cache miss: measure authentic render latency for X-Render-Us (never runs on cache hits!)
        my $t0   = Time::HiRes::time();
        my $path = $req->{path};

        # GET /health
        if ($path eq '/health') {
            my $st = $db->stats();
            my $r = _json_resp(200, {
                status    => 'ok',
                app       => 'slashbbs',
                stories   => $st->{stories},
                comments  => $st->{comments},
                wal_bytes => $st->{wal_bytes},
            });
            $r->[5] = int((Time::HiRes::time() - $t0) * 1_000_000);
            return $self->_cache_store($key, $r);
        }

        # GET /
        if ($path eq '/') {
            my $q     = $req->{query};
            my $topic = $q->{topic} || '';
            $topic = '' unless $SlashBBS::DB::VALID_TOPICS{$topic};
            my $sort = ($q->{sort} && $q->{sort} eq 'new') ? 'new' : 'hot';
            my $page = (defined $q->{page} && $q->{page} =~ /^\d+$/)
                ? int($q->{page})
                : 1;
            my $html = SlashBBS::Render::render_frontpage($db,
                topic => $topic,
                sort  => $sort,
                page  => $page,
            );
            my $r = _html_resp(200, $html);
            $r->[5] = int((Time::HiRes::time() - $t0) * 1_000_000);
            return $self->_cache_store($key, $r);
        }

        # GET /api/stories
        if ($path eq '/api/stories') {
            my $q     = $req->{query};
            my $topic = $q->{topic} || '';
            $topic = '' unless $SlashBBS::DB::VALID_TOPICS{$topic};
            my $sort = ($q->{sort} && $q->{sort} eq 'new') ? 'new' : 'hot';
            my $stories = $db->list_stories(topic => $topic, sort => $sort, public => 1);
            if (defined $q->{limit} && $q->{limit} =~ /^\d+$/) {
                my $lim = int($q->{limit});
                if ($lim > 0 && $lim < scalar(@$stories)) {
                    $stories = [ @{$stories}[0 .. $lim - 1] ];
                }
            }
            my $r = _json_resp(200, {
                count   => scalar(@$stories),
                topic   => $topic,
                sort    => $sort,
                stories => $stories,
            });
            $r->[5] = int((Time::HiRes::time() - $t0) * 1_000_000);
            return $self->_cache_store($key, $r);
        }

        # GET /story/:id
        if (index($path, '/story/') == 0 && $path =~ m{^/story/(\d+)$}) {
            my $sid   = int($1);
            my $story = $db->get_story($sid);
            if (!$story) {
                return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Story #$sid not found."));
            }
            my $q = $req->{query};
            my $threshold = 0;
            if (defined $q->{threshold} && $q->{threshold} =~ /^-?\d+$/) {
                $threshold = int($q->{threshold});
                $threshold = -1 if $threshold < -1;
                $threshold = 5  if $threshold > 5;
            }
            my $html = SlashBBS::Render::render_story_detail($db, $story, $threshold);
            my $r = _html_resp(200, $html);
            $r->[5] = int((Time::HiRes::time() - $t0) * 1_000_000);
            return $self->_cache_store($key, $r);
        }

        # GET /api/story/:id
        if (index($path, '/api/story/') == 0 && $path =~ m{^/api/story/(\d+)$}) {
            my $sid   = int($1);
            my $story = $db->get_story($sid);
            if (!$story) {
                return _json_resp(404, { error => "story $sid not found" });
            }
            my $q = $req->{query};
            my $threshold;
            if (defined $q->{threshold} && $q->{threshold} =~ /^-?\d+$/) {
                $threshold = int($q->{threshold});
            }
            my ($tree, $total, $hidden) = $db->get_comment_tree($sid, $threshold, 1);
            return $self->_cache_store($key, _json_resp(200, {
                story           => SlashBBS::DB::public_story($story),
                total_comments  => $total,
                hidden_comments => $hidden,
                comments        => $tree,
            }));
        }

        # 404 fallback for GET
        if (index($path, '/api/') == 0 || _wants_json($req)) {
            return _json_resp(404, { error => 'not found', path => $path });
        }
        return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Page not found: $path"));
    }

    my $path = $req->{path};

    # POST /story
    if ($method eq 'POST' && $path eq '/story') {
        my $p = $req->{params} || {};
        my $story = $db->create_story(
            title  => $p->{title},
            body   => $p->{body},
            author => $p->{author},
            topic  => $p->{topic},
            dept   => $p->{dept},
            url    => $p->{url},
        );
        if (!$story) {
            if (_wants_json($req)) {
                return _json_resp(400, { error => 'title and body are required' });
            }
            return _html_resp(400, SlashBBS::Render::render_error($db, 400, 'Both title and body are required to submit a story.'));
        }
        if (_wants_json($req)) {
            return _json_resp(201, { status => 'created', story => SlashBBS::DB::public_story($story) });
        }
        return _redirect('/story/' . $story->{id});
    }

    # POST /story/:id/comment
    if ($method eq 'POST' && $path =~ m{^/story/(\d+)/comment$}) {
        my $sid = int($1);
        if (!$db->get_story($sid)) {
            if (_wants_json($req)) {
                return _json_resp(404, { error => "story $sid not found" });
            }
            return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Story #$sid not found."));
        }
        my $p = $req->{params} || {};
        my $parent_id = (defined $p->{parent_id} && $p->{parent_id} =~ /^\d+$/) ? int($p->{parent_id}) : 0;
        my $comment = $db->create_comment(
            story_id  => $sid,
            parent_id => $parent_id,
            author    => $p->{author},
            subject   => $p->{subject},
            body      => $p->{body},
        );
        if (!$comment) {
            if (_wants_json($req)) {
                return _json_resp(400, { error => 'valid body and parent_id required' });
            }
            return _html_resp(400, SlashBBS::Render::render_error($db, 400, 'Valid comment body and parent comment are required.'));
        }
        if (_wants_json($req)) {
            return _json_resp(201, { status => 'created', comment => SlashBBS::DB::public_comment($comment) });
        }
        return _redirect('/story/' . $sid . '#c' . $comment->{id});
    }

    # POST /comment/:id/moderate
    if ($method eq 'POST' && $path =~ m{^/comment/(\d+)/moderate$}) {
        my $cid = int($1);
        my $existing = $db->get_comment($cid);
        if (!$existing) {
            if (_wants_json($req)) {
                return _json_resp(404, { error => "comment $cid not found" });
            }
            return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Comment #$cid not found."));
        }
        my $p = $req->{params} || {};
        my $updated = $db->moderate_comment(
            comment_id => $cid,
            delta      => $p->{delta},
            tag        => $p->{tag},
            moderator  => $p->{moderator},
        );
        if (_wants_json($req)) {
            return _json_resp(200, { status => 'ok', comment => SlashBBS::DB::public_comment($updated) });
        }
        return _redirect('/story/' . $updated->{story_id} . '#c' . $updated->{id});
    }

    # 404 fallback
    if (index($path, '/api/') == 0 || _wants_json($req)) {
        return _json_resp(404, { error => 'not found', path => $path });
    }
    return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Page not found: $path"));
}

1;
