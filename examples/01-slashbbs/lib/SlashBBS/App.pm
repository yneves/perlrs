package SlashBBS::App;

use strict;
use warnings;
use JSON::PP qw(encode_json);
use SlashBBS::DB;
use SlashBBS::Render;

sub new {
    my ($class, %args) = @_;
    my $db = $args{db} or die "SlashBBS::App: db required\n";
    return bless { db => $db }, $class;
}

sub _wants_json {
    my ($req) = @_;
    return 1 if defined $req->{json};
    my $accept = lc($req->{headers}{accept} || '');
    return 1 if index($accept, 'application/json') >= 0;
    my $ct = lc($req->{headers}{'content-type'} || '');
    return 1 if index($ct, 'application/json') >= 0;
    return 0;
}

sub _json_resp {
    my ($status, $data) = @_;
    return [
        $status,
        [ 'Content-Type' => 'application/json; charset=utf-8' ],
        encode_json($data),
    ];
}

sub _html_resp {
    my ($status, $html) = @_;
    return [
        $status,
        [ 'Content-Type' => 'text/html; charset=utf-8' ],
        $html,
    ];
}

sub _redirect {
    my ($location) = @_;
    return [
        303,
        [
            'Location'     => $location,
            'Content-Type' => 'text/plain; charset=utf-8',
        ],
        "See Other: $location\n",
    ];
}

sub handle {
    my ($self, $req) = @_;
    my $method = $req->{method};
    my $path   = $req->{path};
    my $db     = $self->{db};

    # GET /health
    if ($method eq 'GET' && $path eq '/health') {
        my $st = $db->stats();
        return _json_resp(200, {
            status    => 'ok',
            app       => 'slashbbs',
            stories   => $st->{stories},
            comments  => $st->{comments},
            wal_bytes => $st->{wal_bytes},
        });
    }

    # GET /
    if ($method eq 'GET' && $path eq '/') {
        my $topic = $req->{query}{topic} || '';
        $topic = '' unless $SlashBBS::DB::VALID_TOPICS{$topic};
        my $sort = ($req->{query}{sort} && $req->{query}{sort} eq 'new') ? 'new' : 'hot';
        my $page = (defined $req->{query}{page} && $req->{query}{page} =~ /^\d+$/)
            ? int($req->{query}{page})
            : 1;
        my $html = SlashBBS::Render::render_frontpage($db,
            topic => $topic,
            sort  => $sort,
            page  => $page,
        );
        return _html_resp(200, $html);
    }

    # GET /story/:id
    if ($method eq 'GET' && $path =~ m{^/story/(\d+)$}) {
        my $sid   = int($1);
        my $story = $db->get_story($sid);
        if (!$story) {
            return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Story #$sid not found."));
        }
        my $threshold = 0;
        if (defined $req->{query}{threshold} && $req->{query}{threshold} =~ /^-?\d+$/) {
            $threshold = int($req->{query}{threshold});
            $threshold = -1 if $threshold < -1;
            $threshold = 5  if $threshold > 5;
        }
        my $html = SlashBBS::Render::render_story_detail($db, $story, $threshold);
        return _html_resp(200, $html);
    }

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
            return _json_resp(201, { status => 'created', story => $story });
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
            return _json_resp(201, { status => 'created', comment => $comment });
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
            return _json_resp(200, { status => 'ok', comment => $updated });
        }
        return _redirect('/story/' . $updated->{story_id} . '#c' . $updated->{id});
    }

    # GET /api/stories
    if ($method eq 'GET' && $path eq '/api/stories') {
        my $topic = $req->{query}{topic} || '';
        $topic = '' unless $SlashBBS::DB::VALID_TOPICS{$topic};
        my $sort = ($req->{query}{sort} && $req->{query}{sort} eq 'new') ? 'new' : 'hot';
        my $stories = $db->list_stories(topic => $topic, sort => $sort);
        if (defined $req->{query}{limit} && $req->{query}{limit} =~ /^\d+$/) {
            my $lim = int($req->{query}{limit});
            if ($lim > 0 && $lim < scalar(@$stories)) {
                $stories = [ @{$stories}[0 .. $lim - 1] ];
            }
        }
        return _json_resp(200, {
            count   => scalar(@$stories),
            topic   => $topic,
            sort    => $sort,
            stories => $stories,
        });
    }

    # GET /api/story/:id
    if ($method eq 'GET' && $path =~ m{^/api/story/(\d+)$}) {
        my $sid   = int($1);
        my $story = $db->get_story($sid);
        if (!$story) {
            return _json_resp(404, { error => "story $sid not found" });
        }
        my $threshold;
        if (defined $req->{query}{threshold} && $req->{query}{threshold} =~ /^-?\d+$/) {
            $threshold = int($req->{query}{threshold});
        }
        my ($tree, $total, $hidden) = $db->get_comment_tree($sid, $threshold);
        return _json_resp(200, {
            story           => $story,
            total_comments  => $total,
            hidden_comments => $hidden,
            comments        => $tree,
        });
    }

    # 404 fallback
    if (index($path, '/api/') == 0 || _wants_json($req)) {
        return _json_resp(404, { error => 'not found', path => $path });
    }
    return _html_resp(404, SlashBBS::Render::render_error($db, 404, "Page not found: $path"));
}

1;
