package SlashBBS::Render;

use strict;
use warnings;
use SlashBBS::DB;

sub escape_html {
    my ($s) = @_;
    return '' unless defined $s && length($s);
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

# Pre-compiled static CSS & layout chrome for sub-millisecond SSR assembly.
my $STATIC_CSS = <<'END_CSS';
body{margin:0;padding:0;background:#ffffff;color:#111111;font-family:Verdana,Arial,Helvetica,sans-serif;font-size:12px;line-height:1.45;}
a{color:#006666;text-decoration:none;}
a:hover{color:#003333;text-decoration:underline;}
.masthead{background:#004444;color:#ffffff;border-bottom:3px solid #002b2b;padding:8px 14px;}
.masthead-title{font-size:22px;font-weight:bold;letter-spacing:0.5px;color:#ffffff;font-family:Verdana,Arial,sans-serif;}
.masthead-title a{color:#ffffff;text-decoration:none;}
.masthead-tag{font-family:"Courier New",Courier,monospace;font-size:11px;color:#b8dfdf;margin-left:10px;}
.navbar{background:#006666;color:#ffffff;padding:5px 14px;border-bottom:1px solid #003333;font-size:11px;}
.navbar a{color:#e6f7f7;font-weight:bold;margin-right:12px;}
.navbar a.active{color:#ffff99;text-decoration:underline;}
.navbar .right{float:right;font-family:"Courier New",Courier,monospace;color:#cceeee;}
.layout{width:100%;border-collapse:collapse;table-layout:fixed;}
.main-col{vertical-align:top;padding:12px 14px;}
.side-col{width:240px;vertical-align:top;padding:12px 14px 12px 0;}
.story{border:1px solid #cccccc;margin-bottom:14px;background:#ffffff;}
.story-hdr{background:#006666;color:#ffffff;padding:5px 9px;font-weight:bold;font-size:13px;}
.story-hdr a{color:#ffffff;}
.story-topic{float:right;background:#004444;border:1px solid #88bbbb;padding:1px 6px;font-size:10px;font-family:"Courier New",Courier,monospace;}
.story-meta{background:#eeeeee;border-bottom:1px solid #cccccc;padding:4px 9px;font-size:11px;color:#333333;}
.story-dept{font-style:italic;color:#555555;font-family:"Courier New",Courier,monospace;font-size:11px;}
.story-body{padding:9px 11px;font-size:12px;}
.story-foot{background:#f7f7f7;border-top:1px solid #dddddd;padding:4px 9px;font-size:11px;font-family:"Courier New",Courier,monospace;color:#333333;}
.story-foot a{font-weight:bold;}
.sidebox{border:1px solid #cccccc;margin-bottom:12px;background:#eeeeee;}
.sidebox-hdr{background:#006666;color:#ffffff;padding:4px 8px;font-weight:bold;font-size:11px;letter-spacing:0.3px;}
.sidebox-body{padding:7px 8px;font-size:11px;}
.sidebox-body ul{margin:0;padding-left:15px;}
.sidebox-body li{margin-bottom:4px;}
.mono{font-family:"Courier New",Courier,monospace;}
.badge{display:inline-block;padding:1px 5px;font-family:"Courier New",Courier,monospace;font-size:11px;font-weight:bold;border:1px solid #999999;background:#f4f4f4;color:#222222;}
.badge-hi{background:#e3f5e3;border-color:#448844;color:#114411;}
.badge-lo{background:#fbeaea;border-color:#aa5555;color:#771111;}
.thresh-bar{background:#eeeeee;border:1px solid #cccccc;padding:6px 10px;margin-bottom:12px;font-size:11px;font-family:"Courier New",Courier,monospace;}
.thresh-bar a{padding:2px 5px;border:1px solid #bbbbbb;background:#ffffff;margin-right:3px;}
.thresh-bar a.sel{background:#006666;color:#ffffff;border-color:#004444;font-weight:bold;}
.comment{border:1px solid #cccccc;border-left:3px solid #006666;margin-bottom:8px;background:#ffffff;}
.comment-hdr{background:#eeeeee;border-bottom:1px solid #dddddd;padding:4px 8px;font-size:11px;}
.comment-subj{font-weight:bold;color:#004444;font-size:12px;}
.comment-body{padding:7px 9px;font-size:12px;white-space:pre-wrap;}
.comment-ops{background:#fafafa;border-top:1px solid #e5e5e5;padding:4px 8px;font-size:10px;font-family:"Courier New",Courier,monospace;}
.inline-form{display:inline;margin:0;padding:0;}
.mod-btn{font-family:"Courier New",Courier,monospace;font-size:10px;padding:1px 5px;border:1px solid #999999;background:#eeeeee;color:#111111;cursor:pointer;margin-right:2px;}
.mod-btn:hover{background:#006666;color:#ffffff;border-color:#004444;}
.form-box{border:1px solid #cccccc;background:#f4f8f8;padding:9px;margin-top:10px;}
.form-box label{display:block;font-weight:bold;font-size:11px;margin-top:5px;}
.form-box input[type=text],.form-box select,.form-box textarea{width:97%;font-family:Verdana,Arial,sans-serif;font-size:11px;border:1px solid #999999;padding:3px;background:#ffffff;}
.form-box textarea{height:68px;}
.btn-primary{margin-top:7px;background:#006666;color:#ffffff;border:1px solid #003333;padding:4px 10px;font-weight:bold;font-size:11px;cursor:pointer;}
.btn-primary:hover{background:#004444;}
.pager{margin:10px 0;font-family:"Courier New",Courier,monospace;font-size:11px;}
.pager a{padding:3px 7px;border:1px solid #cccccc;background:#eeeeee;margin-right:4px;}
.footer{border-top:2px solid #006666;background:#eeeeee;padding:8px 14px;font-family:"Courier New",Courier,monospace;font-size:11px;color:#444444;text-align:center;margin-top:14px;}
.reply-details{margin-top:4px;}
.reply-details summary{cursor:pointer;color:#006666;font-weight:bold;font-size:11px;}
END_CSS

my $HEAD_PREFIX = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>';
my $HEAD_MID    = '</title><style>' . $STATIC_CSS . '</style></head><body>';

my $MASTHEAD_HTML =
    '<div class="masthead">'
  . '<span class="masthead-title"><a href="/">SlashBBS</a></span>'
  . '<span class="masthead-tag">News for Nerds. Stuff that Compiles. // Est. 2000 // Classic Perl 5 + Binary WAL</span>'
  . '</div>';

my $TOPIC_OPTIONS_HTML = join('', map { '<option value="' . $_ . '">' . $_ . '</option>' } @SlashBBS::DB::TOPICS);

my $SIDEBOX_STATIC_MID =
    '<div class="sidebox"><div class="sidebox-hdr">Submit a Story</div><div class="sidebox-body">'
  . '<form method="POST" action="/story" class="form-box" style="margin-top:0;border:0;padding:0;background:transparent;">'
  . '<label>Title</label><input type="text" name="title" required placeholder="Kernel 2.4.1 benchmark...">'
  . '<label>Topic</label><select name="topic">' . $TOPIC_OPTIONS_HTML . '</select>'
  . '<label>Author</label><input type="text" name="author" value="Anonymous Coward">'
  . '<label>Department</label><input type="text" name="dept" placeholder="from-the-hackers-dept">'
  . '<label>Summary</label><textarea name="body" required placeholder="Write concise Y2K tech news..."></textarea>'
  . '<button type="submit" class="btn-primary">Post Story</button>'
  . '</form></div></div>'
  . '<div class="sidebox"><div class="sidebox-hdr">Moderation Queue</div><div class="sidebox-body">'
  . 'Comments are clamped to <span class="mono">-1 .. +5</span>.<br><br>'
  . '<span class="badge badge-hi">+1</span> Insightful, Informative, Funny<br>'
  . '<span class="badge badge-lo">-1</span> Offtopic, Flamebait<br><br>'
  . 'Every vote appends a CRC32-verified <span class="mono">OP_MODERATE</span> frame to <span class="mono">stories.wal</span>.'
  . '</div></div>';

my @MOD_BUTTONS = (
    ['+1', 'Insightful'],
    ['+1', 'Informative'],
    ['+1', 'Funny'],
    ['-1', 'Offtopic'],
    ['-1', 'Flamebait'],
);
my %SAFE_MOD_TAGS = map { $_->[1] => 1 } @MOD_BUTTONS;

sub _render_navbar {
    my ($active_topic, $sort, $stats) = @_;
    $active_topic = '' unless defined $active_topic;
    $sort         = 'hot' unless defined $sort;

    my $out = '<div class="navbar">';
    my $all_cls = ($active_topic eq '') ? ' class="active"' : '';
    $out .= "<a href=\"/?sort=$sort\"$all_cls>All Topics</a>";
    for my $t (@SlashBBS::DB::TOPICS) {
        my $cls = ($active_topic eq $t) ? ' class="active"' : '';
        $out .= "<a href=\"/?topic=$t&amp;sort=$sort\"$cls>$t</a>";
    }
    my $tp  = $active_topic ? "topic=$active_topic&amp;" : '';
    my $hc  = ($sort eq 'hot') ? ' class="active"' : '';
    my $nc  = ($sort eq 'new') ? ' class="active"' : '';
    $out .= " | <a href=\"/?${tp}sort=hot\"$hc>Hot</a>";
    $out .= "<a href=\"/?${tp}sort=new\"$nc>Newest</a>";
    $out .= '<a href="/api/stories">JSON API</a>';
    $out .= "<span class=\"right\">Stories:$stats->{stories} Comments:$stats->{comments} WAL:$stats->{wal_bytes}B</span></div>";
    return $out;
}

sub _render_footer {
    my ($stats) = @_;
    my $out = '<div class="footer">SlashBBS/2000 &mdash; Zero-Dependency Classic Perl 5 SSR &amp; Binary WAL (SBW1) | ';
    $out .= "Stories: $stats->{stories} | Comments: $stats->{comments} | ";
    $out .= "WAL Size: $stats->{wal_bytes} bytes ($stats->{wal_frames} frames) | ";
    $out .= '<a href="/health">/health</a> &middot; <a href="/api/stories">/api/stories</a></div></body></html>';
    return $out;
}

sub _render_sidebar {
    my ($db, $active_topic, $sort, $stats) = @_;
    my $counts = $db->topic_counts();
    $stats   ||= $db->stats();
    my $s_sort = $sort || 'hot';

    my $out = '<td class="side-col"><div class="sidebox"><div class="sidebox-hdr">Topics</div><div class="sidebox-body"><ul>';
    for my $t (@SlashBBS::DB::TOPICS) {
        my $cnt  = $counts->{$t} || 0;
        my $mark = ($active_topic && $active_topic eq $t) ? ' &laquo;' : '';
        $out .= "<li><a href=\"/?topic=$t&amp;sort=$s_sort\">$t</a> <span class=\"mono\">($cnt)</span>$mark</li>";
    }
    $out .= '</ul></div></div>';
    $out .= $SIDEBOX_STATIC_MID;
    $out .= '<div class="sidebox"><div class="sidebox-hdr">Storage &amp; Engine</div><div class="sidebox-body mono">';
    $out .= "WAL Magic: SBW1<br>WAL Bytes: $stats->{wal_bytes}<br>WAL Frames: $stats->{wal_frames}<br>";
    $out .= 'HTTP: Non-blocking 1.1<br>External Deps: 0</div></div></td>';
    return $out;
}

sub render_frontpage {
    my ($db, %opts) = @_;
    my $topic    = $opts{topic} || '';
    my $sort     = $opts{sort}  || 'hot';
    my $page     = int($opts{page} || 1);
    $page = 1 if $page < 1;
    my $per_page = 10;

    my $all_stories = $db->list_stories(topic => $topic, sort => $sort);
    my $total       = scalar(@$all_stories);
    my $total_pages = int(($total + $per_page - 1) / $per_page);
    $total_pages = 1 if $total_pages < 1;
    $page = $total_pages if $page > $total_pages;

    my $start = ($page - 1) * $per_page;
    my $end   = $start + $per_page - 1;
    $end = $total - 1 if $end >= $total;

    my $stats = $db->stats();
    my $title = length($topic) ? "SlashBBS: $topic ($sort)" : 'SlashBBS: News for Nerds, Stuff that Compiles';

    my $out = $HEAD_PREFIX . escape_html($title) . $HEAD_MID;
    $out .= $MASTHEAD_HTML;
    $out .= _render_navbar($topic, $sort, $stats);
    $out .= '<table class="layout"><tr><td class="main-col">';

    if ($total == 0) {
        $out .= '<div class="story"><div class="story-hdr">No Stories Found</div>';
        $out .= '<div class="story-body">No stories match this filter yet. Use the sidebox to submit one!</div></div>';
    } else {
        for my $i ($start .. $end) {
            my $s       = $all_stories->[$i];
            my $sid     = $s->{id};
            my $topic_h = $SlashBBS::DB::VALID_TOPICS{$s->{topic} || ''} ? $s->{topic} : escape_html($s->{topic});
            my $title_h = defined($s->{title_html})  ? $s->{title_html}  : escape_html($s->{title});
            my $auth_h  = defined($s->{author_html}) ? $s->{author_html} : escape_html($s->{author});
            my $dept_h  = defined($s->{dept_html})   ? $s->{dept_html}   : escape_html($s->{dept});
            my $body_h  = defined($s->{body_html})   ? $s->{body_html}   : escape_html($s->{body});
            my $date_s  = defined($s->{date_str})    ? $s->{date_str}    : SlashBBS::DB::format_slashdate($s->{created_at});

            $out .= "<div class=\"story\"><div class=\"story-hdr\"><span class=\"story-topic\">$topic_h</span>";
            $out .= "<a href=\"/story/$sid\">$title_h</a></div>";
            $out .= "<div class=\"story-meta\">Posted by <b>$auth_h</b> on <span class=\"mono\">$date_s</span><br>";
            $out .= "<span class=\"story-dept\">$dept_h</span></div>";
            $out .= "<div class=\"story-body\">$body_h";
            if (defined($s->{url}) && length($s->{url}) && $s->{url} =~ m{\Ahttps?://[^\s<>"']+\z}i) {
                my $u = escape_html($s->{url});
                $out .= "<br><br><span class=\"mono\">Link: <a href=\"$u\" rel=\"noopener noreferrer\">$u</a></span>";
            }
            $out .= "</div><div class=\"story-foot\"><a href=\"/story/$sid\">Read More...</a> | ";
            $out .= "<a href=\"/story/$sid#comments\">$s->{comment_count} comments</a> | ";
            $out .= "Score: $s->{score} | Hot: $s->{hot_score}</div></div>";
        }
    }

    if ($total_pages > 1) {
        $out .= "<div class=\"pager\">Page $page of $total_pages: ";
        my $qprefix = '/?' . (length($topic) ? "topic=$topic&amp;" : '') . "sort=$sort&amp;page=";
        for my $p (1 .. $total_pages) {
            if ($p == $page) {
                $out .= "<b>[$p]</b> ";
            } else {
                $out .= "<a href=\"$qprefix$p\">$p</a>";
            }
        }
        $out .= '</div>';
    }

    $out .= '</td>';
    $out .= _render_sidebar($db, $topic, $sort, $stats);
    $out .= '</tr></table>';
    $out .= _render_footer($stats);
    return $out;
}

sub _render_comment_nodes {
    my ($story_id, $nodes) = @_;
    my $out = '';
    for my $c (@$nodes) {
        my $cid    = $c->{id};
        my $depth  = $c->{depth} || 0;
        my $indent = ($depth > 6 ? 6 : $depth) * 22;
        my $score  = $c->{score};
        my $tag    = $c->{mod_tag} || '';
        my $bcls   = $score >= 4 ? 'badge badge-hi' : ($score <= 0 ? 'badge badge-lo' : 'badge');
        my $slabel = length($tag)
            ? "(Score:$score, " . ($SAFE_MOD_TAGS{$tag} ? $tag : escape_html($tag)) . ')'
            : "(Score:$score)";

        my $subj_h = defined($c->{subject_html}) ? $c->{subject_html} : escape_html($c->{subject});
        my $auth_h = defined($c->{author_html})  ? $c->{author_html}  : escape_html($c->{author});
        my $body_h = defined($c->{body_html})    ? $c->{body_html}    : escape_html($c->{body});
        my $date_s = defined($c->{date_str})     ? $c->{date_str}     : SlashBBS::DB::format_utc($c->{created_at});

        $out .= "<div id=\"c$cid\" class=\"comment\" style=\"margin-left:${indent}px;\">";
        $out .= "<div class=\"comment-hdr\"><span class=\"comment-subj\">$subj_h</span> ";
        $out .= "<span class=\"$bcls\">$slabel</span><br>";
        $out .= "by <b>$auth_h</b> on <span class=\"mono\">$date_s</span> <span class=\"mono\">(#$cid)</span></div>";
        $out .= "<div class=\"comment-body\">$body_h</div><div class=\"comment-ops\">Moderate: ";

        for my $pair (@MOD_BUTTONS) {
            my ($d, $t) = @$pair;
            $out .= "<form method=\"POST\" action=\"/comment/$cid/moderate\" class=\"inline-form\">";
            $out .= "<input type=\"hidden\" name=\"delta\" value=\"$d\"><input type=\"hidden\" name=\"tag\" value=\"$t\">";
            $out .= "<button type=\"submit\" class=\"mod-btn\">$d $t</button></form>";
        }

        $out .= "<details class=\"reply-details\"><summary>Reply to #$cid</summary>";
        $out .= "<form method=\"POST\" action=\"/story/$story_id/comment\" class=\"form-box\">";
        $out .= "<input type=\"hidden\" name=\"parent_id\" value=\"$cid\">";
        $out .= '<label>Author</label><input type="text" name="author" value="Anonymous Coward">';
        $out .= "<label>Subject</label><input type=\"text\" name=\"subject\" value=\"Re: $subj_h\">";
        $out .= '<label>Comment</label><textarea name="body" required></textarea>';
        $out .= '<button type="submit" class="btn-primary">Post Reply</button></form></details></div></div>';

        if ($c->{children} && @{ $c->{children} }) {
            $out .= _render_comment_nodes($story_id, $c->{children});
        }
    }
    return $out;
}

sub render_story_detail {
    my ($db, $story, $threshold) = @_;
    $threshold = 0 unless defined $threshold;
    my $sid   = $story->{id};
    my $stats = $db->stats();
    my ($tree, $total_comments, $hidden_comments) = $db->get_comment_tree($sid, $threshold);

    my $topic_h = $SlashBBS::DB::VALID_TOPICS{$story->{topic} || ''} ? $story->{topic} : escape_html($story->{topic});
    my $title_h = defined($story->{title_html})  ? $story->{title_html}  : escape_html($story->{title});
    my $auth_h  = defined($story->{author_html}) ? $story->{author_html} : escape_html($story->{author});
    my $dept_h  = defined($story->{dept_html})   ? $story->{dept_html}   : escape_html($story->{dept});
    my $body_h  = defined($story->{body_html})   ? $story->{body_html}   : escape_html($story->{body});
    my $date_s  = defined($story->{date_str})    ? $story->{date_str}    : SlashBBS::DB::format_slashdate($story->{created_at});

    my $out = $HEAD_PREFIX . $title_h . ' - SlashBBS' . $HEAD_MID;
    $out .= $MASTHEAD_HTML;
    $out .= _render_navbar($story->{topic}, 'hot', $stats);
    $out .= '<table class="layout"><tr><td class="main-col">';

    $out .= "<div class=\"story\"><div class=\"story-hdr\"><span class=\"story-topic\">$topic_h</span>$title_h</div>";
    $out .= "<div class=\"story-meta\">Posted by <b>$auth_h</b> on <span class=\"mono\">$date_s</span><br>";
    $out .= "<span class=\"story-dept\">$dept_h</span></div>";
    $out .= "<div class=\"story-body\">$body_h";
    if (defined($story->{url}) && length($story->{url}) && $story->{url} =~ m{\Ahttps?://[^\s<>"']+\z}i) {
        my $u = escape_html($story->{url});
        $out .= "<br><br><span class=\"mono\">Source URL: <a href=\"$u\" rel=\"noopener noreferrer\">$u</a></span>";
    }
    $out .= '</div><div class="story-foot"><a href="/">&laquo; Back to Frontpage</a> | ';
    $out .= "Story #$sid | Score: $story->{score} | $total_comments total comments | ";
    $out .= "<a href=\"/api/story/$sid\">JSON</a></div></div>";

    $out .= '<div id="comments" class="thresh-bar"><b>Threshold:</b> ';
    for my $th (-1 .. 5) {
        my $cls = ($th == $threshold) ? ' class="sel"' : '';
        $out .= "<a href=\"/story/$sid?threshold=$th\"$cls>$th</a>";
    }
    my $shown = $total_comments - $hidden_comments;
    $out .= " &nbsp; Showing <b>$shown</b> of <b>$total_comments</b> comments ($hidden_comments below threshold)</div>";

    $out .= "<div class=\"form-box\" style=\"margin-top:0;margin-bottom:12px;\"><b>Post a Comment to Story #$sid</b>";
    $out .= "<form method=\"POST\" action=\"/story/$sid/comment\"><input type=\"hidden\" name=\"parent_id\" value=\"0\">";
    $out .= '<label>Author</label><input type="text" name="author" value="Anonymous Coward">';
    $out .= "<label>Subject</label><input type=\"text\" name=\"subject\" value=\"Re: $title_h\">";
    $out .= '<label>Comment</label><textarea name="body" required placeholder="Add your technical insight..."></textarea>';
    $out .= '<button type="submit" class="btn-primary">Post Comment</button></form></div>';

    if (@$tree) {
        $out .= _render_comment_nodes($sid, $tree);
    } else {
        $out .= "<div class=\"comment\"><div class=\"comment-body\">No comments at threshold $threshold. Try lowering the threshold above.</div></div>";
    }

    $out .= '</td>';
    $out .= _render_sidebar($db, $story->{topic}, 'hot', $stats);
    $out .= '</tr></table>';
    $out .= _render_footer($stats);
    return $out;
}

sub render_error {
    my ($db, $status, $message) = @_;
    my $stats = $db->stats();
    my $code  = int($status);
    my $msg_h = escape_html($message);
    my $out   = $HEAD_PREFIX . "Error $status - SlashBBS" . $HEAD_MID;
    $out .= $MASTHEAD_HTML;
    $out .= _render_navbar('', 'hot', $stats);
    $out .= "<div style=\"padding:20px;\"><div class=\"story\"><div class=\"story-hdr\">HTTP $code</div>";
    $out .= "<div class=\"story-body\">$msg_h<br><br><a href=\"/\">&laquo; Return to SlashBBS Frontpage</a></div>";
    $out .= '</div></div>';
    $out .= _render_footer($stats);
    return $out;
}

1;
