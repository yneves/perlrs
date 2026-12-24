package PlanetWire::Render;

use strict;
use warnings;

use PlanetWire::XML;

sub escape_html {
    my ($s) = @_;
    return '' unless defined $s;
    return $s unless $s =~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

# Safe prose renderer: strips arbitrary tags from untrusted feeds while preserving <code> spans
sub render_safe_body {
    my ($raw) = @_;
    return '' unless defined $raw && $raw ne '';
    my $s = $raw;
    my $has_tag = (index($s, '<') >= 0) ? 1 : 0;
    if ($has_tag) {
        # Temporarily mark <code>...</code> spans
        $s =~ s{<code>(.*?)</code>}{__PW_CODE_S__$1__PW_CODE_E__}gsi;
        # Strip any other HTML tags
        $s =~ s/<[^>]+>//g;
    }
    $s = escape_html($s);
    if ($has_tag) {
        $s =~ s/__PW_CODE_S__/<code>/g;
        $s =~ s/__PW_CODE_E__/<\/code>/g;
    }
    $s =~ s/\r?\n\r?\n/<\/p><p>/g if index($s, "\n") >= 0;
    return "<p>$s</p>";
}

sub url_encode {
    my ($s) = @_;
    return '' unless defined $s;
    return $s unless $s =~ /[^A-Za-z0-9\-_.~]/;
    $s =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

sub _build_url {
    my ($feed, $filter, $item_id) = @_;
    my $qs = '';
    if (defined $feed && $feed ne '' && $feed ne 'all') {
        $qs .= 'feed=' . url_encode($feed);
    }
    if (defined $filter && $filter ne '' && $filter ne 'all') {
        $qs .= '&' if $qs ne '';
        $qs .= 'filter=' . url_encode($filter);
    }
    if (defined $item_id && $item_id > 0) {
        $qs .= '&' if $qs ne '';
        $qs .= 'item=' . int($item_id);
    }
    return $qs ne '' ? ('/?' . $qs) : '/';
}

my $COMMON_CSS = <<'CSS';
<style type="text/css">
body {
  margin: 0;
  padding: 0;
  background: #e8e8e2;
  color: #1c1c1c;
  font-family: Verdana, Geneva, Arial, Helvetica, sans-serif;
  font-size: 12px;
  line-height: 1.45;
}
a { color: #004488; text-decoration: none; }
a:hover { text-decoration: underline; color: #cc4400; }
code {
  font-family: "Courier New", Courier, monospace;
  font-size: 11px;
  background: #f0f0ea;
  border: 1px solid #dcdcd2;
  padding: 0 3px;
}
.topbar {
  background: #2b3a4a;
  color: #ffffff;
  border-bottom: 3px solid #ff6600;
  padding: 7px 12px;
}
.topbar a { color: #ffffff; }
.brand {
  font-family: Georgia, "Times New Roman", serif;
  font-size: 18px;
  font-weight: bold;
  letter-spacing: 0.4px;
}
.tagline {
  color: #c2d1e0;
  font-size: 11px;
  margin-left: 8px;
}
.rss-badge {
  display: inline-block;
  background: #ff6600;
  color: #ffffff !important;
  font-family: Verdana, Arial, sans-serif;
  font-size: 10px;
  font-weight: bold;
  padding: 1px 5px;
  border: 1px solid #cc4400;
  letter-spacing: 0.5px;
  text-decoration: none !important;
}
.rss-badge:hover { background: #e05500; }
.atom-badge {
  display: inline-block;
  background: #336699;
  color: #ffffff;
  font-size: 9px;
  font-weight: bold;
  padding: 0 4px;
  border: 1px solid #224466;
}
.rss-mini {
  display: inline-block;
  background: #ff6600;
  color: #ffffff;
  font-size: 9px;
  font-weight: bold;
  padding: 0 4px;
  border: 1px solid #cc4400;
}
.etag-pill {
  font-family: "Courier New", Courier, monospace;
  font-size: 10px;
  background: #1d2834;
  color: #a8c4df;
  border: 1px solid #455c74;
  padding: 1px 6px;
}
.pw-frame {
  width: 100%;
  border-collapse: collapse;
  background: #ffffff;
}
.sidebar {
  width: 235px;
  vertical-align: top;
  background: #f4f4f0;
  border-right: 1px solid #c8c8be;
  padding: 10px;
}
.sidebar h3 {
  margin: 10px 0 5px 0;
  padding-bottom: 3px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: #55554e;
  border-bottom: 1px solid #d4d4ca;
}
.sidebar h3:first-child { margin-top: 0; }
.nav-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.nav-list li {
  margin: 2px 0;
  padding: 3px 5px;
  border: 1px solid transparent;
}
.nav-list li.active {
  background: #ffffff;
  border: 1px solid #c5c5b8;
  border-left: 3px solid #ff6600;
}
.unread-cnt {
  font-weight: bold;
  color: #cc4400;
}
.zero-cnt {
  color: #888880;
}
.stream-pane {
  vertical-align: top;
  background: #ffffff;
  border-right: 1px solid #d4d4ca;
  padding: 0;
}
.reader-pane {
  width: 38%;
  vertical-align: top;
  background: #fcfcfa;
  padding: 12px 14px;
}
.channel-hdr {
  background: #f8f8f4;
  border-bottom: 1px solid #d4d4ca;
  padding: 9px 12px;
}
.channel-title {
  font-family: Georgia, "Times New Roman", serif;
  font-size: 16px;
  font-weight: bold;
  color: #1e2d3b;
  margin: 0;
}
.channel-desc {
  color: #5c5c54;
  font-size: 11px;
  margin-top: 2px;
}
.tabs {
  margin-top: 7px;
}
.tab {
  display: inline-block;
  padding: 2px 8px;
  margin-right: 4px;
  border: 1px solid #c8c8be;
  background: #f0f0ea;
  font-size: 11px;
  color: #2b3a4a;
}
.tab-active {
  background: #2b3a4a;
  color: #ffffff !important;
  border-color: #2b3a4a;
  font-weight: bold;
}
.item-row {
  border-bottom: 1px solid #e6e6de;
  padding: 9px 12px;
}
.item-row.selected {
  background: #fff9ee;
  border-left: 3px solid #ff6600;
}
.item-row.is-read {
  background: #fafaf7;
  color: #555550;
}
.item-row.is-read.selected {
  background: #fff9ee;
}
.item-title {
  font-size: 13px;
  margin: 0 0 3px 0;
}
.item-unread-title {
  font-weight: bold;
  color: #003366;
}
.item-read-title {
  font-weight: normal;
  color: #445566;
}
.item-meta {
  font-size: 11px;
  color: #66665e;
  margin-bottom: 4px;
}
.item-excerpt {
  font-size: 12px;
  color: #2a2a26;
  margin: 4px 0 6px 0;
}
.item-excerpt p { margin: 0; }
.inline-form {
  display: inline;
  margin: 0 4px 0 0;
}
.btn {
  font-family: Verdana, Arial, sans-serif;
  font-size: 10px;
  padding: 2px 6px;
  background: #f0f0ea;
  border: 1px solid #b8b8ae;
  color: #222220;
  cursor: pointer;
}
.btn:hover { background: #e4e4dc; border-color: #88887e; }
.btn-star-on {
  background: #fff2cc;
  border-color: #d69e00;
  color: #7a5200;
  font-weight: bold;
}
.btn-primary {
  background: #ff6600;
  border: 1px solid #cc4400;
  color: #ffffff;
  font-weight: bold;
  padding: 3px 8px;
}
.cat-tag {
  display: inline-block;
  font-size: 10px;
  background: #eeeee6;
  border: 1px solid #d4d4c8;
  color: #4a4a42;
  padding: 0 4px;
  margin-right: 3px;
}
.ingest-box {
  margin-top: 10px;
  padding: 7px;
  background: #ecece4;
  border: 1px solid #d0d0c4;
}
.ingest-box textarea {
  width: 96%;
  height: 68px;
  font-family: "Courier New", Courier, monospace;
  font-size: 10px;
  border: 1px solid #b8b8ae;
}
.reader-meta {
  background: #f4f4ee;
  border: 1px solid #dcdcd0;
  padding: 7px 9px;
  margin: 8px 0 10px 0;
  font-size: 11px;
  color: #44443c;
}
.reader-body {
  font-family: Georgia, "Times New Roman", serif;
  font-size: 14px;
  line-height: 1.55;
  color: #1a1a18;
}
.footer {
  background: #f0f0ea;
  border-top: 1px solid #c8c8be;
  padding: 6px 12px;
  font-size: 10px;
  color: #66665e;
}
</style>
CSS

sub _common_css {
    return $COMMON_CSS;
}

sub _render_topbar {
    my ($stats) = @_;
    my $etag = escape_html($stats->{etag});
    return qq{<table class="topbar" width="100%" cellspacing="0" cellpadding="0"><tr>
  <td>
    <a href="/" class="brand">PlanetWire</a>
    <span class="tagline">Bloglines-Style RSS 2.0 &amp; Atom Aggregator</span>
  </td>
  <td align="right" nowrap="nowrap">
    <span style="font-size:11px;color:#d6e2ee;margin-right:8px;">$stats->{feeds} feeds &middot; $stats->{items} items &middot; <b>$stats->{unread} unread</b></span>
    <span class="etag-pill">ETag: $etag</span>
    &nbsp;<a class="rss-badge" href="/planet.xml">XML</a>
    &nbsp;<a class="rss-badge" href="/subscriptions.opml">OPML</a>
  </td>
</tr></table>\n};
}

sub _render_sidebar {
    my ($feeds, $stats, $active_feed, $active_filter) = @_;
    $active_feed   = defined $active_feed   ? $active_feed   : '';
    $active_filter = defined $active_filter ? $active_filter : 'all';

    my $all_cls    = ($active_feed eq '' && $active_filter eq 'all')     ? ' class="active"' : '';
    my $unread_cls = ($active_feed eq '' && $active_filter eq 'unread')  ? ' class="active"' : '';
    my $star_cls   = ($active_feed eq '' && $active_filter eq 'starred') ? ' class="active"' : '';

    my $u_span = $stats->{unread} > 0
        ? qq{<span class="unread-cnt">($stats->{unread})</span>}
        : qq{<span class="zero-cnt">(0)</span>};

    my $html = qq{<td class="sidebar">\n}
             . qq{  <h3>Views</h3>\n}
             . qq{  <ul class="nav-list">\n}
             . qq{    <li$all_cls><a href="/"><b>All Subscriptions</b></a> $u_span</li>\n}
             . qq{    <li$unread_cls><a href="/?filter=unread">Unread Only</a> $u_span</li>\n}
             . qq{    <li$star_cls><a href="/?filter=starred">&#9733; Starred</a> <span class="zero-cnt">($stats->{starred})</span></li>\n}
             . qq{  </ul>\n}
             . qq{  <h3>Subscriptions ($stats->{feeds})</h3>\n}
             . qq{  <ul class="nav-list">\n};

    for my $f (@$feeds) {
        my $is_active = ($active_feed ne '' && ($active_feed eq $f->{slug} || $active_feed eq "$f->{id}"));
        my $cls   = $is_active ? ' class="active"' : '';
        my $href  = _build_url($f->{slug}, $active_filter, undef);
        my $title = escape_html($f->{title});
        my $badge = ($f->{format} eq 'atom')
            ? qq{<span class="atom-badge">ATOM</span>}
            : qq{<span class="rss-mini">RSS</span>};
        my $cnt = ($f->{unread_count} > 0)
            ? qq{<span class="unread-cnt">($f->{unread_count})</span>}
            : qq{<span class="zero-cnt">(0)</span>};
        my $link_html = ($f->{unread_count} > 0) ? "<b>$title</b>" : $title;
        $html .= qq{    <li$cls>$badge <a href="$href">$link_html</a> $cnt</li>\n};
    }

    $html .= qq{  </ul>\n}
           . qq{  <h3>Syndication &amp; API</h3>\n}
           . qq{  <div style="line-height:1.9;">\n}
           . qq{    <a class="rss-badge" href="/planet.xml">RSS 2.0</a> <a href="/planet.xml">/planet.xml</a><br/>\n}
           . qq{    <a class="rss-badge" href="/subscriptions.opml">OPML</a> <a href="/subscriptions.opml">/subscriptions.opml</a><br/>\n}
           . qq{    <a href="/api/feeds">/api/feeds</a> &middot; <a href="/api/items">/api/items</a> &middot; <a href="/health">/health</a>\n}
           . qq{  </div>\n}
           . qq{  <div class="ingest-box">\n}
           . qq{    <div style="font-weight:bold;font-size:11px;margin-bottom:4px;">Ingest RSS / Atom XML</div>\n}
           . qq{    <form method="POST" action="/ingest">\n}
           . qq{      <input type="hidden" name="redirect" value="1"/>\n}
           . qq{      <textarea name="xml" placeholder="&lt;rss version=&quot;2.0&quot;&gt;...&lt;/rss&gt;"></textarea><br/>\n}
           . qq{      <button type="submit" class="btn btn-primary" style="margin-top:4px;">Ingest Feed</button>\n}
           . qq{    </form>\n}
           . qq{  </div>\n}
           . qq{</td>\n};

    return $html;
}

sub render_home {
    my (%args) = @_;
    my $feeds         = $args{feeds} || [];
    my $items         = $args{items} || [];
    my $stats         = $args{stats} || {};
    my $active_feed   = $args{active_feed}; # hashref or undef
    my $active_filter = $args{filter} || 'all';
    my $selected_item = $args{selected_item}; # hashref or undef

    my $feed_slug = $active_feed ? $active_feed->{slug} : '';
    if (!$selected_item && @$items) {
        $selected_item = $items->[0];
    }

    my $chan_title = $active_feed ? $active_feed->{title} : 'All Subscribed Feeds';
    my $chan_desc  = $active_feed ? $active_feed->{description} : 'Unified chronological wire across all RSS 2.0 & Atom subscriptions';
    my $chan_site  = $active_feed ? $active_feed->{site_url} : '';

    my $self_url   = _build_url($feed_slug, $active_filter, $selected_item ? $selected_item->{id} : undef);
    my $redir_esc  = escape_html($self_url);
    my $ctitle_esc = escape_html($chan_title);

    my $out = qq{<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n}
            . qq{<html>\n<head>\n<meta http-equiv="Content-Type" content="text/html; charset=utf-8">\n}
            . '<title>PlanetWire &mdash; ' . $ctitle_esc . "</title>\n"
            . qq{<link rel="alternate" type="application/rss+xml" title="PlanetWire RSS 2.0" href="/planet.xml">\n}
            . $COMMON_CSS
            . qq{</head>\n<body>\n}
            . _render_topbar($stats)
            . qq{<table class="pw-frame" cellspacing="0" cellpadding="0"><tr>\n}
            . _render_sidebar($feeds, $stats, $feed_slug, $active_filter)
            # Pane 2: Stream / Article Index
            . qq{<td class="stream-pane">\n}
            . qq{  <div class="channel-hdr">\n}
            . '    <div class="channel-title">' . $ctitle_esc;

    if (defined($chan_site) && $chan_site =~ m{\Ahttps?://[^\s<>"']+\z}i) {
        $out .= ' <span style="font-size:11px;font-weight:normal;">[<a href="' . escape_html($chan_site) . '" target="_blank" rel="noopener noreferrer">site</a>]</span>';
    }
    $out .= "</div>\n"
          . '    <div class="channel-desc">' . escape_html($chan_desc) . "</div>\n";

    my $tab_all    = _build_url($feed_slug, 'all',     undef);
    my $tab_unread = _build_url($feed_slug, 'unread',  undef);
    my $tab_star   = _build_url($feed_slug, 'starred', undef);
    my $c_all      = ($active_filter eq 'all')     ? 'tab tab-active' : 'tab';
    my $c_unread   = ($active_filter eq 'unread')  ? 'tab tab-active' : 'tab';
    my $c_star     = ($active_filter eq 'starred') ? 'tab tab-active' : 'tab';
    my $shown_cnt  = scalar(@$items);

    $out .= qq{    <div class="tabs">\n}
          . qq{      <a class="$c_all" href="$tab_all">All</a>\n}
          . qq{      <a class="$c_unread" href="$tab_unread">Unread</a>\n}
          . qq{      <a class="$c_star" href="$tab_star">&#9733; Starred</a>\n}
          . qq{      <span style="margin-left:8px;font-size:11px;color:#66665e;">Showing <b>$shown_cnt</b> items</span>\n}
          . qq{    </div>\n}
          . qq{  </div>\n};

    if (!@$items) {
        $out .= qq{  <div style="padding:24px 16px;color:#66665e;">No articles match this filter. Try switching to <a href="$tab_all">All</a>.</div>\n};
    } else {
        my $sel_prefix = _build_url($feed_slug, $active_filter, undef);
        $sel_prefix .= ($sel_prefix eq '/') ? '?item=' : '&item=';
        for my $it (@$items) {
            my $is_sel   = ($selected_item && $selected_item->{id} == $it->{id}) ? 1 : 0;
            my $row_cls  = 'item-row' . ($it->{read} ? ' is-read' : '') . ($is_sel ? ' selected' : '');
            my $ttl_cls  = $it->{read} ? 'item-read-title' : 'item-unread-title';
            my $sel_href = $sel_prefix . $it->{id};
            my $pub_utc  = PlanetWire::XML::format_utc($it->{published_at});
            my $title    = escape_html($it->{title});
            my $fname    = escape_html($it->{feed_title});
            my $author   = escape_html($it->{author} || $it->{feed_title});
            my $excerpt  = render_safe_body($it->{summary} ne '' ? $it->{summary} : $it->{content});
            my $read_lbl = $it->{read} ? 'Mark Unread' : 'Mark Read';
            my $star_lbl = $it->{starred} ? '&#9733; Starred' : '&#9734; Star';
            my $star_cls = $it->{starred} ? 'btn btn-star-on' : 'btn';

            $out .= qq{  <div class="$row_cls">\n}
                  . qq{    <div class="item-title"><a class="$ttl_cls" href="$sel_href">$title</a> &nbsp;<span style="font-size:10px;">[<a href="/item/$it->{id}">permalink</a>]</span></div>\n}
                  . qq{    <div class="item-meta"><b>$fname</b> &middot; by $author &middot; $pub_utc};
            if ($it->{categories} && @{ $it->{categories} }) {
                $out .= ' &middot; ';
                for my $cat (@{ $it->{categories} }) {
                    $out .= '<span class="cat-tag">' . escape_html($cat) . '</span>';
                }
            }
            $out .= "</div>\n"
                  . qq{    <div class="item-excerpt">$excerpt</div>\n}
                  . qq{    <div>\n}
                  . qq{      <form class="inline-form" method="POST" action="/item/$it->{id}/read"><input type="hidden" name="redirect" value="$redir_esc"/><button type="submit" class="btn">$read_lbl</button></form>\n}
                  . qq{      <form class="inline-form" method="POST" action="/item/$it->{id}/star"><input type="hidden" name="redirect" value="$redir_esc"/><button type="submit" class="$star_cls">$star_lbl</button></form>\n}
                  . qq{    </div>\n}
                  . qq{  </div>\n};
        }
    }
    $out .= qq{</td>\n}
          # Pane 3: Selected Article Reader
          . qq{<td class="reader-pane">\n};

    if ($selected_item) {
        my $it       = $selected_item;
        my $title    = escape_html($it->{title});
        my $fname    = escape_html($it->{feed_title});
        my $author   = escape_html($it->{author} || $it->{feed_title});
        my $pub_utc  = PlanetWire::XML::format_utc($it->{published_at});
        my $link     = escape_html($it->{link});
        my $body     = render_safe_body($it->{content} ne '' ? $it->{content} : $it->{summary});
        my $read_lbl = $it->{read} ? 'Mark Unread' : 'Mark Read';
        my $star_lbl = $it->{starred} ? '&#9733; Starred' : '&#9734; Star';
        my $star_cls = $it->{starred} ? 'btn btn-star-on' : 'btn';
        my $fhref    = _build_url($it->{feed_slug}, 'all', undef);

        $out .= qq{  <div style="font-size:10px;text-transform:uppercase;color:#66665e;letter-spacing:0.6px;margin-bottom:4px;">Reading Pane &middot; Item #$it->{id}</div>\n}
              . qq{  <h2 style="font-family:Georgia,serif;font-size:18px;margin:0 0 6px 0;color:#1c2b39;">$title</h2>\n}
              . qq{  <div class="reader-meta">\n}
              . qq{    <b>Channel:</b> <a href="$fhref">$fname</a><br/>\n}
              . qq{    <b>Author:</b> $author &middot; <b>Published:</b> $pub_utc<br/>\n}
              . qq{    <b>Hash64:</b> <code>$it->{hash}</code> &middot; <b>Bits:</b> <code>read=$it->{read} star=$it->{starred}</code>\n}
              . qq{  </div>\n}
              . qq{  <div style="margin-bottom:10px;">\n}
              . qq{    <form class="inline-form" method="POST" action="/item/$it->{id}/read"><input type="hidden" name="redirect" value="$redir_esc"/><button type="submit" class="btn">$read_lbl</button></form>\n}
              . qq{    <form class="inline-form" method="POST" action="/item/$it->{id}/star"><input type="hidden" name="redirect" value="$redir_esc"/><button type="submit" class="$star_cls">$star_lbl</button></form>\n}
              . qq{    <a class="btn" href="/item/$it->{id}">Standalone View</a>\n};
        if (defined($it->{link}) && $it->{link} =~ m{\Ahttps?://[^\s<>"']+\z}i) {
            $out .= qq{    <a class="btn" href="$link" target="_blank" rel="noopener noreferrer">Original Source &raquo;</a>\n};
        }
        $out .= qq{  </div>\n}
              . qq{  <div class="reader-body">$body</div>\n};
    } else {
        $out .= qq{  <div style="color:#66665e;padding:20px 0;">Select an article from the stream to read it here.</div>\n};
    }
    $out .= qq{</td>\n}
          . qq{</tr></table>\n}
          . qq{<div class="footer">PlanetWire &middot; Zero-Dependency Classic Perl 5 Aggregator &middot; Binary Store (wire.bin) + vec() Bitsets (state.bit: $stats->{read_bytes}B read / $stats->{star_bytes}B star) &middot; HTTP/1.1 Keep-Alive + ETag/304</div>\n}
          . qq{</body>\n</html>\n};

    return $out;
}

sub render_item_page {
    my (%args) = @_;
    my $feeds = $args{feeds} || [];
    my $stats = $args{stats} || {};
    my $it    = $args{item};

    my $title    = escape_html($it->{title});
    my $fname    = escape_html($it->{feed_title});
    my $author   = escape_html($it->{author} || $it->{feed_title});
    my $pub_utc  = PlanetWire::XML::format_utc($it->{published_at});
    my $ing_utc  = PlanetWire::XML::format_utc($it->{ingested_at});
    my $guid     = escape_html($it->{guid});
    my $link     = escape_html($it->{link});
    my $body     = render_safe_body($it->{content} ne '' ? $it->{content} : $it->{summary});
    my $read_lbl = $it->{read} ? 'Mark Unread' : 'Mark Read';
    my $star_lbl = $it->{starred} ? '&#9733; Starred' : '&#9734; Star';
    my $star_cls = $it->{starred} ? 'btn btn-star-on' : 'btn';
    my $redir    = "/item/$it->{id}";
    my $fhref    = _build_url($it->{feed_slug}, 'all', undef);

    my $out = qq{<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n}
            . qq{<html>\n<head>\n<meta http-equiv="Content-Type" content="text/html; charset=utf-8">\n}
            . qq{<title>$title &mdash; PlanetWire</title>\n}
            . $COMMON_CSS
            . qq{</head>\n<body>\n}
            . _render_topbar($stats)
            . qq{<table class="pw-frame" cellspacing="0" cellpadding="0"><tr>\n}
            . _render_sidebar($feeds, $stats, $it->{feed_slug}, 'all')
            . qq{<td style="vertical-align:top;padding:16px 22px;background:#ffffff;">\n}
            . qq{  <div style="margin-bottom:10px;font-size:11px;"><a href="/">&laquo; Back to All Feeds</a> &middot; <a href="$fhref">More from $fname</a></div>\n}
            . qq{  <h1 style="font-family:Georgia,serif;font-size:22px;margin:0 0 8px 0;color:#1c2b39;">$title</h1>\n}
            . qq{  <div class="reader-meta">\n}
            . qq{    <b>Channel:</b> <a href="$fhref">$fname</a> &middot; <b>Author:</b> $author<br/>\n}
            . qq{    <b>Published:</b> $pub_utc &middot; <b>Ingested:</b> $ing_utc<br/>\n}
            . qq{    <b>GUID:</b> <code>$guid</code> &middot; <b>Content Hash64:</b> <code>$it->{hash}</code> &middot; <b>vec() state:</b> <code>read=$it->{read} star=$it->{starred}</code>\n}
            . qq{  </div>\n}
            . qq{  <div style="margin-bottom:14px;">\n}
            . qq{    <form class="inline-form" method="POST" action="/item/$it->{id}/read"><input type="hidden" name="redirect" value="$redir"/><button type="submit" class="btn">$read_lbl</button></form>\n}
            . qq{    <form class="inline-form" method="POST" action="/item/$it->{id}/star"><input type="hidden" name="redirect" value="$redir"/><button type="submit" class="$star_cls">$star_lbl</button></form>\n};
    if (defined($it->{link}) && $it->{link} =~ m{\Ahttps?://[^\s<>"']+\z}i) {
        $out .= qq{    <a class="btn" href="$link" target="_blank" rel="noopener noreferrer">Open Original Article &raquo;</a>\n};
    }
    $out .= qq{  </div>\n}
          . qq{  <div class="reader-body">$body</div>\n}
          . qq{</td>\n</tr></table>\n}
          . qq{<div class="footer">PlanetWire &middot; Item #$it->{id} &middot; Content-Addressed Store</div>\n}
          . qq{</body>\n</html>\n};

    return $out;
}

1;
