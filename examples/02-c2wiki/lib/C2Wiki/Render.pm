package C2Wiki::Render;

use strict;
use warnings;
use C2Wiki::HTTP;

# Authentic Year-2000 Ward Cunningham C2 / UseModWiki SSR HTML Renderer.
# Warm cream paper (#fffff8 / #ffffff), cobalt (#0000cc) & visited (#660099) links,
# dotted ? create-page links for missing WikiWords, crisp diff tables, BM25 cards.

my %MARKUP_CACHE;
my $MARKUP_CACHE_EPOCH = -1;
my $MARKUP_CACHE_MAX   = 256;

sub clear_markup_cache {
    %MARKUP_CACHE = ();
    $MARKUP_CACHE_EPOCH = -1;
}

sub esc_html {
    my ($s) = @_;
    return '' unless defined $s;
    return $s if $s !~ /[&<>"']/;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

my $STYLESHEET = <<'CSS';
<style>
  body {
    margin: 0;
    padding: 18px 16px 40px 16px;
    background: #fffff8;
    color: #1c1b18;
    font-family: Georgia, "Times New Roman", Times, serif;
    font-size: 16px;
    line-height: 1.58;
  }
  .sheet {
    max-width: 920px;
    margin: 0 auto;
    background: #ffffff;
    border: 1px solid #d8d4c5;
    padding: 22px 28px 26px 28px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
  }
  a { color: #0000cc; text-decoration: underline; }
  a:visited { color: #660099; }
  a:hover { color: #cc0000; }
  .wiki-missing { color: #44423a; }
  a.wiki-create {
    color: #b33000;
    text-decoration: none;
    border-bottom: 1px dotted #b33000;
    font-weight: bold;
    margin-left: 1px;
    padding: 0 1px;
  }
  a.wiki-create:hover { background: #fff0e6; }
  .topbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    border-bottom: 2px solid #d8d4c5;
    padding-bottom: 10px;
    margin-bottom: 18px;
  }
  .brand {
    font-size: 14px;
    font-family: Verdana, Geneva, Arial, sans-serif;
    color: #5a5648;
  }
  .brand a { font-weight: bold; text-decoration: none; }
  .nav {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .search-inline {
    display: inline-flex;
    gap: 4px;
    margin-left: 6px;
  }
  .search-inline input[type="text"] {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    padding: 3px 6px;
    border: 1px solid #aba695;
    background: #fffff8;
    width: 170px;
  }
  .search-inline button, .btn {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    padding: 3px 10px;
    background: #f2efe4;
    border: 1px solid #999482;
    color: #1c1b18;
    cursor: pointer;
    text-decoration: none;
  }
  .btn:hover, .search-inline button:hover { background: #e8e3d2; }
  .btn-primary {
    background: #0000cc;
    border-color: #000099;
    color: #ffffff;
    font-weight: bold;
  }
  .btn-primary:hover { background: #000099; color: #ffffff; }
  h1.page-title {
    margin: 0 0 6px 0;
    font-size: 28px;
    font-weight: normal;
    letter-spacing: -0.01em;
    color: #111111;
  }
  h1.page-title a { text-decoration: none; color: #0000cc; }
  .page-actions {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    color: #666256;
    margin-bottom: 16px;
    padding-bottom: 8px;
    border-bottom: 1px dotted #d8d4c5;
  }
  .wiki-body h1 { font-size: 22px; margin: 18px 0 8px 0; border-bottom: 1px solid #e5e1d3; padding-bottom: 3px; }
  .wiki-body h2 { font-size: 18px; margin: 18px 0 8px 0; border-bottom: 1px solid #ece8dc; padding-bottom: 2px; color: #2a2820; }
  .wiki-body h3 { font-size: 16px; margin: 14px 0 6px 0; color: #3a372c; }
  .wiki-body p { margin: 0 0 12px 0; }
  .wiki-body ul, .wiki-body ol { margin: 6px 0 14px 24px; padding: 0; }
  .wiki-body li { margin-bottom: 4px; }
  .wiki-body hr { border: 0; border-top: 1px solid #c9c4b2; margin: 18px 0; }
  .wiki-body blockquote {
    margin: 12px 0 14px 0;
    padding: 8px 14px;
    background: #faf8ee;
    border-left: 3px solid #9c957d;
    font-style: italic;
    color: #36332a;
  }
  .wiki-body pre.code, pre.code {
    background: #f8f7ef;
    border: 1px solid #ddd8c8;
    padding: 10px 12px;
    overflow-x: auto;
    font-family: "Courier New", Courier, monospace;
    font-size: 13px;
    line-height: 1.45;
    margin: 12px 0 14px 0;
  }
  code {
    font-family: "Courier New", Courier, monospace;
    font-size: 0.9em;
    background: #f4f2e8;
    padding: 1px 4px;
    border-radius: 2px;
  }
  .backlinks-box {
    margin-top: 24px;
    padding: 10px 14px;
    background: #fcfbf4;
    border: 1px solid #e2decb;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
  }
  .backlinks-box strong { color: #4c483b; }
  .footer {
    margin-top: 22px;
    padding-top: 10px;
    border-top: 1px solid #d8d4c5;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 11px;
    color: #6b6759;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 8px;
  }
  .editor-form label {
    display: block;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    font-weight: bold;
    margin: 10px 0 4px 0;
    color: #3d3a30;
  }
  .editor-form textarea {
    width: 100%;
    box-sizing: border-box;
    min-height: 360px;
    font-family: "Courier New", Courier, monospace;
    font-size: 14px;
    line-height: 1.45;
    padding: 10px;
    border: 1px solid #999482;
    background: #fffff8;
  }
  .editor-form input[type="text"] {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 13px;
    padding: 5px 8px;
    border: 1px solid #999482;
    background: #fffff8;
    width: 260px;
    max-width: 100%;
  }
  .form-row {
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
    margin-top: 8px;
  }
  .notice {
    padding: 10px 12px;
    background: #fff9db;
    border: 1px solid #e2c973;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 13px;
    margin-bottom: 14px;
  }
  table.ledger {
    width: 100%;
    border-collapse: collapse;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    margin-top: 10px;
  }
  table.ledger th, table.ledger td {
    border: 1px solid #dedad0;
    padding: 6px 8px;
    text-align: left;
    vertical-align: top;
  }
  table.ledger th {
    background: #f4f1e4;
    color: #3c392f;
    font-weight: bold;
  }
  table.ledger tr:nth-child(even) td { background: #fcfbf6; }
  .badge {
    display: inline-block;
    font-family: "Courier New", Courier, monospace;
    font-size: 11px;
    padding: 1px 5px;
    border: 1px solid #ccc6b4;
    background: #f5f2e6;
    color: #464236;
  }
  table.diff-table {
    width: 100%;
    border-collapse: collapse;
    font-family: "Courier New", Courier, monospace;
    font-size: 12px;
    margin-top: 12px;
    table-layout: fixed;
  }
  table.diff-table th {
    background: #f2efe2;
    border: 1px solid #d4cfc0;
    padding: 6px 8px;
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    text-align: left;
  }
  table.diff-table td {
    border: 1px solid #e5e1d5;
    padding: 2px 6px;
    white-space: pre-wrap;
    word-break: break-word;
    vertical-align: top;
  }
  td.ln {
    width: 38px;
    text-align: right;
    color: #888373;
    background: #faf9f2;
    user-select: none;
  }
  tr.diff-add td.new-cell { background: #e6ffec; }
  tr.diff-del td.old-cell { background: #ffebe9; }
  tr.diff-change td.old-cell { background: #ffebe9; }
  tr.diff-change td.new-cell { background: #e6ffec; }
  tr.diff-skip td {
    background: #f0eee4;
    color: #6b6658;
    font-style: italic;
    text-align: center;
  }
  .diff-summary {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 12px;
    margin: 8px 0;
  }
  .stat-add { color: #116329; font-weight: bold; }
  .stat-del { color: #cf222e; font-weight: bold; }
  .search-card {
    border: 1px solid #dfdace;
    background: #fffffb;
    padding: 10px 14px;
    margin-bottom: 12px;
  }
  .search-card-hdr {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px;
  }
  .search-card-title { font-size: 17px; font-weight: bold; }
  .search-score {
    font-family: "Courier New", Courier, monospace;
    font-size: 12px;
    color: #2f5e2e;
    background: #eef8ee;
    border: 1px solid #c3dfc3;
    padding: 1px 6px;
  }
  .search-snippet {
    margin: 6px 0 4px 0;
    font-size: 14px;
    color: #2f2d27;
  }
  .search-meta {
    font-family: Verdana, Geneva, Arial, sans-serif;
    font-size: 11px;
    color: #6b6658;
  }
  mark {
    background: #fff2a8;
    color: #111111;
    padding: 0 2px;
  }
</style>
CSS

my $LAYOUT_HEAD_1 = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>";
my $LAYOUT_HEAD_2 = " &mdash; C2Wiki</title>\n" . $STYLESHEET . "\n</head>\n<body>\n  <div class=\"sheet\">\n    <div class=\"topbar\">\n      <div class=\"brand\">\n        <a href=\"/wiki/FrontPage\">C2Wiki</a> &middot; Classic Perl 5 Hypertext\n      </div>\n      <div class=\"nav\">\n        <a href=\"/wiki/FrontPage\">FrontPage</a>\n        <a href=\"/recent\">RecentChanges</a>\n        <a href=\"/wiki/SandBox\">SandBox</a>\n        <a href=\"/search\">Search</a>\n        <form class=\"search-inline\" method=\"GET\" action=\"/search\">\n          <input type=\"text\" name=\"q\" value=\"";
my $LAYOUT_HEAD_3 = "\" placeholder=\"BM25 search...\">\n          <button type=\"submit\">Find</button>\n        </form>\n      </div>\n    </div>\n";
my $LAYOUT_FOOT_1 = "\n    <div class=\"footer\">\n      <div>C2Wiki &middot; Zero-Dependency Perl 5 &middot; Okapi BM25 + Binary Revlog + LCS Diff</div>\n      <div>";
my $LAYOUT_FOOT_2 = " indexed terms</div>\n    </div>\n  </div>\n</body>\n</html>\n";

sub _layout {
    my (%opts) = @_;
    my $title   = esc_html($opts{title} || 'C2Wiki');
    my $content = $opts{content} || '';
    my $stats   = $opts{stats} || {};
    my $q_val   = esc_html(defined $opts{query} ? $opts{query} : '');

    my $pages_n = $stats->{pages}     || 0;
    my $revs_n  = $stats->{revisions} || 0;
    my $terms_n = $stats->{terms}     || 0;

    return $LAYOUT_HEAD_1 . $title . $LAYOUT_HEAD_2 . $q_val . $LAYOUT_HEAD_3
         . $content
         . $LAYOUT_FOOT_1 . $pages_n . ' pages &middot; ' . $revs_n . ' revisions &middot; ' . $terms_n . $LAYOUT_FOOT_2;
}

sub render_markup_cached {
    my ($title, $rev_id, $epoch, $text, $exists_cb) = @_;
    if (defined $epoch && $epoch != $MARKUP_CACHE_EPOCH) {
        %MARKUP_CACHE = ();
        $MARKUP_CACHE_EPOCH = $epoch;
    }
    my $key = $title . "\x00" . $rev_id . "\x00" . $epoch;
    my $cached = $MARKUP_CACHE{$key};
    return $cached if defined $cached;

    my $html = render_markup($text, $exists_cb);
    if (scalar(keys %MARKUP_CACHE) >= $MARKUP_CACHE_MAX) {
        %MARKUP_CACHE = ();
    }
    $MARKUP_CACHE{$key} = $html;
    return $html;
}

sub render_markup {
    my ($text, $exists_cb) = @_;
    return '' unless defined $text && length($text) > 0;
    $exists_cb ||= sub { 0 };

    my $norm = $text;
    $norm =~ s/\r\n/\n/g if index($norm, "\r") >= 0;
    my @lines = split /\n/, $norm;

    my $out      = '';
    my $in_code  = 0;
    my $in_ul    = 0;
    my $in_ol    = 0;
    my $code_buf = '';
    my $has_code = 0;
    my $para_buf = '';
    my $has_para = 0;

    my $flush_para = sub {
        return unless $has_para;
        chop($para_buf);
        my $rendered = _render_inline($para_buf, $exists_cb);
        $para_buf = '';
        $has_para = 0;
        $rendered =~ s/\n/<br>\n/g if index($rendered, "\n") >= 0;
        $out .= "<p>$rendered</p>\n";
    };

    my $close_lists = sub {
        if ($in_ul) { $out .= "</ul>\n"; $in_ul = 0; }
        if ($in_ol) { $out .= "</ol>\n"; $in_ol = 0; }
    };

    my $flush_code = sub {
        return unless $has_code;
        chop($code_buf);
        my $raw = esc_html($code_buf);
        $code_buf = '';
        $has_code = 0;
        $out .= "<pre class=\"code\">$raw</pre>\n";
    };

    for my $line (@lines) {
        if ($in_code) {
            if ($line =~ /^\}\}\}\s*$/) {
                $in_code = 0;
                $flush_code->();
            } else {
                $code_buf .= $line . "\n";
                $has_code = 1;
            }
            next;
        }

        if ($line =~ /^\{\{\{\s*$/) {
            $flush_para->();
            $close_lists->();
            $flush_code->();
            $in_code = 1;
            next;
        }

        # Indented code block (2+ spaces)
        if ($line =~ /^  (.*)$/) {
            my $code_line = $1;
            $flush_para->();
            $close_lists->();
            $code_buf .= $code_line . "\n";
            $has_code = 1;
            next;
        } else {
            $flush_code->();
        }

        if ($line =~ /^\s*$/) {
            $flush_para->();
            $close_lists->();
            next;
        }

        if ($line =~ /^----+\s*$/) {
            $flush_para->();
            $close_lists->();
            $out .= "<hr>\n";
            next;
        }

        if ($line =~ /^(={1,3})\s*(.+?)\s*=*\s*$/) {
            my ($eqs, $htext) = ($1, $2);
            $flush_para->();
            $close_lists->();
            my $lvl = length($eqs);
            my $h = _render_inline($htext, $exists_cb);
            $out .= "<h$lvl>$h</h$lvl>\n";
            next;
        }

        if ($line =~ /^>\s?(.*)$/) {
            my $qtext = $1;
            $flush_para->();
            $close_lists->();
            my $q = _render_inline($qtext, $exists_cb);
            $out .= "<blockquote>$q</blockquote>\n";
            next;
        }

        if ($line =~ /^\*\s+(.*)$/) {
            my $item = $1;
            $flush_para->();
            if ($in_ol) { $out .= "</ol>\n"; $in_ol = 0; }
            if (!$in_ul) { $out .= "<ul>\n"; $in_ul = 1; }
            $out .= "<li>" . _render_inline($item, $exists_cb) . "</li>\n";
            next;
        }

        if ($line =~ /^(?:#|\d+\.)\s+(.*)$/) {
            my $item = $1;
            $flush_para->();
            if ($in_ul) { $out .= "</ul>\n"; $in_ul = 0; }
            if (!$in_ol) { $out .= "<ol>\n"; $in_ol = 1; }
            $out .= "<li>" . _render_inline($item, $exists_cb) . "</li>\n";
            next;
        }

        $close_lists->();
        $para_buf .= $line . "\n";
        $has_para = 1;
    }

    $flush_code->();
    $flush_para->();
    $close_lists->();

    chop($out) if length($out);
    return $out;
}

sub _render_inline {
    my ($raw, $exists_cb) = @_;
    my $s = esc_html($raw);

    # Extract inline `code` spans into placeholders so WikiWords/markup inside code stay literal
    my @tokens;
    if (index($s, '`') >= 0) {
        $s =~ s/`([^`]+)`/do {
            my $idx = scalar(@tokens);
            push @tokens, "<code>$1<\/code>";
            "\x00TOK${idx}\x00";
        }/eg;
    }

    if (index($s, 'http') >= 0) {
        # External bracketed links [https://example.com Label]
        $s =~ s/\[(https?:\/\/[^\s\]]+)\s+([^\]]+)\]/do {
            my $idx = scalar(@tokens);
            push @tokens, "<a href=\"$1\" rel=\"nofollow\">$2<\/a>";
            "\x00TOK${idx}\x00";
        }/eg;

        # Bare external URLs (stop before whitespace or escaped HTML entity delimiters)
        $s =~ s/(https?:\/\/(?:(?!&lt;|&gt;|&quot;|&#39;)\S)+)/do {
            my $idx = scalar(@tokens);
            push @tokens, "<a href=\"$1\" rel=\"nofollow\">$1<\/a>";
            "\x00TOK${idx}\x00";
        }/eg;
    }

    # Bold '''...''' and italic ''...'' (note apostrophes were escaped to &#39;)
    if (index($s, '&#39;&#39;') >= 0) {
        $s =~ s/&#39;&#39;&#39;(.+?)&#39;&#39;&#39;/<strong>$1<\/strong>/g;
        $s =~ s/&#39;&#39;(.+?)&#39;&#39;/<em>$1<\/em>/g;
    }

    # CamelCase WikiWords (avoid matching inside HTML tags via tag-splitting)
    if ($s =~ /[A-Z][a-z0-9]+[A-Z]/) {
        my $out = '';
        for my $part (split /(<[^>]+>|\x00TOK\d+\x00)/, $s) {
            if (length($part) > 0 && substr($part, 0, 1) ne '<' && substr($part, 0, 4) ne "\x00TOK") {
                $part =~ s/(?<![A-Za-z0-9_\/])([A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*)(?![A-Za-z0-9_])/
                    _format_wikiword($1, $exists_cb)
                /eg;
            }
            $out .= $part;
        }
        $s = $out;
    }

    # Restore placeholders
    if (@tokens) {
        $s =~ s/\x00TOK(\d+)\x00/$tokens[$1]/eg;
    }
    return $s;
}

sub _format_wikiword {
    my ($word, $exists_cb) = @_;
    my $enc = C2Wiki::HTTP::url_encode($word);
    if ($exists_cb->($word)) {
        return "<a class=\"wiki-link\" href=\"/wiki/$enc\">$word</a>";
    }
    return "<span class=\"wiki-missing\">$word<a class=\"wiki-create\" href=\"/edit/$enc\" title=\"Create $word\">?</a></span>";
}

sub render_page {
    my ($page, $html_body, $backlinks, $stats) = @_;
    my $title   = $page->{title};
    my $t_esc   = esc_html($title);
    my $t_enc   = C2Wiki::HTTP::url_encode($title);
    my $ver     = $page->{version};
    my $author  = esc_html($page->{author});
    my $utc     = esc_html($page->{updated_utc});
    my $summary = esc_html($page->{summary});

    my $diff_link = '';
    if ($ver > 1) {
        my $prev = $ver - 1;
        $diff_link = " &middot; <a href=\"/diff/$t_enc?from=$prev&amp;to=$ver\">Last Diff (v$prev&rarr;v$ver)</a>";
    }

    my $bl_html = '';
    if ($backlinks && @$backlinks) {
        my $first = 1;
        for my $b (@$backlinks) {
            $bl_html .= ' &middot; ' unless $first;
            $first = 0;
            my $b_enc = C2Wiki::HTTP::url_encode($b);
            my $b_esc = esc_html($b);
            $bl_html .= "<a href=\"/wiki/$b_enc\">$b_esc</a>";
        }
    } else {
        $bl_html = '<em>No pages link here yet.</em>';
    }

    my $summary_part = length($summary) ? " &mdash; &ldquo;$summary&rdquo;" : '';

    my $content = <<"HTML";
    <h1 class="page-title"><a href="/search?q=$t_enc" title="Find pages mentioning $t_esc">$t_esc</a></h1>
    <div class="page-actions">
      <a href="/edit/$t_enc">Edit Page</a>
      &middot; <a href="/history/$t_enc">History (v$ver)</a>$diff_link
      &middot; <a href="/api/page/$t_enc">JSON</a>
      <br>
      Last edited $utc by <strong>$author</strong>$summary_part
    </div>
    <div class="wiki-body">
$html_body
    </div>
    <div class="backlinks-box">
      <strong>BackLinks (Pages linking to $t_esc):</strong> $bl_html
    </div>
HTML

    return _layout(title => $title, content => $content, stats => $stats);
}

sub render_missing_page {
    my ($title, $backlinks, $stats) = @_;
    my $t_esc = esc_html($title);
    my $t_enc = C2Wiki::HTTP::url_encode($title);

    my $bl_html = '';
    if ($backlinks && @$backlinks) {
        $bl_html = '<div class="backlinks-box"><strong>Referenced by:</strong> ';
        my $first = 1;
        for my $b (@$backlinks) {
            $bl_html .= ' &middot; ' unless $first;
            $first = 0;
            my $b_enc = C2Wiki::HTTP::url_encode($b);
            my $b_esc = esc_html($b);
            $bl_html .= "<a href=\"/wiki/$b_enc\">$b_esc</a>";
        }
        $bl_html .= '</div>';
    }

    my $content = <<"HTML";
    <h1 class="page-title">$t_esc</h1>
    <div class="notice">
      <strong>$t_esc</strong> does not exist yet in this wiki.
      In classic WikiWikiWeb spirit, you can create it right now.
    </div>
    <p><a class="btn btn-primary" href="/edit/$t_enc">Create $t_esc</a> &nbsp; <a class="btn" href="/wiki/FrontPage">Return to FrontPage</a></p>
    $bl_html
HTML

    return _layout(title => "$title (Unwritten)", content => $content, stats => $stats);
}

sub render_edit {
    my ($title, $body, $exists, $error, $stats) = @_;
    my $t_esc   = esc_html($title);
    my $t_enc   = C2Wiki::HTTP::url_encode($title);
    my $b_esc   = esc_html(defined $body ? $body : '');
    my $heading = $exists ? "Editing $t_esc" : "Creating $t_esc";
    my $err_html = $error ? "<div class=\"notice\"><strong>Error:</strong> " . esc_html($error) . "</div>" : '';

    my $content = <<"HTML";
    <h1 class="page-title">$heading</h1>
    $err_html
    <form class="editor-form" method="POST" action="/wiki/$t_enc">
      <label for="wiki-body">WikiMarkup Content</label>
      <textarea id="wiki-body" name="body" required>$b_esc</textarea>
      <div class="form-row">
        <div>
          <label for="wiki-author">Author</label>
          <input id="wiki-author" type="text" name="author" value="WikiAuthor" placeholder="YourName">
        </div>
        <div>
          <label for="wiki-summary">Edit Summary</label>
          <input id="wiki-summary" type="text" name="summary" value="" placeholder="Brief description of change">
        </div>
      </div>
      <p style="margin-top: 14px;">
        <button class="btn btn-primary" type="submit">Save Revision</button>
        &nbsp; <a class="btn" href="/wiki/$t_enc">Cancel</a>
      </p>
    </form>
    <div class="backlinks-box">
      <strong>WikiMarkup Quick Reference:</strong>
      <code>== Heading ==</code> &middot;
      <code>'''bold'''</code> &middot;
      <code>''italic''</code> &middot;
      <code>* bullet</code> &middot;
      <code>----</code> rule &middot;
      <code>{{{ ... }}}</code> code block &middot;
      <code>CamelCase</code> auto-link
    </div>
HTML

    return _layout(title => "Edit $title", content => $content, stats => $stats);
}

sub render_history {
    my ($page, $stats) = @_;
    my $title = $page->{title};
    my $t_esc = esc_html($title);
    my $t_enc = C2Wiki::HTTP::url_encode($title);
    my $revs  = $page->{revisions} || [];

    my $rows_html = '';
    for (my $i = $#$revs; $i >= 0; $i--) {
        my $r   = $revs->[$i];
        my $ver = $r->{version};
        my $utc = esc_html($r->{updated_utc});
        my $aut = esc_html($r->{author});
        my $sum = esc_html($r->{summary} || '(no summary)');
        my $knd = esc_html($r->{kind});
        my $pb  = $r->{payload_bytes} || 0;
        my $bb  = $r->{body_bytes} || 0;

        my $diff_cell = '<em>initial</em>';
        if ($ver > 1) {
            my $prev = $ver - 1;
            $diff_cell = "<a href=\"/diff/$t_enc?from=$prev&amp;to=$ver\">v$prev &rarr; v$ver</a>";
        }
        if ($ver < scalar(@$revs)) {
            my $latest = scalar(@$revs);
            $diff_cell .= " &middot; <a href=\"/diff/$t_enc?from=$ver&amp;to=$latest\">to latest</a>";
        }

        $rows_html .= "\n" if length($rows_html);
        $rows_html .= <<"ROW";
        <tr>
          <td><strong>v$ver</strong> <span class="badge">#$r->{rev_id}</span></td>
          <td>$utc</td>
          <td>$aut</td>
          <td>$sum</td>
          <td><span class="badge">$knd</span> ${pb}B / ${bb}B</td>
          <td>$diff_cell</td>
        </tr>
ROW
    }
    my $content = <<"HTML";
    <h1 class="page-title">Revision History: <a href="/wiki/$t_enc">$t_esc</a></h1>
    <div class="page-actions">
      <a href="/wiki/$t_enc">View Page</a>
      &middot; <a href="/edit/$t_enc">Edit Page</a>
      &middot; Total revisions: <strong>$page->{revision_count}</strong>
    </div>
    <table class="ledger">
      <thead>
        <tr>
          <th>Version</th>
          <th>Timestamp (UTC)</th>
          <th>Author</th>
          <th>Summary</th>
          <th>Revlog Storage</th>
          <th>Diff</th>
        </tr>
      </thead>
      <tbody>
$rows_html
      </tbody>
    </table>
HTML

    return _layout(title => "History: $title", content => $content, stats => $stats);
}

sub render_diff {
    my ($title, $from_rev, $to_rev, $rows, $dstats, $stats) = @_;
    my $t_esc = esc_html($title);
    my $t_enc = C2Wiki::HTTP::url_encode($title);

    my $f_ver = $from_rev->{version};
    my $t_ver = $to_rev->{version};
    my $f_aut = esc_html($from_rev->{author});
    my $t_aut = esc_html($to_rev->{author});
    my $f_utc = esc_html($from_rev->{updated_utc});
    my $t_utc = esc_html($to_rev->{updated_utc});

    my $tbody = '';
    if (!@$rows) {
        $tbody = '<tr><td colspan="4" style="text-align:center; padding: 14px;"><em>No line differences between these revisions.</em></td></tr>';
    } else {
        for my $row (@$rows) {
            $tbody .= "\n" if length($tbody);
            my $kind = $row->{kind};
            if ($kind eq 'skip') {
                my $hdr = esc_html($row->{old_text});
                $tbody .= "<tr class=\"diff-skip\"><td colspan=\"4\">$hdr</td></tr>";
            } else {
                my $ono = defined $row->{old_no} ? $row->{old_no} : '';
                my $nno = defined $row->{new_no} ? $row->{new_no} : '';
                my $ot  = esc_html($row->{old_text});
                my $nt  = esc_html($row->{new_text});
                $tbody .= "<tr class=\"diff-$kind\"><td class=\"ln\">$ono</td><td class=\"old-cell\">$ot</td><td class=\"ln\">$nno</td><td class=\"new-cell\">$nt</td></tr>";
            }
        }
    }
    my $content = <<"HTML";
    <h1 class="page-title">Diff: <a href="/wiki/$t_enc">$t_esc</a> (v$f_ver &rarr; v$t_ver)</h1>
    <div class="page-actions">
      <a href="/wiki/$t_enc">View Current</a>
      &middot; <a href="/history/$t_enc">History</a>
      &middot; <a href="/api/diff/$t_enc?from=$f_ver&amp;to=$t_ver">JSON Diff</a>
    </div>
    <div class="diff-summary">
      <span class="stat-add">+$dstats->{added} added</span> &middot;
      <span class="stat-del">-$dstats->{deleted} deleted</span> &middot;
      $dstats->{unchanged} unchanged
    </div>
    <table class="diff-table">
      <thead>
        <tr>
          <th style="width:38px;">#</th>
          <th>Revision v$f_ver ($f_aut, $f_utc)</th>
          <th style="width:38px;">#</th>
          <th>Revision v$t_ver ($t_aut, $t_utc)</th>
        </tr>
      </thead>
      <tbody>
$tbody
      </tbody>
    </table>
HTML

    return _layout(title => "Diff: $title v$f_ver..v$t_ver", content => $content, stats => $stats);
}

sub highlight_snippet {
    my ($snippet, $raw_query) = @_;
    my $esc = esc_html($snippet);
    return $esc unless defined $raw_query && length($raw_query) > 0;

    my %seen;
    my @words;
    while ($raw_query =~ /([A-Za-z0-9_]{2,})/g) {
        my $w = $1;
        next if $seen{lc($w)}++;
        push @words, $w;
    }
    return $esc unless @words;

    my $alt = join('|', map { quotemeta($_) } sort { length($b) <=> length($a) } @words);
    $esc =~ s/($alt)/<mark>$1<\/mark>/ig;
    return $esc;
}

sub render_search {
    my ($query, $results, $elapsed_ms, $stats) = @_;
    my $q_esc = esc_html(defined $query ? $query : '');
    my $count = scalar(@$results);
    my $ms_str = sprintf('%.2f', $elapsed_ms || 0);

    my $cards_html = '';
    if (!defined $query || $query !~ /\S/) {
        $cards_html = '<p>Enter one or more terms above to run a real-time <strong>Okapi BM25</strong> full-text search across all wiki pages.</p>';
    } elsif ($count == 0) {
        $cards_html = "<div class=\"notice\">No pages matched <strong>$q_esc</strong>. Try another term or create a new page!</div>";
    } else {
        $cards_html = "<p style=\"font-family:Verdana,sans-serif;font-size:12px;color:#5c584c;\">Found <strong>$count</strong> matching pages in <strong>${ms_str} ms</strong>.</p>\n";
        my $first = 1;
        for my $hit (@$results) {
            my $t_esc = esc_html($hit->{title});
            my $t_enc = C2Wiki::HTTP::url_encode($hit->{title});
            my $score = sprintf('%.3f', $hit->{score});
            my $snip  = highlight_snippet($hit->{snippet}, $query);
            my $terms = esc_html(join(', ', @{ $hit->{matched_terms} || [] }));
            my $bl_n  = $hit->{backlinks} || 0;
            $cards_html .= "\n" unless $first;
            $first = 0;
            $cards_html .= <<"CARD";
      <div class="search-card">
        <div class="search-card-hdr">
          <div class="search-card-title"><a href="/wiki/$t_enc">$t_esc</a></div>
          <div class="search-score">BM25 $score</div>
        </div>
        <div class="search-snippet">$snip</div>
        <div class="search-meta">Matched stems: <code>$terms</code> &middot; $bl_n backlinks</div>
      </div>
CARD
        }
    }

    my $content = <<"HTML";
    <h1 class="page-title">Full-Text Search (Okapi BM25)</h1>
    <form method="GET" action="/search" style="margin: 12px 0 18px 0; display:flex; gap:8px;">
      <input type="text" name="q" value="$q_esc" placeholder="Search wiki pages (e.g. select event loop, BM25, PerlFive)..." style="flex:1; font-size:14px; padding:6px 8px; border:1px solid #999482; background:#fffff8;">
      <button class="btn btn-primary" type="submit">Search</button>
    </form>
$cards_html
HTML

    return _layout(title => ($q_esc ? "Search: $query" : 'Search'), content => $content, query => $query, stats => $stats);
}

sub render_recent {
    my ($changes, $stats) = @_;
    my $rows_html = '';
    for my $ch (@$changes) {
        my $t_esc = esc_html($ch->{title});
        my $t_enc = C2Wiki::HTTP::url_encode($ch->{title});
        my $utc   = esc_html($ch->{updated_utc});
        my $aut   = esc_html($ch->{author});
        my $sum   = esc_html($ch->{summary} || '(no summary)');
        my $ver   = $ch->{version};
        my $diff_link = defined $ch->{prev_ver}
            ? "<a href=\"/diff/$t_enc?from=$ch->{prev_ver}&amp;to=$ver\">diff</a>"
            : '<span class="badge">new</span>';

        $rows_html .= "\n" if length($rows_html);
        $rows_html .= <<"ROW";
        <tr>
          <td>$utc</td>
          <td><a href="/wiki/$t_enc"><strong>$t_esc</strong></a> <span class="badge">v$ver</span></td>
          <td>$diff_link &middot; <a href="/history/$t_enc">hist</a></td>
          <td>$aut</td>
          <td>$sum</td>
        </tr>
ROW
    }
    my $content = <<"HTML";
    <h1 class="page-title">RecentChanges</h1>
    <div class="page-actions">
      Chronological ledger of edits replayed from <code>wiki.revlog</code>.
    </div>
    <table class="ledger">
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Page</th>
          <th>Changes</th>
          <th>Author</th>
          <th>Summary</th>
        </tr>
      </thead>
      <tbody>
$rows_html
      </tbody>
    </table>
HTML

    return _layout(title => 'RecentChanges', content => $content, stats => $stats);
}

sub render_not_found {
    my ($path, $stats) = @_;
    my $p_esc = esc_html($path || '/');
    my $content = <<"HTML";
    <h1 class="page-title">404 Not Found</h1>
    <div class="notice">No route matched <code>$p_esc</code>.</div>
    <p><a class="btn" href="/wiki/FrontPage">Go to FrontPage</a> &nbsp; <a class="btn" href="/recent">RecentChanges</a></p>
HTML
    return _layout(title => 'Not Found', content => $content, stats => $stats);
}

1;
