package BugMill::Render;

use strict;
use warnings;
use BugMill::DB;

sub html_escape {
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

sub url_encode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ s/([^A-Za-z0-9\-_.~ ])/sprintf('%%%02X', ord($1))/eg;
    $s =~ tr/ /+/;
    return $s;
}

sub csv_escape {
    my ($val) = @_;
    $val = '' unless defined $val;
    if ($val =~ /[,"\r\n]/) {
        $val =~ s/"/""/g;
        return '"' . $val . '"';
    }
    return $val;
}

sub render_csv {
    my ($bugs) = @_;
    my $out = "id,status,priority,severity,component,assignee,reporter,milestone,tags,created_utc,updated_utc,title\r\n";
    for my $b (@$bugs) {
        my $tags  = join(';', @{ $b->{tags} || [] });
        my $c_utc = defined $b->{created_utc} ? $b->{created_utc} : BugMill::DB::format_utc($b->{created_ts});
        my $u_utc = defined $b->{updated_utc} ? $b->{updated_utc} : BugMill::DB::format_utc($b->{updated_ts});
        $out .= csv_escape($b->{id}) . ','
              . csv_escape($b->{status}) . ','
              . csv_escape($b->{priority}) . ','
              . csv_escape($b->{severity}) . ','
              . csv_escape($b->{component}) . ','
              . csv_escape($b->{assignee}) . ','
              . csv_escape($b->{reporter}) . ','
              . csv_escape($b->{milestone}) . ','
              . csv_escape($tags) . ','
              . $c_utc . ','
              . $u_utc . ','
              . csv_escape($b->{title}) . "\r\n";
    }
    return $out;
}

my $LAYOUT_HEAD_TOP = qq{<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<title>};

my $LAYOUT_HEAD_STYLE = qq{ - BugMill 2.16</title>
<style type="text/css">
body { background:#ffffff; color:#111111; font-family:Verdana,Arial,Helvetica,sans-serif; font-size:12px; margin:0; padding:0; }
a { color:#003399; text-decoration:none; }
a:hover { text-decoration:underline; }
table.banner { width:100%; background:#333366; color:#ffffff; border-collapse:collapse; border-bottom:2px solid #1a1a3a; }
table.banner td { padding:6px 10px; font-size:12px; }
.brand { font-family:"Courier New",Courier,monospace; font-size:16px; font-weight:bold; letter-spacing:0.5px; color:#ffffff; }
.subbar { background:#d0d0d0; border-bottom:1px solid #888888; padding:4px 10px; font-size:11px; color:#222222; }
.wrap { padding:10px 12px 24px 12px; }
table.chrome { width:100%; border-collapse:collapse; background:#e8ecf4; border:1px solid #8888aa; margin-bottom:10px; }
table.chrome th { background:#d0d0d0; color:#111111; text-align:left; font-size:11px; padding:4px 6px; border:1px solid #999999; }
table.chrome td { padding:4px 6px; border:1px solid #b8bfd0; font-size:11px; vertical-align:top; }
table.buglist { width:100%; border-collapse:collapse; border:1px solid #8888aa; font-family:"Courier New",Courier,monospace; font-size:12px; }
table.buglist th { background:#d0d0d0; color:#111111; text-align:left; padding:4px 6px; border:1px solid #888888; font-family:Verdana,Arial,sans-serif; font-size:11px; }
table.buglist td { padding:3px 6px; border:1px solid #cccccc; vertical-align:top; }
tr.odd  { background:#ffffff; }
tr.even { background:#f4f6fa; }
tr.sev-blocker  { background:#ffe0e0; }
tr.sev-critical { background:#ffeeee; }
tr.sev-major    { background:#fff7e2; }
tr.sev-enhancement { background:#e6f0ff; }
.sev-txt-blocker  { color:#a00000; font-weight:bold; }
.sev-txt-critical { color:#b82020; font-weight:bold; }
.sev-txt-major    { color:#8a4f00; font-weight:bold; }
.sev-txt-normal   { color:#222222; }
.sev-txt-enhancement { color:#1a4d8f; font-weight:bold; }
.st-badge { display:inline-block; padding:1px 4px; border:1px solid #888899; background:#e8ecf4; font-size:10px; font-weight:bold; }
.st-NEW      { background:#fff3c4; border-color:#b5942a; color:#5a4600; }
.st-ASSIGNED { background:#dde8ff; border-color:#5b7ec2; color:#16346e; }
.st-RESOLVED { background:#dcf5dc; border-color:#4b8f4b; color:#164d16; }
.st-VERIFIED { background:#d0f0ec; border-color:#3a8a80; color:#104a44; }
.st-CLOSED   { background:#e0e0e0; border-color:#888888; color:#444444; }
.st-REOPENED { background:#ffdcd6; border-color:#c24b3a; color:#7a180d; }
.prio-P1 { color:#a00000; font-weight:bold; }
.prio-P2 { color:#b84400; font-weight:bold; }
.prio-P3 { color:#333366; font-weight:bold; }
.prio-P4 { color:#555555; }
.prio-P5 { color:#777777; }
input, select, textarea { font-family:"Courier New",Courier,monospace; font-size:12px; border:1px solid #666688; padding:2px 4px; background:#ffffff; }
input[type=submit] { font-family:Verdana,Arial,sans-serif; font-size:11px; font-weight:bold; background:#d0d0d0; color:#111111; border:2px outset #eeeeee; padding:2px 10px; cursor:pointer; }
pre.desc { background:#f8f9fc; border:1px solid #aab2c4; padding:8px; font-family:"Courier New",Courier,monospace; font-size:12px; white-space:pre-wrap; margin:0; }
.mono { font-family:"Courier New",Courier,monospace; }
.muted { color:#555555; font-size:11px; }
.errbox { background:#ffe0e0; border:1px solid #aa0000; color:#880000; padding:6px 10px; margin-bottom:10px; font-weight:bold; }
.footer { margin-top:14px; padding-top:6px; border-top:1px solid #cccccc; color:#666666; font-size:10px; font-family:"Courier New",Courier,monospace; }
</style>
</head>
<body>
<table class="banner" cellpadding="0" cellspacing="0">
<tr>
  <td><span class="brand">BugMill 2.16</span> &nbsp;<span style="color:#c8d0e8;font-size:11px;">Classic Issue Tracker &amp; Multi-Index Query Engine</span></td>
  <td align="right">};

my $LAYOUT_SUBBAR_TAIL = qq{ open) &nbsp;|&nbsp;
  Quick Queries:
  <a href="/bugs?q=is:open&amp;sort=priority">All Open</a> &middot;
  <a href="/bugs?q=is:open+prio:P1,P2+sev:blocker,critical&amp;sort=priority">P1/P2 Critical+</a> &middot;
  <a href="/bugs?q=status:NEW,ASSIGNED+prio:P1,P2+component:VM+-severity:enhancement+%22memory+leak%22&amp;sort=priority">VM Memory Leaks</a> &middot;
  <a href="/bugs?q=status:RESOLVED,VERIFIED&amp;sort=updated">Needs Verification</a> &middot;
  <a href="/bugs?q=status:CLOSED&amp;sort=id">Closed</a>
</div>
<div class="wrap">
};

my $LAYOUT_FOOTER = qq{
<div class="footer">BugMill 2.16 &bull; Fixed-Header Binary DB + Secondary Hash Indexes + Non-Blocking HTTP/1.1 Reactor &bull; Zero External Dependencies</div>
</div>
</body>
</html>
};

my $NAV_TAIL = ' | <a href="/bugs#file-bug" style="color:#ffffff;">New Bug</a>'
             . ' | <a href="/export.csv" style="color:#ffffff;">CSV Export</a>'
             . ' | <a href="/api/bugs" style="color:#ffffff;">JSON API</a>'
             . ' | <a href="/health" style="color:#ffffff;">Health</a>'
             . "</td>\n</tr>\n</table>\n<div class=\"subbar\">\n  Database: <b>";

sub _layout {
    my ($title, $active_nav, $total_bugs, $open_bugs, $body_html) = @_;
    my $et  = html_escape($title);
    my $nav = ($active_nav eq 'bugs')
        ? '<b>[Bug List]</b> | <a href="/reports" style="color:#ffffff;">Reports</a>'
        : ($active_nav eq 'reports')
            ? '<a href="/bugs" style="color:#ffffff;">Bug List</a> | <b>[Reports]</b>'
            : '<a href="/bugs" style="color:#ffffff;">Bug List</a> | <a href="/reports" style="color:#ffffff;">Reports</a>';

    return $LAYOUT_HEAD_TOP . $et . $LAYOUT_HEAD_STYLE . $nav . $NAV_TAIL
         . $total_bugs . '</b> bugs total (<b>' . $open_bugs . '</b>'
         . $LAYOUT_SUBBAR_TAIL . $body_html . $LAYOUT_FOOTER;
}

my $NEW_BUG_FORM_HTML = '<a name="file-bug"></a><br>' . "\n"
    . '<form method="POST" action="/bugs">' . "\n"
    . '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
    . '<tr><th colspan="4">File New Bug (Appends to Binary DB &amp; Secondary Indexes)</th></tr>' . "\n"
    . '<tr><td colspan="4">Summary: <input type="text" name="title" style="width:82%;" placeholder="Concise defect summary"></td></tr>' . "\n"
    . '<tr>'
    . '<td>Component: <select name="component">' . join('', map { "<option value=\"$_\">$_</option>" } BugMill::DB::components()) . '</select></td>'
    . '<td>Priority: <select name="priority">' . join('', map { my $s = $_ eq 'P3' ? ' selected' : ''; "<option value=\"$_\"$s>$_</option>" } BugMill::DB::priorities()) . '</select></td>'
    . '<td>Severity: <select name="severity">' . join('', map { my $s = $_ eq 'normal' ? ' selected' : ''; "<option value=\"$_\"$s>$_</option>" } BugMill::DB::severities()) . '</select></td>'
    . '<td>Milestone: <input type="text" name="milestone" value="2.0-rc1" size="12"></td>'
    . '</tr>' . "\n"
    . '<tr>'
    . '<td>Assignee: <input type="text" name="assignee" value="larry" size="12"></td>'
    . '<td>Reporter: <input type="text" name="reporter" value="triager" size="12"></td>'
    . '<td colspan="2">Tags (comma-separated): <input type="text" name="tags" placeholder="memory,leak" size="28"></td>'
    . '</tr>' . "\n"
    . '<tr><td colspan="4">Description:<br><textarea name="description" rows="3" style="width:98%;"></textarea></td></tr>' . "\n"
    . '<tr><td colspan="4" align="right"><input type="submit" value="Commit Bug"></td></tr>' . "\n"
    . '</table></form>';

sub render_bug_list {
    my ($db, $res, $err_msg) = @_;
    my $out = '';

    if (defined $err_msg && length($err_msg)) {
        $out .= '<div class="errbox">' . html_escape($err_msg) . "</div>\n";
    }

    my $q_raw   = defined $res->{query} ? $res->{query} : '';
    my $q_esc   = html_escape($q_raw);
    my $q_url   = url_encode($q_raw);
    my $sort    = $res->{sort} || 'priority';
    my $limit   = $res->{limit} || 0;

    # Query bar form
    $out .= '<form method="GET" action="/bugs">' . "\n"
          . '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . '<tr><th colspan="4">BugMill Query DSL Bar <span class="muted">(syntax: status:NEW,ASSIGNED prio:P1,P2 component:VM -severity:enhancement &quot;memory leak&quot; sort:priority)</span></th></tr>' . "\n"
          . "<tr>\n"
          . '<td width="64%">Query: <input type="text" name="q" value="' . $q_esc . '" style="width:86%;"></td>' . "\n"
          . '<td width="15%">Sort: <select name="sort">' . "\n";
    for my $sk (qw(priority severity id updated created component status)) {
        my $sel = ($sort eq $sk) ? ' selected' : '';
        $out .= "<option value=\"$sk\"$sel>$sk</option>\n";
    }
    $out .= "</select></td>\n<td width=\"11%\">Limit: <select name=\"limit\">\n";
    for my $lim (0, 25, 50, 100, 200) {
        my $lbl = $lim == 0 ? 'All' : $lim;
        my $sel = ($limit == $lim) ? ' selected' : '';
        $out .= "<option value=\"$lim\"$sel>$lbl</option>\n";
    }
    $out .= "</select></td>\n<td width=\"10%\" align=\"right\"><input type=\"submit\" value=\"Run Query\"></td>\n</tr>\n";

    # Query planner telemetry strip
    my @plan_parts = map { html_escape($_->{clause}) . '(' . $_->{cardinality} . ')' } @{ $res->{plan} || [] };
    my $plan_str = @plan_parts ? join(' &rarr; ', @plan_parts) : 'FULL_INDEX_SCAN(' . $res->{candidates_scanned} . ')';
    $out .= '<tr><td colspan="4" class="mono" style="background:#f2f4f9;font-size:11px;">'
          . 'Matched <b>' . $res->{total} . '</b> bugs (showing ' . $res->{returned} . ') in <b>' . $res->{elapsed_us} . ' &mu;s</b>'
          . ' &nbsp;|&nbsp; Index Plan: ' . $plan_str
          . ' &nbsp;|&nbsp; <a href="/export.csv?q=' . $q_url . '&amp;sort=' . url_encode($sort) . '">[Export CSV]</a>'
          . ' &nbsp;<a href="/api/bugs?q=' . $q_url . '&amp;sort=' . url_encode($sort) . '">[View JSON]</a>'
          . "</td></tr>\n</table></form>\n";

    # Facet summary matrix table
    my $f = $res->{facets};
    $out .= '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . '<tr><th width="34%">Facet: Status</th><th width="26%">Facet: Priority</th><th width="40%">Facet: Component</th></tr>' . "\n"
          . '<tr><td class="mono">' . "\n";
    for my $st (BugMill::DB::statuses()) {
        my $cnt = $f->{status}{$st} || 0;
        $out .= '<a href="/bugs?q=status:' . $st . '">' . $st . '</a>:<b>' . $cnt . "</b> &nbsp;\n";
    }
    $out .= "</td><td class=\"mono\">\n";
    for my $pr (BugMill::DB::priorities()) {
        my $cnt = $f->{priority}{$pr} || 0;
        $out .= '<a href="/bugs?q=prio:' . $pr . '">' . $pr . '</a>:<b>' . $cnt . "</b> &nbsp;\n";
    }
    $out .= "</td><td class=\"mono\">\n";
    for my $cp (BugMill::DB::components()) {
        my $cnt = $f->{component}{$cp} || 0;
        $out .= '<a href="/bugs?q=component:' . url_encode($cp) . '">' . html_escape($cp) . '</a>:<b>' . $cnt . "</b> &nbsp;\n";
    }
    $out .= "</td></tr></table>\n";

    # Main dense monospace bug table
    $out .= '<table class="buglist" cellpadding="3" cellspacing="0">' . "\n"
          . '<tr>'
          . '<th width="5%">ID</th>'
          . '<th width="9%">Status</th>'
          . '<th width="5%">Prio</th>'
          . '<th width="10%">Severity</th>'
          . '<th width="10%">Comp</th>'
          . '<th width="9%">Assignee</th>'
          . '<th width="9%">Milestone</th>'
          . '<th width="33%">Summary</th>'
          . '<th width="10%">Updated</th>'
          . "</tr>\n";

    my $bugs = $res->{bugs} || [];
    if (!@$bugs) {
        $out .= "<tr><td colspan=\"9\" align=\"center\" style=\"padding:14px;background:#f8f9fc;\">No bugs matched this query.</td></tr>\n";
    } else {
        my $row_i = 0;
        for my $b (@$bugs) {
            my $sev = $b->{severity};
            my $tr_cls = ($sev eq 'blocker' || $sev eq 'critical' || $sev eq 'major' || $sev eq 'enhancement')
                ? "sev-$sev"
                : (($row_i % 2 == 0) ? 'odd' : 'even');
            $row_i++;

            my $id      = $b->{id};
            my $st      = $b->{status};
            my $pr      = $b->{priority};
            my $comp_h  = defined $b->{component_html} ? $b->{component_html} : html_escape($b->{component});
            my $ass_h   = defined $b->{assignee_html}  ? $b->{assignee_html}  : html_escape($b->{assignee});
            my $ms_h    = defined $b->{milestone_html} ? $b->{milestone_html} : html_escape($b->{milestone});
            my $title_h = defined $b->{title_html}     ? $b->{title_html}     : html_escape($b->{title});
            my $tags_h  = defined $b->{tags_html}      ? $b->{tags_html}
                : (@{ $b->{tags} || [] } ? ' <span class="muted">[' . html_escape(join(', ', @{ $b->{tags} })) . ']</span>' : '');
            my $udate   = defined $b->{updated_date}   ? $b->{updated_date}   : BugMill::DB::format_date($b->{updated_ts});

            $out .= "<tr class=\"$tr_cls\">"
                  . '<td><a href="/bug/' . $id . '"><b>#' . $id . '</b></a></td>'
                  . '<td><span class="st-badge st-' . $st . '">' . $st . '</span></td>'
                  . '<td class="prio-' . $pr . '">' . $pr . '</td>'
                  . '<td class="sev-txt-' . $sev . '">' . $sev . '</td>'
                  . '<td>' . $comp_h . '</td>'
                  . '<td>' . $ass_h . '</td>'
                  . '<td>' . $ms_h . '</td>'
                  . '<td><a href="/bug/' . $id . '">' . $title_h . '</a>' . $tags_h . '</td>'
                  . '<td>' . $udate . "</td></tr>\n";
        }
    }
    $out .= "</table>\n" . $NEW_BUG_FORM_HTML;

    return _layout('Bug List', 'bugs', $db->total_count(), $db->open_count(), $out);
}

sub render_bug_detail {
    my ($db, $bug, $audit, $err_msg) = @_;
    my $out = '';

    if (defined $err_msg && length($err_msg)) {
        $out .= '<div class="errbox">' . html_escape($err_msg) . "</div>\n";
    }

    my $id      = $bug->{id};
    my $st      = $bug->{status};
    my $pr      = $bug->{priority};
    my $sev     = $bug->{severity};
    my $title_h = defined $bug->{title_html}     ? $bug->{title_html}     : html_escape($bug->{title});
    my $comp_h  = defined $bug->{component_html} ? $bug->{component_html} : html_escape($bug->{component});
    my $ass_h   = defined $bug->{assignee_html}  ? $bug->{assignee_html}  : html_escape($bug->{assignee});
    my $rep_h   = defined $bug->{reporter_html}  ? $bug->{reporter_html}  : html_escape($bug->{reporter});
    my $ms_h    = defined $bug->{milestone_html} ? $bug->{milestone_html} : html_escape($bug->{milestone});
    my $tags_h  = defined $bug->{tags_esc}       ? $bug->{tags_esc}       : html_escape(join(', ', @{ $bug->{tags} || [] }));
    my $desc_h  = defined $bug->{desc_html}      ? $bug->{desc_html}      : html_escape($bug->{description});
    my $c_utc   = defined $bug->{created_utc}    ? $bug->{created_utc}    : BugMill::DB::format_utc($bug->{created_ts});
    my $u_utc   = defined $bug->{updated_utc}    ? $bug->{updated_utc}    : BugMill::DB::format_utc($bug->{updated_ts});

    $out .= '<p><a href="/bugs">&laquo; Back to Bug List</a> &nbsp;|&nbsp; <a href="/api/bug/' . $id . "\">[JSON Detail]</a></p>\n";

    # Bug Metadata Header Table
    $out .= '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . '<tr><th colspan="4">Bug #' . $id . ': ' . $title_h . "</th></tr>\n"
          . '<tr><td width="15%"><b>Status:</b></td><td width="35%"><span class="st-badge st-' . $st . '">' . $st . '</span></td>'
          . '<td width="15%"><b>Component:</b></td><td width="35%" class="mono">' . $comp_h . "</td></tr>\n"
          . '<tr><td><b>Priority:</b></td><td class="mono prio-' . $pr . '">' . $pr . '</td>'
          . '<td><b>Severity:</b></td><td class="mono sev-txt-' . $sev . '">' . $sev . "</td></tr>\n"
          . '<tr><td><b>Assignee:</b></td><td class="mono">' . $ass_h . '</td>'
          . '<td><b>Reporter:</b></td><td class="mono">' . $rep_h . "</td></tr>\n"
          . '<tr><td><b>Milestone:</b></td><td class="mono">' . $ms_h . '</td>'
          . '<td><b>Tags:</b></td><td class="mono">' . $tags_h . "</td></tr>\n"
          . '<tr><td><b>Opened:</b></td><td class="mono">' . $c_utc . '</td>'
          . '<td><b>Modified:</b></td><td class="mono">' . $u_utc . "</td></tr>\n"
          . '<tr><td colspan="4"><b>Description:</b><br><pre class="desc">' . $desc_h . "</pre></td></tr>\n"
          . "</table>\n";

    # Inline Workflow Transition Form
    my $allowed = BugMill::DB::allowed_transitions($st);
    $out .= '<form method="POST" action="/bug/' . $id . '/transition">' . "\n"
          . '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . '<tr><th colspan="4">Workflow State Transition &amp; Comment <span class="muted">(Bugzilla State Machine: ' . html_escape(join(' / ', @$allowed)) . ")</span></th></tr>\n"
          . "<tr>\n<td>Next Status: <select name=\"status\">\n";
    for my $ast (@$allowed) {
        my $sel = ($ast eq $st) ? ' selected' : '';
        $out .= "<option value=\"$ast\"$sel>$ast</option>\n";
    }
    $out .= "</select></td>\n<td>Priority: <select name=\"priority\">\n";
    for my $p (BugMill::DB::priorities()) {
        my $sel = ($p eq $pr) ? ' selected' : '';
        $out .= "<option value=\"$p\"$sel>$p</option>\n";
    }
    $out .= "</select></td>\n"
          . '<td>Assignee: <input type="text" name="assignee" value="' . $ass_h . "\" size=\"14\"></td>\n"
          . "<td>Actor: <input type=\"text\" name=\"actor\" value=\"triager\" size=\"12\"></td>\n"
          . "</tr>\n"
          . "<tr><td colspan=\"4\">Additional Comment:<br><textarea name=\"comment\" rows=\"3\" style=\"width:98%;\"></textarea></td></tr>\n"
          . "<tr><td colspan=\"4\" align=\"right\"><input type=\"submit\" value=\"Commit Transition\"></td></tr>\n"
          . "</table></form>\n";

    # Comments Table
    my $comments = $bug->{comments} || [];
    $out .= '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . '<tr><th colspan="2">Comments (' . scalar(@$comments) . ")</th></tr>\n";
    if (!@$comments) {
        $out .= "<tr><td colspan=\"2\" class=\"muted\">No comments recorded yet.</td></tr>\n";
    } else {
        my $ci = 1;
        for my $cm (@$comments) {
            my $cm_utc = defined $cm->{utc} ? $cm->{utc} : BugMill::DB::format_utc($cm->{ts});
            $out .= '<tr>'
                  . '<td width="24%" class="mono"><b>#' . $ci . '</b> ' . html_escape($cm->{author}) . '<br><span class="muted">' . $cm_utc . '</span></td>'
                  . '<td><pre class="desc">' . html_escape($cm->{body}) . "</pre></td></tr>\n";
            $ci++;
        }
    }
    $out .= "</table>\n";

    # Audit WAL History Table
    $out .= '<table class="buglist" cellpadding="3" cellspacing="0">' . "\n"
          . "<tr><th colspan=\"6\">Audit Trail (audit.wal)</th></tr>\n"
          . "<tr><th>Timestamp (UTC)</th><th>Actor</th><th>Field</th><th>Old Value</th><th>New Value</th><th>Note</th></tr>\n";
    if (!@$audit) {
        $out .= "<tr><td colspan=\"6\" class=\"muted\">No audit events recorded.</td></tr>\n";
    } else {
        my $ai = 0;
        for my $ev (@$audit) {
            my $cls = ($ai++ % 2 == 0) ? 'odd' : 'even';
            $out .= "<tr class=\"$cls\">"
                  . '<td>' . BugMill::DB::format_utc($ev->{ts}) . '</td>'
                  . '<td>' . html_escape($ev->{actor}) . '</td>'
                  . '<td><b>' . html_escape($ev->{field}) . '</b></td>'
                  . '<td>' . html_escape($ev->{old_val}) . '</td>'
                  . '<td>' . html_escape($ev->{new_val}) . '</td>'
                  . '<td>' . html_escape($ev->{note}) . "</td></tr>\n";
        }
    }
    $out .= '</table>';

    return _layout("Bug #$id", 'bugs', $db->total_count(), $db->open_count(), $out);
}

sub render_reports {
    my ($db, $mat) = @_;
    my $out = '';

    # Component x Priority Cross-Tabulation
    $out .= '<table class="buglist" cellpadding="4" cellspacing="0">' . "\n"
          . "<tr><th colspan=\"8\">Cross-Tabulation Report: Component &times; Priority</th></tr>\n"
          . '<tr><th>Component</th>';
    for my $p (@{ $mat->{priorities} }) {
        $out .= "<th>$p</th>";
    }
    $out .= "<th>Open</th><th>Total</th></tr>\n";

    my $ri = 0;
    for my $c (@{ $mat->{components} }) {
        my $cls = ($ri++ % 2 == 0) ? 'odd' : 'even';
        my $cu  = url_encode($c);
        my $ce  = html_escape($c);
        $out .= "<tr class=\"$cls\"><td><b><a href=\"/bugs?q=component:$cu\">$ce</a></b></td>";
        my $row_p = $mat->{comp_prio}{$c};
        for my $p (@{ $mat->{priorities} }) {
            my $v = $row_p->{$p} || 0;
            $out .= "<td><a href=\"/bugs?q=component:$cu+prio:$p\">$v</a></td>";
        }
        $out .= '<td><b>' . ($mat->{comp_open}{$c} || 0) . '</b></td>'
              . '<td><b>' . ($mat->{comp_totals}{$c} || 0) . "</b></td></tr>\n";
    }
    $out .= '<tr style="background:#d8dde8;font-weight:bold;"><td>TOTAL</td>';
    for my $p (@{ $mat->{priorities} }) {
        $out .= '<td>' . ($mat->{prio_totals}{$p} || 0) . '</td>';
    }
    $out .= '<td>' . $mat->{open} . '</td><td>' . $mat->{total} . "</td></tr>\n</table><br>\n";

    # Component x Status Cross-Tabulation
    $out .= '<table class="buglist" cellpadding="4" cellspacing="0">' . "\n"
          . "<tr><th colspan=\"9\">Cross-Tabulation Report: Component &times; Status</th></tr>\n"
          . '<tr><th>Component</th>';
    for my $s (@{ $mat->{statuses} }) {
        $out .= "<th>$s</th>";
    }
    $out .= "<th>Total</th><th>Open %</th></tr>\n";

    $ri = 0;
    for my $c (@{ $mat->{components} }) {
        my $cls = ($ri++ % 2 == 0) ? 'odd' : 'even';
        my $tot = $mat->{comp_totals}{$c} || 0;
        my $opn = $mat->{comp_open}{$c}   || 0;
        my $pct = $tot > 0 ? sprintf('%.1f%%', ($opn * 100.0) / $tot) : '0.0%';
        my $cu  = url_encode($c);
        my $ce  = html_escape($c);
        $out .= "<tr class=\"$cls\"><td><b>$ce</b></td>";
        my $row_s = $mat->{comp_status}{$c};
        for my $s (@{ $mat->{statuses} }) {
            my $v = $row_s->{$s} || 0;
            $out .= "<td><a href=\"/bugs?q=component:$cu+status:$s\">$v</a></td>";
        }
        $out .= "<td><b>$tot</b></td><td>$pct</td></tr>\n";
    }
    my $all_pct = $mat->{total} > 0 ? sprintf('%.1f%%', ($mat->{open} * 100.0) / $mat->{total}) : '0.0%';
    $out .= '<tr style="background:#d8dde8;font-weight:bold;"><td>TOTAL</td>';
    for my $s (@{ $mat->{statuses} }) {
        $out .= '<td>' . ($mat->{status_totals}{$s} || 0) . '</td>';
    }
    $out .= '<td>' . $mat->{total} . '</td><td>' . $all_pct . "</td></tr>\n</table><br>\n";

    # Severity Breakdown
    $out .= '<table class="chrome" cellpadding="4" cellspacing="0">' . "\n"
          . "<tr><th colspan=\"5\">Severity Distribution</th></tr><tr>\n";
    for my $sv (@{ $mat->{severities} }) {
        my $cnt = $mat->{sev_totals}{$sv} || 0;
        $out .= '<td class="mono"><a href="/bugs?q=severity:' . $sv . '" class="sev-txt-' . $sv . '">' . $sv . '</a>: <b>' . $cnt . "</b></td>\n";
    }
    $out .= '</tr></table>';

    return _layout('Reports', 'reports', $db->total_count(), $db->open_count(), $out);
}

sub render_error {
    my ($db, $code, $msg) = @_;
    my $body = '<div class="errbox">HTTP ' . html_escape($code) . ': ' . html_escape($msg) . '</div>'
             . '<p><a href="/bugs">&laquo; Return to Bug List</a></p>';
    return _layout("Error $code", 'bugs', $db->total_count(), $db->open_count(), $body);
}

1;
