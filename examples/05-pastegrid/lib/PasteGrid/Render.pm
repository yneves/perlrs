package PasteGrid::Render;

use strict;
use warnings;

use PasteGrid::HTTP;
use PasteGrid::Highlight;

sub _esc { my ($s) = @_; return PasteGrid::HTTP::escape_html($s); }
sub _utc { my ($t) = @_; return PasteGrid::HTTP::format_utc($t); }

my $STYLESHEET = <<'END_CSS';
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: #f7f7f2;
  color: #101820;
  font-family: "Berkeley Mono", "JetBrains Mono", "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  font-size: 13px;
  line-height: 1.45;
}
a { color: #0b4f8c; text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
  background: #101820;
  color: #f7f7f2;
  border-bottom: 3px solid #2b6cb0;
  padding: 10px 18px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.brand {
  font-weight: 700;
  letter-spacing: 0.06em;
  font-size: 14px;
  color: #f7f7f2;
}
.brand .tag {
  color: #7cc4fa;
  font-weight: 400;
  margin-left: 8px;
  font-size: 12px;
}
.nav { display: flex; flex-wrap: wrap; gap: 10px; font-size: 12px; }
.nav a {
  color: #d8e2ec;
  padding: 3px 7px;
  border: 1px solid #2d3e50;
  background: #18232e;
}
.nav a:hover, .nav a.active {
  background: #2b6cb0;
  color: #ffffff;
  border-color: #63b3ed;
  text-decoration: none;
}
.wrap {
  max-width: 1120px;
  margin: 16px auto 36px auto;
  padding: 0 16px;
}
.panel {
  background: #ffffff;
  border: 1px solid #c9c9be;
  margin-bottom: 18px;
}
.panel-hdr {
  background: #101820;
  color: #f7f7f2;
  padding: 7px 12px;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.04em;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.panel-hdr .sub { font-weight: 400; color: #a7b6c4; }
.panel-body { padding: 12px; }
.form-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 10px;
  align-items: flex-end;
}
.field { display: flex; flex-direction: column; gap: 4px; }
.field.grow { flex: 1 1 240px; }
label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; font-weight: 700; }
input[type="text"], select, textarea {
  font-family: inherit;
  font-size: 13px;
  padding: 6px 8px;
  border: 1px solid #9aa5b1;
  background: #fcfcfa;
  color: #101820;
}
textarea {
  width: 100%;
  min-height: 190px;
  resize: vertical;
  tab-size: 4;
  line-height: 1.4;
}
.btn {
  display: inline-block;
  font-family: inherit;
  font-size: 12px;
  font-weight: 700;
  padding: 6px 14px;
  background: #101820;
  color: #f7f7f2;
  border: 1px solid #101820;
  cursor: pointer;
}
.btn:hover { background: #2b6cb0; border-color: #2b6cb0; text-decoration: none; color: #fff; }
.btn.secondary {
  background: #f0f0e8;
  color: #101820;
  border-color: #9aa5b1;
}
.btn.secondary:hover { background: #e2e2d7; color: #101820; }
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
  font-size: 12px;
}
.pill {
  padding: 2px 8px;
  border: 1px solid #bdbdb2;
  background: #f7f7f2;
  color: #101820;
}
.pill.active {
  background: #101820;
  color: #f7f7f2;
  border-color: #101820;
}
table.grid {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
table.grid th {
  text-align: left;
  background: #ecece4;
  color: #101820;
  border-bottom: 2px solid #101820;
  padding: 6px 8px;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
table.grid td {
  padding: 5px 8px;
  border-bottom: 1px solid #e4e4da;
  vertical-align: middle;
}
table.grid tr:hover td { background: #f5f8fc; }
.slug-id { font-weight: 700; color: #0b4f8c; }
.badge {
  display: inline-block;
  padding: 1px 6px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid #b5b5aa;
  background: #f2f2ea;
  color: #101820;
}
.badge-perl { background: #e6f0fa; border-color: #63a4db; color: #0b4f8c; }
.badge-rust { background: #fbeee6; border-color: #d97745; color: #8c2f0b; }
.badge-c    { background: #edf2f7; border-color: #718096; color: #2d3748; }
.badge-js   { background: #fef9e7; border-color: #d4ac0d; color: #7d6608; }
.badge-sql  { background: #eafaf1; border-color: #52be80; color: #196f3d; }
.badge-burn { background: #fdecea; border-color: #c53030; color: #9b2c2c; }
.meta-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  padding: 9px 12px;
  background: #f4f4ec;
  border-bottom: 1px solid #d4d4c8;
  font-size: 12px;
}
.meta-strip .k { color: #52606d; }
.meta-strip .v { font-weight: 700; color: #101820; }
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  padding: 8px 12px;
  background: #fafaf6;
  border-bottom: 1px solid #d4d4c8;
}
.alert-burn {
  background: #fff5f5;
  border: 1px solid #c53030;
  color: #9b2c2c;
  padding: 8px 12px;
  margin-bottom: 12px;
  font-weight: 700;
}
.code-wrap { overflow-x: auto; background: #ffffff; }
table.code-tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  line-height: 1.45;
}
table.code-tbl td.ln {
  width: 1%;
  min-width: 44px;
  text-align: right;
  padding: 0 10px 0 8px;
  background: #f1f1e8;
  border-right: 1px solid #d4d4c8;
  color: #6b7280;
  user-select: none;
  vertical-align: top;
}
table.code-tbl td.ln a { color: #6b7280; }
table.code-tbl td.ln a:hover { color: #101820; }
table.code-tbl td.lc {
  padding: 0 12px;
  white-space: pre;
  color: #101820;
}
table.code-tbl tr:hover td.lc { background: #f8fbff; }
/* Classic high-contrast light-paper syntax palette */
.tk-kw  { color: #0b4f8c; font-weight: 700; }
.tk-ty  { color: #6b21a8; font-weight: 700; }
.tk-str { color: #166534; }
.tk-cm  { color: #64748b; font-style: italic; }
.tk-num { color: #b91c1c; }
.tk-var { color: #0f766e; }
.tk-op  { color: #475569; }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
.kpi {
  border: 1px solid #c9c9be;
  background: #fafaf6;
  padding: 9px 11px;
}
.kpi .label { font-size: 11px; text-transform: uppercase; color: #52606d; }
.kpi .val { font-size: 18px; font-weight: 700; color: #101820; margin-top: 2px; }
pre.ascii-chart {
  margin: 0;
  padding: 10px 12px;
  background: #101820;
  color: #e6edf3;
  font-size: 12px;
  line-height: 1.5;
  overflow-x: auto;
}
.footer {
  margin-top: 24px;
  padding-top: 10px;
  border-top: 1px solid #d4d4c8;
  font-size: 11px;
  color: #52606d;
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
END_CSS

sub _layout {
    my (%args) = @_;
    my $title  = _esc($args{title} || 'PasteGrid');
    my $active = $args{active} || '';
    my $body   = $args{body}   || '';
    my $meta   = $args{footer_note} || 'Zero-dependency Classic Perl 5 // Binary PGS1 Slab + Ring Telemetry';

    my @nav = (
        ['/',            'Grid',       $active eq 'home'],
        ['/?lang=perl',  'Perl',       $active eq 'perl'],
        ['/?lang=rust',  'Rust',       $active eq 'rust'],
        ['/?lang=c',     'C',          $active eq 'c'],
        ['/?lang=js',    'JS',         $active eq 'js'],
        ['/?lang=sql',   'SQL',        $active eq 'sql'],
        ['/stats',       'Telemetry',  $active eq 'stats'],
        ['/api/pastes',  'JSON API',   0],
        ['/health',      'Health',     0],
    );

    my $nav_html = '';
    for my $item (@nav) {
        my ($href, $lbl, $is_act) = @$item;
        my $cls = $is_act ? ' class="active"' : '';
        $nav_html .= qq{<a href="$href"$cls>$lbl</a>};
    }

    return <<"END_HTML";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$title - PasteGrid</title>
<style>
$STYLESHEET
</style>
</head>
<body>
<div class="topbar">
  <div class="brand"><a href="/" style="color:#f7f7f2;">[ PASTEGRID ]</a><span class="tag">LodgeIt-2000 // Single-Process Perl Reactor</span></div>
  <div class="nav">$nav_html</div>
</div>
<div class="wrap">
$body
<div class="footer">
  <span>PasteGrid v1.0 &mdash; $meta</span>
  <span><a href="/stats">/stats</a> &middot; <a href="/api/stats">/api/stats</a> &middot; <a href="/api/pastes">/api/pastes</a></span>
</div>
</div>
</body>
</html>
END_HTML
}

sub render_index {
    my (%args) = @_;
    my $pastes      = $args{pastes}      || [];
    my $lang_filter = $args{lang_filter} || '';
    my $lang_counts = $args{lang_counts} || {};
    my $slab        = $args{slab}        || {};
    my $fork_paste  = $args{fork_paste};
    my $error_msg   = $args{error_msg};

    my $pre_title  = $fork_paste ? ('Re: ' . $fork_paste->{title}) : '';
    my $pre_lang   = $fork_paste ? $fork_paste->{lang} : ($lang_filter || 'perl');
    my $pre_code   = $fork_paste ? $fork_paste->{code} : '';
    my $pre_parent = $fork_paste ? $fork_paste->{slug} : '';

    my $lang_opts = '';
    for my $l (PasteGrid::Highlight::supported_langs()) {
        my $sel = ($l eq $pre_lang) ? ' selected' : '';
        my $lbl = _esc(PasteGrid::Highlight::lang_label($l));
        $lang_opts .= qq{<option value="$l"$sel>$lbl</option>};
    }

    my $err_html = '';
    if (defined $error_msg && $error_msg ne '') {
        $err_html = '<div class="alert-burn">' . _esc($error_msg) . '</div>';
    }

    my $fork_hidden = $pre_parent ne ''
        ? '<input type="hidden" name="parent_slug" value="' . _esc($pre_parent) . '">'
        : '';

    my $filter_html = '';
    my $all_cnt = $lang_counts->{all} || 0;
    my $all_cls = ($lang_filter eq '') ? 'pill active' : 'pill';
    $filter_html .= qq{<a class="$all_cls" href="/">All ($all_cnt)</a>};
    for my $l (PasteGrid::Highlight::supported_langs()) {
        my $c = $lang_counts->{$l} || 0;
        my $cls = ($lang_filter eq $l) ? 'pill active' : 'pill';
        $filter_html .= qq{<a class="$cls" href="/?lang=$l">$l ($c)</a>};
    }

    my $rows_html = '';
    for my $p (@$pastes) {
        my $slug   = _esc($p->{slug});
        my $title  = _esc($p->{title});
        my $lang   = _esc($p->{lang});
        my $author = _esc($p->{author});
        my $lines  = $p->{lines} || 0;
        my $bytes  = $p->{bytes} || 0;
        my $utc    = _utc($p->{created_at});
        my $ttl_s  = $p->{expires_at} ? _utc($p->{expires_at}) : 'never';
        my $burn_b = $p->{burn} ? ' <span class="badge badge-burn">BURN</span>' : '';

        $rows_html .= <<"END_ROW";
<tr>
  <td class="slug-id"><a href="/p/$slug">#$slug</a></td>
  <td><a href="/p/$slug">$title</a>$burn_b</td>
  <td><span class="badge badge-$lang">$lang</span></td>
  <td>$author</td>
  <td>$lines L</td>
  <td>${bytes}B</td>
  <td>$ttl_s</td>
  <td>$utc</td>
  <td><a href="/raw/$slug">[raw]</a></td>
</tr>
END_ROW
    }

    if ($rows_html eq '') {
        $rows_html = '<tr><td colspan="9" style="text-align:center;color:#64748b;padding:16px;">No active pastes matching filter.</td></tr>';
    }

    my $slab_bytes = $slab->{slab_bytes} || 0;
    my $live_cnt   = $slab->{live_pastes} || 0;

    my $body = <<"END_BODY";
$err_html
<div class="panel">
  <div class="panel-hdr">
    <span>NEW PASTE // APPEND TO PGS1 SLAB</span>
    <span class="sub">Base36 slug &middot; IEEE CRC32 &middot; Single-pass highlighter</span>
  </div>
  <div class="panel-body">
    <form method="POST" action="/paste">
      $fork_hidden
      <div class="form-row">
        <div class="field grow">
          <label for="title">Title</label>
          <input id="title" type="text" name="title" value="@{[ _esc($pre_title) ]}" placeholder="e.g. select() reactor loop">
        </div>
        <div class="field">
          <label for="lang">Language</label>
          <select id="lang" name="lang">$lang_opts</select>
        </div>
        <div class="field">
          <label for="author">Author</label>
          <input id="author" type="text" name="author" value="" placeholder="anonymous">
        </div>
        <div class="field">
          <label for="ttl">TTL Expiry</label>
          <select id="ttl" name="ttl">
            <option value="0" selected>Never</option>
            <option value="60">1 minute</option>
            <option value="3600">1 hour</option>
            <option value="86400">24 hours</option>
            <option value="604800">7 days</option>
          </select>
        </div>
        <div class="field">
          <label for="burn">Burn-After-Read</label>
          <select id="burn" name="burn">
            <option value="0" selected>No</option>
            <option value="1">Yes (1 view)</option>
          </select>
        </div>
      </div>
      <div class="field" style="margin-bottom:10px;">
        <label for="code">Source Code</label>
        <textarea id="code" name="code" placeholder="Paste code here...">@{[ _esc($pre_code) ]}</textarea>
      </div>
      <button class="btn" type="submit">[ Commit Paste ]</button>
    </form>
  </div>
</div>

<div class="panel">
  <div class="panel-hdr">
    <span>RECENT PASTES (@{[ scalar(@$pastes) ]} SHOWN)</span>
    <span class="sub">Active: $live_cnt &middot; Slab: ${slab_bytes} bytes</span>
  </div>
  <div class="panel-body">
    <div class="filter-bar">$filter_html</div>
    <table class="grid">
      <thead>
        <tr>
          <th>Slug</th>
          <th>Title</th>
          <th>Lang</th>
          <th>Author</th>
          <th>Lines</th>
          <th>Size</th>
          <th>Expires</th>
          <th>Created (UTC)</th>
          <th>Raw</th>
        </tr>
      </thead>
      <tbody>
$rows_html
      </tbody>
    </table>
  </div>
</div>
END_BODY

    return _layout(
        title  => ($lang_filter ne '' ? "Recent $lang_filter pastes" : 'Recent Pastes'),
        active => ($lang_filter ne '' ? $lang_filter : 'home'),
        body   => $body,
    );
}

sub render_paste {
    my (%args) = @_;
    my $p          = $args{paste};
    my $hl         = $args{highlight};
    my $cache_hit  = $args{cache_hit} ? 'HIT' : 'MISS';
    my $burned_now = $args{burned_now} ? 1 : 0;

    my $slug   = _esc($p->{slug});
    my $title  = _esc($p->{title});
    my $lang   = _esc($p->{lang});
    my $label  = _esc(PasteGrid::Highlight::lang_label($p->{lang}));
    my $author = _esc($p->{author});
    my $utc    = _utc($p->{created_at});
    my $exp    = $p->{expires_at} ? _utc($p->{expires_at}) : 'never';
    my $crc_hx = sprintf('0x%08x', $p->{crc32} || 0);
    my $lines  = $hl->{lines} || $p->{lines} || 0;
    my $tokens = $hl->{tokens} || 0;
    my $bytes  = $p->{bytes} || 0;

    my $burn_banner = $burned_now
        ? '<div class="alert-burn">[BURN-AFTER-READ TRIGGERED] This paste has been tombstoned in the slab store. Reloading this URL will return 410 Gone.</div>'
        : '';

    my $parent_meta = ($p->{parent_slug} && $p->{parent_slug} ne '')
        ? '<span><span class="k">forked_from:</span> <span class="v"><a href="/p/' . _esc($p->{parent_slug}) . '">#' . _esc($p->{parent_slug}) . '</a></span></span>'
        : '';

    my $lang_opts = '';
    for my $l (PasteGrid::Highlight::supported_langs()) {
        my $sel = ($l eq $p->{lang}) ? ' selected' : '';
        my $lbl = _esc(PasteGrid::Highlight::lang_label($l));
        $lang_opts .= qq{<option value="$l"$sel>$lbl</option>};
    }

    my $fork_title = _esc('Re: ' . $p->{title});
    my $raw_esc    = _esc($p->{code});

    my $body = <<"END_BODY";
$burn_banner
<div class="panel">
  <div class="panel-hdr">
    <span>#$slug &mdash; $title</span>
    <span class="sub">$label &middot; $lines lines &middot; ${bytes}B &middot; HL-Cache: $cache_hit</span>
  </div>
  <div class="meta-strip">
    <span><span class="k">slug:</span> <span class="v">#$slug (id=$p->{id})</span></span>
    <span><span class="k">lang:</span> <span class="badge badge-$lang">$lang</span></span>
    <span><span class="k">author:</span> <span class="v">$author</span></span>
    <span><span class="k">created:</span> <span class="v">$utc</span></span>
    <span><span class="k">expires:</span> <span class="v">$exp</span></span>
    <span><span class="k">crc32:</span> <span class="v">$crc_hx</span></span>
    <span><span class="k">tokens:</span> <span class="v">$tokens</span></span>
    $parent_meta
  </div>
  <div class="actions">
    <a class="btn secondary" href="/raw/$slug">[ Raw Download ]</a>
    <a class="btn secondary" href="/api/p/$slug">[ JSON View ]</a>
    <a class="btn secondary" href="/?fork=$slug">[ Open in Editor ]</a>
    <a class="btn secondary" href="/">[ &larr; Back to Grid ]</a>
  </div>
  <div class="code-wrap">
$hl->{html}
  </div>
</div>

<div class="panel">
  <div class="panel-hdr">
    <span>FORK #$slug AS NEW PASTE</span>
    <span class="sub">Modify and commit a derived snippet</span>
  </div>
  <div class="panel-body">
    <form method="POST" action="/paste">
      <input type="hidden" name="parent_slug" value="$slug">
      <div class="form-row">
        <div class="field grow">
          <label for="fork_title">Title</label>
          <input id="fork_title" type="text" name="title" value="$fork_title">
        </div>
        <div class="field">
          <label for="fork_lang">Language</label>
          <select id="fork_lang" name="lang">$lang_opts</select>
        </div>
        <div class="field">
          <label for="fork_author">Author</label>
          <input id="fork_author" type="text" name="author" placeholder="anonymous">
        </div>
        <div class="field">
          <label for="fork_ttl">TTL</label>
          <select id="fork_ttl" name="ttl">
            <option value="0" selected>Never</option>
            <option value="3600">1 hour</option>
            <option value="86400">24 hours</option>
          </select>
        </div>
      </div>
      <div class="field" style="margin-bottom:10px;">
        <label for="fork_code">Code</label>
        <textarea id="fork_code" name="code">$raw_esc</textarea>
      </div>
      <button class="btn" type="submit">[ Fork Paste ]</button>
    </form>
  </div>
</div>
END_BODY

    my $active_lang = defined($p->{lang}) ? "$p->{lang}" : '';
    return _layout(
        title  => "#$slug $p->{title}",
        active => $active_lang,
        body   => $body,
    );
}

sub _ascii_bar {
    my ($val, $max, $width) = @_;
    $width ||= 28;
    my $filled = ($max > 0) ? int(($val / $max) * $width + 0.5) : 0;
    $filled = $width if $filled > $width;
    $filled = 0 if $filled < 0;
    return '[' . ('#' x $filled) . ('.' x ($width - $filled)) . ']';
}

sub render_stats {
    my (%args) = @_;
    my $tel  = $args{telemetry} || {};
    my $slab = $args{slab}      || {};
    my $hlc  = $args{hl_cache}  || {};

    my $lat = $tel->{latency_ms} || {};

    # Build ASCII latency histogram
    my $buckets = $tel->{latency_buckets} || [];
    my $max_b = 1;
    for my $b (@$buckets) {
        $max_b = $b->{count} if $b->{count} > $max_b;
    }
    my @lat_lines = ('LATENCY HISTOGRAM (RING-BUFFER & LIFETIME BUCKETS)', '-' x 68);
    for my $b (@$buckets) {
        my $bar = _ascii_bar($b->{count}, $max_b, 32);
        push @lat_lines, sprintf('%-10s %s %7d reqs', $b->{label}, $bar, $b->{count});
    }
    my $lat_ascii = _esc(join("\n", @lat_lines));

    # Build ASCII route breakdown
    my $rc = $tel->{route_counts} || {};
    my $ra = $tel->{route_avg_ms} || {};
    my $rm = $tel->{route_max_ms} || {};
    my @routes = sort { ($rc->{$b} || 0) <=> ($rc->{$a} || 0) || $a cmp $b } keys %$rc;
    my $max_r = @routes ? ($rc->{$routes[0]} || 1) : 1;

    my @route_lines = ('ROUTE HIT DISTRIBUTION & LATENCY', '-' x 78);
    if (@routes) {
        for my $rk (@routes) {
            my $cnt = $rc->{$rk} || 0;
            my $avg = defined $ra->{$rk} ? $ra->{$rk} : 0;
            my $mx  = defined $rm->{$rk} ? $rm->{$rk} : 0;
            my $bar = _ascii_bar($cnt, $max_r, 24);
            push @route_lines, sprintf('%-22s %s %6d  avg=%6.3fms max=%6.3fms',
                $rk, $bar, $cnt, $avg, $mx);
        }
    } else {
        push @route_lines, '(no requests recorded yet)';
    }
    my $route_ascii = _esc(join("\n", @route_lines));

    # Status codes summary
    my $sc = $tel->{status_counts} || {};
    my @sc_parts;
    for my $code (sort { $a <=> $b } keys %$sc) {
        push @sc_parts, "$code=$sc->{$code}";
    }
    my $sc_str = @sc_parts ? join('  ', @sc_parts) : 'none';

    # Recent ring-buffer access log rows
    my $recent = $tel->{recent} || [];
    my $recent_rows = '';
    for my $r (@$recent) {
        $recent_rows .= sprintf(
            "<tr><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td><td>%d</td><td>%.3f ms</td><td>%d B</td></tr>\n",
            _esc($r->{utc}),
            _esc($r->{method}),
            _esc($r->{path}),
            _esc($r->{route}),
            $r->{status},
            $r->{lat_ms},
            $r->{bytes},
        );
    }
    if ($recent_rows eq '') {
        $recent_rows = '<tr><td colspan="7" style="text-align:center;color:#64748b;">Ring buffer empty.</td></tr>';
    }

    my $last_comp = $slab->{last_compacted_at} ? _utc($slab->{last_compacted_at}) : 'never';

    my $body = <<"END_BODY";
<div class="kpi-grid">
  <div class="kpi"><div class="label">Total Requests</div><div class="val">$tel->{total_requests}</div></div>
  <div class="kpi"><div class="label">Throughput</div><div class="val">$tel->{req_per_sec} req/s</div></div>
  <div class="kpi"><div class="label">Latency p50 / p95</div><div class="val">$lat->{p50} / $lat->{p95} ms</div></div>
  <div class="kpi"><div class="label">Latency p99 / Max</div><div class="val">$lat->{p99} / $lat->{max} ms</div></div>
  <div class="kpi"><div class="label">Bytes Served</div><div class="val">$tel->{bytes_served} B</div></div>
  <div class="kpi"><div class="label">Ring Buffer Fill</div><div class="val">$tel->{ring_filled} / $tel->{ring_capacity}</div></div>
</div>

<div class="panel">
  <div class="panel-hdr">
    <span>LIVE RING-BUFFER LATENCY &amp; ROUTE TELEMETRY</span>
    <span class="sub">Status codes: @{[ _esc($sc_str) ]} &middot; Conns: $tel->{active_conns} (peak $tel->{peak_conns})</span>
  </div>
  <div class="panel-body">
    <pre class="ascii-chart">$lat_ascii</pre>
    <div style="height:10px;"></div>
    <pre class="ascii-chart">$route_ascii</pre>
  </div>
</div>

<div class="panel">
  <div class="panel-hdr">
    <span>BINARY SLAB STORE (PGS1) &amp; HIGHLIGHT CACHE</span>
    <span class="sub">Path: @{[ _esc($slab->{slab_path} || '') ]}</span>
  </div>
  <div class="panel-body">
    <table class="grid" style="margin-bottom:12px;">
      <thead>
        <tr>
          <th>Slab Bytes</th>
          <th>Live Pastes</th>
          <th>Dead/Expired Records</th>
          <th>Compactions</th>
          <th>Reclaimed Bytes</th>
          <th>Last Compacted</th>
          <th>HL Cache (Entries / Hit%)</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><b>$slab->{slab_bytes} B</b></td>
          <td>$slab->{live_pastes}</td>
          <td>$slab->{dead_records}</td>
          <td>$slab->{compactions}</td>
          <td>$slab->{reclaimed_bytes} B</td>
          <td>$last_comp</td>
          <td>$hlc->{entries}/$hlc->{capacity} ($hlc->{hit_pct}%)</td>
        </tr>
      </tbody>
    </table>
    <form method="POST" action="/admin/compact" style="display:inline;">
      <button class="btn" type="submit">[ Run TTL Slab Compaction Now ]</button>
    </form>
    <a class="btn secondary" href="/api/stats" style="margin-left:8px;">[ Raw /api/stats JSON ]</a>
  </div>
</div>

<div class="panel">
  <div class="panel-hdr">
    <span>RECENT ACCESS LOG (FIXED RING BUFFER TAIL)</span>
    <span class="sub">Zero unbounded growth &middot; O(1) overwrite</span>
  </div>
  <div class="panel-body">
    <table class="grid">
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Method</th>
          <th>Path</th>
          <th>Route</th>
          <th>Status</th>
          <th>Latency</th>
          <th>Bytes</th>
        </tr>
      </thead>
      <tbody>
$recent_rows
      </tbody>
    </table>
  </div>
</div>
END_BODY

    return _layout(
        title  => 'Live Telemetry & Slab Stats',
        active => 'stats',
        body   => $body,
    );
}

sub render_error {
    my ($status, $heading, $detail) = @_;
    my $body = <<"END_BODY";
<div class="panel">
  <div class="panel-hdr"><span>HTTP $status &mdash; @{[ _esc($heading) ]}</span></div>
  <div class="panel-body">
    <p>@{[ _esc($detail) ]}</p>
    <p><a class="btn secondary" href="/">[ &larr; Return to PasteGrid ]</a></p>
  </div>
</div>
END_BODY

    return _layout(
        title => "$status $heading",
        body  => $body,
    );
}

1;
