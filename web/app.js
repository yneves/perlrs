let CATEGORIES = [];
let ONELINERS = [];
let CATEGORY_LABELS = new Map();

function formatCliCommand(flags, code, bin = 'perlrs') {
  const f = (flags || []).filter(Boolean);
  const flagStr = f.length ? `${f.join(' ')} ` : '';
  const escaped = (code || '').replace(/'/g, "'\\''");
  return `${bin} ${flagStr}'${escaped}'`;
}
const CHAPTER_ORDER = [
  'overview',
  'benchmarks',
  'cliffs',
  'gc',
  'vm',
  'parity',
  'iso',
  'security',
  'research',
  'workbench',
  'oneliners',
  'install',
  'colophon',
];
const KEY_TO_CHAPTER = {
  '1': 'overview',
  '2': 'benchmarks',
  '3': 'cliffs',
  '4': 'gc',
  '5': 'vm',
  '6': 'parity',
  '7': 'iso',
  '8': 'security',
  '9': 'research',
  a: 'workbench',
  b: 'oneliners',
  c: 'install',
  d: 'colophon',
};

const FLAG_IDS = ['n', 'p', 'a', 'l', '0777', 'gc-stats'];
const RUN_TIMEOUT_MS = 5000;
const THEME_STORAGE_KEY = 'perlrs-theme';

// ── Safe DOM helper (zero innerHTML sinks) ─────────────────────────────────
function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === 'class') node.className = val;
      else if (key === 'text') node.textContent = String(val);
      else if (key.startsWith('on') && typeof val === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
}

function cssVar(name, fallback = '#2b4c7e') {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

function fmtBytes(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return `${n.toLocaleString('en-US')} B`;
}

// ── DOM References ─────────────────────────────────────────────────────────
const navWasmDot = document.getElementById('nav-wasm-dot');
const wasmStatusText = document.getElementById('wasm-status-text');
const wasmSizeText = document.getElementById('wasm-size-text');
const dataErrorBanner = document.getElementById('data-error-banner');
const themeToggle = document.getElementById('theme-toggle');
const themeToggleMobile = document.getElementById('theme-toggle-mobile');
const kbdHelpBtn = document.getElementById('kbd-help-btn');
const kbdHelp = document.getElementById('kbd-help');
const mobileToc = document.getElementById('mobile-toc');
const toastEl = document.getElementById('toast');

// Benchmarks & charts
const benchCanvas = document.getElementById('bench-chart');
const benchReadout = document.getElementById('bench-readout');
const benchLegendMain = document.getElementById('bench-legend-main');
const benchSummaryEl = document.getElementById('bench-suite-summary');
const benchSearchEl = document.getElementById('bench-search');
const benchSortEl = document.getElementById('bench-sort');
const benchTableBody = document.getElementById('bench-table-body');
const cliffCanvas = document.getElementById('cliff-chart');
const cliffReadout = document.getElementById('cliff-readout');
const cliffTableBody = document.getElementById('cliff-table-body');
const gcCanvas = document.getElementById('gc-chart');
const machoTableBody = document.getElementById('macho-table-body');
const parityFailedBody = document.getElementById('parity-failed-body');
const paritySubdirsBody = document.getElementById('parity-subdirs-body');
const parityToolsBody = document.getElementById('parity-tools-body');
const parityToolsSummary = document.getElementById('parity-tools-summary');

// Workbench
const codeEl = document.getElementById('code-input');
const stdinEl = document.getElementById('stdin-input');
const stdinWrap = document.getElementById('stdin-wrap');
const toggleStdinBtn = document.getElementById('toggle-stdin-btn');
const cliPreviewEl = document.getElementById('cli-preview');
const runBtn = document.getElementById('run-btn');
const stopBtn = document.getElementById('stop-btn');
const copyCliBtn = document.getElementById('copy-cli-btn');
const copyBannerCliBtn = document.getElementById('copy-banner-cli');
const shareBtn = document.getElementById('share-btn');
const fieldSepEl = document.getElementById('flag-F');
const modInputEl = document.getElementById('flag-M');
const outStdoutEl = document.getElementById('out-stdout');
const outStderrEl = document.getElementById('out-stderr');
const outDisasmEl = document.getElementById('out-disasm');
const stderrBadge = document.getElementById('stderr-badge');
const termMetricsEl = document.getElementById('term-metrics');

// One-liners
const catTabsEl = document.getElementById('cat-tabs');
const olSearchEl = document.getElementById('ol-search');
const olListEl = document.getElementById('ol-list');

// ── State ──────────────────────────────────────────────────────────────────
let activeChapter = 'overview';
let benchData = null;
let activeSuite = 'core';
let activeMetric = 'speedup';
let benchHitRects = [];
let cliffHitRects = [];
let hoveredBenchIdx = -1;
let hoveredCliffIdx = -1;
let activeCategory = 'all';
let worker = null;
let reqSeq = 1;
const pending = new Map();
let activeRunId = 0;
let toastTimer = null;

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 1800);
}

// ── Theme Persistence ──────────────────────────────────────────────────────
function applyTheme(theme) {
  const next = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  const label = next === 'dark' ? 'Light mode' : 'Dark mode';
  if (themeToggle) themeToggle.textContent = label;
  if (themeToggleMobile) themeToggleMobile.textContent = label;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch (_err) {
    // Ignore private-mode storage errors
  }
  redrawActiveCharts();
}

function toggleTheme() {
  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
}

if (themeToggle) themeToggle.addEventListener('click', toggleTheme);
if (themeToggleMobile) themeToggleMobile.addEventListener('click', toggleTheme);

// Keyboard help popover
if (kbdHelpBtn && kbdHelp) {
  kbdHelpBtn.addEventListener('click', () => {
    const hidden = kbdHelp.classList.toggle('hidden');
    kbdHelpBtn.setAttribute('aria-expanded', String(!hidden));
  });
}

// ── Chapter Navigation & Hash Routing ──────────────────────────────────────
function showChapter(id, { updateHash = true, scrollTop = true } = {}) {
  const target = CHAPTER_ORDER.includes(id) ? id : 'overview';
  activeChapter = target;

  document.querySelectorAll('.chapter').forEach((sec) => {
    sec.classList.toggle('is-active', sec.dataset.chapterId === target);
  });

  document.querySelectorAll('.sb-nav-btn[data-chapter]').forEach((btn) => {
    if (btn.dataset.chapter === target) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });

  if (mobileToc && mobileToc.open) mobileToc.open = false;

  if (updateHash && !location.hash.startsWith('#code=')) {
    const nextHash = `#${target}`;
    if (location.hash !== nextHash) history.replaceState(null, '', nextHash);
  }
  if (scrollTop) window.scrollTo({ top: 0, behavior: 'auto' });

  requestAnimationFrame(redrawActiveCharts);
}

document.querySelectorAll('[data-chapter]').forEach((btn) => {
  btn.addEventListener('click', () => showChapter(btn.dataset.chapter));
});

document.querySelectorAll('[data-jump]').forEach((btn) => {
  btn.addEventListener('click', () => showChapter(btn.dataset.jump));
});

document.querySelectorAll('[data-jump-ol]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const id = btn.dataset.jumpOl;
    const item = ONELINERS.find((x) => x.id === id);
    if (item) loadIntoWorkbench(item, true);
  });
});

document.addEventListener('keydown', (ev) => {
  if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
  const tag = ev.target && ev.target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || ev.target?.isContentEditable) return;

  const key = ev.key.toLowerCase();
  if (key === 't') {
    toggleTheme();
    return;
  }
  if (key === '?' && kbdHelpBtn) {
    kbdHelpBtn.click();
    return;
  }
  if (key === 'j' || ev.key === 'ArrowRight') {
    const idx = CHAPTER_ORDER.indexOf(activeChapter);
    if (idx < CHAPTER_ORDER.length - 1) showChapter(CHAPTER_ORDER[idx + 1]);
    return;
  }
  if (key === 'k' || ev.key === 'ArrowLeft') {
    const idx = CHAPTER_ORDER.indexOf(activeChapter);
    if (idx > 0) showChapter(CHAPTER_ORDER[idx - 1]);
    return;
  }
  if (KEY_TO_CHAPTER[key]) showChapter(KEY_TO_CHAPTER[key]);
});

// ── HiDPI Canvas Utility ───────────────────────────────────────────────────
function prepCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.round(rect.width);
  const h = Math.round(rect.height);
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  return { ctx, w, h };
}

function setReadout(elNode, label, metric = '') {
  if (!elNode) return;
  const labelNode = elNode.querySelector('.chart-readout-label');
  const metricNode = elNode.querySelector('.chart-readout-metric');
  const fullText = metric ? `${label}: ${metric}` : label;
  elNode.title = fullText;
  if (labelNode && metricNode) {
    labelNode.textContent = label;
    metricNode.textContent = metric;
  } else {
    elNode.textContent = fullText;
  }
}

function fmtCompactCliffMetric(r) {
  const pTime = r.perl_time_s !== null ? `${Number(r.perl_time_s).toFixed(2)}s` : '—';
  const rTime = r.perlrs_time_s !== null ? `${Number(r.perlrs_time_s).toFixed(2)}s` : '—';
  return `perl ${r.perl_status} (${pTime}) · rs ${r.perlrs_status} (${rTime})`;
}

// ── Benchmark Charts & Tables ──────────────────────────────────────────────
function drawBenchChart() {
  if (!benchData || !benchCanvas) return;
  const suite = benchData.suites[activeSuite];
  if (!suite) return;
  const setup = prepCanvas(benchCanvas);
  if (!setup) return;
  const { ctx, w, h } = setup;

  const metricKey = activeMetric === 'rss_ratio' && suite.has_rss ? 'rss_ratio' : 'speedup';
  const rows = [...suite.rows].sort((a, b) => (b[metricKey] ?? 0) - (a[metricKey] ?? 0));
  const values = rows.map((r) => Math.max(0.05, Number(r[metricKey] ?? 1)));
  const maxVal = Math.max(2, ...values);
  const minData = Math.min(...values);
  const minVal = minData < 0.8 ? Math.max(0.05, minData * 0.85) : 0.8;
  const logMin = Math.log10(minVal);
  const logMax = Math.log10(maxVal * 1.12);

  const padL = 44;
  const padR = 20;
  const padT = 24;
  const padB = 34;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const bg = cssVar('--canvas-bg', '#f5f2ea');
  const rule = cssVar('--rule', '#d6cfc2');
  const muted = cssVar('--muted', '#59534b');
  const navy = cssVar('--perl-navy', '#2b4c7e');
  const err = cssVar('--err', '#991b1b');

  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  // Horizontal log grid ticks
  const ticks = [0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 40].filter((t) => t >= minVal * 0.95 && t <= maxVal * 1.15);
  ctx.font = '10.5px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const t of ticks) {
    const y = padT + plotH * (1 - (Math.log10(t) - logMin) / (logMax - logMin));
    ctx.strokeStyle = t === 1 ? err : rule;
    ctx.lineWidth = t === 1 ? 1.5 : 1;
    ctx.setLineDash(t === 1 ? [4, 3] : []);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = t === 1 ? err : muted;
    ctx.fillText(`${t}x`, padL - 6, y);
  }

  // Bars
  const slotW = plotW / rows.length;
  const barW = Math.max(2, slotW - (rows.length > 35 ? 2 : 4));
  const yBase = padT + plotH;
  const linkHover = cssVar('--link-hover', '#143261');
  benchHitRects = [];

  for (let i = 0; i < rows.length; i += 1) {
    const val = values[i];
    const x = padL + i * slotW + (slotW - barW) / 2;
    const rawY = padT + plotH * (1 - (Math.log10(val) - logMin) / (logMax - logMin));
    const yTop = Math.min(yBase - 2, Math.max(padT, rawY));
    const isHover = i === hoveredBenchIdx;
    if (isHover) {
      ctx.fillStyle = cssVar('--perl-navy-soft', '#d5e2f2');
      ctx.fillRect(padL + i * slotW, padT, slotW, plotH);
    }
    ctx.fillStyle = val >= 1 ? (isHover ? linkHover : navy) : err;
    ctx.fillRect(x, yTop, barW, Math.max(2, yBase - yTop));
    benchHitRects.push({ idx: i, x: padL + i * slotW, w: slotW, row: rows[i], val, metricKey });
  }

  // Axis caption
  ctx.fillStyle = muted;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'bottom';
  ctx.fillText(`${suite.name} (${rows.length} workloads, sorted high → low)`, padL + plotW / 2, h - 8);
}

function renderBenchTable() {
  if (!benchData || !benchTableBody) return;
  const suite = benchData.suites[activeSuite];
  if (!suite) return;

  const q = benchSearchEl.value.trim().toLowerCase();
  const sortMode = benchSortEl.value;
  let rows = suite.rows.filter((r) => !q || r.label.toLowerCase().includes(q) || r.id.toLowerCase().includes(q));

  rows = [...rows].sort((a, b) => {
    if (sortMode === 'speedup_asc') return (a.speedup ?? 0) - (b.speedup ?? 0);
    if (sortMode === 'rss_desc') return (b.rss_ratio ?? 0) - (a.rss_ratio ?? 0);
    if (sortMode === 'name_asc') return a.label.localeCompare(b.label);
    return (b.speedup ?? 0) - (a.speedup ?? 0);
  });

  if (benchSummaryEl) {
    const rssPart = suite.has_rss && suite.geomean_rss_ratio
      ? ` · RSS ${suite.geomean_rss_ratio.toFixed(3)}x ${suite.geomean_rss_ratio >= 1.0 ? 'lighter' : 'ratio'}`
      : '';
    const countPart = typeof suite.parity_exact === 'number'
      ? `${suite.parity_exact}/${suite.total} exact (${suite.passed}/${suite.total} strict gate)`
      : `${suite.passed}/${suite.total} PASS`;
    const summaryText =
      `${suite.name}: ${countPart} · geo ${suite.geomean_speedup.toFixed(3)}x ` +
      `(${suite.min_speedup.toFixed(2)}x–${suite.max_speedup.toFixed(2)}x)${rssPart}`;
    benchSummaryEl.textContent = summaryText;
    benchSummaryEl.title = summaryText;
  }

  const frag = document.createDocumentFragment();
  for (const r of rows) {
    const rssPair = r.perlrs_rss_mb !== null && r.perl_rss_mb !== null ? `${r.perlrs_rss_mb.toFixed(2)} / ${r.perl_rss_mb.toFixed(2)}` : '—';
    const rssRat = r.rss_ratio !== null ? `${r.rss_ratio.toFixed(2)}x` : '—';
    const hasParityField = typeof r.parity === 'boolean';
    const badgeClass = r.pass ? 'pass' : (hasParityField && r.parity ? 'pass' : 'fail');
    const badgeText = r.pass ? 'PASS' : (hasParityField ? (r.parity ? 'EXACT' : 'DIFF') : 'FAIL');
    const badgeTitle = r.pass
      ? 'Exact output and within speed/RSS gate'
      : (hasParityField && r.parity ? 'Exact output parity (outside strict speed/RSS gate)' : 'Output divergence');
    frag.appendChild(
      el(
        'tr',
        null,
        el('td', { text: r.label }),
        el('td', { class: 'num', text: r.perlrs_sec !== null ? r.perlrs_sec.toFixed(4) : '—' }),
        el('td', { class: 'num', text: r.perl_sec !== null ? r.perl_sec.toFixed(4) : '—' }),
        el('td', { class: 'num', text: r.speedup !== null ? `${r.speedup.toFixed(3)}x` : '—' }),
        el('td', { class: 'num', text: rssPair }),
        el('td', { class: 'num', text: rssRat }),
        el('td', null, el('span', { class: `status-tag ${badgeClass}`, text: badgeText, title: badgeTitle }))
      )
    );
  }
  benchTableBody.replaceChildren(frag);
}

function drawCliffChart() {
  if (!benchData || !cliffCanvas) return;
  const rows = benchData.boundaries.rows;
  const setup = prepCanvas(cliffCanvas);
  if (!setup) return;
  const { ctx, w, h } = setup;

  const padL = 44;
  const padR = 16;
  const padT = 26;
  const padB = 42;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const capS = benchData.boundaries.timeout_s || 8;

  const bg = cssVar('--canvas-bg', '#f5f2ea');
  const rule = cssVar('--rule', '#d6cfc2');
  const muted = cssVar('--muted', '#59534b');
  const navy = cssVar('--perl-navy', '#2b4c7e');
  const ok = cssVar('--ok', '#047857');
  const err = cssVar('--err', '#991b1b');

  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  ctx.font = '10.5px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const t of [0, 2, 4, 6, 8]) {
    const y = padT + plotH * (1 - t / capS);
    ctx.strokeStyle = t === capS ? err : rule;
    ctx.lineWidth = t === capS ? 1.5 : 1;
    ctx.setLineDash(t === capS ? [4, 3] : []);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = t === capS ? err : muted;
    ctx.fillText(`${t}s`, padL - 6, y);
  }

  const slotW = plotW / rows.length;
  const pairW = Math.max(4, Math.min(20, slotW - 4));
  const barW = pairW / 2 - 1;
  cliffHitRects = [];

  for (let i = 0; i < rows.length; i += 1) {
    const r = rows[i];
    const cx = padL + i * slotW + slotW / 2;
    const xPerl = cx - barW - 1;
    const xRs = cx + 1;
    const perlTime = Math.min(capS, r.perl_time_s ?? capS);
    const rsTime = Math.min(capS, r.perlrs_time_s ?? 0);

    if (i === hoveredCliffIdx) {
      ctx.fillStyle = cssVar('--perl-navy-soft', '#d5e2f2');
      ctx.fillRect(padL + i * slotW, padT, slotW, plotH);
    }

    // perl v5.34.1 bar
    ctx.fillStyle = r.perl_status === 'OK' ? ok : err;
    const hPerl = Math.max(3, (perlTime / capS) * plotH);
    ctx.fillRect(xPerl, padT + plotH - hPerl, barW, hPerl);

    // perlrs bar
    ctx.fillStyle = navy;
    const hRs = Math.max(3, (rsTime / capS) * plotH);
    ctx.fillRect(xRs, padT + plotH - hRs, barW, hRs);

    // Stage number label
    ctx.fillStyle = i === hoveredCliffIdx ? cssVar('--ink', '#162235') : muted;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    ctx.fillText(String(i + 1).padStart(2, '0'), cx, padT + plotH + 8);
    cliffHitRects.push({ idx: i, x: padL + i * slotW, w: slotW, row: r });
  }

  ctx.fillStyle = muted;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'bottom';
  ctx.fillText('Wall time capped at 8.0 s (red bars = timeout or OOM cap in perl v5.34.1)', padL + plotW / 2, h - 6);
}

function renderCliffTable() {
  if (!benchData || !cliffTableBody) return;
  const frag = document.createDocumentFragment();
  for (const r of benchData.boundaries.rows) {
    const perlCls = r.perl_status === 'OK' ? 'pass' : 'fail';
    const spdTxt = r.speedup !== null ? `${r.speedup_lower_bound ? '>' : ''}${r.speedup.toFixed(2)}x` : '—';
    const rssTxt = r.rss_ratio !== null ? `${r.rss_lower_bound ? '>' : ''}${r.rss_ratio.toFixed(1)}x` : '—';
    frag.appendChild(
      el(
        'tr',
        null,
        el('td', { class: 'mono', text: r.label }),
        el('td', null, el('span', { class: `status-tag ${perlCls}`, text: r.perl_status })),
        el('td', { class: 'num', text: `${r.perl_time_s ?? '—'}s / ${r.perl_rss_mb ?? '—'}` }),
        el('td', null, el('span', { class: 'status-tag pass', text: r.perlrs_status })),
        el('td', { class: 'num', text: `${r.perlrs_time_s ?? '—'}s / ${r.perlrs_rss_mb ?? '—'}` }),
        el('td', { class: 'num', text: spdTxt }),
        el('td', { class: 'num', text: rssTxt })
      )
    );
  }
  cliffTableBody.replaceChildren(frag);
}

function drawGcChart() {
  if (!benchData || !gcCanvas) return;
  const setup = prepCanvas(gcCanvas);
  if (!setup) return;
  const { ctx, w, h } = setup;

  const coreById = new Map(benchData.suites.core.rows.map((r) => [r.id, r]));
  const bnd01 = benchData.boundaries.rows.find((r) => r.stage.startsWith('01_'));
  const items = [];
  if (bnd01) {
    items.push({ label: '01_warm_cyclic_200k', perlrs: bnd01.perlrs_rss_mb, perl: bnd01.perl_rss_mb });
  }
  if (coreById.has('cyclic_leak')) {
    const r = coreById.get('cyclic_leak');
    items.push({ label: 'cyclic_leak (400k)', perlrs: r.perlrs_rss_mb, perl: r.perl_rss_mb });
  }
  if (coreById.has('B6_3key_3node')) {
    const r = coreById.get('B6_3key_3node');
    items.push({ label: '3-key 3-node (250k)', perlrs: r.perlrs_rss_mb, perl: r.perl_rss_mb });
  }
  if (!items.length) return;

  const maxMb = Math.max(50, ...items.map((x) => Math.max(x.perl, x.perlrs))) * 1.12;
  const padL = 164;
  const padR = 54;
  const padT = 18;
  const padB = 22;
  const plotW = w - padL - padR;
  const rowH = (h - padT - padB) / items.length;

  const bg = cssVar('--canvas-bg', '#f5f2ea');
  const rule = cssVar('--rule', '#d6cfc2');
  const ink = cssVar('--ink', '#1c1917');
  const muted = cssVar('--muted', '#59534b');
  const navy = cssVar('--perl-navy', '#2b4c7e');
  const err = cssVar('--err', '#991b1b');

  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  ctx.font = '11.5px ui-monospace, SFMono-Regular, Menlo, monospace';
  items.forEach((it, idx) => {
    const yMid = padT + idx * rowH + rowH / 2;
    ctx.strokeStyle = rule;
    ctx.beginPath();
    ctx.moveTo(padL, yMid + rowH / 2 - 4);
    ctx.lineTo(w - padR, yMid + rowH / 2 - 4);
    ctx.stroke();

    ctx.fillStyle = ink;
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    ctx.fillText(it.label, padL - 12, yMid);

    // perlrs bar
    const wRs = Math.max(4, (it.perlrs / maxMb) * plotW);
    ctx.fillStyle = navy;
    ctx.fillRect(padL, yMid - 15, wRs, 13);
    ctx.fillStyle = navy;
    ctx.textAlign = 'left';
    ctx.fillText(`${it.perlrs.toFixed(2)} MB`, padL + wRs + 6, yMid - 8);

    // perl bar
    const wPerl = Math.max(4, (it.perl / maxMb) * plotW);
    ctx.fillStyle = err;
    ctx.fillRect(padL, yMid + 2, wPerl, 13);
    ctx.fillStyle = err;
    ctx.fillText(`${it.perl.toFixed(1)} MB`, Math.min(w - 6, padL + wPerl + 6), yMid + 9);
  });

  ctx.fillStyle = muted;
  ctx.font = '10.5px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = 'left';
  ctx.fillText('0 MB', padL, h - 8);
  ctx.textAlign = 'right';
  ctx.fillText(`${Math.round(maxMb)} MB`, w - padR, h - 8);
}

function renderMachoAndParityTables() {
  if (!benchData) return;
  const m = benchData.macho;
  if (machoTableBody && m) {
    const rows = [
      ['Stripped release binary', m.bin_bytes, 'Mach-O ARM64 total (default zero-JIT)'],
      ['__TEXT.__text', m.text_bytes, 'Cold & general runtime'],
      ['__TEXT.__text_hot', m.text_hot_bytes, 'Budget <= 196,608 B'],
      ['__TEXT.__text_boot', m.text_boot_bytes, 'Cold startup & CLI boot'],
      ['__TEXT.__const', m.const_bytes, 'Read-only & Unicode tables'],
      ...(m.const_uni_bytes != null ? [['__TEXT.__const_uni', m.const_uni_bytes, 'Unicode property tables']] : []),
      ['__DATA_CONST.__const', m.data_const_bytes, 'Relocated read-only data'],
    ];
    const frag = document.createDocumentFragment();
    for (const [label, bytes, role] of rows) {
      frag.appendChild(el('tr', null, el('td', { class: 'mono', text: label }), el('td', { class: 'num', text: fmtBytes(bytes) }), el('td', { text: role })));
    }
    frag.appendChild(el('tr', null, el('td', { class: 'mono', text: 'dyld_fixups' }), el('td', { class: 'num', text: String(m.dyld_fixups ?? '—') }), el('td', { text: 'Startup relocation count' })));
    machoTableBody.replaceChildren(frag);
  }

  if (parityToolsBody && benchData.tools?.rows) {
    const t = benchData.tools;
    if (parityToolsSummary) {
      parityToolsSummary.textContent = `${t.workloads_exact}/${t.workloads_total} workloads (${t.distinct_tools} unmodified upstream tools, ${t.total_loc_verified.toLocaleString('en-US')} LOC) verified 100% byte-for-byte against /usr/bin/perl v5.34.1 (0 B stdout diff, 0 B stderr).`;
    }
    const frag = document.createDocumentFragment();
    for (const r of t.rows) {
      const fmtMs = (sec) => (sec >= 1.0 ? `${sec.toFixed(2)} s` : `${(sec * 1000).toFixed(1)} ms`);
      const rssStr =
        r.perlrs_rss_mb !== null && r.perl_rss_mb !== null
          ? `${r.perlrs_rss_mb.toFixed(1)} / ${r.perl_rss_mb.toFixed(1)} MB`
          : '—';
      frag.appendChild(
        el(
          'tr',
          null,
          el('td', null, el('strong', { text: r.tool }), el('span', { class: 'muted-text mono', text: ` v${r.version}` })),
          el('td', { class: 'mono', text: r.workload }),
          el('td', { class: 'num tabular', text: r.loc.toLocaleString('en-US') }),
          el('td', { class: 'num tabular', text: fmtBytes(r.output_bytes) }),
          el('td', { class: 'num tabular ok-text', text: r.byte_exact ? '0 B' : 'DIFF' }),
          el('td', { class: 'num tabular', text: `${fmtMs(r.perlrs_sec)} vs ${fmtMs(r.perl_sec)}` }),
          el('td', { class: 'num tabular', text: rssStr })
        )
      );
    }
    parityToolsBody.replaceChildren(frag);
  }

  if (parityFailedBody && benchData.parity?.failed_files) {
    const frag = document.createDocumentFragment();
    for (const f of benchData.parity.failed_files) {
      frag.appendChild(
        el(
          'tr',
          null,
          el('td', { class: 'mono', text: f.file }),
          el('td', { class: 'num', text: String(f.ok) }),
          el('td', { class: 'num', text: String(f.not_ok) }),
          el('td', { text: f.classification })
        )
      );
    }
    parityFailedBody.replaceChildren(frag);
  }

  if (paritySubdirsBody && benchData.parity?.subdirs) {
    const frag = document.createDocumentFragment();
    for (const s of benchData.parity.subdirs) {
      frag.appendChild(
        el(
          'tr',
          null,
          el('td', { class: 'mono', text: `t/${s.dir}` }),
          el('td', { class: 'num', text: String(s.total) }),
          el('td', { class: 'num', text: String(s.passed_active) }),
          el('td', { class: 'num', text: String(s.skip_all) }),
          el('td', { class: 'num', text: String(s.failed) }),
          el('td', { class: 'num', text: `${s.timeout} / ${s.crash}` })
        )
      );
    }
    paritySubdirsBody.replaceChildren(frag);
  }

  // Update Overview stats if loaded
  const core = benchData.suites.core;
  const p = benchData.parity;
  const statCoreGeo = document.getElementById('stat-core-geo');
  const statCoreDesc = document.getElementById('stat-core-desc');
  const statParity = document.getElementById('stat-parity');
  const statParityDesc = document.getElementById('stat-parity-desc');
  const statCliffs = document.getElementById('stat-cliffs');
  if (statCoreGeo) statCoreGeo.textContent = `${core.geomean_speedup.toFixed(3)}\u00d7`;
  if (statCoreDesc) {
    const rssLabel = core.min_rss_ratio >= 1.0 ? 'lighter RSS' : 'RSS ratio';
    statCoreDesc.textContent = `geomean \u00b7 min ${core.min_speedup.toFixed(3)}\u00d7 \u00b7 max ${core.max_speedup.toFixed(3)}\u00d7 \u00b7 ${core.min_rss_ratio.toFixed(3)}\u00d7\u2013${core.max_rss_ratio.toFixed(3)}\u00d7 ${rssLabel}`;
  }
  if (statParity) statParity.textContent = `${p.files_passed_active} / ${p.files_swept}`;
  if (statParityDesc) {
    const skipStr = p.files_skip_all_false > 0
      ? `+${p.files_skip_all_legit}L/${p.files_skip_all_false}F skip_all`
      : `+${p.files_skip_all_legit}L skip_all`;
    statParityDesc.textContent = `${skipStr} \u00b7 ${p.files_crash} crash \u00b7 ${p.files_timeout} timeout \u00b7 re_tests ${p.re_tests.passed}/${p.re_tests.tested}`;
  }
  if (statCliffs) statCliffs.textContent = `${benchData.boundaries.perlrs_survived} vs ${benchData.boundaries.perl_survived}`;
  if (wasmSizeText && benchData.meta) {
    const rawMb = (benchData.meta.wasm_raw_bytes / 1_000_000).toFixed(2);
    const gzMb = (benchData.meta.wasm_gzip_bytes / 1_000_000).toFixed(2);
    wasmSizeText.textContent = `${rawMb} MB raw \u00b7 ${gzMb} MB gzip`;
  }
}

function redrawActiveCharts() {
  if (activeChapter === 'research') {
    drawResearchChart();
    return;
  }
  if (!benchData) return;
  if (activeChapter === 'benchmarks') drawBenchChart();
  else if (activeChapter === 'cliffs') drawCliffChart();
  else if (activeChapter === 'gc') drawGcChart();
}

// Interactive suite & metric controls
document.querySelectorAll('#bench-suite-btns .ctrl-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    activeSuite = btn.dataset.suite;
    document.querySelectorAll('#bench-suite-btns .ctrl-btn').forEach((b) => b.classList.toggle('is-active', b === btn));
    if (benchData && !benchData.suites[activeSuite]?.has_rss && activeMetric === 'rss_ratio') {
      activeMetric = 'speedup';
      document.querySelectorAll('#bench-metric-btns .ctrl-btn').forEach((b) => b.classList.toggle('is-active', b.dataset.metric === 'speedup'));
    }
    if (benchLegendMain) {
      benchLegendMain.textContent = activeMetric === 'rss_ratio' ? 'peak RSS ratio (log scale)' : 'perlrs speedup (log scale)';
    }
    hoveredBenchIdx = -1;
    setReadout(benchReadout, 'Hover or tap a bar to inspect');
    drawBenchChart();
    renderBenchTable();
  });
});

document.querySelectorAll('#bench-metric-btns .ctrl-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const wanted = btn.dataset.metric;
    if (wanted === 'rss_ratio' && benchData && !benchData.suites[activeSuite]?.has_rss) {
      showToast('Peak RSS not measured for One-Liners suite');
      return;
    }
    activeMetric = wanted;
    document.querySelectorAll('#bench-metric-btns .ctrl-btn').forEach((b) => b.classList.toggle('is-active', b === btn));
    if (benchLegendMain) {
      benchLegendMain.textContent = activeMetric === 'rss_ratio' ? 'peak RSS ratio (log scale)' : 'perlrs speedup (log scale)';
    }
    hoveredBenchIdx = -1;
    setReadout(benchReadout, 'Hover or tap a bar to inspect');
    drawBenchChart();
  });
});

if (benchSearchEl) benchSearchEl.addEventListener('input', renderBenchTable);
if (benchSortEl) benchSortEl.addEventListener('change', renderBenchTable);

if (benchCanvas) {
  benchCanvas.addEventListener('pointermove', (ev) => {
    const rect = benchCanvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const hit = benchHitRects.find((h) => x >= h.x && x <= h.x + h.w);
    if (hit) {
      if (hoveredBenchIdx !== hit.idx) {
        hoveredBenchIdx = hit.idx;
        drawBenchChart();
        const unit = hit.metricKey === 'rss_ratio'
          ? (hit.val >= 1.0 ? 'x lighter RSS' : 'x RSS ratio')
          : (hit.val >= 1.0 ? 'x faster' : 'x speedup');
        setReadout(benchReadout, hit.row.label, `${hit.val.toFixed(3)}${unit}`);
      }
    } else if (hoveredBenchIdx !== -1) {
      hoveredBenchIdx = -1;
      drawBenchChart();
      setReadout(benchReadout, 'Hover or tap a bar to inspect');
    }
  });
  benchCanvas.addEventListener('pointerleave', () => {
    if (hoveredBenchIdx !== -1) {
      hoveredBenchIdx = -1;
      drawBenchChart();
      setReadout(benchReadout, 'Hover or tap a bar to inspect');
    }
  });
}

if (cliffCanvas) {
  cliffCanvas.addEventListener('pointermove', (ev) => {
    const rect = cliffCanvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const hit = cliffHitRects.find((h) => x >= h.x && x <= h.x + h.w);
    if (hit) {
      if (hoveredCliffIdx !== hit.idx) {
        hoveredCliffIdx = hit.idx;
        drawCliffChart();
        setReadout(cliffReadout, hit.row.label, fmtCompactCliffMetric(hit.row));
      }
    } else if (hoveredCliffIdx !== -1) {
      hoveredCliffIdx = -1;
      drawCliffChart();
      setReadout(cliffReadout, 'Hover or tap a stage to inspect');
    }
  });
  cliffCanvas.addEventListener('pointerleave', () => {
    if (hoveredCliffIdx !== -1) {
      hoveredCliffIdx = -1;
      drawCliffChart();
      setReadout(cliffReadout, 'Hover or tap a stage to inspect');
    }
  });
}

window.addEventListener('resize', () => requestAnimationFrame(redrawActiveCharts));

async function loadBenchData() {
  try {
    const benchUrl = new URL('./data/benchmarks.json', import.meta.url);
    const resp = await fetch(benchUrl, { cache: 'no-cache' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading benchmarks.json`);
    benchData = await resp.json();
    renderBenchTable();
    renderCliffTable();
    renderMachoAndParityTables();
    redrawActiveCharts();
  } catch (err) {
    if (dataErrorBanner) {
      dataErrorBanner.textContent = `Could not load ./data/benchmarks.json: ${String(err)}`;
      dataErrorBanner.classList.remove('hidden');
    }
    if (benchSummaryEl) benchSummaryEl.textContent = 'Benchmark data unavailable.';
  }
}

// ── WebAssembly Worker Lifecycle ───────────────────────────────────────────
function setWasmStatus(state, text) {
  if (navWasmDot) navWasmDot.className = `sb-status-dot ${state}`;
  if (wasmStatusText) wasmStatusText.textContent = text;
}

function spawnWorker() {
  if (worker) {
    worker.terminate();
    worker = null;
  }
  setWasmStatus('loading', 'WASM: loading...');
  worker = new Worker(new URL('./worker.js', import.meta.url));
  worker.onmessage = (ev) => {
    const msg = ev.data;
    if (!msg) return;
    if (msg.type === 'ready') {
      setWasmStatus('ready', `WASM: ready (${msg.loadMs}ms)`);
      runBtn.disabled = false;
      return;
    }
    if (msg.type === 'error') {
      setWasmStatus('error', 'WASM: load error');
      termMetricsEl.title = 'Failed to load perlrs.wasm';
      termMetricsEl.replaceChildren(el('span', { class: 'err-text', text: 'Failed to load perlrs.wasm' }));
      outStderrEl.textContent = msg.error;
      outStderrEl.classList.remove('dim');
      return;
    }
    if (msg.type === 'result') {
      const entry = pending.get(msg.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      pending.delete(msg.id);
      entry.resolve(msg.payload);
    }
  };
  worker.onerror = (err) => {
    setWasmStatus('error', 'WASM: worker error');
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(err.message || 'Worker error'));
    }
    pending.clear();
  };
}

function runInWorker(args, stdin, withDisasm = false) {
  if (!worker) spawnWorker();
  const id = reqSeq++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      spawnWorker();
      reject(new Error(`Execution timed out after ${RUN_TIMEOUT_MS / 1000}s (worker terminated and respawned)`));
    }, RUN_TIMEOUT_MS);
    pending.set(id, { resolve, reject, timer });
    worker.postMessage({ type: 'run', id, args, stdin, withDisasm });
  });
}

// ── CLI Flags & Workbench ──────────────────────────────────────────────────
function getActiveFlags() {
  const flags = [];
  const fsep = fieldSepEl.value.trim();
  const mod = modInputEl.value.trim();
  if (mod) flags.push(`-M${mod}`);
  if (fsep) flags.push(`-F${fsep}`);
  if (document.getElementById('flag-0777').checked) flags.push('-0777');
  if (document.getElementById('flag-gc-stats').checked) flags.push('--gc-stats');
  let short = '';
  if (document.getElementById('flag-l').checked) short += 'l';
  if (document.getElementById('flag-a').checked) short += 'a';
  if (document.getElementById('flag-n').checked) short += 'n';
  if (document.getElementById('flag-p').checked) short += 'p';
  flags.push(`-${short}e`);
  return flags;
}

function syncFlagPills() {
  for (const id of FLAG_IDS) {
    const cb = document.getElementById(`flag-${id}`);
    cb.closest('.flag-pill').classList.toggle('active', cb.checked);
  }
  cliPreviewEl.textContent = formatCliCommand(getActiveFlags(), codeEl.value);
}

function applyFlags(flags) {
  for (const id of FLAG_IDS) document.getElementById(`flag-${id}`).checked = false;
  fieldSepEl.value = '';
  modInputEl.value = '';
  for (const raw of flags || []) {
    if (raw === '-0777') document.getElementById('flag-0777').checked = true;
    else if (raw === '--gc-stats') document.getElementById('flag-gc-stats').checked = true;
    else if (raw.startsWith('-F')) fieldSepEl.value = raw.slice(2);
    else if (raw.startsWith('-M')) modInputEl.value = raw.slice(2);
    else if (raw.startsWith('-') && !raw.startsWith('--')) {
      for (const ch of raw.slice(1)) {
        if (ch === 'l') document.getElementById('flag-l').checked = true;
        if (ch === 'a') document.getElementById('flag-a').checked = true;
        if (ch === 'n') document.getElementById('flag-n').checked = true;
        if (ch === 'p') document.getElementById('flag-p').checked = true;
      }
    }
  }
  syncFlagPills();
}

function setStdinVisible(visible) {
  stdinWrap.classList.toggle('hidden', !visible);
  toggleStdinBtn.textContent = visible ? 'Hide STDIN' : 'Show STDIN';
}

function selectTermTab(name) {
  document.querySelectorAll('.term-tab').forEach((btn) => {
    const active = btn.dataset.tab === name;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  outStdoutEl.classList.toggle('hidden', name !== 'stdout');
  outStderrEl.classList.toggle('hidden', name !== 'stderr');
  outDisasmEl.classList.toggle('hidden', name !== 'disasm');
}

document.querySelectorAll('.term-tab').forEach((btn) => {
  btn.addEventListener('click', () => selectTermTab(btn.dataset.tab));
});

async function runWorkbench() {
  const args = [...getActiveFlags(), codeEl.value];
  const stdin = stdinEl.value;
  activeRunId += 1;
  const myRun = activeRunId;
  runBtn.disabled = true;
  stopBtn.disabled = false;
  termMetricsEl.title = 'running in WASM...';
  termMetricsEl.textContent = 'running in WASM...';

  try {
    const res = await runInWorker(args, stdin, true);
    if (myRun !== activeRunId) return;

    const stdoutText = res.stdout || '';
    const stderrText = res.stderr || '';
    outStdoutEl.textContent = stdoutText || '(empty stdout)';
    outStdoutEl.classList.toggle('dim', !stdoutText);
    outStderrEl.textContent = stderrText || '(empty stderr)';
    outStderrEl.classList.toggle('dim', !stderrText);
    const hasErr = stderrText.length > 0;
    stderrBadge.textContent = hasErr ? String(stderrText.split('\n').filter(Boolean).length) : '0';
    stderrBadge.classList.toggle('err', hasErr && res.exit_code !== 0);
    outDisasmEl.textContent = res.disasm || '(no disassembly available)';
    outDisasmEl.classList.toggle('dim', !res.disasm);

    const st = res.stats || {};
    const metricsSummary = `exit=${res.exit_code} \u00b7 ${res.elapsed_ms}ms \u00b7 allocs=${st.allocs ?? 0} \u00b7 frees=${st.frees ?? 0} \u00b7 cycles=${st.cycles_collected ?? 0} \u00b7 live=${st.live ?? 0}`;
    termMetricsEl.title = metricsSummary;
    termMetricsEl.replaceChildren(
      el('span', { class: res.exit_code === 0 ? 'ok-text' : 'err-text', text: `exit=${res.exit_code}` }),
      ` \u00b7 ${res.elapsed_ms}ms \u00b7 allocs=${st.allocs ?? 0} \u00b7 frees=${st.frees ?? 0} \u00b7 cycles=${st.cycles_collected ?? 0} \u00b7 live=${st.live ?? 0}`
    );

    if (res.exit_code !== 0 && !stdoutText && stderrText) selectTermTab('stderr');
    else selectTermTab('stdout');
  } catch (err) {
    if (myRun !== activeRunId) return;
    outStderrEl.textContent = String(err);
    outStderrEl.classList.remove('dim');
    termMetricsEl.title = 'aborted';
    termMetricsEl.replaceChildren(el('span', { class: 'err-text', text: 'aborted' }));
    stderrBadge.textContent = '1';
    stderrBadge.classList.add('err');
    selectTermTab('stderr');
  } finally {
    if (myRun === activeRunId) {
      runBtn.disabled = false;
      stopBtn.disabled = true;
    }
  }
}

runBtn.addEventListener('click', runWorkbench);
stopBtn.addEventListener('click', () => {
  activeRunId += 1;
  for (const entry of pending.values()) {
    clearTimeout(entry.timer);
    entry.reject(new Error('Stopped by user (worker terminated and respawned)'));
  }
  pending.clear();
  spawnWorker();
  runBtn.disabled = false;
  stopBtn.disabled = true;
  termMetricsEl.title = 'stopped';
  termMetricsEl.replaceChildren(el('span', { class: 'err-text', text: 'stopped' }));
  showToast('Worker terminated and respawned');
});

codeEl.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
    e.preventDefault();
    runWorkbench();
  }
});

toggleStdinBtn.addEventListener('click', () => setStdinVisible(stdinWrap.classList.contains('hidden')));
for (const id of FLAG_IDS) document.getElementById(`flag-${id}`).addEventListener('change', syncFlagPills);
fieldSepEl.addEventListener('input', syncFlagPills);
modInputEl.addEventListener('input', syncFlagPills);
codeEl.addEventListener('input', syncFlagPills);

function copyCommand() {
  navigator.clipboard.writeText(cliPreviewEl.textContent).then(() => showToast('Copied command'));
}
copyCliBtn.addEventListener('click', copyCommand);
copyBannerCliBtn.addEventListener('click', copyCommand);

// ── Share Link (#code=) ────────────────────────────────────────────────────
function encodeShareState() {
  const payload = JSON.stringify({ f: getActiveFlags(), c: codeEl.value, s: stdinEl.value });
  const bytes = new TextEncoder().encode(payload);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function tryLoadShareHash() {
  const h = location.hash || '';
  if (!h.startsWith('#code=')) return false;
  try {
    let b64 = h.slice(6).replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    const data = JSON.parse(new TextDecoder().decode(bytes));
    applyFlags(data.f || ['-e']);
    codeEl.value = data.c || '';
    stdinEl.value = data.s || '';
    setStdinVisible(Boolean(stdinEl.value));
    syncFlagPills();
    showChapter('workbench', { updateHash: false });
    return true;
  } catch (_err) {
    return false;
  }
}

shareBtn.addEventListener('click', () => {
  const encoded = encodeShareState();
  const url = `${location.origin}${location.pathname}#code=${encoded}`;
  history.replaceState(null, '', `#code=${encoded}`);
  navigator.clipboard.writeText(url).then(
    () => showToast('Share link copied'),
    () => showToast('URL hash updated')
  );
});

// ── One-Liners Ledger ──────────────────────────────────────────────────────
function renderCategoryTabs() {
  const frag = document.createDocumentFragment();
  for (const cat of CATEGORIES) {
    frag.appendChild(
      el('button', {
        type: 'button',
        class: `ctrl-btn${cat.id === activeCategory ? ' is-active' : ''}`,
        text: cat.label,
        onClick: () => {
          activeCategory = cat.id;
          renderCategoryTabs();
          renderOneliners();
        },
      })
    );
  }
  catTabsEl.replaceChildren(frag);
}

function renderOneliners() {
  const q = olSearchEl.value.trim().toLowerCase();
  const filtered = ONELINERS.filter((item) => {
    if (activeCategory !== 'all' && item.category !== activeCategory) return false;
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.blurb.toLowerCase().includes(q) ||
      item.code.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q)
    );
  });

  if (!filtered.length) {
    olListEl.replaceChildren(el('p', { class: 'muted-text', text: `No one-liners match "${q}".` }));
    return;
  }

  const frag = document.createDocumentFragment();
  for (const item of filtered) {
    const cmdText = formatCliCommand(item.flags, item.code);
    const outBox = el('div', { class: 'ol-out hidden' });
    const runItemBtn = el('button', {
      type: 'button',
      class: 'btn btn-primary',
      text: 'Run',
      onClick: async () => {
        runItemBtn.disabled = true;
        outBox.classList.remove('hidden');
        outBox.replaceChildren(el('div', { class: 'ol-out-meta', text: 'running in WASM...' }));
        try {
          const res = await runInWorker([...item.flags, item.code], item.stdin, false);
          const st = res.stats || {};
          const meta = `exit=${res.exit_code} \u00b7 ${res.elapsed_ms}ms \u00b7 allocs=${st.allocs ?? 0} \u00b7 cycles=${st.cycles_collected ?? 0} \u00b7 live=${st.live ?? 0}`;
          const body = (res.stdout || '') + (res.stderr ? `\n[stderr]\n${res.stderr}` : '');
          outBox.replaceChildren(
            el('div', { class: `ol-out-meta${res.exit_code === 0 ? '' : ' err'}`, text: meta }),
            document.createTextNode(body.trimEnd() || '(empty output)')
          );
        } catch (err) {
          outBox.replaceChildren(el('div', { class: 'ol-out-meta err', text: String(err) }));
        } finally {
          runItemBtn.disabled = false;
        }
      },
    });

    const stdinNote = item.stdin
      ? el('span', { class: 'muted-text', text: `STDIN: ${item.stdin.split('\n').filter(Boolean).length} lines` })
      : null;

    const row = el(
      'article',
      { class: 'ol-row', id: `ol-${item.id}` },
      el(
        'div',
        { class: 'ol-row-head' },
        el('h3', { class: 'ol-title', text: item.title }),
        el('span', { class: 'ol-cat', text: CATEGORY_LABELS.get(item.category) || item.category })
      ),
      el('p', { class: 'ol-blurb', text: item.blurb }),
      el('pre', { class: 'ol-cmd', text: `$ ${cmdText}` }),
      el(
        'div',
        { class: 'ol-actions' },
        runItemBtn,
        el('button', { type: 'button', class: 'btn', text: 'Open in workbench', onClick: () => loadIntoWorkbench(item, true) }),
        el('button', { type: 'button', class: 'btn', text: 'Copy', onClick: () => navigator.clipboard.writeText(cmdText).then(() => showToast('Copied command')) }),
        stdinNote
      ),
      outBox
    );
    frag.appendChild(row);
  }
  olListEl.replaceChildren(frag);
}

function loadIntoWorkbench(item, autoRun = false) {
  applyFlags(item.flags);
  codeEl.value = item.code;
  stdinEl.value = item.stdin || '';
  setStdinVisible(Boolean(item.stdin));
  syncFlagPills();
  showChapter('workbench');
  if (autoRun) runWorkbench();
}

olSearchEl.addEventListener('input', renderOneliners);

// ── Boot ───────────────────────────────────────────────────────────────────
let savedTheme = 'light';
try {
  savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || 'light';
} catch (_err) {
  savedTheme = 'light';
}
applyTheme(savedTheme);

async function loadOnelinersData() {
  try {
    const onelinersUrl = new URL('./data/oneliners.json', import.meta.url);
    const resp = await fetch(onelinersUrl, { cache: 'no-cache' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    CATEGORIES = Array.isArray(data.categories) ? data.categories : [];
    ONELINERS = Array.isArray(data.oneliners) ? data.oneliners : [];
    CATEGORY_LABELS = new Map(CATEGORIES.map((c) => [c.id, c.label]));
    renderCategoryTabs();
    renderOneliners();
    if (!location.hash.startsWith('#code=') && ONELINERS.length && !codeEl.value) {
      const starter = ONELINERS.find((x) => x.id === 'prime-regex') || ONELINERS[0];
      applyFlags(starter.flags);
      codeEl.value = starter.code;
      stdinEl.value = starter.stdin || '';
      setStdinVisible(false);
      syncFlagPills();
    }
  } catch (_err) {
    if (olListEl) olListEl.replaceChildren(el('p', { class: 'muted-text', text: 'One-liner catalog unavailable.' }));
  }
}

if (!tryLoadShareHash()) {
  const initialHash = (location.hash || '').replace(/^#/, '');
  showChapter(CHAPTER_ORDER.includes(initialHash) ? initialHash : 'overview', { updateHash: false, scrollTop: false });
}

spawnWorker();
loadOnelinersData();
loadBenchData();
loadResearchData();

// ── Empirical Research Study Chapter (09) ──────────────────────────────────
let researchData = null;
let activeResMetric = 'commits';
let hoveredResIdx = -1;
let resHitRects = [];

const resCanvas = document.getElementById('research-chart');
const resReadout = document.getElementById('research-readout');
const resLegendA = document.getElementById('res-legend-a');
const resLegendB = document.getElementById('res-legend-b');
const resModelsBody = document.getElementById('res-models-body');
const resRootsBody = document.getElementById('res-roots-body');

function fmtCompactNum(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(n);
}

function renderResearchTables() {
  if (!researchData) return;
  const t = researchData.totals || {};
  const amp = researchData.amplification || {};
  const git = researchData.git || {};
  const cb = researchData.codebase || {};

  const kicker = document.getElementById('res-kicker');
  if (kicker && researchData.head_sha) {
    kicker.textContent = `09 \u00b7 Agentic Systems Engineering Corpus \u00b7 Snapshot ${researchData.head_sha}`;
  }
  const sSess = document.getElementById('res-stat-sessions');
  const sSessDesc = document.getElementById('res-stat-sessions-desc');
  const sTok = document.getElementById('res-stat-tokens');
  const sTokDesc = document.getElementById('res-stat-tokens-desc');
  const sCode = document.getElementById('res-stat-code');
  const sCodeDesc = document.getElementById('res-stat-code-desc');

  if (sSess) sSess.textContent = `${(t.total_sessions || 0).toLocaleString('en-US')} sessions`;
  if (sSessDesc) {
    sSessDesc.textContent = `${t.root_user_prompts || 0} human prompts \u00b7 ${(t.total_planner_turns || 0).toLocaleString('en-US')} turns (${amp.planner_turns_per_human_prompt || 0}\u00d7) \u00b7 peak ${t.max_concurrent_subagents || 0} concurrent`;
  }
  if (sTok) sTok.textContent = `${fmtCompactNum(t.grand_total_tokens || 0)} tokens`;
  if (sTokDesc) {
    sTokDesc.textContent = `${((t.overall_cache_hit_rate || 0) * 100).toFixed(2)}% prompt cache hit rate \u00b7 ${amp.cache_reuse_multiplier || 0}\u00d7 context reuse`;
  }
  if (sCode) sCode.textContent = `${(cb.total_rust_loc || 0).toLocaleString('en-US')} LOC`;
  if (sCodeDesc) {
    sCodeDesc.textContent = `${git.total_commits || 0} Git commits \u00b7 ${(t.total_tool_calls || 0).toLocaleString('en-US')} tool calls \u00b7 ${researchData.redaction?.residual_leaks ?? 0} PII leaks`;
  }

  if (resModelsBody && Array.isArray(researchData.by_model)) {
    const frag = document.createDocumentFragment();
    for (const m of researchData.by_model) {
      frag.appendChild(
        el(
          'tr',
          null,
          el('td', null, el('code', { text: m.model })),
          el('td', { class: 'num', text: (m.turns || 0).toLocaleString('en-US') }),
          el('td', { class: 'num', text: fmtCompactNum(m.input_tokens || 0) }),
          el('td', { class: 'num', text: fmtCompactNum(m.cache_read_tokens || 0) }),
          el('td', { class: 'num', text: fmtCompactNum(m.output_tokens || 0) }),
          el('td', { class: 'num', text: `${((m.cache_hit_rate || 0) * 100).toFixed(2)}%` })
        )
      );
    }
    resModelsBody.replaceChildren(frag);
  }

  if (resRootsBody && Array.isArray(researchData.per_root)) {
    const frag = document.createDocumentFragment();
    for (const r of researchData.per_root) {
      frag.appendChild(
        el(
          'tr',
          null,
          el('td', null, el('code', { text: r.id })),
          el('td', { text: r.label }),
          el('td', { class: 'num', text: String(r.total_sessions || 0) }),
          el('td', { class: 'num', text: String(r.root_user_inputs || 0) }),
          el('td', { class: 'num', text: (r.planner_turns || 0).toLocaleString('en-US') }),
          el('td', { class: 'num', text: (r.tool_calls || 0).toLocaleString('en-US') }),
          el('td', { class: 'num', text: fmtCompactNum(r.total_tokens || 0) })
        )
      );
    }
    resRootsBody.replaceChildren(frag);
  }
}

function drawResearchChart() {
  if (!resCanvas || !researchData || !Array.isArray(researchData.daily)) return;
  const prep = prepCanvas(resCanvas);
  if (!prep) return;
  const { ctx, w, h } = prep;
  const rows = researchData.daily;
  resHitRects = [];

  const padL = 52;
  const padR = 20;
  const padT = 18;
  const padB = 34;
  const cw = w - padL - padR;
  const ch = h - padT - padB;
  if (cw <= 0 || ch <= 0 || !rows.length) return;

  const ink = cssVar('--muted', '#4b5e78');
  const rule = cssVar('--rule', '#c2d0e0');
  const navy = cssVar('--perl-navy', '#2b4c7e');
  const ok = cssVar('--ok', '#047857');
  const strong = cssVar('--ink', '#162235');

  const isTok = activeResMetric === 'tokens';
  const maxVal = isTok
    ? Math.max(1, ...rows.map((r) => (r.tokens || 0) / 1e9))
    : Math.max(1, ...rows.map((r) => Math.max(r.commits || 0, r.sessions_started || 0)));

  ctx.strokeStyle = rule;
  ctx.fillStyle = ink;
  ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';

  for (let i = 0; i <= 4; i += 1) {
    const frac = i / 4;
    const y = padT + ch * (1 - frac);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(padL + cw, y);
    ctx.stroke();
    const tick = maxVal * frac;
    ctx.fillText(isTok ? `${tick.toFixed(1)}B` : String(Math.round(tick)), padL - 8, y);
  }

  const slotW = cw / rows.length;
  rows.forEach((r, idx) => {
    const cx = padL + idx * slotW;
    const isHov = idx === hoveredResIdx;
    resHitRects.push({ x: cx, w: slotW, idx, row: r });

    if (isTok) {
      const bw = Math.min(48, slotW * 0.52);
      const bx = cx + (slotW - bw) / 2;
      const val = (r.tokens || 0) / 1e9;
      const bh = (val / maxVal) * ch;
      ctx.fillStyle = isHov ? ok : navy;
      ctx.fillRect(bx, padT + ch - bh, bw, bh);
    } else {
      const bw = Math.min(26, slotW * 0.28);
      const gap = 4;
      const x1 = cx + slotW / 2 - bw - gap / 2;
      const x2 = cx + slotW / 2 + gap / 2;
      const h1 = ((r.commits || 0) / maxVal) * ch;
      const h2 = ((r.sessions_started || 0) / maxVal) * ch;
      ctx.fillStyle = navy;
      ctx.globalAlpha = isHov ? 1 : 0.88;
      ctx.fillRect(x1, padT + ch - h1, bw, h1);
      ctx.fillStyle = ok;
      ctx.fillRect(x2, padT + ch - h2, bw, h2);
      ctx.globalAlpha = 1;
    }

    ctx.fillStyle = isHov ? strong : ink;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    ctx.fillText(r.date.slice(5), cx + slotW / 2, padT + ch + 10);
  });
}

document.querySelectorAll('#res-metric-btns .ctrl-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    activeResMetric = btn.dataset.resMetric;
    document.querySelectorAll('#res-metric-btns .ctrl-btn').forEach((b) => b.classList.toggle('is-active', b === btn));
    if (resLegendA && resLegendB) {
      if (activeResMetric === 'tokens') {
        resLegendA.textContent = 'Gross tokens (Billions)';
        resLegendB.textContent = 'Highlighted day';
      } else {
        resLegendA.textContent = 'Git commits landed';
        resLegendB.textContent = 'Sessions started';
      }
    }
    hoveredResIdx = -1;
    setReadout(resReadout, 'Hover or tap a day to inspect');
    drawResearchChart();
  });
});

if (resCanvas) {
  resCanvas.addEventListener('pointermove', (ev) => {
    const rect = resCanvas.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const hit = resHitRects.find((item) => x >= item.x && x <= item.x + item.w);
    if (hit) {
      if (hoveredResIdx !== hit.idx) {
        hoveredResIdx = hit.idx;
        drawResearchChart();
        const r = hit.row;
        setReadout(
          resReadout,
          r.date,
          `${r.commits} commits \u00b7 ${r.sessions_started} sessions \u00b7 ${fmtCompactNum(r.tokens)} tok`
        );
      }
    } else if (hoveredResIdx !== -1) {
      hoveredResIdx = -1;
      drawResearchChart();
      setReadout(resReadout, 'Hover or tap a day to inspect');
    }
  });
  resCanvas.addEventListener('pointerleave', () => {
    if (hoveredResIdx !== -1) {
      hoveredResIdx = -1;
      drawResearchChart();
      setReadout(resReadout, 'Hover or tap a day to inspect');
    }
  });
}

async function loadResearchData() {
  try {
    const researchUrl = new URL('./data/research.json', import.meta.url);
    const resp = await fetch(researchUrl, { cache: 'no-cache' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    researchData = await resp.json();
    renderResearchTables();
    if (activeChapter === 'research') drawResearchChart();
  } catch (_err) {
    // Non-fatal if research.json is absent
  }
}
