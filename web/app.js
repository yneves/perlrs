import { CATEGORIES, ONELINERS, formatCliCommand } from './oneliners.js';

// ── DOM references ─────────────────────────────────────────────────────────
const statusPill = document.getElementById('wasm-status');
const statusText = document.getElementById('wasm-status-text');
const wasmSizeEl = document.getElementById('wasm-size-stat');
const codeEl = document.getElementById('code-input');
const stdinEl = document.getElementById('stdin-input');
const stdinWrap = document.getElementById('stdin-wrap');
const toggleStdinBtn = document.getElementById('toggle-stdin-btn');
const cliPreviewEl = document.getElementById('cli-preview');
const runBtn = document.getElementById('run-btn');
const stopBtn = document.getElementById('stop-btn');
const copyCliBtn = document.getElementById('copy-cli-btn');
const shareBtn = document.getElementById('share-btn');
const copyBannerCliBtn = document.getElementById('copy-banner-cli');
const fieldSepEl = document.getElementById('flag-F');
const modInputEl = document.getElementById('flag-M');
const outStdoutEl = document.getElementById('out-stdout');
const outStderrEl = document.getElementById('out-stderr');
const outDisasmEl = document.getElementById('out-disasm');
const stderrBadge = document.getElementById('stderr-badge');
const termMetricsEl = document.getElementById('term-metrics');
const catTabsEl = document.getElementById('cat-tabs');
const olSearchEl = document.getElementById('ol-search');
const olListEl = document.getElementById('ol-list');
const toastEl = document.getElementById('toast');

const FLAG_IDS = ['n', 'p', 'a', 'l', '0777', 'gc-stats'];
const RUN_TIMEOUT_MS = 5000;

let worker = null;
let workerReady = false;
let reqSeq = 1;
const pending = new Map();
let activeRunId = null;
let activeCategory = 'all';
let toastTimer = null;

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 1800);
}

function setStatus(state, text) {
  statusPill.className = `status-pill ${state}`;
  statusText.textContent = text;
}

// ── Worker Lifecycle (with Stop / Timeout / Instant Respawn) ───────────────
function spawnWorker() {
  if (worker) {
    worker.terminate();
    worker = null;
  }
  workerReady = false;
  setStatus('loading', 'wasm: loading...');
  worker = new Worker('./worker.js');
  worker.onmessage = (ev) => {
    const msg = ev.data;
    if (!msg) return;
    if (msg.type === 'ready') {
      workerReady = true;
      setStatus('ready', `wasm: ready (${msg.loadMs}ms)`);
      runBtn.disabled = false;
      return;
    }
    if (msg.type === 'error') {
      workerReady = false;
      setStatus('error', 'wasm: load error');
      termMetricsEl.innerHTML = `<span class="fail">Failed to load perlrs.wasm</span>`;
      outStderrEl.textContent = msg.error;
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
    setStatus('error', 'wasm: worker error');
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
      reject(new Error(`Execution timed out after ${RUN_TIMEOUT_MS / 1000}s (worker terminated & respawned)`));
    }, RUN_TIMEOUT_MS);
    pending.set(id, { resolve, reject, timer });
    worker.postMessage({ type: 'run', id, args, stdin, withDisasm });
  });
}

// ── CLI Flag Helpers ───────────────────────────────────────────────────────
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
  for (const id of FLAG_IDS) {
    document.getElementById(`flag-${id}`).checked = false;
  }
  fieldSepEl.value = '';
  modInputEl.value = '';

  for (const raw of flags || []) {
    if (raw === '-0777') {
      document.getElementById('flag-0777').checked = true;
    } else if (raw === '--gc-stats') {
      document.getElementById('flag-gc-stats').checked = true;
    } else if (raw.startsWith('-F')) {
      fieldSepEl.value = raw.slice(2);
    } else if (raw.startsWith('-M')) {
      modInputEl.value = raw.slice(2);
    } else if (raw.startsWith('-') && !raw.startsWith('--')) {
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

// ── Output Tabs ────────────────────────────────────────────────────────────
function selectTermTab(name) {
  document.querySelectorAll('.term-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === name);
  });
  outStdoutEl.classList.toggle('hidden', name !== 'stdout');
  outStderrEl.classList.toggle('hidden', name !== 'stderr');
  outDisasmEl.classList.toggle('hidden', name !== 'disasm');
}

document.querySelectorAll('.term-tab').forEach((btn) => {
  btn.addEventListener('click', () => selectTermTab(btn.dataset.tab));
});

// ── Playground Run / Stop / Share ──────────────────────────────────────────
async function runPlayground() {
  const code = codeEl.value;
  const stdin = stdinEl.value;
  const flags = getActiveFlags();
  const args = [...flags, code];

  activeRunId = (activeRunId || 0) + 1;
  const myRun = activeRunId;
  runBtn.disabled = true;
  stopBtn.disabled = false;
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
    const exitCls = res.exit_code === 0 ? 'ok' : 'fail';
    termMetricsEl.innerHTML =
      `<span class="${exitCls}">exit=${res.exit_code}</span>` +
      ` · ${res.elapsed_ms}ms` +
      ` · allocs=${st.allocs ?? 0}` +
      ` · frees=${st.frees ?? 0}` +
      ` · cycles=${st.cycles_collected ?? 0}` +
      ` · live=${st.live ?? 0}`;

    if (res.exit_code !== 0 && !stdoutText && stderrText) {
      selectTermTab('stderr');
    } else {
      selectTermTab('stdout');
    }
  } catch (err) {
    if (myRun !== activeRunId) return;
    outStderrEl.textContent = String(err);
    outStderrEl.classList.remove('dim');
    termMetricsEl.innerHTML = `<span class="fail">aborted</span>`;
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

runBtn.addEventListener('click', runPlayground);
stopBtn.addEventListener('click', () => {
  activeRunId = (activeRunId || 0) + 1;
  for (const entry of pending.values()) {
    clearTimeout(entry.timer);
    entry.reject(new Error('Stopped by user (worker terminated & respawned)'));
  }
  pending.clear();
  spawnWorker();
  runBtn.disabled = false;
  stopBtn.disabled = true;
  termMetricsEl.innerHTML = `<span class="fail">stopped</span>`;
  showToast('Worker terminated & respawned');
});

codeEl.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
    e.preventDefault();
    runPlayground();
  }
});

toggleStdinBtn.addEventListener('click', () => {
  setStdinVisible(stdinWrap.classList.contains('hidden'));
});

for (const id of FLAG_IDS) {
  document.getElementById(`flag-${id}`).addEventListener('change', syncFlagPills);
}
fieldSepEl.addEventListener('input', syncFlagPills);
modInputEl.addEventListener('input', syncFlagPills);
codeEl.addEventListener('input', syncFlagPills);

copyCliBtn.addEventListener('click', () => {
  navigator.clipboard.writeText(cliPreviewEl.textContent).then(() => showToast('Copied CLI command'));
});
copyBannerCliBtn.addEventListener('click', () => {
  navigator.clipboard.writeText(cliPreviewEl.textContent).then(() => showToast('Copied CLI command'));
});

// ── Share Link (#hash encoding) ────────────────────────────────────────────
function encodeShareState() {
  const payload = JSON.stringify({
    f: getActiveFlags(),
    c: codeEl.value,
    s: stdinEl.value,
  });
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
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const data = JSON.parse(new TextDecoder().decode(bytes));
    applyFlags(data.f || ['-e']);
    codeEl.value = data.c || '';
    stdinEl.value = data.s || '';
    setStdinVisible(Boolean(stdinEl.value));
    syncFlagPills();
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
    () => showToast('Share link copied to clipboard'),
    () => showToast('URL hash updated')
  );
});

// ── One-Liners Gallery Rendering & Inline Execution ────────────────────────
function renderCategoryTabs() {
  catTabsEl.innerHTML = '';
  for (const cat of CATEGORIES) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `cat-tab${cat.id === activeCategory ? ' active' : ''}`;
    btn.textContent = cat.label;
    btn.addEventListener('click', () => {
      activeCategory = cat.id;
      renderCategoryTabs();
      renderOneliners();
    });
    catTabsEl.appendChild(btn);
  }
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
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
    olListEl.innerHTML = `<p style="color:#52606d;font-style:italic;padding:8px 0;">No one-liners match "${escapeHtml(q)}".</p>`;
    return;
  }

  olListEl.innerHTML = '';
  for (const item of filtered) {
    const card = document.createElement('article');
    card.className = 'ol-card';
    card.id = `ol-${item.id}`;
    const cmdText = formatCliCommand(item.flags, item.code);
    const stdinBadge = item.stdin
      ? `<span class="ol-stdin-badge">stdin: ${item.stdin.split('\n').filter(Boolean).length} lines</span>`
      : '';

    card.innerHTML = `
      <div class="ol-card-head">
        <h3 class="ol-title">${escapeHtml(item.title)}</h3>
        <span class="ol-cat">${escapeHtml(item.category)}</span>
      </div>
      <p class="ol-blurb">${escapeHtml(item.blurb)}</p>
      <pre class="ol-cmd">$ ${escapeHtml(cmdText)}</pre>
      <div class="ol-actions">
        <button type="button" class="btn btn-primary btn-sm" data-action="run">▶ Run Inline</button>
        <button type="button" class="btn btn-sm" data-action="load">Load in Playground</button>
        <button type="button" class="btn btn-sm" data-action="copy">Copy CLI</button>
        ${stdinBadge}
      </div>
      <div class="ol-out hidden"></div>
    `;

    const outBox = card.querySelector('.ol-out');
    card.querySelector('[data-action="run"]').addEventListener('click', async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      outBox.classList.remove('hidden');
      outBox.innerHTML = `<div class="ol-out-meta">running in WASM...</div>`;
      try {
        const res = await runInWorker([...item.flags, item.code], item.stdin, false);
        const st = res.stats || {};
        const cls = res.exit_code === 0 ? '' : ' err';
        const meta = `exit=${res.exit_code} · ${res.elapsed_ms}ms · allocs=${st.allocs ?? 0} · cycles=${st.cycles_collected ?? 0} · live=${st.live ?? 0}`;
        const body = (res.stdout || '') + (res.stderr ? `\n[stderr]\n${res.stderr}` : '');
        outBox.innerHTML = `<div class="ol-out-meta${cls}">${escapeHtml(meta)}</div>${escapeHtml(body.trimEnd() || '(empty output)')}`;
      } catch (err) {
        outBox.innerHTML = `<div class="ol-out-meta err">${escapeHtml(String(err))}</div>`;
      } finally {
        btn.disabled = false;
      }
    });

    card.querySelector('[data-action="load"]').addEventListener('click', () => {
      loadIntoPlayground(item, true);
    });

    card.querySelector('[data-action="copy"]').addEventListener('click', () => {
      navigator.clipboard.writeText(cmdText).then(() => showToast('Copied CLI command'));
    });

    olListEl.appendChild(card);
  }
}

function loadIntoPlayground(item, autoRun = false) {
  applyFlags(item.flags);
  codeEl.value = item.code;
  stdinEl.value = item.stdin || '';
  setStdinVisible(Boolean(item.stdin));
  syncFlagPills();
  document.getElementById('playground').scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (autoRun) {
    runPlayground();
  }
}

// Sidebar category jump links
document.querySelectorAll('[data-jump-cat]').forEach((a) => {
  a.addEventListener('click', (e) => {
    e.preventDefault();
    activeCategory = a.dataset.jumpCat;
    olSearchEl.value = '';
    renderCategoryTabs();
    renderOneliners();
    document.getElementById('oneliners').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
});

olSearchEl.addEventListener('input', renderOneliners);

// Measure actual WASM file size via HEAD
fetch('./pkg/perlrs.wasm', { method: 'HEAD' })
  .then((r) => {
    const len = r.headers.get('content-length');
    if (len && wasmSizeEl) {
      const kb = (Number(len) / 1024).toFixed(0);
      wasmSizeEl.textContent = `${kb} KB`;
    }
  })
  .catch(() => {});

// ── Boot ───────────────────────────────────────────────────────────────────
renderCategoryTabs();
renderOneliners();

if (!tryLoadShareHash()) {
  const starter = ONELINERS.find((x) => x.id === 'prime-regex') || ONELINERS[0];
  applyFlags(starter.flags);
  codeEl.value = starter.code;
  stdinEl.value = starter.stdin || '';
  setStdinVisible(false);
  syncFlagPills();
}

spawnWorker();
