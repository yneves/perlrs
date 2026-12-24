#!/usr/bin/env node
// Zero-dependency Node.js v24 apples-to-apples baseline implementing the same 5 HTTP+DB+SSR+JSON apps.
// Uses only Node.js built-ins (node:http, node:fs, node:path) with identical seed sizes & route workloads.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

function parseArgs(argv) {
  const opts = { app: '01-slashbbs', host: '127.0.0.1', port: 0, dataDir: '/tmp/node-bench-data' };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--app') opts.app = argv[++i];
    else if (a === '--host') opts.host = argv[++i];
    else if (a === '--port') opts.port = Number(argv[++i]);
    else if (a === '--data-dir') opts.dataDir = argv[++i];
  }
  return opts;
}

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function makeSlashBBS(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const topics = ['Linux', 'Perl', 'Hardware', 'BSD', 'AskSlashBBS'];
  const stories = [];
  const commentsByStory = new Map();
  let cid = 1;
  for (let i = 1; i <= 25; i++) {
    const topic = topics[(i - 1) % topics.length];
    const story = {
      id: i,
      title: `Y2K Dispatch #${i}: ${topic} Kernel & Runtime Benchmarks`,
      author: `cmdr_${i}`,
      topic,
      dept: 'from-the-zero-deps-dept',
      score: 10 + (i % 7),
      body: `Zero-dependency classic Perl 5 and low-level select() multiplexing deliver 2030 throughput on story ${i}.`,
      created: 970000000 + i * 3600,
    };
    stories.push(story);
    const list = [];
    for (let j = 0; j < 8; j++) {
      list.push({
        id: cid++,
        story_id: i,
        parent_id: j < 3 ? 0 : list[j % 3].id,
        author: `poster_${(i + j) % 19}`,
        score: (j % 5) + 1,
        tag: j % 2 === 0 ? 'Insightful' : 'Informative',
        body: `Nested thread reply #${j + 1} discussing syscall batching, WAL framing, and 2000s SSR tables.`,
      });
    }
    commentsByStory.set(i, list);
  }
  const walPath = path.join(dataDir, 'stories.wal');
  fs.writeFileSync(walPath, JSON.stringify({ stories: stories.length, comments: cid - 1 }));
  const walBytes = fs.statSync(walPath).size;

  return (url) => {
    const p = url.pathname;
    if (p === '/health') {
      return [200, 'application/json', JSON.stringify({ status: 'ok', app: 'slashbbs', stories: stories.length, comments: cid - 1, wal_bytes: walBytes })];
    }
    if (p === '/api/stories') {
      return [200, 'application/json', JSON.stringify({ stories })];
    }
    if (p === '/api/story/1' || /^\/api\/story\/\d+$/.test(p)) {
      const id = Number(p.split('/').pop());
      const st = stories[id - 1];
      if (!st) return [404, 'application/json', '{"error":"not found"}'];
      return [200, 'application/json', JSON.stringify({ story: st, comments: commentsByStory.get(id) || [] })];
    }
    if (p === '/') {
      let html = '<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff"><table width="100%" bgcolor="#006666"><tr><td><b>SlashBBS</b></td></tr></table>';
      for (const s of stories) {
        const cnt = (commentsByStory.get(s.id) || []).length;
        html += `<table width="100%" border="1"><tr><td bgcolor="#006666"><font color="#ffffff"><b>${esc(s.title)}</b></font></td></tr><tr><td>Posted by ${esc(s.author)} [${esc(s.topic)}] (${cnt} comments)</td></tr><tr><td>${esc(s.body)}</td></tr></table>`;
      }
      html += '</body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    if (/^\/story\/\d+$/.test(p)) {
      const id = Number(p.split('/').pop());
      const st = stories[id - 1];
      if (!st) return [404, 'text/html', 'Not Found'];
      const comments = commentsByStory.get(id) || [];
      let html = `<!DOCTYPE HTML><html><head><title>SlashBBS - ${esc(st.title)}</title></head><body><h1>${esc(st.title)}</h1><p>${esc(st.body)}</p>`;
      for (const c of comments) {
        html += `<table border="1" width="95%"><tr><td bgcolor="#eeeeee"><b>${esc(c.author)}</b> (Score:${c.score}, ${esc(c.tag)})</td></tr><tr><td>${esc(c.body)}</td></tr></table>`;
      }
      html += '</body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    return [404, 'text/plain', 'Not Found'];
  };
}

function makeC2Wiki(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const titles = [
    'FrontPage', 'RecentChanges', 'PerlFive', 'SelectEventLoop', 'OkapiScoring', 'ExtremeProgramming',
    'DesignPatterns', 'UnixPhilosophy', 'TextDatabases', 'WikiNature', 'GarbageCollection', 'RegisterVM',
    'NanBoxing', 'RegexEngine', 'SocketProgramming', 'KeepAlive', 'BinaryLog', 'DeltaCompression',
    'CamelCase', 'BackLinks', 'ZeroDependencies', 'YearTwoThousand', 'TableLayout', 'HttpProtocol',
    'LineDiff', 'InvertedIndex', 'BitVector', 'SlabAllocator', 'RingBuffer', 'SystemsCraft',
  ];
  const pages = new Map();
  const postings = new Map();
  let totalLen = 0;
  for (let i = 0; i < titles.length; i++) {
    const t = titles[i];
    const body = `${t} discusses Classic Perl 5, non-blocking select event loops, Okapi BM25 inverted index search, and zero-dependency binary revlogs. See also FrontPage and PerlFive.`;
    const words = (t + ' ' + body).toLowerCase().match(/[a-z0-9]+/g) || [];
    totalLen += words.length;
    const tf = new Map();
    for (const w of words) tf.set(w, (tf.get(w) || 0) + 1);
    for (const [w, f] of tf) {
      if (!postings.has(w)) postings.set(w, []);
      postings.get(w).push([t, f]);
    }
    pages.set(t, { title: t, rev: 2, len: words.length, body });
  }
  const avgdl = totalLen / titles.length;
  fs.writeFileSync(path.join(dataDir, 'wiki.revlog'), Buffer.from('C2W1'));

  function bm25(q) {
    const terms = q.toLowerCase().match(/[a-z0-9]+/g) || [];
    const scores = new Map();
    const N = pages.size;
    for (const term of terms) {
      const list = postings.get(term);
      if (!list) continue;
      const df = list.length;
      const idf = Math.log((N - df + 0.5) / (df + 0.5) + 1);
      for (const [doc, tf] of list) {
        const dl = pages.get(doc).len;
        const sc = idf * ((tf * 2.5) / (tf + 1.5 * (0.25 + 0.75 * (dl / avgdl))));
        scores.set(doc, (scores.get(doc) || 0) + sc);
      }
    }
    return [...scores.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 10)
      .map(([title, score]) => ({ title, score: Number(score.toFixed(4)), snippet: pages.get(title).body.slice(0, 120) }));
  }

  return (url) => {
    const p = url.pathname;
    if (p === '/health') {
      return [200, 'application/json', JSON.stringify({ status: 'ok', app: 'c2wiki', pages: pages.size, revisions: pages.size * 2, terms: postings.size })];
    }
    if (p === '/api/search') {
      const q = url.searchParams.get('q') || '';
      return [200, 'application/json', JSON.stringify({ query: q, hits: bm25(q) })];
    }
    if (p === '/search') {
      const q = url.searchParams.get('q') || '';
      const hits = bm25(q);
      let html = `<!DOCTYPE HTML><html><head><title>C2Wiki Search</title></head><body bgcolor="#fffff8"><h1>C2Wiki Search: ${esc(q)}</h1><ul>`;
      for (const h of hits) html += `<li><a href="/wiki/${esc(h.title)}">${esc(h.title)}</a> (${h.score}) - ${esc(h.snippet)}</li>`;
      html += '</ul></body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    if (p.startsWith('/api/page/')) {
      const t = p.slice('/api/page/'.length) || 'FrontPage';
      const pg = pages.get(t);
      if (!pg) return [404, 'application/json', '{"error":"not found"}'];
      return [200, 'application/json', JSON.stringify(pg)];
    }
    if (p === '/' || p.startsWith('/wiki/')) {
      const t = p === '/' ? 'FrontPage' : p.slice('/wiki/'.length);
      const pg = pages.get(t);
      if (!pg) return [404, 'text/html', 'Not Found'];
      const html = `<!DOCTYPE HTML><html><head><title>C2Wiki: ${esc(pg.title)}</title></head><body bgcolor="#fffff8"><h1>${esc(pg.title)}</h1><hr><p>${esc(pg.body)}</p><hr><i>Revision ${pg.rev}</i></body></html>`;
      return [200, 'text/html; charset=utf-8', html];
    }
    return [404, 'text/plain', 'Not Found'];
  };
}

function makeBugMill(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const statuses = ['NEW', 'ASSIGNED', 'RESOLVED', 'VERIFIED', 'CLOSED'];
  const prios = ['P1', 'P2', 'P3', 'P4', 'P5'];
  const sevs = ['blocker', 'critical', 'major', 'normal', 'enhancement'];
  const comps = ['VM', 'Parser', 'Regex', 'GC', 'Networking', 'Stdlib'];
  const bugs = [];
  const idxStatus = new Map();
  const idxPrio = new Map();
  for (let i = 1; i <= 120; i++) {
    const b = {
      id: i,
      status: statuses[(i - 1) % statuses.length],
      priority: prios[(i - 1) % prios.length],
      severity: sevs[(i - 1) % sevs.length],
      component: comps[(i - 1) % comps.length],
      assignee: `dev_${(i % 7) + 1}`,
      title: `Issue #${i}: ${comps[(i - 1) % comps.length]} edge case under keep-alive load`,
    };
    bugs.push(b);
    if (!idxStatus.has(b.status)) idxStatus.set(b.status, new Set());
    idxStatus.get(b.status).add(i);
    if (!idxPrio.has(b.priority)) idxPrio.set(b.priority, new Set());
    idxPrio.get(b.priority).add(i);
  }
  fs.writeFileSync(path.join(dataDir, 'bugs.bin'), Buffer.from('BM01'));

  function query(q) {
    let wantStatus = null;
    let wantPrio = null;
    for (const tok of (q || '').split(/\s+/)) {
      if (tok.startsWith('status:')) wantStatus = tok.slice(7).split(',');
      else if (tok.startsWith('prio:')) wantPrio = tok.slice(5).split(',');
    }
    let ids = null;
    if (wantStatus) {
      ids = new Set();
      for (const s of wantStatus) for (const id of idxStatus.get(s) || []) ids.add(id);
    }
    if (wantPrio) {
      const pset = new Set();
      for (const p of wantPrio) for (const id of idxPrio.get(p) || []) pset.add(id);
      ids = ids ? new Set([...ids].filter((x) => pset.has(x))) : pset;
    }
    const list = ids ? [...ids].sort((a, b) => a - b).map((id) => bugs[id - 1]) : bugs;
    return list;
  }

  return (url) => {
    const p = url.pathname;
    if (p === '/health') {
      const open = bugs.filter((b) => b.status === 'NEW' || b.status === 'ASSIGNED').length;
      return [200, 'application/json', JSON.stringify({ status: 'ok', app: 'bugmill', bugs: bugs.length, open })];
    }
    if (p === '/api/bugs') {
      const res = query(url.searchParams.get('q') || '');
      return [200, 'application/json', JSON.stringify({ count: res.length, bugs: res })];
    }
    if (p === '/' || p === '/bugs') {
      const res = query(url.searchParams.get('q') || '');
      let html = '<!DOCTYPE HTML><html><head><title>BugMill 2.16</title></head><body><table width="100%" bgcolor="#333366"><tr><td><font color="#ffffff"><b>BugMill</b></font></td></tr></table><table border="1" width="100%"><tr><th>ID</th><th>Status</th><th>Prio</th><th>Comp</th><th>Title</th></tr>';
      for (const b of res) {
        html += `<tr><td>#${b.id}</td><td>${b.status}</td><td>${b.priority}</td><td>${b.component}</td><td>${esc(b.title)}</td></tr>`;
      }
      html += '</table></body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    if (/^\/bug\/\d+$/.test(p)) {
      const id = Number(p.split('/').pop());
      const b = bugs[id - 1];
      if (!b) return [404, 'text/html', 'Not Found'];
      return [200, 'text/html; charset=utf-8', `<!DOCTYPE HTML><html><head><title>BugMill #${b.id}</title></head><body><h1>Bug #${b.id}: ${esc(b.title)}</h1><p>${b.status} | ${b.priority} | ${b.component}</p></body></html>`];
    }
    if (p === '/reports') {
      const mat = {};
      for (const b of bugs) {
        mat[b.component] = mat[b.component] || {};
        mat[b.component][b.priority] = (mat[b.component][b.priority] || 0) + 1;
      }
      let html = '<!DOCTYPE HTML><html><head><title>BugMill Reports</title></head><body><h1>Component Matrix</h1><table border="1"><tr><th>Component</th><th>P1</th><th>P2</th><th>P3</th><th>P4</th><th>P5</th></tr>';
      for (const c of comps) {
        html += `<tr><td>${c}</td>${prios.map((pr) => `<td>${mat[c][pr] || 0}</td>`).join('')}</tr>`;
      }
      html += '</table></body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    return [404, 'text/plain', 'Not Found'];
  };
}

function makePlanetWire(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const feeds = ['use.perl.org', 'LWN Weekly', 'Advogato', 'Kuro5hin', 'Joel on Software', 'OSNews', 'Ars Technica', 'Lambda the Ultimate'];
  const items = [];
  for (let i = 1; i <= 64; i++) {
    items.push({
      id: i,
      feed_id: ((i - 1) % feeds.length) + 1,
      feed: feeds[(i - 1) % feeds.length],
      title: `Dispatch ${i}: ${feeds[(i - 1) % feeds.length]} Technical Digest`,
      body: `Aggregated RSS/Atom entry #${i} parsed into content-addressed binary storage with bitset unread tracking.`,
      read: i <= 6,
    });
  }
  fs.writeFileSync(path.join(dataDir, 'wire.bin'), Buffer.from('PW01'));
  const etag = '"pw-1"';

  return (url) => {
    const p = url.pathname;
    if (p === '/health') {
      const unread = items.filter((it) => !it.read).length;
      return [200, 'application/json', JSON.stringify({ status: 'ok', app: 'planetwire', feeds: feeds.length, items: items.length, unread, etag })];
    }
    if (p === '/api/feeds') {
      return [200, 'application/json', JSON.stringify({ feeds: feeds.map((name, idx) => ({ id: idx + 1, name, unread: 7 })) })];
    }
    if (p === '/api/items') {
      const filt = url.searchParams.get('filter') || 'all';
      const out = filt === 'unread' ? items.filter((it) => !it.read) : items;
      return [200, 'application/json', JSON.stringify({ items: out })];
    }
    if (p === '/') {
      let html = '<!DOCTYPE HTML><html><head><title>PlanetWire</title></head><body><table width="100%" border="1"><tr><td width="20%" bgcolor="#f4f4f0" valign="top"><b>PlanetWire</b><ul>';
      for (const f of feeds) html += `<li>${esc(f)} (7)</li>`;
      html += '</ul></td><td valign="top">';
      for (const it of items.slice(0, 25)) {
        html += `<p><b>${esc(it.title)}</b> [${esc(it.feed)}]<br>${esc(it.body)}</p><hr>`;
      }
      html += '</td></tr></table></body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    if (/^\/item\/\d+$/.test(p)) {
      const id = Number(p.split('/').pop());
      const it = items[id - 1];
      if (!it) return [404, 'text/html', 'Not Found'];
      return [200, 'text/html; charset=utf-8', `<!DOCTYPE HTML><html><head><title>PlanetWire - ${esc(it.title)}</title></head><body><h1>PlanetWire</h1><h2>${esc(it.title)}</h2><p>${esc(it.body)}</p></body></html>`];
    }
    return [404, 'text/plain', 'Not Found'];
  };
}

function makePasteGrid(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const langs = ['perl', 'rust', 'c', 'js', 'sql'];
  const pastes = new Map();
  const list = [];
  for (let i = 0; i < 20; i++) {
    const id = 1000 + i;
    const slug = id.toString(36);
    const lang = langs[i % langs.length];
    const code = `# Snippet ${slug} (${lang})\nmy $sum = 0;\nfor my $i (1 .. 100) { $sum += $i; }\nprint "total=$sum\\n";\n`;
    const hl = code
      .split('\n')
      .map((line, idx) => `<tr><td class="ln">${idx + 1}</td><td class="lc">${esc(line).replace(/\b(my|for|print|fn|let|SELECT|FROM)\b/g, '<span class="tk-kw">$1</span>')}</td></tr>`)
      .join('');
    const p = { id, slug, lang, title: `Paste #${id} (${lang})`, author: 'hacker', code, html: hl };
    pastes.set(slug, p);
    list.push({ id, slug, lang, title: p.title, author: p.author });
  }
  const slabPath = path.join(dataDir, 'pastes.slab');
  fs.writeFileSync(slabPath, JSON.stringify(list));
  const slabBytes = fs.statSync(slabPath).size;
  let totalReqs = 0;

  return (url) => {
    totalReqs++;
    const p = url.pathname;
    if (p === '/health') {
      return [200, 'application/json', JSON.stringify({ status: 'ok', app: 'pastegrid', pastes: list.length, slab_bytes: slabBytes })];
    }
    if (p === '/api/pastes') {
      return [200, 'application/json', JSON.stringify({ pastes: list })];
    }
    if (p === '/api/stats') {
      return [200, 'application/json', JSON.stringify({ total_requests: totalReqs, pastes: list.length, slab_bytes: slabBytes })];
    }
    if (p === '/') {
      let html = '<!DOCTYPE HTML><html><head><title>PasteGrid</title></head><body bgcolor="#f7f7f2"><h1>PasteGrid</h1><table border="1" width="100%">';
      for (const item of list) html += `<tr><td><a href="/p/${item.slug}">${item.slug}</a></td><td>${esc(item.title)}</td><td>${item.lang}</td></tr>`;
      html += '</table></body></html>';
      return [200, 'text/html; charset=utf-8', html];
    }
    if (p.startsWith('/p/')) {
      const slug = p.slice(3);
      const item = pastes.get(slug);
      if (!item) return [404, 'text/html', 'Not Found'];
      return [200, 'text/html; charset=utf-8', `<!DOCTYPE HTML><html><head><title>PasteGrid ${slug}</title></head><body><h1>PasteGrid: ${esc(item.title)}</h1><table>${item.html}</table></body></html>`];
    }
    if (p.startsWith('/raw/')) {
      const slug = p.slice(5);
      const item = pastes.get(slug);
      if (!item) return [404, 'text/plain', 'Not Found'];
      return [200, 'text/plain; charset=utf-8', item.code];
    }
    return [404, 'text/plain', 'Not Found'];
  };
}

const FACTORIES = {
  '01-slashbbs': makeSlashBBS,
  '02-c2wiki': makeC2Wiki,
  '03-bugmill': makeBugMill,
  '04-planetwire': makePlanetWire,
  '05-pastegrid': makePasteGrid,
};

const opts = parseArgs(process.argv);
const factory = FACTORIES[opts.app];
if (!factory) {
  console.error(`Unknown app: ${opts.app}`);
  process.exit(2);
}

const handler = factory(opts.dataDir);
const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  const [status, ctype, body] = handler(url);
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  res.writeHead(status, {
    'Content-Type': ctype,
    'Content-Length': buf.length,
    Connection: 'keep-alive',
  });
  res.end(buf);
});

server.keepAliveTimeout = 60000;
server.on('connection', (sock) => sock.setNoDelay(true));
server.listen(opts.port, opts.host, () => {
  const addr = server.address();
  process.stdout.write(`READY http://${opts.host}:${addr.port}\n`);
});
