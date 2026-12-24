#!/usr/bin/env node
// Zero-dependency HTTP/1.1 keep-alive load generator & parity checker for perlrs examples/bench.
// Uses raw node:net sockets with TCP_NODELAY for minimal client-side overhead.

import net from 'node:net';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';

function parseArgs(argv) {
  const opts = {
    host: '127.0.0.1',
    port: 0,
    app: '01-slashbbs',
    concurrency: 8,
    duration: 3.0,
    warmup: 0.4,
    mode: 'bench', // 'bench' | 'smoke'
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--host') opts.host = argv[++i];
    else if (a === '--port') opts.port = Number(argv[++i]);
    else if (a === '--app') opts.app = argv[++i];
    else if (a === '--concurrency') opts.concurrency = Number(argv[++i]);
    else if (a === '--duration') opts.duration = Number(argv[++i]);
    else if (a === '--warmup') opts.warmup = Number(argv[++i]);
    else if (a === '--mode') opts.mode = argv[++i];
  }
  if (!opts.port) {
    console.error('Usage: loadgen.mjs --port <PORT> --app <APP> [--concurrency 8] [--duration 3] [--mode bench|smoke]');
    process.exit(2);
  }
  return opts;
}

const APP_ROUTES = {
  '01-slashbbs': [
    { method: 'GET', path: '/', expect: 200, kind: 'html', needle: 'SlashBBS' },
    { method: 'GET', path: '/story/1', expect: 200, kind: 'html', needle: 'Score:' },
    { method: 'GET', path: '/api/stories', expect: 200, kind: 'json' },
    { method: 'GET', path: '/api/story/1', expect: 200, kind: 'json' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
  '02-c2wiki': [
    { method: 'GET', path: '/wiki/FrontPage', expect: 200, kind: 'html', needle: 'FrontPage' },
    { method: 'GET', path: '/search?q=perl+select', expect: 200, kind: 'html', needle: 'Search' },
    { method: 'GET', path: '/api/search?q=perl+select', expect: 200, kind: 'json' },
    { method: 'GET', path: '/api/page/FrontPage', expect: 200, kind: 'json' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
  '03-bugmill': [
    { method: 'GET', path: '/bugs?q=status:NEW,ASSIGNED+prio:P1,P2', expect: 200, kind: 'html', needle: 'BugMill' },
    { method: 'GET', path: '/bug/1', expect: 200, kind: 'html', needle: '#1' },
    { method: 'GET', path: '/api/bugs?q=status:NEW,ASSIGNED+prio:P1,P2', expect: 200, kind: 'json' },
    { method: 'GET', path: '/reports', expect: 200, kind: 'html', needle: 'Component' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
  '04-planetwire': [
    { method: 'GET', path: '/', expect: 200, kind: 'html', needle: 'PlanetWire' },
    { method: 'GET', path: '/item/1', expect: 200, kind: 'html', needle: 'PlanetWire' },
    { method: 'GET', path: '/api/feeds', expect: 200, kind: 'json' },
    { method: 'GET', path: '/api/items?filter=unread', expect: 200, kind: 'json' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
  '05-pastegrid': [
    { method: 'GET', path: '/', expect: 200, kind: 'html', needle: 'PasteGrid' },
    { method: 'GET', path: '/p/rs', expect: 200, kind: 'html', needle: 'PasteGrid' },
    { method: 'GET', path: '/raw/rs', expect: 200, kind: 'text' },
    { method: 'GET', path: '/api/pastes', expect: 200, kind: 'json' },
    { method: 'GET', path: '/api/stats', expect: 200, kind: 'json' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
  '06-sysmon': [
    { method: 'GET', path: '/', expect: 200, kind: 'html', needle: 'SysMon 2000' },
    { method: 'GET', path: '/api/snapshot', expect: 200, kind: 'json' },
    { method: 'GET', path: '/report.txt', expect: 200, kind: 'text', needle: 'SYSMON 2000 OPS REPORT' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
    { method: 'GET', path: '/missing', expect: 404, kind: 'text', needle: 'Not Found' },
  ],
  'apples-to-apples': [
    { method: 'GET', path: '/', expect: 200, kind: 'html', needle: 'SlashBBS' },
    { method: 'GET', path: '/api/stories', expect: 200, kind: 'json' },
    { method: 'GET', path: '/health', expect: 200, kind: 'json' },
  ],
};

function buildRequest(host, route) {
  return Buffer.from(
    `${route.method} ${route.path} HTTP/1.1\r\nHost: ${host}\r\nConnection: keep-alive\r\nUser-Agent: perlrs-loadgen/1.0\r\n\r\n`,
    'latin1'
  );
}

// Minimal fast HTTP/1.1 response parser on a keep-alive TCP socket.
class KeepAliveClient {
  constructor(host, port) {
    this.host = host;
    this.port = port;
    this.sock = null;
    this.buf = Buffer.alloc(0);
    this.pendingResolve = null;
    this.pendingReject = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: this.host, port: this.port });
      sock.setNoDelay(true);
      sock.once('connect', () => {
        this.sock = sock;
        sock.on('data', (chunk) => this._onData(chunk));
        sock.on('error', (err) => this._onClose(err));
        sock.on('close', () => this._onClose(new Error('socket closed')));
        resolve();
      });
      sock.once('error', reject);
    });
  }

  _onClose(err) {
    this.sock = null;
    if (this.pendingReject) {
      const rej = this.pendingReject;
      this.pendingResolve = null;
      this.pendingReject = null;
      rej(err);
    }
  }

  _onData(chunk) {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    this._tryParse();
  }

  _tryParse() {
    if (!this.pendingResolve) return;
    const hdrEnd = this.buf.indexOf('\r\n\r\n');
    if (hdrEnd === -1) return;

    const hdrStr = this.buf.toString('latin1', 0, hdrEnd);
    const firstNl = hdrStr.indexOf('\r\n');
    const statusLine = firstNl === -1 ? hdrStr : hdrStr.slice(0, firstNl);
    const status = Number(statusLine.split(' ')[1] || 0);

    let contentLen = -1;
    let isChunked = false;
    let connClose = false;
    const lines = hdrStr.split('\r\n');
    for (let i = 1; i < lines.length; i++) {
      const colon = lines[i].indexOf(':');
      if (colon === -1) continue;
      const k = lines[i].slice(0, colon).trim().toLowerCase();
      const v = lines[i].slice(colon + 1).trim();
      if (k === 'content-length') contentLen = Number(v);
      else if (k === 'transfer-encoding' && v.toLowerCase().includes('chunked')) isChunked = true;
      else if (k === 'connection' && v.toLowerCase() === 'close') connClose = true;
    }

    const bodyStart = hdrEnd + 4;
    if (contentLen >= 0) {
      const totalLen = bodyStart + contentLen;
      if (this.buf.length < totalLen) return;
      const body = this.buf.subarray(bodyStart, totalLen);
      this.buf = this.buf.length === totalLen ? Buffer.alloc(0) : this.buf.subarray(totalLen);
      const res = this.pendingResolve;
      this.pendingResolve = null;
      this.pendingReject = null;
      res({ status, body, connClose, totalBytes: totalLen });
      return;
    }

    if (isChunked) {
      let pos = bodyStart;
      const parts = [];
      while (true) {
        const crlf = this.buf.indexOf('\r\n', pos);
        if (crlf === -1) return;
        const sizeHex = this.buf.toString('latin1', pos, crlf).split(';')[0].trim();
        const sz = parseInt(sizeHex, 16);
        if (Number.isNaN(sz)) {
          const rej = this.pendingReject;
          this.pendingResolve = null;
          this.pendingReject = null;
          rej(new Error('invalid chunk size'));
          return;
        }
        const dataStart = crlf + 2;
        if (this.buf.length < dataStart + sz + 2) return;
        if (sz === 0) {
          const totalEnd = dataStart + 2;
          const body = Buffer.concat(parts);
          this.buf = this.buf.length === totalEnd ? Buffer.alloc(0) : this.buf.subarray(totalEnd);
          const res = this.pendingResolve;
          this.pendingResolve = null;
          this.pendingReject = null;
          res({ status, body, connClose, totalBytes: totalEnd });
          return;
        }
        parts.push(this.buf.subarray(dataStart, dataStart + sz));
        pos = dataStart + sz + 2;
      }
    }
  }

  async request(reqBuf) {
    if (!this.sock) await this.connect();
    const res = await new Promise((resolve, reject) => {
      this.pendingResolve = resolve;
      this.pendingReject = reject;
      this.sock.write(reqBuf);
    });
    if (res.connClose && this.sock) {
      this.sock.destroy();
      this.sock = null;
    }
    return res;
  }

  close() {
    if (this.sock) {
      this.sock.destroy();
      this.sock = null;
    }
  }
}

const VOLATILE_JSON_KEYS = new Set([
  'elapsed_us', 'elapsed_ms', 'render_us', 'render_ms', 'uptime_sec',
  'avg_us', 'p50_us', 'p95_us', 'p99_us', 'min_us', 'max_us',
  'requests_per_sec', 'req_per_sec', 'latency_samples', 'latency_ms',
  'latency_buckets', 'route_avg_ms', 'route_max_ms', 'buckets', 'recent',
  'bytes_served', 'total_bytes', 'slab_path',
  'pid', 'ppid', 'pgrp', 'cpu_user', 'cpu_sys', 'cpu_cuser', 'cpu_csys',
]);

function canonicalizeJson(val) {
  if (Array.isArray(val)) return val.map(canonicalizeJson);
  if (val && typeof val === 'object') {
    const out = {};
    for (const k of Object.keys(val).sort()) {
      if (VOLATILE_JSON_KEYS.has(k)) continue;
      out[k] = canonicalizeJson(val[k]);
    }
    return out;
  }
  return val;
}

function normalizeBodyForParity(kind, text) {
  if (kind === 'json') {
    return JSON.stringify(canonicalizeJson(JSON.parse(text)));
  }
  // Normalize only volatile timing/byte telemetry numbers in SSR HTML footers
  return text
    .replace(/\b\d+(?:\.\d+)?\s*(?:&mu;s|µs|us|ms)\b/gi, '<T>')
    .replace(/WAL:\s*\d+\s*bytes/gi, 'WAL: <B> bytes')
    .replace(/Slab:\s*\d+\s*bytes/gi, 'Slab: <B> bytes')
    .replace(/\(PID \d+ \| PPID \d+ \| PGRP \d+\)/g, '(PID <P> | PPID <PP> | PGRP <PG>)');
}

async function runSmoke(opts, routes) {
  const client = new KeepAliveClient(opts.host, opts.port);
  await client.connect();
  const checks = [];
  for (const r of routes) {
    const t0 = performance.now();
    const resp = await client.request(buildRequest(opts.host, r));
    const ms = performance.now() - t0;
    const text = resp.body.toString('utf8');
    if (resp.status !== r.expect) {
      throw new Error(`${opts.app} ${r.path}: expected HTTP ${r.expect}, got ${resp.status}`);
    }
    let jsonKeys = null;
    let jsonCounts = null;
    if (r.kind === 'json') {
      const parsed = JSON.parse(text);
      if (parsed === null || typeof parsed !== 'object') {
        throw new Error(`${opts.app} ${r.path}: invalid JSON payload`);
      }
      jsonKeys = Object.keys(parsed).sort();
      jsonCounts = {};
      for (const k of jsonKeys) {
        if (Array.isArray(parsed[k])) jsonCounts[k] = parsed[k].length;
      }
    } else if (r.needle && !text.includes(r.needle)) {
      throw new Error(`${opts.app} ${r.path}: HTML missing expected marker "${r.needle}"`);
    }
    const norm = normalizeBodyForParity(r.kind, text);
    const sha256 = crypto.createHash('sha256').update(norm, 'utf8').digest('hex').slice(0, 16);
    checks.push({ path: r.path, kind: r.kind, status: resp.status, bytes: resp.body.length, sha256, jsonKeys, jsonCounts, ms: Number(ms.toFixed(3)) });
  }
  client.close();
  console.log(JSON.stringify({ ok: true, app: opts.app, checks }));
}

async function runBench(opts, routes) {
  const reqBufs = routes.map((r) => buildRequest(opts.host, r));

  // Warmup & parity sanity check on 1 connection first
  const warmClient = new KeepAliveClient(opts.host, opts.port);
  await warmClient.connect();
  const warmEnd = performance.now() + opts.warmup * 1000;
  let wIdx = 0;
  while (performance.now() < warmEnd) {
    const r = routes[wIdx % routes.length];
    const resp = await warmClient.request(reqBufs[wIdx % routes.length]);
    if (resp.status !== r.expect) {
      throw new Error(`Warmup failure on ${r.path}: status ${resp.status}`);
    }
    wIdx++;
  }
  warmClient.close();

  const latenciesUs = [];
  let totalReqs = 0;
  let totalBytes = 0;
  let errors = 0;

  const startMs = performance.now();
  const endMs = startMs + opts.duration * 1000;

  const workers = [];
  for (let w = 0; w < opts.concurrency; w++) {
    workers.push(
      (async () => {
        const client = new KeepAliveClient(opts.host, opts.port);
        await client.connect();
        let idx = w;
        while (performance.now() < endMs) {
          const ri = idx % routes.length;
          const t0 = performance.now();
          try {
            const resp = await client.request(reqBufs[ri]);
            const dtUs = (performance.now() - t0) * 1000;
            if (resp.status === routes[ri].expect) {
              totalReqs++;
              totalBytes += resp.totalBytes;
              if (latenciesUs.length < 200000) latenciesUs.push(dtUs);
            } else {
              errors++;
            }
          } catch {
            errors++;
            try {
              await client.connect();
            } catch {
              break;
            }
          }
          idx++;
        }
        client.close();
      })()
    );
  }

  await Promise.all(workers);
  const elapsedSec = (performance.now() - startMs) / 1000;
  latenciesUs.sort((a, b) => a - b);
  const pct = (p) => {
    if (latenciesUs.length === 0) return 0;
    const i = Math.min(latenciesUs.length - 1, Math.floor((p / 100) * latenciesUs.length));
    return latenciesUs[i];
  };

  console.log(
    JSON.stringify({
      ok: errors === 0 && totalReqs > 0,
      app: opts.app,
      concurrency: opts.concurrency,
      elapsed_sec: Number(elapsedSec.toFixed(4)),
      requests: totalReqs,
      errors,
      rps: Number((totalReqs / elapsedSec).toFixed(1)),
      bytes: totalBytes,
      p50_ms: Number((pct(50) / 1000).toFixed(3)),
      p95_ms: Number((pct(95) / 1000).toFixed(3)),
      p99_ms: Number((pct(99) / 1000).toFixed(3)),
    })
  );
}

const opts = parseArgs(process.argv);
const routes = APP_ROUTES[opts.app];
if (!routes) {
  console.error(`Unknown app: ${opts.app}`);
  process.exit(2);
}

try {
  if (opts.mode === 'smoke') await runSmoke(opts, routes);
  else await runBench(opts, routes);
} catch (err) {
  console.error(err.message || err);
  process.exit(1);
}
