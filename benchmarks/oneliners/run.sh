#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/target/release/perlrs"
PERL="${PERL:-perl}"
NO_JIT=0
JSON_OUT="/tmp/perlrs-oneliners-report.json"

while [ $# -gt 0 ]; do
    case "$1" in
        --no-jit) NO_JIT=1; shift ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        *) echo "Unknown flag: $1" >&2; exit 2 ;;
    esac
done

if [ ! -x "$BIN" ]; then
    echo "Building release binary..."
    (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$(dirname "$JSON_OUT")"

node - "$ROOT" "$BIN" "$PERL" "$NO_JIT" "$JSON_OUT" <<'JS'
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';

const [root, binPath, perlPath, noJitStr, jsonOut] = process.argv.slice(2);
const noJit = noJitStr === '1';
const mod = await import(pathToFileURL(path.join(root, 'web', 'oneliners.js')).href);
const ONELINERS = mod.ONELINERS;

const envRs = { ...process.env };
if (noJit) envRs.PERLRS_NO_JIT = '1';

const perlVer = spawnSync(perlPath, ['-e', 'print $^V'], { encoding: 'utf8' }).stdout.trim();
const mode = noJit ? 'NO_JIT' : 'JIT';

console.log(`=== 50 Hardcore & Classic Perl One-Liners: perlrs (${mode}) vs perl ${perlVer} ===\n`);
console.log(`${'ID'.padEnd(24)} ${'CAT'.padEnd(10)} ${'PERL_MS'.padStart(8)} ${'RS_MS'.padStart(8)} ${'SPEEDUP'.padStart(8)} | ${'OUT_B'.padStart(6)} | PARITY`);
console.log('-'.repeat(84));

let fails = 0;
const rows = [];
const speedups = [];

function runOne(exe, args, stdin, env) {
  const t0 = performance.now();
  const r = spawnSync(exe, args, { input: stdin || '', encoding: 'utf8', env, timeout: 15000 });
  const ms = performance.now() - t0;
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '', ms };
}

for (const item of ONELINERS) {
  const rsArgs = [...item.flags, item.code];
  const plArgs = [...item.flags.filter((f) => f !== '--gc-stats'), item.code];

  // Warmup + parity check
  const pl0 = runOne(perlPath, plArgs, item.stdin, process.env);
  const rs0 = runOne(binPath, rsArgs, item.stdin, envRs);

  // Normalize JSON::PP key order only for json-query (Perl hash randomization!)
  let pOut = pl0.stdout;
  let rOut = rs0.stdout;
  if (item.id === 'json-query') {
    const norm = (s) => {
      const idx = s.indexOf('{');
      if (idx < 0) return s;
      const obj = JSON.parse(s.slice(idx));
      const sorted = Object.fromEntries(Object.keys(obj).sort().map((k) => [k, obj[k]]));
      return s.slice(0, idx) + JSON.stringify(sorted);
    };
    pOut = norm(pOut);
    rOut = norm(rOut);
  } else if (item.id === 'anagrams') {
    // values %g hash iteration order varies by hash seed
    const norm = (s) => s.trim().split('\n').sort().join('\n');
    pOut = norm(pOut);
    rOut = norm(rOut);
  }

  let ok = pl0.status === 0 && rs0.status === 0 && pOut === rOut && rOut.trim().length > 0;
  if (item.id === 'quine') {
    if (rs0.stdout.trim() !== item.code) ok = false;
  }
  if (!ok) fails++;

  // Interleaved median of 3 runs
  const pt = [], rt = [];
  for (let k = 0; k < 3; k++) {
    if (k % 2 === 0) {
      pt.push(runOne(perlPath, plArgs, item.stdin, process.env).ms);
      rt.push(runOne(binPath, rsArgs, item.stdin, envRs).ms);
    } else {
      rt.push(runOne(binPath, rsArgs, item.stdin, envRs).ms);
      pt.push(runOne(perlPath, plArgs, item.stdin, process.env).ms);
    }
  }
  pt.sort((a, b) => a - b);
  rt.sort((a, b) => a - b);
  const pMed = pt[1], rMed = rt[1];
  const spd = rMed > 0 ? pMed / rMed : 0;
  if (ok) speedups.push(spd);

  console.log(
    `${item.id.padEnd(24)} ${item.category.padEnd(10)} ${pMed.toFixed(2).padStart(7)}ms ${rMed.toFixed(2).padStart(7)}ms ${spd.toFixed(2).padStart(7)}x | ${String(rs0.stdout.length).padStart(6)} | ${ok ? 'EXACT' : `FAIL(p=${pl0.status},r=${rs0.status})`}`
  );
  if (!ok) {
    console.error(`  perl out:   ${JSON.stringify(pl0.stdout.slice(0, 160))}`);
    console.error(`  perlrs out: ${JSON.stringify(rs0.stdout.slice(0, 160))}`);
    if (pl0.stderr) console.error(`  perl err:   ${pl0.stderr.slice(0, 160)}`);
    if (rs0.stderr) console.error(`  perlrs err: ${rs0.stderr.slice(0, 160)}`);
  }

  rows.push({
    id: item.id,
    category: item.category,
    perl_ms: Number(pMed.toFixed(3)),
    perlrs_ms: Number(rMed.toFixed(3)),
    speedup: Number(spd.toFixed(3)),
    out_bytes: rs0.stdout.length,
    parity: ok,
  });
}

const geo = speedups.length ? Math.exp(speedups.reduce((a, b) => a + Math.log(Math.max(b, 1e-6)), 0) / speedups.length) : 0;
const faster = rows.filter((r) => r.parity && r.speedup >= 1.0).length;
console.log('-'.repeat(84));
console.log(`SUMMARY (${mode}): parity=${rows.length - fails}/${rows.length} EXACT | faster=${faster}/${rows.length} (geomean ${geo.toFixed(2)}x)`);

fs.writeFileSync(jsonOut, JSON.stringify({
  mode,
  perl_version: perlVer,
  total: rows.length,
  parity_passed: rows.length - fails,
  faster_count: faster,
  geomean_speedup: Number(geo.toFixed(3)),
  rows,
}, null, 2) + '\n');

if (fails > 0) process.exit(1);
JS
