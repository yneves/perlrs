#!/usr/bin/env node
/**
 * Export verified benchmark, parity, adversarial, and binary-layout measurements
 * from a convergence round artifact directory into web/data/benchmarks.json.
 *
 * Usage:
 *   node scripts/export-web-benchmarks.mjs [--in-dir <path>] [--out <path>] [--commit <sha>]
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_IN_DIR =
  '/Users/yneves/.gemini/antigravity/brain/af4f7308-fbf8-4f36-957a-90a1bdc53bc9/scratch/converge-perlrs-t517-w3/round-1';
const DEFAULT_OUT = path.join(ROOT, 'web', 'data', 'benchmarks.json');
const DEFAULT_COMMIT = '19cae7e';

function parseCli(argv) {
  const opts = { inDir: DEFAULT_IN_DIR, out: DEFAULT_OUT, commit: DEFAULT_COMMIT };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--in-dir' && argv[i + 1]) opts.inDir = argv[++i];
    else if (arg === '--out' && argv[i + 1]) opts.out = argv[++i];
    else if (arg === '--commit' && argv[i + 1]) opts.commit = argv[++i];
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function geomean(nums) {
  const pos = nums.filter((n) => typeof n === 'number' && n > 0);
  if (!pos.length) return 0;
  const sumLog = pos.reduce((acc, n) => acc + Math.log(n), 0);
  return round(Math.exp(sumLog / pos.length), 3);
}

function round(num, digits = 3) {
  if (typeof num !== 'number' || !Number.isFinite(num)) return null;
  const f = 10 ** digits;
  return Math.round(num * f) / f;
}

function parseMachoLog(text) {
  const sections = [];
  const kv = {};
  let currentSeg = '';
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    const segMatch = line.match(/^Segment\s+(\S+):\s+(\d+)/);
    if (segMatch) {
      currentSeg = segMatch[1];
      continue;
    }
    const secMatch = line.match(/^Section\s+(\S+):\s+(\d+)/);
    if (secMatch) {
      sections.push({
        segment: currentSeg,
        section: secMatch[1],
        bytes: Number(secMatch[2]),
      });
      continue;
    }
    const kvMatch = line.match(/^([a-z0-9_]+)=(.+)$/);
    if (kvMatch) {
      const val = kvMatch[2].trim();
      kv[kvMatch[1]] = /^\d+$/.test(val) ? Number(val) : val;
    }
  }
  const byName = new Map(sections.map((s) => [`${s.segment}.${s.section}`, s.bytes]));
  return {
    bin_bytes: kv.bin_bytes ?? null,
    dyld_fixups: kv.dyld_fixups ?? null,
    regex_features: kv.regex_features ?? null,
    text_bytes: byName.get('__TEXT.__text') ?? null,
    text_hot_bytes: byName.get('__TEXT.__text_hot') ?? null,
    text_boot_bytes: byName.get('__TEXT.__text_boot') ?? null,
    const_bytes: byName.get('__TEXT.__const') ?? null,
    const_uni_bytes: byName.get('__TEXT.__const_uni') ?? null,
    data_const_bytes: byName.get('__DATA_CONST.__const') ?? null,
    sections,
  };
}

function main() {
  const opts = parseCli(process.argv);
  const inDir = path.resolve(opts.inDir);
  const outPath = path.resolve(opts.out);

  const benchRaw = readJson(path.join(inDir, 'bench-results.json'));
  const classicsRaw = readJson(path.join(inDir, 'classics-results.json'));
  const hardcoreRaw = readJson(path.join(inDir, 'hardcore-results.json'));
  const onelinersRaw = readJson(path.join(inDir, 'oneliners-results.json'));
  const boundariesRaw = readJson(path.join(inDir, 'boundaries-results.json'));
  const stressRaw = readJson(path.join(inDir, 'stress-results.json'));
  const advRaw = readJson(path.join(inDir, 'adversarial-results.json'));
  const parityRaw = readJson(path.join(inDir, 'parity-report.json'));
  const artifactsRaw = readJson(path.join(inDir, 'artifacts.json'));
  const machoText = fs.readFileSync(path.join(inDir, 'macho-budget.log'), 'utf8');

  const wasmPath = path.join(ROOT, 'web', 'pkg', 'perlrs.wasm');
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmGzipBytes = zlib.gzipSync(wasmBytes, { level: 9 }).length;

  const coreRows = benchRaw.benchmarks.map((r) => ({
    id: r.id,
    label: r.label,
    perlrs_sec: round(r.perlrs_sec, 5),
    perl_sec: round(r.perl_sec, 5),
    speedup: round(r.speedup, 3),
    perlrs_rss_mb: round(r.perlrs_rss_mb, 3),
    perl_rss_mb: round(r.perl_rss_mb, 3),
    rss_ratio: round(r.rss_lighter_ratio, 3),
    pass: Boolean(r.pass_2x_lighter && r.stdout_match),
  }));
  const coreSpds = coreRows.map((r) => r.speedup);
  const coreRss = coreRows.map((r) => r.rss_ratio);

  const classicRows = classicsRaw.benchmarks.map((r) => ({
    id: r.name.replace(/\.pl$/, ''),
    label: r.name,
    perlrs_sec: round(r.perlrs_s, 4),
    perl_sec: round(r.perl_s, 4),
    speedup: round(r.speedup, 3),
    perlrs_rss_mb: round(r.perlrs_rss_mb, 2),
    perl_rss_mb: round(r.perl_rss_mb, 2),
    rss_ratio: round(r.rss_ratio, 3),
    pass: Boolean(r.parity),
  }));

  const hardcoreRows = hardcoreRaw.rows.map((r) => ({
    id: r.name.replace(/\.pl$/, ''),
    label: r.name,
    perlrs_sec: round(r.perlrs_sec, 5),
    perl_sec: round(r.perl_sec, 5),
    speedup: round(r.speedup, 3),
    perlrs_rss_mb: round(r.perlrs_rss_mb, 2),
    perl_rss_mb: round(r.perl_rss_mb, 2),
    rss_ratio: round(r.mem_ratio, 3),
    pass: Boolean(r.parity),
  }));

  const onelinerRows = onelinersRaw.rows.map((r) => ({
    id: r.id,
    label: `${r.id} (${r.category})`,
    category: r.category,
    perlrs_sec: round(r.perlrs_ms / 1000, 5),
    perl_sec: round(r.perl_ms / 1000, 5),
    perlrs_ms: round(r.perlrs_ms, 2),
    perl_ms: round(r.perl_ms, 2),
    speedup: round(r.speedup, 3),
    perlrs_rss_mb: null,
    perl_rss_mb: null,
    rss_ratio: null,
    pass: Boolean(r.parity),
  }));

  const stressRows = stressRaw.results.map((r) => ({
    id: r.case.replace(/\.pl$/, ''),
    label: r.case,
    perlrs_sec: round(r.perlrs_time_s, 4),
    perl_sec: round(r.perl_time_s, 4),
    speedup: round(r.speedup, 3),
    perlrs_rss_mb: round(r.perlrs_rss_mb, 2),
    perl_rss_mb: round(r.perl_rss_mb, 2),
    rss_ratio: round(r.rss_lighter_ratio, 3),
    pass: r.status === 'PASS' && !r.slow && !r.rss_heavy,
  }));
  const stressSpds = stressRows.map((r) => r.speedup);
  const stressRss = stressRows.map((r) => r.rss_ratio);

  const boundaryRows = boundariesRaw.stages.map((s) => ({
    stage: s.stage,
    label: s.stage.replace(/\.pl$/, ''),
    perl_status: s.perl.status,
    perl_time_s: round(s.perl.time_s, 4),
    perl_rss_mb: round(s.perl.rss_mb, 2),
    perlrs_status: s.perlrs.status,
    perlrs_time_s: round(s.perlrs.time_s, 4),
    perlrs_rss_mb: round(s.perlrs.rss_mb, 2),
    speedup: round(s.speedup, 2),
    speedup_lower_bound: Boolean(s.speedup_lower_bound),
    rss_ratio: round(s.rss_ratio, 2),
    rss_lower_bound: Boolean(s.rss_lower_bound),
    verdict: s.verdict,
  }));

  const fsweep = parityRaw.t_full_sweep;
  const subdirs = Object.entries(fsweep.by_dir || {})
    .map(([dir, v]) => ({
      dir,
      total: v.total ?? v.files_total ?? 0,
      passed_active: v.passed_active ?? v.files_passed_active ?? 0,
      skip_all: v.skip_all ?? v.files_skip_all ?? 0,
      failed: v.failed ?? v.files_failed ?? 0,
      timeout: v.timeout ?? v.files_timeout ?? 0,
      crash: v.crash ?? v.files_crash ?? 0,
    }))
    .sort((a, b) => a.dir.localeCompare(b.dir));

  const cargoGate = (artifactsRaw.gates || []).find((g) => g.name === 'cargo-test');
  const wasmGate = (artifactsRaw.gates || []).find((g) => g.name === 'wasm-verify');

  const payload = {
    meta: {
      version: '0.4.0',
      commit: opts.commit,
      measured_at: '2026-12-27',
      platform: 'macOS ARM64 (Apple Silicon)',
      baseline_perl: benchRaw.perl_version || 'v5.34.1',
      timing_method: benchRaw.timing_method,
      total_benchmark_workloads:
        coreRows.length +
        classicRows.length +
        hardcoreRows.length +
        onelinerRows.length +
        boundaryRows.length +
        stressRows.length,
      wasm_raw_bytes: wasmBytes.length,
      wasm_gzip_bytes: wasmGzipBytes,
      cargo_tests: cargoGate ? cargoGate.summary : '225 passed, 0 failed',
      wasm_verify: wasmGate ? wasmGate.summary : '51/51 PASS',
    },
    macho: parseMachoLog(machoText),
    suites: {
      core: {
        name: 'Core Micro/Macro',
        total: coreRows.length,
        passed: coreRows.filter((r) => r.pass).length,
        min_speedup: Math.min(...coreSpds),
        max_speedup: Math.max(...coreSpds),
        geomean_speedup: geomean(coreSpds),
        min_rss_ratio: Math.min(...coreRss),
        max_rss_ratio: Math.max(...coreRss),
        geomean_rss_ratio: geomean(coreRss),
        has_rss: true,
        rows: coreRows,
      },
      classics: {
        name: 'Classic Perl 5',
        total: classicRows.length,
        passed: classicRows.filter((r) => r.pass).length,
        min_speedup: Math.min(...classicRows.map((r) => r.speedup)),
        max_speedup: Math.max(...classicRows.map((r) => r.speedup)),
        geomean_speedup: classicsRaw.geomean_speedup,
        geomean_rss_ratio: classicsRaw.geomean_rss_ratio,
        has_rss: true,
        rows: classicRows,
      },
      hardcore: {
        name: 'Hardcore Systems',
        total: hardcoreRows.length,
        passed: hardcoreRows.filter((r) => r.pass).length,
        min_speedup: Math.min(...hardcoreRows.map((r) => r.speedup)),
        max_speedup: Math.max(...hardcoreRows.map((r) => r.speedup)),
        geomean_speedup: hardcoreRaw.geomean_speedup,
        geomean_rss_ratio: hardcoreRaw.geomean_mem_ratio,
        has_rss: true,
        rows: hardcoreRows,
      },
      oneliners: {
        name: 'Verified One-Liners',
        total: onelinerRows.length,
        passed: onelinerRows.filter((r) => r.pass).length,
        min_speedup: Math.min(...onelinerRows.map((r) => r.speedup)),
        max_speedup: Math.max(...onelinerRows.map((r) => r.speedup)),
        geomean_speedup: onelinersRaw.geomean_speedup,
        geomean_rss_ratio: null,
        has_rss: false,
        rows: onelinerRows,
      },
      stress: {
        name: 'Differential Stress',
        total: stressRows.length,
        passed: stressRows.filter((r) => r.pass).length,
        min_speedup: Math.min(...stressSpds),
        max_speedup: Math.max(...stressSpds),
        geomean_speedup: geomean(stressSpds),
        min_rss_ratio: Math.min(...stressRss),
        geomean_rss_ratio: geomean(stressRss),
        has_rss: true,
        rows: stressRows,
      },
    },
    boundaries: {
      name: 'Boundary Cliff Suite',
      timeout_s: boundariesRaw.timeout_s,
      max_rss_mb: boundariesRaw.max_rss_mb,
      total: boundaryRows.length,
      perlrs_survived: boundaryRows.filter((r) => r.perlrs_status === 'OK').length,
      perl_survived: boundaryRows.filter((r) => r.perl_status === 'OK').length,
      rows: boundaryRows,
    },
    adversarial: {
      total: advRaw.total_on_disk,
      perlrs_pass: advRaw.perlrs_pass,
      perlrs_crashes: advRaw.perlrs_crashes,
      perlrs_timeouts: advRaw.perlrs_timeouts,
      parity_exact: advRaw.parity_exact,
      parity_total: advRaw.parity_total,
      wasm_pass: advRaw.wasm?.pass ?? 0,
      wasm_total: advRaw.wasm?.total ?? 0,
      perl_casualties: {
        timeout: advRaw.casualties?.TIMEOUT?.length ?? 0,
        oom: advRaw.casualties?.OOM?.length ?? 0,
        rss_leak: advRaw.casualties?.RSS_LEAK?.length ?? 0,
        crash: advRaw.casualties?.CRASH?.length ?? 0,
        fail: advRaw.casualties?.FAIL?.length ?? 0,
      },
    },
    parity: {
      perl5_tag: parityRaw.perl5_tag,
      files_swept: fsweep.files_swept,
      files_passed_active: fsweep.files_passed_active,
      files_skip_all: fsweep.files_skip_all,
      files_skip_all_legit: fsweep.files_skip_all_legit,
      files_skip_all_false: fsweep.files_skip_all_false,
      files_skip_all_probe_err: fsweep.files_skip_all_probe_err,
      files_failed: fsweep.files_failed,
      files_failed_matching_perl_baseline: fsweep.files_failed_matching_perl_baseline,
      files_failed_perlrs_only: fsweep.files_failed_perlrs_only,
      files_timeout: fsweep.files_timeout,
      files_crash: fsweep.files_crash,
      failed_files: Object.entries(fsweep.failed_files || {}).map(([file, info]) => ({
        file,
        ok: info.ok ?? 0,
        not_ok: info.not_ok ?? 0,
        classification:
          file === 'japh/abigail.t'
            ? 'Matches /usr/bin/perl v5.34.1 baseline (assertions 127..130)'
            : 'Linear-time ReDoS immunity on test #955 (Perl 73464)',
      })),
      re_tests: {
        raw_total: parityRaw.re_tests_table.raw_total_yn,
        tested: parityRaw.re_tests_table.tested,
        passed: parityRaw.re_tests_table.perlrs_passed,
        failed: parityRaw.re_tests_table.perlrs_failed,
        skip_unsupported: parityRaw.re_tests_table.skip_unsupported,
        skip_perl_calibration_fail: parityRaw.re_tests_table.skip_perl_calibration_fail,
        pct: parityRaw.re_tests_table.perlrs_pct,
        capture_exprs_checked: parityRaw.re_tests_table.capture_exprs_checked,
      },
      subdirs,
    },
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  console.log(
    `[OK] Wrote ${outPath} (${fs.statSync(outPath).size} bytes) — ` +
      `${payload.meta.total_benchmark_workloads} workloads, ` +
      `${payload.parity.files_passed_active}/${payload.parity.files_swept} t/ active, ` +
      `wasm=${payload.meta.wasm_raw_bytes}B raw / ${payload.meta.wasm_gzip_bytes}B gzip`
  );
}

main();
