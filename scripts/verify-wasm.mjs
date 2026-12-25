#!/usr/bin/env node
// Verifies web/pkg/perlrs.wasm against all 50 one-liners in web/oneliners.js,
// plus wall-clock time import (env.perlrs_now_ms) and --with-disasm output.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ONELINERS } from '../web/oneliners.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WASM_PATH = path.join(ROOT, 'web', 'pkg', 'perlrs.wasm');

const bytes = fs.readFileSync(WASM_PATH);
const { instance } = await WebAssembly.instantiate(bytes, {
  env: { perlrs_now_ms: () => Date.now() },
});

const {
  memory,
  wasm_alloc,
  wasm_dealloc,
  wasm_run,
  wasm_result_ptr,
  wasm_result_len,
} = instance.exports;

const enc = new TextEncoder();
const dec = new TextDecoder();

function runWasm(args, stdin = '') {
  const argBytes = enc.encode(args.join('\0'));
  const inBytes = enc.encode(stdin);
  const ap = argBytes.length ? wasm_alloc(argBytes.length) : 0;
  if (argBytes.length) new Uint8Array(memory.buffer, ap, argBytes.length).set(argBytes);
  const ip = inBytes.length ? wasm_alloc(inBytes.length) : 0;
  if (inBytes.length) new Uint8Array(memory.buffer, ip, inBytes.length).set(inBytes);
  wasm_run(ap, argBytes.length, ip, inBytes.length);
  if (ap) wasm_dealloc(ap, argBytes.length);
  if (ip) wasm_dealloc(ip, inBytes.length);
  const ptr = wasm_result_ptr();
  const len = wasm_result_len();
  return JSON.parse(dec.decode(new Uint8Array(memory.buffer, ptr, len)));
}

let fails = 0;

for (const item of ONELINERS) {
  const r = runWasm([...item.flags, item.code], item.stdin);
  const hasUnexpectedStderr = Boolean(r.stderr) && !item.flags.includes('--gc-stats');
  let ok = r.exit_code === 0 && r.stdout.trim().length > 0 && !hasUnexpectedStderr;

  if (item.id === 'prime-regex') {
    const expected = '2 3 5 7 11 13 17 19 23 29 31 37 41 43 47\n';
    if (r.stdout !== expected) {
      ok = false;
      console.error(`  prime-regex mismatch: got ${JSON.stringify(r.stdout)}`);
    }
  }
  if (item.id === 'japh' && r.stdout !== 'Just another Perl hacker\n') {
    ok = false;
    console.error(`  japh mismatch: got ${JSON.stringify(r.stdout)}`);
  }
  if (item.id === 'quine' && r.stdout.trim() !== item.code) {
    ok = false;
    console.error(`  quine mismatch: got ${JSON.stringify(r.stdout.trim())}`);
  }
  if (item.id === 'bf-oneliner' && r.stdout !== 'PERL!\n') {
    ok = false;
    console.error(`  bf-oneliner mismatch: got ${JSON.stringify(r.stdout)}`);
  }
  if (item.id === 'nqueens-oneliner' && !r.stdout.startsWith('solutions=92\n')) {
    ok = false;
    console.error(`  nqueens-oneliner mismatch: got ${JSON.stringify(r.stdout.slice(0, 40))}`);
  }
  if (item.id === 'regex-3sat' && !r.stdout.startsWith('SAT: A=')) {
    ok = false;
    console.error(`  regex-3sat mismatch: got ${JSON.stringify(r.stdout)}`);
  }
  if ((item.id === 'gc-cycles' || item.id === 'gc-closures') && !(r.stats.cycles_collected > 0)) {
    ok = false;
    console.error(`  ${item.id} expected cycles_collected > 0, got`, r.stats);
  }

  if (!ok) {
    fails++;
    console.error(`[FAIL] ${item.id} (exit=${r.exit_code}) stdout=${JSON.stringify(r.stdout)} stderr=${JSON.stringify(r.stderr)}`);
  } else {
    console.log(`[PASS] ${item.id} (exit=0, out=${r.stdout.length}B, cycles=${r.stats.cycles_collected}, live=${r.stats.live})`);
  }
}

const clock = runWasm(['--with-disasm', '-e', 'print time(), " ", scalar(localtime(0)), "\\n"']);
if (
  clock.exit_code !== 0 ||
  !clock.stdout.includes('Thu Jan  1 00:00:00 1970') ||
  !(clock.disasm && clock.disasm.includes('CallBuiltin'))
) {
  fails++;
  console.error('[FAIL] clock+disasm check:', clock);
} else {
  console.log(`[PASS] clock+disasm (disasm=${clock.disasm.length}B)`);
}

console.log(`TOTAL: ${ONELINERS.length + 1 - fails}/${ONELINERS.length + 1} passed (fails=${fails})`);
if (fails > 0) process.exit(1);
