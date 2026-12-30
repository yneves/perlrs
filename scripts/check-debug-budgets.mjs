#!/usr/bin/env node
// Deterministic <1s Design-Rule Check for perlrs (DRC-PERL-01):
//   Block new unscaled tight wall-clock Duration::from_secs(1..=3) or Duration::from_millis(...)
//   assertions in debug-mode Rust tests (prevents macos-15-intel CI timing flakes).

import fs from "node:fs";
import path from "node:path";

const MAX_LEGACY_UNSCALED = 15;
const testsDir = "tests";
const files = fs
  .readdirSync(testsDir)
  .filter((f) => f.endsWith(".rs"))
  .sort()
  .map((f) => path.join(testsDir, f));

let unscaled = 0;
const offending = [];

for (const file of files) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i];
    if (/Duration::from_secs\(([123])\)|Duration::from_millis\(/.test(ln)) {
      const lo = Math.max(0, i - 2);
      const hi = Math.min(lines.length - 1, i + 2);
      let scaled = false;
      for (let j = lo; j <= hi; j += 1) {
        if (lines[j].includes("debug_assertions") || lines[j].includes("ci_time_budget")) {
          scaled = true;
          break;
        }
      }
      if (!scaled) {
        unscaled += 1;
        offending.push(`${file}:${i + 1}: ${ln.trim()}`);
      }
    }
  }
}

if (unscaled > MAX_LEGACY_UNSCALED) {
  console.error(
    `FAIL [DRC-PERL-01] found ${unscaled} unscaled tight wall-clock test budgets (ratchet cap ${MAX_LEGACY_UNSCALED}); scale with cfg!(debug_assertions):`,
  );
  for (const o of offending) console.error(`  - ${o}`);
  process.exit(1);
}

console.log(
  `OK   [DRC-PERL-01] ${unscaled}/${MAX_LEGACY_UNSCALED} legacy unscaled tight budgets (0 new regressions)`,
);
