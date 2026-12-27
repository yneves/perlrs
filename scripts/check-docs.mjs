#!/usr/bin/env node
// Zero-dependency corpus form and vocabulary checker for perlrs (`docs/code/form.md`).
// Enforces FM-02, FM-03, FM-04, FM-05, FM-06, FM-08, FM-09, FM-10, and FM-24.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const errors = [];

function err(rule, file, line, msg) {
  const rel = path.relative(ROOT, file);
  const loc = line ? `${rel}:${line}` : rel;
  errors.push(`[${rule}] ${loc}: ${msg}`);
}

function walkMarkdown(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkMarkdown(full));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out.sort();
}

function walkSourceFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name === "target" ||
      entry.name === ".git" ||
      entry.name === "node_modules"
    ) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSourceFiles(full));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name);
      if ([".rs", ".md", ".sh", ".mjs", ".py", ".js", ".html", ".json"].includes(ext)) {
        out.push(full);
      }
    }
  }
  return out.sort();
}

function extractClauseIds(line) {
  const ids = [];
  for (const rm of line.matchAll(/`(VM|GC|RE|SE|PT|FM)-(\d{2,4})`[–-]`\1-(\d{2,4})`/g)) {
    const [, pfx, aStr, bStr] = rm;
    const a = Number(aStr);
    const b = Number(bStr);
    for (let n = a; n <= b; n++) {
      ids.push(`${pfx}-${String(n).padStart(aStr.length, "0")}`);
    }
  }
  for (const cm of line.matchAll(/\b((?:VM|GC|RE|SE|PT|FM)-\d{2,4})\b/g)) {
    ids.push(cm[1]);
  }
  return ids;
}

const specFiles = walkMarkdown(path.join(ROOT, "docs", "spec"));
const codeFiles = walkMarkdown(path.join(ROOT, "docs", "code"));
const archFiles = walkMarkdown(path.join(ROOT, "docs", "architecture"));
const lawFiles = [...specFiles, ...codeFiles, ...archFiles];

const allDocs = [
  path.join(ROOT, "README.md"),
  path.join(ROOT, "CONTRIBUTING.md"),
  path.join(ROOT, "SECURITY.md"),
  path.join(ROOT, "CHANGELOG.md"),
  path.join(ROOT, "AGENTS.md"),
  ...walkMarkdown(path.join(ROOT, "docs")),
].filter((f) => fs.existsSync(f));

const changelogPath = path.join(ROOT, "CHANGELOG.md");
const glossaryPath = path.join(ROOT, "docs", "spec", "glossary.md");
const selfPath = path.join(ROOT, "scripts", "check-docs.mjs");

// 1. Parse docs/spec/register.md for FM-05
const registerPath = path.join(ROOT, "docs", "spec", "register.md");
const registered = new Map(); // id -> { ownerAbs, line }
const registerCounts = { VM: 0, GC: 0, RE: 0, SE: 0, PT: 0, FM: 0 };

if (!fs.existsSync(registerPath)) {
  err("FM-05", registerPath, 0, "missing docs/spec/register.md");
} else {
  const lines = fs.readFileSync(registerPath, "utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(
      /^\|\s*`((?:VM|GC|RE|SE|PT|FM)-\d{2,4})`\s*\|\s*\[[^\]]+\]\(([^)#]+)\)\s*\|/
    );
    if (!m) continue;
    const [, id, ownerHref] = m;
    const ownerAbs = path.resolve(path.dirname(registerPath), ownerHref);
    if (registered.has(id)) {
      err("FM-05", registerPath, i + 1, `duplicate clause identifier \`${id}\``);
    } else {
      registered.set(id, { ownerAbs, line: i + 1 });
      const prefix = id.split("-")[0];
      registerCounts[prefix] = (registerCounts[prefix] || 0) + 1;
    }
  }
}

// 2. Check law documents (docs/spec/*, docs/code/*, docs/architecture/*) for FM-02, FM-03, FM-06, FM-08, FM-09
const citedByFile = new Map(); // absPath -> Set<id>

for (const file of lawFiles) {
  const raw = fs.readFileSync(file, "utf8");
  if (raw.includes("\r")) {
    err("FM-09", file, 1, "CRLF line endings are forbidden");
  }
  const lines = raw.split("\n");

  // FM-02: Title is "Subject — gloss"
  const titleLine = lines[0] || "";
  if (!/^# .+ — .+$/.test(titleLine)) {
    err("FM-02", file, 1, `title must have form "# Subject — gloss", got: ${titleLine}`);
  }

  let inFence = false;
  let blankRun = 0;
  let expectedSection = 1;
  let seenSeeAlso = false;
  const cited = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    if (/^```/.test(line)) {
      inFence = !inFence;
      blankRun = 0;
      continue;
    }
    if (inFence) continue;

    // FM-09: trailing whitespace, tabs, curly quotes, double blank lines
    if (/[ \t]+$/.test(line)) {
      err("FM-09", file, lineNo, "trailing whitespace");
    }
    if (/\t/.test(line)) {
      err("FM-09", file, lineNo, "tab character in prose");
    }
    if (/[\u2018\u2019\u201C\u201D]/.test(line)) {
      err("FM-09", file, lineNo, "curly quote character is forbidden");
    }
    if (line === "") {
      blankRun += 1;
      if (blankRun >= 2 && lineNo < lines.length) {
        err("FM-09", file, lineNo, "consecutive blank lines are forbidden");
      }
      continue;
    } else {
      blankRun = 0;
    }

    // FM-03: consecutive numbered section headings + optional trailing `## See also`
    if (line.startsWith("## ")) {
      if (line === "## See also") {
        if (seenSeeAlso) {
          err("FM-03", file, lineNo, "duplicate `## See also` section");
        }
        seenSeeAlso = true;
      } else {
        if (seenSeeAlso) {
          err("FM-03", file, lineNo, "section appears after `## See also`");
        }
        const hm = line.match(/^## (\d+)\s+/);
        if (!hm) {
          err("FM-03", file, lineNo, `unnumbered body section: ${line}`);
        } else {
          const num = Number(hm[1]);
          if (num !== expectedSection) {
            err("FM-03", file, lineNo, `expected section ## ${expectedSection}, found ## ${num}`);
          }
          expectedSection = num + 1;
        }
      }
    }

    // FM-08: 95-column prose measure (exempt tables, headings, links/unbreakable tokens)
    const isTable = line.startsWith("|");
    const isHeading = line.startsWith("#");
    if (!isTable && !isHeading && line.length > 95) {
      const hasLongToken = line.split(/\s+/).some((tok) => tok.length >= 30);
      if (!hasLongToken) {
        err("FM-08", file, lineNo, `line length ${line.length} exceeds 95 columns`);
      }
    }

    // FM-06: forbid stored clause totals in law prose
    if (/\b\d+\s+(?:total\s+)?clauses\b/i.test(line)) {
      err("FM-06", file, lineNo, "do not store hardcoded clause counts in prose");
    }

    for (const id of extractClauseIds(line)) {
      cited.add(id);
    }
  }

  citedByFile.set(file, cited);
}

// FM-05 (all active docs): every cited clause across root docs, guides, ISO README, and law docs must exist in register.md
for (const file of allDocs) {
  if (file === changelogPath) continue;
  const lines = fs.readFileSync(file, "utf8").split("\n");
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    for (const id of extractClauseIds(line)) {
      if (!registered.has(id)) {
        err("FM-05", file, i + 1, `cites unregistered clause \`${id}\``);
      }
    }
  }
}

// FM-05 (bijection): every registered clause must be cited in its owning document
for (const [id, info] of registered.entries()) {
  const ownerSet = citedByFile.get(info.ownerAbs);
  if (!ownerSet || !ownerSet.has(id)) {
    err(
      "FM-05",
      registerPath,
      info.line,
      `registered clause \`${id}\` is not cited in its owner ${path.relative(ROOT, info.ownerAbs)}`
    );
  }
}

// 3. FM-04: resolve every relative Markdown link across all root docs and docs/
for (const file of allDocs) {
  const lines = fs.readFileSync(file, "utf8").split("\n");
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    for (const lm of line.matchAll(/!?\[[^\]]*\]\(([^)]+)\)/g)) {
      const target = lm[1].trim();
      if (
        target.startsWith("http://") ||
        target.startsWith("https://") ||
        target.startsWith("#") ||
        target.startsWith("mailto:")
      ) {
        continue;
      }
      const cleanPath = target.split("#")[0];
      if (!cleanPath) continue;
      const resolved = path.resolve(path.dirname(file), cleanPath);
      if (!fs.existsSync(resolved)) {
        err("FM-04", file, i + 1, `broken relative link \`${target}\``);
      }
    }
  }
}

// 4. FM-10: one canonical spelling per concept & source-identifier grounding
const FM10_DRIFT = [
  { rx: /\b(?:PerlRs|PerlRS|perl-rs)\b/, msg: "use canonical spelling `perlrs`" },
  { rx: /\bfancy-regex\b/i, msg: "stale crate name `fancy-regex`; Tier-3 uses `perlrs-regex-vm`" },
  { rx: /\bgenerations:\s*Vec<u64>\b/, msg: "`Heap::generations` is `Vec<u32>` in `src/gc.rs`" },
];

for (const file of allDocs) {
  if (file === changelogPath) continue;
  const lines = fs.readFileSync(file, "utf8").split("\n");
  let inFence = false;
  let inGlossarySection3 = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    if (file === glossaryPath) {
      if (line.startsWith("## 3 ")) inGlossarySection3 = true;
      else if (line.startsWith("## ")) inGlossarySection3 = false;
      if (inGlossarySection3) continue;
    }
    for (const rule of FM10_DRIFT) {
      if (rule.rx.test(line)) {
        err("FM-10", file, i + 1, rule.msg);
      }
    }
  }
}

// FM-10 source-symbol grounding: canonical runtime symbols cited in law docs must match Rust source spelling
const RUST_CORPUS = [
  ...walkSourceFiles(path.join(ROOT, "src")),
  ...walkSourceFiles(path.join(ROOT, "crates")),
]
  .filter((f) => f.endsWith(".rs"))
  .map((f) => fs.readFileSync(f, "utf8"))
  .join("\n");

const CANONICAL_SYMBOLS = [
  "Value",
  "GcId",
  "Heap",
  "PerlHash",
  "SmallKeyMap",
  "MedKeyMap",
  "ArenaStrMap",
  "SysOps",
  "SysOpsIoHost",
  "HostSysOps",
  "RestrictedSysOps",
  "DenyAllSysOps",
  "RunConfig",
  "ResourceBudget",
  "JitWriteGuard",
  "MatchContext",
  "MiniCompiler",
  "BuiltinId",
  "PortableAtomicU64",
];

for (const sym of CANONICAL_SYMBOLS) {
  const defRx = new RegExp(`\\b(?:struct|enum|trait|type)\\s+${sym}\\b`);
  if (!defRx.test(RUST_CORPUS)) {
    err("FM-10", selfPath, 0, `canonical symbol \`${sym}\` not defined in src/ or crates/`);
  }
}

// 5. FM-24: forbidden retired tokens outside glossary §3 and dated CHANGELOG records
const FORBIDDEN = [
  /\bhairy\b/i,
  /\bcoolest\s+one-liners\b/i,
  /\brust-to-perl\b/i,
  /\bverify-wasm\.mjs\b/i,
];

const vocabFiles = [
  ...allDocs,
  ...walkSourceFiles(path.join(ROOT, "src")),
  ...walkSourceFiles(path.join(ROOT, "crates")),
  ...walkSourceFiles(path.join(ROOT, "tests")),
  ...walkSourceFiles(path.join(ROOT, "scripts")),
  ...walkSourceFiles(path.join(ROOT, "web")),
];

for (const file of vocabFiles) {
  if (file === changelogPath || file === selfPath) continue;
  const lines = fs.readFileSync(file, "utf8").split("\n");
  let inGlossarySection3 = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (file === glossaryPath) {
      if (line.startsWith("## 3 ")) inGlossarySection3 = true;
      else if (line.startsWith("## ")) inGlossarySection3 = false;
      if (inGlossarySection3) continue;
    }
    for (const rx of FORBIDDEN) {
      if (rx.test(line)) {
        err("FM-24", file, i + 1, `forbidden retired token matching ${rx}`);
      }
    }
  }
}

const totalClauses =
  registerCounts.VM +
  registerCounts.GC +
  registerCounts.RE +
  registerCounts.SE +
  registerCounts.PT +
  registerCounts.FM;

if (errors.length > 0) {
  for (const e of errors) console.error(e);
  console.error(`\ncheck-docs FAILED: ${errors.length} error(s)`);
  process.exit(1);
}

console.log(
  `check-docs OK: ${lawFiles.length} law docs, ${allDocs.length} total markdown docs, ` +
    `${totalClauses} clauses (VM=${registerCounts.VM}, GC=${registerCounts.GC}, ` +
    `RE=${registerCounts.RE}, SE=${registerCounts.SE}, PT=${registerCounts.PT}, FM=${registerCounts.FM}), ` +
    `${CANONICAL_SYMBOLS.length} source symbols grounded`
);
