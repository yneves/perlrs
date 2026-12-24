# `perlrs` Zero-Dependency Real-World Applications (`examples/`)

Six full-scale, zero-dependency Classic Perl 5 web applications built exclusively on what the language provides plus low-level system primitives (`IO::Socket::INET`, `Socket`, 4-arg `select()`, `vec()`, `sysopen`/`sysseek`/`sysread`/`syswrite`, `pack`/`unpack`, `JSON::PP`, `Time::HiRes`, `Fcntl`, `POSIX`, `format`/`write`/`formline`, `dbmopen`/`dbmclose`, POSIX DBs, SysV IPC).

**Design ethos:** Year-2000 web taste (crisp HTML tables, zero JS frameworks, instant server-side rendering, durable binary logs) engineered for **2030 throughput and tiny memory footprints** — exercising **100.0% of all emittable `perlrs` VM opcodes (`166/166`) and 100.0% of all emittable `BuiltinId`s (`184/184` via `CallBuiltin`, `187/187` incl. dedicated-op builtins)**.

Every application runs identically on both **`perlrs`** (JIT and `PERLRS_NO_JIT=1`) and **Classic C `perl v5.34.1`**.

## Applications

| Folder | Application | Aesthetic & Core Systems | Key Endpoints |
| :--- | :--- | :--- | :--- |
| [`01-slashbbs/`](01-slashbbs/README.md) | **SlashBBS** | Slashdot/BBS threaded discussion & moderation (`#006666` teal chrome), binary `SBW1` CRC32 WAL, crash-safe tail recovery, atomic compaction, hot-score tree ranking | `GET /`, `/story/:id`, `POST /story`, `/story/:id/comment`, `/comment/:id/moderate`, `/api/stories`, `/health` |
| [`02-c2wiki/`](02-c2wiki/README.md) | **C2Wiki** | Ward Cunningham / UseModWiki (`#fffff8` paper & cobalt links), Okapi BM25 full-text inverted index, CamelCase backlink graph, pure-Perl Patience+LCS line diff, binary `C2W1` delta revlog | `GET /wiki/:title`, `/search?q=...`, `/diff/:title`, `POST /wiki/:title`, `/api/search`, `/api/diff/:title`, `/health` |
| [`03-bugmill/`](03-bugmill/README.md) | **BugMill 2.16** | Classic Bugzilla issue tracker (`#333366` navy banner, zebra tables), `BM01` binary fixed-header DB + `audit.wal`, multi-column secondary hash indexes, cost-ordered Query DSL, workflow FSM, RFC-4180 CSV | `GET /bugs?q=...`, `/bug/:id`, `/reports`, `/export.csv`, `POST /bugs`, `/bug/:id/transition`, `/api/bugs`, `/health` |
| [`04-planetwire/`](04-planetwire/README.md) | **PlanetWire** | Bloglines / Planet 3-pane RSS/Atom reader (`#ff6600` RSS orange), zero-dep streaming XML/RSS/Atom parser, 64-bit FNV-1a deduplicated binary store, `vec()` unread/star bitsets, `ETag` / `304 Not Modified`, OPML/RSS export | `GET /`, `/item/:id`, `POST /ingest`, `/item/:id/read`, `/planet.xml`, `/subscriptions.opml`, `/api/feeds`, `/api/items`, `/health` |
| [`05-pastegrid/`](05-pastegrid/README.md) | **PasteGrid** | Classic LodgeIt/rafb Pastebin + telemetry CMS, single-pass lexical syntax highlighter (Perl/Rust/C/JS/SQL), `PGS1` binary slab store with Base36 slugs & TTL compaction, bounded ring-buffer `/stats` | `GET /`, `/p/:slug`, `/raw/:slug`, `/stats`, `POST /paste`, `/admin/compact`, `/api/pastes`, `/api/stats`, `/health` |
| [`06-sysmon/`](06-sysmon/README.md) | **SysMon 2000** | Classic Webmin/BigBrother Unix Ops Console (`#003366` navy banner + `<pre>` ASCII reports), POSIX DBs (`getpw*`/`getgr*`/`gethost*`/`getnet*`/`getproto*`/`getserv*`), `format`/`write`/`formline`, `dbmopen`/`dbmclose`, `tie`/`overload`/C3 MRO, raw TCP/`socketpair`/SysV IPC | `GET /`, `/api/snapshot`, `/report.txt`, `/health` |

## Quickstart

Launch any application locally and open it in your browser:

```bash
# Build release perlrs once
cargo build --release

# Start any app (default ports 8081..8086, or pass --port)
./target/release/perlrs examples/01-slashbbs/server.pl --port 8081
./target/release/perlrs examples/02-c2wiki/server.pl   --port 8082
./target/release/perlrs examples/03-bugmill/server.pl  --port 8083
./target/release/perlrs examples/04-planetwire/server.pl --port 8084
./target/release/perlrs examples/05-pastegrid/server.pl --port 8085
./target/release/perlrs examples/06-sysmon/server.pl    --port 8086
```

Verify any app's full DB + WAL + live HTTP/1.1 keep-alive self-test on both runtimes:

```bash
./target/release/perlrs examples/01-slashbbs/server.pl --self-test
perl examples/01-slashbbs/server.pl --self-test
```

## Cross-Runtime Benchmarks (`examples/bench/`)

Compare `perlrs` (JIT & `--no-jit`), Classic C `perl`, zero-dependency **Node.js**, and zero-dependency **Python 3** across identical HTTP/1.1 keep-alive SSR + JSON + DB workloads:

```bash
# Fast smoke & parity check across all 6 apps + apples-to-apples (01..05 & apples-to-apples x 5 runtimes; 06-sysmon x perlrs/perlrs-nojit/perl)
bash examples/bench/run.sh --smoke

# Full throughput (req/s), latency (p50/p99), and peak RSS benchmark
bash examples/bench/run.sh --full --concurrency 8 --duration 3

# Strict byte-for-byte apples-to-apples HTTP/1.1 SSR + JSON comparison
bash examples/bench/run.sh --full --app apples-to-apples --concurrency 8 --duration 3
```

### Measured Highlights (macOS ARM64, `C=8`, `3s`, HTTP/1.1 keep-alive, fair `TCP_NODELAY`)

- **Strict byte-for-byte uncached apples-to-apples SSR + JSON (`apples_to_apples.{pl,mjs,py}`):**
  - **`perlrs` sweeps #1 across throughput, latency, and RAM:** **90,064 req/s** JIT (**91,755** `--no-jit`), `p50=0.081–0.082ms`, `p99=0.163–0.174ms`, **`5.12–5.23 MB` RSS** (**5.69x–5.79x faster than C `perl`**, **2.12x–2.16x faster than `Python 3`**, and **+9.7%–11.7% faster than `Node.js v24` at 16.2x lower RSS** — `17,221` vs `971 req/s/MB`).
- **Full-scale 5-app real-world suite (`01-slashbbs` .. `05-pastegrid`, full 5-runtime schema + `[0.85x..1.15x]` collection-count & payload-size parity):**
  - **Default write-invalidated epoch-cached mode (`0ms` staleness):** Default `perlrs` (JIT) reaches **72.6k–131.1k req/s** at **`9.1–10.9 MB` RSS** — **#1 overall on `03-bugmill` (`131.1k`, `p99=0.103ms`)**, **beating `Node.js v24` on 3/5 apps (`01`, `02`, `03`)**, **beating `Python 3` on 3/5 (`01`, `03`, `05` +53.3%)**, and **beating C `perl` on `03`, `04-planetwire` (+36.3%, `101.8k` vs `74.7k`), and `05-pastegrid` (+7.5%)** at **7.8x–9.4x less RAM than Node.js**.
  - **Pure uncached dynamic SSR (`--no-cache`, all secondary markup/highlight caches disabled):** Default `perlrs` (JIT) sweeps **5/5 apps over Classic C `perl v5.34.1`** (**`1.24x–2.83x` faster**, geomean **`1.98x`**), beats `Python 3` on `01-slashbbs` (+5.6%) and `02-c2wiki` (+6.5%), beats `perlrs-nojit` on 8/11 benchmarks, and ranks **#1 lowest RSS & #1 highest `req/s/MB` on 11/11 benchmarks** (`12/12 PARITY OK` across all 5 runtimes in both cached and `--no-cache` modes).

See [`bench/RESULTS.md`](bench/RESULTS.md) for full 5-runtime tables and the `perlrs` VM, GC, and I/O optimizations landed during benchmarking.
