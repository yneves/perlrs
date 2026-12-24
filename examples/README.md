# `perlrs` Zero-Dependency Real-World Applications (`examples/`)

Five full-scale, zero-dependency Classic Perl 5 web applications built exclusively on what the language provides plus low-level system primitives (`IO::Socket::INET`, `Socket`, 4-arg `select()`, `vec()`, `sysopen`/`sysseek`/`sysread`/`syswrite`, `pack`/`unpack`, `JSON::PP`, `Time::HiRes`, `Fcntl`, `POSIX`).

**Design ethos:** Year-2000 web taste (crisp HTML tables, zero JS frameworks, instant server-side rendering, durable binary logs) engineered for **2030 throughput and tiny memory footprints**.

Every application runs identically on both **`perlrs`** (JIT and `PERLRS_NO_JIT=1`) and **Classic C `perl v5.34.1`**.

## Applications

| Folder | Application | Aesthetic & Core Systems | Key Endpoints |
| :--- | :--- | :--- | :--- |
| [`01-slashbbs/`](01-slashbbs/README.md) | **SlashBBS** | Slashdot/BBS threaded discussion & moderation (`#006666` teal chrome), binary `SBW1` CRC32 WAL, crash-safe tail recovery, atomic compaction, hot-score tree ranking | `GET /`, `/story/:id`, `POST /story`, `/story/:id/comment`, `/comment/:id/moderate`, `/api/stories`, `/health` |
| [`02-c2wiki/`](02-c2wiki/README.md) | **C2Wiki** | Ward Cunningham / UseModWiki (`#fffff8` paper & cobalt links), Okapi BM25 full-text inverted index, CamelCase backlink graph, pure-Perl Patience+LCS line diff, binary `C2W1` delta revlog | `GET /wiki/:title`, `/search?q=...`, `/diff/:title`, `POST /wiki/:title`, `/api/search`, `/api/diff/:title`, `/health` |
| [`03-bugmill/`](03-bugmill/README.md) | **BugMill 2.16** | Classic Bugzilla issue tracker (`#333366` navy banner, zebra tables), `BM01` binary fixed-header DB + `audit.wal`, multi-column secondary hash indexes, cost-ordered Query DSL, workflow FSM, RFC-4180 CSV | `GET /bugs?q=...`, `/bug/:id`, `/reports`, `/export.csv`, `POST /bugs`, `/bug/:id/transition`, `/api/bugs`, `/health` |
| [`04-planetwire/`](04-planetwire/README.md) | **PlanetWire** | Bloglines / Planet 3-pane RSS/Atom reader (`#ff6600` RSS orange), zero-dep streaming XML/RSS/Atom parser, 64-bit FNV-1a deduplicated binary store, `vec()` unread/star bitsets, `ETag` / `304 Not Modified`, OPML/RSS export | `GET /`, `/item/:id`, `POST /ingest`, `/item/:id/read`, `/planet.xml`, `/subscriptions.opml`, `/api/feeds`, `/api/items`, `/health` |
| [`05-pastegrid/`](05-pastegrid/README.md) | **PasteGrid** | Classic LodgeIt/rafb Pastebin + telemetry CMS, single-pass lexical syntax highlighter (Perl/Rust/C/JS/SQL), `PGS1` binary slab store with Base36 slugs & TTL compaction, bounded ring-buffer `/stats` | `GET /`, `/p/:slug`, `/raw/:slug`, `/stats`, `POST /paste`, `/admin/compact`, `/api/pastes`, `/api/stats`, `/health` |

## Quickstart

Launch any application locally and open it in your browser:

```bash
# Build release perlrs once
cargo build --release

# Start any app (default ports 8081..8085, or pass --port)
./target/release/perlrs examples/01-slashbbs/server.pl --port 8081
./target/release/perlrs examples/02-c2wiki/server.pl   --port 8082
./target/release/perlrs examples/03-bugmill/server.pl  --port 8083
./target/release/perlrs examples/04-planetwire/server.pl --port 8084
./target/release/perlrs examples/05-pastegrid/server.pl --port 8085
```

Verify any app's full DB + WAL + live HTTP/1.1 keep-alive self-test on both runtimes:

```bash
./target/release/perlrs examples/01-slashbbs/server.pl --self-test
perl examples/01-slashbbs/server.pl --self-test
```

## Cross-Runtime Benchmarks (`examples/bench/`)

Compare `perlrs` (JIT & `--no-jit`), Classic C `perl`, zero-dependency **Node.js**, and zero-dependency **Python 3** across identical HTTP/1.1 keep-alive SSR + JSON + DB workloads:

```bash
# Fast smoke & parity check across all 5 apps x 5 runtimes
bash examples/bench/run.sh --smoke

# Full throughput (req/s), latency (p50/p99), and peak RSS benchmark
bash examples/bench/run.sh --full --concurrency 8 --duration 3

# Strict byte-for-byte apples-to-apples HTTP/1.1 SSR + JSON comparison
bash examples/bench/run.sh --full --app apples-to-apples --concurrency 8 --duration 3
```

### Measured Highlights (macOS ARM64, `C=8`, HTTP/1.1 keep-alive)

- **Strict byte-for-byte apples-to-apples SSR + JSON (`apples_to_apples.{pl,mjs,py}`):**
  - **`perlrs`:** **39,906 req/s** (`40,257` `--no-jit`), `p50=0.184ms`, **`5.44 MB` RSS** (`7,336 req/s/MB` — **2.86x faster than C `perl`**, **faster than `Python 3` at 2.43x lower RSS**, and **15.6x lighter than `Node.js v24`**).
- **Full-scale 5-app real-world suite (`01-slashbbs` .. `05-pastegrid`):**
  - **`perlrs` beats C `perl v5.34.1` on 5/5 apps** (`1.24x–1.96x` faster, geomean `1.51x`, `1.49x–1.76x` lighter RSS at `9.1–11.2 MB`, `0` cyclic leaks, strict SHA-256 oracle parity verified by `examples/bench/run.sh --smoke`).

See [`bench/RESULTS.md`](bench/RESULTS.md) for full tables and the `perlrs` runtime fixes landed during benchmarking.
