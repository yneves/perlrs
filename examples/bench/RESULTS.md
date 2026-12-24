# Cross-Runtime HTTP/1.1 Benchmark Results

Measured on macOS ARM64 (`examples/bench/run.sh --full --concurrency 8 --duration 3 --warmup 0.5`), single-process servers over 8 persistent HTTP/1.1 keep-alive TCP connections (`TCP_NODELAY`), zero errors (`errs=0`) across all 30 runs.

**Runtimes tested:**
- `perlrs` (release build, ARM64 JIT enabled)
- `perlrs-nojit` (`PERLRS_NO_JIT=1`, pure bytecode VM)
- `perl` (macOS Classic C `perl v5.34.1`)
- `node` (`Node.js v24.22.2`, zero-dependency `node:http`)
- `python3` (`Python 3.9.6`, zero-dependency `selectors` + `socket`)

---

## 1. Strict Byte-for-Byte Apples-to-Apples (`apples_to_apples.{pl,mjs,py}`)

Identical workload across all 5 runtimes (`GET /` dynamic HTML SSR of 25 stories, `GET /api/stories` dynamic compact JSON serialization, `GET /health`), serving byte-identical response bodies (`5,224 B/req` wire average; Node adds a 37 B `Date:` header, verified exact body parity via `--smoke`):

| Runtime | Throughput | Wire Bandwidth | p50 Latency | p99 Latency | Peak RSS | Efficiency (`req/s / MB`) | vs C `perl` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`perlrs` (JIT)** | **39,906.0 req/s** | **198.8 MB/s** | **0.184 ms** | **0.419 ms** | **5.44 MB** | **7,336** | **2.86x** |
| **`perlrs-nojit`** | **40,257.2 req/s** | **200.6 MB/s** | **0.183 ms** | **0.417 ms** | **5.44 MB** | **7,400** | **2.88x** |
| `perl v5.34.1` | 13,972.4 req/s | 69.6 MB/s | 0.531 ms | 1.378 ms | 10.61 MB | 1,317 | 1.00x |
| `python3` (`selectors`) | 37,518.4 req/s | 186.9 MB/s | 0.193 ms | 0.463 ms | 13.20 MB | 2,842 | 2.69x |
| `node v24.22.2` (`node:http`) | 72,181.2 req/s | 362.2 MB/s | 0.095 ms | 0.255 ms | 84.91 MB | 850 | 5.17x |

**Key takeaways:**
- **`perlrs` is 2.86x–2.88x faster than Classic C `perl v5.34.1`** with **1.95x lower RSS** (`5.44 MB` vs `10.61 MB`), and **faster than `Python 3` (`39,906–40,257` vs `37,518 req/s`)** with **2.43x lower RSS**.
- **`perlrs` delivers the highest memory efficiency of every runtime tested (`7,336–7,400 req/s per MB`)** — **8.6x higher req/s-per-MB than `Node.js v24.22.2`** (`5.44 MB` vs `84.91 MB`, **15.6x lighter footprint**) and **2.6x higher than `Python 3`**.
- Raw `perlrs` `select()` + `sysread`/`syswrite` ceiling on loopback `/health` reaches **183,175 req/s**, and zero-alloc `JSON::PP::encode_json` encodes 25 story objects at **232,987 encodes/s (`4.3 µs`)**.

---

## 2. Full-Scale 5-App Real-World Suite (`01-slashbbs` .. `05-pastegrid`)

Each Perl application is a complete 2,558–4,284 LOC zero-dependency server doing full uncached dynamic SSR HTML+CSS rendering, binary WAL/slab persistence, and domain computation (threaded comment trees, Okapi BM25 search, multi-index Query DSL, streaming RSS/Atom + `vec()` bitsets, lexical syntax highlighting + ring-buffer telemetry).

> **Fairness note on Node/Python rows:** The Perl apps emit rich, full Year-2000 HTML+CSS+forms (`8.2–23.6 KB/req`), whereas the lightweight reference baselines in `examples/bench/baselines/{node_server.mjs,python_server.py}` emit compact HTML (`0.8–4.1 KB/req`, 3x–10x smaller per response). Both `req/s` and wire `MB/s` are reported below alongside `B/req`.

| App | Runtime | Throughput | Avg Size | Wire MB/s | p50 | p99 | Peak RSS | `perlrs` vs `perl` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **01-slashbbs** | `perlrs` | **11,383.1 req/s** | 11,990 B | 130.2 MB/s | 0.619 ms | 1.893 ms | **9.11 MB** | **1.42x / 1.76x RSS** |
| | `perlrs-nojit` | **11,521.9 req/s** | 11,990 B | 131.8 MB/s | 0.606 ms | 1.672 ms | **9.22 MB** | **1.44x / 1.74x RSS** |
| | `perl` | 8,027.4 req/s | 11,990 B | 91.8 MB/s | 0.902 ms | 2.104 ms | 16.03 MB | 1.00x |
| | `node` *(compact ref)* | 73,905.7 req/s | 4,092 B | 288.4 MB/s | 0.091 ms | 0.236 ms | 87.45 MB | — |
| | `python3` *(compact ref)* | 43,891.4 req/s | 4,163 B | 174.3 MB/s | 0.162 ms | 0.374 ms | 14.95 MB | — |
| **02-c2wiki** | `perlrs` | **5,293.0 req/s** | 8,219 B | 41.5 MB/s | 1.243 ms | 3.980 ms | **11.17 MB** | **1.96x / 1.49x RSS** |
| | `perlrs-nojit` | **5,390.0 req/s** | 8,219 B | 42.2 MB/s | 1.227 ms | 4.077 ms | **11.00 MB** | **2.00x / 1.52x RSS** |
| | `perl` | 2,700.9 req/s | 8,221 B | 21.2 MB/s | 2.692 ms | 8.115 ms | 16.69 MB | 1.00x |
| | `node` *(compact ref)* | 87,979.6 req/s | 1,013 B | 85.0 MB/s | 0.077 ms | 0.210 ms | 88.98 MB | — |
| | `python3` *(compact ref)* | 49,549.1 req/s | 992 B | 46.9 MB/s | 0.142 ms | 0.416 ms | 14.77 MB | — |
| **03-bugmill** | `perlrs` | **7,849.7 req/s** | 11,413 B | 85.4 MB/s | 0.928 ms | 2.238 ms | **10.23 MB** | **1.49x / 1.52x RSS** |
| | `perlrs-nojit` | **7,983.6 req/s** | 11,413 B | 86.9 MB/s | 0.917 ms | 2.128 ms | **10.31 MB** | **1.51x / 1.51x RSS** |
| | `perl` | 5,275.1 req/s | 11,415 B | 57.4 MB/s | 1.484 ms | 3.684 ms | 15.56 MB | 1.00x |
| | `node` *(compact ref)* | 71,745.3 req/s | 3,079 B | 210.6 MB/s | 0.097 ms | 0.236 ms | 86.44 MB | — |
| | `python3` *(compact ref)* | 41,507.0 req/s | 3,178 B | 125.8 MB/s | 0.174 ms | 0.378 ms | 14.88 MB | — |
| **04-planetwire** | `perlrs` | **4,985.0 req/s** | 23,632 B | 112.3 MB/s | 1.493 ms | 3.852 ms | **11.20 MB** | **1.55x / 1.70x RSS** |
| | `perlrs-nojit` | **5,026.1 req/s** | 23,639 B | 113.3 MB/s | 1.486 ms | 3.864 ms | **10.95 MB** | **1.57x / 1.74x RSS** |
| | `perl` | 3,209.4 req/s | 23,641 B | 72.4 MB/s | 2.347 ms | 5.654 ms | 19.08 MB | 1.00x |
| | `node` *(compact ref)* | 77,698.9 req/s | 3,843 B | 284.8 MB/s | 0.088 ms | 0.239 ms | 87.08 MB | — |
| | `python3` *(compact ref)* | 42,623.5 req/s | 3,957 B | 160.9 MB/s | 0.172 ms | 0.393 ms | 14.92 MB | — |
| **05-pastegrid** | `perlrs` | **8,891.1 req/s** | 8,190 B | 69.4 MB/s | 0.818 ms | 2.085 ms | **9.98 MB** | **1.24x / 1.58x RSS** |
| | `perlrs-nojit` | **8,793.4 req/s** | 8,191 B | 68.7 MB/s | 0.833 ms | 2.139 ms | **10.05 MB** | **1.22x / 1.57x RSS** |
| | `perl` | 7,193.1 req/s | 8,194 B | 56.2 MB/s | 1.005 ms | 2.880 ms | 15.81 MB | 1.00x |
| | `node` *(compact ref)* | 112,235.9 req/s | 832 B | 89.0 MB/s | 0.058 ms | 0.153 ms | 84.17 MB | — |
| | `python3` *(compact ref)* | 92,666.9 req/s | 830 B | 73.4 MB/s | 0.075 ms | 0.169 ms | 14.78 MB | — |

**Full-suite summary (`perlrs` vs Classic C `perl v5.34.1`):**
- **5/5 apps faster** (`1.24x–1.96x`, geomean **`1.51x`**)
- **5/5 apps lower peak RSS** (`9.11–11.20 MB` vs `15.56–19.08 MB`, **`1.49x–1.76x` lighter**)
- **0 cyclic leaks** (`cycles_collected=0` under `--gc-stats` across all 5 apps)

---

## 3. Runtime Bugs & Optimizations Fixed During Benchmarking

Building and load-testing these 5 large real-world apps surfaced 5 real `perlrs` parity/performance issues and 1 application-level cycle leak, all fixed and covered by `cargo test` (`82/82` passing):

1. **Adjacent character-class regex soundness (`src/regex_engine.rs`):** `build_ascii_class_meta` did not reject unescaped `]` after position 0 inside `[...]` bodies, miscompiling `s/([A-Z]+)([A-Z][a-z])/$1 $2/g`. Fixing this restored 100% byte-exact BM25 search parity in `02-c2wiki` (`18,647` B vs `18,647` B, 16/16 hits).
2. **Native stdlib `LvalueElem` unwrapping with `weaken`/`unweaken` preservation (`src/vm.rs`, `src/stdlib.rs`):** `invoke_native_sub` dereferences `HeapObj::LvalueElem` arguments before native Rust stdlib calls (fixing `JSON::PP::decode_json($h->{body})` and `encode_json($h->{arr})`) while preserving `LvalueElem` for `Scalar::Util::{weaken,isweak,unweaken}` via `native_wants_lvalue()`.
3. **POSIX `flock()` builtin + TCP latency + `Fcntl` tags + zero-alloc JSON encoder (`src/platform.rs`, `src/bytecode.rs`, `src/builtins.rs`, `src/stdlib.rs`, `src/gc.rs`):**
   - Implemented `BuiltinId::Flock` backed by Unix `flock(2)` (used in `01-slashbbs` WAL replay/append/recovery/compaction).
   - Enabled `TCP_NODELAY` on `IO::Socket::INET` `accept()` and `connect()`.
   - Registered `:flock` and `:seek` export tags on `Fcntl`.
   - Added `PerlHash::for_each_str_entry` + stack integer formatting + slice-copy string escaping in `write_json`, eliminating per-hash `Vec<(String, Value)>` and per-integer heap allocations.
4. **Imported `Time::HiRes::time` precedence (`src/compiler.rs`):** Respected `use Time::HiRes qw(time sleep)` overrides ahead of core integer `BuiltinId::Time`.
5. **Eliminated recursive closure cycle (`examples/01-slashbbs/lib/SlashBBS/DB.pm`):** Replaced self-referencing `$build = sub { ... }` with named `_build_comment_subtree`, lifting `01-slashbbs` from `3,837 req/s` (`p99=30.1ms`) to **`11,383 req/s` (`p99=1.89ms`)** and preventing C `perl` from leaking 70 MB in 2 seconds.

## Reproducing

```bash
cargo test -- --test-threads=4
cargo build --release
bash examples/bench/run.sh --smoke
bash examples/bench/run.sh --full --concurrency 8 --duration 3 --warmup 0.5
bash examples/bench/run.sh --full --app apples-to-apples --concurrency 8 --duration 3 --warmup 0.5
```
