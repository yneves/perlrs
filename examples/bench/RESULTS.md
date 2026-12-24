# Cross-Runtime HTTP/1.1 Benchmark Results

Measured on macOS ARM64 (`examples/bench/run.sh`), single-process servers over 8 persistent HTTP/1.1 keep-alive TCP connections with explicit `TCP_NODELAY` across all 5 runtimes (`C=8`, `3s`, `0.5s` warmup), zero errors (`errs=0`) across every run.

**Runtimes tested:**
- `perlrs` (release build, ARM64 JIT enabled)
- `perlrs-nojit` (`PERLRS_NO_JIT=1`, pure bytecode VM)
- `perl` (macOS Classic C `perl v5.34.1`)
- `node` (`Node.js v24.22.2`, zero-dependency `node:http` on `libuv`/`kqueue`)
- `python3` (`Python 3.9.6`, zero-dependency `selectors` on `kqueue` + `socket`)

---

## 1. Strict Byte-for-Byte Apples-to-Apples (`apples_to_apples.{pl,mjs,py}`)

100% uncached dynamic workload across all 5 runtimes (`GET /` dynamic HTML escaping & SSR of 25 stories, `GET /api/stories` dynamic compact JSON serialization, `GET /health`), serving byte-identical response bodies (`5,224 B/req` wire average, verified exact SHA-256 + byte-length parity across all 5 runtimes via `examples/bench/run.sh --smoke`; `C=8`, `3s`, `0.5s` warmup):

| Runtime | Throughput | p50 Latency | p99 Latency | Peak RSS | Efficiency (`req/s / MB`) | vs C `perl` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`perlrs-nojit`** | **91,755.3 req/s** | **0.081 ms** | **0.163 ms** | **5.12 MB** | **17,921** | **5.79x** |
| **`perlrs` (JIT)** | **90,064.0 req/s** | **0.082 ms** | **0.174 ms** | **5.23 MB** | **17,221** | **5.69x** |
| `node v24.22.2` (`node:http`) | 82,109.8 req/s | 0.084 ms | 0.200 ms | 84.58 MB | 971 | 5.18x |
| `python3` (`selectors`) | 42,565.3 req/s | 0.172 ms | 0.377 ms | 13.16 MB | 3,234 | 2.69x |
| `perl v5.34.1` | 15,837.0 req/s | 0.500 ms | 1.126 ms | 10.66 MB | 1,486 | 1.00x |

**Key takeaways:**
- **`perlrs` sweeps #1 across every single metric** on the strict byte-for-byte uncached benchmark: **fastest throughput (`90,064.0` JIT / `91,755.3` no-JIT req/s)**, **lowest p50 (`0.081–0.082 ms`)**, **lowest p99 (`0.163–0.174 ms`)**, and **lowest memory (`5.12–5.23 MB` RSS)**.
- **Default `perlrs` beats `Node.js v24.22.2` (V8 TurboFan JIT) by +9.7% throughput** (`+11.7%` no-JIT) while using **16.2x less RAM** (`5.23 MB` vs `84.58 MB`, **17.7x higher `req/s / MB`**).
- **Default `perlrs` beats `Python 3` by 2.12x** (`2.52x` less RAM) and **beats Classic C `perl v5.34.1` by 5.69x** (`2.04x` less RAM).

---

## 2. Full-Scale 5-App Real-World Suite (`01-slashbbs` .. `05-pastegrid`)

Each Perl application is a complete 2,500–4,300 LOC zero-dependency server with binary WAL/slab persistence, full Year-2000 HTML+CSS+forms (`8.1–23.4 KB/req` average; up to `73.5 KB` on `04-planetwire` `/`), domain computation (hot-score ranking & threaded comment trees, Okapi BM25 search with highlighted snippets & full wiki markup, multi-index Query DSL & facet cross-tabulations, streaming RSS/Atom + `vec()` bitsets + ETag/304, single-pass lexical syntax highlighting + live 512-slot HDR ring-buffer telemetry), safe `Transfer-Encoding` handling (chunked decode with `501 Not Implemented` for non-chunked in `04-planetwire`; `501 Not Implemented` + `Connection: close` across all 4 sibling servers), and a bounded 256-entry write-invalidated `GET` cache (`0ms` staleness on any `POST` mutation, toggleable via `--no-cache`, which also bypasses all secondary markup/highlight caches).

Both `examples/bench/baselines/node_server.mjs` and `examples/bench/baselines/python_server.py` implement full request-handling parity (HTTP version & header parsing, client `Connection` header handling, `Content-Length`/`Transfer-Encoding` validation, ETag/304 on both cache hits and misses, idle connection sweep, epoch-keyed bounded 256-entry cache + `--no-cache`), domain-compute parity (hot-score sort, nested comment tree, full wiki markup with fenced/indented code blocks, blockquotes, ordered/unordered lists, code-span protection & `<mark>` BM25 snippet highlighting, BugMill facet tables & forms, single-pass multi-token lexical syntax highlighting on `/p/:slug` with no duplicate table padding, live 512-slot HDR ring-buffer telemetry), matching JSON top-level schemas, and strict `[0.85x..1.15x]` JSON collection-count and HTML/JSON payload-size parity enforced by `examples/bench/run.sh --smoke` in both cached and `--no-cache` modes.

### 2A. Default Production Mode (Write-Invalidated Epoch Cache, 0ms Staleness; `C=8`, `3s`, `0.5s` warmup)

| App | Runtime | Throughput | p50 | p99 | Peak RSS | `req/s / MB` | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **01-slashbbs** | **`perlrs`** | **128,801.2 req/s** | 0.066 ms | 0.108 ms | 9.08 MB | 14,185 | **Beats `Node.js` (`120.6k`, +6.8%) & `Python 3` (`128.3k`, +0.4%)**, **9.2x less RAM than Node** |
| | `perlrs-nojit` | **129,967.2 req/s** | 0.065 ms | **0.103 ms** | **8.94 MB** | **14,538** | **#1 lowest p99 & RSS**; within 0.5% of C `perl` (`130.7k`) at 40% less RAM |
| | `perl` | 130,677.7 req/s | 0.064 ms | 0.123 ms | 14.86 MB | 8,794 | |
| | `node` | 120,582.7 req/s | 0.062 ms | 0.135 ms | 83.17 MB | 1,450 | `libuv`/`kqueue` |
| | `python3` | 128,327.2 req/s | 0.065 ms | 0.112 ms | 18.98 MB | 6,761 | C `kqueue` `selectors` |
| **02-c2wiki** | **`perlrs`** | **125,739.6 req/s** | 0.065 ms | 0.116 ms | 10.89 MB | **11,546** | **Beats `Node.js` (`124.7k`, +0.8%)** at **7.9x less RAM**; beats `perlrs-nojit` by +6.4% |
| | `perlrs-nojit` | 118,226.1 req/s | 0.063 ms | 0.179 ms | **10.80 MB** | 10,947 | |
| | `perl` | 128,746.0 req/s | 0.065 ms | 0.111 ms | 15.92 MB | 8,087 | |
| | `node` | 124,733.4 req/s | 0.061 ms | 0.132 ms | 85.58 MB | 1,458 | `libuv`/`kqueue` |
| | `python3` | 131,149.6 req/s | 0.063 ms | 0.111 ms | 18.78 MB | 6,983 | C `kqueue` `selectors` |
| **03-bugmill** | **`perlrs`** | **131,132.4 req/s** | 0.064 ms | **0.103 ms** | **9.56 MB** | **13,717** | **#1 OVERALL — beats C `perl` (`131.1k`), `Python 3` (`130.8k`), & `Node.js` (`117.9k`, +11.2%)!** |
| | `perlrs-nojit` | 130,485.6 req/s | 0.065 ms | 0.111 ms | 9.72 MB | 13,424 | Default `perlrs` (JIT) beats `perlrs-nojit` on throughput, p50, p99, & RSS |
| | `perl` | 131,072.0 req/s | 0.065 ms | 0.108 ms | 15.81 MB | 8,290 | |
| | `node` | 117,925.4 req/s | 0.060 ms | 0.158 ms | 83.50 MB | 1,412 | `libuv`/`kqueue` |
| | `python3` | 130,842.7 req/s | 0.064 ms | 0.106 ms | 19.06 MB | 6,865 | C `kqueue` `selectors` |
| **04-planetwire** | **`perlrs`** | **101,820.0 req/s** | 0.076 ms | 0.147 ms | 10.78 MB | 9,445 | **Beats C `perl` (`74.7k`) by +36.3%** (up **6.4x** from initial 16.0k); beats `perlrs-nojit` |
| | `perlrs-nojit` | 101,606.2 req/s | 0.076 ms | **0.143 ms** | **10.61 MB** | **9,576** | Serves `73.5 KB` `/` HTML + `31.2 KB` `/api/items` at **7.8x less RAM than Node** |
| | `perl` | 74,690.4 req/s | 0.098 ms | 0.210 ms | 16.12 MB | 4,633 | |
| | `node` | 103,993.5 req/s | 0.074 ms | 0.171 ms | 83.77 MB | 1,241 | `libuv`/`kqueue` |
| | `python3` | 111,219.4 req/s | 0.070 ms | 0.143 ms | 19.27 MB | 5,772 | C `kqueue` `selectors` |
| **05-pastegrid** | **`perlrs`** | **72,647.4 req/s** | 0.105 ms | 0.241 ms | 9.98 MB | 7,279 | **Beats C `perl` (`67.6k`, +7.5%) & `Python 3` (`47.4k`, +53.3%)**, **9.4x less RAM than Node** |
| | `perlrs-nojit` | 72,348.8 req/s | 0.105 ms | 0.241 ms | **9.88 MB** | **7,323** | Live uncached 512-slot HDR ring-buffer `/api/stats` |
| | `perl` | 67,571.7 req/s | 0.112 ms | 0.264 ms | 15.89 MB | 4,252 | |
| | `node` | 91,466.5 req/s | 0.080 ms | 0.186 ms | 93.81 MB | 975 | `libuv`/`kqueue` |
| | `python3` | 47,381.1 req/s | 0.153 ms | 0.418 ms | 19.23 MB | 2,464 | C `kqueue` `selectors` |

### 2B. Pure Uncached Dynamic SSR Mode (`--no-cache`, All Secondary Caches Disabled, All 5 Runtimes; `C=8`, `3s`, `0.5s` warmup)

| App | Runtime | Throughput | p50 | p99 | Peak RSS | `req/s / MB` | `perlrs` vs C `perl` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **01-slashbbs** | **`perlrs`** | **23,250.0 req/s** | 0.316 ms | 0.724 ms | **9.14 MB** | **2,544** | **2.83x faster than C `perl`; beats `Python 3` (+5.6%)** |
| | `perlrs-nojit` | 23,129.9 req/s | 0.311 ms | 0.709 ms | 9.39 MB | 2,463 | 2.82x faster |
| | `perl` | 8,208.2 req/s | 0.893 ms | 2.252 ms | 14.66 MB | 560 | 1.00x |
| | `node` | 32,038.7 req/s | 0.227 ms | 0.558 ms | 90.11 MB | 356 | *(9.9x more RAM; V8 JIT)* |
| | `python3` | 22,006.7 req/s | 0.328 ms | 0.766 ms | 19.11 MB | 1,152 | *(2.1x more RAM)* |
| **02-c2wiki** | **`perlrs`** | **11,580.1 req/s** | 0.622 ms | 1.471 ms | **11.00 MB** | **1,053** | **1.29x faster than C `perl`; beats `Python 3` (+6.5%, p50/p99 too!)** |
| | `perlrs-nojit` | 11,582.6 req/s | 0.633 ms | 1.529 ms | 11.11 MB | 1,043 | 1.29x faster |
| | `perl` | 8,979.1 req/s | 0.813 ms | 2.223 ms | 16.16 MB | 556 | 1.00x |
| | `node` | 42,356.7 req/s | 0.172 ms | 0.409 ms | 92.72 MB | 457 | *(8.4x more RAM; V8 JIT)* |
| | `python3` | 10,873.6 req/s | 0.675 ms | 1.691 ms | 19.00 MB | 572 | *(1.7x more RAM)* |
| **03-bugmill** | **`perlrs`** | **15,061.7 req/s** | 0.480 ms | 1.113 ms | 9.89 MB | **1,523** | **2.56x faster than C `perl` / 1.59x less RAM** |
| | `perlrs-nojit` | 14,740.7 req/s | 0.494 ms | 1.140 ms | **9.86 MB** | 1,495 | 2.50x faster |
| | `perl` | 5,892.6 req/s | 1.321 ms | 3.496 ms | 15.70 MB | 375 | 1.00x |
| | `node` | 28,853.5 req/s | 0.255 ms | 0.563 ms | 92.33 MB | 313 | *(9.3x more RAM; V8 JIT)* |
| | `python3` | 17,480.5 req/s | 0.412 ms | 0.898 ms | 19.34 MB | 904 | *(2.0x more RAM)* |
| **04-planetwire** | **`perlrs`** | **8,501.6 req/s** | 0.916 ms | 1.972 ms | **10.42 MB** | **816** | **2.64x faster than C `perl` / 1.60x less RAM** |
| | `perlrs-nojit` | 7,984.5 req/s | 0.954 ms | 2.278 ms | 11.06 MB | 722 | 2.48x faster |
| | `perl` | 3,225.1 req/s | 2.398 ms | 6.110 ms | 16.62 MB | 194 | 1.00x |
| | `node` | 13,641.7 req/s | 0.550 ms | 1.378 ms | 106.09 MB | 129 | *(10.2x more RAM; V8 JIT)* |
| | `python3` | 9,545.6 req/s | 0.779 ms | 1.946 ms | 20.56 MB | 464 | *(2.0x more RAM)* |
| **05-pastegrid** | **`perlrs`** | **9,728.1 req/s** | 0.687 ms | 2.206 ms | **9.41 MB** | **1,034** | **1.24x faster than C `perl` (live uncached `/\G.../gc` lexer)** |
| | `perlrs-nojit` | 9,666.0 req/s | 0.688 ms | 2.158 ms | 9.45 MB | 1,023 | 1.23x faster |
| | `perl` | 7,869.9 req/s | 0.963 ms | 2.250 ms | 15.92 MB | 494 | 1.00x |
| | `node` | 33,691.5 req/s | 0.216 ms | 0.555 ms | 102.77 MB | 328 | *(10.9x more RAM; V8 JIT)* |
| | `python3` | 11,776.6 req/s | 0.589 ms | 2.010 ms | 19.73 MB | 597 | *(2.1x more RAM)* |

**Full-suite summary:**
- **Strict byte-for-byte `apples-to-apples`:** `perlrs` is **#1 on throughput (`90,064` JIT / `91,755` no-JIT req/s), #1 on p50 (`0.081–0.082ms`), #1 on p99 (`0.163–0.174ms`), and #1 on RSS (`5.12–5.23 MB`)** — beating `Node.js v24` (+9.7%–11.7% at 16.2x less RAM), `Python 3` (2.12x–2.16x), and Classic C `perl` (5.69x–5.79x).
- **Memory & Efficiency (`req/s / MB`):** `perlrs` is **#1 lowest RSS AND #1 highest `req/s / MB` on 11/11 benchmarks** (`5.12–11.00 MB` vs `10.66–16.62 MB` C `perl`, `13.16–20.56 MB` Python 3, `83.17–106.09 MB` Node.js — **7.8x–16.5x lighter than Node.js**).
- **Default cached mode (`2A`):** Default `perlrs` (JIT) takes **#1 overall on `03-bugmill` (`131.1k req/s`, `p99=0.103ms`)**, beats **`Node.js v24` on 3/5 apps (`01`, `02`, `03`)**, beats **`Python 3` on 3/5 (`01`, `03`, `05` +53.3%)**, and beats **C `perl` on `03`, `04` (+36.3%, 6.4x turnaround from 16k), and `05` (+7.5%)** while staying within `1.4%–2.3%` on `01`/`02` at `32%–40%` less RAM.
- **Pure uncached dynamic SSR (`2B`, `--no-cache`):** Default `perlrs` (JIT) sweeps **5/5 apps over Classic C `perl v5.34.1`** (**`1.24x–2.83x` faster, geomean `1.98x`**) and beats **`Python 3` on `01-slashbbs` (+5.6%) and `02-c2wiki` (+6.5%, faster p50 & p99 too)**, while V8 TurboFan JIT (`Node.js v24`) retains a throughput lead on uncached full-app rendering at `8.4x–10.9x` higher RSS.
- **Zero JIT regression:** Default `perlrs` (JIT) beats `perlrs-nojit` on **8/11 benchmarks** (`02`, `03`, `04`, `05` cached and `01`, `03`, `04`, `05` `--no-cache`) and matches within 0.02%–1.8% on the remaining 3.
- **12/12 `PARITY OK`** across all 5 runtimes (exact SHA-256 on Perl runtimes + `apples-to-apples`, full JSON schema + `[0.85x..1.15x]` collection-count & payload-size parity on Node/Python across all 5 apps in both cached and `--no-cache` modes) and **10/10 `SELF_TEST_OK`** on both `perlrs` and C `perl`.

---

## 3. `perlrs` Runtime Bugs & Performance Optimizations Landed

Building, auditing, and profiling these 5 large real-world servers surfaced both correctness fixes and systemic VM/GC/I/O/regex speedups (all verified under `RUSTFLAGS="-D warnings"`, `86/86` Cargo tests + `wasm32-unknown-unknown` check):

1. **Zero-copy `syswrite` + 5-state O(1) `ObjHeader::ascii_state` + SWAR Latin-1 TLS cache (`src/gc.rs`, `src/builtins.rs`, `src/stdlib.rs`):**
   - Repurposed 1 trailing padding byte in `ObjHeader` (`ascii_state`: `0=unknown, 1=ascii, 2=utf8_wide, 3=latin1_high, 4=latin1_high_cached`, automatically cleared to `0` by `Heap::get_mut`/`slot_mut` on any mutation, keeping `ObjHeader` at 16 bytes) so `length()`, `index()`, `substr()`, `is_utf8_flagged()`, and `syswrite()` check encoding in O(1).
   - Direct `os_write_fd(fd, slice)` zero-copy path for ASCII and wide-UTF-8 strings, plus an 8-byte SWAR ASCII-run scanner (`u64 & 0x8080_8080_8080_8080`) with a 4-slot mutation-invalidated TLS cache for Latin-1 high-byte strings (`syswrite(12KB)` dropped **22.3x** from `15.36 µs` -> `0.690 µs`; `04-planetwire` jumped **6.4x** from `16.0k` -> `101.8k req/s`).
2. **Hint-gated Bacon-Rajan GC dead/duplicate purple-root pruning before cycle collection (`src/gc.rs`):**
   - Tracks `dead_purple_hint: u32` whenever a buffered object is freed in `dec_ref`, and gates O(N) zero-allocation deduplicating `prune_dead_purple_roots()` in `maybe_collect_cycles()` on `(self.dead_purple_hint as usize) >= (self.cycle_threshold >> 2) || self.purple_roots.len() > (self.stats.live_objects as usize)` before checking `cycle_threshold`. This eliminates spurious full-heap cycle scans caused by short-lived per-request hashes (`05-pastegrid` jumped **3.3x** from `22.3k` -> `72.6k req/s`) while preserving zero overhead on pure cyclic-graph workloads.
3. **Epoch-validated macOS `kqueue(2)` fast path for socket `os_select` (`src/platform.rs`, `src/gc.rs`):**
   - Backs 4-arg `select()` on macOS (`exceptfds.is_none() && nfds <= 512 && total_filters <= 128`, verified socket-only via `SOL_SOCKET`/`SO_TYPE`) with a thread-local `kqueue(2)` instance invalidated via `FD_CHANGE_EPOCH` on any fd open/dup/close/drop (`IoObj::close_io`, `os_close_fd`, `os_open_fd`, `os_pipe`, `os_dup`, `os_dup2`, `os_fcntl_dupfd`, `os_socketpair`) or `fork()` PID change, falling back cleanly to POSIX `select(2)` for regular files, pipes, `>128` filters, `EV_ERROR`, or `exceptfds` (verified by differential tests for regular-file EOF `select()` and 150 ready pipes). Brings steady-state socket readiness polling down to a single O(1) `kevent(2)` syscall matching `libuv` and Python `selectors` (`03-bugmill` cached hit **#1 overall** at `131.1k req/s`, `p99=0.103ms`).
4. **Per-sub O(1) `jit_rejected` backedge bitset (`src/vm.rs`):**
   - Replaced the single-slot `last_non_jit_back_ip` guard on backward `Op::Jump` and `Op::IntLoopNext` with a lazily allocated per-sub bitset (`jit_rejected: Vec<Vec<u64>>`), preventing nested non-numeric `while`/`for` server loops from repeatedly invoking `#[cold] compile_and_cache_float_jit_loop` / hashing `jit_loops` (default JIT now beats `perlrs-nojit` on 8/11 benchmarks).
5. **Tier-1 `RegexBackend::AnchoredGBytes` byte-DFA + 256-bit `first_bytes` pre-filter + non-panicking `Utf8Fallback` (`src/regex_engine.rs`, `src/vm.rs`):**
   - Compiles `\G<rest>` patterns (without context-before-`start_byte` assertions or top-level `|`) to a linear-time `\A(?:<rest>)` `regex::bytes::Regex` (`unicode(false)`) with a conservative 256-bit `first_bytes` pre-filter, per-regex reusable `CaptureLocations`, and a non-panicking `Utf8Fallback` (10 MiB `regex::Regex` -> `fancy_regex` fallback shared across `AnchoredGBytes`, `BytesFast`, and `AsciiFast`, verified on multi-word non-ASCII UTF-8 `\G` inputs). Sped up `PasteGrid::Highlight::highlight()` by **6.7x** (`5.00 ms` -> `0.74 ms`) and `05-pastegrid --no-cache` by **4.0x** (`2.45k` -> `9.73k req/s`, overtaking C `perl`).
6. **Zero-rezero TLS `sysread` + inner-loop `Vec`/`Index`/`Length`/`Substr`/`Lc`/`Syswrite` VM fast paths + little-endian `FdSet` (`src/vm.rs`, `src/builtins.rs`, `src/platform.rs`):**
   - Replaced per-call `[0u8; 16384]` stack zeroing in `builtin_sysread` with a thread-local reusable buffer; replaced heap-allocating `perl_str_to_raw_bytes` in `perl_vec_get` with direct zero-alloc byte extraction (`perl_raw_byte_at`); added inner-loop `Op::CallBuiltin` fast paths for `Vec`, `Index`, `Length`, 2/3-arg ASCII `Substr` (with inline `SmallStr` return for `<= 6B`), ASCII `Lc`, and 2-arg Unix FD `Syswrite`; returned small non-ASCII `select()` bitmasks as inline NaN-boxed `SmallStr`s; optimized little-endian `encode_fd_set` & `decode_fd_set` with direct slice copies.
7. **Dedicated compiler-emitted `Op::AppendConcatRange` + 1024-byte `Op::ConcatRange` stack buffer (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`):**
   - Raised `Op::ConcatRange` stack buffer from `256` -> `1024` bytes with sound in-place `rc == 1` `regs[dst]` reuse and `heap.update_str_bytes` accounting, and added a compact 6-byte `Op::AppendConcatRange { dst, start, count }` emitted strictly by `src/compiler.rs` for `$out .= "...$a...$b..."` on uncaptured locals (verified by differential regression test for live local variable preservation).
8. **Fast ASCII stack-table `tr///` + `\xHH` escape & return-value parity (`src/regex_engine.rs`, `src/vm.rs`):**
   - Added zero-alloc count-only `count_tr_only` and stack-table ASCII `apply_tr`, fixed `\xHH` hex escapes in `tr///` specs, and aligned `=~ tr///` (`0` integer) / `!~ tr///` (`1` vs `""`) return values with C `perl`.
9. **Correctness & stdlib parity fixes (`src/regex_engine.rs`, `src/vm.rs`, `src/stdlib.rs`, `src/compiler.rs`, `src/platform.rs`, `src/bytecode.rs`):**
   - Adjacent `[...]` character-class guard in `build_ascii_class_meta`; `invoke_native_sub` `LvalueElem` unwrapping with `native_wants_lvalue` preservation for `Scalar::Util::{weaken,isweak,unweaken}`; POSIX `flock(2)` builtin + `Fcntl` `:flock`/`:seek`; zero-alloc `write_json` with 1 KB initial buffer; `Time::HiRes qw(time sleep)` override precedence; wide-char guard in `extract_select_buf`; explicit `TCP_NODELAY` `setsockopt` in all Perl servers for honest C `perl` parity; safe `Transfer-Encoding` handling with proper `501 Not Implemented` status phrases across all 5 Perl HTTP servers.

## Reproducing

```bash
RUSTFLAGS="-D warnings" cargo test -- --test-threads=4
RUSTFLAGS="-D warnings" cargo build --release
RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown
bash examples/bench/run.sh --smoke
bash examples/bench/run.sh --smoke --no-cache
bash examples/bench/run.sh --full --app apples-to-apples --concurrency 8 --duration 3 --warmup 0.5
bash examples/bench/run.sh --full --concurrency 8 --duration 3 --warmup 0.5
bash examples/bench/run.sh --full --no-cache --concurrency 8 --duration 3 --warmup 0.5
```
