# PasteGrid (`examples/05-pastegrid`)

**PasteGrid** is a zero-dependency Classic Perl 5 pastebin and micro-CMS inspired by early Year-2000 developer tools (LodgeIt, rafb.net, paste.lisp.org), engineered for 2030 single-process performance on both stock C `perl` (v5.34+) and `perlrs`.

## Architecture

| File | Responsibility |
| --- | --- |
| `server.pl` | CLI entrypoint (`--host`, `--port`, `--data-dir`, `--max-requests`, `--self-test`) and end-to-end verification suite. |
| `lib/PasteGrid/HTTP.pm` | Single-process non-blocking HTTP/1.1 keep-alive `select()` reactor (`IO::Socket::INET`, `vec()` bitmasks, coalesced single-buffer `syswrite`, `EAGAIN`/`EINTR` handling, form/JSON parsers) + fixed-size ring-buffer telemetry. |
| `lib/PasteGrid/Highlight.pm` | Zero-dependency single-pass `\G` lexical syntax highlighter for **Perl**, **Rust**, **C**, **JavaScript**, **SQL**, and **Plain Text**, with multi-line token splitting, HTML escaping, line-number gutters, and bounded in-memory HTML caching. |
| `lib/PasteGrid/DB.pm` | Append-only binary slab store (`pastes.slab`) with IEEE 802.3 CRC32 verification, Base36 short slugs (`1000 -> rs`), burn-after-read tombstones, TTL expiry, atomic `rename()` compaction, and 20 pre-seeded systems snippets. |
| `lib/PasteGrid/Render.pm` | Self-contained Year-2000 monospace SSR HTML views (`#101820` / `#f7f7f2` high-contrast code tables, inline fork form, and ASCII-bar `/stats` telemetry dashboard). |
| `lib/PasteGrid/App.pm` | HTTP route dispatcher wiring DB, highlighter cache, SSR renderer, JSON API, and normalized route telemetry. |

## Binary Slab Format (`PGS1`)

Every paste or tombstone is appended to `<data-dir>/pastes.slab` via `sysopen` / `syswrite` using a 24-byte big-endian header followed by a JSON-encoded payload:

```text
+--------+--------+------------+------------+--------+--------+--------------------+
| Magic  | ID     | Created TS | Expires TS | CRC32  | Len    | Payload (JSON)     |
| 4B     | 4B u32 | 4B u32     | 4B u32     | 4B u32 | 4B u32 | Len bytes          |
| "PGS1" | N      | N          | N (0=never)| N      | N      | a*                 |
+--------+--------+------------+------------+--------+--------+--------------------+
```

- **Pack template:** `pack("a4 N N N N N a*", "PGS1", $id, $created_ts, $expires_ts, $crc32, $len, $payload)`
- **Slugs:** Paste IDs start at `1000` and encode in Base36 (`1000 -> rs`, `1001 -> rt`, ...).
- **Integrity:** Every record is checksummed with pure-Perl IEEE 802.3 CRC32 (`0xEDB88320`) and verified on startup replay.
- **Burn-after-read:** Reading a burn-flagged paste serves its content once, appends a tombstone (`deleted => 1`) to the slab, and evicts its highlight cache entry so subsequent reads return `410 Gone`.
- **TTL Compaction (`POST /admin/compact`):** Streams all live, non-expired records into a temporary slab file (`pastes.slab.compact.<pid>.tmp`), closes descriptors, and atomically replaces `pastes.slab` via `rename()`.

## Single-Pass Lexical Syntax Highlighter

`PasteGrid::Highlight` scans source text once using anchored `\G.../gc` regexes and emits escaped tokens (`tk-kw`, `tk-ty`, `tk-str`, `tk-cm`, `tk-num`, `tk-var`, `tk-op`) into per-line `<tr id="L<n>"><td class="ln">...</td><td class="lc">...</td></tr>` rows:

- Multi-line block comments (`/* ... */`) and multi-line strings split cleanly across line boundaries so every `<tr>` remains valid HTML.
- Rendered tables are cached per `(paste_id, lang, crc32)` in a bounded in-memory cache so hot `/p/:slug` and `/api/p/:slug` requests bypass lexing completely.

## Fixed-Size Ring-Buffer Telemetry

`PasteGrid::HTTP` maintains a fixed-capacity circular buffer (default 512 entries) recording timestamp, method, path, normalized route (`GET /p/:slug`, `POST /paste`, etc.), status code, latency in milliseconds, and wire bytes served—guaranteeing O(1) recording and zero unbounded memory growth. `/stats` renders live ASCII-bar latency histograms and route distributions; `/api/stats` exposes the same snapshot as JSON.

## Routes

| Method & Path | Description |
| --- | --- |
| `GET /` | SSR paste submission form + recent pastes table (`?lang=perl`, `?fork=:slug`, `?limit=50`) |
| `POST /paste` | Create paste (form or JSON: `title`, `lang`, `author`, `ttl`, `burn`, `code`) -> `303` redirect or `201` JSON |
| `GET /p/:slug` | SSR syntax-highlighted paste view with line numbers, metadata, and inline fork form |
| `GET /raw/:slug` | Raw `text/plain; charset=utf-8` paste download |
| `POST /admin/compact` | Execute TTL slab compaction and return reclaimed byte/record statistics as JSON |
| `GET /stats` | SSR live ring-buffer telemetry, ASCII latency/route histograms, and slab compaction panel |
| `GET /api/pastes` | JSON list of active pastes (`?lang=...&limit=...`) |
| `GET /api/p/:slug` | JSON paste metadata, raw code, and pre-rendered highlighted HTML |
| `GET /api/stats` | JSON telemetry (`total_requests`, `bytes_served`, `route_counts`, `latency_ms`, `slab`, `highlight_cache`) |
| `GET /health` | JSON health probe `{ "status": "ok", "app": "pastegrid", "pastes": N, "slab_bytes": B }` |

## Usage

Run on stock Perl 5 or `perlrs`:

```bash
# Start on an ephemeral port (prints "READY http://127.0.0.1:<port>")
perl examples/05-pastegrid/server.pl --port 0
./target/release/perlrs examples/05-pastegrid/server.pl --port 8085

# Run built-in self-test suite
perl examples/05-pastegrid/server.pl --self-test
./target/release/perlrs examples/05-pastegrid/server.pl --self-test
PERLRS_NO_JIT=1 ./target/release/perlrs examples/05-pastegrid/server.pl --self-test
```

Example API calls:

```bash
curl -s http://127.0.0.1:8085/health
curl -s -X POST http://127.0.0.1:8085/paste \
  -H 'Content-Type: application/json' \
  -d '{"title":"Demo","lang":"perl","author":"ada","code":"my $x = 42;\nprint $x;\n"}'
curl -s -X POST http://127.0.0.1:8085/admin/compact
curl -s http://127.0.0.1:8085/api/stats
```
