# PlanetWire

A zero-dependency Classic Perl 5 Bloglines / Planet-style RSS 2.0 & Atom 1.0 feed aggregator built with a single-process non-blocking HTTP/1.1 `select()` reactor, streaming XML parser, content-addressed binary store (`wire.bin`), compact `vec()` unread/star bitsets (`state.bit`), and `ETag` / `304 Not Modified` conditional GET support.

Runs identically on standard `perl` (v5.34+) and `perlrs` (JIT and `PERLRS_NO_JIT=1`) using only core Perl 5 modules.

## Architecture

```
examples/04-planetwire/
├── server.pl                      # CLI entrypoint (--host, --port, --data-dir, --max-requests, --self-test)
└── lib/PlanetWire/
    ├── HTTP.pm                    # Non-blocking HTTP/1.1 keep-alive select() reactor + ETag/304 matcher
    ├── XML.pm                     # Single-pass O(n) streaming XML / RSS 2.0 / Atom 1.0 parser + RSS/OPML emitter
    ├── DB.pm                      # Content-addressed wire.bin log + vec() state.bit store + 8 seeded feeds (64 items)
    ├── Render.pm                  # Zero-JS Year-2000 Bloglines 3-pane HTML table renderer
    └── App.pm                     # Route dispatcher (SSR HTML, /planet.xml, /subscriptions.opml, JSON API, /ingest)
```

## Binary Storage & `vec()` Bitset Format

### `wire.bin` — Append-Only Content-Addressed Feed & Item Log

Written via `sysopen` / `sysseek(..., SEEK_END)` / coalesced `syswrite` with `pack`/`unpack`:

- **File Header (16 bytes):** `pack('a4NNN', 'PWIR', 1, 0, 0)`
- **Record Frame (20-byte header + binary payload):**
  - `rec_type` (`C`): `1` = Feed, `2` = Item
  - `flags` (`C`), `reserved` (`n`)
  - `rec_id` (`N`): monotonic 1-based feed or item ID
  - `hash_hi`, `hash_lo` (`N`, `N`): pure-Perl 64-bit content fingerprint (two independent 32-bit FNV-1a passes + length mix) over `(feed_id, guid || link || title)` for O(1) deduplication
  - `payload_len` (`N`) followed by length-prefixed binary strings (`pack('N', len) . bytes`)

### `state.bit` — Raw `vec()` Unread & Star Bitsets + Monotonic ETag

- **Header (20 bytes):** `pack('a4NNNN', 'PBIT', 1, etag_version, read_len, star_len)`
- **Body:** raw bytes of `$read_bits` (`vec($read_bits, $item_id, 1)`) followed by raw bytes of `$star_bits` (`vec($star_bits, $item_id, 1)`).
- 10,000 articles take ~1.25 KB per bitset on disk and in RAM, with O(1) bit flips and atomic temp-file + `rename` persistence.
- `etag_version` increments monotonically on any ingest or read/star flip, powering `ETag: "pw-<ver>"` and `If-None-Match` → `304 Not Modified` responses with zero body allocation.

## Streaming XML Engine (`PlanetWire::XML`)

- Single-pass O(n) index-based streaming tokenizer supporting comments (`<!-- -->`), `<![CDATA[...]]>`, XML entity unescaping (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, decimal `&#NNN;`, hex `&#xHHH;`), quoted attributes, and namespaces (`dc:creator`, `content:encoded`, `atom:link`).
- Parses both RSS 2.0 (`<rss><channel><item>`) and Atom 1.0 (`<feed><entry>`), including pure-Perl RFC 822 & ISO 8601 date parsing to UTC epoch.
- Emits valid aggregated RSS 2.0 (`/planet.xml`) and OPML 1.0 (`/subscriptions.opml`).

## HTTP Routes

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | 3-pane Bloglines SSR reader (`?feed=<id\|slug>&filter=all\|unread\|starred&item=<id>`), supports `ETag`/`304` |
| `GET` | `/item/:id` | Standalone SSR article view with content hash, `vec()` bit state, and read/star forms |
| `POST` | `/ingest` | Accepts raw RSS 2.0 / Atom 1.0 XML body or form `xml=...`, parses, deduplicates, persists |
| `POST` | `/item/:id/read` | Flips (or sets `state=0\|1`) `vec()` read bit, persists `state.bit`, bumps ETag |
| `POST` | `/item/:id/star` | Flips (or sets `state=0\|1`) `vec()` star bit, persists `state.bit`, bumps ETag |
| `GET` | `/planet.xml` | Aggregated RSS 2.0 feed with `ETag`/`304` |
| `GET` | `/subscriptions.opml` | OPML 1.0 subscription export with `ETag`/`304` |
| `GET` | `/api/feeds` | JSON feed directory with unread counts and `ETag`/`304` |
| `GET` | `/api/items` | JSON items list (`?feed=...&filter=...&limit=...`) with `ETag`/`304` |
| `GET` | `/health` | JSON health & stats (`status`, `app`, `feeds`, `items`, `unread`, `etag`) |

## Usage

Run the built-in self-test suite:

```bash
perl examples/04-planetwire/server.pl --self-test
./target/release/perlrs examples/04-planetwire/server.pl --self-test
PERLRS_NO_JIT=1 ./target/release/perlrs examples/04-planetwire/server.pl --self-test
```

Start the HTTP server (pre-seeds 8 classic Year-2000 tech feeds / 64 articles on first boot):

```bash
perl examples/04-planetwire/server.pl --host 127.0.0.1 --port 8084
# or with perlrs:
./target/release/perlrs examples/04-planetwire/server.pl --host 127.0.0.1 --port 8084
```

Ingest a custom RSS/Atom feed via `curl`:

```bash
curl -X POST http://127.0.0.1:8084/ingest \
  -H 'Content-Type: application/rss+xml' \
  --data-binary @feed.xml
```
