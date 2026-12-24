# C2Wiki — Classic Perl 5 Hypertext Knowledge Base

A zero-dependency, Ward Cunningham / UseModWiki-inspired CamelCase & WikiMarkup knowledge base built in pure Classic Perl 5. Runs identically on standard `perl` (v5.34+) and `./target/release/perlrs` (with or without JIT).

**Year-2000 taste, 2030 performance**: warm-paper server-side HTML (`#fffff8` / `#ffffff`, cobalt `#0000cc` links, dotted `?` create links for missing `WikiWords`), powered underneath by a single-process non-blocking `select()` HTTP/1.1 keep-alive reactor, real-time Okapi BM25 inverted index, Patience+LCS line diff engine, and a CRC32-verified binary delta revision log.

## Architecture

```
examples/02-c2wiki/
├── server.pl                  # CLI entrypoint (--host, --port, --data-dir, --max-requests, --self-test)
├── lib/C2Wiki/
│   ├── HTTP.pm                # Non-blocking select() + vec() HTTP/1.1 keep-alive reactor
│   ├── Diff.pm                # Pure-Perl Patience + LCS diff engine & compact line-delta codec
│   ├── Index.pm               # Real-time Okapi BM25 inverted index + CamelCase backlink graph
│   ├── DB.pm                  # Binary append-only wiki.revlog (C2W1 + CRC32 + crash-safe tail replay)
│   ├── Render.pm              # Authentic C2/UseModWiki SSR HTML renderer & side-by-side diff tables
│   └── App.pm                 # HTTP/JSON route dispatcher
└── README.md
```

### 1. Binary Append-Only Revision Log (`wiki.revlog`)

Every page edit appends one framed binary record via `sysopen`/`sysseek`/`syswrite`:

```
+----------+----------+----------+----------+----------+-------------------+
| Magic    | RevID    | Epoch    | CRC32    | Length   | Payload (JSON)    |
| "C2W1"   | uint32BE | uint32BE | uint32BE | uint32BE | Length bytes      |
| 4 bytes  | 4 bytes  | 4 bytes  | 4 bytes  | 4 bytes  | N bytes           |
+----------+----------+----------+----------+----------+-------------------+
  pack("a4 N N N N a*", "C2W1", $rev_id, $ts, $crc32, $len, $payload)
```

- **Delta storage**: Revision 1 (and every 10th checkpoint revision) stores the full page body; intermediate revisions store compact line-delta patches (`['k', $start, $count]` copy ranges and `['i', \@lines]` insertions) plus a `body_crc` integrity check.
- **Crash-safe tail replay**: Startup verifies the `C2W1` magic header, record bounds, and pure-Perl IEEE 802.3 CRC32 checksum of every record. Any partial trailing write is truncated cleanly to the last valid record boundary.
- **Pre-seeded corpus**: On an empty data directory, `C2Wiki::DB` seeds 30 interconnected Year-2000 computing pages (`FrontPage`, `WikiWikiWeb`, `PerlFive`, `ExtremeProgramming`, `DesignPatterns`, `UnixPhilosophy`, `SelectEventLoop`, `OkapiScoring`, `AppendOnlyLog`, etc.) with 55+ revisions so diffs, backlinks, history, and search work out of the box.

### 2. Real-Time Okapi BM25 & BackLinks (`C2Wiki::Index`)

- Tokenizes prose and splits CamelCase `WikiWords` into searchable components, applies lowercase folding, stopword filtering, and lightweight ASCII stemming.
- Scores matches with Okapi BM25 (`k1 = 1.5`, `b = 0.75`, `IDF = log((N - df + 0.5) / (df + 0.5) + 1)`) plus a `3.0x` title field boost and highlighted context snippet extraction.
- Maintains a live two-way `WikiWord` backlink graph updated incrementally on every edit.

### 3. Pure-Perl Patience + LCS Diff Engine (`C2Wiki::Diff`)

- Strips common prefix/suffix lines in linear time, locates unique Patience anchors via Longest Increasing Subsequence (LIS), and solves remaining sub-slices with DP LCS.
- Powers unified hunks (`/api/diff/:title`), aligned side-by-side HTML diff tables (`/diff/:title`), and deterministic delta reconstruction in `wiki.revlog`.

### 4. Non-Blocking HTTP/1.1 Keep-Alive Reactor (`C2Wiki::HTTP`)

- Single-process `IO::Socket::INET` (`blocking(0)`) reactor using `vec()` bitmasks and `select()`, coalesced single-buffer `syswrite`, `$SIG{PIPE} = 'IGNORE'`, clean `EAGAIN`/`EINTR` handling, idle keep-alive connection sweeping, and query/form/JSON body parsers.

## Routes

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/` or `/wiki/:title` | SSR rendered wiki page, metadata, and `BackLinks` |
| `GET`  | `/edit/:title` | Classic `<textarea>` WikiMarkup editor |
| `POST` | `/wiki/:title` | Save new revision (URL-encoded form -> `303`, JSON -> `201`) |
| `GET`  | `/history/:title` | Revision ledger with storage mode (`full`/`delta`) & diff links |
| `GET`  | `/diff/:title?from=1&to=2` | Side-by-side color-coded line diff table |
| `GET`  | `/search?q=...` | BM25 full-text search results with scores & highlighted snippets |
| `GET`  | `/recent` | Chronological `RecentChanges` ledger |
| `GET`  | `/api/page/:title` | JSON page, metadata, rendered HTML, `backlinks`, `outlinks` |
| `GET`  | `/api/search?q=...` | JSON ranked BM25 hits with scores and snippets |
| `GET`  | `/api/diff/:title?from=1&to=2` | JSON structured diff stats, unified hunks, and side-by-side rows |
| `GET`  | `/health` | JSON `{ status, app, pages, revisions, terms }` |

## Usage

Run on standard Perl 5:
```bash
perl examples/02-c2wiki/server.pl --host 127.0.0.1 --port 8082
```

Run on `perlrs` (ephemeral port prints `READY http://127.0.0.1:<port>`):
```bash
./target/release/perlrs examples/02-c2wiki/server.pl --port 0
```

Run the self-contained verification suite (tests diff/delta round-trips, CRC32 revlog persistence + crash-safe tail replay, BM25 ranking, backlinks, and 15 live HTTP/1.1 keep-alive requests):
```bash
perl examples/02-c2wiki/server.pl --self-test
./target/release/perlrs examples/02-c2wiki/server.pl --self-test
PERLRS_NO_JIT=1 ./target/release/perlrs examples/02-c2wiki/server.pl --self-test
```
