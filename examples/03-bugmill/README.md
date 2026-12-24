# BugMill 2.16 — Classic Issue Tracker & Multi-Index Query Engine

**BugMill** is a zero-dependency Classic Perl 5 web application inspired by Bugzilla 2.16: Year-2000 tabular SSR taste backed by a custom fixed-header binary database, incremental multi-column secondary hash indexes, a cost-ordered Query DSL planner, a strict workflow state machine with a binary audit WAL, RFC-4180 CSV exports, and a single-process non-blocking HTTP/1.1 keep-alive `select()` reactor.

Runs identically on standard `perl` (v5.34+) and `perlrs` (both JIT and interpreter modes) with zero external CPAN dependencies.

## Architecture

```text
examples/03-bugmill/
├── server.pl                 # CLI entrypoint (--host, --port, --data-dir, --max-requests, --self-test)
├── lib/BugMill/
│   ├── HTTP.pm               # Non-blocking HTTP/1.1 keep-alive select() reactor (vec bitmasks, coalesced syswrite)
│   ├── DB.pm                 # Binary fixed-header DB (bugs.bin) + audit WAL (audit.wal) + CRC32 + secondary indexes
│   ├── Query.pm              # Query DSL tokenizer, cost-ordered index intersection planner, facets & multi-key sorting
│   ├── Render.pm             # Year-2000 Bugzilla 2.16 SSR HTML tables + RFC-4180 CSV exporter
│   └── App.pm                # HTTP route dispatcher (SSR, form/JSON mutations, CSV, JSON API, health)
└── README.md
```

## Binary Storage Layout

All persistence uses raw `sysopen`, `sysseek`, `syswrite`, `sysread`, `pack`/`unpack`, and pure-Perl IEEE 802.3 CRC32 checksums.

### `bugs.bin` (Append-Only Log-Structured Records)

Each record has a **28-byte fixed binary header** (`pack("a4 N C4 N4", ...)`):

| Offset | Size | Type | Field |
|---:|---:|---|---|
| 0 | 4 | `a4` | Magic (`"BM01"`) |
| 4 | 4 | `N` | `bug_id` (uint32) |
| 8 | 1 | `C` | `status_code` (`0=NEW`, `1=ASSIGNED`, `2=RESOLVED`, `3=VERIFIED`, `4=CLOSED`, `5=REOPENED`) |
| 9 | 1 | `C` | `priority_code` (`1=P1` .. `5=P5`) |
| 10 | 1 | `C` | `severity_code` (`1=blocker`, `2=critical`, `3=major`, `4=normal`, `5=enhancement`) |
| 11 | 1 | `C` | `flags` (reserved `0`) |
| 12 | 4 | `N` | `created_ts` (uint32 UTC epoch) |
| 16 | 4 | `N` | `updated_ts` (uint32 UTC epoch) |
| 20 | 4 | `N` | `crc32` (IEEE 802.3 CRC32 over header metadata + payload bytes) |
| 24 | 4 | `N` | `payload_len` (uint32 byte length of payload) |

Followed by `payload_len` bytes of uint32-length-prefixed UTF-8 fields:
`title`, `component`, `assignee`, `reporter`, `milestone`, `tags`, `description`, `comments_count`, and `comments_count` tuples of `(ts, author, body)`.

### `audit.wal` (Workflow & Field Change Audit Log)

Each audit record has a **20-byte fixed binary header** (`pack("a4 N4", ...)`):

| Offset | Size | Type | Field |
|---:|---:|---|---|
| 0 | 4 | `a4` | Magic (`"BWA1"`) |
| 4 | 4 | `N` | `bug_id` |
| 8 | 4 | `N` | `ts` (UTC epoch) |
| 12 | 4 | `N` | `crc32` |
| 16 | 4 | `N` | `payload_len` |

Followed by uint32-length-prefixed UTF-8 strings: `actor`, `field`, `old_val`, `new_val`, `note`.

## Workflow State Machine

BugMill enforces strict Bugzilla 2.16 transitions on `POST /bug/:id/transition`:

- `NEW` → `NEW`, `ASSIGNED`, `RESOLVED`
- `ASSIGNED` → `ASSIGNED`, `NEW`, `RESOLVED`
- `RESOLVED` → `RESOLVED`, `VERIFIED`, `REOPENED`
- `VERIFIED` → `VERIFIED`, `CLOSED`, `REOPENED`
- `CLOSED` → `CLOSED`, `REOPENED`
- `REOPENED` → `REOPENED`, `ASSIGNED`, `RESOLVED`

Illegal jumps (such as `NEW -> CLOSED` or `ASSIGNED -> CLOSED`) are rejected with HTTP `400 Bad Request`.

## Secondary Indexes & Query DSL

`BugMill::DB` maintains live incremental in-memory hash-set indexes on `status`, `priority`, `severity`, `component`, `assignee`, `milestone`, `tag`, and an inverted keyword index on `title` + `tags`.

### Query DSL Grammar

```text
status:NEW,ASSIGNED prio:P1,P2 component:VM -severity:enhancement "memory leak" sort:priority
```

Supported clauses:
- Field filters (comma-separated OR lists): `status:` (`st:`), `priority:` (`prio:`), `severity:` (`sev:`), `component:` (`comp:`), `assignee:` (`owner:`), `milestone:` (`ms:`), `tag:` (`tags:`), `id:12,40..50`, `is:open`, `is:closed`
- Negation: prefix any clause, word, or quoted phrase with `-` (e.g., `-severity:enhancement`, `-"won't fix"`)
- Free-text words & quoted phrases: `backtrack`, `"memory leak"` (indexed via inverted keyword index + exact phrase check)
- Sorting: `sort:priority`, `sort:severity`, `sort:id`, `sort:updated`, `sort:created`, `sort:component`, `sort:status` (prefix with `-` for descending)

### Cost-Ordered Index Planner

`BugMill::Query::execute` resolves each positive clause to its secondary index posting set, sorts steps by ascending cardinality (smallest posting set first), intersects sequentially with early exit on empty sets, applies O(1) negative index exclusions, computes live facet counts, and sorts deterministically with bug ID tie-breaking.

## HTTP Routes

| Method & Path | Description |
|---|---|
| `GET /` and `GET /bugs?q=...&sort=...&limit=...` | SSR Bugzilla 2.16 bug list with query bar, index plan telemetry, facets, and new-bug form |
| `GET /bug/:id` | SSR bug detail view, comments, inline workflow transition form, and `audit.wal` history |
| `POST /bugs` | Create bug (HTML form → `303 See Other`, JSON → `201 Created`) |
| `POST /bug/:id/transition` | Apply workflow transition / field updates / comment (HTML form → `303`, JSON → `200`, invalid → `400`) |
| `GET /reports` | SSR cross-tabulated Component × Priority and Component × Status matrix reports |
| `GET /export.csv?q=...&sort=...` | Strict RFC-4180 CSV export (CRLF endings, doubled internal quotes) |
| `GET /api/bugs?q=...&sort=...&limit=...` | JSON query response with `bugs`, `facets`, `plan`, and `elapsed_us` |
| `GET /api/bug/:id` | JSON bug detail, `allowed_transitions`, and `audit` history |
| `GET /health` | JSON health payload `{ "status": "ok", "app": "bugmill", "bugs": N, "open": O }` |

## Usage & Verification

```bash
# Syntax check
perl -c examples/03-bugmill/server.pl

# Self-test on Perl 5 and perlrs (JIT + no-JIT)
perl examples/03-bugmill/server.pl --self-test
./target/release/perlrs examples/03-bugmill/server.pl --self-test
PERLRS_NO_JIT=1 ./target/release/perlrs examples/03-bugmill/server.pl --self-test

# Start interactive server (pre-seeds 120 realistic Y2K bugs on first run)
perl examples/03-bugmill/server.pl --host 127.0.0.1 --port 8083 --data-dir ./examples/03-bugmill/data

# Ephemeral port mode (prints READY http://127.0.0.1:<port>)
./target/release/perlrs examples/03-bugmill/server.pl --port 0 --max-requests 100
```
