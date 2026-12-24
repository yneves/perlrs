# SlashBBS (Classic Perl 5 Threaded Discussion Board)

**SlashBBS** is a zero-dependency Classic Perl 5 web application inspired by Year-2000 Slashdot and Everything2—combining crisp retro server-side rendered HTML (`#006666` teal headers, score badges, moderation thresholds, nested comment trees) with a single-process non-blocking HTTP/1.1 keep-alive event loop and a custom binary Write-Ahead Log (`stories.wal`).

It runs identically on standard Perl 5 (`perl` v5.34+) and `perlrs` (both JIT and interpreter modes) with **zero external CPAN modules**.

---

## Architecture

```text
examples/01-slashbbs/
├── server.pl                  # CLI entrypoint (--host, --port, --data-dir, --max-requests, --self-test)
└── lib/SlashBBS/
    ├── HTTP.pm                # Non-blocking HTTP/1.1 keep-alive event loop (select/vec, coalesced syswrite)
    ├── DB.pm                  # Binary WAL (SBW1 + IEEE CRC32), replay, tail recovery, compaction, in-memory indexes
    ├── Render.pm              # Pre-compiled Year-2000 SSR HTML renderer (zero external CSS/JS/fonts)
    └── App.pm                 # HTTP router & HTML/JSON controller
```

### Key Engineering Details
- **Non-blocking HTTP/1.1 Keep-Alive Server (`SlashBBS::HTTP`)**: Built directly on `IO::Socket::INET` (`blocking(0)`, `ReuseAddr => 1`, `Listen => 128`) and 4-argument `select()` with `vec()` read/write bitmasks. Coalesces response headers and body into a single buffer before `syswrite` to prevent Nagle / delayed-ACK stalls. Emits `X-Powered-By: SlashBBS/2000` and `X-Render-Us` latency telemetry on every response.
- **Zero-Dependency Binary WAL (`SlashBBS::DB`)**: Append-only binary log (`stories.wal`) using `sysopen`/`syswrite`/`sysseek` and `pack`/`unpack` with a pure-Perl 256-entry IEEE 802.3 CRC32 table (`0xEDB88320`). Automatically replays on startup, recovers truncated tails via atomic temp-file rewrite + `rename()`, supports `compact()`, and pre-seeds 25 Year-2000 tech stories and 200 nested comments across 5 topics (`Linux`, `Perl`, `Hardware`, `BSD`, `AskSlashBBS`).
- **Fast Retro SSR (`SlashBBS::Render`)**: Static CSS and layout chrome are pre-compiled at module load so request rendering performs only lightweight string concatenation and HTML escaping.

---

## Binary WAL Wire Format (`SBW1`)

Every mutation (`OP_STORY`, `OP_COMMENT`, `OP_MODERATE`) is appended as a self-contained framed record:

```text
 0       4   5       9       13      17                     17 + LEN
 +-------+---+-------+-------+-------+----------------------+
 | SBW1  |OP |  TS   | CRC32 |  LEN  |   JSON Payload       |
 | 4 B   |1B | 4 B   | 4 B   |  4 B  |   (LEN bytes)        |
 +-------+---+-------+-------+-------+----------------------+
   a4      C     N       N       N             a*

  - Magic : ASCII "SBW1" (4 bytes)
  - OP    : uint8  (1 = OP_STORY, 2 = OP_COMMENT, 3 = OP_MODERATE)
  - TS    : uint32 big-endian UNIX epoch timestamp
  - CRC32 : uint32 big-endian IEEE 802.3 CRC32 over pack("C N", OP, TS) . Payload
  - LEN   : uint32 big-endian byte length of UTF-8 JSON payload
```

---

## Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | SSR frontpage (`?topic=Linux\|Perl\|Hardware\|BSD\|AskSlashBBS&sort=hot\|new&page=1`) |
| `GET` | `/story/:id` | SSR story detail + nested comment tree (`?threshold=-1..5`) |
| `POST` | `/story` | Create story (form-urlencoded -> `303`, or JSON -> `201`) |
| `POST` | `/story/:id/comment` | Post nested reply (`parent_id`, `author`, `subject`, `body`) |
| `POST` | `/comment/:id/moderate` | Apply moderation (`delta=+1\|-1`, `tag=Insightful\|Informative\|Funny\|Offtopic\|Flamebait`, clamped `-1..+5`) |
| `GET` | `/api/stories` | JSON list of stories with comment counts and hot scores |
| `GET` | `/api/story/:id` | JSON story detail with recursive nested `comments` tree |
| `GET` | `/health` | JSON health & storage counters (`status`, `app`, `stories`, `comments`, `wal_bytes`) |

---

## Running & Testing

### Run with `perlrs`
```bash
./target/release/perlrs examples/01-slashbbs/server.pl --host 127.0.0.1 --port 8081 --data-dir ./data
```

### Run with standard Perl 5
```bash
perl examples/01-slashbbs/server.pl --host 127.0.0.1 --port 8081 --data-dir ./data
```

Use `--port 0` to bind an ephemeral port (prints `READY http://127.0.0.1:<port>` to stdout). Use `--max-requests N` for clean shutdown after `N` requests.

### Run the End-to-End Self-Test
```bash
perl -c examples/01-slashbbs/server.pl
perl examples/01-slashbbs/server.pl --self-test
./target/release/perlrs examples/01-slashbbs/server.pl --self-test
PERLRS_NO_JIT=1 ./target/release/perlrs examples/01-slashbbs/server.pl --self-test
```
