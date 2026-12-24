#!/usr/bin/env python3
"""Zero-dependency Python 3 non-blocking selectors HTTP/1.1 keep-alive baseline
implementing the same 5 HTTP+DB+SSR+JSON workloads as the Perl examples and Node.js baseline."""

import argparse
import html as html_mod
import json
import math
import os
import re
import selectors
import socket
import sys
from urllib.parse import parse_qs, urlsplit


def esc(s):
    return html_mod.escape(str(s), quote=True)


def parse_id(path):
    try:
        return int(path.rsplit("/", 1)[1])
    except (ValueError, IndexError):
        return None


def make_slashbbs(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    topics = ["Linux", "Perl", "Hardware", "BSD", "AskSlashBBS"]
    stories = []
    comments = {}
    cid = 1
    for i in range(1, 26):
        topic = topics[(i - 1) % len(topics)]
        stories.append({
            "id": i,
            "title": f"Y2K Dispatch #{i}: {topic} Kernel & Runtime Benchmarks",
            "author": f"cmdr_{i}",
            "topic": topic,
            "dept": "from-the-zero-deps-dept",
            "score": 10 + (i % 7),
            "body": f"Zero-dependency classic Perl 5 and low-level select() multiplexing deliver 2030 throughput on story {i}.",
            "created": 970000000 + i * 3600,
        })
        clist = []
        for j in range(8):
            clist.append({
                "id": cid,
                "story_id": i,
                "parent_id": 0 if j < 3 else clist[j % 3]["id"],
                "author": f"poster_{(i + j) % 19}",
                "score": (j % 5) + 1,
                "tag": "Insightful" if j % 2 == 0 else "Informative",
                "body": f"Nested thread reply #{j + 1} discussing syscall batching, WAL framing, and 2000s SSR tables.",
            })
            cid += 1
        comments[i] = clist
    wal_path = os.path.join(data_dir, "stories.wal")
    with open(wal_path, "wb") as f:
        f.write(json.dumps({"stories": len(stories), "comments": cid - 1}).encode())
    wal_bytes = os.path.getsize(wal_path)

    def handle(path, _qs):
        if path == "/health":
            return 200, "application/json", json.dumps({"status": "ok", "app": "slashbbs", "stories": len(stories), "comments": cid - 1, "wal_bytes": wal_bytes})
        if path == "/api/stories":
            return 200, "application/json", json.dumps({"stories": stories})
        if path.startswith("/api/story/"):
            sid = parse_id(path)
            if sid is not None and 1 <= sid <= len(stories):
                return 200, "application/json", json.dumps({"story": stories[sid - 1], "comments": comments[sid]}, separators=(",", ":"))
            return 404, "application/json", '{"error":"not found"}'
        if path == "/":
            parts = ['<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff"><table width="100%" bgcolor="#006666"><tr><td><b>SlashBBS</b></td></tr></table>']
            for s in stories:
                parts.append(f'<table width="100%" border="1"><tr><td bgcolor="#006666"><font color="#ffffff"><b>{esc(s["title"])}</b></font></td></tr><tr><td>Posted by {esc(s["author"])} [{esc(s["topic"])}] ({len(comments[s["id"]])} comments)</td></tr><tr><td>{esc(s["body"])}</td></tr></table>')
            parts.append("</body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        if path.startswith("/story/"):
            sid = parse_id(path)
            if sid is not None and 1 <= sid <= len(stories):
                st = stories[sid - 1]
                parts = [f'<!DOCTYPE HTML><html><head><title>SlashBBS - {esc(st["title"])}</title></head><body><h1>{esc(st["title"])}</h1><p>{esc(st["body"])}</p>']
                for c in comments[sid]:
                    parts.append(f'<table border="1" width="95%"><tr><td bgcolor="#eeeeee"><b>{esc(c["author"])}</b> (Score:{c["score"]}, {esc(c["tag"])})</td></tr><tr><td>{esc(c["body"])}</td></tr></table>')
                parts.append("</body></html>")
                return 200, "text/html; charset=utf-8", "".join(parts)
        return 404, "text/plain", "Not Found"

    return handle


def make_c2wiki(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    titles = [
        "FrontPage", "RecentChanges", "PerlFive", "SelectEventLoop", "OkapiScoring", "ExtremeProgramming",
        "DesignPatterns", "UnixPhilosophy", "TextDatabases", "WikiNature", "GarbageCollection", "RegisterVM",
        "NanBoxing", "RegexEngine", "SocketProgramming", "KeepAlive", "BinaryLog", "DeltaCompression",
        "CamelCase", "BackLinks", "ZeroDependencies", "YearTwoThousand", "TableLayout", "HttpProtocol",
        "LineDiff", "InvertedIndex", "BitVector", "SlabAllocator", "RingBuffer", "SystemsCraft",
    ]
    word_re = re.compile(r"[a-z0-9]+")
    pages = {}
    postings = {}
    total_len = 0
    for t in titles:
        body = f"{t} discusses Classic Perl 5, non-blocking select event loops, Okapi BM25 inverted index search, and zero-dependency binary revlogs. See also FrontPage and PerlFive."
        words = word_re.findall((t + " " + body).lower())
        total_len += len(words)
        tf = {}
        for w in words:
            tf[w] = tf.get(w, 0) + 1
        for w, f in tf.items():
            postings.setdefault(w, []).append((t, f))
        pages[t] = {"title": t, "rev": 2, "len": len(words), "body": body}
    avgdl = total_len / len(titles)
    with open(os.path.join(data_dir, "wiki.revlog"), "wb") as f:
        f.write(b"C2W1")

    def bm25(q):
        terms = word_re.findall(q.lower())
        scores = {}
        N = len(pages)
        for term in terms:
            plist = postings.get(term)
            if not plist:
                continue
            df = len(plist)
            idf = math.log((N - df + 0.5) / (df + 0.5) + 1.0)
            for doc, tf in plist:
                dl = pages[doc]["len"]
                sc = idf * ((tf * 2.5) / (tf + 1.5 * (0.25 + 0.75 * (dl / avgdl))))
                scores[doc] = scores.get(doc, 0.0) + sc
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        return [{"title": t, "score": round(sc, 4), "snippet": pages[t]["body"][:120]} for t, sc in ranked]

    def handle(path, qs):
        if path == "/health":
            return 200, "application/json", json.dumps({"status": "ok", "app": "c2wiki", "pages": len(pages), "revisions": len(pages) * 2, "terms": len(postings)})
        if path == "/api/search":
            q = qs.get("q", [""])[0]
            return 200, "application/json", json.dumps({"query": q, "hits": bm25(q)})
        if path == "/search":
            q = qs.get("q", [""])[0]
            hits = bm25(q)
            parts = [f'<!DOCTYPE HTML><html><head><title>C2Wiki Search</title></head><body bgcolor="#fffff8"><h1>C2Wiki Search: {esc(q)}</h1><ul>']
            for h in hits:
                parts.append(f'<li><a href="/wiki/{esc(h["title"])}">{esc(h["title"])}</a> ({h["score"]}) - {esc(h["snippet"])}</li>')
            parts.append("</ul></body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        if path.startswith("/api/page/"):
            t = path[len("/api/page/"):] or "FrontPage"
            pg = pages.get(t)
            return (200, "application/json", json.dumps(pg)) if pg else (404, "application/json", '{"error":"not found"}')
        if path == "/" or path.startswith("/wiki/"):
            t = "FrontPage" if path == "/" else path[len("/wiki/"):]
            pg = pages.get(t)
            if not pg:
                return 404, "text/html", "Not Found"
            return 200, "text/html; charset=utf-8", f'<!DOCTYPE HTML><html><head><title>C2Wiki: {esc(pg["title"])}</title></head><body bgcolor="#fffff8"><h1>{esc(pg["title"])}</h1><hr><p>{esc(pg["body"])}</p><hr><i>Revision {pg["rev"]}</i></body></html>'
        return 404, "text/plain", "Not Found"

    return handle


def make_bugmill(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    statuses = ["NEW", "ASSIGNED", "RESOLVED", "VERIFIED", "CLOSED"]
    prios = ["P1", "P2", "P3", "P4", "P5"]
    sevs = ["blocker", "critical", "major", "normal", "enhancement"]
    comps = ["VM", "Parser", "Regex", "GC", "Networking", "Stdlib"]
    bugs = []
    idx_status = {}
    idx_prio = {}
    for i in range(1, 121):
        b = {
            "id": i,
            "status": statuses[(i - 1) % 5],
            "priority": prios[(i - 1) % 5],
            "severity": sevs[(i - 1) % 5],
            "component": comps[(i - 1) % 6],
            "assignee": f"dev_{(i % 7) + 1}",
            "title": f"Issue #{i}: {comps[(i - 1) % 6]} edge case under keep-alive load",
        }
        bugs.append(b)
        idx_status.setdefault(b["status"], set()).add(i)
        idx_prio.setdefault(b["priority"], set()).add(i)
    with open(os.path.join(data_dir, "bugs.bin"), "wb") as f:
        f.write(b"BM01")

    def query(q):
        want_s = want_p = None
        for tok in q.split():
            if tok.startswith("status:"):
                want_s = tok[7:].split(",")
            elif tok.startswith("prio:"):
                want_p = tok[5:].split(",")
        ids = None
        if want_s:
            ids = set()
            for s in want_s:
                ids |= idx_status.get(s, set())
        if want_p:
            pset = set()
            for pr in want_p:
                pset |= idx_prio.get(pr, set())
            ids = (ids & pset) if ids is not None else pset
        return [bugs[i - 1] for i in sorted(ids)] if ids is not None else bugs

    def handle(path, qs):
        if path == "/health":
            op = sum(1 for b in bugs if b["status"] in ("NEW", "ASSIGNED"))
            return 200, "application/json", json.dumps({"status": "ok", "app": "bugmill", "bugs": len(bugs), "open": op})
        if path == "/api/bugs":
            res = query(qs.get("q", [""])[0])
            return 200, "application/json", json.dumps({"count": len(res), "bugs": res})
        if path in ("/", "/bugs"):
            res = query(qs.get("q", [""])[0])
            parts = ['<!DOCTYPE HTML><html><head><title>BugMill 2.16</title></head><body><table width="100%" bgcolor="#333366"><tr><td><font color="#ffffff"><b>BugMill</b></font></td></tr></table><table border="1" width="100%"><tr><th>ID</th><th>Status</th><th>Prio</th><th>Comp</th><th>Title</th></tr>']
            for b in res:
                parts.append(f'<tr><td>#{b["id"]}</td><td>{b["status"]}</td><td>{b["priority"]}</td><td>{b["component"]}</td><td>{esc(b["title"])}</td></tr>')
            parts.append("</table></body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        if path.startswith("/bug/"):
            bid = parse_id(path)
            if bid is not None and 1 <= bid <= len(bugs):
                b = bugs[bid - 1]
                return 200, "text/html; charset=utf-8", f'<!DOCTYPE HTML><html><head><title>BugMill #{b["id"]}</title></head><body><h1>Bug #{b["id"]}: {esc(b["title"])}</h1><p>{b["status"]} | {b["priority"]} | {b["component"]}</p></body></html>'
        if path == "/reports":
            mat = {c: {pr: 0 for pr in prios} for c in comps}
            for b in bugs:
                mat[b["component"]][b["priority"]] += 1
            parts = ['<!DOCTYPE HTML><html><head><title>BugMill Reports</title></head><body><h1>Component Matrix</h1><table border="1"><tr><th>Component</th><th>P1</th><th>P2</th><th>P3</th><th>P4</th><th>P5</th></tr>']
            for c in comps:
                parts.append("<tr><td>" + c + "</td>" + "".join(f"<td>{mat[c][pr]}</td>" for pr in prios) + "</tr>")
            parts.append("</table></body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        return 404, "text/plain", "Not Found"

    return handle


def make_planetwire(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    feeds = ["use.perl.org", "LWN Weekly", "Advogato", "Kuro5hin", "Joel on Software", "OSNews", "Ars Technica", "Lambda the Ultimate"]
    items = [
        {
            "id": i,
            "feed_id": ((i - 1) % len(feeds)) + 1,
            "feed": feeds[(i - 1) % len(feeds)],
            "title": f"Dispatch {i}: {feeds[(i - 1) % len(feeds)]} Technical Digest",
            "body": f"Aggregated RSS/Atom entry #{i} parsed into content-addressed binary storage with bitset unread tracking.",
            "read": i <= 6,
        }
        for i in range(1, 65)
    ]
    with open(os.path.join(data_dir, "wire.bin"), "wb") as f:
        f.write(b"PW01")

    def handle(path, qs):
        if path == "/health":
            unread = sum(1 for it in items if not it["read"])
            return 200, "application/json", json.dumps({"status": "ok", "app": "planetwire", "feeds": len(feeds), "items": len(items), "unread": unread, "etag": '"pw-1"'})
        if path == "/api/feeds":
            return 200, "application/json", json.dumps({"feeds": [{"id": idx + 1, "name": name, "unread": 7} for idx, name in enumerate(feeds)]})
        if path == "/api/items":
            filt = qs.get("filter", ["all"])[0]
            out = [it for it in items if not it["read"]] if filt == "unread" else items
            return 200, "application/json", json.dumps({"items": out})
        if path == "/":
            parts = ['<!DOCTYPE HTML><html><head><title>PlanetWire</title></head><body><table width="100%" border="1"><tr><td width="20%" bgcolor="#f4f4f0" valign="top"><b>PlanetWire</b><ul>']
            for f in feeds:
                parts.append(f"<li>{esc(f)} (7)</li>")
            parts.append('</ul></td><td valign="top">')
            for it in items[:25]:
                parts.append(f'<p><b>{esc(it["title"])}</b> [{esc(it["feed"])}]<br>{esc(it["body"])}</p><hr>')
            parts.append("</td></tr></table></body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        if path.startswith("/item/"):
            iid = parse_id(path)
            if iid is not None and 1 <= iid <= len(items):
                it = items[iid - 1]
                return 200, "text/html; charset=utf-8", f'<!DOCTYPE HTML><html><head><title>PlanetWire - {esc(it["title"])}</title></head><body><h1>PlanetWire</h1><h2>{esc(it["title"])}</h2><p>{esc(it["body"])}</p></body></html>'
        return 404, "text/plain", "Not Found"

    return handle


def base36(n):
    chars = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = []
    while n > 0:
        n, r = divmod(n, 36)
        out.append(chars[r])
    return "".join(reversed(out)) or "0"


def make_pastegrid(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    langs = ["perl", "rust", "c", "js", "sql"]
    kw_re = re.compile(r"\b(my|for|print|fn|let|SELECT|FROM)\b")
    pastes = {}
    plist = []
    for i in range(20):
        pid = 1000 + i
        slug = base36(pid)
        lang = langs[i % len(langs)]
        code = f'# Snippet {slug} ({lang})\nmy $sum = 0;\nfor my $i (1 .. 100) {{ $sum += $i; }}\nprint "total=$sum\\n";\n'
        hl_parts = []
        for idx, line in enumerate(code.split("\n")):
            sub = kw_re.sub(r'<span class="tk-kw">\1</span>', esc(line))
            hl_parts.append(f'<tr><td class="ln">{idx + 1}</td><td class="lc">{sub}</td></tr>')
        hl = "".join(hl_parts)
        p = {"id": pid, "slug": slug, "lang": lang, "title": f"Paste #{pid} ({lang})", "author": "hacker", "code": code, "html": hl}
        pastes[slug] = p
        plist.append({"id": pid, "slug": slug, "lang": lang, "title": p["title"], "author": p["author"]})
    slab_path = os.path.join(data_dir, "pastes.slab")
    with open(slab_path, "wb") as f:
        f.write(json.dumps(plist).encode())
    slab_bytes = os.path.getsize(slab_path)
    state = {"reqs": 0}

    def handle(path, _qs):
        state["reqs"] += 1
        if path == "/health":
            return 200, "application/json", json.dumps({"status": "ok", "app": "pastegrid", "pastes": len(plist), "slab_bytes": slab_bytes})
        if path == "/api/pastes":
            return 200, "application/json", json.dumps({"pastes": plist})
        if path == "/api/stats":
            return 200, "application/json", json.dumps({"total_requests": state["reqs"], "pastes": len(plist), "slab_bytes": slab_bytes})
        if path == "/":
            parts = ['<!DOCTYPE HTML><html><head><title>PasteGrid</title></head><body bgcolor="#f7f7f2"><h1>PasteGrid</h1><table border="1" width="100%">']
            for item in plist:
                parts.append(f'<tr><td><a href="/p/{item["slug"]}">{item["slug"]}</a></td><td>{esc(item["title"])}</td><td>{item["lang"]}</td></tr>')
            parts.append("</table></body></html>")
            return 200, "text/html; charset=utf-8", "".join(parts)
        if path.startswith("/p/"):
            slug = path[3:]
            item = pastes.get(slug)
            if item:
                return 200, "text/html; charset=utf-8", f'<!DOCTYPE HTML><html><head><title>PasteGrid {slug}</title></head><body><h1>PasteGrid: {esc(item["title"])}</h1><table>{item["html"]}</table></body></html>'
        if path.startswith("/raw/"):
            slug = path[5:]
            item = pastes.get(slug)
            if item:
                return 200, "text/plain; charset=utf-8", item["code"]
        return 404, "text/plain", "Not Found"

    return handle


FACTORIES = {
    "01-slashbbs": make_slashbbs,
    "02-c2wiki": make_c2wiki,
    "03-bugmill": make_bugmill,
    "04-planetwire": make_planetwire,
    "05-pastegrid": make_pastegrid,
}


def serve(host, port, handler):
    sel = selectors.DefaultSelector()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    srv.setblocking(False)
    actual_port = srv.getsockname()[1]
    sys.stdout.write(f"READY http://{host}:{actual_port}\n")
    sys.stdout.flush()

    sel.register(srv, selectors.EVENT_READ, data=None)
    conns = {}  # conn -> [rbuf bytearray, wbuf bytearray]

    def close_conn(conn):
        try:
            sel.unregister(conn)
        except Exception:
            pass
        conns.pop(conn, None)
        try:
            conn.close()
        except OSError:
            pass

    def flush_write(conn, state):
        wbuf = state[1]
        while wbuf:
            try:
                sent = conn.send(wbuf)
                if sent == 0:
                    close_conn(conn)
                    return False
                del wbuf[:sent]
            except BlockingIOError:
                sel.modify(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, data=conn)
                return True
            except OSError:
                close_conn(conn)
                return False
        sel.modify(conn, selectors.EVENT_READ, data=conn)
        return True

    while True:
        events = sel.select(timeout=1.0)
        for key, mask in events:
            if key.data is None:
                while True:
                    try:
                        conn, _addr = srv.accept()
                    except BlockingIOError:
                        break
                    conn.setblocking(False)
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    conns[conn] = [bytearray(), bytearray()]
                    sel.register(conn, selectors.EVENT_READ, data=conn)
                continue

            conn = key.fileobj
            state = conns.get(conn)
            if state is None:
                continue

            if mask & selectors.EVENT_WRITE:
                if not flush_write(conn, state):
                    continue

            if mask & selectors.EVENT_READ:
                try:
                    chunk = conn.recv(16384)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    close_conn(conn)
                    continue
                buf = state[0]
                buf.extend(chunk)
                while True:
                    end = buf.find(b"\r\n\r\n")
                    if end == -1:
                        break
                    hdr = bytes(buf[:end]).decode("latin1")
                    del buf[: end + 4]
                    first = hdr.split("\r\n", 1)[0]
                    parts = first.split(" ")
                    raw_url = parts[1] if len(parts) >= 2 else "/"
                    u = urlsplit(raw_url)
                    qs = parse_qs(u.query)
                    status, ctype, body = handler(u.path, qs)
                    body_b = body.encode("utf-8")
                    reason = "OK" if status == 200 else "Not Found"
                    resp = (
                        f"HTTP/1.1 {status} {reason}\r\n"
                        f"Content-Type: {ctype}\r\n"
                        f"Content-Length: {len(body_b)}\r\n"
                        f"Connection: keep-alive\r\n\r\n"
                    ).encode("latin1") + body_b
                    state[1].extend(resp)
                if state[1]:
                    flush_write(conn, state)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--data-dir", default="/tmp/py-bench-data")
    args = ap.parse_args()
    if args.app not in FACTORIES:
        sys.exit(f"Unknown app: {args.app}")
    handler = FACTORIES[args.app](args.data_dir)
    serve(args.host, args.port, handler)


if __name__ == "__main__":
    main()
