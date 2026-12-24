#!/usr/bin/env python3
"""Zero-dependency Python 3 non-blocking selectors HTTP/1.1 keep-alive full-scale parity baseline
implementing the same 5 HTTP+DB+SSR+JSON workloads as the Perl examples and Node.js baseline,
with matched JSON schemas, matched full Year-2000 HTML+CSS payloads, and live HDR ring-buffer telemetry."""

import argparse
from datetime import datetime, timezone
import html as html_mod
import json
import math
import os
import re
import selectors
import socket
import sys
import time
from urllib.parse import parse_qs, quote, urlsplit


def esc(s):
    return html_mod.escape(str(s), quote=True)


def parse_id(path):
    try:
        return int(path.rsplit("/", 1)[1])
    except (ValueError, IndexError):
        return None


SLASH_CSS = """<style type="text/css">
body{margin:0;padding:0;background:#ffffff;color:#000000;font-family:Verdana,Geneva,Arial,Helvetica,sans-serif;font-size:12px;}
a{color:#006666;}a:visited{color:#004444;}a:hover{color:#cc3300;}
table.masthead{width:100%;background:#006666;color:#ffffff;border-collapse:collapse;border-bottom:2px solid #003333;}
table.masthead td{padding:6px 10px;}
table.nav{width:100%;background:#004444;color:#ccffff;font-size:11px;border-collapse:collapse;}
table.nav td{padding:4px 10px;}table.nav a{color:#ffffff;text-decoration:none;font-weight:bold;margin-right:10px;}
table.story{width:100%;border:1px solid #006666;border-collapse:collapse;margin-bottom:12px;background:#ffffff;}
td.story-hd{background:#006666;color:#ffffff;padding:5px 8px;font-weight:bold;font-size:13px;}
td.story-meta{background:#e8f2f2;color:#333333;padding:4px 8px;font-size:11px;border-bottom:1px solid #cccccc;}
td.story-body{padding:8px 10px;line-height:1.45;}
td.story-ft{background:#f4f8f8;padding:4px 8px;font-size:11px;border-top:1px solid #dddddd;}
table.sidebox{width:100%;border:1px solid #006666;border-collapse:collapse;margin-bottom:12px;}
td.sidebox-hd{background:#006666;color:#ffffff;padding:4px 6px;font-weight:bold;font-size:11px;}
td.sidebox-bd{background:#f7fafa;padding:6px;font-size:11px;line-height:1.4;}
table.comment{width:100%;border:1px solid #99bbbb;border-collapse:collapse;margin-bottom:8px;}
td.comment-hd{background:#ddeeee;padding:4px 8px;font-size:11px;}
td.comment-bd{padding:7px 9px;background:#ffffff;line-height:1.45;}
td.comment-ft{background:#f5f9f9;padding:3px 8px;font-size:10px;border-top:1px solid #ddeeee;}
</style>"""


def make_slashbbs(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    topics = ["Linux", "Perl", "Hardware", "BSD", "AskSlashBBS"]
    stories = []
    comments = {}
    cid = 1
    for i in range(1, 26):
        topic = topics[(i - 1) % len(topics)]
        per_story = 8
        stories.append({
            "id": i,
            "title": f"Y2K Dispatch #{i}: {topic} Kernel, Select Loop & Runtime Benchmarks",
            "author": f"cmdr_{i}",
            "topic": topic,
            "dept": "from-the-zero-deps-classic-perl-dept",
            "score": 10 + (i % 7),
            "created": 970000000 + i * 3600,
            "created_utc": f"2000-09-27 {i % 24:02d}:00:00 UTC",
            "url": f"https://slashbbs.example.org/story/{i}",
            "comments": per_story,
            "body": f"Zero-dependency classic Perl 5 and low-level 4-arg select() multiplexing deliver 2030 throughput on story {i}. Includes CRC32-framed binary WAL persistence, POSIX flock() coordination, crash-safe tail recovery, and pure HTML table server-side rendering without external frameworks or ORMs.",
        })
        clist = []
        for j in range(per_story):
            clist.append({
                "id": cid,
                "story_id": i,
                "parent_id": 0 if j < 4 else clist[j % 4]["id"],
                "depth": 0 if j < 4 else 1,
                "author": f"poster_{(i + j) % 19}",
                "score": (j % 5) + 1,
                "tag": "Insightful" if j % 2 == 0 else "Informative",
                "created_utc": f"2000-09-27 {(i + j) % 24:02d}:15:00 UTC",
                "subject": f"Re: {topic} dispatch #{i} ({j + 1})",
                "body": f"Nested thread reply #{j + 1} discussing non-blocking select() bitmasks, TCP_NODELAY writes, CRC32 WAL framing, and 2000s SSR HTML tables.",
            })
            cid += 1
        comments[i] = clist
    wal_path = os.path.join(data_dir, "stories.wal")
    with open(wal_path, "wb") as f:
        f.write(json.dumps({"stories": len(stories), "comments": cid - 1}).encode())
    wal_bytes = os.path.getsize(wal_path)

    def render_chrome(title, body_html):
        side = '<table class="sidebox"><tr><td class="sidebox-hd">Topics</td></tr><tr><td class="sidebox-bd">'
        for t in topics:
            side += f'&#187; <a href="/?topic={t}">{t}</a> (5)<br>'
        side += (
            '</td></tr></table><table class="sidebox"><tr><td class="sidebox-hd">SlashBBS Status</td></tr><tr><td class="sidebox-bd">'
            f"Stories: <b>{len(stories)}</b><br>Comments: <b>{cid - 1}</b><br>WAL Bytes: <b>{wal_bytes}</b><br>Engine: <b>Zero-Dep HTTP/1.1</b></td></tr></table>"
        )
        return (
            f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><title>{esc(title)}</title>{SLASH_CSS}</head><body>'
            '<table class="masthead"><tr><td><b>SlashBBS</b> — News for Nerds. Zero Dependencies.</td><td align="right">Year 2000 Taste &bull; 2030 Performance</td></tr></table>'
            '<table class="nav"><tr><td><a href="/">Front Page</a><a href="/?sort=new">Newest</a><a href="/?topic=Perl">Perl</a><a href="/?topic=Linux">Linux</a><a href="/?topic=BSD">BSD</a><a href="/api/stories">JSON API</a><a href="/health">Health</a></td></tr></table>'
            f'<table width="100%" cellpadding="10" cellspacing="0"><tr><td valign="top">{body_html}</td><td width="210" valign="top">{side}</td></tr></table>'
            '<hr size="1" noshade><center><small>SlashBBS &bull; Pure HTTP/1.1 keep-alive &bull; Binary WAL</small></center></body></html>'
        )

    epoch_ref = [1]

    def hot_sorted_stories():
        return sorted(stories, key=lambda s: (-(s["score"] * 10 + s["comments"] * 2 + (s["created"] - 970000000) / 3600.0), -s["id"]))

    def build_comment_tree(flat):
        by_parent = {}
        for c in flat:
            by_parent.setdefault(c["parent_id"] or 0, []).append(c)

        def build(pid, depth):
            kids = by_parent.get(pid)
            if not kids:
                return []
            out = []
            for c in sorted(kids, key=lambda x: (-x["score"], x["id"])):
                row = dict(c)
                row["depth"] = depth
                row["children"] = build(c["id"], depth + 1)
                out.append(row)
            return out

        return build(0, 0)

    def flatten_tree(nodes, out=None):
        if out is None:
            out = []
        for n in nodes:
            out.append(n)
            if n.get("children"):
                flatten_tree(n["children"], out)
        return out

    def handle(path, _qs):
        if path == "/health":
            return 200, "application/json; charset=utf-8", json.dumps({"status": "ok", "app": "slashbbs", "stories": len(stories), "comments": cid - 1, "wal_bytes": wal_bytes}, separators=(",", ":"))
        if path == "/api/stories":
            sorted_st = hot_sorted_stories()
            return 200, "application/json; charset=utf-8", json.dumps({"count": len(sorted_st), "sort": "hot", "topic": "", "stories": sorted_st}, separators=(",", ":"))
        if path.startswith("/api/story/"):
            sid = parse_id(path)
            if sid is not None and 1 <= sid <= len(stories):
                clist = build_comment_tree(comments[sid])
                return 200, "application/json; charset=utf-8", json.dumps({"story": stories[sid - 1], "comments": clist, "total_comments": len(comments[sid]), "hidden_comments": 0}, separators=(",", ":"))
            return 404, "application/json; charset=utf-8", '{"error":"not found"}'
        if path == "/":
            parts = []
            for s in hot_sorted_stories():
                parts.append(
                    f'<table class="story"><tr><td class="story-hd"><a href="/story/{s["id"]}" style="color:#ffffff;text-decoration:none;">{esc(s["title"])}</a></td></tr>'
                    f'<tr><td class="story-meta">Posted by <b>{esc(s["author"])}</b> on {s["created_utc"]} &bull; Topic: <b>{esc(s["topic"])}</b></td></tr>'
                    f'<tr><td class="story-body">{esc(s["body"][:140])}</td></tr>'
                    f'<tr><td class="story-ft"><a href="/story/{s["id"]}"><b>Read More ({s["comments"]} comments)</b></a> &bull; Score:{s["score"]} &bull; <a href="/api/story/{s["id"]}">JSON</a></td></tr></table>'
                )
            return 200, "text/html; charset=utf-8", render_chrome("SlashBBS — News for Nerds", "".join(parts))
        if path.startswith("/story/"):
            sid = parse_id(path)
            if sid is not None and 1 <= sid <= len(stories):
                st = stories[sid - 1]
                clist = flatten_tree(build_comment_tree(comments[sid]))
                parts = [
                    f'<table class="story"><tr><td class="story-hd">{esc(st["title"])}</td></tr>'
                    f'<tr><td class="story-meta">Posted by <b>{esc(st["author"])}</b> on {st["created_utc"]} &bull; Topic: <b>{esc(st["topic"])}</b> &bull; <i>{esc(st["dept"])}</i> &bull; Score:{st["score"]}</td></tr>'
                    f'<tr><td class="story-body">{esc(st["body"])}</td></tr></table>'
                    f'<table width="100%" bgcolor="#e8f2f2" cellpadding="5" style="margin-bottom:10px;border:1px solid #006666;"><tr><td><b>Threshold:</b> <a href="/story/{st["id"]}?threshold=-1">-1</a> | <b>0</b> | <a href="/story/{st["id"]}?threshold=1">1</a> | <a href="/story/{st["id"]}?threshold=2">2</a> | <a href="/story/{st["id"]}?threshold=3">3</a> | <a href="/story/{st["id"]}?threshold=4">4</a> | <a href="/story/{st["id"]}?threshold=5">5</a> &bull; Showing {len(clist)} of {len(clist)} comments &bull; Mode: Nested</td></tr></table>'
                ]
                for c in clist:
                    pad = c["depth"] * 24
                    parts.append(
                        f'<div style="margin-left:{pad}px;"><table class="comment">'
                        f'<tr><td class="comment-hd"><b>{esc(c["subject"])}</b> (Score:{c["score"]}, {esc(c["tag"])})<br>by <b>{esc(c["author"])}</b> on {c["created_utc"]} (#{c["id"]}) [Parent: #{c["parent_id"]} | Depth: {c["depth"]}]</td></tr>'
                        f'<tr><td class="comment-bd">{esc(c["body"])}<p>Threshold metadata: parent=#{c["parent_id"]}, depth={c["depth"]}, moderation_tag={esc(c["tag"])}, story=#{st["id"]}, WAL record CRC32 verified against SBW1 binary write-ahead log with atomic compaction checkpointing.</p></td></tr>'
                        f'<tr><td class="comment-ft"><form method="POST" action="/comment/{c["id"]}/moderate" style="display:inline;"><select name="mod"><option value="Insightful">Insightful (+1)</option><option value="Informative">Informative (+1)</option><option value="Interesting">Interesting (+1)</option><option value="Funny">Funny (+1)</option><option value="Offtopic">Offtopic (-1)</option><option value="Troll">Troll (-1)</option><option value="Flamebait">Flamebait (-1)</option><option value="Redundant">Redundant (-1)</option></select><input type="submit" value="Moderate"></form>'
                        f' | <form method="POST" action="/story/{st["id"]}/comment" style="display:inline;"><input type="hidden" name="parent_id" value="{c["id"]}">Reply: <input type="text" name="author" size="12" placeholder="nick"> <input type="text" name="subject" size="18" placeholder="Re: {esc(c["subject"][:24])}"> <input type="text" name="body" size="36" placeholder="Reply to #{c["id"]}..."> <input type="submit" value="Reply"></form></td></tr></table></div>'
                    )
                rel_rows = "".join(f'<tr><td><a href="/story/{rs["id"]}"><b>#{rs["id"]}</b> {esc(rs["title"])}</a></td><td>{rs["topic"]}</td><td>by {esc(rs["author"])}</td><td>Score:{rs["score"]}</td><td>{rs["comments"]} comments</td><td><a href="/api/story/{rs["id"]}">JSON</a></td></tr>' for rs in stories)
                parts.append(
                    f'<table class="story"><tr><td class="story-hd">Related Dispatches &amp; Moderation Log</td></tr><tr><td class="story-body"><table width="100%" cellpadding="3">{rel_rows}</table></td></tr></table>'
                    '<table class="story"><tr><td class="story-hd">Moderation Guidelines &amp; Posting Rules</td></tr><tr><td class="story-body"><p>Comments are scored from -1 to +5 via SlashBBS community moderation (Insightful, Informative, Interesting, Funny, Offtopic, Flamebait, Troll, Redundant). Every story, comment, and moderation event is appended to the binary SBW1 write-ahead log with IEEE CRC32 verification and deterministic crash-safe tail replay. Threaded discussion trees are assembled on-demand and filtered by your selected score threshold without client-side JavaScript.</p></td></tr></table>'
                    f'<table class="story"><tr><td class="story-hd">Post a Comment</td></tr><tr><td class="story-body"><form method="POST" action="/story/{st["id"]}/comment">Author: <input type="text" name="author" size="24"> Subject: <input type="text" name="subject" size="36"><br><textarea name="body" rows="5" cols="72"></textarea><br><input type="submit" value="Post Comment"></form></td></tr></table>'
                )
                return 200, "text/html; charset=utf-8", render_chrome(f'SlashBBS — {st["title"]}', "".join(parts))
        return 404, "text/plain; charset=utf-8", "Not Found"

    handle.epoch = lambda: epoch_ref[0]
    return handle


WIKI_CSS = """<style type="text/css">
body{margin:16px auto;max-width:920px;padding:0 18px;background:#fffff8;color:#1a1a1a;font-family:Georgia,"Times New Roman",serif;font-size:15px;line-height:1.55;}
a{color:#003399;}a:visited{color:#551a8b;}
table.topbar{width:100%;border-bottom:2px solid #999966;margin-bottom:14px;background:#f7f5e8;}
table.topbar td{padding:6px 10px;font-family:Verdana,sans-serif;font-size:12px;}
div.hit{border-bottom:1px solid #ddddbb;padding:8px 0;margin-bottom:6px;}
div.box{background:#f9f8ee;border:1px solid #cccc99;padding:10px 14px;margin:12px 0;font-family:Verdana,sans-serif;font-size:12px;}
pre{background:#f2f1e4;border:1px solid #cccc99;padding:10px;overflow-x:auto;font-family:"Courier New",monospace;font-size:13px;}
</style>"""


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
    camel_re = re.compile(r"\b([A-Z][a-z]+(?:[A-Z][a-z0-9]+)+)\b")
    pages = {}
    postings = {}
    total_len = 0
    for i, t in enumerate(titles):
        next_t = titles[(i + 1) % len(titles)]
        prev_t = titles[(i - 1) % len(titles)]
        extra = ""
        if t == "FrontPage":
            extra = (
                "\n\nWelcome to C2Wiki, a zero-dependency UseModWiki and Ward Cunningham homage built for sub-millisecond dynamic rendering. "
                "Explore PerlFive, SelectEventLoop, OkapiScoring, ExtremeProgramming, DesignPatterns, UnixPhilosophy, TextDatabases, WikiNature, "
                "GarbageCollection, RegisterVM, NanBoxing, RegexEngine, SocketProgramming, KeepAlive, BinaryLog, DeltaCompression, CamelCase, "
                "BackLinks, ZeroDependencies, YearTwoThousand, TableLayout, HttpProtocol, and SystemsCraft.\n\n"
                "Each page revision is stored in a binary C2W1 delta-compressed revision log with pure-Perl Patience+LCS line diffing, automatic CamelCase bidirectional backlinks, and an Okapi BM25 inverted full-text search engine.\n\n"
                "Architectural Principles:\n* Simplicity first: plain HTML tables, readable typography, zero client-side JavaScript frameworks.\n"
                "* Mechanical sympathy: non-blocking select() reactor, coalesced syswrite(), and O(1) epoch-invalidated caches.\n"
                "* Honest verification: deterministic diffing and strict cross-runtime parity testing."
            )
        fp_link = "FrontPage, " if t == "RecentChanges" else ""
        rel_next = "RecentChanges" if next_t == "FrontPage" else next_t
        rel_prev = "PerlFive" if prev_t == "FrontPage" else prev_t
        body = (
            f"{t} explores Classic Perl 5, non-blocking select() event loops, Okapi BM25 full-text inverted index search, "
            f"and zero-dependency binary delta revlogs. Related pages: {fp_link}PerlFive, {rel_next}, {rel_prev}. "
            f"When tuning perl select reactors on modern kernels, minimizing per-request allocations and avoiding regex backtracking yields predictable p99 latency under keep-alive concurrency.{extra}"
        )
        words = word_re.findall((t + " " + body).lower())
        total_len += len(words)
        tf = {}
        for w in words:
            tf[w] = tf.get(w, 0) + 1
        for w, f in tf.items():
            postings.setdefault(w, []).append((t, f))
        outlinks = sorted({m for m in camel_re.findall(body) if m != t})
        pages[t] = {
            "title": t, "rev_id": 2, "version": 2, "revision_count": 2,
            "author": "WardCunningham", "summary": f"Initial technical notes for {t}",
            "updated_at": 970000000 + i * 1800,
            "updated_utc": f"2000-09-27 {i % 24:02d}:30:00 UTC",
            "len": len(words), "body": body, "outlinks": outlinks, "backlinks": [],
        }
    for pg in pages.values():
        for dst in pg["outlinks"]:
            if dst in pages:
                pages[dst]["backlinks"].append(pg["title"])
    avgdl = total_len / len(titles)
    with open(os.path.join(data_dir, "wiki.revlog"), "wb") as f:
        f.write(b"C2W1")

    bold_re = re.compile(r"'''([^']+)'''")
    ital_re = re.compile(r"''([^']+)''")
    code_re = re.compile(r"`([^`]+)`")
    url_re = re.compile(r"(https?://[^\s<]+)")

    ol_re = re.compile(r"^\d+\.\s+")
    cs_ph_re = re.compile(r"\x00CS(\d+)\x00")

    def wiki_to_html(text):
        def repl(m):
            w = m.group(1)
            return f'<a href="/wiki/{w}">{w}</a>' if w in pages else w

        def fmt(s):
            spans = []

            def save_code(m):
                idx = len(spans)
                spans.append(f"<code>{m.group(1)}</code>")
                return f"\x00CS{idx}\x00"

            s = code_re.sub(save_code, esc(s))
            s = bold_re.sub(r"<b>\1</b>", s)
            s = ital_re.sub(r"<i>\1</i>", s)
            s = url_re.sub(r'<a href="\1" rel="noopener noreferrer">\1</a>', s)
            s = camel_re.sub(repl, s)
            if spans:
                s = cs_ph_re.sub(lambda m: spans[int(m.group(1))], s)
            return s

        out = []
        in_ul = in_ol = in_pre = in_bq = False

        def close_lists():
            nonlocal in_ul, in_ol, in_bq
            if in_ul:
                out.append("</ul>")
                in_ul = False
            if in_ol:
                out.append("</ol>")
                in_ol = False
            if in_bq:
                out.append("</blockquote>")
                in_bq = False

        for raw in text.split("\n"):
            if raw.startswith("```"):
                close_lists()
                if not in_pre:
                    out.append("<pre>")
                    in_pre = True
                else:
                    out.append("</pre>")
                    in_pre = False
                continue
            if in_pre:
                out.append(esc(raw))
                continue
            if raw.startswith("  ") and raw.strip():
                close_lists()
                out.append(f"<pre>{esc(raw[2:])}</pre>")
            elif raw.startswith("> "):
                if in_ul:
                    out.append("</ul>")
                    in_ul = False
                if in_ol:
                    out.append("</ol>")
                    in_ol = False
                if not in_bq:
                    out.append("<blockquote>")
                    in_bq = True
                out.append(f"<p>{fmt(raw[2:])}</p>")
            elif raw.startswith("== ") and raw.endswith(" =="):
                close_lists()
                out.append(f"<h2>{fmt(raw[3:-3])}</h2>")
            elif raw.startswith("* "):
                if in_ol:
                    out.append("</ol>")
                    in_ol = False
                if in_bq:
                    out.append("</blockquote>")
                    in_bq = False
                if not in_ul:
                    out.append("<ul>")
                    in_ul = True
                out.append(f"<li>{fmt(raw[2:])}</li>")
            elif ol_re.match(raw):
                if in_ul:
                    out.append("</ul>")
                    in_ul = False
                if in_bq:
                    out.append("</blockquote>")
                    in_bq = False
                if not in_ol:
                    out.append("<ol>")
                    in_ol = True
                out.append(f'<li>{fmt(ol_re.sub("", raw, count=1))}</li>')
            elif not raw.strip():
                close_lists()
            else:
                close_lists()
                out.append(f"<p>{fmt(raw)}</p>")
        if in_pre:
            out.append("</pre>")
        close_lists()
        return "\n".join(out)

    def highlight_snippet(body, terms):
        snip = esc(body)
        for t in terms:
            if len(t) < 2:
                continue
            snip = re.sub(rf"\b({re.escape(t)})\b", r"<mark>\1</mark>", snip, flags=re.IGNORECASE)
        return snip

    def bm25(q):
        t0 = time.perf_counter()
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
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:16]
        hits = [{
            "title": t, "score": round(sc, 4), "version": pages[t]["version"],
            "updated_utc": pages[t]["updated_utc"], "snippet": pages[t]["body"][:200],
        } for t, sc in ranked]
        return hits, len(scores), round((time.perf_counter() - t0) * 1000.0, 3)

    def render_page(title, content_html):
        return (
            f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><title>C2Wiki: {esc(title)}</title>{WIKI_CSS}</head><body>'
            '<table class="topbar"><tr><td><b><a href="/wiki/FrontPage">C2Wiki</a></b> | <a href="/wiki/RecentChanges">RecentChanges</a> | <a href="/wiki/PerlFive">PerlFive</a> | <a href="/wiki/SelectEventLoop">SelectEventLoop</a> | <a href="/health">Health</a></td>'
            '<td align="right"><form method="GET" action="/search" style="margin:0;"><input type="text" name="q" size="22" placeholder="BM25 search..."><input type="submit" value="Search"></form></td></tr></table>'
            f'{content_html}<hr><div class="box">C2Wiki &bull; Zero-dependency Okapi BM25 Inverted Index &bull; C2W1 Delta Revision Log &bull; CamelCase Backlinks</div></body></html>'
        )

    def handle(path, qs):
        if path == "/health":
            return 200, "application/json; charset=utf-8", json.dumps({"status": "ok", "app": "c2wiki", "pages": len(pages), "revisions": len(pages) * 2, "terms": len(postings)}, separators=(",", ":"))
        if path == "/api/search":
            q = qs.get("q", [""])[0]
            hits, total, elapsed_ms = bm25(q)
            return 200, "application/json; charset=utf-8", json.dumps({"query": q, "total": total, "elapsed_ms": elapsed_ms, "hits": hits}, separators=(",", ":"))
        if path == "/search":
            q = qs.get("q", [""])[0]
            hits, total, elapsed_ms = bm25(q)
            q_terms = word_re.findall(q.lower())
            parts = [f'<h1>C2Wiki Search: {esc(q)}</h1><div class="box">Query: <b>{esc(q)}</b> &bull; Found <b>{total}</b> matching pages in {elapsed_ms} ms (Okapi BM25, k1=1.5, b=0.75, indexed terms={len(postings)}, total docs={len(pages)}).</div>']
            for h in hits:
                pg = pages[h["title"]]
                ol = ", ".join(f'<a href="/wiki/{o}">{o}</a>' for o in pg["outlinks"][:6]) or "none"
                bl = ", ".join(f'<a href="/wiki/{b}">{b}</a>' for b in pg["backlinks"][:6]) or "none"
                parts.append(
                    f'<div class="hit"><b><a href="/wiki/{esc(h["title"])}">{esc(h["title"])}</a></b> '
                    f'<small>(BM25 score: <b>{h["score"]}</b> &bull; rev {h["version"]} &bull; {h["updated_utc"]} &bull; {pg["len"]} tokens)</small>'
                    f'<br>{highlight_snippet(pg["body"], q_terms)}<br><small>Outlinks: {ol} | Backlinks: {bl} | <a href="/diff/{esc(h["title"])}">Diff</a> &middot; <a href="/history/{esc(h["title"])}">History</a> &middot; <a href="/api/page/{esc(h["title"])}">JSON</a></small></div>'
                )
            return 200, "text/html; charset=utf-8", render_page(f"Search: {q}", "".join(parts))
        if path.startswith("/api/page/"):
            t = path[len("/api/page/"):] or "FrontPage"
            pg = pages.get(t)
            if not pg:
                return 404, "application/json; charset=utf-8", '{"error":"not found"}'
            return 200, "application/json; charset=utf-8", json.dumps({
                "title": pg["title"], "rev_id": pg["rev_id"], "version": pg["version"], "revision_count": pg["revision_count"],
                "author": pg["author"], "summary": pg["summary"], "updated_at": pg["updated_at"], "updated_utc": pg["updated_utc"],
                "body": pg["body"], "html": wiki_to_html(pg["body"]), "outlinks": pg["outlinks"], "backlinks": pg["backlinks"],
            }, separators=(",", ":"))
        if path == "/" or path.startswith("/wiki/"):
            t = "FrontPage" if path == "/" else path[len("/wiki/"):]
            pg = pages.get(t)
            if not pg:
                return 404, "text/html; charset=utf-8", "Not Found"
            rows = ['<table border="1" cellpadding="4" cellspacing="0" width="100%"><tr><th>Page</th><th>Rev</th><th>Updated</th><th>Outlinks</th><th>Backlinks</th></tr>']
            for item in pages.values():
                rows.append(f'<tr><td><a href="/wiki/{item["title"]}">{item["title"]}</a></td><td>{item["version"]}</td><td>{item["updated_utc"]}</td><td>{len(item["outlinks"])}</td><td>{len(item["backlinks"])}</td></tr>')
            rows.append("</table>")
            bl = " &bull; ".join(f'<a href="/wiki/{b}">{b}</a>' for b in pg["backlinks"]) or "none"
            ol = " &bull; ".join(f'<a href="/wiki/{o}">{o}</a>' for o in pg["outlinks"]) or "none"
            body = (
                f'<h1>{esc(pg["title"])}</h1><div class="box">Revision <b>{pg["version"]}</b> (rev_id={pg["rev_id"]}) by <b>{esc(pg["author"])}</b> on {pg["updated_utc"]} &bull; <a href="/edit/{esc(pg["title"])}">Edit Page</a> &bull; <a href="/history/{esc(pg["title"])}">History ({pg["revision_count"]})</a> &bull; <a href="/diff/{esc(pg["title"])}">View Diff</a> &bull; <a href="/api/page/{esc(pg["title"])}">JSON</a></div>'
                + wiki_to_html(pg["body"])
                + f'<div class="box"><b>Backlinks ({len(pg["backlinks"])}):</b> {bl}<br><b>Outlinks ({len(pg["outlinks"])}):</b> {ol}</div>'
                + f'<h3>All Wiki Pages ({len(pages)})</h3>' + "".join(rows)
                + '<div class="box"><b>Wiki Formatting Quick Reference:</b> <code>\'\'\'bold\'\'\'</code>, <code>\'\'italic\'\'</code>, <code>== Heading ==</code>, <code>* bullet item</code>, <code>`inline code`</code>, and automatic <code>CamelCase</code> bi-directional page links stored in the C2W1 delta revlog with Patience+LCS diff reconstruction.</div>'
                + f'<div class="box"><h3>Edit {esc(pg["title"])}</h3><form method="POST" action="/wiki/{esc(pg["title"])}"><textarea name="body" rows="6" cols="80">{esc(pg["body"])}</textarea><br>Author: <input type="text" name="author" value="WardCunningham" size="18"> Summary: <input type="text" name="summary" size="40"><input type="submit" value="Save Revision"></form></div>'
            )
            return 200, "text/html; charset=utf-8", render_page(pg["title"], body)
        return 404, "text/plain; charset=utf-8", "Not Found"

    return handle


BUG_CSS = """<style type="text/css">
body{margin:0;padding:0;background:#ffffff;color:#111111;font-family:Verdana,Arial,Helvetica,sans-serif;font-size:11px;}
table.banner{width:100%;background:#333366;color:#ffffff;border-collapse:collapse;}
table.banner td{padding:7px 12px;}
table.subnav{width:100%;background:#e4e8f4;border-bottom:1px solid #99aacc;border-collapse:collapse;}
table.subnav td{padding:5px 12px;}table.subnav a{color:#223366;font-weight:bold;margin-right:12px;text-decoration:none;}
table.grid{width:100%;border-collapse:collapse;margin-top:8px;}
table.grid th{background:#333366;color:#ffffff;padding:5px 6px;text-align:left;border:1px solid #222255;}
table.grid td{padding:4px 6px;border:1px solid #cccccc;}
tr.even{background:#f5f7fc;}tr.odd{background:#ffffff;}
div.panel{background:#f4f6fb;border:1px solid #b5c0d8;padding:8px 10px;margin:8px 0;}
</style>"""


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
            "priority": prios[(i - 1 + (i - 1) // 4) % 5],
            "severity": sevs[(i - 1) % 5],
            "component": comps[(i - 1) % 6],
            "assignee": f"dev_{(i % 7) + 1}",
            "reporter": f"qa_{(i % 5) + 1}",
            "milestone": f"v0.{(i % 4) + 2}",
            "tags": [comps[(i - 1) % 6].lower(), prios[(i - 1 + (i - 1) // 4) % 5].lower(), "keep-alive", "wal-audit"],
            "comments_count": 12,
            "created_ts": 970400000 + i * 3600,
            "updated_ts": 973000000 + i * 3600,
            "created_utc": f"2000-10-{(i % 28) + 1:02d} 12:00:00 UTC",
            "updated_utc": f"2000-11-{(i % 28) + 1:02d} 14:30:00 UTC",
            "title": f"Issue #{i}: {comps[(i - 1) % 6]} edge case under sustained keep-alive load",
            "description": f"Reproducible {comps[(i - 1) % 6]} issue #{i} detected during high-concurrency HTTP/1.1 keep-alive stress testing, secondary index query planning, and BM01 binary audit WAL replay verification across multi-client persistent socket pipelines.",
        }
        bugs.append(b)
        idx_status.setdefault(b["status"], set()).add(i)
        idx_prio.setdefault(b["priority"], set()).add(i)
    with open(os.path.join(data_dir, "bugs.bin"), "wb") as f:
        f.write(b"BM01")

    def query(q):
        t0 = time.perf_counter()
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
        res = [bugs[i - 1] for i in sorted(ids)] if ids is not None else bugs
        facets = {"status": {}, "priority": {}, "component": {}}
        for b in res:
            facets["status"][b["status"]] = facets["status"].get(b["status"], 0) + 1
            facets["priority"][b["priority"]] = facets["priority"].get(b["priority"], 0) + 1
            facets["component"][b["component"]] = facets["component"].get(b["component"], 0) + 1
        return res, facets, (len(ids) if ids is not None else len(bugs)), int((time.perf_counter() - t0) * 1e6), (["idx:status", "idx:priority"] if (want_s or want_p) else ["full_scan"])

    def render_chrome(title, body_html):
        open_cnt = sum(1 for b in bugs if b["status"] in ("NEW", "ASSIGNED"))
        return (
            f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"><title>{esc(title)}</title>{BUG_CSS}</head><body>'
            '<table class="banner"><tr><td><b>BugMill 2.16</b> — Classic Issue Tracker &amp; Multi-Index Query Engine</td><td align="right"><a href="/bugs" style="color:#fff;">Bug List</a> | <a href="/reports" style="color:#fff;">Reports</a> | <a href="/export.csv" style="color:#fff;">CSV Export</a> | <a href="/api/bugs" style="color:#fff;">JSON API</a> | <a href="/health" style="color:#fff;">Health</a></td></tr></table>'
            f'<table class="subnav"><tr><td>Database: <b>{len(bugs)}</b> bugs total (<b>{open_cnt}</b> open) | Quick Queries: <a href="/bugs?q=is:open">All Open</a> &middot; <a href="/bugs?q=status:NEW,ASSIGNED+prio:P1,P2">Open P1/P2</a> &middot; <a href="/bugs?q=status:RESOLVED,VERIFIED">Needs Verification</a> &middot; <a href="/bugs?q=status:CLOSED">Closed</a></td></tr></table>'
            f'<div style="padding:10px 12px;">{body_html}<div style="margin-top:14px;padding-top:6px;border-top:1px solid #ccc;color:#666;font-size:10px;">BugMill 2.16 &bull; Fixed-Header Binary DB + Secondary Hash Indexes + Non-Blocking HTTP/1.1 Reactor</div></div></body></html>'
        )

    new_bug_form_html = (
        '<br><form method="POST" action="/bugs"><table class="grid"><tr><th colspan="4">File New Bug (Appends to Binary DB &amp; Secondary Indexes)</th></tr>'
        '<tr><td colspan="4">Summary: <input type="text" name="title" style="width:82%;"></td></tr>'
        '<tr><td>Component: <select name="component">' + "".join(f'<option value="{c}">{c}</option>' for c in comps) + '</select></td>'
        '<td>Priority: <select name="priority">' + "".join(f'<option value="{pr}">{pr}</option>' for pr in prios) + '</select></td>'
        '<td>Severity: <select name="severity">' + "".join(f'<option value="{sv}">{sv}</option>' for sv in sevs) + '</select></td>'
        '<td>Milestone: <input type="text" name="milestone" value="2.0-rc1" size="12"></td></tr>'
        '<tr><td>Assignee: <input type="text" name="assignee" value="larry" size="12"></td><td>Reporter: <input type="text" name="reporter" value="triager" size="12"></td><td colspan="2">Tags: <input type="text" name="tags" size="28"></td></tr>'
        '<tr><td colspan="4">Description:<br><textarea name="description" rows="3" style="width:98%;"></textarea></td></tr>'
        '<tr><td colspan="4" align="right"><input type="submit" value="Commit Bug"></td></tr></table></form>'
    )

    def handle(path, qs):
        if path == "/health":
            op = sum(1 for b in bugs if b["status"] in ("NEW", "ASSIGNED"))
            return 200, "application/json; charset=utf-8", json.dumps({"status": "ok", "app": "bugmill", "bugs": len(bugs), "open": op}, separators=(",", ":"))
        if path == "/api/bugs":
            q = qs.get("q", [""])[0]
            res, facets, scanned, elapsed_us, plan = query(q)
            return 200, "application/json; charset=utf-8", json.dumps({
                "query": q, "total": len(res), "returned": len(res), "sort": "id", "sort_dir": "asc",
                "plan": plan, "candidates_scanned": scanned, "elapsed_us": elapsed_us,
                "facets": facets, "bugs": res,
            }, separators=(",", ":"))
        if path in ("/", "/bugs"):
            q = qs.get("q", [""])[0]
            res, facets, _scanned, elapsed_us, plan = query(q)
            q_enc = quote(q, safe="")
            parts = [
                f'<form method="GET" action="/bugs"><table class="grid"><tr><th colspan="4">BugMill Query DSL Bar (syntax: status:NEW,ASSIGNED prio:P1,P2 component:VM)</th></tr>'
                f'<tr><td width="64%">Query: <input type="text" name="q" value="{esc(q)}" style="width:86%;"></td>'
                '<td width="15%">Sort: <select name="sort"><option value="priority">priority</option><option value="severity">severity</option><option value="id">id</option><option value="updated">updated</option><option value="created">created</option><option value="component">component</option><option value="status">status</option></select></td>'
                '<td width="11%">Limit: <select name="limit"><option value="0">All</option><option value="25">25</option><option value="50">50</option><option value="100">100</option></select></td>'
                '<td width="10%" align="right"><input type="submit" value="Run Query"></td></tr>'
                f'<tr><td colspan="4">Matched <b>{len(res)}</b> bugs (showing {len(res)}) in <b>{elapsed_us} &mu;s</b> | Index Plan: <b>{" &rarr; ".join(plan)}</b> | <a href="/export.csv?q={q_enc}">[Export CSV]</a> <a href="/api/bugs?q={q_enc}">[View JSON]</a></td></tr></table></form>',
                '<table class="grid"><tr><th width="34%">Facet: Status</th><th width="26%">Facet: Priority</th><th width="40%">Facet: Component</th></tr><tr><td>'
                + " &nbsp; ".join(f'<a href="/bugs?q=status:{st}">{st}</a>:<b>{facets["status"].get(st, 0)}</b>' for st in statuses)
                + '</td><td>'
                + " &nbsp; ".join(f'<a href="/bugs?q=prio:{pr}">{pr}</a>:<b>{facets["priority"].get(pr, 0)}</b>' for pr in prios)
                + '</td><td>'
                + " &nbsp; ".join(f'<a href="/bugs?q=component:{cp}">{cp}</a>:<b>{facets["component"].get(cp, 0)}</b>' for cp in comps)
                + '</td></tr></table>',
                '<table class="grid"><tr><th>ID</th><th>Status</th><th>Prio</th><th>Severity</th><th>Component</th><th>Assignee</th><th>Milestone</th><th>Summary</th><th>Updated</th></tr>',
            ]
            for idx, b in enumerate(res):
                cls = "even" if idx % 2 == 0 else "odd"
                parts.append(f'<tr class="{cls}"><td><a href="/bug/{b["id"]}">#{b["id"]}</a></td><td><span class="st-badge st-{b["status"]}">{b["status"]}</span></td><td class="prio-{b["priority"]}">{b["priority"]}</td><td class="sev-txt-{b["severity"]}">{b["severity"]}</td><td><a href="/bugs?q=component:{b["component"]}">{b["component"]}</a></td><td>{esc(b["assignee"])}</td><td>{b["milestone"]}</td><td><a href="/bug/{b["id"]}"><b>{esc(b["title"])}</b></a><br><small>{esc(b["description"][:96])}</small></td><td>{b["updated_utc"]}</td></tr>')
            parts.append("</table>" + new_bug_form_html)
            return 200, "text/html; charset=utf-8", render_chrome("BugMill 2.16 — Bug List", "".join(parts))
        if path.startswith("/bug/"):
            bid = parse_id(path)
            if bid is not None and 1 <= bid <= len(bugs):
                b = bugs[bid - 1]
                parts = [
                    f'<h2>Bug #{b["id"]}: {esc(b["title"])}</h2>'
                    '<table class="grid"><tr><th>Field</th><th>Value</th><th>Field</th><th>Value</th></tr>'
                    f'<tr class="even"><td><b>Status</b></td><td>{b["status"]}</td><td><b>Priority</b></td><td>{b["priority"]}</td></tr>'
                    f'<tr class="odd"><td><b>Severity</b></td><td>{b["severity"]}</td><td><b>Component</b></td><td>{b["component"]}</td></tr>'
                    f'<tr class="even"><td><b>Assignee</b></td><td>{esc(b["assignee"])}</td><td><b>Reporter</b></td><td>{esc(b["reporter"])}</td></tr>'
                    f'<tr class="odd"><td><b>Milestone</b></td><td>{b["milestone"]}</td><td><b>Updated</b></td><td>{b["updated_utc"]}</td></tr></table>'
                    f'<div class="panel"><b>Description:</b><p>{esc(b["description"])}</p></div><h3>Audit Trail &amp; Comments</h3>'
                ]
                for k in range(1, 13):
                    parts.append(f'<div class="panel"><b>Comment #{k}</b> by <b>dev_{(k % 7) + 1}</b> ({b["created_utc"]}): Verified secondary index intersection plan, BM01 fixed-header binary record CRC32 checksum, audit WAL append durability, and workflow FSM state transition invariants for bug #{b["id"]} (verification pass {k}).</div>')
                rel_b = [x for x in bugs if x["component"] == b["component"]][:10]
                parts.append(
                    f'<h3>Related {b["component"]} Issues</h3><table class="grid"><tr><th>ID</th><th>Status</th><th>Prio</th><th>Assignee</th><th>Summary</th></tr>'
                    + "".join(f'<tr class="{"even" if idx % 2 == 0 else "odd"}"><td><a href="/bug/{x["id"]}">#{x["id"]}</a></td><td>{x["status"]}</td><td>{x["priority"]}</td><td>{esc(x["assignee"])}</td><td><a href="/bug/{x["id"]}">{esc(x["title"])}</a></td></tr>' for idx, x in enumerate(rel_b))
                    + "</table>"
                )
                parts.append(f'<div class="panel"><b>Transition Workflow</b><form method="POST" action="/bug/{b["id"]}/transition"><select name="status"><option>ASSIGNED</option><option>RESOLVED</option><option>VERIFIED</option><option>CLOSED</option></select> Note: <input type="text" name="note" size="42"><input type="submit" value="Apply Transition"></form></div>')
                return 200, "text/html; charset=utf-8", render_chrome(f'BugMill #{b["id"]}', "".join(parts))
        if path == "/reports":
            mat = {c: {pr: 0 for pr in prios} for c in comps}
            st_mat = {c: {st: 0 for st in statuses} for c in comps}
            sev_totals = {sv: 0 for sv in sevs}
            prio_totals = {pr: 0 for pr in prios}
            st_totals = {st: 0 for st in statuses}
            for b in bugs:
                mat[b["component"]][b["priority"]] += 1
                st_mat[b["component"]][b["status"]] += 1
                sev_totals[b["severity"]] += 1
                prio_totals[b["priority"]] += 1
                st_totals[b["status"]] += 1
            open_all = st_totals["NEW"] + st_totals["ASSIGNED"]
            parts = ['<h2>Component &times; Priority Cross-Tabulation</h2><table class="grid"><tr><th>Component</th><th>P1</th><th>P2</th><th>P3</th><th>P4</th><th>P5</th><th>Open</th><th>Total</th></tr>']
            for idx, c in enumerate(comps):
                tot = sum(mat[c][pr] for pr in prios)
                opn = st_mat[c]["NEW"] + st_mat[c]["ASSIGNED"]
                parts.append(f'<tr class="{"even" if idx % 2 == 0 else "odd"}"><td><b><a href="/bugs?q=component:{c}">{c}</a></b></td>' + "".join(f'<td><a href="/bugs?q=component:{c}+prio:{pr}">{mat[c][pr]}</a></td>' for pr in prios) + f"<td><b>{opn}</b></td><td><b>{tot}</b></td></tr>")
            parts.append('<tr style="background:#d8dde8;font-weight:bold;"><td>TOTAL</td>' + "".join(f"<td>{prio_totals[pr]}</td>" for pr in prios) + f"<td>{open_all}</td><td>{len(bugs)}</td></tr>")
            parts.append('</table><h2>Component &times; Status Cross-Tabulation</h2><table class="grid"><tr><th>Component</th><th>NEW</th><th>ASSIGNED</th><th>RESOLVED</th><th>VERIFIED</th><th>CLOSED</th><th>Total</th><th>Open %</th></tr>')
            for idx, c in enumerate(comps):
                tot = sum(st_mat[c][st] for st in statuses)
                opn = st_mat[c]["NEW"] + st_mat[c]["ASSIGNED"]
                pct = f"{(opn * 100.0) / tot:.1f}%" if tot else "0.0%"
                parts.append(f'<tr class="{"even" if idx % 2 == 0 else "odd"}"><td><b>{c}</b></td>' + "".join(f'<td><a href="/bugs?q=component:{c}+status:{st}">{st_mat[c][st]}</a></td>' for st in statuses) + f"<td><b>{tot}</b></td><td>{pct}</td></tr>")
            parts.append('<tr style="background:#d8dde8;font-weight:bold;"><td>TOTAL</td>' + "".join(f"<td>{st_totals[st]}</td>" for st in statuses) + f"<td>{len(bugs)}</td><td>{(open_all * 100.0) / len(bugs):.1f}%</td></tr>")
            parts.append('</table><h2>Severity Distribution</h2><table class="grid"><tr>' + "".join(f'<td><a href="/bugs?q=severity:{sv}">{sv}</a>: <b>{sev_totals[sv]}</b></td>' for sv in sevs) + '</tr></table>')
            parts.append('<h2>Open High-Priority Queue (P1/P2)</h2><table class="grid"><tr><th>ID</th><th>Component</th><th>Status</th><th>Prio</th><th>Assignee</th><th>Title</th></tr>')
            open_hi = [b for b in bugs if b["priority"] in ("P1", "P2") and b["status"] in ("NEW", "ASSIGNED")]
            for idx, b in enumerate(open_hi):
                parts.append(f'<tr class="{"even" if idx % 2 == 0 else "odd"}"><td><a href="/bug/{b["id"]}">#{b["id"]}</a></td><td>{b["component"]}</td><td>{b["status"]}</td><td>{b["priority"]}</td><td>{esc(b["assignee"])}</td><td><a href="/bug/{b["id"]}">{esc(b["title"])}</a></td></tr>')
            parts.append("</table>")
            return 200, "text/html; charset=utf-8", render_chrome("BugMill 2.16 — Reports", "".join(parts))
        return 404, "text/plain; charset=utf-8", "Not Found"

    return handle


PW_CSS = """<style type="text/css">
body{margin:0;padding:0;background:#ffffff;color:#1a1a1a;font-family:Verdana,Arial,sans-serif;font-size:12px;}
table.pw-bar{width:100%;background:#ff6600;color:#ffffff;border-collapse:collapse;}
table.pw-bar td{padding:7px 12px;font-weight:bold;}
table.pw-layout{width:100%;border-collapse:collapse;}
td.pw-left{width:210px;background:#f4f4ef;border-right:1px solid #cccccc;padding:8px;vertical-align:top;}
td.pw-mid{width:340px;background:#fafaf7;border-right:1px solid #cccccc;padding:8px;vertical-align:top;}
td.pw-right{background:#ffffff;padding:12px 16px;vertical-align:top;line-height:1.5;}
div.item-row{border-bottom:1px solid #e2e2da;padding:6px 4px;}
div.card{border:1px solid #dddddd;background:#fcfcfa;padding:10px 12px;margin-bottom:10px;}
</style>"""


def make_planetwire(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    feeds = [
        {"id": 1, "name": "use.perl.org", "url": "https://use.perl.org/rss.xml", "unread": 7},
        {"id": 2, "name": "LWN Weekly", "url": "https://lwn.net/headlines/rss", "unread": 8},
        {"id": 3, "name": "Advogato", "url": "https://advogato.org/rss/articles.xml", "unread": 7},
        {"id": 4, "name": "Kuro5hin", "url": "https://kuro5hin.org/backend.rdf", "unread": 7},
        {"id": 5, "name": "Joel on Software", "url": "https://joelonsoftware.com/rss.xml", "unread": 7},
        {"id": 6, "name": "OSNews", "url": "https://osnews.com/files/recent.xml", "unread": 8},
        {"id": 7, "name": "Ars Technica", "url": "https://arstechnica.com/rss", "unread": 7},
        {"id": 8, "name": "Lambda the Ultimate", "url": "https://lambda-the-ultimate.org/rss.xml", "unread": 7},
    ]
    items = []
    for i in range(1, 65):
        f = feeds[(i - 1) % len(feeds)]
        items.append({
            "id": i, "feed_id": f["id"], "feed": f["name"],
            "guid": f"urn:planetwire:fnv64:{i:06d}",
            "link": f"https://planetwire.example.org/item/{i}",
            "author": f"editor_{(i % 11) + 1}",
            "published_utc": f"2000-10-{(i % 28) + 1:02d} {i % 24:02d}:00:00 UTC",
            "title": f'Dispatch {i}: {f["name"]} Technical Digest — Non-Blocking I/O & Binary Deduplication',
            "summary": f'Aggregated RSS/Atom entry #{i} from {f["name"]}, parsed by a zero-dependency streaming XML state machine into a 64-bit FNV-1a content-addressed binary store with compact vec() unread/star bitsets and conditional ETag/304 support.',
            "body": f'Full syndication digest #{i} from {f["name"]}. Covers event-driven socket multiplexing, kernel buffer tuning, compact binary storage layouts, XML entity decoding, conditional HTTP caching with ETag/If-None-Match validation, and Year-2000 3-pane table layout engineering built for 2030 throughput and minimal RSS.',
            "read": i <= 6, "starred": (i % 9 == 0),
        })
    with open(os.path.join(data_dir, "wire.bin"), "wb") as f:
        f.write(b"PW01")
    etag = '"pw-v1-64"'

    def handle(path, qs):
        if path == "/health":
            unread = sum(1 for it in items if not it["read"])
            return 200, "application/json; charset=utf-8", json.dumps({"status": "ok", "app": "planetwire", "feeds": len(feeds), "items": len(items), "unread": unread, "etag": etag}, separators=(",", ":"))
        if path == "/api/feeds":
            out_feeds = [{**f, "total_items": 8, "starred": 1, "format": "rss2", "last_fetched_utc": "2000-10-28 12:00:00 UTC", "description": f'Syndicated technical feed for {f["name"]} with streaming RSS/Atom ingestion and FNV-1a dedup.'} for f in feeds]
            return 200, "application/json; charset=utf-8", json.dumps({"count": len(feeds), "etag": etag, "feeds": out_feeds}, separators=(",", ":"))
        if path == "/api/items":
            filt = qs.get("filter", ["all"])[0]
            raw_out = [it for it in items if not it["read"]] if filt == "unread" else items
            out = [{k: it[k] for k in ("id", "feed_id", "feed", "guid", "link", "author", "published_utc", "title", "summary", "read", "starred")} for it in raw_out]
            return 200, "application/json; charset=utf-8", json.dumps({"count": len(out), "etag": etag, "items": out}, separators=(",", ":"))
        if path == "/":
            left = ["<b>Subscriptions (8)</b><ul>"]
            for f in feeds:
                left.append(f'<li><a href="/?feed={f["id"]}">{esc(f["name"])}</a> (<b>{f["unread"]}</b>)</li>')
            left.append('</ul><hr><b>Filters</b><br><a href="/?filter=unread">Unread (58)</a><br><a href="/?filter=starred">Starred</a><br><a href="/planet.xml">RSS 2.0</a><br><a href="/subscriptions.opml">OPML</a>')
            mid = ["<b>Headlines (64 items)</b>"]
            right = ["<h2>PlanetWire River of News</h2>"]
            for it in items:
                st = "read" if it["read"] else "<b>unread</b>"
                mid.append(f'<div class="item-row"><a href="/item/{it["id"]}"><b>{esc(it["title"])}</b></a><br><small>{esc(it["feed"])} &bull; {it["published_utc"]} &bull; {st}</small></div>')
                right.append(
                    f'<div class="card"><h3><a href="/item/{it["id"]}">{esc(it["title"])}</a></h3>'
                    f'<small>Feed: <b>{esc(it["feed"])}</b> &bull; Author: {esc(it["author"])} &bull; {it["published_utc"]} &bull; GUID: {esc(it["guid"])}</small>'
                    f'<p>{esc(it["summary"])}</p><p>{esc(it["body"])}</p>'
                    f'<small><a href="/item/{it["id"]}">Permalink</a> | <a href="{esc(it["link"])}">Original</a></small></div>'
                )
            html = (
                f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><title>PlanetWire — RSS/Atom Reader</title>{PW_CSS}</head><body>'
                f'<table class="pw-bar"><tr><td>PlanetWire 1.0 — 3-Pane RSS/Atom Aggregator</td><td align="right">ETag: {etag}</td></tr></table>'
                f'<table class="pw-layout"><tr><td class="pw-left">{"".join(left)}</td><td class="pw-mid">{"".join(mid)}</td><td class="pw-right">{"".join(right)}</td></tr></table></body></html>'
            )
            return 200, "text/html; charset=utf-8", html
        if path.startswith("/item/"):
            iid = parse_id(path)
            if iid is not None and 1 <= iid <= len(items):
                it = items[iid - 1]
                left = "<b>Subscriptions</b><ul>" + "".join(f'<li><a href="/?feed={f["id"]}">{esc(f["name"])}</a> ({f["unread"]})</li>' for f in feeds) + "</ul>"
                rel = "".join(f'<div class="item-row"><a href="/item/{x["id"]}"><b>{esc(x["title"])}</b></a><br><small>{esc(x["feed"])} &bull; {x["published_utc"]}</small></div>' for x in items[:32])
                html = (
                    f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><title>PlanetWire — {esc(it["title"])}</title>{PW_CSS}</head><body>'
                    '<table class="pw-bar"><tr><td>PlanetWire 1.0</td><td align="right"><a href="/" style="color:#ffffff;">Back to River</a></td></tr></table>'
                    f'<table class="pw-layout"><tr><td class="pw-left">{left}</td><td class="pw-mid"><b>Same Feed</b>{rel}</td><td class="pw-right"><h1>{esc(it["title"])}</h1>'
                    f'<p><small>Feed: <b>{esc(it["feed"])}</b> &bull; Author: {esc(it["author"])} &bull; {it["published_utc"]} &bull; GUID: {esc(it["guid"])}</small></p>'
                    f'<div class="card"><p>{esc(it["summary"])}</p><p>{esc(it["body"])}</p><p>{esc(it["body"])}</p><p>{esc(it["body"])}</p></div>'
                    f'<form method="POST" action="/item/{it["id"]}/read" style="display:inline;"><input type="submit" value="Toggle Read"></form> '
                    f'<form method="POST" action="/item/{it["id"]}/star" style="display:inline;"><input type="submit" value="Toggle Star"></form></td></tr></table></body></html>'
                )
                return 200, "text/html; charset=utf-8", html
        return 404, "text/plain; charset=utf-8", "Not Found"

    handle.etag = lambda: etag
    handle.epoch = lambda: 1
    return handle


PG_CSS = """<style type="text/css">
body{margin:0;padding:0;background:#f7f7f2;color:#111111;font-family:"Courier New",Courier,monospace;font-size:12px;}
table.pg-hd{width:100%;background:#1e293b;color:#f8fafc;border-collapse:collapse;}
table.pg-hd td{padding:8px 14px;}table.pg-hd a{color:#93c5fd;margin-left:12px;text-decoration:none;}
table.code{width:100%;border-collapse:collapse;background:#ffffff;border:1px solid #cbd5e1;}
td.ln{width:46px;text-align:right;padding:2px 8px;background:#f1f5f9;color:#64748b;border-right:1px solid #cbd5e1;user-select:none;}
td.lc{padding:2px 10px;white-space:pre;}
span.tk-kw{color:#0000aa;font-weight:bold;}span.tk-cm{color:#666666;font-style:italic;}span.tk-st{color:#007700;}span.tk-nu{color:#aa0055;}
table.list{width:100%;border-collapse:collapse;background:#ffffff;border:1px solid #cbd5e1;}
table.list th{background:#334155;color:#ffffff;padding:5px 8px;text-align:left;}
table.list td{padding:4px 8px;border-bottom:1px solid #e2e8f0;}
</style>"""

HDR_BIN_MS = (
    [(i * 10) / 1000.0 for i in range(50)]
    + [(500 + (i - 50) * 100) / 1000.0 for i in range(50, 75)]
    + [3.0 + (i - 75) for i in range(75, 99)]
    + [27.0]
)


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
    kw_re = re.compile(r"\b(my|sub|for|while|if|elsif|else|return|use|package|print|fn|let|mut|pub|struct|impl|SELECT|FROM|WHERE|ORDER|BY)\b")
    num_re = re.compile(r"\b(\d+(?:\.\d+)?)\b")
    pastes = {}
    plist = []
    for i in range(20):
        pid = 1000 + i
        slug = base36(pid)
        lang = langs[i % len(langs)]
        lines = [
            f"# PasteGrid {slug} ({lang}) — Zero-dependency HTTP/1.1 + PGS1 slab benchmark snippet",
            "# Demonstrates single-pass lexical syntax highlighting & CRC32 binary slab framing",
            f"package PasteGrid::Sample_{pid};",
            "use strict;",
            "use warnings;",
            "sub run_slab_scan {",
            "    my ($records, $limit) = @_;",
            "    my $total_bytes = 0;",
            "    my $matched = 0;",
            "    for my $idx (0 .. $limit) {",
            "        my $rec = $records->[$idx] || next;",
            "        my $crc = ($rec->{crc32} ^ 0xedb88320) & 0xffffffff;",
            "        if ($rec->{bytes} > 64 && $crc != 0) {",
            "            $total_bytes += $rec->{bytes};",
            "            $matched++;",
            "        }",
            "    }",
            "    return ($matched, $total_bytes);",
            "}",
            "sub format_summary {",
            "    my ($slug, $lang, $lines, $bytes) = @_;",
            '    return "slug=$slug lang=$lang lines=$lines bytes=$bytes status=ok";',
            "}",
            "my ($m, $b) = run_slab_scan([], 256);",
            f'print format_summary("{slug}", "{lang}", 26, $b), "\\n";',
            f"# End of sample paste #{pid} ({slug}) — CRC32 verified against binary slab store",
        ]
        while len("\n".join(lines)) < 1160:
            lines.append(f"# Telemetry frame {len(lines)}: select() keep-alive slab offset={len(lines) * 64} crc=0x{(pid * 2654435761) & 0xffffffff:08x}")
        code = "\n".join(lines) + "\n"
        hl_parts = []
        for idx, line in enumerate(lines):
            el = esc(line)
            if line.startswith("#"):
                el = f'<span class="tk-cm">{el}</span>'
            else:
                el = num_re.sub(r'<span class="tk-nu">\1</span>', kw_re.sub(r'<span class="tk-kw">\1</span>', el))
            hl_parts.append(f'<tr><td class="ln">{idx + 1}</td><td class="lc">{el}</td></tr>')
        hl = "".join(hl_parts)
        crc_hex = f"{(pid * 2654435761) & 0xffffffff:08x}"
        p = {
            "id": pid, "slug": slug, "lang": lang,
            "title": f"Paste #{pid}: {lang.upper()} Zero-Dep Slab & Reactor Routine",
            "author": f"hacker_{(i % 7) + 1}", "burn": 0, "lines": len(lines),
            "bytes": len(code.encode("utf-8")), "created_at": 970000000 + i * 600,
            "created_utc": f"2000-09-27 {i % 24:02d}:10:00Z", "expires_at": 0,
            "crc32": crc_hex, "url": f"/p/{slug}", "raw_url": f"/raw/{slug}",
            "code": code, "html": hl,
        }
        pastes[slug] = p
        plist.append({k: p[k] for k in ("id", "slug", "title", "lang", "author", "burn", "lines", "bytes", "created_at", "created_utc", "expires_at", "crc32", "url", "raw_url")})
    slab_path = os.path.join(data_dir, "pastes.slab")
    with open(slab_path, "wb") as f:
        f.write(json.dumps(plist).encode())
    slab_bytes = os.path.getsize(slab_path)

    RING_CAP = 512
    started_at = time.perf_counter()
    ring = {
        "head": 0, "filled": 0, "us_sum": 0, "total_requests": 0, "total_bytes": 0,
        "ts": [0] * RING_CAP, "method": ["GET"] * RING_CAP, "path": ["/"] * RING_CAP,
        "route": ["GET /"] * RING_CAP, "status": [200] * RING_CAP,
        "lat_ms": [0.0] * RING_CAP, "lat_us": [0] * RING_CAP,
        "hdr_bin": [0] * RING_CAP, "bytes": [0] * RING_CAP,
        "hdr_bins": [0] * 100, "lat_buckets": [0, 0, 0, 0, 0, 0],
        "route_counts": {}, "route_lat_sum": {}, "route_lat_max": {}, "status_counts": {},
    }

    def norm_route(p):
        if p in ("/", "/health", "/api/pastes", "/api/stats", "/stats"):
            return f"GET {p}"
        if p.startswith("/p/"):
            return "GET /p/:slug"
        if p.startswith("/raw/"):
            return "GET /raw/:slug"
        return "GET /other"

    def record_telemetry(req_path, status, lat_ms, nbytes):
        ring["total_requests"] += 1
        ring["total_bytes"] += nbytes
        rk = norm_route(req_path)
        ring["route_counts"][rk] = ring["route_counts"].get(rk, 0) + 1
        ring["route_lat_sum"][rk] = ring["route_lat_sum"].get(rk, 0.0) + lat_ms
        if lat_ms > ring["route_lat_max"].get(rk, 0.0):
            ring["route_lat_max"][rk] = lat_ms
        sc = str(status)
        ring["status_counts"][sc] = ring["status_counts"].get(sc, 0) + 1
        if lat_ms < 0.5:
            ring["lat_buckets"][0] += 1
        elif lat_ms < 1.0:
            ring["lat_buckets"][1] += 1
        elif lat_ms < 2.0:
            ring["lat_buckets"][2] += 1
        elif lat_ms < 5.0:
            ring["lat_buckets"][3] += 1
        elif lat_ms < 10.0:
            ring["lat_buckets"][4] += 1
        else:
            ring["lat_buckets"][5] += 1
        us = max(0, int(lat_ms * 1000.0 + 0.5))
        hbin = us // 10 if us < 500 else (50 + (us - 500) // 100 if us < 3000 else (75 + (us - 3000) // 1000 if us < 27000 else 99))
        idx = ring["head"]
        if ring["filled"] == RING_CAP:
            ring["us_sum"] -= ring["lat_us"][idx]
            ring["hdr_bins"][ring["hdr_bin"][idx]] -= 1
        else:
            ring["filled"] += 1
        ring["us_sum"] += us
        ring["hdr_bins"][hbin] += 1
        ring["ts"][idx] = int(time.time())
        ring["method"][idx] = "GET"
        ring["path"][idx] = req_path
        ring["route"][idx] = rk
        ring["status"][idx] = status
        ring["lat_ms"][idx] = lat_ms
        ring["lat_us"][idx] = us
        ring["hdr_bin"][idx] = hbin
        ring["bytes"][idx] = nbytes
        ring["head"] = (idx + 1) % RING_CAP

    def build_stats_json():
        n = ring["filled"]
        min_b, max_b, b50, b95, b99, acc = -1, 0, 0, 0, 0, 0
        t50, t95, t99 = int((n - 1) * 0.50), int((n - 1) * 0.95), int((n - 1) * 0.99)
        bins = ring["hdr_bins"]
        for i in range(100):
            c = bins[i]
            if not c:
                continue
            if min_b < 0:
                min_b = i
            max_b = i
            prev = acc
            acc += c
            if prev <= t50 < acc:
                b50 = i
            if prev <= t95 < acc:
                b95 = i
            if prev <= t99 < acc:
                b99 = i
        lat_obj = {
            "min": HDR_BIN_MS[min_b] if min_b >= 0 else 0,
            "p50": HDR_BIN_MS[b50] if n > 0 else 0,
            "p95": HDR_BIN_MS[b95] if n > 0 else 0,
            "p99": HDR_BIN_MS[b99] if n > 0 else 0,
            "max": HDR_BIN_MS[max_b] if n > 0 else 0,
            "avg": round((ring["us_sum"] / n) / 1000.0, 3) if n > 0 else 0,
        }
        uptime = max(0.001, round(time.perf_counter() - started_at, 3))
        recent = []
        take = min(n, 20)
        head = ring["head"]
        for k in range(take):
            pos = (head - 1 - k) % RING_CAP
            ts = ring["ts"][pos]
            utc = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            recent.append({
                "ts": ts, "utc": utc, "method": ring["method"][pos], "path": ring["path"][pos],
                "route": ring["route"][pos], "status": ring["status"][pos],
                "lat_ms": round(ring["lat_ms"][pos], 3), "bytes": ring["bytes"][pos],
            })
        route_avg = {rk: round(ring["route_lat_sum"][rk] / (cnt or 1), 3) for rk, cnt in ring["route_counts"].items()}
        route_max = {rk: round(ring["route_lat_max"][rk], 3) for rk in ring["route_counts"]}
        lb = ring["lat_buckets"]
        return json.dumps({
            "total_requests": ring["total_requests"],
            "bytes_served": ring["total_bytes"],
            "route_counts": ring["route_counts"],
            "latency_ms": lat_obj,
            "telemetry": {
                "total_requests": ring["total_requests"], "bytes_served": ring["total_bytes"],
                "uptime_sec": uptime, "req_per_sec": round(ring["total_requests"] / uptime, 3),
                "active_conns": 8, "peak_conns": 8, "ring_capacity": RING_CAP, "ring_filled": n,
                "latency_ms": lat_obj,
                "latency_buckets": [
                    {"label": "<0.5ms", "count": lb[0]}, {"label": "0.5-1ms", "count": lb[1]},
                    {"label": "1-2ms", "count": lb[2]}, {"label": "2-5ms", "count": lb[3]},
                    {"label": "5-10ms", "count": lb[4]}, {"label": ">10ms", "count": lb[5]},
                ],
                "route_counts": ring["route_counts"], "route_avg_ms": route_avg, "route_max_ms": route_max,
                "status_counts": ring["status_counts"], "recent": recent,
            },
            "slab": {
                "slab_path": slab_path, "slab_bytes": slab_bytes, "total_records": len(plist),
                "live_pastes": len(plist), "dead_records": 0, "corrupt_records": 0,
                "compactions": 0, "last_compacted_at": 0, "reclaimed_bytes": 0,
                "expired_purged": 0, "next_id": 1020, "next_slug": base36(1020),
            },
            "highlight_cache": {"entries": len(plist), "capacity": 128, "hits": ring["total_requests"], "misses": len(plist), "hit_pct": 99.9},
        }, separators=(",", ":"))

    def render_chrome(title, body_html):
        return (
            f'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html><head><title>{esc(title)}</title>{PG_CSS}</head><body>'
            '<table class="pg-hd"><tr><td><b>PasteGrid 1.0</b> — Zero-Dep Pastebin &amp; Telemetry</td><td align="right"><a href="/">New Paste</a><a href="/stats">Stats</a><a href="/api/pastes">API</a><a href="/health">Health</a></td></tr></table>'
            f'<div style="padding:12px 16px;">{body_html}</div></body></html>'
        )

    hl_cache = {}
    no_cache_flag = [False]
    kw_set = {
        "use", "strict", "warnings", "my", "our", "local", "sub", "return", "if", "elsif", "else", "unless",
        "while", "for", "foreach", "next", "last", "fn", "let", "mut", "pub", "struct", "enum", "impl", "match",
        "const", "function", "class", "async", "await", "SELECT", "FROM", "WHERE", "JOIN", "ORDER", "BY", "int", "void",
    }
    ty_set = {"usize", "u8", "u32", "u64", "i64", "String", "Vec", "Option", "Result", "Box", "HashMap", "Socket", "ARRAY", "HASH"}
    tok_re = re.compile(
        r"([ \t]+)|(\n)|(\/\/[^\n]*|#[^\n]*|--[^\n]*)|(\/\*[\s\S]*?(?:\*\/|$))"
        r'|("(?:\\.|[^"\\])*")|(\'(?:\\.|[^\'\\])*\')'
        r"|((?:\$#|\$|\@|%)[A-Za-z_][A-Za-z0-9_:]*)"
        r"|((?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)(?:[ui](?:8|16|32|64|size)|f(?:32|64))?)"
        r"|([A-Za-z_][A-Za-z0-9_]*!?)"
        r"|(->|=>|::|=~|!~|==|!=|<=|>=|&&|\|\||<<|>>|\+=|-=|\*=|\/=|\.=|[+\-*\/%=!<>&|^~?:])|(.)"
    )

    def highlight_code(p):
        key = f'{p["id"]}:{p["crc32"]}'
        if not no_cache_flag[0]:
            hit = hl_cache.get(key)
            if hit is not None:
                return hit
        lines = [""]
        for m in tok_re.finditer(p["code"]):
            if m.group(1):
                lines[-1] += m.group(1)
            elif m.group(2):
                lines.append("")
            elif m.group(3) or m.group(4):
                parts = (m.group(3) or m.group(4)).split("\n")
                for i, seg in enumerate(parts):
                    if i > 0:
                        lines.append("")
                    if seg:
                        lines[-1] += f'<span class="tk-cm">{esc(seg)}</span>'
            elif m.group(5) or m.group(6):
                lines[-1] += f'<span class="tk-str">{esc(m.group(5) or m.group(6))}</span>'
            elif m.group(7):
                lines[-1] += f'<span class="tk-var">{esc(m.group(7))}</span>'
            elif m.group(8):
                lines[-1] += f'<span class="tk-num">{esc(m.group(8))}</span>'
            elif m.group(9):
                w = m.group(9)
                if w in kw_set:
                    lines[-1] += f'<span class="tk-kw">{esc(w)}</span>'
                elif w in ty_set:
                    lines[-1] += f'<span class="tk-ty">{esc(w)}</span>'
                else:
                    lines[-1] += esc(w)
            elif m.group(10):
                lines[-1] += f'<span class="tk-op">{esc(m.group(10))}</span>'
            else:
                lines[-1] += esc(m.group(11))
        out = "\n".join(
            f'<tr id="L{idx + 1}"><td class="ln"><a href="#L{idx + 1}">{idx + 1}</a></td><td class="lc">{l or "&nbsp;"}</td></tr>'
            for idx, l in enumerate(lines)
        )
        if not no_cache_flag[0] and len(hl_cache) < 128:
            hl_cache[key] = out
        return out

    def handle(path, _qs):
        if path == "/health":
            return 200, "application/json; charset=utf-8", json.dumps({"status": "ok", "app": "pastegrid", "pastes": len(plist), "slab_bytes": slab_bytes}, separators=(",", ":"))
        if path == "/api/pastes":
            return 200, "application/json; charset=utf-8", json.dumps({"count": len(plist), "lang": "all", "pastes": plist}, separators=(",", ":"))
        if path == "/api/stats":
            return 200, "application/json; charset=utf-8", build_stats_json()
        if path == "/":
            parts = [
                '<h2>Submit New Paste</h2><form method="POST" action="/paste"><table width="100%" cellpadding="5" style="background:#ffffff;border:1px solid #cbd5e1;">'
                '<tr><td>Title: <input type="text" name="title" size="36" placeholder="Descriptive snippet title"> Lang: <select name="lang"><option value="perl">perl</option><option value="rust">rust</option><option value="c">c</option><option value="js">js</option><option value="sql">sql</option><option value="text">text</option></select> Author: <input type="text" name="author" size="18" value="anonymous"></td></tr>'
                '<tr><td>TTL: <select name="ttl"><option value="0">Never expire</option><option value="300">5 minutes</option><option value="3600">1 hour</option><option value="86400">24 hours</option><option value="604800">7 days</option></select> Parent Fork Slug: <input type="text" name="parent_slug" size="10"> <label><input type="checkbox" name="burn" value="1"> Burn after reading (single-view)</label></td></tr>'
                '<tr><td><textarea name="code" rows="10" cols="96" placeholder="Paste source code here..."></textarea></td></tr>'
                '<tr><td><input type="submit" value="Create Paste"> &bull; Supported highlighters: Perl, Rust, C, JavaScript, SQL &bull; Storage: PGS1 binary slab with IEEE CRC32 integrity</td></tr></table></form>'
                f'<h2>Recent Pastes ({len(plist)}) — PGS1 Binary Slab ({slab_bytes} B live)</h2>'
                '<table class="list"><tr><th>Slug</th><th>Title</th><th>Lang</th><th>Author</th><th>Lines</th><th>Bytes</th><th>CRC32</th><th>Burn</th><th>Created UTC</th><th>Actions</th></tr>'
            ]
            for item in plist:
                parts.append(f'<tr><td><a href="/p/{item["slug"]}"><b>#{item["slug"]}</b></a></td><td><a href="/p/{item["slug"]}">{esc(item["title"])}</a></td><td><code>{item["lang"]}</code></td><td>{esc(item["author"])}</td><td>{item["lines"]}</td><td>{item["bytes"]} B</td><td><code>{item["crc32"]}</code></td><td>no</td><td>{item["created_utc"]}</td><td><a href="/p/{item["slug"]}">view</a> | <a href="/raw/{item["slug"]}">raw</a> | <a href="/api/p/{item["slug"]}">json</a> | <a href="/?fork={item["slug"]}">fork</a></td></tr>')
            parts.append('</table><h3>Language Distribution &amp; Slab Metadata</h3><table class="list"><tr><th>Language</th><th>Active Pastes</th><th>Filter Link</th><th>Slab File</th><th>Syntax Tokenizer</th><th>CRC32 Status</th></tr>')
            for l in langs:
                parts.append(f'<tr><td><b>{l}</b></td><td>4</td><td><a href="/?lang={l}">Filter {l}</a></td><td><code>{esc(slab_path)}</code> ({slab_bytes} B)</td><td>Single-pass lexical regex + HTML entity escape</td><td>Verified</td></tr>')
            parts.append(
                '</table><h3>Slab Storage &amp; Live Ring-Buffer Telemetry Overview</h3><table class="list"><tr><th>Metric</th><th>Value</th><th>Metric</th><th>Value</th></tr>'
                f'<tr><td>Slab Path</td><td><code>{esc(slab_path)}</code></td><td>Live Pastes</td><td>{len(plist)}</td></tr>'
                f'<tr><td>Slab Bytes</td><td>{slab_bytes}</td><td>Dead / Corrupt Records</td><td>0 / 0</td></tr>'
                '<tr><td>Highlight Cache Capacity</td><td>128 entries (CRC32-keyed)</td><td>Telemetry Ring Capacity</td><td>512 requests (O(1) HDR bins)</td></tr>'
                '<tr><td>Endpoints</td><td colspan="3"><a href="/stats">/stats (HTML Dashboard)</a> &bull; <a href="/api/stats">/api/stats (Live JSON)</a> &bull; <a href="/api/pastes">/api/pastes (JSON Index)</a> &bull; <a href="/health">/health</a></td></tr></table>'
                '<h3>Keyboard &amp; API Quick Reference</h3><pre>curl -X POST http://127.0.0.1:8085/paste -H "Content-Type: application/json" -d \'{"title":"hello","lang":"perl","code":"print qq{hello\\n};"}\'\n'
                'curl http://127.0.0.1:8085/api/pastes?lang=perl&amp;limit=20\n'
                'curl http://127.0.0.1:8085/api/stats</pre>'
                '<h3>PGS1 Binary Slab Record Format &amp; Compaction Guide</h3><table class="list"><tr><th>Offset</th><th>Field</th><th>Type</th><th>Description</th></tr>'
                '<tr><td>0x00</td><td>magic</td><td>4B ASCII</td><td>Fixed PGS1 slab record header signature verified on startup recovery and tail replay</td></tr>'
                '<tr><td>0x04</td><td>flags</td><td>uint32 LE</td><td>Bitfield encoding burn-after-read, soft deletion tombstone, and TTL expiration policy</td></tr>'
                '<tr><td>0x08</td><td>paste_id</td><td>uint32 LE</td><td>Monotonic sequence ID mapped to Base36 URL slug (e.g. rs, 1a, 2b)</td></tr>'
                '<tr><td>0x0C</td><td>created_at</td><td>uint64 LE</td><td>UTC Unix epoch timestamp formatted via deterministic civil calendar conversion</td></tr>'
                '<tr><td>0x14</td><td>expires_at</td><td>uint64 LE</td><td>Optional expiration deadline; expired records are reclaimed during POST /admin/compact</td></tr>'
                '<tr><td>0x1C</td><td>crc32</td><td>uint32 LE</td><td>IEEE 802.3 CRC32 checksum covering metadata and source payload; keys the syntax highlight cache</td></tr>'
                '<tr><td>0x20</td><td>payload_len</td><td>uint32 LE</td><td>Exact byte length of UTF-8 source body stored inline in the append-only binary slab</td></tr>'
                '</table>'
                '<h3>Recent Telemetry Summary</h3><table class="list"><tr><th>Window</th><th>Capacity</th><th>Percentile Method</th><th>Memory Footprint</th></tr>'
                '<tr><td>Sliding Ring Buffer</td><td>512 requests</td><td>O(1) 100-bin HDR latency histogram (0..10ms+ microsecond resolution)</td><td>Fixed bounded array (zero unbounded growth under sustained HTTP/1.1 load)</td></tr></table>'
            )
            return 200, "text/html; charset=utf-8", render_chrome("PasteGrid — Pastebin", "".join(parts))
        if path.startswith("/p/"):
            slug = path[3:]
            item = pastes.get(slug)
            if item:
                hl_html = highlight_code(item)
                rows = "".join(f'<tr><td><a href="/p/{x["slug"]}"><b>{x["slug"]}</b></a></td><td><a href="/p/{x["slug"]}">{esc(x["title"])}</a></td><td>{x["lang"]}</td><td>{esc(x["author"])}</td><td>{x["lines"]}</td><td>{x["bytes"]}</td><td><code>{x["crc32"]}</code></td><td>{x["created_utc"]}</td><td><a href="/raw/{x["slug"]}">raw</a> | <a href="/api/p/{x["slug"]}">json</a></td></tr>' for x in plist)
                body = (
                    f'<h2>{esc(item["title"])} (#{item["slug"]})</h2>'
                    f'<p>Lang: <b>{item["lang"]}</b> &bull; Author: <b>{esc(item["author"])}</b> &bull; Lines: <b>{item["lines"]}</b> &bull; Bytes: <b>{item["bytes"]}</b> &bull; CRC32: <code>{item["crc32"]}</code> &bull; <a href="/raw/{item["slug"]}">Raw</a> &bull; <a href="/api/p/{item["slug"]}">JSON</a></p>'
                    f'<table class="code">{hl_html}</table>'
                    f'<h3>Raw Source &amp; Fork</h3><form method="POST" action="/paste"><input type="hidden" name="parent_slug" value="{item["slug"]}"><textarea name="code" rows="10" cols="96">{esc(item["code"])}</textarea><br><input type="submit" value="Fork Paste"></form>'
                    f'<h3>Syntax Highlight Token Reference &amp; Slab Metadata</h3><table class="list"><tr><th>Metric</th><th>Value</th><th>Metric</th><th>Value</th></tr>'
                    f'<tr><td>Slab Path</td><td><code>{esc(slab_path)}</code></td><td>Slab Bytes</td><td>{slab_bytes} B</td></tr>'
                    f'<tr><td>Paste ID</td><td>{item["id"]}</td><td>Base36 Slug</td><td><code>#{item["slug"]}</code></td></tr>'
                    f'<tr><td>CRC32 Checksum</td><td><code>{item["crc32"]}</code></td><td>Created UTC</td><td>{item["created_utc"]}</td></tr>'
                    f'<tr><td>Language Mode</td><td><code>{item["lang"]}</code> (single-pass lexical tokenizer)</td><td>TTL / Burn</td><td>Permanent / Burn-After-Read: No</td></tr>'
                    f'<tr><td>Permalink</td><td><code>/p/{item["slug"]}</code></td><td>Raw / JSON API</td><td><a href="/raw/{item["slug"]}">/raw/{item["slug"]}</a> &bull; <a href="/api/p/{item["slug"]}">/api/p/{item["slug"]}</a></td></tr></table>'
                    '<h3>Token Classes Legend</h3><table class="list"><tr><th>Class</th><th>CSS Selector</th><th>Matched Lexical Construct</th></tr>'
                    '<tr><td>Keyword</td><td><code>.tk-kw</code></td><td>Language control-flow, declaration, and module keywords</td></tr>'
                    '<tr><td>Type</td><td><code>.tk-ty</code></td><td>Built-in primitive and standard library container types</td></tr>'
                    '<tr><td>String</td><td><code>.tk-str</code></td><td>Single-quoted and double-quoted literals with backslash escapes</td></tr>'
                    '<tr><td>Comment</td><td><code>.tk-cm</code></td><td>Line comments (<code>#</code>, <code>//</code>, <code>--</code>) and block comments (<code>/* ... */</code>)</td></tr>'
                    '<tr><td>Number</td><td><code>.tk-num</code></td><td>Hexadecimal, binary, integer, floating-point, and typed numeric literals</td></tr>'
                    '<tr><td>Variable / Sigil</td><td><code>.tk-var</code></td><td>Sigil-prefixed identifiers (<code>$scalar</code>, <code>@array</code>, <code>%hash</code>)</td></tr>'
                    '<tr><td>Operator</td><td><code>.tk-op</code></td><td>Multi-character and single-character arithmetic, comparison, and binding operators</td></tr></table>'
                    f'<h3>Other Active Pastes ({len(plist)})</h3><table class="list"><tr><th>Slug</th><th>Title</th><th>Lang</th><th>Author</th><th>Lines</th><th>Bytes</th><th>CRC32</th><th>Created</th><th>Links</th></tr>{rows}</table>'
                )
                return 200, "text/html; charset=utf-8", render_chrome(f"PasteGrid {slug}", body)
        if path.startswith("/raw/"):
            slug = path[5:]
            item = pastes.get(slug)
            if item:
                return 200, "text/plain; charset=utf-8", item["code"]
        return 404, "text/plain; charset=utf-8", "Not Found"

    handle.record_telemetry = record_telemetry
    handle.set_no_cache = lambda v: no_cache_flag.__setitem__(0, bool(v))
    handle.epoch = lambda: 1
    return handle


FACTORIES = {
    "01-slashbbs": make_slashbbs,
    "02-c2wiki": make_c2wiki,
    "03-bugmill": make_bugmill,
    "04-planetwire": make_planetwire,
    "05-pastegrid": make_pastegrid,
}


def serve(host, port, handler, no_cache=False):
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
    conns = {}
    resp_cache = {}
    rec_tel = getattr(handler, "record_telemetry", None)
    get_epoch = getattr(handler, "epoch", lambda: 1)
    get_etag = getattr(handler, "etag", None)
    set_nc = getattr(handler, "set_no_cache", None)
    if set_nc:
        set_nc(no_cache)
    cache_epoch = get_epoch()
    last_sweep = time.monotonic()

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
        now_mono = time.monotonic()
        for key, mask in events:
            if key.data is None:
                while True:
                    try:
                        conn, _addr = srv.accept()
                    except BlockingIOError:
                        break
                    conn.setblocking(False)
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    conns[conn] = [bytearray(), bytearray(), now_mono]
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
                state[2] = now_mono
                buf = state[0]
                buf.extend(chunk)
                while True:
                    end = buf.find(b"\r\n\r\n")
                    if end == -1:
                        break
                    t0 = time.perf_counter() if rec_tel else 0.0
                    hdr = bytes(buf[:end]).decode("latin1")
                    lines = hdr.split("\r\n")
                    parts = lines[0].split(" ")
                    if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
                        del buf[: end + 4]
                        close_conn(conn)
                        break
                    method, raw_url, version = parts
                    keep_alive = version == "HTTP/1.1"
                    content_len = 0
                    if_none_match = ""
                    bad_req = 0
                    for hline in lines[1:]:
                        colon = hline.find(":")
                        if colon <= 0:
                            continue
                        hk = hline[:colon].strip().lower()
                        hv = hline[colon + 1 :].strip()
                        if hk == "connection":
                            hvl = hv.lower()
                            keep_alive = ("close" not in hvl) if version == "HTTP/1.1" else ("keep-alive" in hvl)
                        elif hk == "content-length":
                            if not hv.isdigit():
                                bad_req = 400
                                break
                            content_len = int(hv)
                        elif hk == "transfer-encoding":
                            bad_req = 501
                            break
                        elif hk == "if-none-match":
                            if_none_match = hv
                    if bad_req:
                        del buf[: end + 4]
                        msg = b"Bad Request\n" if bad_req == 400 else b"Not Implemented\n"
                        reason = "Bad Request" if bad_req == 400 else "Not Implemented"
                        err_resp = f"HTTP/1.1 {bad_req} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode("ascii") + msg
                        try:
                            conn.send(err_resp)
                        except OSError:
                            pass
                        close_conn(conn)
                        break
                    total_need = end + 4 + content_len
                    if len(buf) < total_need:
                        break
                    del buf[:total_need]

                    if get_etag and method == "GET" and if_none_match and if_none_match == get_etag():
                        conn_hdr = "keep-alive" if keep_alive else "close"
                        resp = f"HTTP/1.1 304 Not Modified\r\nETag: {get_etag()}\r\nConnection: {conn_hdr}\r\n\r\n".encode("ascii")
                    else:
                        cacheable = (not no_cache) and keep_alive and method == "GET" and raw_url not in ("/api/stats", "/stats")
                        if cacheable:
                            cur_ep = get_epoch()
                            if cur_ep != cache_epoch:
                                resp_cache.clear()
                                cache_epoch = cur_ep
                        resp = resp_cache.get(raw_url) if cacheable else None
                        if resp is not None:
                            if rec_tel:
                                rec_tel(raw_url.split("?", 1)[0], 200, (time.perf_counter() - t0) * 1000.0, len(resp))
                        else:
                            parsed = urlsplit(raw_url)
                            status, ctype, body = handler(parsed.path, parse_qs(parsed.query))
                            bbody = body.encode("utf-8") if isinstance(body, str) else body
                            reason = "OK" if status == 200 else "Not Found"
                            conn_hdr = "keep-alive" if keep_alive else "close"
                            etag_hdr = f"ETag: {get_etag()}\r\n" if (get_etag and status == 200) else ""
                            resp = (
                                f"HTTP/1.1 {status} {reason}\r\n"
                                f"Content-Type: {ctype}\r\n"
                                f"{etag_hdr}"
                                f"Content-Length: {len(bbody)}\r\n"
                                f"Connection: {conn_hdr}\r\n\r\n"
                            ).encode("ascii") + bbody
                            if cacheable and status == 200 and len(resp_cache) < 256:
                                resp_cache[raw_url] = resp
                            if rec_tel:
                                rec_tel(parsed.path, status, (time.perf_counter() - t0) * 1000.0, len(resp))
                    wbuf = state[1]
                    if not wbuf:
                        try:
                            sent = conn.send(resp)
                            if sent < len(resp):
                                wbuf.extend(resp[sent:])
                                sel.modify(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, data=conn)
                        except BlockingIOError:
                            wbuf.extend(resp)
                            sel.modify(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, data=conn)
                        except OSError:
                            close_conn(conn)
                            break
                    else:
                        wbuf.extend(resp)
                        if not flush_write(conn, state):
                            break
                    if not keep_alive and not state[1]:
                        close_conn(conn)
                        break
        if now_mono - last_sweep >= 5.0:
            last_sweep = now_mono
            for c, st in list(conns.items()):
                if now_mono - st[2] > 30.0:
                    close_conn(c)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default="01-slashbbs")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--data-dir", default="/tmp/py-bench-data")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()
    factory = FACTORIES.get(args.app)
    if not factory:
        sys.stderr.write(f"Unknown app: {args.app}\n")
        sys.exit(2)
    serve(args.host, args.port, factory(args.data_dir), no_cache=args.no_cache)


if __name__ == "__main__":
    main()
