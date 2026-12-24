#!/usr/bin/env python3
"""Strict byte-for-byte apples-to-apples Python 3 counterpart to apples_to_apples.pl."""
import argparse
import html as html_mod
import json
import selectors
import socket
import sys

TOPICS = ["Linux", "Perl", "Hardware", "BSD", "AskSlashBBS"]
STORIES = [
    {
        "id": i,
        "title": f"Y2K Dispatch #{i}: {TOPICS[(i - 1) % 5]} Runtime & Kernel Benchmarks",
        "author": f"cmdr_{i}",
        "topic": TOPICS[(i - 1) % 5],
        "score": 10 + (i % 7),
        "comments": 8,
        "body": f"Zero-dependency classic Perl 5 and non-blocking select() multiplexing deliver 2030 throughput on story {i}.",
    }
    for i in range(1, 26)
]


def esc(s):
    return html_mod.escape(s, quote=True)


def render_home():
    parts = [
        '<!DOCTYPE HTML><html><head><title>SlashBBS</title></head><body bgcolor="#ffffff">',
        '<table width="100%" bgcolor="#006666"><tr><td><font color="#ffffff"><b>SlashBBS</b></font></td></tr></table>',
    ]
    for s in STORIES:
        parts.append(
            f'<table width="100%" border="1"><tr><td bgcolor="#006666"><font color="#ffffff"><b>{esc(s["title"])}</b></font></td></tr>'
            f'<tr><td>Posted by {esc(s["author"])} [{esc(s["topic"])}] (Score:{s["score"]}, {s["comments"]} comments)</td></tr>'
            f'<tr><td>{esc(s["body"])}</td></tr></table>'
        )
    parts.append("</body></html>")
    return "".join(parts)


RESP_HEALTH = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: 28\r\n\r\n{"status":"ok","stories":25}'
RESP_404 = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nContent-Length: 9\r\n\r\nNot Found"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args()

    sel = selectors.DefaultSelector()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(128)
    srv.setblocking(False)
    sys.stdout.write(f"READY http://{args.host}:{srv.getsockname()[1]}\n")
    sys.stdout.flush()

    sel.register(srv, selectors.EVENT_READ, data=None)
    conns = {}  # c -> [rbuf, wbuf]

    def close_conn(c):
        try:
            sel.unregister(c)
        except Exception:
            pass
        conns.pop(c, None)
        try:
            c.close()
        except OSError:
            pass

    def flush_write(c, state):
        wbuf = state[1]
        while wbuf:
            try:
                sent = c.send(wbuf)
                if sent == 0:
                    close_conn(c)
                    return False
                del wbuf[:sent]
            except BlockingIOError:
                sel.modify(c, selectors.EVENT_READ | selectors.EVENT_WRITE, data=c)
                return True
            except OSError:
                close_conn(c)
                return False
        sel.modify(c, selectors.EVENT_READ, data=c)
        return True

    while True:
        for key, mask in sel.select(timeout=1.0):
            if key.data is None:
                while True:
                    try:
                        c, _ = srv.accept()
                    except BlockingIOError:
                        break
                    c.setblocking(False)
                    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    conns[c] = [bytearray(), bytearray()]
                    sel.register(c, selectors.EVENT_READ, data=c)
                continue

            c = key.fileobj
            state = conns.get(c)
            if state is None:
                continue

            if mask & selectors.EVENT_WRITE:
                if not flush_write(c, state):
                    continue

            if mask & selectors.EVENT_READ:
                try:
                    chunk = c.recv(16384)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    close_conn(c)
                    continue
                buf = state[0]
                buf.extend(chunk)
                while True:
                    end = buf.find(b"\r\n\r\n")
                    if end == -1:
                        break
                    sp1 = buf.find(b" ")
                    sp2 = buf.find(b" ", sp1 + 1)
                    path = bytes(buf[sp1 + 1 : sp2]).decode("latin1") if sp1 > 0 and sp2 > sp1 else "/"
                    del buf[: end + 4]
                    if path == "/health":
                        resp = RESP_HEALTH
                    elif path == "/":
                        body = render_home().encode("utf-8")
                        resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: keep-alive\r\nContent-Length: {len(body)}\r\n\r\n".encode("latin1") + body
                    elif path == "/api/stories":
                        body = json.dumps({"stories": STORIES}, separators=(",", ":")).encode("utf-8")
                        resp = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {len(body)}\r\n\r\n".encode("latin1") + body
                    else:
                        resp = RESP_404
                    state[1].extend(resp)
                if state[1]:
                    flush_write(c, state)


if __name__ == "__main__":
    main()
