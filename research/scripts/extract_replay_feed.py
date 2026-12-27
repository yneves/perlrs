#!/usr/bin/env python3
"""
Extracts a 100% ground-truth, zero-PII replay feed (`research/corpus/replay_feed.json`)
directly from the redacted transcripts, Git commit history, real Rust/Z3 source files,
and structured telemetry for `research/scripts/render_trajectory.py`.
"""

import csv
import json
import os
import re
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CORPUS_DIR = os.path.join(REPO_ROOT, "research", "corpus")
DATA_DIR = os.path.join(REPO_ROOT, "research", "data")
OUT_PATH = os.path.join(CORPUS_DIR, "replay_feed.json")

PII_GUARD = re.compile(r"(?i)(/Users/|<REDACTED|yneves|yuri neves|slopcore|ghustscript|\.\./brain|csrf|token=|bearer )")


def clean_cmd(raw: str) -> str:
    s = raw.strip().strip('"').strip("'").splitlines()[0].strip().strip('"')
    s = re.sub(r"/Users/[^/\s]+/code/yns/perl/", "", s)
    s = re.sub(r"\s+", " ", s)
    if len(s) > 72:
        s = s[:69] + "..."
    return s


def extract_tool_events():
    """Sample real tool calls & shell commands chronologically from main + security transcripts."""
    sources = [
        os.path.join(CORPUS_DIR, "transcripts", "af4f7308-fbf8-4f36-957a-90a1bdc53bc9.jsonl"),
        os.path.join(CORPUS_DIR, "transcripts", "1dba6ec3-72e0-4878-a05f-6f153c4d6de7.jsonl"),
    ]
    raw_events = []
    for spath in sources:
        if not os.path.exists(spath):
            continue
        with open(spath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if obj.get("type") != "PLANNER_RESPONSE":
                    continue
                ts = obj.get("created_at") or ""
                model = (obj.get("model") or "neon").replace("gemini-4-", "").replace("gemini-", "").replace("-tiered-high", "").replace("-high", "")
                for tc in obj.get("tool_calls") or []:
                    tname = tc.get("name") or ""
                    args = tc.get("args") or {}
                    if not isinstance(args, dict):
                        continue
                    label = ""
                    kind = ""
                    if tname == "run_command":
                        cmd = clean_cmd(str(args.get("CommandLine") or ""))
                        if not cmd or PII_GUARD.search(cmd):
                            continue
                        if any(k in cmd for k in ("cargo ", "bash ", "git fly", "python3 ", "./target/", "scripts/", "benchmarks/", "kani ", "miri")):
                            kind = "CMD"
                            label = f"$ {cmd}"
                    elif tname in ("edit_file", "write_file"):
                        p = str(args.get("Path") or "").strip('"')
                        p = re.sub(r"^.*/code/yns/perl/", "", p)
                        if p.startswith(("src/", "crates/", "tests/", "proofs/", "scripts/", "web/", "benchmarks/")) and not PII_GUARD.search(p):
                            kind = "EDIT" if tname == "edit_file" else "WRITE"
                            label = f"{tname} {p}"
                    elif tname == "read_file":
                        p = str(args.get("Path") or "").strip('"')
                        p = re.sub(r"^.*/code/yns/perl/", "", p)
                        if p.startswith(("src/", "crates/", "tests/", "proofs/", "benchmarks/")) and not PII_GUARD.search(p):
                            kind = "READ"
                            label = f"read_file {p}"
                    elif tname == "invoke_subagent":
                        role = str(args.get("Role") or "worker").strip('"')
                        stype = str(args.get("TypeName") or "self").strip('"')
                        if role and not PII_GUARD.search(role):
                            kind = "AGENT"
                            label = f"spawn[{stype}] {role[:48]}"
                    if kind and label:
                        raw_events.append({"ts": ts, "model": model, "kind": kind, "text": label})

    raw_events.sort(key=lambda e: e["ts"])
    # Uniformly downsample to ~240 crisp, representative chronological events so replay covers the entire 98h arc
    if len(raw_events) > 240:
        step = len(raw_events) / 240.0
        sampled = [raw_events[int(i * step)] for i in range(240)]
    else:
        sampled = raw_events
    return sampled


def extract_code_snippet(rel_path: str, needle: str, num_lines: int = 22, title: str = ""):
    full = os.path.join(REPO_ROOT, rel_path)
    if not os.path.exists(full):
        return {"file": rel_path, "title": title, "start_line": 1, "lines": [f"// {rel_path}"]}
    lines = open(full, "r", encoding="utf-8", errors="replace").read().splitlines()
    start = 0
    for idx, ln in enumerate(lines):
        if needle in ln:
            start = max(0, idx - 2)
            break
    chunk = [ln[:78] for ln in lines[start : start + num_lines]]
    return {"file": rel_path, "title": title, "start_line": start + 1, "lines": chunk}


def extract_commits():
    commits = []
    with open(os.path.join(DATA_DIR, "commits.csv"), "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            subj = row["subject"]
            if PII_GUARD.search(subj):
                continue
            commits.append({
                "hash": row["hash"][:7],
                "ts": row["timestamp"],
                "type": row["type"],
                "ins": int(row["insertions"]),
                "del": int(row["deletions"]),
                "loc": int(row["cumulative_net_loc"]),
                "subject": subj[:74],
            })
    return commits


def extract_agent_streams():
    """Real subagent sessions with IDs, durations, turns, and tokens for the live agent stream panel."""
    streams = []
    with open(os.path.join(DATA_DIR, "sessions.csv"), "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if int(row["depth"]) == 0:
                continue
            turns = int(row["planner_turns"])
            tools = int(row["tool_calls"])
            tok = int(row["input_tokens"]) + int(row["cache_read_tokens"]) + int(row["output_tokens"])
            if turns >= 15:
                streams.append({
                    "id": row["id"][:8],
                    "root": row["root_id"][:8],
                    "created": row["created_at"],
                    "dur_s": float(row["duration_s"]),
                    "turns": turns,
                    "tools": tools,
                    "tokens_m": round(tok / 1e6, 1),
                    "cache_hit": round(float(row["cache_hit_rate"]) * 100.0, 1),
                })
    streams.sort(key=lambda s: s["created"])
    return streams


def main():
    summary = json.load(open(os.path.join(DATA_DIR, "summary_metrics.json"), encoding="utf-8"))
    hourly_act = summary.get("hourly_activity", {})
    hourly_commits = summary.get("git_summary", {}).get("hourly_commits", {})
    all_hours = sorted(set(hourly_act.keys()) | set(hourly_commits.keys()))
    hourly_series = [
        {
            "hour": h,
            "commits": hourly_commits.get(h, 0),
            "tools": hourly_act.get(h, {}).get("tool_calls", 0),
            "tokens_m": round(
                (
                    hourly_act.get(h, {}).get("input_tokens", 0)
                    + hourly_act.get(h, {}).get("cache_read_tokens", 0)
                    + hourly_act.get(h, {}).get("output_tokens", 0)
                )
                / 1e6,
                1,
            ),
            "sessions": hourly_act.get(h, {}).get("sessions_started", 0),
        }
        for h in all_hours
    ]

    code_snippets = [
        extract_code_snippet("src/value.rs", "pub struct Value", 22, "ACT 1 · 64-BIT NaN-BOXED SCALAR"),
        extract_code_snippet("src/gc.rs", "fn try_collect_closed_scc", 22, "ACT 2 · BACON-RAJAN CYCLE COLLECTOR (48B SLOTS)"),
        extract_code_snippet("src/jit.rs", "pub struct CompiledLoop", 22, "ACT 2 · MACOS ARM64 NATIVE LOOP JIT"),
        extract_code_snippet("src/vm_hot.rs", "fast_split_lit_to_array", 22, "ACT 3 · SIMD SPLIT & HOT BYTECODE LOOP"),
        extract_code_snippet("proofs/z3/jit_arm64_tv.py", "def prove_", 22, "ACT 3 · Z3 SMT ARM64 JIT PROOF (23/23 UNSAT)"),
    ]

    subsystems = summary.get("codebase", {}).get("by_subsystem_loc", {})

    feed = {
        "events": extract_tool_events(),
        "commits": extract_commits(),
        "agent_streams": extract_agent_streams(),
        "hourly_series": hourly_series,
        "code_snippets": code_snippets,
        "subsystems_loc": subsystems,
    }

    os.makedirs(CORPUS_DIR, exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(feed, f, indent=2)

    # Zero-PII self-check on replay_feed.json
    txt = open(OUT_PATH, "r", encoding="utf-8").read()
    m = PII_GUARD.search(txt)
    if m:
        print(f"ERROR: PII/OPSEC match in replay_feed.json: {m.group(0)!r}", file=sys.stderr)
        sys.exit(1)

    print(
        f"[OK] Wrote {OUT_PATH} ({os.path.getsize(OUT_PATH):,} B): "
        f"{len(feed['events'])} tool events, {len(feed['commits'])} commits, "
        f"{len(feed['agent_streams'])} agent streams, {len(feed['hourly_series'])} hours, "
        f"{len(feed['code_snippets'])} code snippets. PII_HITS=0"
    )


if __name__ == "__main__":
    main()
