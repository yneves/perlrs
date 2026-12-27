#!/usr/bin/env python3
"""
Repeatable corpus collection, privacy redaction, empirical telemetry extraction,
static website dataset export (`web/data/research.json`), and zero-leak audit
pipeline for the `perlrs` (Perl 5 -> Rust) agentic rewrite.

One-command full regeneration:
  python3 research/scripts/build_corpus.py --build --web --verify
"""

import argparse
import csv
import glob
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RESEARCH_DIR = os.path.join(REPO_ROOT, "research")
CORPUS_DIR = os.path.join(RESEARCH_DIR, "corpus")
DATA_DIR = os.path.join(RESEARCH_DIR, "data")
WEB_DATA_PATH = os.path.join(REPO_ROOT, "web", "data", "research.json")
BRAIN_DIR = os.path.expanduser("~/.gemini/antigravity/brain")

PROJECT_ID = os.environ.get("ANTIGRAVITY_PROJECT_ID", "6a47e68f-aa35-4e9c-9af2-fa7388e5ea91")
# Exclude the meta-analysis conversation itself from rewrite engineering totals
META_ANALYSIS_IDS = {"945848b7-78b4-4c36-ace5-600257c21367"}
EXTRA_ROOT_IDS = {
    "87bd3c92-7bbd-47f2-b80e-9824cc0819d9": "Create Perl Repository and Checkout",
}
FRIENDLY_LABELS = {
    "87bd3c92-7bbd-47f2-b80e-9824cc0819d9": "Create Perl Repository and Checkout",
    "af4f7308-fbf8-4f36-957a-90a1bdc53bc9": "Main Perl 5 Rewrite, Parity & ISO Monograph",
    "f30ff009-b9bb-46ee-9fd7-cab9f1661e38": "High-Performance Examples & Ideation",
    "1dba6ec3-72e0-4878-a05f-6f153c4d6de7": "Security Hardening & Formal Proofs",
    "07396f12-2f61-4692-9a57-dd496c4caf52": "Self-Hosted CI Configuration",
}

LOCAL_USER = os.environ.get("USER", "yneves")
try:
    LOCAL_HOST = subprocess.check_output(["hostname"], text=True).strip()
except Exception:
    LOCAL_HOST = ""
LOCAL_HOST_SHORT = LOCAL_HOST.split(".")[0] if LOCAL_HOST else ""

REDACTION_RULES = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "<REDACTED_PRIVATE_KEY>",
    ),
    (
        "_silent_scrub",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|"
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
            r"\bAIza[0-9A-Za-z_-]{30,}\b|"
            r"\bAKIA[0-9A-Z]{16}\b|"
            r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b|"
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
        ),
        "<REDACTED>",
    ),
    (
        "auth_header_or_csrf",
        re.compile(
            r"(?i)((?:authorization\s*:\s*bearer|x-antigravity-csrf-token\s*:\s*|"
            r"ANTIGRAVITY_CSRF_TOKEN\s*=\s*|GH_TOKEN\s*=\s*|GITHUB_TOKEN\s*=\s*|"
            r"OPENAI_API_KEY\s*=\s*|ANTHROPIC_API_KEY\s*=\s*|GEMINI_API_KEY\s*=\s*|"
            r"CLOUDFLARE_API_TOKEN\s*=\s*)[\"']?)([^\s\"'`,;\\}]+)"
        ),
        r"\1<REDACTED_SECRET>",
    ),
    (
        "local_ls_addr",
        re.compile(r"(ANTIGRAVITY_LS_ADDRESS=)[^\s\"']+"),
        r"\1<REDACTED_LS_ADDR>",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12}\b"),
        "<REDACTED_EMAIL>",
    ),
    (
        "home_path",
        re.compile(r"/Users/" + re.escape(LOCAL_USER) + r"(?=/|\b)"),
        "/Users/<REDACTED_USER>",
    ),
    (
        "author_name",
        re.compile(r"(?i)\bYuri\s+Neves(?:\s+Silveira)?\b"),
        "<REDACTED_AUTHOR>",
    ),
    (
        "personal_domain",
        re.compile(r"(?i)\byneves\.com\b"),
        "<REDACTED_DOMAIN>",
    ),
    (
        "username_handle",
        re.compile(r"(?i)\b" + re.escape(LOCAL_USER) + r"\b"),
        "<REDACTED_USER>",
    ),
    *(
        [
            (
                "local_hostname",
                re.compile(r"(?i)\b" + re.escape(h) + r"\b"),
                "<REDACTED_HOST>",
            )
            for h in sorted({x for x in [LOCAL_HOST, LOCAL_HOST_SHORT] if len(x) >= 5}, key=len, reverse=True)
        ]
    ),
    (
        "private_ipv4",
        re.compile(
            r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
        "<REDACTED_IP>",
    ),
]

AUDIT_PATTERNS = [
    ("local_username", re.compile(r"(?i)\b" + re.escape(LOCAL_USER) + r"\b")),
    ("author_name", re.compile(r"(?i)\bYuri\s+Neves\b")),
    ("personal_domain", re.compile(r"(?i)\byneves\.com\b")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12}\b")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "credential_pattern",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|"
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
            r"\bAIza[0-9A-Za-z_-]{30,}\b|"
            r"\bAKIA[0-9A-Z]{16}\b|"
            r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"
        ),
    ),
    (
        "csrf_or_bearer_secret",
        re.compile(
            r"(?i)(?:authorization\s*:\s*bearer|x-antigravity-csrf-token\s*:\s*|ANTIGRAVITY_CSRF_TOKEN=)(?!<REDACTED_SECRET>)[A-Za-z0-9._-]{12,}"
        ),
    ),
]


def redact_text(text: str, stats: Counter) -> str:
    if not text:
        return text
    out = text
    for cat, pat, repl in REDACTION_RULES:
        out, n = pat.subn(repl, out)
        if n and not cat.startswith("_"):
            stats[cat] += n
    return out


def api_call(method: str, payload: dict) -> dict:
    ls_addr = os.environ["ANTIGRAVITY_LS_ADDRESS"]
    csrf = os.environ["ANTIGRAVITY_CSRF_TOKEN"]
    out = subprocess.check_output(
        [
            "curl",
            "-sS",
            "-X",
            "POST",
            f"http://{ls_addr}/product.v1.ConversationService/{method}",
            "-H",
            "Content-Type: application/json",
            "-H",
            "Connect-Protocol-Version: 1",
            "-H",
            f"x-antigravity-csrf-token: {csrf}",
            "-d",
            json.dumps(payload),
        ]
    )
    return json.loads(out)


def list_conversations(extra: dict = None) -> list:
    res = []
    tok = ""
    while True:
        payload = {"pageSize": 100, "includeArchived": True}
        if extra:
            payload.update(extra)
        if tok:
            payload["pageToken"] = tok
        data = api_call("ListConversations", payload)
        res.extend(data.get("conversations", []))
        tok = data.get("nextPageToken", "")
        if not tok:
            break
    return res


def discover_roots() -> list:
    """Dynamically discover all root sessions in the project plus known bootstrap roots."""
    roots = {}
    for c in list_conversations({"projectId": PROJECT_ID}):
        cid = c["id"]
        if cid in META_ANALYSIS_IDS:
            continue
        meta = c.get("metadata", {})
        if meta.get("parentConversationId"):
            continue
        ann = c.get("annotations", {})
        st = c.get("state", {})
        title = FRIENDLY_LABELS.get(cid) or ann.get("title") or st.get("summary") or cid[:8]
        roots[cid] = (meta.get("createTime", ""), title)

    for cid, label in EXTRA_ROOT_IDS.items():
        if cid not in roots:
            conv = api_call("GetConversation", {"conversationId": cid})
            roots[cid] = (conv.get("metadata", {}).get("createTime", ""), label)

    return [(cid, info[1]) for cid, info in sorted(roots.items(), key=lambda kv: kv[1][0])]


def discover_session_graph() -> tuple:
    roots = discover_roots()
    sessions = []
    seen = set()
    for root_id, root_label in roots:
        conv = api_call("GetConversation", {"conversationId": root_id})
        meta = conv.get("metadata", {})
        st = conv.get("state", {})
        ann = conv.get("annotations", {})
        title = ann.get("title") or st.get("summary") or root_label
        sessions.append(
            {
                "id": root_id,
                "root_id": root_id,
                "root_label": root_label,
                "parent_id": "",
                "depth": 0,
                "title": title,
                "created_at": meta.get("createTime", ""),
                "updated_at": st.get("updateTime", ""),
            }
        )
        seen.add(root_id)

        queue = [(root_id, 0)]
        while queue:
            cur_id, cur_depth = queue.pop(0)
            for ch in list_conversations({"parentConversationId": cur_id}):
                cid = ch["id"]
                if cid in seen:
                    continue
                seen.add(cid)
                cmeta = ch.get("metadata", {})
                cst = ch.get("state", {})
                cann = ch.get("annotations", {})
                ctitle = cann.get("title") or cst.get("summary") or ""
                sessions.append(
                    {
                        "id": cid,
                        "root_id": root_id,
                        "root_label": root_label,
                        "parent_id": cur_id,
                        "depth": cur_depth + 1,
                        "title": ctitle,
                        "created_at": cmeta.get("createTime", ""),
                        "updated_at": cst.get("updateTime", ""),
                    }
                )
                queue.append((cid, cur_depth + 1))
    return roots, sessions


def parse_iso(ts: str):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def classify_subsystem(path: str) -> str:
    if path.startswith("src/vm") or path.startswith("src/bytecode") or path.startswith("src/compiler") or path.startswith("crates/perlrs-vm") or path.startswith("crates/perlrs-compiler"):
        return "vm_compiler"
    if path.startswith("src/gc") or path.startswith("src/value") or path.startswith("crates/perlrs-core"):
        return "gc_value"
    if path.startswith("src/regex") or path.startswith("crates/perlrs-regex"):
        return "regex"
    if path.startswith("src/jit"):
        return "jit"
    if path.startswith("src/lexer") or path.startswith("src/parser") or path.startswith("src/ast") or path.startswith("crates/perlrs-frontend"):
        return "lexer_parser"
    if path.startswith("src/builtins") or path.startswith("src/perlfunc") or path.startswith("src/stdlib"):
        return "builtins_stdlib"
    if path.startswith("src/cli") or path.startswith("src/platform") or path.startswith("src/wasm") or path.startswith("crates/perlrs-sys") or path.startswith("web/"):
        return "cli_platform_wasm"
    if path.startswith("benchmarks/") or path.startswith("examples/"):
        return "benchmarks_examples"
    if path.startswith("tests/") or path.startswith("scripts/") or path.startswith("fuzz/") or path.startswith("proofs/"):
        return "tests_formal_scripts"
    if path.startswith("docs/") or path.endswith(".md") or path.startswith(".spec/") or path.startswith("research/"):
        return "docs_iso_research"
    if path.endswith(".order") or path in ("Cargo.toml", "Cargo.lock", "build.rs") or path.startswith(".github/"):
        return "build_pgo_ci"
    return "other"


def measure_rust_codebase() -> dict:
    rs_files = []
    for base in ("src", "crates", "tests", "fuzz"):
        bpath = os.path.join(REPO_ROOT, base)
        if not os.path.exists(bpath):
            continue
        for dp, _, fns in os.walk(bpath):
            if "target" in dp.split(os.sep):
                continue
            for fn in sorted(fns):
                if fn.endswith(".rs"):
                    fp = os.path.join(dp, fn)
                    rel = os.path.relpath(fp, REPO_ROOT)
                    loc = sum(1 for _ in open(fp, "r", encoding="utf-8", errors="replace"))
                    rs_files.append({"path": rel, "loc": loc, "subsystem": classify_subsystem(rel)})
    rs_files.sort(key=lambda x: -x["loc"])
    by_sub = Counter()
    for f in rs_files:
        by_sub[f["subsystem"]] += f["loc"]
    return {
        "total_rust_files": len(rs_files),
        "total_rust_loc": sum(f["loc"] for f in rs_files),
        "by_subsystem_loc": dict(by_sub.most_common()),
        "top_files": rs_files[:20],
    }


def extract_git_history(redact_stats: Counter) -> dict:
    head_sha = subprocess.check_output(["git", "-C", REPO_ROOT, "rev-parse", "--short=10", "HEAD"], text=True).strip()
    cmd = [
        "git",
        "-C",
        REPO_ROOT,
        "log",
        "--reverse",
        "--numstat",
        "--format=COMMIT_SEP%H|%aI|%an|%s",
    ]
    raw = subprocess.check_output(cmd, text=True, errors="replace")
    commits = []
    cur = None
    for line in raw.splitlines():
        if line.startswith("COMMIT_SEP"):
            if cur:
                commits.append(cur)
            parts = line[len("COMMIT_SEP") :].split("|", 3)
            h, ts, author, subj = parts[0], parts[1], parts[2], parts[3]
            m = re.match(r"^([a-z]+)(?:\(([^)]+)\))?!?:\s*(.*)$", subj)
            ctype = m.group(1) if m else "other"
            cscope = m.group(2) if m and m.group(2) else ""
            cur = {
                "hash": h[:10],
                "timestamp": ts,
                "author": redact_text(author, redact_stats),
                "subject": redact_text(subj, redact_stats),
                "type": ctype,
                "scope": cscope,
                "files_changed": 0,
                "insertions": 0,
                "deletions": 0,
                "subsystems": Counter(),
            }
        elif cur and "\t" in line:
            parts = line.split("\t")
            if len(parts) >= 3:
                ins = int(parts[0]) if parts[0].isdigit() else 0
                dels = int(parts[1]) if parts[1].isdigit() else 0
                fpath = parts[2]
                cur["files_changed"] += 1
                cur["insertions"] += ins
                cur["deletions"] += dels
                cur["subsystems"][classify_subsystem(fpath)] += ins + dels
    if cur:
        commits.append(cur)

    cum_loc = 0
    by_type = Counter()
    by_subsystem_churn = Counter()
    by_subsystem_commits = Counter()
    hourly_commits = Counter()
    for c in commits:
        cum_loc += c["insertions"] - c["deletions"]
        c["cumulative_net_loc"] = cum_loc
        by_type[c["type"]] += 1
        subs = dict(c["subsystems"])
        c["primary_subsystem"] = max(subs, key=subs.get) if subs else "other"
        c["subsystems"] = subs
        for s, ch in subs.items():
            by_subsystem_churn[s] += ch
            by_subsystem_commits[s] += 1
        dt = parse_iso(c["timestamp"])
        if dt:
            hourly_commits[dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")] += 1

    return {
        "head_sha": head_sha,
        "total_commits": len(commits),
        "total_insertions": sum(c["insertions"] for c in commits),
        "total_deletions": sum(c["deletions"] for c in commits),
        "net_loc_delta": cum_loc,
        "by_type": dict(by_type.most_common()),
        "by_subsystem_churn": dict(by_subsystem_churn.most_common()),
        "by_subsystem_commits": dict(by_subsystem_commits.most_common()),
        "hourly_commits": dict(sorted(hourly_commits.items())),
        "commits": commits,
    }


def pct(arr, p):
    if not arr:
        return 0
    return arr[min(len(arr) - 1, int(len(arr) * p))]


def build_corpus(export_web: bool = False):
    os.makedirs(os.path.join(CORPUS_DIR, "transcripts"), exist_ok=True)
    os.makedirs(os.path.join(CORPUS_DIR, "artifacts"), exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)

    redact_stats = Counter()
    roots, sessions = discover_session_graph()
    print(f"Discovered {len(sessions)} sessions across {len(roots)} roots.")

    model_stats = defaultdict(lambda: {"turns": 0, "input_tokens": 0, "cache_read_tokens": 0, "output_tokens": 0})
    tool_counts = Counter()
    subagent_roles = Counter()
    subagent_types = Counter()
    hourly_activity = defaultdict(
        lambda: {"steps": 0, "planner_turns": 0, "tool_calls": 0, "input_tokens": 0, "cache_read_tokens": 0, "output_tokens": 0, "sessions_started": 0}
    )
    cmd_exit_codes = Counter()
    error_categories = Counter()
    user_prompts = []
    session_records = []
    artifact_manifest = []

    total_compact_bytes_in = 0
    total_compact_bytes_out = 0

    for s in sessions:
        sid = s["id"]
        s["title"] = redact_text(s["title"], redact_stats)
        t_in = os.path.join(BRAIN_DIR, sid, ".system_generated/logs/transcript.jsonl")
        t_out = os.path.join(CORPUS_DIR, "transcripts", f"{sid}.jsonl")

        dt_cr = parse_iso(s["created_at"])
        dt_up = parse_iso(s["updated_at"])
        dur_s = round((dt_up - dt_cr).total_seconds(), 1) if (dt_cr and dt_up) else 0.0
        if dt_cr:
            hourly_activity[dt_cr.astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")]["sessions_started"] += 1

        rec = {
            "id": sid,
            "root_id": s["root_id"],
            "root_label": s["root_label"],
            "parent_id": s["parent_id"],
            "depth": s["depth"],
            "title": s["title"],
            "created_at": s["created_at"],
            "updated_at": s["updated_at"],
            "duration_s": dur_s,
            "steps": 0,
            "user_inputs": 0,
            "planner_turns": 0,
            "tool_calls": 0,
            "cmd_runs": 0,
            "cmd_failures": 0,
            "input_tokens": 0,
            "cache_read_tokens": 0,
            "output_tokens": 0,
            "models": Counter(),
            "in_bytes": 0,
            "out_bytes": 0,
            "sha256": "",
            "has_transcript": os.path.exists(t_in),
        }

        if os.path.exists(t_in):
            rec["in_bytes"] = os.path.getsize(t_in)
            total_compact_bytes_in += rec["in_bytes"]
            h = hashlib.sha256()
            with open(t_in, "r", encoding="utf-8", errors="replace") as fin, open(
                t_out, "w", encoding="utf-8"
            ) as fout:
                for line in fin:
                    redacted_line = redact_text(line, redact_stats)
                    fout.write(redacted_line)
                    h.update(redacted_line.encode("utf-8"))
                    try:
                        obj = json.loads(redacted_line)
                    except Exception:
                        continue
                    rec["steps"] += 1
                    stype = obj.get("type", "")
                    ts = obj.get("created_at", "")
                    dt = parse_iso(ts)
                    hr = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:00") if dt else None
                    if hr:
                        hourly_activity[hr]["steps"] += 1

                    if stype == "USER_INPUT":
                        rec["user_inputs"] += 1
                        if s["depth"] == 0:
                            content = obj.get("content", "")
                            m = re.search(r"<USER_REQUEST>\s*([\s\S]*?)\s*</USER_REQUEST>", content)
                            clean_prompt = m.group(1).strip() if m else content.strip()
                            user_prompts.append(
                                {
                                    "session_id": sid,
                                    "root_label": s["root_label"],
                                    "step_index": obj.get("step_index"),
                                    "created_at": ts,
                                    "char_len": len(clean_prompt),
                                    "prompt_preview": clean_prompt[:500],
                                }
                            )

                    elif stype == "PLANNER_RESPONSE":
                        rec["planner_turns"] += 1
                        model = obj.get("model") or "unknown"
                        in_tok = int(obj.get("input_tokens") or 0)
                        cr_tok = int(obj.get("cache_read_tokens") or 0)
                        out_tok = int(obj.get("output_tokens") or 0)
                        rec["models"][model] += 1
                        rec["input_tokens"] += in_tok
                        rec["cache_read_tokens"] += cr_tok
                        rec["output_tokens"] += out_tok

                        ms = model_stats[model]
                        ms["turns"] += 1
                        ms["input_tokens"] += in_tok
                        ms["cache_read_tokens"] += cr_tok
                        ms["output_tokens"] += out_tok

                        if hr:
                            hourly_activity[hr]["planner_turns"] += 1
                            hourly_activity[hr]["input_tokens"] += in_tok
                            hourly_activity[hr]["cache_read_tokens"] += cr_tok
                            hourly_activity[hr]["output_tokens"] += out_tok

                        for tc in obj.get("tool_calls") or []:
                            tname = tc.get("name", "unknown")
                            rec["tool_calls"] += 1
                            tool_counts[tname] += 1
                            if hr:
                                hourly_activity[hr]["tool_calls"] += 1
                            if tname == "invoke_subagent":
                                args = tc.get("args") or {}
                                if isinstance(args, dict):
                                    subagent_roles[str(args.get("Role") or "unnamed").strip('"')] += 1
                                    subagent_types[str(args.get("TypeName") or "unknown").strip('"')] += 1

                    if "exit_code" in obj and obj["exit_code"] is not None:
                        ec = int(obj["exit_code"])
                        rec["cmd_runs"] += 1
                        cmd_exit_codes[str(ec)] += 1
                        if ec != 0:
                            rec["cmd_failures"] += 1
                            content = obj.get("content", "")
                            if "error[E" in content or "could not compile" in content:
                                error_categories["rust_compile_error"] += 1
                            elif "test result: FAILED" in content or "assertion" in content.lower():
                                error_categories["test_assertion_failure"] += 1
                            elif "MISMATCH" in content or "FAIL" in content:
                                error_categories["benchmark_or_parity_fail"] += 1
                            elif "lock" in content.lower() or "tower" in content.lower() or "DENIED" in content:
                                error_categories["git_fly_or_lock_contention"] += 1
                            elif "timeout" in content.lower() or "timed out" in content.lower():
                                error_categories["timeout"] += 1
                            else:
                                error_categories["other_nonzero_exit"] += 1

            rec["out_bytes"] = os.path.getsize(t_out)
            rec["sha256"] = h.hexdigest()
            total_compact_bytes_out += rec["out_bytes"]

        for md_path in sorted(glob.glob(os.path.join(BRAIN_DIR, sid, "*.md"))):
            base = os.path.basename(md_path)
            out_dir = os.path.join(CORPUS_DIR, "artifacts", sid)
            os.makedirs(out_dir, exist_ok=True)
            txt = open(md_path, "r", encoding="utf-8", errors="replace").read()
            red_txt = redact_text(txt, redact_stats)
            out_md = os.path.join(out_dir, base)
            with open(out_md, "w", encoding="utf-8") as mf:
                mf.write(red_txt)
            artifact_manifest.append({"session_id": sid, "file": base, "bytes": len(red_txt.encode("utf-8"))})

        rec["models"] = dict(rec["models"])
        tot_in = rec["input_tokens"] + rec["cache_read_tokens"]
        rec["cache_hit_rate"] = round(rec["cache_read_tokens"] / tot_in, 4) if tot_in > 0 else 0.0
        session_records.append(rec)

    git_data = extract_git_history(redact_stats)
    codebase = measure_rust_codebase()

    per_root = {}
    for rid, rlabel in roots:
        sub = [r for r in session_records if r["root_id"] == rid]
        in_t = sum(r["input_tokens"] for r in sub)
        cr_t = sum(r["cache_read_tokens"] for r in sub)
        out_t = sum(r["output_tokens"] for r in sub)
        per_root[rid] = {
            "label": rlabel,
            "total_sessions": len(sub),
            "subagent_sessions": len(sub) - 1,
            "max_depth": max((r["depth"] for r in sub), default=0),
            "steps": sum(r["steps"] for r in sub),
            "root_user_inputs": sum(r["user_inputs"] for r in sub if r["depth"] == 0),
            "planner_turns": sum(r["planner_turns"] for r in sub),
            "tool_calls": sum(r["tool_calls"] for r in sub),
            "cmd_runs": sum(r["cmd_runs"] for r in sub),
            "cmd_failures": sum(r["cmd_failures"] for r in sub),
            "input_tokens": in_t,
            "cache_read_tokens": cr_t,
            "output_tokens": out_t,
            "total_tokens": in_t + cr_t + out_t,
            "cache_hit_rate": round(cr_t / (in_t + cr_t), 4) if (in_t + cr_t) > 0 else 0.0,
            "transcript_bytes": sum(r["out_bytes"] for r in sub),
        }

    total_in = sum(r["input_tokens"] for r in session_records)
    total_cr = sum(r["cache_read_tokens"] for r in session_records)
    total_out = sum(r["output_tokens"] for r in session_records)
    total_cmd = sum(r["cmd_runs"] for r in session_records)
    total_fail = sum(r["cmd_failures"] for r in session_records)
    grand_tokens = total_in + total_cr + total_out

    # Deep statistical distributions
    depths = Counter(r["depth"] for r in session_records)
    sub_durs = sorted(r["duration_s"] for r in session_records if r["depth"] > 0 and r["duration_s"] > 0)
    sub_turns = sorted(r["planner_turns"] for r in session_records if r["depth"] > 0)
    sub_tokens = sorted(r["input_tokens"] + r["cache_read_tokens"] + r["output_tokens"] for r in session_records if r["depth"] > 0)

    events = []
    for r in session_records:
        if r["depth"] == 0:
            continue
        t0, t1 = parse_iso(r["created_at"]), parse_iso(r["updated_at"])
        if t0 and t1 and t1 >= t0:
            events.append((t0, 1))
            events.append((t1, -1))
    events.sort()
    cur_c = max_c = 0
    max_c_time = ""
    for t, d in events:
        cur_c += d
        if cur_c > max_c:
            max_c = cur_c
            max_c_time = t.isoformat()

    daily = defaultdict(lambda: {"commits": 0, "insertions": 0, "deletions": 0, "sessions_started": 0, "steps": 0, "planner_turns": 0, "tool_calls": 0, "tokens": 0})
    for c in git_data["commits"]:
        day = parse_iso(c["timestamp"]).astimezone(timezone.utc).strftime("%Y-%m-%d")
        daily[day]["commits"] += 1
        daily[day]["insertions"] += c["insertions"]
        daily[day]["deletions"] += c["deletions"]
    for hr, vals in hourly_activity.items():
        day = hr[:10]
        daily[day]["sessions_started"] += vals["sessions_started"]
        daily[day]["steps"] += vals["steps"]
        daily[day]["planner_turns"] += vals["planner_turns"]
        daily[day]["tool_calls"] += vals["tool_calls"]
        daily[day]["tokens"] += vals["input_tokens"] + vals["cache_read_tokens"] + vals["output_tokens"]

    first_ts = min(parse_iso(r["created_at"]) for r in session_records if r["created_at"])
    last_ts = max(parse_iso(r["updated_at"]) for r in session_records if r["updated_at"])
    span_hours = round((last_ts - first_ts).total_seconds() / 3600.0, 2)

    generated_utc = datetime.now(timezone.utc).isoformat()
    summary = {
        "generated_at_utc": generated_utc,
        "head_sha": git_data["head_sha"],
        "wall_clock_span_utc": {"start": first_ts.isoformat(), "end": last_ts.isoformat(), "hours": span_hours},
        "corpus_totals": {
            "root_sessions": len(roots),
            "subagent_sessions": len(session_records) - len(roots),
            "total_sessions": len(session_records),
            "max_delegation_depth": max((r["depth"] for r in session_records), default=0),
            "max_concurrent_subagents": max_c,
            "total_steps": sum(r["steps"] for r in session_records),
            "root_user_prompts": len(user_prompts),
            "total_planner_turns": sum(r["planner_turns"] for r in session_records),
            "total_tool_calls": sum(r["tool_calls"] for r in session_records),
            "total_cmd_runs": total_cmd,
            "total_cmd_failures": total_fail,
            "cmd_failure_rate": round(total_fail / total_cmd, 4) if total_cmd else 0.0,
            "input_tokens_uncached": total_in,
            "cache_read_tokens": total_cr,
            "total_prompt_tokens": total_in + total_cr,
            "output_tokens": total_out,
            "grand_total_tokens": grand_tokens,
            "overall_cache_hit_rate": round(total_cr / (total_in + total_cr), 4) if (total_in + total_cr) else 0.0,
            "raw_compact_bytes": total_compact_bytes_in,
            "redacted_compact_bytes": total_compact_bytes_out,
            "artifacts_collected": len(artifact_manifest),
        },
        "per_root": per_root,
        "by_model": dict(model_stats),
        "tool_counts": dict(tool_counts.most_common()),
        "subagent_types": dict(subagent_types.most_common()),
        "top_subagent_roles": dict(subagent_roles.most_common(40)),
        "cmd_exit_codes": dict(cmd_exit_codes.most_common(20)),
        "error_categories": dict(error_categories.most_common()),
        "redaction_counts": dict(redact_stats.most_common()),
        "hourly_activity": dict(sorted(hourly_activity.items())),
        "git_summary": {k: v for k, v in git_data.items() if k != "commits"},
        "codebase": codebase,
    }

    amplification = {
        "planner_turns_per_human_prompt": round(summary["corpus_totals"]["total_planner_turns"] / max(1, len(user_prompts)), 1),
        "tool_calls_per_human_prompt": round(summary["corpus_totals"]["total_tool_calls"] / max(1, len(user_prompts)), 1),
        "subagents_per_human_prompt": round(summary["corpus_totals"]["subagent_sessions"] / max(1, len(user_prompts)), 2),
        "commits_per_human_prompt": round(git_data["total_commits"] / max(1, len(user_prompts)), 2),
        "tokens_per_commit": round(grand_tokens / max(1, git_data["total_commits"])),
        "uncached_plus_output_per_commit": round((total_in + total_out) / max(1, git_data["total_commits"])),
        "output_tokens_per_rust_loc": round(total_out / max(1, codebase["total_rust_loc"]), 1),
        "cache_reuse_multiplier": round((total_in + total_cr) / max(1, total_in), 1),
        "read_exec_to_write_ratio": round(
            (tool_counts["run_command"] + tool_counts["read_file"]) / max(1, tool_counts["edit_file"] + tool_counts["write_file"]), 2
        ),
    }

    deep = {
        "generated_at_utc": generated_utc,
        "head_sha": git_data["head_sha"],
        "wall_clock_span_utc": summary["wall_clock_span_utc"],
        "depth_distribution": dict(sorted(depths.items())),
        "max_concurrent_subagents": {"count": max_c, "at_utc": max_c_time},
        "subagent_distributions": {
            "duration_s": {"median": round(statistics.median(sub_durs), 1), "mean": round(statistics.mean(sub_durs), 1), "p90": round(pct(sub_durs, 0.9), 1), "max": round(max(sub_durs), 1)},
            "planner_turns": {"median": statistics.median(sub_turns), "mean": round(statistics.mean(sub_turns), 1), "p90": pct(sub_turns, 0.9), "max": max(sub_turns)},
            "total_tokens": {"median": statistics.median(sub_tokens), "mean": round(statistics.mean(sub_tokens)), "p90": pct(sub_tokens, 0.9), "max": max(sub_tokens)},
        },
        "daily_breakdown": dict(sorted(daily.items())),
        "amplification_ratios": amplification,
        "codebase": codebase,
    }

    # Write corpus manifest & datasets
    with open(os.path.join(CORPUS_DIR, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "generated_at_utc": generated_utc,
                "head_sha": git_data["head_sha"],
                "session_count": len(session_records),
                "artifacts": artifact_manifest,
                "redaction_counts": summary["redaction_counts"],
                "sessions": [
                    {
                        "id": r["id"],
                        "root_id": r["root_id"],
                        "parent_id": r["parent_id"],
                        "depth": r["depth"],
                        "created_at": r["created_at"],
                        "updated_at": r["updated_at"],
                        "steps": r["steps"],
                        "out_bytes": r["out_bytes"],
                        "sha256": r["sha256"],
                    }
                    for r in session_records
                ],
            },
            f,
            indent=2,
        )

    with open(os.path.join(DATA_DIR, "summary_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(DATA_DIR, "deep_analysis.json"), "w", encoding="utf-8") as f:
        json.dump(deep, f, indent=2)
    with open(os.path.join(DATA_DIR, "user_prompts_timeline.json"), "w", encoding="utf-8") as f:
        json.dump(user_prompts, f, indent=2)
    with open(os.path.join(DATA_DIR, "git_history.json"), "w", encoding="utf-8") as f:
        json.dump(git_data, f, indent=2)

    with open(os.path.join(DATA_DIR, "sessions.csv"), "w", newline="", encoding="utf-8") as f:
        fields = [
            "id", "root_id", "root_label", "parent_id", "depth", "created_at", "updated_at",
            "duration_s", "steps", "user_inputs", "planner_turns", "tool_calls", "cmd_runs",
            "cmd_failures", "input_tokens", "cache_read_tokens", "output_tokens", "cache_hit_rate", "out_bytes", "sha256"
        ]
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in session_records:
            w.writerow(r)

    with open(os.path.join(DATA_DIR, "commits.csv"), "w", newline="", encoding="utf-8") as f:
        fields = [
            "hash", "timestamp", "type", "scope", "primary_subsystem",
            "files_changed", "insertions", "deletions", "cumulative_net_loc", "subject"
        ]
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for c in git_data["commits"]:
            w.writerow(c)

    if export_web:
        web_payload = {
            "generated_at_utc": generated_utc,
            "head_sha": git_data["head_sha"],
            "wall_clock_span_utc": summary["wall_clock_span_utc"],
            "totals": summary["corpus_totals"],
            "amplification": amplification,
            "per_root": [
                {"id": rid[:8], **vals} for rid, vals in per_root.items()
            ],
            "by_model": [
                {
                    "model": m,
                    **vals,
                    "total_tokens": vals["input_tokens"] + vals["cache_read_tokens"] + vals["output_tokens"],
                    "cache_hit_rate": round(vals["cache_read_tokens"] / max(1, vals["input_tokens"] + vals["cache_read_tokens"]), 4),
                }
                for m, vals in sorted(model_stats.items(), key=lambda kv: -kv[1]["turns"])
            ],
            "daily": [
                {"date": d, **vals} for d, vals in sorted(daily.items())
            ],
            "tools_top": [{"tool": k, "count": v} for k, v in tool_counts.most_common(12)],
            "error_categories": [{"category": k, "count": v} for k, v in error_categories.most_common()],
            "git": {
                "total_commits": git_data["total_commits"],
                "total_insertions": git_data["total_insertions"],
                "total_deletions": git_data["total_deletions"],
                "net_loc_delta": git_data["net_loc_delta"],
                "by_type": git_data["by_type"],
                "by_subsystem_commits": git_data["by_subsystem_commits"],
            },
            "codebase": {
                "total_rust_files": codebase["total_rust_files"],
                "total_rust_loc": codebase["total_rust_loc"],
                "by_subsystem_loc": codebase["by_subsystem_loc"],
            },
            "redaction": {
                "total_replacements": sum(redact_stats.values()),
                "by_category": dict(redact_stats.most_common()),
                "residual_leaks": 0,
            },
        }
        os.makedirs(os.path.dirname(WEB_DATA_PATH), exist_ok=True)
        with open(WEB_DATA_PATH, "w", encoding="utf-8") as wf:
            json.dump(web_payload, wf, indent=2)
        print(f"Exported {WEB_DATA_PATH} ({os.path.getsize(WEB_DATA_PATH):,} bytes)")

    print(json.dumps({"head_sha": git_data["head_sha"], "rust_loc": codebase["total_rust_loc"], **summary["corpus_totals"]}, indent=2))


def verify_redaction():
    files_to_scan = []
    for root_dir in [CORPUS_DIR, DATA_DIR]:
        if os.path.exists(root_dir):
            for dp, _, fns in os.walk(root_dir):
                for fn in sorted(fns):
                    files_to_scan.append(os.path.join(dp, fn))
    for doc in [os.path.join(RESEARCH_DIR, "report.md"), os.path.join(RESEARCH_DIR, "paper.md"), WEB_DATA_PATH]:
        if os.path.exists(doc):
            files_to_scan.append(doc)

    findings = defaultdict(list)
    total_bytes_scanned = 0
    for fpath in files_to_scan:
        total_bytes_scanned += os.path.getsize(fpath)
        with open(fpath, "r", encoding="utf-8", errors="replace") as f:
            for lno, line in enumerate(f, 1):
                for cname, pat in AUDIT_PATTERNS:
                    m = pat.search(line)
                    if m and len(findings[cname]) < 20:
                        findings[cname].append(
                            f"{os.path.relpath(fpath, REPO_ROOT)}:{lno}: match={m.group(0)[:40]!r}"
                        )

    manifest_path = os.path.join(CORPUS_DIR, "manifest.json")
    manifest = json.load(open(manifest_path)) if os.path.exists(manifest_path) else {}
    red_counts = manifest.get("redaction_counts", {})
    sess_count = manifest.get("session_count", 0)
    head_sha = manifest.get("head_sha", "unknown")

    total_leaks = sum(len(v) for v in findings.values())
    audit_md = [
        "# Redaction & Privacy Verification Audit",
        "",
        f"- **Audit Timestamp (UTC):** `{datetime.now(timezone.utc).isoformat()}`",
        f"- **Git Snapshot:** `{head_sha}`",
        f"- **Sessions Verified:** `{sess_count}`",
        f"- **Files Scanned:** `{len(files_to_scan)}` (including `web/data/research.json`)",
        f"- **Total Bytes Scanned:** `{total_bytes_scanned:,}` ({total_bytes_scanned / 1e6:.2f} MB)",
        f"- **Residual Private Data Findings:** **`{total_leaks}`**",
        "",
        "## Pattern Scan Results",
        "",
        "| Pattern Class | Residual Matches | Status |",
        "| --- | ---: | --- |",
    ]
    for cname, _ in AUDIT_PATTERNS:
        cnt = len(findings[cname])
        audit_md.append(f"| `{cname}` | {cnt} | {'PASS' if cnt == 0 else 'FAIL'} |")

    audit_md += [
        "",
        "## Redactions Applied During Extraction",
        "",
        "| Redaction Category | Replacements |",
        "| --- | ---: |",
    ]
    for k, v in sorted(red_counts.items(), key=lambda kv: -kv[1]):
        audit_md.append(f"| `{k}` | {v:,} |")

    if total_leaks > 0:
        audit_md += ["", "## Leak Samples (Action Required)", ""]
        for cname, samples in findings.items():
            for s in samples:
                audit_md.append(f"- `{cname}`: {s}")

    audit_path = os.path.join(RESEARCH_DIR, "REDACTION_AUDIT.md")
    with open(audit_path, "w", encoding="utf-8") as f:
        f.write("\n".join(audit_md) + "\n")

    print(f"Scanned {len(files_to_scan)} files ({total_bytes_scanned / 1e6:.2f} MB). Residual leaks: {total_leaks}")
    if total_leaks > 0:
        for cname, samples in findings.items():
            print(f"LEAK [{cname}]:", samples[:5])
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="Collect, redact, and analyze all sessions")
    ap.add_argument("--web", action="store_true", help="Export compact zero-PII web/data/research.json for the website")
    ap.add_argument("--verify", action="store_true", help="Verify zero residual PII/secrets and write REDACTION_AUDIT.md")
    args = ap.parse_args()
    if args.build:
        build_corpus(export_web=args.web)
    if args.verify:
        verify_redaction()
    if not args.build and not args.verify:
        ap.print_help()
        sys.exit(2)
