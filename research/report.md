# Empirical Analysis Report: The `perlrs` (Perl 5 to Rust) Agentic Rewrite Corpus

**Snapshot Cutoff:** `2026-12-27T16:13:25Z` (Git `HEAD`: `3a404f29fa`)  
**Wall-Clock Span:** `98.28 hours` (`2026-12-23T13:55:42Z` – `2026-12-27T16:12:33Z`)  
**Regeneration Command:** `python3 research/scripts/build_corpus.py --build --web --verify`  
**Privacy Status:** Verified `0` residual PII/secret leaks across 410 files (`250.31 MB`, including `web/data/research.json`) — see [REDACTION_AUDIT.md](REDACTION_AUDIT.md).

---

## 1. Executive Summary

Over 98.28 wall-clock hours, a single human operator issued **81 prompts** across **5 root Antigravity sessions**, orchestrating **394 descendant subagent sessions** (**399 sessions total**) to design, implement, optimize, formally harden, ISO-audit, and ship **`perlrs`** — a clean-room Classic Perl 5 runtime, register bytecode VM, Bacon-Rajan cycle-collecting GC, three-tier regex engine + custom regex VM, optional macOS ARM64 loop JIT, WebAssembly workbench, and research monograph in **238,534 lines of pure Rust**.

| Metric | Value | Notes |
| --- | ---: | --- |
| **Total Sessions** | **399** | 5 root sessions + 394 descendant subagents (max depth `3`) |
| **Peak Concurrent Subagents** | **16** | Reached at `2026-12-24T06:57:50Z` |
| **Human Prompts (Root Sessions)** | **81** | 43 main rewrite/ISO, 31 examples/ideation, 5 security/formal, 1 init, 1 CI |
| **LLM Planner Turns** | **47,765** | **589.7** planner turns per human prompt |
| **Total Transcript Steps** | **133,917** | Compact JSONL corpus: `248.03 MB` raw / `249.63 MB` redacted |
| **Total Tool Calls** | **80,815** | **997.7** tool calls per human prompt (**10.68 : 1** read/exec-to-write) |
| **Shell Commands Executed** | **28,757** | `26,686` succeeded (`92.80%`), `2,071` non-zero (`7.20%`) |
| **Grand Total Tokens** | **10,481,329,986** | `10.184B` cache-read + `250.70M` uncached input + `47.03M` output |
| **Prompt Cache Hit Rate** | **97.60%** | **41.6×** context reuse multiplier |
| **Git Commits** | **358** | `+439,581` insertions / `-109,687` deletions (`+329,894` net repo delta) |
| **Final Rust Codebase** | **238,534 LOC** | Pure Rust across `src/`, `crates/`, `tests/`, and `fuzz/` |
| **Official `Perl/perl5 v5.34.1` `t/` Parity** | **501 / 517 (96.9%)** | + `13` legitimate `skip_all` (`0` false skips), `3` fail, `0` timeouts, `0` crashes |
| **Official `t/re/re_tests`** | **1,587 / 1,587 (100%)** | Expanded from `1,440 / 1,440` |
| **Adversarial 517-Test Suite** | **517 / 517 (100%)** | `395/395` differential parity exact, `15/15` WASM PASS |
| **Security & Formal Verification** | **SEC-01..17 + G1..8** | 23/23 Z3 SMT UNSAT, Kani, Verus, Miri, `SysOps`, `vm_hot` `unsafe 151→4` |
| **ISO Standards Compliance** | **11 / 11 ADOPTED** | Gated by `scripts/verify-iso.sh` + WCAG 2.2 + plain-language sweep |

---

## 2. Session Topology & Delegation Graph

```mermaid
flowchart TD
    R0["87bd3c92: Repo Init<br/>1 session | 1 prompt | 125K tok"] --> R1
    R1["af4f7308: Main Rewrite, Parity & ISO<br/>348 sessions (347 subagents, depth 3)<br/>43 prompts | 9.87B tokens"]
    R2["f30ff009: High-Perf Examples & Ideation<br/>23 sessions (22 subagents, depth 1)<br/>31 prompts | 369.3M tokens"]
    R3["1dba6ec3: Security & Formal Proofs<br/>26 sessions (25 subagents, depth 1)<br/>5 prompts | 239.8M tokens"]
    R4["07396f12: Self-Hosted CI<br/>1 session | 1 prompt | 587K tokens"]
    R1 -. "concurrent repo work" .- R2
    R1 -. "SEC-01..17 & formal proofs" .- R3
    R1 -. "CI automation" .- R4
```

### Per-Root Session Breakdown

| Root Session | Track | Sessions | Subagents | Max Depth | Root Prompts | Planner Turns | Tool Calls | Cmd Fail Rate | Total Tokens | Cache Hit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `87bd3c92` | Repo Init & Checkout | 1 | 0 | 0 | 1 | 5 | 4 | 0.00% | 124,971 | 53.56% |
| `af4f7308` | Main Perl 5 Rewrite, Parity & ISO | 348 | 347 | 3 | 43 | 44,775 | 75,387 | 6.94% | 9,871,465,686 | 97.66% |
| `f30ff009` | High-Perf Examples & Ideation | 23 | 22 | 1 | 31 | 1,774 | 3,212 | 12.73% | 369,326,687 | 96.78% |
| `1dba6ec3` | Security Hardening & Formal Proofs | 26 | 25 | 1 | 5 | 1,200 | 2,184 | 9.10% | 239,825,679 | 96.43% |
| `07396f12` | Self-Hosted CI Setup | 1 | 0 | 0 | 1 | 11 | 28 | 0.00% | 586,963 | 87.00% |
| **Total** | **All 5 Roots** | **399** | **394** | **3** | **81** | **47,765** | **80,815** | **7.20%** | **10,481,329,986** | **97.60%** |

---

## 3. Multi-Model & Token Economics

| Model ID | Planner Turns | Turn Share | Uncached Input | Cache Read Tokens | Output Tokens | Grand Total Tokens | Cache Hit Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini-4-neon-high` | 34,759 | 72.77% | 171,028,535 | 7,660,931,997 | 33,712,905 | 7,865,673,437 | 97.82% |
| `gemini-helium-high` | 9,612 | 20.12% | 60,565,856 | 1,816,297,164 | 9,053,304 | 1,885,916,324 | 96.77% |
| `gemini-4-hydrogen-tiered-high` | 3,072 | 6.43% | 17,427,271 | 674,740,161 | 3,930,202 | 696,097,634 | 97.48% |
| `claude-opus-5-5-high` | 296 | 0.62% | 1,357,515 | 27,060,218 | 229,100 | 28,646,833 | 95.22% |
| `gemini-4-carbon-high` | 26 | 0.05% | 321,692 | 4,572,195 | 101,871 | 4,995,758 | 93.43% |
| **Total** | **47,765** | **100.00%** | **250,700,869** | **10,183,601,735** | **47,027,382** | **10,481,329,986** | **97.60%** |

- **Context Reuse Multiplier:** `41.6×` (`10,434,302,604 / 250,700,869`).
- **Per-Commit Cost:** `29.28M` gross tokens (`831.6K` uncached input + output tokens) per landed commit.
- **Output-to-Code Ratio:** `197.2` output tokens per final Rust LOC (`47.03M / 238,534`).

---

## 4. Tool Usage & Failure Taxonomy

- **Top Tools (`N = 80,815`):** `run_command` (`31,467`, `38.9%`), `read_file` (`30,171`, `37.3%`), `manage_task` (`5,192`, `6.4%`), `edit_file` (`5,069`, `6.3%`), `update_focus` (`4,299`, `5.3%`), `manage_subagents` (`1,284`, `1.6%`), `send_message` (`953`, `1.2%`), `write_file` (`700`, `0.9%`), `invoke_subagent` (`386`, `0.5%`).
- **Read/Execute-to-Write Ratio:** **10.68 : 1** (`61,638 / 5,769`).
- **Failure Taxonomy (`2,071` non-zero exits out of `28,757` runs, `7.20%`):** `rust_compile_error` (`422`), `test_assertion_failure` (`134`), `benchmark_or_parity_fail` (`79`), `timeout` (`73`), `git_fly_or_lock_contention` (`66`, only `0.23%` of all commands), and `other_nonzero_exit` (`1,297`, expected diagnostic/negative probes).

---

## 5. Chronological 98-Hour Engineering Trajectory

| UTC Date | Phase | Commits | Insertions | Deletions | Sessions Started | Planner Turns | Tool Calls | Total Tokens | Key Milestones |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **2026-12-23** | Bootstrap & v0.1.0 | 7 | 38,407 | 1,028 | 11 | 1,999 | 3,695 | 500.15M | From-scratch VM, GC, JIT, WASM playground, `52/517` `t/` parity |
| **2026-12-24** | Benchmarks, Examples & v0.2–v0.4 | 11 | 91,327 | 12,413 | 67 | 8,826 | 14,211 | 2.12B | 190-workload suite, 50 one-liners, 100% `perlfunc.pod`, `189/517` `t/` |
| **2026-12-25** | Parity Rounds 1–10 & Wave 2 | 17 | 64,532 | 11,401 | 52 | 10,192 | 17,842 | 2.55B | `206` -> `364/517` active `t/`, `t/mro` `73/73`, 517-test adversarial suite |
| **2026-12-26** | Disjoint-Lane Surge & Security Plan | 236 | 177,016 | 56,342 | 211 | 21,641 | 37,018 | 4.18B | **3–5 parallel lanes**: `375` -> `501/517` `t/`, OS threads, `517/517` adversarial |
| **2026-12-27** | PGO, ISO-11 Monograph & Formal Security | 87 | 68,299 | 28,503 | 58 | 5,107 | 8,049 | 1.13B | 48B slots, PGO Band 0c, 11 ISO standards, `SEC-01..17`, Z3/Kani/Verus/Miri |
| **Total** | **98.28 Hours** | **358** | **439,581** | **109,687** | **399** | **47,765** | **80,815** | **10.48B** | **238,534 Rust LOC; 501/517 `t/`; 11 ISO; Formal Security** |

---

## 6. Reproducible Organization

Every raw transcript, artifact, structured dataset, and web export can be regenerated at any time with:
```bash
python3 research/scripts/build_corpus.py --build --web --verify
```
- `research/corpus/` (git-ignored): `399` redacted `.jsonl` transcripts (`249.63 MB`), session artifacts, and `manifest.json` with per-file SHA-256 checksums.
- `research/data/`: `summary_metrics.json`, `deep_analysis.json`, `git_history.json`, `sessions.csv`, `commits.csv`, `user_prompts_timeline.json`.
- `web/data/research.json`: zero-PII static dataset powering the interactive monograph website (`09 Empirical Study & Paper`).
- `research/REDACTION_AUDIT.md`: automated zero-leak receipt (`0` residual matches across `410` files / `250.31 MB`).
