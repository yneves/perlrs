# Empirical Analysis Report: The `perlrs` (Perl 5 to Rust) Agentic Rewrite Corpus

**Snapshot Cutoff:** `2026-12-27T14:05:33Z` (Git `HEAD`: `19cae7ecdf`)  
**Wall-Clock Span:** `96.15 hours` (`2026-12-23T13:55:42Z` – `2026-12-27T14:04:38Z`)  
**Privacy Status:** Verified `0` residual PII/secret leaks across 386 files (`243.95 MB`) — see [REDACTION_AUDIT.md](REDACTION_AUDIT.md).

---

## 1. Executive Summary

Over 96.15 continuous wall-clock hours, a single human operator issued **76 prompts** across **5 root Antigravity sessions**, orchestrating **374 descendant subagent sessions** (**379 sessions total**) to design, implement, optimize, benchmark, and verify **`perlrs`** — a from-scratch Classic Perl 5 runtime, register bytecode VM, Bacon-Rajan cycle-collecting GC, three-tier regex engine + custom regex VM, macOS ARM64 loop JIT, and WebAssembly playground in **232,482 lines of pure Rust**.

| Metric | Value | Notes |
| --- | ---: | --- |
| **Total Sessions** | **379** | 5 root sessions + 374 descendant subagents (max depth `3`) |
| **Peak Concurrent Subagents** | **16** | Reached at `2026-12-24T06:57:50Z` |
| **Human Prompts (Root Sessions)** | **76** | 39 main rewrite, 31 examples/ideation, 4 security, 1 repo init, 1 CI |
| **LLM Planner Turns** | **46,701** | **614.5** planner turns per human prompt |
| **Total Transcript Steps** | **130,738** | Compact JSONL corpus: `241.88 MB` raw / `243.42 MB` redacted |
| **Total Tool Calls** | **78,871** | **1,037.8** tool calls per human prompt |
| **Shell Commands Executed** | **28,293** | `26,265` succeeded (`92.83%`), `2,028` non-zero (`7.17%`) |
| **Grand Total Tokens** | **10,238,534,653** | `9.951B` cache-read + `242.07M` uncached input + `45.44M` output |
| **Prompt Cache Hit Rate** | **97.63%** | **42.1×** context reuse multiplier |
| **Git Commits** | **324** | `+407,415` insertions / `-101,350` deletions (`+306,065` net repo delta) |
| **Final Rust Codebase** | **232,482 LOC** | 34 `.rs` files across `src/`, `crates/`, and `tests/` |
| **Official `Perl/perl5 v5.34.1` `t/` Parity** | **501 / 517 (96.9%)** | + `13` legitimate `skip_all` (`0` false skips), `3` fail, `0` timeouts, `0` crashes |
| **Official `t/re/re_tests`** | **1,587 / 1,587 (100%)** | Expanded from `1,440 / 1,440` |
| **Adversarial 517-Test Suite** | **517 / 517 (100%)** | `395/395` differential parity exact, `15/15` WASM PASS |
| **Rust Unit/Integration Tests** | **225 / 225 (100%)** | `cargo test` passing |
| **Benchmark Suites (190 Workloads)** | **6 / 6 PASS** | Core 50 `>= 2×` faster & lighter RSS; Boundaries `25/25` vs `4/25` C Perl |

---

## 2. Session Topology & Delegation Graph

All 379 sessions belong to five root conversations in the project workspace (4 in project `6a47e68f-aa35-4e9c-9af2-fa7388e5ea91` plus the initial repository-creation session `87bd3c92`).

```mermaid
flowchart TD
    R0["87bd3c92: Repo Init<br/>1 session | 1 prompt | 125K tok"] --> R1
    R1["af4f7308: Main Rewrite & Parity<br/>344 sessions (343 subagents, depth 3)<br/>39 prompts | 9.82B tokens"]
    R2["f30ff009: High-Perf Examples & Ideation<br/>23 sessions (22 subagents, depth 1)<br/>31 prompts | 369.3M tokens"]
    R3["1dba6ec3: Security & Formal Proof<br/>10 sessions (9 subagents, depth 1)<br/>4 prompts | 53.1M tokens"]
    R4["07396f12: Self-Hosted CI<br/>1 session | 1 prompt | 587K tokens"]
    R1 -. "concurrent repo work" .- R2
    R1 -. "security master plan" .- R3
    R1 -. "CI automation" .- R4
```

### Per-Root Session Breakdown

| Root Session | Role | Sessions | Subagents | Max Depth | Root Prompts | Planner Turns | Tool Calls | Cmd Fail Rate | Total Tokens | Cache Hit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `87bd3c92` | Repo Init & Checkout | 1 | 0 | 0 | 1 | 5 | 4 | 0.00% | 124,971 | 53.56% |
| `af4f7308` | Main Perl 5 Rewrite | 344 | 343 | 3 | 39 | 44,579 | 75,041 | 6.95% | 9,815,440,584 | 97.68% |
| `f30ff009` | High-Perf Examples & Spin-offs | 23 | 22 | 1 | 31 | 1,774 | 3,212 | 12.73% | 369,326,687 | 96.78% |
| `1dba6ec3` | Security & Formal Proof | 10 | 9 | 1 | 4 | 332 | 586 | 7.82% | 53,055,448 | 94.39% |
| `07396f12` | Self-Hosted CI Setup | 1 | 0 | 0 | 1 | 11 | 28 | 0.00% | 586,963 | 87.00% |
| **Total** | **All 5 Roots** | **379** | **374** | **3** | **76** | **46,701** | **78,871** | **7.17%** | **10,238,534,653** | **97.63%** |

### Subagent Distribution & Concurrency

- **Depth distribution:** Depth `0` (roots): `5`; Depth `1` (direct workers/verifiers/researchers): `353`; Depth `2` (teamwork orchestrators): `2`; Depth `3` (nested teamwork implementers/reviewers/testers): `19`.
- **Subagent types (`invoke_subagent` calls, `N = 366`):** `self` (`246`, `67.2%`), `research` (`96`, `26.2%`), `teamwork_*` specialized roles (`22`, `6.0%`: 8 implementers, 4 test writers, 3 reviewers, 2 challengers, 1 orchestrator, 1 spec miner, 1 spec reviewer, 1 interviewer, 1 teamwork root), and `browser` (`2`, `0.5%`).
- **Per-subagent resource distributions (`N = 374`):**
  - **Duration:** median `595.9 s` (`9.9 min`), mean `1,400.3 s` (`23.3 min`), p90 `1,712.5 s` (`28.5 min`), max `28,742.2 s` (`7.98 hr`, long-lived teamwork orchestrator).
  - **Planner turns:** median `54`, mean `65.1`, p90 `114`, max `1,116`.
  - **Total tokens:** median `5.78M`, mean `10.18M`, p90 `20.71M`, max `297.02M` (`79392f3e`, depth-3 teamwork implementer).

---

## 3. Multi-Model & Token Economics

Five distinct model configurations participated in the rewrite, combining primary coding/orchestration models with secondary cross-model verification and optimization specialists.

| Model ID | Planner Turns | Turn Share | Uncached Input | Cache Read Tokens | Output Tokens | Grand Total Tokens | Cache Hit Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini-4-neon-high` | 33,880 | 72.55% | 164,678,658 | 7,477,984,097 | 32,347,987 | 7,675,010,742 | 97.85% |
| `gemini-helium-high` | 9,442 | 20.22% | 58,395,103 | 1,767,086,553 | 8,843,966 | 1,834,325,622 | 96.80% |
| `gemini-4-hydrogen-tiered-high` | 3,057 | 6.55% | 17,317,926 | 674,317,470 | 3,920,302 | 695,555,698 | 97.50% |
| `claude-opus-5-5-high` | 296 | 0.63% | 1,357,515 | 27,060,218 | 229,100 | 28,646,833 | 95.22% |
| `gemini-4-carbon-high` | 26 | 0.06% | 321,692 | 4,572,195 | 101,871 | 4,995,758 | 93.43% |
| **Total** | **46,701** | **100.00%** | **242,070,894** | **9,951,020,533** | **45,443,226** | **10,238,534,653** | **97.63%** |

### Efficiency & Amplification Ratios
- **Context Reuse Multiplier:** `10,193,091,427 / 242,070,894 = 42.1×`. Without prefix caching, prompt volume would have exceeded 10.19 billion uncached tokens; with `97.63%` cache reuse, uncached input + output totals `287.51M` tokens (`2.81%` of gross volume).
- **Output-to-Code Ratio:** `45,443,226` output tokens produced `306,065` net repository lines (`148.5` output tokens per net LOC, or `195.5` output tokens per final Rust LOC across `232,482` Rust LOC — reflecting extensive reasoning, diffs, verification reports, and iterative refactoring).
- **Tokens per Commit:** `31.60M` gross tokens (`887K` uncached+output tokens) per landed commit.

---

## 4. Tool Usage & Failure/Recovery Telemetry

### Tool Distribution (`N = 78,871`)

| Tool | Calls | Share | Operational Role |
| --- | ---: | ---: | --- |
| `run_command` | 30,917 | 39.20% | Compilation, `cargo test`, `perl` differential checks, benchmarks, `git fly` |
| `read_file` | 29,351 | 37.21% | Source inspection, test log reading, Perl 5 `.t` analysis |
| `manage_task` | 5,111 | 6.48% | Background build/test task lifecycle management |
| `edit_file` | 4,892 | 6.20% | Surgical multi-hunk code edits |
| `update_focus` | 4,198 | 5.32% | Live progress instrumentation |
| `manage_subagents` | 1,215 | 1.54% | Subagent lifecycle & cleanup |
| `send_message` | 923 | 1.17% | Inter-agent coordination & verifier handoffs |
| `write_file` | 660 | 0.84% | New modules, benchmarks, test suites, artifacts |
| `update_steps` | 368 | 0.47% | Structured phase checklists |
| `invoke_subagent` | 366 | 0.46% | Worker, researcher, and cold-start verifier spawning |
| `schedule` | 233 | 0.30% | Async timers / watchdogs |
| `swarm` | 196 | 0.25% | Shared-board multi-agent coordination |
| `exit_plan_mode` / `enter_plan_mode` | 373 | 0.47% | Explicit plan gating |
| Other (`search_web`, `webview_browser`, `ask_question`, etc.) | 68 | 0.09% | Web research, browser QA, user clarification |

**Read/Execute-to-Write Ratio:** `60,268` read/command calls vs `5,552` file-mutation calls (**10.86 : 1**), demonstrating a verification-heavy engineering loop rather than blind code generation.

### Shell Command Exit Codes & Failure Taxonomy (`N = 28,293` runs)

- **Success (`exit 0`):** `26,265` (`92.83%`)
- **Non-zero exits:** `2,028` (`7.17%`) — primarily `exit 1` (`1,081`), `exit 101` (`510`, Rust `cargo` compile/test failure), `exit 255` (`321`, Perl `die`/test harness failure), `exit 2` (`74`), `exit 127`/`128` (`21`), signals `134`/`139` (`5` aborts/segfaults during JIT/unsafe debugging).
- **Categorized failure root causes (`2,028` non-zero runs):**
  1. `rust_compile_error`: `408` (`20.1%`) — borrow-checker, type, and syntax errors caught by `rustc`.
  2. `test_assertion_failure`: `125` (`6.2%`) — `cargo test` assertion failures.
  3. `benchmark_or_parity_fail`: `76` (`3.7%`) — differential `stdout`/exit-code mismatches or `< 2×` benchmark regressions.
  4. `timeout`: `73` (`3.6%`) — infinite loops or ReDoS regressions caught by harness guardrails.
  5. `git_fly_or_lock_contention`: `65` (`3.2%`) — multi-agent zone-lock contention or clearance waits.
  6. `other_nonzero_exit`: `1,281` (`63.2%`) — expected negative probes (`grep` no-match, Perl syntax-error differential checks, `diff` non-empty).

---

## 5. Human-in-the-Loop Steering Taxonomy (`N = 76` Root Prompts)

Analysis of all 76 redacted human prompts in [user_prompts_timeline.json](data/user_prompts_timeline.json) reveals six distinct supervisory patterns:

1. **Goal Escalation & Bar-Raising (18 prompts):** Moving from initial exploration (`"build a perl runner thats better than the original"`) -> `2×` speed & lighter RSS -> public WASM playground -> `"literally 100%"` Perl 5 parity -> `"i don't want to lose any benchmarks to classic perl"` -> `517/517` adversarial stress suite -> ISO standards adoption.
2. **Release, Commit & Operational Triggers (17 prompts):** Short approval/shipping directives (`"commit and push"`, `"approved"`, `"ship"`, `"proceed with recommendeds"`, `"retry"`).
3. **Exploratory Architecture & Spin-Off Ideation (19 prompts, primarily in `f30ff009`):** Exploring zero-dependency Perl web servers (`"taste from 2000 with 2030 performance"`), typed scripting language concepts (`taut`), opt-in formal proofs, and follow-on rewrite candidates (`ghustscript`).
4. **Orchestration & Parallelism Nudges (4 prompts):** Explicitly pushing the coordinator out of single-threaded execution (`"use as much agents as possible"`, `"send much more agents into the problem... work in disjoint lanes"`, `"why just one agent? keep always 3-5 agents working"`).
5. **Anti-Rationalization & Quality-Gate Enforcement (4 prompts):** Directly rejecting shortcuts (`"FYI -- there is no legit skip, i want perl 100%"`, `"prove to me its 100% compatible... not just the easy ones"`, `"we're losing on a few of those, turn it around"`).
6. **Copy Hygiene & Prompt-Leak Correction (2 prompts):** Catching raw prompt vocabulary leaking into UI/docs (`"\"COOLEST ONE-LINERS\" doing it again... using prompts as text"`, `"review all the text in the repo, remove \"hairy\", use proper vocabulary"`).

---

## 6. Chronological 96-Hour Engineering Trajectory

| UTC Date | Phase | Commits | Insertions | Deletions | Sessions Started | Planner Turns | Tool Calls | Total Tokens | Key Milestones |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **2026-12-23** | Bootstrap & v0.1.0 | 7 | 38,407 | 1,028 | 11 | 1,999 | 3,695 | 500.15M | From-scratch VM, GC, JIT, WASM playground, `52/517` `t/` parity |
| **2026-12-24** | Benchmarks, Examples & v0.2–v0.4 | 11 | 91,327 | 12,413 | 67 | 8,826 | 14,211 | 2.12B | 190-workload benchmark suite, 50 one-liners, 100% `perlfunc.pod`, `189/517` `t/` |
| **2026-12-25** | Parity Rounds 1–10 & Wave 2 | 17 | 64,532 | 11,401 | 52 | 10,192 | 17,842 | 2.55B | `206` -> `364/517` active `t/`, `t/mro` `73/73`, 517-test adversarial suite |
| **2026-12-26** | Disjoint-Lane Surge & Security Plan | 236 | 177,016 | 56,342 | 211 | 21,641 | 37,018 | 4.18B | **3–5 parallel lanes**: `375` -> `501/517` `t/`, OS threads, `517/517` adversarial, 77KB Security Master Plan |
| **2026-12-27** | Micro-Arch & PGO Polish (to 14:05Z) | 53 | 36,133 | 20,166 | 38 | 4,043 | 6,105 | 885.34M | 48B GC slots, SIMD `fast_split_lit_to_array`, Mach-O PGO Band 0c, self-hosted CI |
| **Total** | **96.15 Hours** | **324** | **407,415** | **101,350** | **379** | **46,701** | **78,871** | **10.24B** | **232,482 Rust LOC; 501/517 `t/`; 6/6 bench suites** |

*Note the regime shift on Dec 26:* following the human parallelism nudge (`"keep always 3-5 agents working"`), daily commit velocity surged **13.9×** (from `17` commits on Dec 25 to `236` commits on Dec 26) and sessions started jumped **4.1×** (from `52` to `211`), using disjoint-lane `git fly` coordination.

---

## 7. Codebase & Subsystem Breakdown (`HEAD = 19cae7ecdf`)

### Final Rust Footprint (`232,482` LOC across 34 `.rs` files)

| File / Subsystem | Final LOC | Share of Rust | Git Commits Touching | Cumulative Churn (Ins+Del) |
| --- | ---: | ---: | ---: | ---: |
| `src/vm.rs` + `src/vm_hot.rs` + `src/compiler.rs` + `src/bytecode.rs` | 94,452 | 40.6% | 168 | 205,684 |
| `src/regex_engine.rs` + `src/regex_vm.rs` + `crates/perlrs-regex-vm/` | 43,798 | 18.8% | 72 | 65,396 |
| `src/builtins.rs` + `src/stdlib.rs` + `src/perlfunc_ext.rs` | 40,861 | 17.6% | 92 | 57,943 |
| `src/parser.rs` + `src/lexer.rs` + `src/ast.rs` | 29,313 | 12.6% | 86 | 47,153 |
| `src/gc.rs` + `src/value.rs` + `src/intern.rs` | 9,878 | 4.2% | 46 | 13,606 |
| `src/cli.rs` + `src/platform.rs` + `src/wasm.rs` | 5,779 | 2.5% | 61 | 12,066 |
| `tests/*.rs` (`differential`, `security`, `unit_core`, `memory_leaks`) | 5,559 | 2.4% | 44 | 10,964 |
| `src/jit.rs` | 2,569 | 1.1% | 12 | 3,155 |
| Workspace crate shims & entrypoints | 273 | 0.1% | — | — |
| **Total Rust** | **232,482** | **100.0%** | **324 total** | **508,765 repo churn** |

### Commit Type Distribution (`N = 324`)
- `fix`: `131` (`40.4%`)
- `feat`: `59` (`18.2%`)
- `perf`: `53` (`16.4%`)
- `chore` / `test` / `other` / subsystem-prefixed: `81` (`25.0%`)

---

## 8. Corpus Deliverables & Reproducibility

All raw redacted transcripts, structured datasets, and verification scripts are organized under `research/`:
- `research/corpus/transcripts/` (git-ignored, `379` redacted `.jsonl` files, `243.42 MB`) + `research/corpus/manifest.json` + `research/corpus/artifacts/`.
- `research/data/summary_metrics.json`, `research/data/deep_analysis.json`, `research/data/sessions.csv`, `research/data/commits.csv`, `research/data/git_history.json`, `research/data/user_prompts_timeline.json`.
- `research/scripts/build_corpus.py`: deterministic extraction, multi-pass redaction, and `--verify` leak scanner.
- `research/REDACTION_AUDIT.md`: automated zero-leak verification receipt (`174,862` redactions applied, `0` residual leaks).
- `research/paper.md`: publication-ready IMRaD technical paper synthesizing these empirical findings.
