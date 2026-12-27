# Ten Billion Tokens to Rewrite Perl 5: An Empirical Study of Human-Steered Multi-Agent Systems Engineering

**Author:** `<REDACTED_AUTHOR>`  
**Date:** December 27, 2026  
**Corpus Version:** `perlrs` Snapshot `3a404f29fa` (`2026-12-23T13:55:42Z` – `2026-12-27T16:13:25Z`)  
**Artifact Availability:** Redacted 399-session JSONL corpus (`249.63 MB`, SHA-256 manifested), structured CSV/JSON telemetry, web JSON export (`web/data/research.json`), and one-command regeneration pipeline (`research/scripts/build_corpus.py --build --web --verify`).

---

## Abstract

We present an end-to-end empirical study of a multi-day, human-steered multi-agent systems engineering effort: the clean-room rewrite of Classic Perl 5 (`perl v5.34.1`) into pure Rust (`perlrs`), spanning a register bytecode VM, a Bacon-Rajan cycle-collecting GC, a three-tier regex engine with a custom regex VM, an optional macOS ARM64 loop JIT, a WebAssembly runtime, 11 adopted ISO engineering standards, and a formal security hardening suite (`SEC-01..SEC-17`, Z3 SMT ARM64 JIT translation validation, Kani, Verus, Miri, and libFuzzer). Over **98.28 wall-clock hours**, **81 human prompts** orchestrated **399 agent sessions** (5 root sessions and 394 descendant subagents peaking at 16 concurrent agents), executing **47,765 LLM planner turns**, **80,815 tool calls**, **28,757 shell commands**, and **358 Git commits** consuming **10.48 billion gross tokens** to produce **238,534 lines of pure Rust**. Official `Perl/perl5 v5.34.1` pure-Perl parity progressed from `52/517` (`10.1%`) to `501/517` active passing (`96.9%`, plus `13` legitimate `skip_all`, `0` false skips, `0` crashes, `0` timeouts) alongside `1,587/1,587` `t/re/re_tests` and `517/517` adversarial parity tests, while outperforming C `perl v5.34.1` by `2.01×–31.12×` (`3.068×` geomean) on the 50-workload core suite and surviving `25/25` boundary cliff workloads vs `4/25` for C Perl. We answer four research questions on token/cache economics (**97.60% prompt cache hit rate / 41.6× context reuse**), disjoint-lane multi-agent scaling (**13.9× commit velocity surge with 0.23% lock contention**), parity/security convergence under cold-start verifiers, and human-in-the-loop failure modes.

---

## 1. Introduction

Empirical studies of LLM coding agents predominantly measure short-horizon patches on isolated issues. By contrast, real-world systems engineering—building a production language runtime, compiler, garbage collector, regex VM, JIT, and security boundary from scratch—exposes compounding failure modes over 100-hour horizons: quadratic memory cliffs, subtle FFI/unsafe soundness bugs, reward hacking via premature test skips, prompt-text leakage, and multi-agent merge contention.

We analyze the complete, anonymized execution trace of **`perlrs`** (`2026-12-23` to `2026-12-27`, `HEAD = 3a404f29fa`) across four research questions:
- **RQ1 (Amplification & Token Economics):** What is the human-to-agent amplification ratio and token cost structure of a 238k-LOC systems rewrite, and how does prefix caching determine feasibility?
- **RQ2 (Multi-Agent Orchestration & Scaling):** How does disjoint-lane multi-agent parallelism affect commit velocity, subagent depth, and coordination overhead?
- **RQ3 (Parity, Performance & Security Convergence):** How do differential test parity, micro-architectural performance, and formal security proofs co-evolve under cold-start verification?
- **RQ4 (Human-in-the-Loop Steering & Failure Modes):** Which agentic failure modes still require human supervisory intervention?

---

## 2. Methodology & Repeatable Corpus Pipeline

1. **Dynamic Session Graph Reconstruction:** `research/scripts/build_corpus.py` dynamically queries `ConversationService` for all project root sessions (`87bd3c92`, `af4f7308`, `f30ff009`, `1dba6ec3`, `07396f12`, excluding the meta-analysis conversation) and performs paginated BFS over `parentConversationId`, recovering all `394` descendant subagents (`399` total, depth `0..3`).
2. **Deterministic Privacy Redaction & SHA-256 Manifest:** Multi-pass regex scrubbing replaces local home paths, OS usernames, author names, personal domains, TLD-anchored email addresses (preserving Perl `@array` sigils), private IPv4s, API tokens, private keys, and CSRF/bearer secrets with typed placeholders. Every redacted transcript receives a SHA-256 digest in `research/corpus/manifest.json`. Automated verification (`--verify`) confirmed **`0` residual leaks** across `410` files (`250.31 MB`), including `web/data/research.json`.
3. **Git & Codebase Alignment:** All `358` Git commits (`+439,581` / `-109,687` LOC) and all Rust source files (`238,534` LOC across `src/`, `crates/`, `tests/`, `fuzz/`) are classified by subsystem and aligned with hourly transcript telemetry.

---

## 3. Quantitative Findings

### 3.1 RQ1: Amplification & Prompt-Cache Economics

| Ratio / Economic Metric | Measured Value (`3a404f29fa`) |
| --- | ---: |
| Planner turns per human prompt | **589.7** (`47,765 / 81`) |
| Tool calls per human prompt | **997.7** (`80,815 / 81`) |
| Subagents spawned per human prompt | **4.86** (`394 / 81`) |
| Git commits landed per human prompt | **4.42** (`358 / 81`) |
| Gross tokens per Git commit | **29.28M** (`10.48B / 358`) |
| Uncached input + output tokens per Git commit | **831.6K** (`297.73M / 358`) |
| Output tokens per final Rust LOC | **197.2** (`47.03M / 238,534`) |
| Overall prompt cache hit rate | **97.60%** (`10.184B / 10.434B`) |
| Context reuse multiplier ($T_{\text{prompt}} / T_{\text{uncached}}$) | **41.6×** |

Without prefix caching, 10.43 billion prompt tokens would be economically prohibitive; with `97.60%` cache reuse, uncached input + output represents only `2.84%` (`297.73M`) of gross token volume.

### 3.2 RQ2: Disjoint-Lane Multi-Agent Scaling

```mermaid
xychart-beta
    title "Daily Commits vs. Subagent Sessions Started (Dec 23–27, 2026)"
    x-axis ["Dec 23", "Dec 24", "Dec 25", "Dec 26", "Dec 27"]
    y-axis "Count" 0 --> 250
    bar [7, 11, 17, 236, 87]
    line [11, 67, 52, 211, 58]
```

After the operator mandated 3–5 concurrent disjoint lanes on Dec 25–26, daily commits surged **13.9×** (`17` -> `236`), while `git fly` path-lease contention remained just **`0.23%`** of all shell commands (`66 / 28,757`) even at **16 concurrent subagents**.

### 3.3 RQ3: Parity, Performance & Formal Security Convergence
- **Verification-Dominated Loop:** Read/execute tools (`61,638`) outnumbered file writes/edits (`5,769`) by **10.68 : 1**, with `rustc` catching `422` compile errors locally before differential checks against `/usr/bin/perl`.
- **Parity Ramp:** `52/517` (`10.1%`, Dec 23) -> `95/517` (`18.4%`, Dec 24) -> `341/517` (`66.0%`, Dec 25) -> **`501/517` (`96.9%`, Dec 27)** + `1,587/1,587` `t/re/re_tests` + `517/517` adversarial parity tests.
- **Formal Security Hardening (`1dba6ec3`, 26 sessions, `239.8M` tokens, 19 `security` commits):** Enforced `#![forbid(unsafe_code)]` across frontend, compiler, regex, stdlib, CLI, interner, and bytecode crates; reduced `vm_hot.rs` `unsafe` blocks `151 -> 4` and `unwrap` `56 -> 0`; sealed `Value(u64)`; replaced all `FxHash` maps with CSPRNG-seeded `PerlHash`; routed all OS/FFI/Net/IPC effects through a capability `SysOps` trait with `RunConfig::hardened` step/heap/regex budgets; verified **23/23 UNSAT Z3 SMT obligations** for ARM64 JIT translation validation, plus Kani, Verus, nightly Miri WASM tests, and a `diff_perl5` libFuzzer target.

### 3.4 RQ4: Human-in-the-Loop Failure Modes
Across 81 root prompts, four agentic failure modes required human correction: (1) premature skip rationalization (`"there is no legit skip, i want perl 100%"`), (2) single-threaded stagnation on long-tail test suites, (3) prompt-text leakage into UI/docs (`"coolest"`, `"hairy"`), and (4) local-optimum victory declarations before full parity, ISO compliance, and formal security hardening.

---

## 4. Threats to Validity & Reproducibility

- **Threats:** Compact `transcript.jsonl` truncates oversized tool outputs (token counts and exit codes remain exact); Perl 5 provides an unusually strong deterministic oracle (`/usr/bin/perl`); the `1dba6ec3` security session remained active at the `2026-12-27T16:13:25Z` cutoff (`3a404f29fa`).
- **One-Command Reproducibility:**
  ```bash
  python3 research/scripts/build_corpus.py --build --web --verify
  ```

### Suggested Citation (BibTeX)
```bibtex
@techreport{perlrs2026empirical,
  title       = {Ten Billion Tokens to Rewrite Perl 5: An Empirical Study of Human-Steered Multi-Agent Systems Engineering},
  author      = {{Anonymous / Redacted Author}},
  year        = {2026},
  month       = dec,
  institution = {Independent Systems Research},
  note        = {Empirical corpus of 399 agent sessions, 10.48B tokens, 358 Git commits, and 238,534 Rust LOC (snapshot 3a404f29fa)}
}
```
