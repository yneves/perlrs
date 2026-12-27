# Form — the shape of the corpus, and the register that holds it

A technical documentation corpus serves operators adopting `perlrs`, reviewers auditing
runtime invariants, and agents modifying the codebase without drifting from architecture
law. Unchecked documentation conventions decay silently, so
[`scripts/check-docs.mjs`](../../scripts/check-docs.mjs) enforces the mechanical subset on
every run.

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Monohierarchy and clause phases

The repository is a **monohierarchy**: every normative fact has exactly one owning document
(`VM-05`).

- `docs/architecture/` — ISO/IEC/IEEE 42010:2022 system architecture, memory/runtime
  internals, security/sandbox architecture, and `ADR-01`–`ADR-08`.
- `docs/spec/` — permanent clause register, claim-to-check conformance map, and ISO 704
  controlled glossary.
- `docs/code/` — authoring standards, ISO/IEC 25010:2023 code quality model, corpus form
  law, and ISO compliance baseline workflow.
- `docs/guides/` — operator quickstart and contributor workflow (ISO/IEC/IEEE 26514:2022).
- `docs/portability.md` — 23-target legacy and cross-platform deployment matrix.
- `docs/iso/` — committed JSON baselines for all 11 adopted ISO standards.
- `docs/design/` — web monograph design contract and visual variations.

**Clause prefixes classify by enforcement domain:**
- `VM-nn` — virtual machine, compiler, data representation, and architecture (`perlrs-core`,
  `perlrs-compiler`, `perlrs-vm`, `perlrs-vm-hot`)
- `GC-nn` — slot arena, reference counting, cycle collection, and hashes (`src/gc.rs`)
- `RE-nn` — three-tier regex engine and ReDoS/depth safety (`perlrs-regex-vm`)
- `SE-nn` — TCB boundaries, capability `SysOps`, hardened budgets, WASM ABI, and formal
  proofs (`perlrs-sys`, `src/vm.rs`, `src/wasm.rs`, `proofs/`)
- `PT-nn` — cross-target portability, parity/performance floors, and ISO compliance
- `FM-nn` — corpus form, naming, and vocabulary law (`scripts/check-docs.mjs`)

---

## 2 Mechanical corpus rules

- `FM-02` Every law document in `docs/spec/`, `docs/code/`, and `docs/architecture/` uses
  the title form `# Subject — gloss`.
- `FM-03` Numbered sections (`## 1`, `## 2`, ...) are consecutive and form the body;
  unnumbered sections are only the opener before §1 and `## See also` after the last
  numbered section.
- `FM-04` Every relative Markdown link across root docs (`README.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, `AGENTS.md`) and `docs/` resolves to an existing path in the repository.
- `FM-05` Every clause identifier cited in `docs/spec/`, `docs/code/`, or
  `docs/architecture/` appears in [`register.md`](../spec/register.md), and every
  registered identifier is unique and cited in its owning document.
- `FM-06` No law document states a stored total of clauses; `scripts/check-docs.mjs`
  recomputes totals on every run.
- `FM-08` Prose lines in law documents wrap at **95 columns**. Tables, fenced code blocks,
  headings, and lines containing an unbreakable token (`>= 30` characters, such as a URL
  or Markdown link) are exempt.
- `FM-09` Character set is ASCII plus spaced em-dash (` — `), middle dot (`·`), and simple
  arrows. No curly quotes, no tabs, no trailing whitespace, no CRLF, and no consecutive
  blank lines.
- `FM-10` One spelling per concept; code identifiers match exact source spelling inside
  backticks.

---

## See also

[`standards.md`](standards.md) for authoring invariants and naming (`FM-22`),
[`../spec/glossary.md`](../spec/glossary.md) for controlled terms and `FM-24`, and
[`../spec/register.md`](../spec/register.md) for the permanent clause register.
