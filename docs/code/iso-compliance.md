# ISO compliance — repository profile, baselines, and monotonic gates

`perlrs` binds its documentation, architecture, terminology, tests, CLI, WebAssembly
workbench, security controls, and risk register to committed JSON baselines under
`docs/iso/` validated by [`scripts/verify-iso.sh`](../../scripts/verify-iso.sh) (`PT-03`).
Law stays in its owning files (`VM-05`); never paste ISO rubrics into rules or comments.

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Adopted standards and committed baselines

All 11 adopted ISO standards apply to active `perlrs` surfaces without exemptions:

| Surface | Lens | Standard | Committed baseline |
|---|---|---|---|
| Docs, governance, and UI copy | `/audit --lens iso:plain-writing` | ISO 24495-1:2023 & 24495-2:2025 | [`plain-writing.json`](../iso/plain-writing.json) |
| Normative requirements and clauses | `/audit --lens iso:requirements` | ISO/IEC/IEEE 29148:2018 | [`requirements.json`](../iso/requirements.json) |
| Controlled terms and retired tokens | `/audit --lens iso:glossary` | ISO 704:2022 | [`glossary.json`](../iso/glossary.json) |
| Guides, `README.md`, and `CONTRIBUTING.md` | `/audit --lens iso:user-docs` | ISO/IEC/IEEE 26514:2022 | [`user-docs.json`](../iso/user-docs.json) |
| Runtime quality, memory, and parity | `/audit --lens iso:software-quality` | ISO/IEC 25010:2023 | [`software-quality.json`](../iso/software-quality.json) |
| 8-crate architecture, views, and ADRs | `/audit --lens iso:architecture` | ISO/IEC/IEEE 42010:2022 | [`architecture.json`](../iso/architecture.json) |
| Integration test techniques and trace | `/audit --lens iso:test-design` | ISO/IEC/IEEE 29119-4:2021 | [`test-design.json`](../iso/test-design.json) |
| CLI and WASM workbench ergonomics | `/audit --lens iso:usability` | ISO 9241-110:2020 | [`usability.json`](../iso/usability.json) |
| Web monograph (`web/`) WCAG 2.2 AA | `/audit --lens iso:accessibility` | ISO/IEC 40500:2025 | [`accessibility.json`](../iso/accessibility.json) |
| Multi-agent verification guardrails | `/audit --lens iso:ai-safety` | ISO/IEC 23894:2023 & 42005:2025 | [`ai-safety.json`](../iso/ai-safety.json) |
| Parser, regex, GC, JIT, IPC, WASM risks | `/audit --lens iso:risk` | ISO 31000:2018 & 27005:2022 | [`risk.json`](../iso/risk.json) |

---

## 2 Verification and monotonic ratchet workflow

- **Tier 0 (zero overhead):** Skip ISO ceremony on read-only Q&A, single-line typo fixes,
  or formatting-only changes.
- **Tier 1 (scoped surface):** When changing any surface listed in §1, update its matching
  `docs/iso/<standard>.json` baseline and verify against its prior committed version with
  `--prev`.
- **Tier 2 (multi-surface, architecture, governance, UI, or release):** Run the full suite
  `bash scripts/verify-iso.sh` (which runs all 11 ISO gates, `polish.mjs sweep`,
  `design.mjs validate`, and `node scripts/check-docs.mjs`) alongside
  `RUSTFLAGS="-D warnings" cargo test --workspace`.
- **Monotonic `--prev` ratchet (`PT-03`):** Every edit to `docs/iso/*.json` must preserve
  existing IDs, requirements, clauses, glossary terms, test cases, ADRs, and risk entries
  when checked with `audit.mjs iso --prev <baseline-from-HEAD>` unless an explicit,
  documented disposition is accepted.

---

## 3 Hard prohibitions

- Never commit an unedited scaffold (`"scaffold": true`) or placeholder text (`TBD`,
  `TODO`) inside `docs/iso/`.
- Never soften normative obligations (`MUST`, `SHALL`) or silently drop requirements,
  glossary concepts, test cases, ADRs, or risk register entries to bypass a failure.
- Never waive failing quality or usability axes to `N/A`.
- Never create a top-level repository folder for ISO artifacts; keep JSON registries in
  `docs/iso/` and governance law in `docs/code/`.

---

## See also

[`standards.md`](standards.md) for authoring and test gates,
[`quality.md`](quality.md) for ISO/IEC 25010:2023 product quality metrics,
[`form.md`](form.md) for corpus shape rules, and
[`../iso/README.md`](../iso/README.md) for the ISO registry index.
