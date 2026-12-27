# ISO Standards Compliance Registry

This directory stores the machine-verified governance, quality, architecture, terminology, testing, usability, accessibility, risk, and documentation registries for **`perlrs`** (grounded to commit `19cae7e`).

## Adopted Standards (11 / 11)

| Standard | Registry File | Audit Mode | Scope |
| --- | --- | --- | --- |
| **ISO 24495-1:2023 & 24495-2:2025** | [`plain-writing.json`](plain-writing.json) | Live disk scan | Plain language across docs and UI copy; zero archaic legalese or slang |
| **ISO/IEC/IEEE 26514:2022** | [`user-docs.json`](user-docs.json) | Live disk scan | Task-oriented docs, prerequisites, verified commands, zero broken links |
| **ISO/IEC 40500:2025 (WCAG 2.2 AA)** | [`accessibility.json`](accessibility.json) | Live disk scan | Semantic HTML, `>= 4.5:1` contrast, `>= 24x24px` targets, visible focus |
| **ISO 704:2022** | [`glossary.json`](glossary.json) | Live disk scan | 16 monosemic concepts with genus + delimiting characteristic (acyclic DAG) |
| **ISO/IEC/IEEE 29119-4:2021** | [`test-design.json`](test-design.json) | Live disk scan | 21 named Rust test cases traced verbatim to `tests/*.rs` |
| **ISO/IEC/IEEE 29148:2018** | [`requirements.json`](requirements.json) | Rubric + path grounding | 12 singular, verifiable `REQ-01..REQ-12` statements |
| **ISO/IEC 25010:2023 (SQuaRE)** | [`software-quality.json`](software-quality.json) | Rubric + path grounding | All 9 product quality characteristics backed by `19cae7e` metrics |
| **ISO/IEC/IEEE 42010:2022** | [`architecture.json`](architecture.json) | Rubric + path grounding | Stakeholders, viewpoints, `ADR-01..ADR-06`, correspondence rules |
| **ISO 9241-110:2020** | [`usability.json`](usability.json) | Rubric + path grounding | All 7 interaction ergonomics principles across CLI and WASM workbench |
| **ISO/IEC 23894:2023 & 42005:2025** | [`ai-safety.json`](ai-safety.json) | Rubric + path grounding | 6 AI workflow hazards with `L x I` risk math and numeric thresholds |
| **ISO 31000:2018 & 27005:2022** | [`risk.json`](risk.json) | Rubric + path grounding | `RISK-01..RISK-07` register within residual risk appetite `<= 4` |

## Verification Command

```bash
bash scripts/verify-iso.sh
```

The script invokes `audit.mjs iso` for every standard above (passing `--in docs/iso/<standard>.json`), runs `polish.mjs sweep`, and validates `docs/design/manifest.json` against `web/`. It scans 100% of `perlrs` source, docs, tests, benchmarks, scripts, and web files via an ephemeral copy that excludes the verbatim historical prompt-transcript archive `research/` from prompt-leak scanning. It exits `0` only when every gate passes with `0` blocking findings and `0` integrity errors.

## Related Documentation

- Project overview and installation: [`README.md`](../../README.md)
- Benchmark suites: [`benchmarks/README.md`](../../benchmarks/README.md)
- Design variations and manifest: [`docs/design/manifest.json`](../design/manifest.json)
- Web benchmark export dataset: [`web/data/benchmarks.json`](../../web/data/benchmarks.json)
