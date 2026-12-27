# ISO Standards Compliance Registry

This directory stores the machine-verified governance, quality, architecture, terminology,
testing, usability, accessibility, risk, and documentation registries for **`perlrs`**.
See [`docs/code/iso-compliance.md`](../code/iso-compliance.md) for the Tier 0/1/2 ratchet
workflow and hard prohibitions (`PT-03`).

## Adopted Standards (11 / 11)

| Standard | Registry File | Audit Mode | Scope |
| --- | --- | --- | --- |
| **ISO 24495-1:2023 & 24495-2:2025** | [`plain-writing.json`](plain-writing.json) | Live disk scan | Plain language across docs, governance, and UI copy; zero legalese or slang |
| **ISO/IEC/IEEE 26514:2022** | [`user-docs.json`](user-docs.json) | Live disk scan | Task-oriented guides, prerequisites, verified commands, zero broken links |
| **ISO/IEC 40500:2025 (WCAG 2.2 AA)** | [`accessibility.json`](accessibility.json) | Live disk scan | Semantic HTML, `>= 4.5:1` contrast, `>= 24x24px` targets, visible focus |
| **ISO 704:2022** | [`glossary.json`](glossary.json) | Live disk scan | 17 monosemic concepts with genus + delimiting characteristic (acyclic DAG) |
| **ISO/IEC/IEEE 29119-4:2021** | [`test-design.json`](test-design.json) | Live disk scan | 24 named Rust test cases traced verbatim to `tests/*.rs` |
| **ISO/IEC/IEEE 29148:2018** | [`requirements.json`](requirements.json) | Rubric + path grounding | 14 singular, verifiable `REQ-01..REQ-14` statements |
| **ISO/IEC 25010:2023 (SQuaRE)** | [`software-quality.json`](software-quality.json) | Rubric + path grounding | All 9 product quality characteristics backed by verified workspace & benchmark metrics |
| **ISO/IEC/IEEE 42010:2022** | [`architecture.json`](architecture.json) | Rubric + path grounding | Stakeholders, viewpoints, `ADR-01..ADR-08`, correspondence rules |
| **ISO 9241-110:2020** | [`usability.json`](usability.json) | Rubric + path grounding | All 7 interaction ergonomics principles across CLI and WASM workbench |
| **ISO/IEC 23894:2023 & 42005:2025** | [`ai-safety.json`](ai-safety.json) | Rubric + path grounding | 6 AI workflow hazards with `L x I` risk math and numeric thresholds |
| **ISO 31000:2018 & 27005:2022** | [`risk.json`](risk.json) | Rubric + path grounding | `RISK-01..RISK-08` register within residual risk appetite `<= 4` |

## Verification Command

```bash
node scripts/check-docs.mjs
bash scripts/verify-iso.sh
```

`scripts/verify-iso.sh` invokes `audit.mjs iso` for every standard above (passing
`--in docs/iso/<standard>.json`), runs `polish.mjs sweep`, validates
`docs/design/manifest.json` against `web/`, and executes `node scripts/check-docs.mjs`.
It scans 100% of `perlrs` source, docs, tests, benchmarks, scripts, and web files via an
ephemeral copy that excludes the verbatim historical prompt-transcript archive `research/`
from prompt-leak scanning. It exits `0` only when every gate passes with `0` blocking
findings and `0` integrity errors.

## Related Documentation

- Documentation hub: [`docs/README.md`](../README.md)
- Architecture (ISO/IEC/IEEE 42010:2022): [`docs/architecture/overview.md`](../architecture/overview.md) · [`decisions.md`](../architecture/decisions.md)
- Code quality & governance (ISO/IEC 25010:2023): [`docs/code/standards.md`](../code/standards.md) · [`quality.md`](../code/quality.md) · [`iso-compliance.md`](../code/iso-compliance.md)
- Permanent clause register & conformance: [`docs/spec/register.md`](../spec/register.md) · [`conformance.md`](../spec/conformance.md)
- Project overview & benchmarks: [`README.md`](../../README.md) · [`benchmarks/README.md`](../../benchmarks/README.md)
