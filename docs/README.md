# perlrs Documentation

Every fact in this documentation tree has one owning home (`VM-05`). **Guides** onboard
operators and contributors. **Architecture** describes the runtime under ISO/IEC/IEEE
42010:2022. **Spec** holds the permanent clause register, conformance map, and ISO 704
glossary. **Code** governs engineering standards, ISO/IEC 25010:2023 quality metrics, and
corpus form checked mechanically by `node scripts/check-docs.mjs`.

## Guides (`docs/guides/`)

| Document | Covers |
|---|---|
| [`guides/quickstart.md`](guides/quickstart.md) | Install `perlrs`, run one-liners, hardened sandboxing, `--gc-stats`, `--disasm`, and WASM |
| [`guides/contributing.md`](guides/contributing.md) | Repository map, local verification gates, parity and benchmark runs, law sync rules |
| [`guides/hardening-playbook.md`](guides/hardening-playbook.md) | End-to-end security, formal-proof, performance, portability, and differential conformance workflow |
| [`portability.md`](portability.md) | 23 verified OS/architecture targets, static `musl` Linux, big-endian, BSD, Solaris, Windows, WASI |
| [`../SECURITY.md`](../SECURITY.md) | Vulnerability reporting, capability `SysOps` sandbox boundaries, formal verification scope |

## Architecture (`docs/architecture/` — ISO/IEC/IEEE 42010:2022)

| Document | Subject |
|---|---|
| [`architecture/overview.md`](architecture/overview.md) | Stakeholders, concerns, 4 viewpoints, 8-crate DAG, execution pipeline, PGO Mach-O layout |
| [`architecture/memory-and-runtime.md`](architecture/memory-and-runtime.md) | Sealed 64-bit NaN-boxed `Value`, `48 B` slot arena, cycle GC, register VM, opt-in ARM64 JIT |
| [`architecture/security-and-sandbox.md`](architecture/security-and-sandbox.md) | Capability `SysOps`, `SysOpsIoHost`, TCB isolation, regex ReDoS caps, WASM ABI, formal proofs |
| [`architecture/decisions.md`](architecture/decisions.md) | `ADR-01` through `ADR-08` with rationale, rejected alternatives, and numeric reversal triggers |

## Specification & Conformance (`docs/spec/`)

| Document | Subject |
|---|---|
| [`spec/register.md`](spec/register.md) | Permanent clause register (`VM`, `GC`, `RE`, `SE`, `PT`, `FM`) checked by `scripts/check-docs.mjs` |
| [`spec/conformance.md`](spec/conformance.md) | Claim-to-check matrix anchoring every clause to its owning document and executable check |
| [`spec/glossary.md`](spec/glossary.md) | ISO 704:2022 controlled terminology and forbidden retired vocabulary (`FM-24`) |

## Code Quality & Governance (`docs/code/`)

| Document | Subject |
|---|---|
| [`code/standards.md`](code/standards.md) | Authoring invariants, `#![forbid(unsafe_code)]`, `unsafe` budgets, naming (`FM-22`), test layers |
| [`code/quality.md`](code/quality.md) | ISO/IEC 25010:2023 quality model, workspace metrics, MSRV `1.82`, parity and leak gates |
| [`code/form.md`](code/form.md) | Monohierarchy layout and mechanical corpus rules (`FM-02`–`FM-06`, `FM-08`–`FM-10`) |
| [`code/iso-compliance.md`](code/iso-compliance.md) | Committed ISO compliance baselines (`docs/iso/*.json`) and monotonic `--prev` ratchet workflow |

## Compliance & Design Artifacts

| Artifact | Purpose |
|---|---|
| [`iso/README.md`](iso/README.md) | Machine-verified registry for all 11 adopted ISO standards (`scripts/verify-iso.sh`) |
| [`design/manifest.json`](design/manifest.json) | Web monograph layout, CLS=0, and WCAG 2.2 AA design contract |
| [`../benchmarks/README.md`](../benchmarks/README.md) | Benchmark suites, methodology, and paired speedup/RSS verification |
