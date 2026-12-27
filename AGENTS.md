# Agent Rules

## Law

Architecture and runtime law lives in `docs/architecture/` and `docs/spec/`. Code quality
and corpus governance live in `docs/code/` ([`standards.md`](docs/code/standards.md),
[`form.md`](docs/code/form.md), [`quality.md`](docs/code/quality.md), and
[`iso-compliance.md`](docs/code/iso-compliance.md)). Read `docs/code/standards.md` before
writing code, tests, or documentation.

For any subject, open its owning document and update it in place (`VM-05`). Never paste
specification prose or ISO rubrics into code comments, rules, pull requests, or reviews:
cite permanent clause identifiers (`VM-nn`, `GC-nn`, `RE-nn`, `SE-nn`, `PT-nn`, `FM-nn`)
registered in [`docs/spec/register.md`](docs/spec/register.md) and executable test names in
`tests/`.

## Layout

Do not create folders at the repository root. A new top-level folder is the owner's
decision, not a side effect of a change.

- Put code, documentation, proofs, and tooling under the folder that owns them: `src/`,
  `crates/`, `docs/`, `tests/`, `benchmarks/`, `examples/`, `proofs/`, `fuzz/`,
  `scripts/`, `web/`.
- Do not recreate `docs/security/`; security architecture belongs in
  [`docs/architecture/security-and-sandbox.md`](docs/architecture/security-and-sandbox.md)
  and [`SECURITY.md`](SECURITY.md), while security invariants are enforced directly in
  `tests/security.rs` and `tests/security_parity.rs`.
- If a change seems to need a new root folder, stop and ask before creating it.
