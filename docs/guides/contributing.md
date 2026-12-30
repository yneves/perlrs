# Contributing — repository map, verification gates, and law sync rules

Read [`docs/code/standards.md`](../code/standards.md) and
[`docs/code/form.md`](../code/form.md) before editing code, tests, or documentation.

## 1. Repository map

`perlrs` is organized as an **8-crate Rust workspace** plus self-contained suites, formal
proofs, and zero-dependency verification tooling:

```text
perlrs/
├── AGENTS.md                  Thin always-on pointer to docs/code/, docs/spec/, docs/architecture/
├── Cargo.toml                 8-crate Rust workspace (Edition 2021, MSRV 1.82, MIT)
├── SECURITY.md                Vulnerability reporting, SysOps boundaries, formal proof scope
├── src/                       Primary Rust sources (lexer, parser, compiler, vm, vm_hot, gc, regex, jit, wasm)
├── crates/
│   ├── perlrs-frontend/       #![forbid(unsafe_code)] lexer, parser, AST
│   ├── perlrs-sys/            Capability SysOps trait, platform OS layer, perlfunc_ext FFI
│   ├── perlrs-regex-vm/       #![forbid(unsafe_code)] 3-tier regex engine and Unicode 13 tables
│   ├── perlrs-core/           Sealed Value(u64), Heap/GC, bytecode, interner, opt-in jit
│   ├── perlrs-compiler/       #![forbid(unsafe_code)] AST -> register bytecode compiler
│   ├── perlrs-vm/             VM cold dispatch, builtins, stdlib
│   └── perlrs-vm-hot/         Hot register dispatch loop and inline caches
├── tests/                     unit_core, memory_leaks, portability, security, security_parity, differential
├── proofs/                    Kani harnesses, Z3 ARM64 JIT validator, Verus GC slot invariants
├── fuzz/                      libFuzzer differential fuzz target against /usr/bin/perl
├── docs/
│   ├── README.md              Documentation hub
│   ├── guides/                Operator quickstart and contributor workflow
│   ├── architecture/          ISO/IEC/IEEE 42010 viewpoints, internals, security, and ADR-01..ADR-08
│   ├── spec/                  Permanent clause register, conformance map, and ISO 704 glossary
│   ├── code/                  Authoring standards, ISO/IEC 25010 quality, form law, ISO compliance
│   ├── iso/                   Committed JSON baselines for all 11 adopted ISO standards
│   ├── design/                Web monograph design contract and variations
│   └── portability.md         23-target legacy and cross-platform deployment matrix
├── benchmarks/                Core 50, Classics 25, Hardcore 15, Oneliners 50, Boundaries 25, Stress 25
├── scripts/                   check-docs.mjs, verify-iso.sh, verify-formal.sh, verify-wasm.sh, check-targets.sh, parity.sh
└── web/                       Technical monograph, benchmark telemetry, and browser WASM workbench
```

## 2. Local verification gates

Run the relevant checks before landing changes:

```bash
# Documentation corpus form, links, clause register, and all 11 ISO baselines
node scripts/check-docs.mjs
bash scripts/verify-iso.sh

# Full Rust workspace tests (must exit 0 with zero warnings and zero ignored tests)
RUSTFLAGS="-D warnings" cargo test --workspace -- --test-threads=4

# Opt-in ARM64 JIT unit tests and hardened unwind profile
RUSTFLAGS="-D warnings" cargo test --features jit -p perlrs-core --lib -- jit
cargo build --profile hardened

# Formal verification (Miri, Kani rustc checks, Z3 ARM64 TV, Verus spec)
bash scripts/verify-formal.sh

# WebAssembly build and 51-check pure-Rust verification
./scripts/build-wasm.sh
bash scripts/verify-wasm.sh

# Cross-target compilation across all 23 targets under -D warnings
bash scripts/check-targets.sh

# Performance and official Perl 5 v5.34.1 parity gates
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x
bash scripts/parity.sh --gate
```

## 3. Law and baseline sync rules

- Keep every normative fact in its single owning document (`VM-05`) and anchor every new
  clause in [`docs/spec/register.md`](../spec/register.md) and
  [`docs/spec/conformance.md`](../spec/conformance.md).
- Keep `docs/iso/*.json` baselines monotonic against `HEAD` (`PT-03`): never drop existing
  IDs, soften normative modals, or weaken assertions.
- Keep `.fly/repo.map.fbw` synchronized when adding or moving tracked source or script
  files (`git fly map-check .fly/repo.map.fbw --repo . --strict`).
- Never commit `.perl5-tests/` or temporary scratch outputs.
- Record user-visible changes in [`CHANGELOG.md`](../../CHANGELOG.md).

## 4. Troubleshooting

- **`node scripts/check-docs.mjs` fails on `FM-08` or `FM-09`:** Wrap prose lines in
  `docs/architecture/`, `docs/spec/`, and `docs/code/` to 95 columns, and remove curly
  quotes, tabs, trailing whitespace, or consecutive blank lines.
- **`cargo test` cannot find `/usr/bin/perl`:** Install system Perl 5 so
  `tests/differential.rs` can execute its differential oracle.
- **`scripts/check-targets.sh` reports missing rustup targets:** Run
  `bash scripts/check-targets.sh --install` once, then re-run `bash scripts/check-targets.sh`.
- **`scripts/verify-iso.sh` fails on `polish-sweep` or an ISO gate:** Fix the underlying
  documentation, copy, or baseline defect directly; never waive a failing axis.

## See also

[`quickstart.md`](quickstart.md) for installation and usage,
[`../code/standards.md`](../code/standards.md) for authoring standards and `SE-01`, and
[`../code/iso-compliance.md`](../code/iso-compliance.md) for ISO compliance gates.
