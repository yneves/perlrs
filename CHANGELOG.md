# Changelog

All notable changes to `perlrs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-23

### Added
- From-scratch Classic Perl 5 lexer, parser, compiler, register bytecode VM, builtins, and core stdlib modules (`JSON::PP`, `Time::HiRes`, `POSIX`, `List::Util`, `Scalar::Util`, `Carp`, `Test::More`).
- 64-bit NaN-boxed `Value` representation with inline small strings, 4-entry `PerlHash::Small`, 15-byte inline hash keys (`MedKeyMap`), and arena-backed open-addressed string maps (`ArenaStrMap`).
- Immediate reference counting with deterministic `DESTROY` scheduling, generational weak references, Bacon-Rajan trial-deletion cycle collector, and closed-SCC fast collector.
- Three-tier regex engine combining `memchr::memmem` literal matching, `AnchoredClassCapture` / linear-time `regex`, and `fancy-regex` backtracking for backreferences and lookarounds.
- Optional macOS ARM64 native loop JIT (`src/jit.rs`) alongside portable bytecode execution (`PERLRS_NO_JIT=1`).
- Zero-dependency `wasm32-unknown-unknown` build (`src/platform.rs`, `src/wasm.rs`, `scripts/build-wasm.sh`, `scripts/verify-wasm.mjs`) with in-memory `STDIN`/`STDOUT`/`STDERR`, `--disasm`, `--gc-stats`, and wall-clock time support.
- Classic `perldoc.perl.org`-style interactive WebAssembly playground (`web/`) with 25 verified Perl one-liners, live at [yneves.com/perlrs](https://yneves.com/perlrs).
- Official `Perl/perl5 v5.34.1` parity harness (`scripts/parity.sh`) and 42-workload benchmark suite (`benchmarks/bench.sh --assert-2x`).
- MIT license, GitHub Actions CI (`ci.yml`), and multi-platform release automation (`release.yml`) for macOS, Linux, Windows, and WebAssembly.

### Known Limitations
- Full `Perl/perl5 v5.34.1` pure-Perl `t/` sweep is currently `52/517` passing (`t/base` `8/9`, `t/cmd` `3/5`, `t/re/re_tests` `973/1440`).
- Direct scalar mutation while an in-memory write filehandle (`open my $fh, ">", \$buf`) is open is not yet reflected on subsequent buffered writes.
- Some un-tuned out-of-benchmark patterns (`exists` checks, multi-capture `-n` regexes, conditional leaf methods, `split / /`) still have room to optimize past `2x` speedup vs C Perl.
