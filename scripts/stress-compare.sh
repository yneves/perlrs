#!/usr/bin/env bash
# Backwards-compatible wrapper; stress suite now lives under benchmarks/stress/
exec "$(cd "$(dirname "$0")/.." && pwd)/benchmarks/stress/run.sh" "$@"
