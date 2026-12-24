#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SUITE="${1:-all}"
shift || true

run_micro() {
    echo ">>> [1/4] Core 50-Workload Micro/Macro Suite (benchmarks/bench.sh)"
    bash "$ROOT/benchmarks/bench.sh" "$@"
    echo ""
}

run_classics() {
    echo ">>> [2/4] Iconic Classic Perl 5 Benchmarks (benchmarks/classics/run.sh)"
    bash "$ROOT/benchmarks/classics/run.sh" "$@"
    echo ""
}

run_boundaries() {
    echo ">>> [3/4] Classic Perl 5 Boundary Gauntlet (benchmarks/boundaries/run.sh)"
    bash "$ROOT/benchmarks/boundaries/run.sh" "$@"
    echo ""
}

run_stress() {
    echo ">>> [4/4] Hairy Differential Parity Stress Suite (benchmarks/stress/run.sh)"
    bash "$ROOT/benchmarks/stress/run.sh" "$@"
    echo ""
}

case "$SUITE" in
    all)
        run_micro "$@"
        run_classics "$@"
        run_boundaries "$@"
        run_stress "$@"
        ;;
    micro)      run_micro "$@" ;;
    classics)   run_classics "$@" ;;
    boundaries) run_boundaries "$@" ;;
    stress)     run_stress "$@" ;;
    *)
        echo "Usage: $0 [all|micro|classics|boundaries|stress] [suite args...]"
        exit 2
        ;;
esac
