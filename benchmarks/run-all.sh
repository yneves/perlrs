#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SUITE="${1:-all}"
shift || true

run_micro() {
    echo ">>> [1/6] Core 50-Workload Micro/Macro Suite (benchmarks/bench.sh)"
    bash "$ROOT/benchmarks/bench.sh" "$@"
    echo ""
}

run_classics() {
    echo ">>> [2/6] Classic Perl 5 Benchmarks (benchmarks/classics/run.sh)"
    bash "$ROOT/benchmarks/classics/run.sh" "$@"
    echo ""
}

run_hardcore() {
    echo ">>> [3/6] Hardcore Pure-Perl Benchmarks (benchmarks/hardcore/run.sh)"
    bash "$ROOT/benchmarks/hardcore/run.sh" "$@"
    echo ""
}

run_oneliners() {
    echo ">>> [4/6] 50 Hardcore & Classic One-Liners (benchmarks/oneliners/run.sh)"
    bash "$ROOT/benchmarks/oneliners/run.sh" "$@"
    echo ""
}

run_boundaries() {
    echo ">>> [5/6] Boundary Stress Suite (benchmarks/boundaries/run.sh)"
    bash "$ROOT/benchmarks/boundaries/run.sh" "$@"
    echo ""
}

run_stress() {
    echo ">>> [6/6] Differential Parity Stress Suite (benchmarks/stress/run.sh)"
    bash "$ROOT/benchmarks/stress/run.sh" "$@"
    echo ""
}

case "$SUITE" in
    all)
        run_micro "$@"
        run_classics "$@"
        run_hardcore "$@"
        run_oneliners "$@"
        run_boundaries "$@"
        run_stress "$@"
        ;;
    micro)      run_micro "$@" ;;
    classics)   run_classics "$@" ;;
    hardcore)   run_hardcore "$@" ;;
    oneliners)  run_oneliners "$@" ;;
    boundaries) run_boundaries "$@" ;;
    stress)     run_stress "$@" ;;
    *)
        echo "Usage: $0 [all|micro|classics|hardcore|oneliners|boundaries|stress] [suite args...]"
        exit 2
        ;;
esac
