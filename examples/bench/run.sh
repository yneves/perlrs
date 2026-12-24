#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PERLRS="${PERLRS_BIN:-$ROOT/target/release/perlrs}"
PERL_BIN="${PERL_BIN:-perl}"
NODE_BIN="${NODE_BIN:-node}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
LOADGEN="$ROOT/examples/bench/loadgen.mjs"

MODE="full"
CONCURRENCY=8
DURATION=3
WARMUP=0.4
NO_CACHE=0
APPS=(01-slashbbs 02-c2wiki 03-bugmill 04-planetwire 05-pastegrid)
RUNTIMES=(perlrs perlrs-nojit perl node python3)
JSON_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke) MODE="smoke"; shift ;;
    --full) MODE="full"; shift ;;
    --no-cache) NO_CACHE=1; shift ;;
    --app) APPS=("$2"); shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --warmup) WARMUP="$2"; shift 2 ;;
    --json-out) JSON_OUT="$2"; shift 2 ;;
    --runtimes) IFS=',' read -r -a RUNTIMES <<< "$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -x "$PERLRS" ]]; then
  echo "ERROR: perlrs binary not found at $PERLRS (run cargo build --release)" >&2
  exit 1
fi

TMP_BASE="$(mktemp -d /tmp/perlrs_examples_bench.XXXXXX)"
cleanup() {
  rm -rf "$TMP_BASE"
}
trap cleanup EXIT

run_one() {
  local app="$1"
  local rt="$2"
  local ddir="$TMP_BASE/${app}_${rt}"
  local outlog="$TMP_BASE/${app}_${rt}.log"
  local errlog="$TMP_BASE/${app}_${rt}.err"
  mkdir -p "$ddir"

  local extra_flags=()
  if [[ "$NO_CACHE" -eq 1 && "$app" != "apples-to-apples" ]]; then
    extra_flags+=(--no-cache)
  fi

  local pid=""
  case "$rt" in
    perlrs)
      if [[ "$app" == "apples-to-apples" ]]; then
        "$PERLRS" "$ROOT/examples/bench/baselines/apples_to_apples.pl" --host 127.0.0.1 --port 0 >"$outlog" 2>"$errlog" &
      else
        "$PERLRS" "$ROOT/examples/$app/server.pl" --host 127.0.0.1 --port 0 --data-dir "$ddir" ${extra_flags[@]+"${extra_flags[@]}"} >"$outlog" 2>"$errlog" &
      fi
      pid=$!
      ;;
    perlrs-nojit)
      if [[ "$app" == "apples-to-apples" ]]; then
        PERLRS_NO_JIT=1 "$PERLRS" "$ROOT/examples/bench/baselines/apples_to_apples.pl" --host 127.0.0.1 --port 0 >"$outlog" 2>"$errlog" &
      else
        PERLRS_NO_JIT=1 "$PERLRS" "$ROOT/examples/$app/server.pl" --host 127.0.0.1 --port 0 --data-dir "$ddir" ${extra_flags[@]+"${extra_flags[@]}"} >"$outlog" 2>"$errlog" &
      fi
      pid=$!
      ;;
    perl)
      if [[ "$app" == "apples-to-apples" ]]; then
        "$PERL_BIN" "$ROOT/examples/bench/baselines/apples_to_apples.pl" --host 127.0.0.1 --port 0 >"$outlog" 2>"$errlog" &
      else
        "$PERL_BIN" "$ROOT/examples/$app/server.pl" --host 127.0.0.1 --port 0 --data-dir "$ddir" ${extra_flags[@]+"${extra_flags[@]}"} >"$outlog" 2>"$errlog" &
      fi
      pid=$!
      ;;
    node)
      if [[ "$app" == "apples-to-apples" ]]; then
        "$NODE_BIN" "$ROOT/examples/bench/baselines/apples_to_apples.mjs" --host 127.0.0.1 --port 0 >"$outlog" 2>"$errlog" &
      else
        "$NODE_BIN" "$ROOT/examples/bench/baselines/node_server.mjs" --app "$app" --host 127.0.0.1 --port 0 --data-dir "$ddir" ${extra_flags[@]+"${extra_flags[@]}"} >"$outlog" 2>"$errlog" &
      fi
      pid=$!
      ;;
    python3)
      if [[ "$app" == "apples-to-apples" ]]; then
        "$PYTHON_BIN" "$ROOT/examples/bench/baselines/apples_to_apples.py" --host 127.0.0.1 --port 0 >"$outlog" 2>"$errlog" &
      else
        "$PYTHON_BIN" "$ROOT/examples/bench/baselines/python_server.py" --app "$app" --host 127.0.0.1 --port 0 --data-dir "$ddir" ${extra_flags[@]+"${extra_flags[@]}"} >"$outlog" 2>"$errlog" &
      fi
      pid=$!
      ;;
    *)
      echo "Unknown runtime: $rt" >&2; return 1 ;;
  esac

  # Wait for READY banner
  local port=""
  for _ in $(seq 1 100); do
    if grep -q '^READY http://' "$outlog" 2>/dev/null; then
      port="$(sed -n 's/^READY http:\/\/[^:]*:\([0-9][0-9]*\).*/\1/p' "$outlog" | head -n 1)"
      break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "Server $app ($rt) exited prematurely:" >&2
      cat "$errlog" >&2
      return 1
    fi
    sleep 0.05
  done

  if [[ -z "$port" ]]; then
    kill "$pid" 2>/dev/null || true
    echo "Timed out waiting for READY from $app ($rt)" >&2
    cat "$errlog" >&2
    return 1
  fi

  # Sample peak RSS in background while loadgen runs
  local rss_file="$TMP_BASE/${app}_${rt}.rss"
  echo "0" > "$rss_file"
  (
    local max_kb=0
    while kill -0 "$pid" 2>/dev/null; do
      local kb
      kb="$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || echo 0)"
      if [[ "$kb" =~ ^[0-9]+$ ]] && (( kb > max_kb )); then
        max_kb=$kb
        echo "$max_kb" > "$rss_file"
      fi
      sleep 0.05
    done
  ) &
  local rss_pid=$!

  local result_json=""
  local rc=0
  if [[ "$MODE" == "smoke" ]]; then
    result_json="$("$NODE_BIN" "$LOADGEN" --host 127.0.0.1 --port "$port" --app "$app" --mode smoke)" || rc=$?
  else
    result_json="$("$NODE_BIN" "$LOADGEN" --host 127.0.0.1 --port "$port" --app "$app" --concurrency "$CONCURRENCY" --duration "$DURATION" --warmup "$WARMUP" --mode bench)" || rc=$?
  fi

  # Sample RSS one last time before shutting down server
  local final_kb
  final_kb="$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || echo 0)"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  wait "$rss_pid" 2>/dev/null || true

  local peak_kb
  peak_kb="$(cat "$rss_file" 2>/dev/null || echo 0)"
  if [[ "$final_kb" =~ ^[0-9]+$ ]] && (( final_kb > peak_kb )); then
    peak_kb=$final_kb
  fi

  if [[ "$rc" -ne 0 ]]; then
    echo "FAIL $app ($rt): loadgen exited $rc" >&2
    cat "$errlog" >&2
    return "$rc"
  fi

  local rss_mb
  rss_mb="$(awk -v kb="$peak_kb" 'BEGIN { printf "%.2f", kb / 1024.0 }')"

  if [[ "$MODE" == "smoke" ]]; then
    echo "$result_json" > "$TMP_BASE/smoke_${app}_${rt}.json"
    printf "  PASS %-16s %-12s RSS=%6s MB  %s\n" "$app" "$rt" "$rss_mb" "$(echo "$result_json" | "$NODE_BIN" -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d.checks.length+" routes OK");')"
  else
    "$NODE_BIN" -e '
      const d = JSON.parse(process.argv[1]);
      d.runtime = process.argv[2];
      d.peak_rss_mb = Number(process.argv[3]);
      console.log(JSON.stringify(d));
    ' "$result_json" "$rt" "$rss_mb"
  fi
}

if [[ "$MODE" == "smoke" ]]; then
  echo "=== Smoke & Cross-Runtime Parity Check (all selected apps x runtimes + 06-sysmon + apples-to-apples) ==="
  SMOKE_APPS=("${APPS[@]}")
  if [[ ${#APPS[@]} -eq 5 ]]; then
    SMOKE_APPS+=(06-sysmon apples-to-apples)
  fi
  for app in "${SMOKE_APPS[@]}"; do
    for rt in "${RUNTIMES[@]}"; do
      if [[ "$app" == "06-sysmon" && "$rt" != "perlrs" && "$rt" != "perlrs-nojit" && "$rt" != "perl" ]]; then
        continue
      fi
      run_one "$app" "$rt"
    done
    # Assert cross-runtime parity across ALL 5 runtimes:
    # 1) perlrs & perlrs-nojit MUST match C perl oracle exact canonical SHA-256 on every route.
    # 2) apples-to-apples MUST match exact SHA-256 & byte length across all 5 runtimes.
    # 3) node & python3 on 01..05 MUST match HTTP status, exact JSON top-level schema keys,
    #    JSON collection counts within [0.85x, 1.15x], and full-scale payload byte size within
    #    [0.85x, 1.15x] of the C perl oracle (no compact stubs!).
    if [[ -f "$TMP_BASE/smoke_${app}_perl.json" ]]; then
      "$NODE_BIN" -e '
        const fs = require("fs");
        const base = process.argv[1];
        const app = process.argv[2];
        const oracle = JSON.parse(fs.readFileSync(`${base}/smoke_${app}_perl.json`, "utf8"));
        const exactTargets = ["perlrs", "perlrs-nojit"];
        if (app === "apples-to-apples") exactTargets.push("node", "python3");
        for (const rt of exactTargets) {
          const p = `${base}/smoke_${app}_${rt}.json`;
          if (!fs.existsSync(p)) continue;
          const got = JSON.parse(fs.readFileSync(p, "utf8"));
          if (got.checks.length !== oracle.checks.length) {
            console.error(`PARITY FAIL ${app} (${rt}): route count ${got.checks.length} != ${oracle.checks.length}`);
            process.exit(1);
          }
          for (let i = 0; i < oracle.checks.length; i++) {
            const o = oracle.checks[i];
            const g = got.checks[i];
            if (g.status !== o.status || g.sha256 !== o.sha256) {
              console.error(`PARITY FAIL ${app} (${rt}) on ${o.path}: status ${g.status}/${o.status} sha256 ${g.sha256} != ${o.sha256}`);
              process.exit(1);
            }
            if (app === "apples-to-apples" && g.bytes !== o.bytes) {
              console.error(`BYTE-PARITY FAIL ${app} (${rt}) on ${o.path}: bytes ${g.bytes} != ${o.bytes}`);
              process.exit(1);
            }
          }
        }
        const baselineChecked = [];
        if (app !== "apples-to-apples") {
          for (const rt of ["node", "python3"]) {
            const p = `${base}/smoke_${app}_${rt}.json`;
            if (!fs.existsSync(p)) continue;
            baselineChecked.push(rt);
            const got = JSON.parse(fs.readFileSync(p, "utf8"));
            if (got.checks.length !== oracle.checks.length) {
              console.error(`PARITY FAIL ${app} (${rt}): route count ${got.checks.length} != ${oracle.checks.length}`);
              process.exit(1);
            }
            for (let i = 0; i < oracle.checks.length; i++) {
              const o = oracle.checks[i];
              const g = got.checks[i];
              if (g.status !== o.status) {
                console.error(`STATUS PARITY FAIL ${app} (${rt}) on ${o.path}: ${g.status} != ${o.status}`);
                process.exit(1);
              }
              if (o.kind === "json") {
                const okKeys = JSON.stringify(o.jsonKeys || []);
                const gotKeys = JSON.stringify(g.jsonKeys || []);
                if (okKeys !== gotKeys) {
                  console.error(`SCHEMA PARITY FAIL ${app} (${rt}) on ${o.path}: keys ${gotKeys} != ${okKeys}`);
                  process.exit(1);
                }
                for (const [ck, ov] of Object.entries(o.jsonCounts || {})) {
                  const gv = (g.jsonCounts || {})[ck];
                  if (ov > 0 && (!gv || gv < Math.floor(ov * 0.85) || gv > Math.ceil(ov * 1.15))) {
                    console.error(`COUNT PARITY FAIL ${app} (${rt}) on ${o.path}.${ck}: ${gv} vs oracle ${ov} (required 0.85x..1.15x)`);
                    process.exit(1);
                  }
                }
              }
              if (o.path !== "/health" && o.bytes >= 500) {
                const ratio = g.bytes / o.bytes;
                if (ratio < 0.85 || ratio > 1.15) {
                  console.error(`PAYLOAD-PARITY FAIL ${app} (${rt}) on ${o.path}: ${g.bytes}B vs oracle ${o.bytes}B (ratio=${ratio.toFixed(2)}x, required 0.85x..1.15x)`);
                  process.exit(1);
                }
              }
            }
          }
        }
        const suffix = baselineChecked.length ? `; ${baselineChecked.join(", ")} full schema+size parity OK` : "";
        console.log(`  PARITY OK  ${app.padEnd(16)} (${exactTargets.join(", ")} == perl oracle across ${oracle.checks.length} routes${suffix})`);
      ' "$TMP_BASE" "$app"
    fi
  done
  echo "SMOKE_OK"
  exit 0
fi

RESULTS_NDJSON="$TMP_BASE/results.ndjson"
: > "$RESULTS_NDJSON"

echo "=== Cross-Runtime HTTP/1.1 Keep-Alive Benchmark (C=$CONCURRENCY, ${DURATION}s, warmup ${WARMUP}s) ==="
for app in "${APPS[@]}"; do
  for rt in "${RUNTIMES[@]}"; do
    line="$(run_one "$app" "$rt")"
    echo "$line" >> "$RESULTS_NDJSON"
    "$NODE_BIN" -e '
      const d = JSON.parse(process.argv[1]);
      console.log(
        `  ${d.app.padEnd(14)} ${d.runtime.padEnd(13)} ${String(d.rps).padStart(8)} req/s  p50=${String(d.p50_ms).padStart(6)}ms  p99=${String(d.p99_ms).padStart(6)}ms  RSS=${String(d.peak_rss_mb).padStart(6)} MB  errs=${d.errors}`
      );
    ' "$line"
  done
done

if [[ -n "$JSON_OUT" ]]; then
  "$NODE_BIN" -e '
    const fs = require("fs");
    const rows = fs.readFileSync(process.argv[1], "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
    fs.writeFileSync(process.argv[2], JSON.stringify({ concurrency: Number(process.argv[3]), duration_sec: Number(process.argv[4]), rows }, null, 2) + "\n");
  ' "$RESULTS_NDJSON" "$JSON_OUT" "$CONCURRENCY" "$DURATION"
  echo "Wrote JSON results -> $JSON_OUT"
fi
