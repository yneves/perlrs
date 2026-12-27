#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUDIT_CLI="${AUDIT_CLI:-$HOME/.gemini/config/skills/audit/scripts/audit.mjs}"
POLISH_CLI="${POLISH_CLI:-$HOME/.gemini/config/skills/polish/scripts/polish.mjs}"
DESIGN_CLI="${DESIGN_CLI:-$HOME/.gemini/config/skills/design/scripts/design.mjs}"

# Build a clean ephemeral scan tree excluding the verbatim historical prompt-transcript archive (research/)
# and large build/test artifacts while keeping 100% of perlrs source, docs, tests, benchmarks, scripts, and web/.
SCAN_ROOT="$(mktemp -d)"
trap 'rm -rf "$SCAN_ROOT"' EXIT
rsync -a \
  --exclude '.git' \
  --exclude 'target' \
  --exclude 'target-*' \
  --exclude 'node_modules' \
  --exclude '.perl5-tests' \
  --exclude 'research' \
  --exclude '*.wasm' \
  "$ROOT/" "$SCAN_ROOT/"

echo "[scope] Scanning full perlrs codebase, docs, tests, benchmarks, and web (excluding verbatim transcript archive research/)."
echo ""

STANDARDS=(
  plain-writing
  user-docs
  accessibility
  glossary
  test-design
  requirements
  software-quality
  architecture
  usability
  ai-safety
  risk
)

FAILS=0
printf '%-20s %-8s %-26s %s\n' "STANDARD" "STATUS" "MODE" "BLOCKING/INTEGRITY"
printf '%-20s %-8s %-26s %s\n' "--------" "------" "----" "------------------"

for std in "${STANDARDS[@]}"; do
  doc="$SCAN_ROOT/docs/iso/$std.json"
  if [[ ! -f "$doc" ]]; then
    printf '%-20s %-8s %-26s %s\n' "$std" "FAIL" "missing" "missing $doc"
    FAILS=$((FAILS + 1))
    continue
  fi
  out="$(node "$AUDIT_CLI" iso --standard "$std" --root "$SCAN_ROOT" --in "$doc" --json 2>&1)" || true
  summary="$(node -e '
    const d = JSON.parse(process.argv[1]);
    console.log([d.ok ? "PASS" : "FAIL", d.auditMode || "-", `${d.blockingCount ?? "?"}/${d.integrityErrorCount ?? "?"}`].join("|"));
  ' "$out" 2>/dev/null || echo "FAIL|parse-err|?/?")"
  IFS='|' read -r st mode counts <<< "$summary"
  printf '%-20s %-8s %-26s %s\n' "$std" "$st" "$mode" "$counts"
  if [[ "$st" != "PASS" ]]; then
    FAILS=$((FAILS + 1))
    echo "$out" >&2
  fi
done

# Plain-copy and prompt-leak sweep
polish_out="$(node "$POLISH_CLI" sweep --root "$SCAN_ROOT" --json 2>&1)" || true
polish_st="$(node -e 'const d=JSON.parse(process.argv[1]); console.log((d.ok?"PASS":"FAIL")+"|"+d.blockingCount+"/"+d.integrityErrorCount);' "$polish_out" 2>/dev/null || echo "FAIL|?/?")"
IFS='|' read -r pst pcnt <<< "$polish_st"
printf '%-20s %-8s %-26s %s\n' "polish-sweep" "$pst" "live_disk_scan" "$pcnt"
if [[ "$pst" != "PASS" ]]; then
  FAILS=$((FAILS + 1))
  echo "$polish_out" >&2
fi

# Design manifest + static WCAG 2.2 check on web/
if [[ -f "$SCAN_ROOT/docs/design/manifest.json" ]]; then
  design_out="$(node "$DESIGN_CLI" validate --in "$SCAN_ROOT/docs/design/manifest.json" --root "$SCAN_ROOT" --scan-dir "$SCAN_ROOT/web" --json 2>&1)" || true
  design_st="$(node -e 'const d=JSON.parse(process.argv[1]); console.log((d.ok?"PASS":"FAIL")+"|"+d.blockingCount+"/"+d.integrityErrorCount);' "$design_out" 2>/dev/null || echo "FAIL|?/?")"
  IFS='|' read -r dst dcnt <<< "$design_st"
  printf '%-20s %-8s %-26s %s\n' "design-manifest" "$dst" "manifest+wcag_scan" "$dcnt"
  if [[ "$dst" != "PASS" ]]; then
    FAILS=$((FAILS + 1))
    echo "$design_out" >&2
  fi
fi

# Corpus form, permanent clause register, relative links, and retired vocabulary (FM-02..FM-24)
if [[ -f "$ROOT/scripts/check-docs.mjs" ]]; then
  if docs_out="$(node "$ROOT/scripts/check-docs.mjs" 2>&1)"; then
    printf '%-20s %-8s %-26s %s\n' "check-docs" "PASS" "corpus_form+links" "0/0"
  else
    printf '%-20s %-8s %-26s %s\n' "check-docs" "FAIL" "corpus_form+links" "1/0"
    FAILS=$((FAILS + 1))
    echo "$docs_out" >&2
  fi
fi

echo ""
if [[ "$FAILS" -gt 0 ]]; then
  echo "ISO verification FAILED ($FAILS failing gate(s))." >&2
  exit 1
fi
echo "ISO verification PASSED (11/11 standards + polish + design + check-docs)."
