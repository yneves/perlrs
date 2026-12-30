#!/bin/sh
set -eu
# Fly-by-Wire v2.4 Dissimilar Blind Cold Verifier — preset: claude
DIFF_STAT="$(git diff --stat main..HEAD 2>/dev/null || git diff --stat HEAD~1..HEAD 2>/dev/null || true)"
DIFF_BODY="$(git diff main..HEAD 2>/dev/null | head -c 28000 || git diff HEAD~1..HEAD 2>/dev/null | head -c 28000 || true)"

PROMPT="You are a BLIND DISSIMILAR COLD VERIFIER (Channel 3 of a Fly-by-Wire vote).
You have ZERO author rationale. Audit ONLY the diff below for blocking defects:
(1) type-safety escape hatches (any, @ts-ignore), (2) locked spec tampering, (3) security/boundary bugs or broken contracts.
Reply with EXACTLY one line:
- COLD_AUDIT_PASS: <1 concise sentence>
- COLD_AUDIT_FAIL: <exact blocking defect>

--- DIFF STAT ---
${DIFF_STAT}

--- DIFF ---
${DIFF_BODY}"

if command -v claude >/dev/null 2>&1; then
  OUT="$(claude -p "$PROMPT" --output-format text)"
elif [ -x "/Applications/Gemini.app/Contents/Helpers/agy" ]; then
  OUT="$(/Applications/Gemini.app/Contents/Helpers/agy -p "$PROMPT" --model "${FBW_COLD_MODEL:-claude-sonnet-5-5-low}" --disable-slash-commands --output-format text --print-timeout 60s)"
else
  echo "[fbw] Neither claude CLI nor agy found for cold audit" >&2; exit 1
fi
echo "$OUT"
echo "$OUT" | grep -q "COLD_AUDIT_PASS"
