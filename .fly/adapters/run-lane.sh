#!/bin/sh
set -eu
# Fly-by-Wire v2.4 Lane Runner — preset: agy
# Executed by the Conductor inside an isolated detached git worktree.
LANE="${FBW_LANE:-unknown}"
OWNS="${FBW_OWNS:-}"
READS="${FBW_READS:-}"
MAX_LOC="${FBW_MAX_LOC:-300}"
FEEDBACK="${FBW_FEEDBACK:-}"
TASK_PROMPT="${1:-Implement the scoped task for lane ${LANE}}"

FULL_PROMPT="You are executing Fly-by-Wire lane '${LANE}' inside an isolated detached git worktree.
OWNED FILES (edit ONLY these files): ${OWNS}
READ-ONLY CONTEXT: ${READS}
HARD LIMITS: Keep diff <= ${MAX_LOC} LOC. Do NOT edit locked tests/spec/** or files outside OWNED FILES.
${FEEDBACK:+PRIOR ATTEMPT FEEDBACK: ${FEEDBACK}}

TASK:
${TASK_PROMPT}"

AGY="${FBW_AGY_BIN:-/Applications/Gemini.app/Contents/Helpers/agy}"
if [ ! -x "$AGY" ]; then AGY="$(command -v agy || true)"; fi
if [ -z "$AGY" ]; then echo "[fbw] agy CLI not found (set FBW_AGY_BIN)" >&2; exit 1; fi
exec "$AGY" -p "$FULL_PROMPT" \
  --model "${FBW_AGY_MODEL:-gemini-helium-medium}" \
  --dangerously-skip-permissions \
  --disable-slash-commands \
  --output-format text \
  --print-timeout "${FBW_TIMEOUT_SEC:-105}s"
