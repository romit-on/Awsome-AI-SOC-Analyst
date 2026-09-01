#!/usr/bin/env bash
# Drains up to $1 queue items, one Hermes Agent session per investigation.
# Serialized with flock so overlapping poller runs can't double-drive Hermes.
#
# Requires: hermes on PATH for the service user; AI_SOC_HOME set (or /opt/ai-soc).
set -uo pipefail

AI_SOC_HOME="${AI_SOC_HOME:-/opt/ai-soc}"
VENV="${AI_SOC_HOME}/venv/bin/python"
LOCK="/tmp/ai-soc-runner.lock"
MAX_ITEMS="${1:-3}"
HERMES_BIN="${HERMES_BIN:-hermes}"
HERMES_MODEL="${HERMES_MODEL:-glm-5.3-flash}"     # cheap session model (see config/models.yaml)
TIMEOUT_SECS="${INVESTIGATION_TIMEOUT:-900}"
LOG_DIR="${AI_SOC_HOME}/data/runs"
mkdir -p "$LOG_DIR"

exec 9>"$LOCK"
flock -n 9 || { echo "runner already active"; exit 0; }

for _ in $(seq 1 "$MAX_ITEMS"); do
  ITEM=$("$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" claim)
  QID=$(echo "$ITEM" | "$VENV" -c 'import json,sys; print(json.load(sys.stdin).get("_queue_id",""))')
  [ -z "$QID" ] && break

  RUN_LOG="${LOG_DIR}/$(date +%Y%m%d-%H%M%S)-${QID}.log"
  echo "$ITEM" > "${LOG_DIR}/${QID}.item.json"

  PROMPT="You are the AI SOC analyst. Load and follow the soc-investigate skill \
exactly. Investigate this alert group and stop when the report is filed. \
Alert group JSON: ${ITEM}"

  # NOTE: flag names can differ slightly between Hermes versions.
  # Verify with:  hermes chat --help   (adjust --model / skill-preload flag)
  if timeout "$TIMEOUT_SECS" "$HERMES_BIN" chat -q "$PROMPT" \
        --model "$HERMES_MODEL" \
        --skills "soc-investigate" \
        --toolsets "terminal,file,skills" \
        >> "$RUN_LOG" 2>&1; then
    "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" finish "$QID" done
    "$VENV" - <<PY
import sys; sys.path.insert(0, "${AI_SOC_HOME}")
from soc import state; state.budget_spend()
PY
  else
    ATTEMPT=$(echo "$ITEM" | "$VENV" -c 'import json,sys; print(json.load(sys.stdin).get("_attempt",1))')
    if [ "$ATTEMPT" -ge 2 ]; then
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" finish "$QID" failed
      echo "investigation $QID failed after $ATTEMPT attempts" >> "$RUN_LOG"
    else
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" finish "$QID" pending
    fi
  fi
done
