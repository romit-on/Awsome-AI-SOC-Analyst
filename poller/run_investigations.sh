#!/usr/bin/env bash
# Drains up to $1 queue items, one Hermes Agent session per investigation.
# Serialized with flock so overlapping poller runs can't double-drive Hermes.
#
# Requires: hermes on PATH for the service user; AI_SOC_HOME set (or /opt/ai-soc).
set -uo pipefail

AI_SOC_HOME="${AI_SOC_HOME:-/opt/ai-soc}"
VENV="${AI_SOC_HOME}/venv/bin/python"
LOCK="${AI_SOC_HOME}/data/runner.lock"     # not /tmp: systemd PrivateTmp would defeat the lock
MAX_ITEMS="${1:-${RUNNER_MAX_ITEMS:-3}}"
ONLY_QID="${2:-${RUNNER_ONLY_QID:-}}"     # run exactly this queue item, ignore the rest
FORCE="${RUNNER_FORCE:-0}"                # 1 = skip pause + budget gates (manual/testing)
HERMES_BIN="${HERMES_BIN:-hermes}"
HERMES_MODEL="${HERMES_MODEL:-glm-5.3-flash}"     # cheap session model (see config/models.yaml)
TIMEOUT_SECS="${INVESTIGATION_TIMEOUT:-900}"
LOG_DIR="${AI_SOC_HOME}/data/runs"
mkdir -p "$LOG_DIR"

mkdir -p "$(dirname "$LOCK")"
exec 9>"$LOCK"
flock -n 9 || { echo "runner already active"; exit 0; }

# paused via web portal?
if [ "$FORCE" != "1" ]; then
PAUSED=$("$VENV" -c 'import sys; sys.path.insert(0,"'"$AI_SOC_HOME"'"); from soc import state; print("1" if state.runner_paused() else "0")')
[ "$PAUSED" = "1" ] && { echo "runner paused via portal"; exit 0; }
fi

# dollar budget (tool-layer LLM spend vs config/models.yaml budget_usd)?
if [ "$FORCE" != "1" ]; then
USD_OK=$("$VENV" -c 'import sys; sys.path.insert(0,"'"$AI_SOC_HOME"'"); from soc import state, settings; ok,why=state.cost_ok(settings.models_cfg().get("budget_usd")); print("1" if ok else "0 "+why)')
[ "${USD_OK%% *}" = "0" ] && { echo "runner held: LLM dollar budget exhausted (${USD_OK#0 })"; exit 0; }
fi

for _ in $(seq 1 "$MAX_ITEMS"); do
  if [ -n "$ONLY_QID" ]; then
    ITEM=$("$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" claim-one "$ONLY_QID")
  else
    ITEM=$("$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" claim)
  fi
  QID=$(echo "$ITEM" | "$VENV" -c 'import json,sys; print(json.load(sys.stdin).get("_queue_id",""))')
  [ -z "$QID" ] && { [ -n "$ONLY_QID" ] && echo "queue item $ONLY_QID not claimable (already running or gone)"; break; }
  echo "=== investigating $QID (model ${HERMES_MODEL}, timeout ${TIMEOUT_SECS}s) ==="

  RUN_LOG="${LOG_DIR}/$(date +%Y%m%d-%H%M%S)-${QID}.log"
  echo "$ITEM" > "${LOG_DIR}/${QID}.item.json"
  "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" run-start "$QID" "$HERMES_MODEL" >/dev/null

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
    "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" run-finish "$QID" done >/dev/null
    "$VENV" - <<PY
import sys; sys.path.insert(0, "${AI_SOC_HOME}")
from soc import state; state.budget_spend()
PY
    echo "=== $QID finished OK ==="
  else
    ATTEMPT=$(echo "$ITEM" | "$VENV" -c 'import json,sys; print(json.load(sys.stdin).get("_attempt",1))')
    if [ "$ATTEMPT" -ge 2 ]; then
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" finish "$QID" failed
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" run-finish "$QID" failed >/dev/null
      echo "investigation $QID failed after $ATTEMPT attempts" >> "$RUN_LOG"
    else
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" finish "$QID" pending
      "$VENV" "${AI_SOC_HOME}/bin/queue_ctl.py" run-finish "$QID" pending >/dev/null
    fi
  fi
  [ -n "$ONLY_QID" ] && break
done
