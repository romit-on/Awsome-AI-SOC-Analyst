#!/usr/bin/env python3
"""Investigation queue + run telemetry control (used by run_investigations.sh).

Usage:
  queue_ctl.py claim                         -> one pending item as JSON (or {})
  queue_ctl.py claim-one <qid>               -> claim that specific item (portal "run this one")
  queue_ctl.py finish <qid> done|failed|pending|skipped
  queue_ctl.py run-start <qid> [session_model]   -> runs row (rule/host/user from queue)
  queue_ctl.py run-finish <qid> done|failed|pending
  queue_ctl.py stats                         -> pending count + tool-layer spend
  queue_ctl.py cost                          -> USD/tokens over cap windows, by model
  queue_ctl.py runs [N]                      -> last N runs with tier/verdict/model/$ 
  queue_ctl.py budget                        -> both budget gates (count + dollars)
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import settings, state  # noqa: E402


def _queue_item(qid: str) -> dict:
    with state.conn() as c:
        row = c.execute("SELECT payload, attempts FROM queue WHERE id=?", (qid,)).fetchone()
    if not row:
        return {}
    d = json.loads(row[0])
    d["_attempt"] = row[1]
    return d


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "stats"
    if cmd == "claim":
        print(json.dumps(state.claim_next() or {}))
    elif cmd == "claim-one":
        print(json.dumps(state.claim_specific(sys.argv[2]) or {}))
    elif cmd == "finish":
        state.finish(sys.argv[2], sys.argv[3])
        print(json.dumps({"ok": True}))
    elif cmd == "run-start":
        qid = sys.argv[2]
        item = _queue_item(qid)
        state.run_start(qid, sys.argv[3] if len(sys.argv) > 3 else "",
                        attempt=int(item.get("_attempt", 1)),
                        rule_uuid=str(item.get("rule_uuid", "")),
                        host=str(item.get("host", "")), user=str(item.get("user", "")))
        print(json.dumps({"ok": True}))
    elif cmd == "run-finish":
        state.run_finish(sys.argv[2], sys.argv[3])
        print(json.dumps({"ok": True}))
    elif cmd == "cost":
        print(json.dumps(state.cost_stats(), indent=1))
    elif cmd == "runs":
        n = int(sys.argv[2]) if len(sys.argv) > 2 else 20
        print(json.dumps(state.run_list(n), indent=1))
    elif cmd == "budget":
        cfg = settings.models_cfg()
        ok_n = state.budget_ok(int(cfg.get("max_investigations_5h", 40)),
                               int(cfg.get("max_investigations_day", 120)))
        ok_usd, why = state.cost_ok(cfg.get("budget_usd"))
        print(json.dumps({"count_ok": ok_n, "usd_ok": ok_usd, "usd_reason": why,
                          "usd": state.cost_stats()}, indent=1))
    else:
        print(json.dumps({"pending": state.pending_count(), "usd_day": state.cost_stats()["usd_day"]}))


if __name__ == "__main__":
    main()
