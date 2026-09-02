#!/usr/bin/env python3
"""Update detection alert workflow status. HARD-LIMITED to 'acknowledged'
unless ALLOW_CLOSE=1 in .env AND --approved-by is provided (human name).

Usage:
  alert_status.py --ids id1,id2 --status acknowledged
  alert_status.py --ids id1 --status closed --approved-by "analyst-name"   # needs ALLOW_CLOSE=1
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, settings  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids", required=True)
    ap.add_argument("--status", required=True,
                    choices=["open", "acknowledged", "closed"])
    ap.add_argument("--approved-by", default=None)
    ap.add_argument("--queue-id", default=None, help="record the result on this run (portal)")
    a = ap.parse_args()

    if a.status == "closed" and not (settings.ALLOW_CLOSE and a.approved_by):
        print(json.dumps({"refused": "closing alerts requires ALLOW_CLOSE=1 "
                                     "and --approved-by <human>. Policy: the AI "
                                     "never closes alerts on its own."}))
        sys.exit(3)

    ids = [i.strip() for i in a.ids.split(",") if i.strip()][:200]
    res = es_client.kibana("POST", "/api/detection_engine/signals/status",
                           {"signal_ids": ids, "status": a.status})
    out = {"updated": res.get("updated", res), "status": a.status, "approved_by": a.approved_by}
    if a.queue_id and a.status == "acknowledged":
        try:
            from soc import state
            n = res.get("updated") if isinstance(res.get("updated"), int) else len(ids)
            state.run_set_acked(a.queue_id, int(n))
            (settings.DATA_DIR / "runs" / a.queue_id).mkdir(parents=True, exist_ok=True)
            (settings.DATA_DIR / "runs" / a.queue_id / "ack.json").write_text(json.dumps(out))
        except Exception as e:  # noqa: BLE001
            out["persist_warning"] = str(e)[:200]
    print(json.dumps(out))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:800]}))
        sys.exit(1)
