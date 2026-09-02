#!/usr/bin/env python3
"""Create or comment on a Kibana Case (free-tier Cases API) + index the finding.

Usage:
  case_write.py create --title "..." --md report.md --severity low|medium|high|critical \
                       [--tags ai-triaged,confidence-high] [--finding finding.json]
  case_write.py comment --case-id <id> --md note.md
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, settings  # noqa: E402


def attach_alerts(case_id: str, finding: dict) -> dict:
    """Attach the investigation's source alerts to the case (Kibana Cases API).

    Alerts are attached as a type='alert' comment. The Cases API requires
    rule.id (name-only returns 400), so rule_uuid must be present in the
    finding. alertId accepts a list, so the whole group is attached at once.
    """
    alert_ids = [a for a in (finding.get("alert_ids") or []) if a]
    rule_uuid = (finding.get("rule_uuid") or "").strip()
    if not alert_ids:
        return {"attached_alerts": 0, "note": "no alert_ids in finding"}
    if not rule_uuid:
        return {"attached_alerts": 0, "error": "rule_uuid missing; alerts not attached"}
    body = {
        "type": "alert",
        "alertId": alert_ids,
        "index": settings.ALERTS_INDEX,
        "rule": {"id": rule_uuid, "name": (finding.get("rule_name") or "").strip()},
        "owner": "securitySolution",
    }
    try:
        es_client.kibana("POST", f"/api/cases/{case_id}/comments", body)
    except Exception as e:  # noqa: BLE001
        return {"attached_alerts": 0, "error": str(e)[:300]}
    return {"attached_alerts": len(alert_ids)}


def create(a) -> None:
    md = Path(a.md).read_text()[:28000]
    body = {
        "title": a.title[:150],
        "description": md,
        "severity": a.severity,
        "tags": [t.strip() for t in a.tags.split(",") if t.strip()],
        "owner": "securitySolution",
        "connector": {"id": "none", "name": "none", "type": ".none", "fields": None},
        "settings": {"syncAlerts": False},
    }
    case = es_client.kibana("POST", "/api/cases", body)
    out = {"case_id": case.get("id"), "title": case.get("title"),
           "url": f"{settings.KIBANA_URL.rstrip('/')}/app/security/cases/{case.get('id')}"}

    if a.finding:
        finding = json.loads(Path(a.finding).read_text())
        finding.update({"case_id": case.get("id"),
                        "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        idx = f"{settings.FINDINGS_INDEX}-{time.strftime('%Y.%m')}"
        res = es_client.index_doc(idx, finding)
        out["finding_doc"] = f"{idx}/{res.get('_id')}"
        out["attach"] = attach_alerts(case.get("id"), finding)
    _persist(a, out)
    print(json.dumps(out, indent=2))


def _persist(a, out: dict) -> None:
    """Record the case deterministically: <run_dir>/case.json + runs table.

    The run dir is the report.md's directory when it lives under data/runs/,
    else data/runs/<queue_id> from the finding. Never fails the filing.
    """
    try:
        run_dir = Path(a.md).resolve().parent
        qid = run_dir.name
        if run_dir.parent != (settings.DATA_DIR / "runs").resolve():
            qid = (json.loads(Path(a.finding).read_text()).get("queue_id") if a.finding else None) or ""
            run_dir = settings.DATA_DIR / "runs" / qid if qid else None
        rec = dict(out, severity=a.severity, tags=a.tags,
                   created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        if run_dir:
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "case.json").write_text(json.dumps(rec, indent=1))
        if qid:
            from soc import state
            state.run_set_case(qid, out.get("case_id"), out.get("title"), out.get("finding_doc"),
                               (out.get("attach") or {}).get("attached_alerts"))
    except Exception as e:  # noqa: BLE001
        out["persist_warning"] = str(e)[:200]


def comment(a) -> None:
    md = Path(a.md).read_text()[:28000]
    res = es_client.kibana("POST", f"/api/cases/{a.case_id}/comments",
                           {"type": "user", "comment": md, "owner": "securitySolution"})
    print(json.dumps({"case_id": a.case_id, "ok": True,
                      "total_comments": len(res.get("comments", []))}))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--title", required=True)
    c.add_argument("--md", required=True)
    c.add_argument("--severity", default="low",
                   choices=["low", "medium", "high", "critical"])
    c.add_argument("--tags", default="ai-triaged")
    c.add_argument("--finding", default=None)
    m = sub.add_parser("comment")
    m.add_argument("--case-id", required=True)
    m.add_argument("--md", required=True)
    a = ap.parse_args()
    create(a) if a.cmd == "create" else comment(a)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:800]}))
        sys.exit(1)
