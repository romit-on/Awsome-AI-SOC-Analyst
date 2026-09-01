#!/usr/bin/env python3
"""Fetch one or more alerts by _id from the alerts index -> sanitized JSON.

Usage: get_alert.py <alert_id> [<alert_id> ...]
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, sanitize, settings  # noqa: E402

KEEP = [
    "kibana.alert.rule.name", "kibana.alert.rule.uuid",
    "kibana.alert.rule.description", "kibana.alert.severity",
    "kibana.alert.risk_score", "kibana.alert.reason",
    "kibana.alert.workflow_status", "kibana.alert.original_time",
    "kibana.alert.rule.threat", "@timestamp",
    "host.name", "host.ip", "user.name", "source.ip", "destination.ip",
    "process.name", "process.command_line", "process.parent.name",
    "process.parent.command_line", "file.path", "file.hash.sha256",
    "event.category", "event.action", "event.code", "event.dataset",
    "url.full", "dns.question.name", "message",
]


def flatten(src: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in src.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def main() -> None:
    ids = sys.argv[1:]
    if not ids:
        print(json.dumps({"error": "usage: get_alert.py <alert_id> ..."}))
        sys.exit(2)
    body = {"query": {"ids": {"values": ids}}, "size": len(ids)}
    res = es_client.search(settings.ALERTS_INDEX, body)
    alerts = []
    for hit in res.get("hits", {}).get("hits", []):
        flat = flatten(hit.get("_source", {}))
        alerts.append({
            "_index": hit["_index"], "_id": hit["_id"],
            "fields": {k: flat[k] for k in KEEP if k in flat},
        })
    print(sanitize.evidence_block(alerts, ref="alerts:" + ",".join(ids)[:120]))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:500]}))
        sys.exit(1)
