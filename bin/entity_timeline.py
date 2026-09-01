#!/usr/bin/env python3
"""Entity-centric timeline from canned ES|QL templates (NO LLM-generated query).

Usage: entity_timeline.py --type host|user|ip --value <entity> [--window 2h] [--center <iso8601>]

Templates are pure string-fill over validated inputs, so this tool is safe to
call with any entity string extracted from an alert.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, sanitize, settings  # noqa: E402

SAFE_VALUE = re.compile(r'^[A-Za-z0-9._:\\@\-\/ ]{1,128}$')
SAFE_WINDOW = re.compile(r"^\d{1,3}[mhd]$")

FIELD = {"host": "host.name", "user": "user.name", "ip": "source.ip"}

TEMPLATE = (
    'FROM {indices} '
    '| WHERE {field} == "{value}" AND @timestamp >= {t0} AND @timestamp <= {t1} '
    '| KEEP @timestamp, event.dataset, event.category, event.action, '
    'host.name, user.name, source.ip, destination.ip, process.name, '
    'process.command_line, dns.question.name, url.full '
    '| SORT @timestamp ASC | LIMIT 300'
)

RARE = (
    'FROM {indices} '
    '| WHERE {field} == "{value}" AND @timestamp >= {t0} AND @timestamp <= {t1} '
    '| STATS c = COUNT(*) BY event.action, process.name '
    '| SORT c ASC | LIMIT 25'
)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--type", choices=list(FIELD), required=True)
    ap.add_argument("--value", required=True)
    ap.add_argument("--window", default="2h")
    ap.add_argument("--center", default=None,
                    help="ISO8601 pivot time (default: now)")
    a = ap.parse_args()

    if not SAFE_VALUE.match(a.value):
        print(json.dumps({"guard_violation": "entity value failed validation"}))
        sys.exit(3)
    if not SAFE_WINDOW.match(a.window):
        print(json.dumps({"guard_violation": "window must look like 2h / 30m / 1d"}))
        sys.exit(3)

    indices = ",".join(settings.indices_cfg().get("timeline_indices",
                                                  ["logs-*", "filebeat-*", "winlogbeat-*"]))
    if a.center:
        if not re.match(r"^[\dT:.\-Z+]{10,35}$", a.center):
            print(json.dumps({"guard_violation": "bad --center timestamp"}))
            sys.exit(3)
        t0 = f'TO_DATETIME("{a.center}") - {a.window}'
        t1 = f'TO_DATETIME("{a.center}") + {a.window}'
    else:
        t0, t1 = f"NOW() - {a.window}", "NOW()"

    fill = dict(indices=indices, field=FIELD[a.type], value=a.value, t0=t0, t1=t1)
    timeline = es_client.esql(TEMPLATE.format(**fill))
    rare = es_client.esql(RARE.format(**fill))

    def rows(res):
        return {"columns": [c["name"] for c in res.get("columns", [])],
                "rows": res.get("values", [])}

    print(sanitize.evidence_block(
        {"entity": {a.type: a.value}, "window": a.window,
         "timeline": rows(timeline), "rare_actions": rows(rare)},
        ref=f"timeline:{a.type}:{a.value}"[:120]))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:800]}))
        sys.exit(1)
