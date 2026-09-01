#!/usr/bin/env python3
"""Run a guarded ES|QL query. Query text is the single argument (quote it).

Usage: es_esql.py 'FROM logs-* | WHERE host.name == "web01" | LIMIT 50'

The guard layer enforces: index allowlist, a mandatory @timestamp bound
(auto-injected, capped at max_lookback), and a LIMIT cap. Output is
sanitized evidence with column names + rows.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, guards, sanitize  # noqa: E402


def main() -> None:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "usage: es_esql.py '<esql query>'"}))
        sys.exit(2)
    raw = " ".join(sys.argv[1:])
    try:
        q = guards.guard_esql(raw)
    except guards.GuardViolation as v:
        print(json.dumps({"guard_violation": str(v),
                          "hint": "adjust the query; see soc-query-elastic skill"}))
        sys.exit(3)
    res = es_client.esql(q)
    cols = [c["name"] for c in res.get("columns", [])]
    rows = res.get("values", [])
    out = {"executed_query": q, "columns": cols, "row_count": len(rows),
           "rows": rows[:500]}
    print(sanitize.evidence_block(out, ref="esql"))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:800],
                          "hint": "ES|QL syntax error? Fix and retry (max 2 retries)."}))
        sys.exit(1)
