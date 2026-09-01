#!/usr/bin/env python3
"""Run a guarded EQL query against an allowlisted index.

Usage: es_eql.py <index> '<eql query>' [--lookback 7d] [--size 100]
Example:
  es_eql.py 'logs-*' 'process where process.name == "powershell.exe"' --lookback 3d
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, guards, sanitize  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("index")
    ap.add_argument("query")
    ap.add_argument("--lookback", default=None)
    ap.add_argument("--size", type=int, default=100)
    a = ap.parse_args()
    try:
        index, body = guards.guard_eql(a.index, a.query, a.lookback, a.size)
    except guards.GuardViolation as v:
        print(json.dumps({"guard_violation": str(v)}))
        sys.exit(3)
    res = es_client.eql(index, body)
    hits = res.get("hits", {})
    events = hits.get("events", []) or [
        ev for seq in hits.get("sequences", []) for ev in seq.get("events", [])]
    slim = [{"_index": e["_index"], "_id": e["_id"], "_source": e.get("_source", {})}
            for e in events[:200]]
    print(sanitize.evidence_block(
        {"total": hits.get("total", {}), "events": slim}, ref="eql"))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": str(e)[:800]}))
        sys.exit(1)
