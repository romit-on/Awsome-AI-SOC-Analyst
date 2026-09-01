#!/usr/bin/env python3
"""Enrich validated IOCs against a self-hosted OpenCTI (read-only token).

Usage: opencti_enrich.py <ioc> [<ioc> ...]
       echo '{"ips":[...],"domains":[...],"hashes":[...]}' | opencti_enrich.py --stdin

Searches observables + indicators, returns labels, score, related MITRE
techniques and report names. Results cached 24 h in SQLite.
"""
import json
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import settings, state  # noqa: E402

GQL = """
query Enrich($search: String) {
  stixCyberObservables(search: $search, first: 3) {
    edges { node {
      entity_type observable_value x_opencti_score
      objectLabel { value }
      indicators(first: 3) { edges { node {
        name valid_until x_opencti_score
        killChainPhases { kill_chain_name phase_name }
      } } }
    } }
  }
  indicators(search: $search, first: 3) {
    edges { node { name pattern x_opencti_score valid_until } }
  }
}
"""


def enrich_one(ioc: str) -> dict:
    cached = state.ti_get(ioc)
    if cached is not None:
        cached["cached"] = True
        return cached
    r = requests.post(
        f"{settings.OPENCTI_URL.rstrip('/')}/graphql",
        json={"query": GQL, "variables": {"search": ioc}},
        headers={"Authorization": f"Bearer {settings.OPENCTI_TOKEN}"},
        timeout=20,
    )
    r.raise_for_status()
    data = r.json().get("data", {}) or {}
    obs = [e["node"] for e in data.get("stixCyberObservables", {}).get("edges", [])]
    inds = [e["node"] for e in data.get("indicators", {}).get("edges", [])]
    result = {
        "ioc": ioc,
        "known": bool(obs or inds),
        "observables": obs,
        "indicators": inds,
    }
    state.ti_put(ioc, result)
    return result


def main() -> None:
    if not settings.OPENCTI_URL or not settings.OPENCTI_TOKEN:
        print(json.dumps({"error": "OPENCTI_URL / OPENCTI_TOKEN not configured; "
                                    "skip TI enrichment"}))
        sys.exit(0)
    if "--stdin" in sys.argv:
        blob = json.load(sys.stdin)
        iocs = (blob.get("ips", []) + blob.get("domains", [])
                + blob.get("hashes", []))[:30]
    else:
        iocs = sys.argv[1:31]
    if not iocs:
        print(json.dumps({"results": [], "note": "no IOCs supplied"}))
        return
    out = []
    for ioc in iocs:
        try:
            out.append(enrich_one(ioc))
        except Exception as e:  # noqa: BLE001
            out.append({"ioc": ioc, "error": str(e)[:200]})
    print(json.dumps({"results": out}, indent=2, default=str))


if __name__ == "__main__":
    main()
