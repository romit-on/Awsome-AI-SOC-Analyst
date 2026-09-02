#!/usr/bin/env python3
"""Compatibility shim: forces the escalated tier of bin/verdict.py.

Usage: verdict_escalate.py <investigation.json | run_dir>
Prefer `verdict.py <run_dir>` — it decides the tier in code and gates every
verdict; this shim exists so older skill text keeps working.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verdict  # noqa: E402


def main() -> None:
    if len(sys.argv) != 2:
        print(json.dumps({"error": "usage: verdict_escalate.py <investigation.json|run_dir>"}))
        sys.exit(2)
    group, triage, inv, run_dir, qid = verdict.load_inputs(Path(sys.argv[1]))
    v = verdict.produce(group, triage, inv, tier="escalated", queue_id=qid)
    if run_dir:
        (run_dir / "verdict.json").write_text(json.dumps(v, indent=1))
    print(json.dumps(v, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"verdict": "UNVERIFIED", "error": str(e)[:500]}))
        sys.exit(1)
