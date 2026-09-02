#!/usr/bin/env python3
"""Snapshot a finished run into the golden set.

Usage: add_golden.py <run_dir> [--id NAME] [--expected TP|FP|BENIGN_TP|SUSPICIOUS]
                     [--allowed TP,SUSPICIOUS] [--min-confidence 0.5] [--reviewed] [--notes "..."]

Defaults: expected = the run's recorded verdict (marked reviewed=false until a
human confirms it). Confirm with --reviewed once you agree with the label.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEIGHBOURS = {"TP": ["TP", "SUSPICIOUS"], "SUSPICIOUS": ["SUSPICIOUS", "TP"],
              "FP": ["FP", "BENIGN_TP"], "BENIGN_TP": ["BENIGN_TP", "FP"]}


def _load(p: Path) -> dict | None:
    return json.loads(p.read_text()) if p.exists() else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--id")
    ap.add_argument("--expected")
    ap.add_argument("--allowed")
    ap.add_argument("--min-confidence", type=float, default=0.5)
    ap.add_argument("--reviewed", action="store_true")
    ap.add_argument("--notes", default="")
    a = ap.parse_args()
    rd = Path(a.run_dir)
    inv = _load(rd / "investigation.json")
    if not inv:
        sys.exit(f"{rd}/investigation.json missing")
    group = _load(rd / "group.json") or _load(rd.parent / f"{rd.name}.item.json") or {}
    triage = _load(rd / "triage.json") or inv.get("triage") or {}
    recorded = _load(rd / "verdict.json") or _load(rd / "finding.json") or {}
    expected = a.expected or recorded.get("verdict")
    if expected not in NEIGHBOURS:
        sys.exit(f"cannot derive expected verdict from run (got {expected!r}); pass --expected")
    allowed = [x.strip() for x in a.allowed.split(",")] if a.allowed else NEIGHBOURS[expected]
    slug = re.sub(r"[^a-z0-9]+", "-", str(group.get("rule_name", "alert")).lower()).strip("-")[:24].rstrip("-")
    cid = a.id or f"{rd.name}-{slug}"
    case = {
        "id": cid, "source_run": rd.name, "reviewed": a.reviewed, "notes": a.notes,
        "expected": {"verdict": expected, "allowed": allowed, "min_confidence": a.min_confidence,
                     "techniques_any": recorded.get("mitre_techniques") or []},
        "recorded_verdict": {k: recorded.get(k) for k in
                             ("verdict", "confidence", "mitre_techniques", "kill_chain_stage",
                              "reasoning", "recommended_actions", "cited_refs", "model")},
        "group": {k: v for k, v in group.items() if not k.startswith("_")},
        "triage": triage, "investigation": inv,
    }
    out = HERE / "golden" / f"{cid}.json"
    out.write_text(json.dumps(case, indent=1, ensure_ascii=False))
    print(f"wrote {out} (expected {expected}, allowed {allowed}, reviewed={a.reviewed})")


if __name__ == "__main__":
    main()
