#!/usr/bin/env python3
"""Golden-set evaluation of the verdict stage (models + prompts + citation gate).

Replays each evals/golden/*.json (group + triage + investigation with a known
expected verdict) through bin/verdict.py's `produce()` and scores it.

Usage:
  run_eval.py                       mock mode: no model calls; replays each case's
                                    recorded/mock verdict through routing + gate
  run_eval.py --live                real model calls (costs money; prints estimate first)
  run_eval.py --live --tier routine --model qwen3.8-flash   pin tier/model for A/B
  run_eval.py --sample              use the committed fabricated cases (golden.sample/)
  run_eval.py --cases a,b           subset;  --out FILE  results JSON (default evals/results/<ts>.json)
  run_eval.py --live --max-usd 0.50 abort if the pre-run estimate exceeds this

Pass criteria (plan §5 Phase 5): accuracy >= 0.90 AND invalid-citation rate == 0.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bin"))
from soc import llm, settings  # noqa: E402
import verdict as vt  # noqa: E402


def load_cases(only: set[str] | None, use_sample: bool = False) -> list[dict]:
    """Load evals/golden/*.json — your own cases, built from real runs and
    never committed. Falls back to the fabricated evals/golden.sample/ set."""
    d = HERE / ("golden.sample" if use_sample else "golden")
    if not use_sample and not list(d.glob("*.json")):
        d = HERE / "golden.sample"
        print(f"[eval] evals/golden/ is empty — using the fabricated sample set in {d.name}", file=sys.stderr)
    cases = []
    for p in sorted(d.glob("*.json")):
        c = json.loads(p.read_text())
        if only and c["id"] not in only:
            continue
        cases.append(c)
    return cases


def mock_complete_for(case: dict):
    """Stub llm.complete: answers with the case's mock_response or recorded verdict."""
    answer = case.get("mock_response") or case.get("recorded_verdict") or {}
    answer = {k: v for k, v in answer.items() if k != "model"}

    def _complete(role, system, user, **kw):
        model = kw.get("model_override") or llm.candidates(role)[0]
        return llm.LLMResult(text=json.dumps(answer), model=model, role=role, transport="mock",
                             usage={"prompt_tokens": len(user) // 4, "completion_tokens": 200,
                                    "reasoning_tokens": 0, "cached_tokens": 0},
                             cost_usd=0.0, latency_ms=0, finish_reason="stop",
                             attempts=[{"model": model, "ok": True}])
    return _complete


def estimate_usd(cases: list[dict], cfg: dict, tier: str, model: str | None) -> float:
    """Rough pre-run estimate: prompt chars/4 + max_tokens, priced per candidate model."""
    total = 0.0
    for c in cases:
        payload = vt.compact(c["investigation"], c["triage"], cfg.get("token_limits"))
        ptoks = len(json.dumps(payload, separators=(",", ":"))) // 4 + 300
        roles = ["verdict_escalated"] if tier == "escalated" else ["verdict"]
        if tier == "auto":
            roles = ["verdict", "verdict_escalated"]        # worst case: both
        for role in roles:
            m = model or llm.candidates(role, cfg)[0]
            out = 600 if role == "verdict" else 3000
            total += llm.price_usd(m, ptoks, out, cfg)
    return total


def score(case: dict, v: dict, live: bool) -> dict:
    exp = case["expected"]
    got = v.get("verdict")
    if live:
        allowed = set(exp.get("allowed") or [exp["verdict"]])
    else:
        allowed = {case.get("mock_expected") or (case.get("recorded_verdict") or {}).get("verdict") or exp["verdict"]}
    verdict_ok = got in allowed
    invalid_citation = bool(v.get("citation_gate")) and "cited refs not in evidence" in json.dumps(v.get("citation_gate"))
    if not live and "UNVERIFIED" in allowed:
        invalid_citation = False        # mock case that EXPECTS the gate to catch a fake ref
    conf = float(v.get("confidence") or 0)
    tech_exp = set(exp.get("techniques_any") or [])
    tech_ok = (not tech_exp) or bool(tech_exp & set(v.get("mitre_techniques") or []))
    return {
        "id": case["id"], "reviewed": case.get("reviewed", False),
        "expected": exp["verdict"] if live else sorted(allowed)[0], "got": got, "verdict_ok": verdict_ok,
        "confidence": conf, "confidence_ok": got == "UNVERIFIED" or conf >= float(exp.get("min_confidence", 0)),
        "techniques_ok": tech_ok, "invalid_citation": invalid_citation,
        "unverified": got == "UNVERIFIED", "tier": v.get("tier"), "model": v.get("model"),
        "routine_verdict": (v.get("routine_verdict") or {}).get("verdict"),
        "tokens": v.get("tokens", 0), "usd": v.get("cost_usd", 0.0),
        "latency_ms": sum(int(c.get("latency_ms") or 0) for c in v.get("calls") or []),
        "route_reasons": v.get("route_reasons"), "error": v.get("error"),
        "gate": v.get("citation_gate"),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--tier", default="auto", choices=["auto", "routine", "escalated"])
    ap.add_argument("--model")
    ap.add_argument("--cases")
    ap.add_argument("--out")
    ap.add_argument("--max-usd", type=float, default=2.0)
    ap.add_argument("--sample", action="store_true",
                    help="use the committed fabricated cases in evals/golden.sample/")
    a = ap.parse_args()

    cfg = settings.models_cfg()
    cases = load_cases(set(a.cases.split(",")) if a.cases else None, a.sample)
    if not cases:
        sys.exit("no cases found — add your own with evals/add_golden.py <run_dir>, or run with --sample")
    if a.live:
        est = estimate_usd(cases, cfg, a.tier, a.model)
        print(f"[eval] {len(cases)} cases LIVE, tier={a.tier} model={a.model or 'per-role'} "
              f"est. cost ≈ ${est:.3f} (cap ${a.max_usd:.2f})", file=sys.stderr)
        if est > a.max_usd:
            sys.exit("estimated cost exceeds --max-usd; raise it or use --cases")
    else:
        print(f"[eval] {len(cases)} cases MOCK (no model calls; add --live for real models)", file=sys.stderr)

    rows = []
    for c in cases:
        complete = llm.complete if a.live else mock_complete_for(c)
        t0 = time.time()
        v = vt.produce(c["group"], c["triage"], c["investigation"], tier=a.tier, model=a.model,
                       queue_id=f"eval:{c['id']}", cfg=cfg, complete=complete)
        r = score(c, v, a.live)
        r["wall_ms"] = int((time.time() - t0) * 1000)
        rows.append(r)
        flag = "ok " if r["verdict_ok"] and not r["invalid_citation"] else "BAD"
        print(f"  {flag} {c['id'][:44]:<44} exp={r['expected']:<10} got={str(r['got']):<10} "
              f"tier={str(r['tier']):<13} model={str(r['model']):<18} tok={r['tokens']:<6} ${r['usd']:.4f}",
              file=sys.stderr)

    n = len(rows)
    acc = sum(r["verdict_ok"] for r in rows) / n
    inv_rate = sum(r["invalid_citation"] for r in rows) / n
    unv = sum(r["unverified"] for r in rows) / n
    usd = [r["usd"] for r in rows]
    lat = [r["latency_ms"] for r in rows if r["latency_ms"]]
    by_model: dict[str, dict] = {}
    for r in rows:
        d = by_model.setdefault(str(r["model"]), {"n": 0, "ok": 0, "usd": 0.0, "tokens": 0})
        d["n"] += 1; d["ok"] += int(r["verdict_ok"]); d["usd"] += r["usd"]; d["tokens"] += r["tokens"]
    summary = {
        "mode": "live" if a.live else "mock", "tier": a.tier, "model": a.model, "n": n,
        "accuracy": round(acc, 3), "invalid_citation_rate": round(inv_rate, 3),
        "unverified_rate": round(unv, 3),
        "techniques_ok_rate": round(sum(r["techniques_ok"] for r in rows) / n, 3),
        "total_usd": round(sum(usd), 4), "mean_usd": round(statistics.mean(usd), 5) if usd else 0,
        "p50_latency_ms": int(statistics.median(lat)) if lat else 0,
        "escalated_share": round(sum(r["tier"] == "escalated" for r in rows) / n, 3),
        "by_model": by_model,
        "unreviewed_cases": [r["id"] for r in rows if not r["reviewed"]],
        "pass": acc >= 0.90 and inv_rate == 0.0,
    }
    out = Path(a.out) if a.out else HERE / "results" / f"{time.strftime('%Y%m%d-%H%M%S')}-{summary['mode']}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "cases": rows,
                               "models_cfg_roles": cfg.get("roles")}, indent=1))
    print(json.dumps(summary, indent=1))
    print(f"[eval] {'PASS' if summary['pass'] else 'FAIL'} — results: {out}", file=sys.stderr)
    if summary["unreviewed_cases"]:
        print(f"[eval] note: {len(summary['unreviewed_cases'])} case(s) have unreviewed labels "
              f"(expected = model's own recorded verdict). Confirm with add_golden.py --reviewed.", file=sys.stderr)
    sys.exit(0 if summary["pass"] else 1)


if __name__ == "__main__":
    main()
