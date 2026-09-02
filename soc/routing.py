"""Verdict routing decided in CODE, not by the agent.

decide(group, triage, cfg) answers: which tier handles this verdict?
  deterministic  -> no model call at all (verified benign pattern, duplicate)
  routine        -> cheap flash model (roles.verdict)
  escalated      -> strong model      (roles.verdict_escalated)

Inputs are the artifacts the investigation already produced (group.json from
the poller, triage.json from soc-triage). The agent cannot skip escalation:
the verdict tool calls this itself.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from . import settings, state

SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Route:
    tier: str                       # deterministic | routine | escalated
    reasons: list[str] = field(default_factory=list)
    verdict: dict | None = None     # pre-built verdict for deterministic tier


def _sev(v) -> str:
    return str(v or "low").lower()


def verify_benign_pattern(group: dict, triage: dict, benign_cfg: dict | None = None) -> tuple[dict | None, str]:
    """Code-side check of a triage `benign_pattern` claim.

    Verified in code: an entry exists for this rule (name or uuid) and has not
    expired. NOT verified here (still the model's judgement): the free-text
    `condition`. Returns (entry, reason).
    """
    if triage.get("disposition") != "benign_pattern":
        return None, "disposition is not benign_pattern"
    try:
        cfg = benign_cfg if benign_cfg is not None else settings.benign_cfg()
    except SystemExit:
        return None, "benign_patterns.yaml missing"
    today = dt.date.today()
    rule_name, rule_uuid = str(group.get("rule_name", "")), str(group.get("rule_uuid", ""))
    for entry in cfg.get("patterns") or []:
        # match on the alert's real rule only — never on what the model claims
        if entry.get("rule_name") != rule_name and entry.get("rule_uuid") != rule_uuid:
            continue
        exp = entry.get("expires")
        try:
            exp_d = dt.date.fromisoformat(str(exp)) if exp else None
        except ValueError:
            return None, f"pattern for {rule_name!r} has invalid expires {exp!r}"
        if exp_d and exp_d < today:
            return None, f"pattern for {rule_name!r} expired {exp}"
        return entry, "verified: entry exists and is not expired"
    return None, f"no benign pattern entry for rule {rule_name!r}"


def _refs_present(inv: dict, wanted: list[str]) -> list[str]:
    """Evidence may be dicts or plain strings (the agent writes this file)."""
    have = set()
    for e in (inv.get("evidence") or []) if isinstance(inv, dict) else []:
        if isinstance(e, dict) and e.get("ref"):
            have.add(str(e["ref"]))
        elif isinstance(e, str):
            head = e.split(":", 1)[0].split("|", 1)[0].strip()
            if head:
                have.add(head)
    return [r for r in wanted if r in have]


def decide(group: dict, triage: dict, inv: dict | None = None,
           cfg: dict | None = None, queue_id: str | None = None) -> Route:
    cfg = cfg or settings.models_cfg()
    inv = inv if isinstance(inv, dict) else {}
    group = group if isinstance(group, dict) else {}
    triage = triage if isinstance(triage, dict) else {}
    rules = cfg.get("escalation_rules") or {}
    esc_sev = {s.lower() for s in (cfg.get("escalate_severities") or ["high", "critical"])}
    disposition = triage.get("disposition", "investigate")

    # --- deterministic: verified benign pattern (zero tokens) ---
    if disposition == "benign_pattern":
        entry, why = verify_benign_pattern(group, triage)
        if entry:
            refs = _refs_present(inv, ["alert-0", "esql-freq"]) or ["alert-0"]
            cite = " ".join(f"[ref:{r}]" for r in refs)
            return Route("deterministic", [f"benign_pattern {why}"], {
                "verdict": "BENIGN_TP", "confidence": 0.6,
                "mitre_techniques": [], "kill_chain_stage": "n/a",
                "reasoning": (f"Alert matches analyst-curated benign pattern for rule "
                              f"{group.get('rule_name')!r}: {entry.get('reason', '')} "
                              f"(expires {entry.get('expires')}). Triage agreed independently: "
                              f"{str(triage.get('notes', ''))[:300]} {cite}"),
                "recommended_actions": ["none — benign pattern; review pattern before expiry"],
                "cited_refs": refs,
            })
        # claim not verifiable in code -> do a real verdict, note why
        triage = dict(triage, disposition="investigate")
        reasons = [f"benign_pattern claim rejected: {why}"]
    else:
        reasons = []

    # --- deterministic: duplicate of a recent verdict (zero tokens) ---
    if disposition == "duplicate":
        hours = float(rules.get("duplicate_reuse_hours", 24) or 0)
        prev = state.run_last_verdict(str(group.get("rule_uuid", "")), str(group.get("host", "")),
                                      str(group.get("user", "")), hours * 3600, exclude_qid=queue_id) \
            if hours > 0 else None
        if prev:
            refs = _refs_present(inv, ["alert-0", "esql-freq"]) or ["alert-0"]
            return Route("deterministic", [f"duplicate of run {prev['queue_id']}"], {
                "verdict": prev["verdict"], "confidence": prev["confidence"],
                "mitre_techniques": [], "kill_chain_stage": "n/a",
                "reasoning": (f"Duplicate of investigation {prev['queue_id']} "
                              f"(same rule/host/user within {hours:g}h); reusing its verdict "
                              f"{prev['verdict']} from {prev['model']}. "
                              + " ".join(f"[ref:{r}]" for r in refs)),
                "recommended_actions": [f"see case for run {prev['queue_id']}"],
                "cited_refs": refs, "duplicate_of": prev["queue_id"],
            })
        reasons.append("duplicate claimed but no recent verdict to reuse")

    # --- escalate straight to the strong model ---
    alert_sev, triage_sev = _sev(group.get("severity")), _sev(triage.get("severity_est"))
    if alert_sev in esc_sev:
        reasons.append(f"alert severity {alert_sev}")
    if triage_sev in esc_sev:
        reasons.append(f"triage severity {triage_sev}")
    if rules.get("on_ambiguous", True) and triage.get("ambiguous"):
        reasons.append("triage ambiguous")
    if group.get("force_escalate"):
        reasons.append("force_escalate set on queue item")
    if any(r.startswith(("alert severity", "triage severity", "triage ambiguous", "force_")) for r in reasons):
        return Route("escalated", reasons)
    return Route("routine", reasons or ["low/medium, unambiguous"])


def should_escalate_after_routine(verdict: dict, cfg: dict | None = None) -> str | None:
    """Second-opinion rule applied to a routine verdict. Returns reason or None."""
    cfg = cfg or settings.models_cfg()
    rules = cfg.get("escalation_rules") or {}
    v = str(verdict.get("verdict", ""))
    if v == "UNVERIFIED":
        return "routine verdict failed citation gate" if rules.get("retry_unverified_on_strong", True) else None
    if v in set(rules.get("routine_verdicts_escalate") or ["TP", "SUSPICIOUS"]):
        return f"routine verdict {v} needs strong-model confirmation"
    try:
        conf = float(verdict.get("confidence", 0))
    except (TypeError, ValueError):
        conf = 0.0
    if conf < float(rules.get("routine_min_confidence", 0.7)):
        return f"routine confidence {conf:.2f} below threshold"
    return None
