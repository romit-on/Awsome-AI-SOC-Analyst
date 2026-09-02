"""Unit tests for the verdict pipeline — no network, scratch SQLite.

Run:  venv/bin/python -m unittest evals/test_gate.py -v
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("AI_SOC_HOME", str(ROOT))
os.environ["AI_SOC_DATA"] = tempfile.mkdtemp(prefix="ai-soc-test-")   # scratch state.db
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bin"))

from soc import llm, routing, state  # noqa: E402
import verdict as vt  # noqa: E402

CFG = {
    "roles": {"verdict": {"primary": "flash-a", "fallback": "flash-b", "reasoning": "none", "max_tokens": 1000},
              "verdict_escalated": {"primary": "strong-a", "fallback": "strong-b", "reasoning": "high", "max_tokens": 8000}},
    "banned_models": ["evil-model"],
    "escalate_severities": ["high", "critical"],
    "escalation_rules": {"on_ambiguous": True, "routine_verdicts_escalate": ["TP", "SUSPICIOUS"],
                         "routine_min_confidence": 0.7, "retry_unverified_on_strong": True,
                         "duplicate_reuse_hours": 24},
    "token_limits": {"max_summary_chars": 60, "max_evidence_items": 3, "max_notes_chars": 50, "max_prompt_chars": 14000},
    "budget_usd": {"per_5h": 9, "per_day": 20, "per_month": 50},
    "pricing": {"flash-a": [0.1, 0.4], "strong-a": [1.0, 4.0], "default": [1, 4]},
}
GROUP = {"rule_name": "R", "rule_uuid": "u1", "host": "h", "user": "u", "severity": "low"}
TRIAGE = {"disposition": "investigate", "severity_est": "low", "ambiguous": False, "notes": "n"}
INV = {"alert_summary": "a" * 200, "evidence": [
    {"ref": "alert-0", "summary": "s" * 300, "doc_ids": ["i/1"]},
    {"ref": "esql-1", "summary": "x", "doc_ids": []},
    {"ref": "esql-2", "summary": "y", "doc_ids": []},
    {"ref": "esql-3", "summary": "z", "doc_ids": []}],
    "timeline_notes": "t" * 100,
    "intel": {"details": [{"type": "ip", "value": "1.1.1.1", "known": False},
                          {"type": "ip", "value": "2.2.2.2", "known": True, "info": "KEV"}]}}
VALID = {"alert-0", "esql-1", "esql-2", "esql-3"}


def ok_answer(verdict="FP", conf=0.9, refs=("alert-0", "esql-1")):
    return {"verdict": verdict, "confidence": conf, "mitre_techniques": ["T1110"], "kill_chain_stage": "x",
            "reasoning": " ".join(f"claim [ref:{r}]" for r in refs), "recommended_actions": ["a"],
            "cited_refs": list(refs)}


class FakeLLM:
    """Scripted llm.complete replacement: pops one answer per call, records roles."""
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, role, system, user, **kw):
        self.calls.append(role)
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        model = kw.get("model_override") or CFG["roles"][role]["primary"]
        return llm.LLMResult(text=a if isinstance(a, str) else json.dumps(a), model=model, role=role,
                             transport="fake", usage={"prompt_tokens": 100, "completion_tokens": 50,
                                                      "reasoning_tokens": 0, "cached_tokens": 0},
                             cost_usd=0.001, latency_ms=5, finish_reason="stop")


class GateTests(unittest.TestCase):
    def test_valid_passes_and_unions_inline_refs(self):
        v = vt.gate(ok_answer(refs=("alert-0",)) | {"reasoning": "a [ref:alert-0] b [ref:esql-2]"}, VALID)
        self.assertEqual(v["verdict"], "FP")
        self.assertEqual(v["cited_refs"], ["alert-0", "esql-2"])

    def test_fake_ref_demotes(self):
        v = vt.gate(ok_answer(refs=("fake-99",)), VALID)
        self.assertEqual(v["verdict"], "UNVERIFIED")
        self.assertIn("fake-99", json.dumps(v["citation_gate"]))

    def test_no_inline_citation_is_warning_when_cited_refs_valid(self):
        v = vt.gate(ok_answer() | {"reasoning": "no citations here"}, VALID)
        self.assertEqual(v["verdict"], "FP")
        self.assertIn("gate_warnings", v)

    def test_no_citations_anywhere_demotes(self):
        v = vt.gate(ok_answer(refs=()) | {"reasoning": "no citations here"}, VALID)
        self.assertEqual(v["verdict"], "UNVERIFIED")

    def test_bad_schema_demotes(self):
        self.assertEqual(vt.gate(ok_answer(verdict="MAYBE"), VALID)["verdict"], "UNVERIFIED")
        v = vt.gate(ok_answer(conf="high"), VALID)
        self.assertEqual(v["verdict"], "UNVERIFIED")
        self.assertEqual(v["confidence"], 0.0)

    def test_confidence_clamped(self):
        self.assertEqual(vt.gate(ok_answer(conf=1.7), VALID)["confidence"], 1.0)

    def test_comma_separated_inline_refs(self):
        v = vt.gate(ok_answer() | {"reasoning": "x [ref:esql-1, esql-2]"}, VALID)
        self.assertEqual(v["verdict"], "FP")
        self.assertIn("esql-2", v["cited_refs"])


class CompactTests(unittest.TestCase):
    def test_limits_and_drops_noise(self):
        c = vt.compact(INV, TRIAGE, CFG["token_limits"])
        self.assertEqual(len(c["evidence"]), 3)                      # max_evidence_items
        self.assertLessEqual(len(c["evidence"][0]["s"]), 60)
        self.assertNotIn("doc_ids", json.dumps(c))
        self.assertEqual(c["intel"]["iocs_known"], 1)
        self.assertEqual(len(c["intel"]["known"]), 1)                # unknown IOCs dropped
        self.assertEqual(c["valid_refs"], ["alert-0", "esql-1", "esql-2"])

    def test_hard_cap(self):
        big = {"evidence": [{"ref": f"e{i}", "summary": "w" * 500} for i in range(30)]}
        c = vt.compact(big, {}, {"max_summary_chars": 500, "max_evidence_items": 30, "max_prompt_chars": 3000})
        self.assertLessEqual(len(json.dumps(c, separators=(",", ":"))), 3300)


class MalformedInvestigationTests(unittest.TestCase):
    """investigation.json is written freehand by the agent — every one of these
    shapes has been seen or is one typo away. None may cost a verdict."""

    def test_intel_details_as_strings(self):
        # real failure 2026-09-02: details was a list of strings -> AttributeError
        inv = dict(INV, intel={"iocs_checked": 1, "iocs_known": 0,
                               "details": ["SHA256 abc — not in OpenCTI"]})
        c = vt.compact(inv, TRIAGE, CFG["token_limits"])
        self.assertEqual(c["intel"]["iocs_checked"], 1)
        self.assertIn("not in OpenCTI", c["intel"]["notes"])

    def test_intel_not_a_dict(self):
        c = vt.compact(dict(INV, intel="no IOCs found"), TRIAGE, CFG["token_limits"])
        self.assertEqual(c["intel"]["iocs_known"], 0)
        self.assertIn("no IOCs", c["intel"]["notes"])

    def test_evidence_as_strings_gets_refs(self):
        inv = dict(INV, evidence=["esql-1: 42 rows returned", "timeline-host | quiet", "bare text"])
        c = vt.compact(inv, TRIAGE, CFG["token_limits"])
        self.assertEqual([e["ref"] for e in c["evidence"]], ["esql-1", "timeline-host", "ev-3"])
        self.assertEqual(c["valid_refs"], ["esql-1", "timeline-host", "ev-3"])

    def test_evidence_as_mapping(self):
        c = vt.compact(dict(INV, evidence={"esql-1": "x", "ti-1": "y"}), TRIAGE, CFG["token_limits"])
        self.assertEqual(c["valid_refs"], ["esql-1", "ti-1"])

    def test_evidence_dicts_missing_ref_or_summary(self):
        inv = dict(INV, evidence=[{"summary": "no ref here"}, {"ref": "esql-1", "rows": 3}])
        c = vt.compact(inv, TRIAGE, CFG["token_limits"])
        self.assertEqual([e["ref"] for e in c["evidence"]], ["ev-1", "esql-1"])
        self.assertTrue(c["evidence"][1]["s"])          # dict body serialised, not dropped

    def test_triage_and_questions_not_lists(self):
        c = vt.compact(INV, "triage said investigate", CFG["token_limits"])
        self.assertIn("investigate", c["triage"]["notes"])
        c2 = vt.compact(INV, dict(TRIAGE, investigation_questions="just one?"), CFG["token_limits"])
        self.assertEqual(c2["questions"], ["just one?"])

    def test_investigation_not_a_dict(self):
        c = vt.compact("the whole thing is a string", {}, CFG["token_limits"])
        self.assertIn("whole thing", c["alert"])
        self.assertEqual(c["evidence"], [])

    def test_produce_survives_and_gates_synthesised_refs(self):
        inv = dict(INV, evidence=["esql-1: rows", "bare"],
                   intel={"details": ["str ioc"]}, triage="text")
        f = FakeLLM([ok_answer("FP", 0.9, refs=("esql-1",))])
        v = vt.produce(GROUP, TRIAGE, inv, cfg=CFG, complete=f)
        self.assertEqual((v["verdict"], v["tier"]), ("FP", "routine"))
        # a fake ref fails the gate on both tiers (routine, then the strong retry)
        f2 = FakeLLM([ok_answer("FP", 0.9, refs=("ev-99",))] * 2)
        v2 = vt.produce(GROUP, TRIAGE, inv, cfg=CFG, complete=f2)
        self.assertEqual((v2["verdict"], f2.calls), ("UNVERIFIED", ["verdict", "verdict_escalated"]))

    def test_refs_dropped_by_compaction_are_not_citable(self):
        # evidence beyond max_evidence_items never reaches the prompt
        inv = dict(INV, evidence=[{"ref": f"e{i}", "summary": "s"} for i in range(10)])
        f = FakeLLM([ok_answer("FP", 0.9, refs=("e9",))] * 2)   # e9 is beyond max_evidence_items
        v = vt.produce(GROUP, TRIAGE, inv, cfg=CFG, complete=f)
        self.assertEqual(v["verdict"], "UNVERIFIED")
        self.assertNotIn("e9", vt.compact(inv, TRIAGE, CFG["token_limits"])["valid_refs"])


class RoutingTests(unittest.TestCase):
    def test_low_unambiguous_is_routine(self):
        self.assertEqual(routing.decide(GROUP, TRIAGE, INV, CFG).tier, "routine")

    def test_severity_and_ambiguity_escalate(self):
        self.assertEqual(routing.decide(GROUP | {"severity": "high"}, TRIAGE, INV, CFG).tier, "escalated")
        self.assertEqual(routing.decide(GROUP, TRIAGE | {"severity_est": "critical"}, INV, CFG).tier, "escalated")
        self.assertEqual(routing.decide(GROUP, TRIAGE | {"ambiguous": True}, INV, CFG).tier, "escalated")

    def test_benign_pattern_verified_only_for_matching_unexpired_rule(self):
        cfg = {"patterns": [{"rule_name": "R", "reason": "ok", "expires": "2999-01-01"},
                            {"rule_name": "OLD", "reason": "x", "expires": "2000-01-01"}]}
        t = TRIAGE | {"disposition": "benign_pattern", "benign_pattern_matched": "R"}
        self.assertIsNotNone(routing.verify_benign_pattern(GROUP, t, cfg)[0])
        # model claims a pattern for another rule -> rejected
        self.assertIsNone(routing.verify_benign_pattern(GROUP | {"rule_name": "OTHER"}, t, cfg)[0])
        # expired -> rejected
        self.assertIsNone(routing.verify_benign_pattern(GROUP | {"rule_name": "OLD"}, t, cfg)[0])

    def test_string_evidence_in_deterministic_path(self):
        cfg = {"patterns": [{"rule_name": "R", "reason": "ok", "expires": "2999-01-01"}]}
        t = TRIAGE | {"disposition": "benign_pattern", "benign_pattern_matched": "R"}
        self.assertIsNotNone(routing.verify_benign_pattern(GROUP, t, cfg)[0])
        inv = {"evidence": ["alert-0: seen", "esql-freq | 40/day"]}
        self.assertEqual(routing._refs_present(inv, ["alert-0", "esql-freq", "nope"]),
                         ["alert-0", "esql-freq"])
        self.assertEqual(routing.decide("not a dict", "nope", "nope", CFG).tier, "routine")

    def test_second_opinion_rules(self):
        self.assertIsNotNone(routing.should_escalate_after_routine({"verdict": "TP", "confidence": 0.95}, CFG))
        self.assertIsNotNone(routing.should_escalate_after_routine({"verdict": "FP", "confidence": 0.5}, CFG))
        self.assertIsNone(routing.should_escalate_after_routine({"verdict": "FP", "confidence": 0.9}, CFG))
        self.assertIsNotNone(routing.should_escalate_after_routine({"verdict": "UNVERIFIED"}, CFG))


class ProduceFlowTests(unittest.TestCase):
    def test_routine_fp_high_conf_single_call(self):
        f = FakeLLM([ok_answer("FP", 0.9)])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual((v["verdict"], v["tier"], f.calls), ("FP", "routine", ["verdict"]))
        self.assertEqual(len(v["calls"]), 1)

    def test_routine_tp_gets_strong_second_opinion(self):
        f = FakeLLM([ok_answer("TP", 0.9), ok_answer("SUSPICIOUS", 0.6)])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual(f.calls, ["verdict", "verdict_escalated"])
        self.assertEqual((v["verdict"], v["tier"], v["model"]), ("SUSPICIOUS", "escalated", "strong-a"))
        self.assertEqual(v["routine_verdict"]["verdict"], "TP")
        self.assertTrue(any("confirmation" in r for r in v["route_reasons"]))

    def test_routine_gate_failure_retried_on_strong(self):
        f = FakeLLM([ok_answer("FP", 0.9, refs=("fake-1",)), ok_answer("FP", 0.8)])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual(f.calls, ["verdict", "verdict_escalated"])
        self.assertEqual(v["verdict"], "FP")

    def test_strong_failure_keeps_gated_routine(self):
        f = FakeLLM([ok_answer("TP", 0.9), llm.LLMError("all models failed")])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual((v["verdict"], v["tier"]), ("TP", "routine"))
        self.assertIn("escalation_error", v)

    def test_escalated_direct_for_high_severity(self):
        f = FakeLLM([ok_answer("TP", 0.85)])
        v = vt.produce(GROUP | {"severity": "critical"}, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual(f.calls, ["verdict_escalated"])
        self.assertEqual(v["tier"], "escalated")

    def test_budget_exhausted_is_unverified_without_second_call(self):
        f = FakeLLM([llm.BudgetExceeded("cap"), ok_answer()])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual((v["verdict"], f.calls), ("UNVERIFIED", ["verdict"]))
        self.assertTrue(v.get("budget_exhausted"))

    def test_non_json_is_unverified(self):
        f = FakeLLM(["I think this is fine.", "still prose"])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, complete=f)
        self.assertEqual(v["verdict"], "UNVERIFIED")

    def test_pinned_model_never_escalates(self):
        f = FakeLLM([ok_answer("TP", 0.9)])
        v = vt.produce(GROUP, TRIAGE, INV, cfg=CFG, model="flash-a", complete=f)
        self.assertEqual((f.calls, v["tier"]), (["verdict"], "routine"))

    def test_deterministic_benign_zero_calls(self):
        # patch settings.benign_cfg via routing module
        orig = routing.settings.benign_cfg
        routing.settings.benign_cfg = lambda: {"patterns": [{"rule_name": "R", "reason": "ok", "expires": "2999-01-01"}]}
        try:
            f = FakeLLM([])
            t = TRIAGE | {"disposition": "benign_pattern", "benign_pattern_matched": "R"}
            v = vt.produce(GROUP, t, INV, cfg=CFG, complete=f)
        finally:
            routing.settings.benign_cfg = orig
        self.assertEqual((v["verdict"], v["tier"], v["model"], f.calls), ("BENIGN_TP", "deterministic", "none", []))
        self.assertEqual(v["cost_usd"], 0)

    def test_duplicate_reuses_recent_verdict(self):
        state.run_start("prev1", "m", rule_uuid="u1", host="h", user="u")
        state.run_set_verdict("prev1", "routine", "FP", 0.8, "flash-a")
        state.run_finish("prev1", "done")
        f = FakeLLM([])
        v = vt.produce(GROUP, TRIAGE | {"disposition": "duplicate"}, INV, cfg=CFG, queue_id="new1", complete=f)
        self.assertEqual((v["verdict"], v["tier"], v.get("duplicate_of"), f.calls), ("FP", "deterministic", "prev1", []))


class LLMHelperTests(unittest.TestCase):
    def test_reasoning_mapping(self):
        self.assertEqual(llm._reasoning_for("glm-5.3", "none"), "low")
        self.assertEqual(llm._reasoning_for("qwen3.8-flash", "none"), "none")
        self.assertIsNone(llm._reasoning_for("x", None))

    def test_candidates_skip_banned(self):
        cfg = CFG | {"roles": {"r": {"primary": "evil-model", "fallback": "flash-b"}}}
        self.assertEqual(llm.candidates("r", cfg), ["flash-b"])
        with self.assertRaises(llm.PolicyError):
            llm.candidates("r", cfg, model_override="evil-model")

    def test_parse_json_tolerant(self):
        self.assertEqual(llm.parse_json('```json\n{"a":1}\n```')["a"], 1)
        self.assertEqual(llm.parse_json('Sure: {"a":2} done')["a"], 2)
        with self.assertRaises(json.JSONDecodeError):
            llm.parse_json("nope")

    def test_price(self):
        self.assertAlmostEqual(llm.price_usd("flash-a", 1_000_000, 0, CFG), 0.1)
        self.assertAlmostEqual(llm.price_usd("unknown", 0, 1_000_000, CFG), 4.0)

    def test_telemetry_and_cost_gate(self):
        state.record_llm_call(run_id="t", role="verdict", model="flash-a", transport="chat",
                              prompt_tokens=10, completion_tokens=5, cost_usd=100.0)
        self.assertFalse(state.cost_ok({"per_day": 50})[0])
        self.assertTrue(state.cost_ok({"per_day": 500})[0])
        self.assertGreaterEqual(state.cost_stats()["usd_day"], 100.0)


if __name__ == "__main__":
    unittest.main()
