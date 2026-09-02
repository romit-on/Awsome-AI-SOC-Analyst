"""Unit tests for soc/runview.py — scratch data dir, no network.

Run:  venv/bin/python -m unittest evals/test_runview.py -v
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("AI_SOC_HOME", str(ROOT))
TMP = tempfile.mkdtemp(prefix="ai-soc-rv-")
os.environ["AI_SOC_DATA"] = TMP
sys.path.insert(0, str(ROOT))

from soc import runview, state  # noqa: E402

RUNS = Path(TMP) / "runs"
runview.RUNS_DIR = RUNS        # pin: another suite in the same process may have imported soc first


def mk_run(qid: str, files: dict[str, object], log: str | None = None, log_age_s: float = 0) -> None:
    d = RUNS / qid
    d.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (d / name).write_text(body if isinstance(body, str) else json.dumps(body))
    if log is not None:
        p = RUNS / f"20260101-000000-{qid}.log"
        p.write_text(log)
        t = time.time() - log_age_s
        os.utime(p, (t, t))


class RunviewTests(unittest.TestCase):
    def setUp(self):
        runview._LOG_CACHE.clear()

    def test_stages_and_done_ok(self):
        qid = "aaaaaaaaaaa1"
        state.enqueue("g1", {"rule_name": "R", "host": "h", "user": "u", "severity": "low", "alert_ids": ["x1", "x2"], "alert_count": 2})
        q = state.queue_list()[0]; qid = q["_queue_id"]
        state.finish(qid, "done")
        mk_run(qid, {"group.json": {}, "triage.json": {}, "evidence_index.md": "", "investigation.json": {},
                     "verdict.json": {"verdict": "FP", "confidence": 0.9, "tier": "routine", "model": "flash"},
                     "report.md": "", "case.json": {"case_id": "11111111-1111-1111-1111-111111111111", "title": "t", "attach": {"attached_alerts": 2}},
                     "ack.json": {"status": "acknowledged", "updated": 2}}, log="done", log_age_s=10)
        x = runview.collect(qid, procs={})
        self.assertEqual((x["health"], x["stage_n"], x["verdict"], x["alerts_acked"]), ("ok", 8, "FP", 2))
        self.assertEqual(x["case_id"], "11111111-1111-1111-1111-111111111111")
        self.assertEqual(x["case_source"], "case.json")
        self.assertIn("/app/security/cases/", x["case_url"])

    def test_done_without_case_and_legacy_log_scrape(self):
        state.enqueue("g2", {"rule_name": "R", "host": "h", "user": "u", "severity": "high", "alert_ids": ["y"], "alert_count": 1})
        qid = [q for q in state.queue_list() if q["_group_key"] == "g2"][0]["_queue_id"]
        state.finish(qid, "done")
        mk_run(qid, {"group.json": {}, "report.md": ""}, log="...", log_age_s=5)
        self.assertEqual(runview.collect(qid, procs={})["health"], "no-case")
        # legacy: case id + ack only in the log text
        mk_run(qid, {}, log='out: {"case_id": "22222222-2222-2222-2222-222222222222"}\n{"updated": 1, "status": "acknowledged"}', log_age_s=5)
        runview._LOG_CACHE.clear()
        x = runview.collect(qid, procs={})
        self.assertEqual((x["case_id"][:8], x["case_source"], x["alerts_acked"], x["health"]),
                         ("22222222", "log", -1, "ok"))

    def test_running_orphaned_stalled(self):
        state.enqueue("g3", {"rule_name": "R", "host": "h", "user": "u", "severity": "low", "alert_ids": ["z"], "alert_count": 1})
        qid = [q for q in state.queue_list() if q["_group_key"] == "g3"][0]["_queue_id"]
        with state.conn() as c:
            c.execute("UPDATE queue SET status='running' WHERE id=?", (qid,))
        mk_run(qid, {"group.json": {}, "triage.json": {}}, log="working", log_age_s=5)
        self.assertEqual(runview.collect(qid, procs={})["health"], "orphaned")
        x = runview.collect(qid, procs={qid: {"pid": 1, "elapsed_s": 40}})
        self.assertEqual((x["health"], x["stage"], x["stage_n"]), ("running", "triage", 2))
        mk_run(qid, {}, log="working", log_age_s=runview.STALE_AFTER_S + 5)
        self.assertEqual(runview.collect(qid, procs={qid: {"pid": 1, "elapsed_s": 900}})["health"], "stalled")

    def test_unverified_needs_human(self):
        state.enqueue("g4", {"rule_name": "R", "host": "h", "user": "u", "severity": "low", "alert_ids": ["w"], "alert_count": 1})
        qid = [q for q in state.queue_list() if q["_group_key"] == "g4"][0]["_queue_id"]
        state.finish(qid, "done")
        mk_run(qid, {"verdict.json": {"verdict": "UNVERIFIED"}, "report.md": "",
                     "case.json": {"case_id": "33333333-3333-3333-3333-333333333333"}, "ack.json": {"status": "acknowledged", "updated": 1}})
        self.assertEqual(runview.collect(qid, procs={})["health"], "needs-human")

    def test_list_runs_orders_running_first_and_skips_evals(self):
        state.run_start("eval:x", "m")
        state.enqueue("g5", {"rule_name": "R", "host": "h", "user": "u", "severity": "low", "alert_ids": ["v"], "alert_count": 1})
        qid = [q for q in state.queue_list() if q["_group_key"] == "g5"][0]["_queue_id"]
        with state.conn() as c:
            c.execute("UPDATE queue SET status='running' WHERE id=?", (qid,))
        rows = runview.list_runs(limit=50)
        self.assertTrue(rows)
        self.assertNotIn("eval:x", [r["qid"] for r in rows])
        statuses = [r["status"] for r in rows]
        self.assertEqual(statuses.index("running"), 0)

    def test_process_parse(self):
        line = '1234 77 /usr/bin/python hermes chat -q You are... Alert group JSON: {"alert_ids": ["a"], "_queue_id": "abcdefabcdef", "_attempt": 1} --model x'
        import re
        m = re.search(r'\\?"_queue_id\\?":\s*\\?"([0-9a-f]{12})', line)
        self.assertEqual(m.group(1), "abcdefabcdef")


if __name__ == "__main__":
    unittest.main()
