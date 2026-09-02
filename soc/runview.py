"""Unified per-run view for the portal: queue row + runs row + artifacts + log +
process liveness + case/ack evidence, folded into one dict with a health verdict.

Stages (in order) are inferred from artifact files in data/runs/<qid>/ so the
portal shows progress even mid-run, and shows WHERE a failed run died.
"""
from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

from . import es_client, settings, state

RUNS_DIR = Path(settings.DATA_DIR) / "runs"
STALE_AFTER_S = 300          # running but no log growth for this long -> "stalled"
STAGES = [                   # (key, label, artifact file)
    ("fetched", "alert", "group.json"),
    ("triage", "triage", "triage.json"),
    ("evidence", "evidence", "evidence_index.md"),
    ("investigation", "investigation", "investigation.json"),
    ("verdict", "verdict", "verdict.json"),
    ("report", "report", "report.md"),
    ("case", "case", "case.json"),
    ("acked", "acked", "ack.json"),
]
CASE_ID_RE = re.compile(r'"case_id":\s*"([0-9a-f-]{36})"')
CASE_ID_LOOSE_RE = re.compile(r'Case:\s*([0-9a-f-]{36})')
ACK_RE = re.compile(r'"status":\s*"acknowledged"')
# legacy Hermes logs only echo the command line; a trailing duration w/o "[exit N]" = success
ACK_LOOSE_RE = re.compile(r'--status acknowledged(?: --queue-id \S+)?\s+[\d.]+s\s*$', re.M)


def _load_json(p: Path) -> dict | None:
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def _mtime(p: Path) -> float | None:
    try:
        return p.stat().st_mtime
    except OSError:
        return None


def latest_log(qid: str) -> Path | None:
    logs = sorted(RUNS_DIR.glob(f"*-{qid}.log"), key=lambda p: p.stat().st_mtime, reverse=True)
    return logs[0] if logs else None


def log_tail(p: Path | None, nbytes: int = 4096) -> str:
    if not p:
        return ""
    try:
        with p.open("rb") as f:
            f.seek(max(0, p.stat().st_size - nbytes))
            return f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _last_meaningful_line(tail: str) -> str:
    for line in reversed(tail.splitlines()):
        t = line.strip().strip("│┊╰╯╭╮─ ")
        if len(t) > 3 and not t.startswith(("Resume this session", "Session:", "Duration:", "Messages:")):
            return t[:160]
    return ""


_LOG_CACHE: dict[str, tuple[float, str]] = {}


def _whole_log(p: Path) -> str:
    """Read a whole log once per mtime (legacy runs need a full scan for case/ack)."""
    m = _mtime(p) or 0
    hit = _LOG_CACHE.get(str(p))
    if hit and hit[0] == m:
        return hit[1]
    try:
        txt = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        txt = ""
    if len(_LOG_CACHE) > 200:
        _LOG_CACHE.clear()
    _LOG_CACHE[str(p)] = (m, txt)
    return txt


def hermes_processes() -> dict[str, dict]:
    """qid -> {pid, elapsed_s} for live `hermes chat` sessions (by prompt content)."""
    out: dict[str, dict] = {}
    try:
        ps = subprocess.run(["ps", "-eo", "pid,etimes,args"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in ps.splitlines():
        if "hermes" not in line or "chat" not in line or "_queue_id" not in line:
            continue
        m = re.search(r'\\?"_queue_id\\?":\s*\\?"([0-9a-f]{12})', line)
        if not m:
            continue
        parts = line.split(None, 2)
        try:
            out[m.group(1)] = {"pid": int(parts[0]), "elapsed_s": int(parts[1])}
        except (ValueError, IndexError):
            pass
    return out


def collect(qid: str, queue_row: dict | None = None, run_row: dict | None = None,
            procs: dict | None = None, with_artifacts: bool = False) -> dict:
    """Build the unified run dict. Cheap by default; with_artifacts loads JSON bodies."""
    now = time.time()
    q = queue_row or next((x for x in state.queue_list(limit=5000) if x["_queue_id"] == qid), None) or {}
    r = run_row or state.run_get(qid) or {}
    procs = hermes_processes() if procs is None else procs
    rd = RUNS_DIR / qid
    log = latest_log(qid)
    log_m = _mtime(log) if log else None
    tail = log_tail(log)

    stages, reached = [], 0
    for i, (key, label, fname) in enumerate(STAGES):
        m = _mtime(rd / fname)
        stages.append({"key": key, "label": label, "done": m is not None, "at": m})
        if m is not None:
            reached = i + 1
    stage_label = STAGES[reached - 1][1] if reached else "queued"

    # --- case: case.json (authoritative) > runs row > log scrape (legacy runs) ---
    case = _load_json(rd / "case.json") or {}
    case_id = case.get("case_id") or r.get("case_id")
    case_src = "case.json" if case.get("case_id") else ("runs" if r.get("case_id") else None)
    if not case_id and tail:
        m = CASE_ID_RE.search(tail) or CASE_ID_LOOSE_RE.search(tail)
        if not m and log:
            whole = _whole_log(log)
            m = CASE_ID_RE.search(whole) or CASE_ID_LOOSE_RE.search(whole)
        if m:
            case_id, case_src = m.group(1), "log"
    case_url = case.get("url") or (f"{settings.KIBANA_URL.rstrip('/')}/app/security/cases/{case_id}" if case_id else None)

    ack = _load_json(rd / "ack.json") or {}
    acked = r.get("alerts_acked")
    if acked is None and ack.get("status") == "acknowledged":
        acked = ack.get("updated") if isinstance(ack.get("updated"), int) else len(q.get("alert_ids") or [])
    if acked is None and log:
        whole = _whole_log(log)
        if ACK_RE.search(tail) or ACK_RE.search(whole) or ACK_LOOSE_RE.search(whole):
            acked = -1                               # seen in log (legacy run), count unknown

    # verdict.json is small: read it whenever the runs row has no verdict (legacy runs)
    verdict = _load_json(rd / "verdict.json") if (with_artifacts or not r.get("verdict")) else None
    finding = _load_json(rd / "finding.json") if with_artifacts else None

    # --- liveness / health ---
    proc = procs.get(qid)
    qstatus = q.get("_status") or r.get("status") or ("done" if reached >= 6 else "unknown")
    idle_s = int(now - log_m) if log_m else None
    if qstatus == "running":
        if proc:
            health, why = ("running", f"hermes pid {proc['pid']}, {_fmt_dur(proc['elapsed_s'])} elapsed, at stage '{stage_label}'")
            if idle_s is not None and idle_s > STALE_AFTER_S:
                health, why = ("stalled", f"process alive but no log output for {_fmt_dur(idle_s)}")
        else:
            health, why = ("orphaned", "queue says running but no hermes process — runner died or was killed; requeue")
    elif qstatus == "failed":
        health, why = ("failed", f"failed after {q.get('_attempt', r.get('attempt', '?'))} attempt(s), reached stage '{stage_label}'")
    elif qstatus == "done":
        v = (r.get("verdict") or (verdict or {}).get("verdict"))
        if not case_id:
            health, why = ("no-case", "finished but no Kibana case was recorded")
        elif acked in (None, 0):
            health, why = ("not-acked", "case exists but alerts were not acknowledged")
        elif v == "UNVERIFIED":
            health, why = ("needs-human", "verdict UNVERIFIED (citation gate / model error) — human review")
        else:
            health, why = ("ok", f"case filed, {acked if acked and acked > 0 else '?'} alert(s) acknowledged")
    elif qstatus == "pending":
        health, why = ("pending", f"queued {_fmt_dur(int(now - q['_created']))} ago" if q.get("_created") else "queued")
    elif qstatus == "skipped":
        health, why = ("skipped", "skipped by operator")
    else:
        health, why = (qstatus, "")

    started = r.get("started") or q.get("_updated") or _mtime(rd / "group.json") or (log_m or 0)
    finished = r.get("finished") or (q.get("_updated") if qstatus in ("done", "failed") else None)
    return {
        "qid": qid, "rule_name": q.get("rule_name") or "", "rule_uuid": q.get("rule_uuid") or r.get("rule_uuid"),
        "host": q.get("host") or r.get("host") or "", "user": q.get("user") or r.get("user") or "",
        "severity": q.get("severity") or "", "alert_count": q.get("alert_count"), "alert_ids": q.get("alert_ids") or [],
        "status": qstatus, "health": health, "health_why": why, "attempt": q.get("_attempt") or r.get("attempt"),
        "created": q.get("_created"), "started": started, "finished": finished,
        "duration_s": int((finished or now) - started) if started else None,
        "proc": proc, "log_file": log.name if log else None, "log_idle_s": idle_s,
        "log_size": log.stat().st_size if log else 0, "last_line": _last_meaningful_line(tail),
        "stages": stages, "stage": stage_label, "stage_n": reached, "stage_total": len(STAGES),
        "verdict": r.get("verdict") or (verdict or {}).get("verdict"),
        "confidence": r.get("confidence") if r.get("confidence") is not None else (verdict or {}).get("confidence"),
        "tier": r.get("tier") or (verdict or {}).get("tier"), "verdict_model": r.get("verdict_model") or (verdict or {}).get("model"),
        "usd": r.get("usd", 0.0), "tokens": r.get("tokens", 0), "session_model": r.get("session_model"),
        "case_id": case_id, "case_url": case_url, "case_title": case.get("title") or r.get("case_title"),
        "case_source": case_src, "finding_doc": case.get("finding_doc") or r.get("finding_doc"),
        "alerts_attached": (case.get("attach") or {}).get("attached_alerts", r.get("alerts_attached")),
        "alerts_acked": acked, "verified_at": r.get("verified_at"), "verify_note": r.get("verify_note"),
        "verdict_doc": verdict, "finding_doc_body": finding,
        "artifacts": sorted(p.name for p in rd.iterdir()) if rd.is_dir() else [],
    }


def list_runs(limit: int = 100, status: str | None = None, health: str | None = None) -> list[dict]:
    qrows = {q["_queue_id"]: q for q in state.queue_list(limit=5000)}
    rrows = {r["queue_id"]: r for r in state.run_list(5000) if not r["queue_id"].startswith("eval:")}
    dirs = {p.name for p in RUNS_DIR.iterdir() if p.is_dir()} if RUNS_DIR.is_dir() else set()
    qids = set(qrows) | set(rrows) | dirs
    procs = hermes_processes()
    out = [collect(q, qrows.get(q), rrows.get(q), procs) for q in qids]
    if status:
        out = [x for x in out if x["status"] == status]
    if health:
        out = [x for x in out if x["health"] == health]
    out.sort(key=lambda x: (x["status"] == "running", x["started"] or x["created"] or 0), reverse=True)
    return out[:limit]


def verify(qid: str) -> dict:
    """Ask Kibana/ES what actually happened: does the case exist, are alerts acknowledged?"""
    run = collect(qid, with_artifacts=False)
    res: dict = {"case": None, "alerts": None}
    notes = []
    if run["case_id"]:
        try:
            c = es_client.kibana("GET", f"/api/cases/{run['case_id']}")
            res["case"] = {"exists": True, "status": c.get("status"), "title": c.get("title"),
                           "severity": c.get("severity"), "total_alerts": c.get("totalAlerts"),
                           "total_comments": c.get("totalComment"), "updated_at": c.get("updated_at")}
            notes.append(f"case OK ({c.get('status')}, {c.get('totalAlerts')} alerts attached)")
        except Exception as e:  # noqa: BLE001
            res["case"] = {"exists": False, "error": str(e)[:200]}
            notes.append(f"case {run['case_id'][:8]}… NOT found: {str(e)[:80]}")
    else:
        notes.append("no case id recorded")
    ids = run["alert_ids"]
    acked = None
    if ids:
        try:
            hits = es_client.search(settings.ALERTS_INDEX, {
                "size": len(ids), "query": {"ids": {"values": ids}},
                "_source": ["kibana.alert.workflow_status"]}).get("hits", {}).get("hits", [])
            statuses = {}
            for h in hits:
                src = h.get("_source", {})
                st = src.get("kibana.alert.workflow_status") or src.get("kibana", {}).get("alert", {}).get("workflow_status")
                statuses[h["_id"]] = st
            acked = sum(1 for s in statuses.values() if s == "acknowledged")
            res["alerts"] = {"checked": len(ids), "found": len(hits), "acknowledged": acked,
                             "statuses": statuses}
            notes.append(f"alerts: {acked}/{len(ids)} acknowledged")
        except Exception as e:  # noqa: BLE001
            res["alerts"] = {"error": str(e)[:200]}
            notes.append(f"alert check failed: {str(e)[:80]}")
    note = "; ".join(notes)
    state.run_set_verified(qid, note, case_id=run["case_id"], acked=acked)
    res["note"] = note
    return res


def _fmt_dur(s: int | float | None) -> str:
    if s is None:
        return "-"
    s = int(s)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s // 3600}h{(s % 3600) // 60:02d}m"
