"""SQLite-backed state shared by the poller and the CLI tools.

Tables
  kv            checkpoint + misc key/values
  seen_alerts   alert _ids already queued (overlap-window dedup)
  queue         one row per investigation (grouped alerts)
  budget        investigation counts per rolling window
  ti_cache      OpenCTI enrichment cache (24 h TTL)
  llm_calls     one row per tool-layer model call (tokens, USD, latency)
  runs          one row per investigation run (session model, tier, verdict)
  jobs          portal-launched background jobs (pull / run / verdict re-run)
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import settings

DB_PATH = Path(settings.DATA_DIR) / "state.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS seen_alerts (id TEXT PRIMARY KEY, ts REAL);
CREATE TABLE IF NOT EXISTS queue (
    id TEXT PRIMARY KEY,
    group_key TEXT UNIQUE,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending|running|done|failed|skipped
    attempts INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS budget (ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ti_cache (ioc TEXT PRIMARY KEY, payload TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS suppress (k TEXT PRIMARY KEY, ts REAL, n INTEGER);
CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    run_id TEXT,
    role TEXT NOT NULL,
    model TEXT NOT NULL,
    transport TEXT,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    reasoning_tokens INTEGER DEFAULT 0,
    cached_tokens INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0,
    latency_ms INTEGER DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    error TEXT
);
CREATE INDEX IF NOT EXISTS llm_calls_ts ON llm_calls(ts);
CREATE INDEX IF NOT EXISTS llm_calls_run ON llm_calls(run_id);
CREATE TABLE IF NOT EXISTS runs (
    queue_id TEXT PRIMARY KEY,
    started REAL NOT NULL,
    finished REAL,
    status TEXT NOT NULL DEFAULT 'running',   -- running|done|failed|pending
    attempt INTEGER DEFAULT 1,
    session_model TEXT,
    rule_uuid TEXT, host TEXT, user TEXT,
    tier TEXT,             -- deterministic|routine|escalated
    verdict TEXT,
    confidence REAL,
    verdict_model TEXT,
    case_id TEXT,
    case_title TEXT,
    finding_doc TEXT,
    alerts_attached INTEGER,
    alerts_acked INTEGER,
    verified_at REAL,
    verify_note TEXT
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT,
    cmd TEXT NOT NULL,
    pid INTEGER,
    started REAL NOT NULL,
    finished REAL,
    exit_code INTEGER,
    status TEXT NOT NULL DEFAULT 'running',   -- running|done|failed|killed
    log TEXT,
    qid TEXT
);
CREATE INDEX IF NOT EXISTS jobs_started ON jobs(started);
"""
_RUNS_UPGRADES = ["case_id TEXT", "case_title TEXT", "finding_doc TEXT", "alerts_attached INTEGER",
                  "alerts_acked INTEGER", "verified_at REAL", "verify_note TEXT"]


@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init() -> None:
    with conn() as c:
        c.executescript(_SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(runs)").fetchall()}
        for col in _RUNS_UPGRADES:
            if col.split()[0] not in have:
                c.execute(f"ALTER TABLE runs ADD COLUMN {col}")


# --- checkpoint ------------------------------------------------------------

def get_checkpoint(default: str) -> str:
    with conn() as c:
        row = c.execute("SELECT v FROM kv WHERE k='checkpoint'").fetchone()
    return row[0] if row else default


def set_checkpoint(ts_iso: str) -> None:
    with conn() as c:
        c.execute("INSERT INTO kv(k,v) VALUES('checkpoint',?) "
                  "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (ts_iso,))


# --- dedup -----------------------------------------------------------------

def is_seen(alert_id: str) -> bool:
    with conn() as c:
        return c.execute("SELECT 1 FROM seen_alerts WHERE id=?",
                         (alert_id,)).fetchone() is not None


def mark_seen(alert_ids: list[str]) -> None:
    now = time.time()
    with conn() as c:
        c.executemany("INSERT OR IGNORE INTO seen_alerts VALUES(?,?)",
                      [(a, now) for a in alert_ids])
        c.execute("DELETE FROM seen_alerts WHERE ts < ?", (now - 7 * 86400,))


def group_key(rule_uuid: str, host: str, user: str, bucket_min: int = 30) -> str:
    bucket = int(time.time() // (bucket_min * 60))
    raw = f"{rule_uuid}|{host}|{user}|{bucket}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# --- queue -----------------------------------------------------------------

def enqueue(gkey: str, payload: dict) -> str | None:
    now = time.time()
    qid = uuid.uuid4().hex[:12]
    with conn() as c:
        try:
            c.execute("INSERT INTO queue(id,group_key,payload,created,updated) "
                      "VALUES(?,?,?,?,?)",
                      (qid, gkey, json.dumps(payload), now, now))
            return qid
        except sqlite3.IntegrityError:
            # same group already queued in this bucket — bump the count
            c.execute("UPDATE queue SET payload=json_set(payload,'$.alert_count',"
                      "json_extract(payload,'$.alert_count')+?), updated=? "
                      "WHERE group_key=? AND status IN ('pending','running')",
                      (payload.get("alert_count", 1), now, gkey))
            return None


def claim_next() -> dict | None:
    now = time.time()
    with conn() as c:
        row = c.execute("SELECT id,payload,attempts FROM queue "
                        "WHERE status='pending' ORDER BY created LIMIT 1").fetchone()
        if not row:
            return None
        qid, payload, attempts = row
        c.execute("UPDATE queue SET status='running', attempts=?, updated=? "
                  "WHERE id=?", (attempts + 1, now, qid))
    d = json.loads(payload)
    d["_queue_id"] = qid
    d["_attempt"] = attempts + 1
    return d


def finish(qid: str, status: str) -> None:
    assert status in ("done", "failed", "pending", "skipped")
    with conn() as c:
        c.execute("UPDATE queue SET status=?, updated=? WHERE id=?",
                  (status, time.time(), qid))


def pending_count() -> int:
    with conn() as c:
        return c.execute("SELECT COUNT(*) FROM queue WHERE status='pending'"
                         ).fetchone()[0]


def queue_list(status: str | None = None, limit: int = 200) -> list[dict]:
    sql = "SELECT id,group_key,payload,status,attempts,created,updated FROM queue"
    args: list = []
    if status:
        sql += " WHERE status=?"
        args.append(status)
    sql += " ORDER BY created DESC LIMIT ?"
    args.append(limit)
    with conn() as c:
        rows = c.execute(sql, args).fetchall()
    out = []
    for qid, gkey, payload, st, attempts, created, updated in rows:
        d = json.loads(payload)
        d.update({"_queue_id": qid, "_group_key": gkey, "_status": st,
                  "_attempt": attempts, "_created": created, "_updated": updated})
        out.append(d)
    return out


def requeue(qid: str) -> None:
    with conn() as c:
        c.execute("UPDATE queue SET status='pending', attempts=0, updated=? "
                  "WHERE id=?", (time.time(), qid))


def delete_item(qid: str) -> None:
    with conn() as c:
        c.execute("DELETE FROM queue WHERE id=?", (qid,))


# --- runner pause switch (kv flag checked by run_investigations.sh) ---------

def runner_paused() -> bool:
    with conn() as c:
        row = c.execute("SELECT v FROM kv WHERE k='runner_paused'").fetchone()
    return bool(row and row[0] == "1")


def set_runner_paused(paused: bool) -> None:
    with conn() as c:
        c.execute("INSERT INTO kv(k,v) VALUES('runner_paused',?) "
                  "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                  ("1" if paused else "0",))


# --- budget ----------------------------------------------------------------

def budget_ok(max_5h: int, max_day: int) -> bool:
    now = time.time()
    with conn() as c:
        c.execute("DELETE FROM budget WHERE ts < ?", (now - 86400,))
        n5h = c.execute("SELECT COUNT(*) FROM budget WHERE ts > ?",
                        (now - 5 * 3600,)).fetchone()[0]
        nday = c.execute("SELECT COUNT(*) FROM budget").fetchone()[0]
    return n5h < max_5h and nday < max_day


def budget_spend() -> None:
    with conn() as c:
        c.execute("INSERT INTO budget VALUES(?)", (time.time(),))


def budget_stats(max_5h: int = 40, max_day: int = 120) -> dict:
    now = time.time()
    with conn() as c:
        n5h = c.execute("SELECT COUNT(*) FROM budget WHERE ts > ?",
                        (now - 5 * 3600,)).fetchone()[0]
        nday = c.execute("SELECT COUNT(*) FROM budget WHERE ts > ?",
                         (now - 86400,)).fetchone()[0]
    return {"spent_5h": n5h, "spent_day": nday,
            "max_5h": max_5h, "max_day": max_day}


# --- suppression (AI-side, since Elastic alert suppression is Platinum) ------

def suppress_check(key: str, window_s: int) -> tuple[bool, int]:
    """Return (is_suppressed, prior_count).

    First time a key is seen (or after its window expires) -> (False, 0) and the
    key is (re)armed. Repeat within the window -> (True, running_count) and the
    investigation is skipped, only counted.
    """
    now = time.time()
    with conn() as c:
        row = c.execute("SELECT ts, n FROM suppress WHERE k=?", (key,)).fetchone()
        if row and now - row[0] < window_s:
            c.execute("UPDATE suppress SET n = n + 1 WHERE k=?", (key,))
            return True, row[1] + 1
        c.execute("INSERT INTO suppress(k, ts, n) VALUES(?,?,1) "
                  "ON CONFLICT(k) DO UPDATE SET ts=excluded.ts, n=1", (key, now))
        c.execute("DELETE FROM suppress WHERE ts < ?", (now - 30 * 86400,))
        return False, 0




def ti_get(ioc: str, ttl: int = 86400) -> dict | None:
    with conn() as c:
        row = c.execute("SELECT payload,ts FROM ti_cache WHERE ioc=?",
                        (ioc,)).fetchone()
    if row and time.time() - row[1] < ttl:
        return json.loads(row[0])
    return None


def ti_put(ioc: str, payload: dict) -> None:
    with conn() as c:
        c.execute("INSERT INTO ti_cache VALUES(?,?,?) "
                  "ON CONFLICT(ioc) DO UPDATE SET payload=excluded.payload, ts=excluded.ts",
                  (ioc, json.dumps(payload), time.time()))


# --- LLM telemetry (written by soc/llm.py) ---------------------------------

def record_llm_call(*, run_id: str | None, role: str, model: str, transport: str,
                    prompt_tokens: int = 0, completion_tokens: int = 0,
                    reasoning_tokens: int = 0, cached_tokens: int = 0,
                    cost_usd: float = 0.0, latency_ms: int = 0,
                    ok: bool = True, error: str | None = None) -> None:
    with conn() as c:
        c.execute(
            "INSERT INTO llm_calls(ts,run_id,role,model,transport,prompt_tokens,"
            "completion_tokens,reasoning_tokens,cached_tokens,cost_usd,latency_ms,ok,error) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), run_id, role, model, transport, int(prompt_tokens),
             int(completion_tokens), int(reasoning_tokens), int(cached_tokens),
             float(cost_usd), int(latency_ms), 1 if ok else 0,
             (error or "")[:500] or None))


def _usd_since(c, since: float) -> float:
    row = c.execute("SELECT COALESCE(SUM(cost_usd),0) FROM llm_calls WHERE ts > ?",
                    (since,)).fetchone()
    return float(row[0] or 0.0)


def cost_stats() -> dict:
    """Tool-layer spend (USD) over the provider's cap windows + today's volume."""
    now = time.time()
    with conn() as c:
        usd_5h = _usd_since(c, now - 5 * 3600)
        usd_day = _usd_since(c, now - 86400)
        usd_week = _usd_since(c, now - 7 * 86400)
        usd_month = _usd_since(c, now - 30 * 86400)
        row = c.execute(
            "SELECT COUNT(*), COALESCE(SUM(prompt_tokens),0), "
            "COALESCE(SUM(completion_tokens),0), COALESCE(SUM(reasoning_tokens),0), "
            "SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) FROM llm_calls WHERE ts > ?",
            (now - 86400,)).fetchone()
        by_model = c.execute(
            "SELECT model, COUNT(*), COALESCE(SUM(cost_usd),0), "
            "COALESCE(SUM(prompt_tokens+completion_tokens),0) FROM llm_calls "
            "WHERE ts > ? GROUP BY model ORDER BY 3 DESC", (now - 86400,)).fetchall()
    return {
        "usd_5h": round(usd_5h, 4), "usd_day": round(usd_day, 4),
        "usd_week": round(usd_week, 4), "usd_month": round(usd_month, 4),
        "calls_day": row[0], "prompt_tokens_day": row[1],
        "completion_tokens_day": row[2], "reasoning_tokens_day": row[3],
        "failed_calls_day": row[4] or 0,
        "by_model_day": [{"model": m, "calls": n, "usd": round(u, 4), "tokens": t}
                         for m, n, u, t in by_model],
    }


def cost_ok(caps: dict | None) -> tuple[bool, str]:
    """Dollar budget gate. caps = models.yaml budget_usd (per_5h/per_day/per_month)."""
    if not caps:
        return True, ""
    st = cost_stats()
    for key, win in (("per_5h", "usd_5h"), ("per_day", "usd_day"), ("per_month", "usd_month")):
        cap = caps.get(key)
        if cap is not None and st[win] >= float(cap):
            return False, f"{win} ${st[win]:.2f} >= cap ${float(cap):.2f}"
    return True, ""


# --- runs (one row per investigation; written by the runner + verdict tool) --

def run_start(queue_id: str, session_model: str = "", attempt: int = 1,
              rule_uuid: str = "", host: str = "", user: str = "") -> None:
    with conn() as c:
        c.execute(
            "INSERT INTO runs(queue_id,started,status,attempt,session_model,rule_uuid,host,user) "
            "VALUES(?,?,'running',?,?,?,?,?) ON CONFLICT(queue_id) DO UPDATE SET "
            "started=excluded.started, finished=NULL, status='running', "
            "attempt=excluded.attempt, session_model=excluded.session_model",
            (queue_id, time.time(), attempt, session_model, rule_uuid, host, user))


def run_finish(queue_id: str, status: str) -> None:
    with conn() as c:
        c.execute("UPDATE runs SET finished=?, status=? WHERE queue_id=?",
                  (time.time(), status, queue_id))


def run_set_verdict(queue_id: str, tier: str, verdict: str,
                    confidence: float | None, model: str) -> None:
    with conn() as c:
        c.execute("INSERT INTO runs(queue_id,started,status) VALUES(?,?,'running') "
                  "ON CONFLICT(queue_id) DO NOTHING", (queue_id, time.time()))
        c.execute("UPDATE runs SET tier=?, verdict=?, confidence=?, verdict_model=? "
                  "WHERE queue_id=?", (tier, verdict, confidence, model, queue_id))


# --- portal jobs -----------------------------------------------------------

def job_create(jid: str, kind: str, label: str, cmd: str, log: str, qid: str | None = None) -> None:
    with conn() as c:
        c.execute("INSERT INTO jobs(id,kind,label,cmd,started,status,log,qid) "
                  "VALUES(?,?,?,?,?,'running',?,?)", (jid, kind, label, cmd, time.time(), log, qid))


def job_set_pid(jid: str, pid: int) -> None:
    with conn() as c:
        c.execute("UPDATE jobs SET pid=? WHERE id=?", (pid, jid))


def job_finish(jid: str, exit_code: int, status: str = "") -> None:
    with conn() as c:
        c.execute("UPDATE jobs SET finished=?, exit_code=?, status=? WHERE id=?",
                  (time.time(), exit_code, status or ("done" if exit_code == 0 else "failed"), jid))


def job_get(jid: str) -> dict | None:
    with conn() as c:
        row = c.execute("SELECT id,kind,label,cmd,pid,started,finished,exit_code,status,log,qid "
                        "FROM jobs WHERE id=?", (jid,)).fetchone()
    keys = ["id", "kind", "label", "cmd", "pid", "started", "finished", "exit_code", "status", "log", "qid"]
    return dict(zip(keys, row)) if row else None


def job_list(limit: int = 30, active_only: bool = False) -> list[dict]:
    sql = ("SELECT id,kind,label,cmd,pid,started,finished,exit_code,status,log,qid FROM jobs "
           + ("WHERE status='running' " if active_only else "") + "ORDER BY started DESC LIMIT ?")
    with conn() as c:
        rows = c.execute(sql, (limit,)).fetchall()
    keys = ["id", "kind", "label", "cmd", "pid", "started", "finished", "exit_code", "status", "log", "qid"]
    return [dict(zip(keys, r)) for r in rows]


def claim_specific(qid: str) -> dict | None:
    """Claim one named pending/failed/skipped item (portal 'run this one')."""
    now = time.time()
    with conn() as c:
        row = c.execute("SELECT id,payload,attempts,status FROM queue WHERE id=?", (qid,)).fetchone()
        if not row or row[3] == "running":
            return None
        c.execute("UPDATE queue SET status='running', attempts=?, updated=? WHERE id=?",
                  (row[2] + 1, now, qid))
    d = json.loads(row[1])
    d["_queue_id"] = qid
    d["_attempt"] = row[2] + 1
    return d


def run_set_case(queue_id: str, case_id: str | None, title: str | None,
                 finding_doc: str | None, attached: int | None) -> None:
    with conn() as c:
        c.execute("INSERT INTO runs(queue_id,started,status) VALUES(?,?,'running') "
                  "ON CONFLICT(queue_id) DO NOTHING", (queue_id, time.time()))
        c.execute("UPDATE runs SET case_id=?, case_title=?, finding_doc=?, alerts_attached=? "
                  "WHERE queue_id=?", (case_id, title, finding_doc, attached, queue_id))


def run_set_acked(queue_id: str, n: int) -> None:
    with conn() as c:
        c.execute("INSERT INTO runs(queue_id,started,status) VALUES(?,?,'running') "
                  "ON CONFLICT(queue_id) DO NOTHING", (queue_id, time.time()))
        c.execute("UPDATE runs SET alerts_acked=? WHERE queue_id=?", (n, queue_id))


def run_set_verified(queue_id: str, note: str, case_id: str | None = None,
                     acked: int | None = None) -> None:
    with conn() as c:
        # legacy runs (before the runs table) get a row so verification sticks
        c.execute("INSERT INTO runs(queue_id,started,status) SELECT ?, "
                  "COALESCE((SELECT created FROM queue WHERE id=?), ?), "
                  "COALESCE((SELECT status FROM queue WHERE id=?), 'done') "
                  "WHERE NOT EXISTS (SELECT 1 FROM runs WHERE queue_id=?)",
                  (queue_id, queue_id, time.time(), queue_id, queue_id))
        c.execute("UPDATE runs SET verified_at=?, verify_note=? WHERE queue_id=?",
                  (time.time(), note[:500], queue_id))
        if case_id:
            c.execute("UPDATE runs SET case_id=? WHERE queue_id=? AND case_id IS NULL", (case_id, queue_id))
        if acked is not None:
            c.execute("UPDATE runs SET alerts_acked=? WHERE queue_id=?", (acked, queue_id))


def run_get(queue_id: str) -> dict | None:
    rows = [r for r in run_list(5000) if r["queue_id"] == queue_id]
    return rows[0] if rows else None


def run_last_verdict(rule_uuid: str, host: str, user: str, max_age_s: float,
                     exclude_qid: str | None = None) -> dict | None:
    """Most recent finished verdict for the same rule/host/user (duplicate reuse)."""
    with conn() as c:
        row = c.execute(
            "SELECT queue_id, verdict, confidence, tier, verdict_model, finished FROM runs "
            "WHERE rule_uuid=? AND host=? AND user=? AND verdict IS NOT NULL "
            "AND verdict NOT IN ('UNVERIFIED') AND status='done' AND finished > ? "
            "AND queue_id != ? ORDER BY finished DESC LIMIT 1",
            (rule_uuid, host, user, time.time() - max_age_s, exclude_qid or "")).fetchone()
    if not row:
        return None
    return {"queue_id": row[0], "verdict": row[1], "confidence": row[2],
            "tier": row[3], "model": row[4], "finished": row[5]}


def run_list(limit: int = 50) -> list[dict]:
    """Runs joined with their tool-layer cost/tokens."""
    with conn() as c:
        rows = c.execute(
            "SELECT r.queue_id, r.started, r.finished, r.status, r.attempt, r.session_model, "
            "r.tier, r.verdict, r.confidence, r.verdict_model, r.rule_uuid, r.host, r.user, "
            "COALESCE(l.usd,0), COALESCE(l.tokens,0), COALESCE(l.calls,0), "
            "r.case_id, r.case_title, r.finding_doc, r.alerts_attached, r.alerts_acked, "
            "r.verified_at, r.verify_note FROM runs r "
            "LEFT JOIN (SELECT run_id, SUM(cost_usd) usd, SUM(prompt_tokens+completion_tokens) tokens, "
            "COUNT(*) calls FROM llm_calls GROUP BY run_id) l ON l.run_id = r.queue_id "
            "ORDER BY r.started DESC LIMIT ?", (limit,)).fetchall()
    keys = ["queue_id", "started", "finished", "status", "attempt", "session_model", "tier",
            "verdict", "confidence", "verdict_model", "rule_uuid", "host", "user",
            "usd", "tokens", "llm_calls", "case_id", "case_title", "finding_doc",
            "alerts_attached", "alerts_acked", "verified_at", "verify_note"]
    out = []
    for r in rows:
        d = dict(zip(keys, r))
        d["duration_s"] = round((d["finished"] or time.time()) - d["started"]) if d["started"] else None
        out.append(d)
    return out


init()

