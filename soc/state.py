"""SQLite-backed state shared by the poller and the CLI tools.

Tables
  kv            checkpoint + misc key/values
  seen_alerts   alert _ids already queued (overlap-window dedup)
  queue         one row per investigation (grouped alerts)
  budget        investigation counts per rolling window
  ti_cache      OpenCTI enrichment cache (24 h TTL)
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
"""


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


init()
