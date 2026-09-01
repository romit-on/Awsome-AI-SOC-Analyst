"""Guardrails enforced in deterministic code, never by the LLM.

Every query the agent produces passes through here before touching Elastic:
  * index allowlist (fnmatch patterns from config/indices.yaml)
  * mandatory time bound (auto-injected if missing, capped at max_lookback)
  * result size cap (LIMIT / size, auto-injected or clamped)
  * denylist of destructive / out-of-scope constructs
"""
from __future__ import annotations

import fnmatch
import re

from . import settings


class GuardViolation(ValueError):
    pass


def _cfg() -> dict:
    return settings.indices_cfg()


# --------------------------------------------------------------------------
# Index allowlist
# --------------------------------------------------------------------------

def check_index(index_expr: str) -> str:
    """index_expr may be comma-separated. Every component must match allowlist."""
    allow = _cfg().get("allowlist", [])
    for part in [p.strip() for p in index_expr.split(",") if p.strip()]:
        if part.startswith("-") or part.startswith("."):
            # only explicit dot-indices we allow: the alerts index
            if part == settings.ALERTS_INDEX or fnmatch.fnmatch(part, ".alerts-security.alerts-*"):
                continue
            raise GuardViolation(f"index '{part}' not allowed")
        if not any(fnmatch.fnmatch(part, pat) for pat in allow):
            raise GuardViolation(
                f"index '{part}' is outside the allowlist {allow}")
    return index_expr


# --------------------------------------------------------------------------
# ES|QL guard
# --------------------------------------------------------------------------

_ESQL_DENY = re.compile(
    r"(?i)\b(enrich|remote:|metadata\s+_source)\b")
_ESQL_FROM = re.compile(r"(?i)^\s*from\s+([^|]+)")
_ESQL_LIMIT = re.compile(r"(?i)\|\s*limit\s+(\d+)")
_ESQL_TS = re.compile(r"(?i)@timestamp\s*(>=|>|<=|<)")


def guard_esql(query: str) -> str:
    cfg = _cfg()
    max_limit = int(cfg.get("max_rows", 500))
    max_lookback = cfg.get("max_lookback", "30d")

    q = query.strip().rstrip(";")
    if _ESQL_DENY.search(q):
        raise GuardViolation("query uses a denied ES|QL construct")

    m = _ESQL_FROM.match(q)
    if not m:
        raise GuardViolation("ES|QL must start with FROM <index>")
    check_index(m.group(1).strip())

    # mandatory time bound
    if not _ESQL_TS.search(q):
        head, sep, tail = q.partition("|")
        bound = f'| WHERE @timestamp >= NOW() - {max_lookback} '
        q = head.rstrip() + " " + bound + (sep + tail if sep else "")

    # limit cap
    lm = _ESQL_LIMIT.search(q)
    if lm:
        if int(lm.group(1)) > max_limit:
            q = _ESQL_LIMIT.sub(f"| LIMIT {max_limit}", q, count=1)
    else:
        q = q + f" | LIMIT {max_limit}"
    return q


# --------------------------------------------------------------------------
# EQL guard
# --------------------------------------------------------------------------

def guard_eql(index: str, query: str, lookback: str | None = None,
              size: int | None = None) -> tuple[str, dict]:
    cfg = _cfg()
    check_index(index)
    max_size = int(cfg.get("max_rows", 500))
    body = {
        "query": query,
        "size": min(size or 100, max_size),
        "filter": {
            "range": {"@timestamp": {"gte": f"now-{lookback or cfg.get('max_lookback', '30d')}"}}
        },
    }
    if "sequence" in query and "maxspan" not in query:
        raise GuardViolation("EQL sequences must declare maxspan")
    return index, body


# --------------------------------------------------------------------------
# DSL guard (restricted subset)
# --------------------------------------------------------------------------

_DSL_ALLOWED_TOP = {"query", "size", "sort", "_source", "aggs", "aggregations",
                    "fields", "track_total_hits", "search_after", "pit"}
_DSL_BANNED_SUBSTR = ("script", "runtime_mappings", "_delete", "pipeline")


def guard_dsl(index: str, body: dict) -> tuple[str, dict]:
    cfg = _cfg()
    check_index(index)
    for key in body:
        if key not in _DSL_ALLOWED_TOP:
            raise GuardViolation(f"DSL top-level key '{key}' not allowed")
    blob = str(body)
    for bad in _DSL_BANNED_SUBSTR:
        if bad in blob:
            raise GuardViolation(f"DSL contains banned construct '{bad}'")
    body["size"] = min(int(body.get("size", 100)), int(cfg.get("max_rows", 500)))
    # mandatory time bound: wrap in bool filter if none present
    if "@timestamp" not in blob:
        body["query"] = {
            "bool": {
                "must": [body.get("query", {"match_all": {}})],
                "filter": [{"range": {"@timestamp": {"gte": f"now-{cfg.get('max_lookback', '30d')}"}}}],
            }
        }
    return index, body
