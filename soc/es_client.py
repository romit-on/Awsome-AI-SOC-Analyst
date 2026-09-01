"""Thin HTTP client for Elasticsearch + Kibana with API-key auth.

Two clients, two keys:
  es_read()  -> read-only key, Elasticsearch data APIs only
  es_write() -> write-scoped key, Kibana Cases / alert status / findings index

All requests: TLS verified against ES_CA_CERT unless ES_INSECURE=1 (lab only),
30 s timeout, no retries on writes (idempotency handled by callers).
"""
from __future__ import annotations

import json
from typing import Any

import requests

from . import settings


class EsError(RuntimeError):
    pass


def _session(api_key: str) -> requests.Session:
    if not api_key:
        raise EsError("API key not configured (check /opt/ai-soc/.env)")
    s = requests.Session()
    s.headers.update({
        "Authorization": f"ApiKey {api_key}",
        "Content-Type": "application/json",
    })
    if settings.ES_INSECURE:
        s.verify = False
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    elif settings.ES_CA_CERT:
        s.verify = settings.ES_CA_CERT
    return s


def _request(sess: requests.Session, method: str, url: str,
             body: dict | None = None, headers: dict | None = None,
             timeout: int = 30) -> Any:
    r = sess.request(method, url, json=body, headers=headers or {}, timeout=timeout)
    if r.status_code >= 400:
        raise EsError(f"{method} {url} -> {r.status_code}: {r.text[:2000]}")
    if not r.text:
        return {}
    try:
        return r.json()
    except json.JSONDecodeError:
        return {"raw": r.text[:4000]}


# --------------------------------------------------------------------------
# Read-side (Elasticsearch data APIs)
# --------------------------------------------------------------------------

def search(index: str, body: dict, timeout: int = 30) -> dict:
    sess = _session(settings.ES_READ_KEY)
    return _request(sess, "POST", f"{settings.ES_URL}/{index}/_search", body, timeout=timeout)


def esql(query: str, timeout: int = 35) -> dict:
    sess = _session(settings.ES_READ_KEY)
    return _request(sess, "POST", f"{settings.ES_URL}/_query",
                    {"query": query}, timeout=timeout)


def eql(index: str, body: dict, timeout: int = 35) -> dict:
    sess = _session(settings.ES_READ_KEY)
    return _request(sess, "GET", f"{settings.ES_URL}/{index}/_eql/search", body, timeout=timeout)


# --------------------------------------------------------------------------
# Write-side (Kibana APIs + findings index)
# --------------------------------------------------------------------------

_KBN_HEADERS = {"kbn-xsrf": "ai-soc", "elastic-api-version": "2023-10-31"}


def kibana(method: str, path: str, body: dict | None = None) -> Any:
    sess = _session(settings.ES_WRITE_KEY)
    return _request(sess, method, f"{settings.KIBANA_URL}{path}", body,
                    headers=_KBN_HEADERS)


def index_doc(index: str, doc: dict) -> dict:
    sess = _session(settings.ES_WRITE_KEY)
    return _request(sess, "POST", f"{settings.ES_URL}/{index}/_doc", doc)
