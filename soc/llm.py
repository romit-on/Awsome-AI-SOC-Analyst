"""Role-based LLM client for the tool layer (OpenCode Go gateway).

One entry point: complete(role, system, user) -> LLMResult.
  * role -> {primary, fallback, reasoning, max_tokens, temperature} from
    config/models.yaml `roles`; fallback is tried on 429/5xx/timeout/empty.
  * banned_models is enforced here, in code.
  * reasoning_effort is set per call: "none" kills hidden thinking tokens on
    Qwen/DeepSeek/MiMo; GLM refuses "none" so it is mapped to "low".
  * every attempt (success or failure) is written to state.llm_calls with
    tokens, USD (from `pricing`), latency — this is the cost telemetry.
  * a dollar budget gate (budget_usd) runs BEFORE each call.

Transport: all catalog models were verified on /chat/completions; the
Anthropic-style /messages transport is kept for models that ever need it
(set `model_settings.<id>.transport: messages`).
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from . import settings, state

TRANSIENT_HTTP = {408, 409, 425, 429, 500, 502, 503, 504}
ANTHROPIC_VERSION = "2023-06-01"


class LLMError(RuntimeError):
    """All candidates failed."""


class BudgetExceeded(LLMError):
    """Dollar cap reached — caller should degrade to UNVERIFIED/human."""


class PolicyError(LLMError):
    """Model banned or role unknown."""


@dataclass
class LLMResult:
    text: str
    model: str
    role: str
    transport: str
    usage: dict
    cost_usd: float
    latency_ms: int
    finish_reason: str | None = None
    attempts: list[dict] = field(default_factory=list)

    def json(self) -> Any:
        return parse_json(self.text)


# --- config helpers ----------------------------------------------------------

def _cfg() -> dict:
    return settings.models_cfg()


def role_config(role: str, cfg: dict | None = None) -> dict:
    cfg = cfg or _cfg()
    roles = cfg.get("roles") or {}
    rc = dict(roles.get(role) or {})
    if not rc:
        raise PolicyError(f"unknown LLM role {role!r} (add it to config/models.yaml roles)")
    # legacy override still honoured for the escalated verdict
    if role == "verdict_escalated" and cfg.get("escalation_model"):
        rc["primary"] = cfg["escalation_model"]
    return rc


def candidates(role: str, cfg: dict | None = None,
               model_override: str | None = None) -> list[str]:
    cfg = cfg or _cfg()
    banned = set(cfg.get("banned_models") or [])
    if model_override:
        if model_override in banned:
            raise PolicyError(f"model {model_override} is banned by policy")
        return [model_override]
    rc = role_config(role, cfg)
    out = []
    for m in (rc.get("primary"), rc.get("fallback")):
        if m and m not in out:
            if m in banned:
                continue
            out.append(m)
    if not out:
        raise PolicyError(f"no allowed model for role {role!r} (all banned?)")
    return out


def _reasoning_for(model: str, requested: str | None) -> str | None:
    """Map the role's reasoning setting to what the model family accepts."""
    if not requested:
        return None
    r = str(requested).lower()
    if model.startswith("glm") and r == "none":
        return "low"           # GLM: thinking-only, refuses "none"
    return r


def price_usd(model: str, prompt_tokens: int, completion_tokens: int,
              cfg: dict | None = None) -> float:
    pricing = (cfg or _cfg()).get("pricing") or {}
    pin, pout = pricing.get(model) or pricing.get("default") or [0.0, 0.0]
    return (prompt_tokens * float(pin) + completion_tokens * float(pout)) / 1_000_000


# --- transports ----------------------------------------------------------------

def _post(path: str, body: dict, headers: dict, timeout: int) -> requests.Response:
    return requests.post(f"{settings.OPENCODE_GO_BASE}{path}", json=body,
                         headers=headers, timeout=timeout)


def _call_chat(model: str, system: str, user: str, *, max_tokens: int,
               temperature: float, reasoning: str | None, timeout: int) -> tuple[str, dict, str | None]:
    body: dict[str, Any] = {
        "model": model, "temperature": temperature, "max_tokens": max_tokens,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
    }
    if reasoning:
        body["reasoning_effort"] = reasoning
    r = _post("/chat/completions", body,
              {"Authorization": f"Bearer {settings.OPENCODE_GO_API_KEY}"}, timeout)
    if r.status_code != 200:
        raise _http_error(r)
    data = r.json()
    choice = (data.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    text = (msg.get("content") or "").strip()
    usage = _norm_usage(data.get("usage") or {})
    return text, usage, choice.get("finish_reason")


def _call_messages(model: str, system: str, user: str, *, max_tokens: int,
                   temperature: float, reasoning: str | None, timeout: int) -> tuple[str, dict, str | None]:
    body: dict[str, Any] = {
        "model": model, "max_tokens": max_tokens, "temperature": temperature,
        "system": system, "messages": [{"role": "user", "content": user}],
    }
    if reasoning == "none":
        body["thinking"] = {"type": "disabled"}
    r = _post("/messages", body, {
        "Authorization": f"Bearer {settings.OPENCODE_GO_API_KEY}",
        "x-api-key": settings.OPENCODE_GO_API_KEY,
        "anthropic-version": ANTHROPIC_VERSION,
    }, timeout)
    if r.status_code != 200:
        raise _http_error(r)
    data = r.json()
    text = "".join(b.get("text", "") for b in data.get("content") or []
                   if b.get("type") == "text").strip()
    u = data.get("usage") or {}
    usage = {"prompt_tokens": int(u.get("input_tokens") or 0),
             "completion_tokens": int(u.get("output_tokens") or 0),
             "reasoning_tokens": 0,
             "cached_tokens": int(u.get("cache_read_input_tokens") or 0)}
    return text, usage, data.get("stop_reason")


class _HTTPError(RuntimeError):
    def __init__(self, status: int, msg: str):
        super().__init__(f"HTTP {status}: {msg}")
        self.status = status


def _http_error(r: requests.Response) -> _HTTPError:
    try:
        msg = json.dumps(r.json().get("error") or r.json())[:300]
    except Exception:  # noqa: BLE001
        msg = r.text[:300]
    return _HTTPError(r.status_code, msg)


def _norm_usage(u: dict) -> dict:
    det_c = u.get("completion_tokens_details") or {}
    det_p = u.get("prompt_tokens_details") or {}
    return {"prompt_tokens": int(u.get("prompt_tokens") or 0),
            "completion_tokens": int(u.get("completion_tokens") or 0),
            "reasoning_tokens": int(det_c.get("reasoning_tokens") or 0),
            "cached_tokens": int(det_p.get("cached_tokens") or 0)}


# --- public API ----------------------------------------------------------------

def complete(role: str, system: str, user: str, *, run_id: str | None = None,
             model_override: str | None = None, max_tokens: int | None = None,
             temperature: float | None = None, reasoning: str | None = None,
             timeout: int = 180, cfg: dict | None = None) -> LLMResult:
    """Call the role's primary model, fall back once, record telemetry."""
    cfg = cfg or _cfg()
    if not settings.OPENCODE_GO_API_KEY:
        raise LLMError("OPENCODE_GO_API_KEY not set")
    ok, why = state.cost_ok(cfg.get("budget_usd"))
    if not ok:
        raise BudgetExceeded(f"LLM dollar budget exhausted: {why}")

    rc = role_config(role, cfg) if not model_override else {}
    max_tokens = int(max_tokens or rc.get("max_tokens") or 4000)
    temperature = float(temperature if temperature is not None else rc.get("temperature", 0.1))
    reasoning = reasoning or rc.get("reasoning")
    model_settings = cfg.get("model_settings") or {}

    attempts: list[dict] = []
    for model in candidates(role, cfg, model_override):
        ms = model_settings.get(model) or {}
        transport = ms.get("transport", "chat")
        eff = _reasoning_for(model, ms.get("reasoning", reasoning))
        fn = _call_messages if transport == "messages" else _call_chat
        t0 = time.time()
        try:
            text, usage, finish = fn(model, system, user, max_tokens=max_tokens,
                                     temperature=temperature, reasoning=eff, timeout=timeout)
            latency = int((time.time() - t0) * 1000)
            cost = price_usd(model, usage["prompt_tokens"], usage["completion_tokens"], cfg)
            if not text:
                err = f"empty content (finish_reason={finish}); raise roles.{role}.max_tokens"
                state.record_llm_call(run_id=run_id, role=role, model=model, transport=transport,
                                      cost_usd=cost, latency_ms=latency, ok=False, error=err, **usage)
                attempts.append({"model": model, "error": err})
                continue
            state.record_llm_call(run_id=run_id, role=role, model=model, transport=transport,
                                  cost_usd=cost, latency_ms=latency, ok=True, **usage)
            attempts.append({"model": model, "ok": True})
            return LLMResult(text=text, model=model, role=role, transport=transport,
                             usage=usage, cost_usd=cost, latency_ms=latency,
                             finish_reason=finish, attempts=attempts)
        except (requests.Timeout, requests.ConnectionError) as e:
            err = f"{type(e).__name__}"
        except _HTTPError as e:
            err = str(e)
            if e.status not in TRANSIENT_HTTP and e.status != 400:
                # 401/403/404: not going to work on the fallback either
                state.record_llm_call(run_id=run_id, role=role, model=model, transport=transport,
                                      latency_ms=int((time.time() - t0) * 1000), ok=False, error=err)
                raise LLMError(f"{model}: {err}") from e
        except (ValueError, KeyError) as e:   # malformed JSON body
            err = f"bad response: {e}"
        state.record_llm_call(run_id=run_id, role=role, model=model, transport=transport,
                              latency_ms=int((time.time() - t0) * 1000), ok=False, error=err)
        attempts.append({"model": model, "error": err})
    raise LLMError("all models failed: " + "; ".join(
        f"{a['model']}: {a.get('error')}" for a in attempts))


_JSON_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


def parse_json(text: str) -> Any:
    """Tolerant JSON extraction: strips code fences, trims to the outer braces."""
    t = _JSON_FENCE.sub("", text.strip()).strip()
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        pass
    start, end = t.find("{"), t.rfind("}")
    if start >= 0 and end > start:
        return json.loads(t[start:end + 1])
    raise json.JSONDecodeError("no JSON object found", t[:80], 0)
