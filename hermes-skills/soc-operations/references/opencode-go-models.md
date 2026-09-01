# OpenCode Go (opencode.ai/zen/go/v1) — model facts

Endpoints: OpenAI-compatible `/chat/completions` (glm, kimi, deepseek, longcat,
mimo, hy); Anthropic-compatible `/messages` (qwen, minimax). Catalog:
`GET /models` with `Authorization: Bearer sk-...` (33 models as of 2026-08).

## Reasoning models return EMPTY content if max_tokens is too small
glm-5.3 / kimi-k* are reasoning models: they emit a `reasoning_content` field
BEFORE the final `content`, and BOTH count against `max_tokens`. With
`max_tokens=1200` they exhaust the budget mid-thinking ->
`finish_reason: "length"`, `content: ""`. The downstream tool then reports
"model returned non-JSON" with raw="".

Fix (applied to `bin/verdict_escalate.py` 2026-08-30):
- `max_tokens >= 16000`, `timeout >= 180`.
- Guard: if `content` is empty, raise a clear error mentioning
  `finish_reason` instead of misreporting "non-JSON".

Diagnostic quick check: a simple short prompt returns `content` correctly
(proving the model + key are fine), while the real large payload returns empty
content — that signature points at the token budget, not the model.

## Privacy / banned models for SOC data (enforce in code, not convention)
- `muse-spark-1.2-contributor` — trains on prompts. HARD ban.
- `grok-4.6` / `gpt-5.6-luna` — 30-day retention. Avoid for raw log payloads.
- `deepseek` ZDR is a monthly-renewed agreement — re-verify if standardized on.

## Tiering / budget
Cheap session model `glm-5.3-flash` for bulk triage/query; escalation (verdict)
uses `glm-5.3` (or `kimi-k2.6` / `kimi-k3`). Escalation is the only expensive
call — keep it rare. Catalog churn is real; the role->model map lives in
`config/models.yaml`, and any swap should be re-gated on the eval harness.
