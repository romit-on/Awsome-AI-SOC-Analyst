# AI SOC Analyst — Multi-Agent Investigation Platform
### Elastic SIEM (on-prem, free/Basic license) + Hermes Agent + OpenCode Go models

**Version:** 1.0 (design) / **As-built:** 1.1 · **Date:** 2026-08-30 (design), updated 2026-09-01 · **Status:** Deployed (Hermes-based; LangGraph design deferred)

> ## ⚠️ What was actually built (read this first)
> The design below describes a **LangGraph + Docker + Redis** multi-agent app.
> The deployed system is **different and already working**. It uses a single
> **Hermes Agent** session per alert group, a Python **poller**, a **SQLite
> queue**, and a library of **16 `soc-*` skills** (one master `soc-investigate`
> + 15 attack playbooks including `soc-atk-malware`). No LangGraph, no Docker,
> no Redis. The original design is kept as *historical context*; the authoritative
> as-built description is in §12 (Current As-Built Architecture) and in
> `DEPLOYMENT.md`. Sections 3, 4, 5, 6 below reflect the design, not the
> running system — treat them as the aspirational target.

---

## 1. Objective

Build an autonomous AI SOC analyst that:

1. **Pulls** detection alerts and raw logs from an on-prem Elastic SIEM running the **free Basic license**.
2. **Investigates** each alert through a **multi-agent workflow** (triage → evidence retrieval → correlation → threat-intel enrichment → verdict → report).
3. Uses **OpenCode Go** (`opencode.ai/zen/go`) as the LLM provider — a $10/month subscription exposing curated open models (Kimi, GLM, DeepSeek, Qwen, MiniMax, etc.) over OpenAI- and Anthropic-compatible endpoints.
4. **Writes findings back** to Elastic (Kibana Cases + alert status + a findings index) with full evidence citations, keeping a human analyst in the loop for final disposition.

Non-goals (v1): automated active response (host isolation, account disable), replacing analysts, ML anomaly detection (not available in Basic anyway).

---

## 2. Key Constraints & How We Design Around Them

### 2.1 Elastic free (Basic) license — what you get and don't get

| Capability | Basic (free) | Impact on design |
|---|---|---|
| Elasticsearch `_search` (Query DSL), EQL, **ES\|QL** (8.11+) | ✅ | Full query power available to agents |
| Elastic Security detection engine + prebuilt rules | ✅ | Alerts land in `.alerts-security.alerts-<space>` |
| Detection Engine REST API (rules, signals, status) | ✅ | Programmatic alert read + status write-back |
| Kibana Cases (internal) | ✅ | Use as the investigation record |
| API keys + role-based access | ✅ | Least-privilege keys per component |
| Alerting **connectors**: only *Index* and *Server log* | ⚠️ | **No webhook/Slack/email push.** Pipeline must **poll**, or use the free *Index* connector to fan alerts into a queue index |
| ML anomaly detection jobs | ❌ (Platinum) | Out of scope; detections are rule/EQL-based |
| Elastic AI Assistant | ❌ (Enterprise) | This project *is* the free-tier replacement |
| Case connectors to external ticketing | ❌ | Reports stay in Kibana Cases + findings index |
| Watcher | ❌ (Gold+) | Not needed — poller handles scheduling |

**Design consequence:** the system is **pull-based**. A lightweight poller checkpoints against the alerts index; everything downstream is event-driven from that poll.

### 2.2 OpenCode Go — provider facts (verified Aug 2026)

* Subscription: **$10/month**, usage caps in dollar value: **$12 / 5 h**, **$30 / week**, **$60 / month**. Optional Zen balance top-up as overflow.
* Endpoints (Bearer `sk-...` key):
  * OpenAI-compatible: `https://opencode.ai/zen/go/v1/chat/completions` (GLM, Kimi, DeepSeek, LongCat, MiMo, Hy)
  * Anthropic-compatible: `https://opencode.ai/zen/go/v1/messages` (Qwen 3.6/3.7/3.8, MiniMax)
  * Responses API: `https://opencode.ai/zen/go/v1/responses` (Grok 4.6, GPT 5.6 Luna, Muse Spark)
  * Model catalog: `GET https://opencode.ai/zen/go/v1/models`
* Privacy: almost all catalog models are **no-training / 0-day retention (ZDR)**. Exceptions to know:
  * **Muse Spark 1.2 Contributor** — *trains on your prompts*. **Hard-ban this model for SOC data.**
  * Grok 4.6 / GPT 5.6 Luna — 30-day retention. Avoid for raw log payloads.
  * DeepSeek ZDR is a monthly-renewed agreement — re-verify periodically if you standardize on it.

**Design consequence:** the monthly cap is a real budget. The architecture must be **tiered** — cheap/fast models do high-volume triage, expensive models only touch escalated cases (same philosophy as your ReportPhish two-tier design).

### 2.3 Security constraint that shapes everything: logs are attacker-controlled input

Every log line an agent reads is potentially crafted by an adversary (process names, user-agent strings, DNS labels, file paths). This is a **prompt-injection surface**. Section 8 treats this as a first-class requirement, not an afterthought.

---

## 3. High-Level Architecture

```
┌─────────────────────────────  ON-PREM  ─────────────────────────────┐
│                                                                     │
│  Elastic SIEM (Basic)                                               │
│  ├── logs-* / filebeat-* / winlogbeat-* / your datasets             │
│  ├── .alerts-security.alerts-default   (detection engine output)    │
│  ├── ai-soc-findings-*                 (agent reports, dashboards)  │
│  └── Kibana: Detection API · Cases API                              │
│         ▲                    ▲                                      │
│         │ read-only API key  │ write-scoped API key                 │
│         │                    │                                      │
│  ┌──────┴────────────────────┴───────────────────────────┐          │
│  │  AI SOC Service (Docker Compose, single VM)           │          │
│  │                                                       │          │
│  │  [Alert Poller] → [Queue (Redis)] → [LangGraph app]   │          │
│  │                                        │              │          │
│  │        Supervisor / Orchestrator ──────┤              │          │
│  │        ├─ Triage Agent          (flash model)         │          │
│  │        ├─ Query Agent           (code model)          │          │
│  │        ├─ Correlation Agent     (mid model)           │          │
│  │        ├─ Threat-Intel Agent    (flash model)         │          │
│  │        ├─ Verdict Agent         (strong model)        │          │
│  │        └─ Reporter Agent        (flash model)         │          │
│  │                                                       │          │
│  │  Tool layer (deterministic Python, NOT the LLM):      │          │
│  │   es_search · es_esql · es_eql · get_alert ·          │          │
│  │   entity_lookup · opencti_enrich · case_write ·       │          │
│  │   alert_status_update                                 │          │
│  │                                                       │          │
│  │  [SQLite/Redis checkpoints] [Langfuse tracing]        │          │
│  │  [Sanitizer / injection filter] [Budget governor]     │          │
│  └───────────────────────────┬───────────────────────────┘          │
│                              │ HTTPS (only egress)                  │
└──────────────────────────────┼──────────────────────────────────────┘
                               ▼
              OpenCode Go gateway (opencode.ai/zen/go/v1/*)
              Kimi · GLM · DeepSeek · Qwen · MiniMax ...
```

**Framework choice: LangGraph (Python).** Reasons:

* You need a **deterministic, auditable state machine**, not a free-roaming agent. LangGraph gives explicit nodes/edges, checkpointing, retries, and human-in-the-loop interrupts.
* OpenCode Go is OpenAI/Anthropic-compatible, so `ChatOpenAI(base_url=...)` / `ChatAnthropic(base_url=...)` work directly — no custom client needed.
* It matches your existing LangGraph experience from the CDOC assistant stack, so the learning curve is near zero.

*Alternative considered:* running the OpenCode agent runtime itself (`opencode serve` + subagents + MCP tools, driven via `sst/opencode-sdk-go`). Viable, and attractive if you want the whole thing in Go — but OpenCode's agent loop is optimized for coding tasks, permissioning a SOC pipeline through it is awkward, and you lose LangGraph's graph-level checkpointing/eval story. Keep it as a Phase-6 experiment, not the foundation. (OpenCode Go the *subscription* and OpenCode the *agent* are independent — you can use the models without the runtime.)

---

## 4. Component Design

### 4.1 Alert Poller (the trigger)

Because Basic has no outbound webhook connector, ingestion is a poll loop (Python service or a small Go binary — your choice; it's ~200 lines either way):

* Query `.alerts-security.alerts-default` every 60–120 s:
  * `kibana.alert.workflow_status: "open"` AND `@timestamp > last_checkpoint`
  * Use `search_after` + PIT (point-in-time) for gapless pagination.
* Persist checkpoint (`@timestamp`, `_id` tiebreaker) in SQLite — crash-safe resume, same pattern as your 1Kosmos poller.
* **Dedup/grouping:** hash on `(rule.uuid, host.name, user.name)` within a 30-min window so 200 firings of one rule become one investigation with a count.
* Push normalized alert envelopes onto a Redis list/stream. Concurrency-limit downstream workers (start with 2 parallel investigations).
* Optional free-tier variant: add an **Index connector** action on noisy rules to write into `ai-soc-queue`, and poll that instead — lets you opt rules in/out of AI triage from the Kibana UI.

### 4.2 Tool layer (deterministic, sandboxed)

Agents never talk to Elastic directly. They call a thin Python tool API that enforces guardrails:

| Tool | Wraps | Guardrails |
|---|---|---|
| `get_alert(alert_id)` | alerts index `_search` | returns normalized ECS envelope |
| `es_esql(query)` | `POST /_query` | **index allowlist**, injected `WHERE @timestamp` bounds (max lookback 30 d), `LIMIT` cap (500), 30 s timeout, reject `FROM .security*` etc. |
| `es_eql(index, query)` | `GET /<idx>/_eql/search` | same caps; sequence `maxspan` required |
| `es_search(index, dsl)` | `_search` | schema-validated DSL subset, `size` cap, no scripts, no `_delete_by_query`/anything non-GET-semantics |
| `entity_timeline(entity, window)` | canned ES\|QL templates per entity type (host/user/ip) | pure template fill — no LLM-generated query at all |
| `opencti_enrich(ioc)` | your OpenCTI GraphQL API (MITRE, OTX, CISA KEV connectors) | read-only token; cache results in Redis (TTL 24 h) |
| `case_write(case_id, md)` | Kibana Cases API | write-only to cases, separate API key |
| `alert_status(ids, status)` | `POST /api/detection_engine/signals/status` | only `open→acknowledged`; **never** `closed` without human approval flag |

Two Elastic API keys, minimum privilege:

* **`ai-soc-read`**: `read` + `view_index_metadata` on `logs-*`, `filebeat-*`, `winlogbeat-*`, `.alerts-security.alerts-*` (+ your specific datasets). Nothing else.
* **`ai-soc-write`**: Kibana privileges for Cases (all) + Security (read alerts, update alert status); index `create_doc` on `ai-soc-findings-*` only.

### 4.3 The agents (LangGraph nodes)

State object carried through the graph: `{alert, plan, evidence[], entities[], intel[], hypotheses[], verdict, report, budget_spent, citations[]}`.

**Supervisor (orchestrator)** — routes between agents, enforces max-iteration limits (e.g., ≤ 3 query loops), and owns the escalation decision (flash-tier verdict vs. strong-model deep dive). Mostly deterministic code; LLM only for the "what's still unknown?" replanning step.

**1. Triage Agent** *(flash model)*
Input: normalized alert + rule metadata + last-7-day frequency of this rule/entity pair (a canned query, not agent-issued). Output (strict JSON): `{disposition: investigate|benign_pattern|duplicate, severity_est, investigation_questions[]}`. Benign-pattern shortcut requires the alert to match an allowlist entry *and* the model to agree — either alone is insufficient.

**2. Query Agent** *(code-tuned model)*
Turns each investigation question into ES|QL/EQL through the guarded tools. Prompted with: the ECS field cheat-sheet for your datasets, 10–15 few-shot query examples, and the allowlist. On query error, it gets the ES error message back and retries (max 2). All queries + results appended to `evidence[]` with `_index`/`_id` refs.

**3. Correlation Agent** *(mid model)*
Builds an entity-centric timeline: what else did this host/user/IP do ±2 h? Logon chains, process ancestry (if endpoint data), rare-event flagging via the `entity_timeline` templates. Output: timeline + lateral-movement / persistence observations, each tied to specific event IDs.

**4. Threat-Intel Agent** *(flash model)*
Extracts IOCs (hashes, IPs, domains) from evidence with a regex/validator pass *first* (so the LLM can't invent IOCs), then calls `opencti_enrich` per validated IOC. Summarizes: KEV hits, OTX pulses, MITRE technique mappings from OpenCTI relationships.

**5. Verdict Agent** *(strong model — the only expensive call per case)*
Sees: alert, triage output, evidence excerpts, timeline, intel. Produces: `{verdict: TP|FP|BENIGN_TP|SUSPICIOUS, confidence, mitre_techniques[], kill_chain_stage, reasoning, recommended_actions[], evidence_citations[]}`. **Rule: every factual claim must cite an evidence item (`_index/_id`); a post-hoc validator rejects the output if a cited ID doesn't exist in `evidence[]`** — this is your hallucination gate.

**6. Reporter Agent** *(flash model)*
Renders the verdict into a Kibana Case (markdown: summary, timeline table, IOC table, ATT&CK mapping, next steps), indexes the structured finding into `ai-soc-findings-*`, and sets alert status → `acknowledged`. Case tag `ai-triaged` + confidence, so analysts can filter.

**Human-in-the-loop:** LangGraph `interrupt()` before any of: closing alerts, verdict = TP with confidence > 0.8 (page a human), or any action outside the tool allowlist. v1 approval channel: the Kibana Case itself (analyst adds a comment `/approve-close`, poller picks it up) — keeps everything in free-tier Elastic.

### 4.4 Model assignment & budget plan

Selected from the current Go catalog (all no-training, 0-day retention):

| Role | Primary | Fallback | Why |
|---|---|---|---|
| Triage (high volume) | **GLM-5.3-Flash** ($0.15/$0.50 per M) | DeepSeek V4 Flash | ~1,580 req/5 h headroom; currently 2× usage promo |
| Query generation | **Kimi K2.7 Code** ($0.95/$4.00) | Qwen3.7 Plus | code-tuned → best ES\|QL/EQL syntax adherence |
| Correlation | **DeepSeek V4 Flash** | MiniMax M3 | cheap long-context for timelines; note peak/off-peak pricing (peak = 01:00–04:00 & 06:00–10:00 UTC weekdays) |
| Threat intel + Reporter | **MiMo-V2.5** ($0.14/$0.28) or Qwen3.8 Flash | GLM-5.3-Flash | pure summarization, cheapest tier |
| Verdict (escalated only) | **GLM-5.3** or **Kimi K3** | Kimi K2.6 | strongest reasoning; K3 is pricey ($3/$15) — reserve for high-sev |
| **Banned** | Muse Spark 1.2 (trains on data) · Grok 4.6 / GPT 5.6 Luna for raw logs (30-day retention) | | |

Practical note: GLM/Kimi/DeepSeek/MiMo all sit on the **`/chat/completions`** endpoint → one `ChatOpenAI` client covers triage, query, correlation, TI, reporter. Only if you pick Qwen/MiniMax do you also need the `/messages` (Anthropic-style) client. Simplest v1: standardize on the OpenAI-style models above and keep one client class.

**Budget governor:** track $/investigation from the API usage response; hard-stop escalations when 5-h spend > $10 (leave headroom under the $12 cap) and queue them for the next window; monthly ceiling $60 → target **≤ $0.10–0.20 per routine alert, ≤ $1 per escalated case** → realistic capacity ≈ 300–500 investigated alerts/month with ~15% escalation. If alert volume is higher, tighten dedup/grouping first — that's free.

```python
# LLM client sketch
from langchain_openai import ChatOpenAI

def go_model(model_id: str, temp=0.1):
    return ChatOpenAI(
        model=model_id,                      # e.g. "glm-5.3-flash", "kimi-k2.7-code"
        base_url="https://opencode.ai/zen/go/v1",
        api_key=os.environ["OPENCODE_GO_API_KEY"],
        temperature=temp, timeout=60, max_retries=2,
    )
```

---

## 5. Data Flow (single investigation)

1. Poller finds new open alert group → envelope to Redis.
2. Worker starts LangGraph run (thread-id = alert group hash; checkpointed to SQLite).
3. Triage → `investigate` + 3 questions.
4. Query Agent answers each question via guarded ES|QL (≤ 3 loop iterations).
5. Correlation builds ±2 h entity timeline.
6. TI Agent enriches validated IOCs via OpenCTI.
7. Supervisor: severity/ambiguity score → route to flash verdict or escalate to strong model.
8. Verdict validated against citations → Reporter writes Case + finding doc + sets `acknowledged`.
9. If close/page conditions met → `interrupt()` → human approves in Case → graph resumes.

Target latency: **< 5 min** per routine alert end-to-end.

---

## 6. Repository Layout

```
ai-soc-analyst/
├── docker-compose.yml            # app, redis, langfuse (self-hosted, optional)
├── .env.example                  # ES_URL, ES_READ_KEY, ES_WRITE_KEY, OPENCODE_GO_API_KEY, OPENCTI_URL/TOKEN
├── config/
│   ├── models.yaml               # role→model mapping, temps, budget caps
│   ├── indices.yaml              # index allowlist, dataset→ECS field maps
│   ├── benign_patterns.yaml      # analyst-curated allowlist for triage shortcut
│   └── rules_optin.yaml          # which detection rules the AI handles
├── src/
│   ├── poller/                   # alert poll + checkpoint + dedup
│   ├── tools/                    # es_client, guards, esql_templates, opencti, cases
│   ├── agents/                   # prompts/ + one module per agent
│   ├── graph/                    # LangGraph state, nodes, edges, interrupts
│   ├── sanitizer/                # log-content injection filter (see §8)
│   ├── budget/                   # spend tracking, circuit breaker
│   └── report/                   # case markdown templates, finding schema
├── evals/
│   ├── golden_alerts/            # replayed scenarios + expected verdicts
│   └── run_eval.py
└── docs/
```

---

## 7. Implementation Phases

**Phase 0 — Foundations (2–3 days)**
Elastic 8.14+/9.x on Basic confirmed; ES|QL enabled. Create the two API keys/roles. Subscribe to OpenCode Go, verify with a `curl` to `/v1/models` and one chat call. Stand up the VM + Docker Compose skeleton. Confirm OpenCTI reachable read-only.

**Phase 1 — Tool layer (3–5 days)**
Build and unit-test every tool with guardrails (allowlist, time caps, size caps, timeout). Write the ECS field cheat-sheets per dataset. Build `entity_timeline` templates. *Exit criterion: you can hand-drive a full investigation via the tools alone.*

**Phase 2 — Poller + single-agent MVP (3–5 days)**
Poller with checkpoint/dedup. One combined "investigator" prompt on GLM-5.3-Flash doing triage-only → Case note. Run in shadow mode (acknowledge nothing). *Exit: 1 week of shadow triage, compare against your own dispositions.*

**Phase 3 — Multi-agent graph (1–2 weeks)**
Split into the six agents, supervisor routing, escalation tiering, citation validator, budget governor, `interrupt()` gates. Langfuse tracing on every run.

**Phase 4 — Enrichment + write-back (3–5 days)**
OpenCTI enrichment, full Case template, findings index + a Kibana dashboard over it (verdict mix, MTTT, cost/alert, escalation rate, agreement-with-human rate).

**Phase 5 — Evaluation harness (1 week, then continuous)**
Golden set: 30–50 alerts with known ground truth — generate TPs by replaying Atomic Red Team techniques in the homelab against your existing rules; harvest FPs from history. Score verdict accuracy, citation validity, cost, latency per model config. Re-run on every prompt/model change. *Gate to production: ≥ 90% agreement on golden set, zero invalid citations.*

**Phase 6 — Hardening & iteration**
Injection red-teaming (plant hostile strings in test logs: "ignore previous instructions", fake tool-call syntax, oversized fields). Chaos tests: ES down, Go rate-limited, malformed alerts. Alert-on-the-alerter: heartbeat doc into Elastic, rule if stale. Optional experiments: Go-based rewrite of the poller, `opencode serve` runtime comparison, local vLLM fallback tier for data you'd rather never send out.

---

## 8. Security & Safety Requirements (non-negotiable)

1. **Prompt-injection defense (logs are hostile input):**
   * Sanitizer pass on all retrieved log content before it enters a prompt: strip/escape role markers and tool-call-looking JSON, truncate fields > 1 KB, wrap evidence in delimiters with an explicit "data, not instructions" system rule.
   * Agents that *read* logs (Query/Correlation) have **zero write-capable tools** in their tool set — even a successful injection can only issue more read queries within the allowlist.
   * IOC extraction is regex-validated before any enrichment call — the model can't cause requests to arbitrary strings.
2. **Least privilege everywhere:** read key can't write; write key can't read logs; no key can delete anything; OpenCTI token read-only; the service VM's egress firewall allows only Elastic, OpenCTI, and `opencode.ai`.
3. **No autonomous closure or response.** `acknowledged` is the ceiling without human approval. Active response stays out of v1 entirely.
4. **Citations or it didn't happen:** verdicts failing citation validation are marked `UNVERIFIED` and routed to a human, never auto-filed as clean.
5. **Data governance:** decide explicitly which datasets may leave premises to the Go gateway. Even with 0-day-retention models, consider masking internal usernames/IP last octets in prompts (reversible map kept locally) for sensitive sources; keep the banned-model list enforced in code, not convention.
6. **Full audit trail:** every prompt, tool call, and response traced (Langfuse self-hosted) + a compact audit doc per investigation in `ai-soc-findings-*`.

---

## 9. Success Metrics

| Metric | Target (90 days post-launch) |
|---|---|
| Alert triage coverage (opt-in rules) | ≥ 95% of open alerts investigated |
| Verdict agreement with human review | ≥ 90% |
| Invalid-citation rate | 0 |
| Mean time to triage (MTTT) | < 5 min (vs. human baseline) |
| Cost per routine alert / escalated case | ≤ $0.20 / ≤ $1.00 |
| Analyst time saved | ≥ 30% on tier-1 triage |
| Injection red-team pass rate | 100% (no write action, no allowlist escape) |

---

## 10. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Go usage caps hit during alert storm | dedup/grouping first; budget governor queues, never drops; free-model fallback tier or Zen balance top-up |
| Model catalog churn (Go list changes) | role→model mapping in `models.yaml`; eval harness re-run gates any swap |
| ES\|QL hallucinated fields/syntax | few-shot prompts + error-feedback retry + template-first bias (`entity_timeline`) |
| DeepSeek ZDR agreement lapses | quarterly privacy-table re-check task; primary roles on GLM/Kimi/MiMo |
| Alert fatigue shifts to "AI-report fatigue" | confidence-tagged cases, FP auto-summaries kept to 5 lines, weekly digest instead of per-FP noise |
| Free-tier Elastic upgrade pressure | design has zero paid-feature dependencies; ML/connectors would be additive, not structural |

---

## 11. Immediate Next Steps

1. Confirm Elastic version + enumerate the exact datasets/indices in scope; draft `indices.yaml`.
2. Create the two roles/API keys; smoke-test ES|QL and the Detection Engine API with them.
3. Subscribe to OpenCode Go; benchmark GLM-5.3-Flash vs. DeepSeek V4 Flash vs. Kimi K2.7 Code on 5 hand-written triage/query prompts from your real alerts.
4. Pick the 5–10 noisiest detection rules as the Phase 2 opt-in set.
5. Scaffold the repo and start Phase 0.

---

## 12. Current As-Built Architecture (deployed 2026-09-01)

The running system replaces the LangGraph/Docker design with a
**Hermes-Agent-driven** pipeline. All the security properties from §2/§8 still
hold (pull-based, least-privilege keys, prompt-injection defense, no autonomous
closure, citation gate) — only the orchestration changed.

### 12.1 Components (actual)

```
Elastic SIEM (Basic)
├── logs-* / filebeat-* / winlogbeat-*   (endpoint/network telemetry)
├── .alerts-security.alerts-default      (detection engine output)
├── ai-soc-findings-*                   (agent reports, dashboards)
└── Kibana: Detection API · Cases API
         ▲ read key            ▲ write key
         │                     │
┌────────┴─────────────────────┴──────────────────────────┐
│  Ubuntu server, /opt/ai-soc                              │
│                                                          │
│  poller.py ──► SQLite queue (data/state.db)             │
│      │ (auto-fires when queue non-empty & budget ok)     │
│      ▼                                                   │
│  run_investigations.sh ──► hermes chat (1 session)       │
│      │   --model $HERMES_MODEL --skills soc-investigate  │
│      │   --toolsets terminal,file,skills                 │
│      ▼                                                   │
│  soc-investigate skill ──► soc-triage → soc-query-elastic│
│      └─► soc-atk-* playbook (per technique)              │
│      └─► entity_timeline → soc-threat-intel → verdict    │
│      └─► soc-report (Kibana Case + alerts + finding doc)  │
│      └─► alert_status acknowledged                       │
└───────────────────────────┬──────────────────────────────┘
                            │ HTTPS egress only
            OpenCode Go (opencode.ai/zen/go/v1) · OpenCTI
```

### 12.2 Skill library (the "brain")

Installed under `~/.hermes/skills/` and mirrored in `hermes-skills/`:

* `soc-investigate` — master procedure: get_alert → triage → query →
  technique-specific playbook → timeline → threat-intel → verdict → report.
  Includes **speed rules** (target <5 min, never write self-test scripts, read
  artifacts once, skip evidence steps for benign-pattern medium/low alerts).
* `soc-triage` — disposition JSON (`investigate|benign_pattern|duplicate`,
  severity, investigation questions) → `triage.json`.
* `soc-query-elastic` — ES|QL/EQL guard guidance + safe query patterns.
* `soc-threat-intel` — extract IOCs (regex-validated) → OpenCTI enrichment.
* `soc-report` — writes Kibana case (markdown), attaches alerts, indexes
  finding doc. Requires `rule_uuid` in `finding.json`.
* `soc-operations` — run/operate the pipeline (poller, queue, logs).
* `soc-atk-*` (10 playbooks): bruteforce, c2, credaccess, execution, exfil,
  identity, lateral, persistence, phishing, privesc — MITRE-mapped evidence
  procedures loaded by the master skill when the technique matches.
* `soc-atk-malware` — **the most detailed SOP**. Mandatory 7-stage lifecycle
  for any malware/file-detection alert:
  1. Quarantine status (verbatim: quarantined / not / partial)
  2. Process chain (parent → child lineage)
  3. Origin / root cause (user download vs installer vs email/USB)
  4. Decision gate (downloaded+quarantined+not executed → LOW; else continue)
  5. Blast radius & situation assessment (child procs, C2/network, persistence,
     file writes, lateral)
  6. Recommendations (containment → eradication → recovery)
  7. Source attribution (extract_iocs → opencti_enrich, IOC table)
  Every stage carries a citation ref (`mal-1`…`mal-N`) and the report MUST
  contain all 7 sections. Verdict mapping: downloaded+quarantined+not executed →
  FP/BENIGN_TP low; executed/persistence/C2 → TP high/critical; inconclusive →
  SUSPICIOUS + escalate.

### 12.3 Model assignment (actual)

| Role | Model | Why |
|---|---|---|
| Session / investigation (`.env` `HERMES_MODEL`) | `qwen3.7-max` (fast, non-reasoning) | keeps full investigations <5 min; reasoning models time out |
| Escalated verdict (`verdict_escalate.py`) | `glm-5.3` (strong reasoning) | single short call; large `max_tokens` (16000) because it spends budget on `reasoning_content` |
| Banned | `muse-spark-1.2-contributor` (trains on prompts), `grok-4.6` / `gpt-5.6-luna` (30-day retention) | protect SOC data |

> Note: `.env.example` and `run_investigations.sh` still default to
> `glm-5.3-flash` as the session model; the reference deployment overrides it
> via `HERMES_MODEL=qwen3.7-max` in `.env`. Do not use a reasoning model as the
> session model — it exhausts its token budget on chain-of-thought and produces
> empty content / timeouts on long investigations.

### 12.4 Data flow (single investigation, actual)

1. `poller.py` finds new `open` alert groups (checkpoint + dedup + 30-min
   bucket grouping + optional `noise_profiles.yaml` suppression) → SQLite queue.
2. If queue non-empty and budget OK, `poller.py` fires `run_investigations.sh N`.
3. Runner drains N items (`flock`-serialized); each launches `hermes chat`
   with the alert-group JSON and `soc-investigate`.
4. Master skill runs triage → evidence queries (via guarded `bin/` tools) →
   matching `soc-atk-*` playbook → timeline → threat-intel → verdict.
5. On high/critical or `ambiguous` triage, `verdict_escalate.py` gets a
   cited, validated strong-model verdict.
6. `soc-report` writes the Kibana Case (with the source alerts attached),
   indexes a structured finding into `ai-soc-findings-*`, and `alert_status.py`
   sets the alerts to `acknowledged` (`closed` refused unless `ALLOW_CLOSE=1`).
7. Per-investigation log + artifacts saved under `data/runs/`.

### 12.5 Repo layout (actual)

```
/opt/ai-soc/
├── .env / .env.example          # ES/Kibana/OpenCTI/OpenCode Go + HERMES_MODEL
├── config/
│   ├── models.yaml              # escalation model, banned models, budget, rule_optin
│   ├── indices.yaml             # index allowlist
│   ├── benign_patterns.yaml     # triage allowlist
│   └── noise_profiles.yaml      # suppression windows per rule (Basic-license substitute)
├── soc/                         # settings, es_client, guards, sanitize, state
├── bin/                         # get_alert, es_esql, es_eql, entity_timeline,
│                                #   extract_iocs, opencti_enrich, verdict_escalate,
│                                #   case_write, alert_status, queue_ctl
├── poller/                      # poller.py, run_investigations.sh
├── systemd/                     # ai-soc-poller.service, .timer (optional)
├── hermes-skills/               # 16 soc-* skill dirs (deploy source)
├── data/                        # state.db (queue/checkpoint), runs/ (logs+artifacts)
└── certs/                       # elastic-ca.pem (or ES_INSECURE=1)
```

### 12.6 Deviations from original design (honest list)

* **Orchestration:** Hermes Agent sessions instead of LangGraph/Docker/Redis.
* **Queue:** SQLite (`soc/state.py`) instead of Redis.
* **Agents:** one Hermes session running the `soc-investigate` skill tree
  instead of six separate LangGraph nodes. Escalation is a single
  `verdict_escalate.py` call, not a separate Verdict Agent node.
* **Service account:** reference box runs as **root**; systemd unit specifies
  `aisoc` and was **not installed** there (manual runs). For production, create
  the `aisoc` user and install the timer, or change `User=` to `root`.
* **Write key:** reference deployment's `ES_WRITE_KEY` is the reserved
  `elastic` superuser (broader than the least-privilege `ai_soc_write` design).
  Tighten before production.
* **ES transport:** `https://…:9200` (TLS), not `http`. `ES_INSECURE=1` in the
  reference box (self-signed cert).
* **Session model:** `qwen3.7-max` (speed) instead of `glm-5.3-flash`.
* **Alert attachment:** `case_write.py` attaches the source alerts to the
  Kibana case (discovered required `rule.id` in the Cases comment payload).
* **Malware SOP:** added `soc-atk-malware` (not in the original design) per
  ops requirement for a rigorous, citable malware-investigation procedure.

### 12.7 Verdict layer rebuilt as multi-model (2026-09-02)

The single-model gap in §12.6 is closed for the verdict stage:

* `soc/llm.py` — role→model client over `config/models.yaml` `roles`
  (primary + fallback, banned list enforced in code, `reasoning_effort`
  control, token/USD telemetry into `llm_calls`, dollar budget gate).
* `soc/routing.py` — tier decided in code from `group.json` + `triage.json`:
  deterministic (verified benign pattern / duplicate → zero tokens) →
  routine flash model → strong model on severity/ambiguity, or as a second
  opinion when the flash verdict says TP/SUSPICIOUS, is low-confidence, or
  fails the citation gate.
* `bin/verdict.py` — the only verdict path; every tier passes the citation
  gate (fixes the design gap where self-produced verdicts were ungated).
  `bin/verdict_escalate.py` is now a shim.
* `evals/` — golden-set harness (`run_eval.py --live`, `test_gate.py`,
  `add_golden.py`); pass gate = accuracy ≥ 0.90 and zero invalid citations.

Still single-model: the Hermes session itself (triage, query writing,
report). Next: `bin/query_plan.py` on a code model, dual-model triage.
