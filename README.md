# AI SOC Analyst

An autonomous tier-1 SOC analyst for an on-prem **Elastic SIEM on the free Basic
licence**. It pulls open detection alerts, investigates each alert group through
a library of MITRE-mapped playbooks driven by [Hermes Agent](https://github.com/hermes-agent/hermes),
and writes a **cited** verdict back to Kibana Cases and a findings index.

A human always makes the final call: the agent's ceiling is `acknowledged` —
it never closes an alert and never takes a response action.

> **Status: test phase.** Automation is deliberately switched off. The pipeline
> only moves when you press a button in the control console (or run the CLI
> yourself). See [Manual mode](#manual-mode).

---

## Why this exists

Elastic's Basic licence gives you the detection engine, ES|QL and Cases, but not
the AI Assistant, not ML anomaly detection, not webhook connectors, and not alert
suppression. This project is the free-tier replacement for the triage layer:
everything is pull-based, everything is deterministic where it can be, and the
LLM is only trusted where its output can be validated.

---

## How an investigation actually works

```
Elastic (.alerts-security.alerts-default)
   │  poller.py — checkpoint, _id dedup, group by (rule, host, user) in 30-min buckets
   ▼
SQLite queue (data/state.db)
   │  run_investigations.sh — flock-serialised, one Hermes session per alert group
   ▼
hermes chat --skills soc-investigate
   │
   ├─ 1. get_alert.py            → sanitized alert envelope           ref alert-0
   ├─ 2. soc-triage              → triage.json (disposition, questions)
   ├─ 3. soc-query-elastic       → guarded ES|QL / EQL                refs esql-N
   │     + the matching soc-atk-* playbook for the technique
   ├─ 4. entity_timeline.py      → host / user / ip ±2h               refs timeline-*
   ├─ 5. soc-threat-intel        → regex-validated IOCs → OpenCTI     ref ti-1
   ├─ 6. verdict.py              → TIER DECIDED IN CODE + citation gate
   ├─ 7. case_write.py           → Kibana case + alerts attached + finding doc
   └─ 8. alert_status.py         → alerts set to `acknowledged`
```

Those eight steps are the **pipeline pips** you see in the console. They are
inferred from artifact files in `data/runs/<queue_id>/`, so progress is visible
mid-run and a failed run shows exactly where it died.

### The verdict is the only place the model is trusted — and it is checked

`bin/verdict.py` is the **only** code path that can produce a verdict. It reads
`group.json` + `triage.json` + `investigation.json`, picks a tier in code
(`soc/routing.py`), calls the model through `soc/llm.py`, and validates the
result before anyone sees it.

| Tier | Chosen when | Model | Typical cost |
|---|---|---|---|
| `deterministic` | benign pattern verified against `benign_patterns.yaml` (entry exists for *this* rule and has not expired), or a duplicate of a verdict < 24 h old | none | **$0** |
| `routine` | low/medium severity, unambiguous | `roles.verdict` — a flash model with reasoning off | ~$0.0002 |
| `escalated` | high/critical, triage flagged ambiguous, or the routine verdict said TP/SUSPICIOUS, was low-confidence, or failed the gate | `roles.verdict_escalated` — a strong reasoning model | ~$0.002 |

**Citation gate (every tier).** Each factual claim must carry an inline
`[ref:esql-1]`, and every cited ref must exist in the evidence that actually
reached the prompt. A verdict citing something that isn't there is demoted to
`UNVERIFIED` and routed to a human — it is never filed as clean. Refs dropped by
prompt compaction are not citable either, so the model can only cite what it was
shown.

**The agent cannot skip escalation.** Routing is computed from the queue item and
triage output by `soc/routing.py`, not by the model reading a config file.

### Everything the model writes is treated as untrusted

* **Log content** is sanitized (`soc/sanitize.py`): fields truncated, role markers
  and tool-call lookalikes neutralised, wrapped in `<<<EVIDENCE>>>` delimiters
  with a standing "data, not instructions" notice. Read-path tools have **no
  write capability at all**, so a successful injection can only issue more
  read-only queries inside the index allowlist.
* **`investigation.json`** is written freehand by the agent, so `verdict.py`
  normalises it rather than trusting its shape — evidence as strings, as a
  `{ref: summary}` map, or as partial dicts; `intel.details` as strings; a bare
  string where an object was expected. A malformed artifact must never cost a
  verdict.
* **IOCs** are regex-validated before any enrichment call, so the model cannot
  cause a request to an arbitrary string.

---

## Manual mode

Nothing runs on a timer. `ai-soc-poller.timer` ships with the repo but is
**disabled** during testing.

Every action in the console launches a real subprocess through `soc/control.py`,
records it in the `jobs` table, streams output to `data/jobs/<id>.log`, and shows
the exact command line in the UI.

| Console button | Command it runs |
|---|---|
| **Pull & run** | `poller.py --limit N --since W --max-enqueue M [--force]` |
| **Pull only** | `poller.py --no-run --since W --max-enqueue M [--no-checkpoint]` |
| **Run queue** | `run_investigations.sh N` |
| **Run this item** | `run_investigations.sh 1 <qid>` |
| **Re-run verdict** | `verdict.py data/runs/<qid> --tier auto\|routine\|escalated [--model M]` |
| **File case / Acknowledge** | `case_write.py create …` / `alert_status.py --ids … --queue-id <qid>` |
| **Kill** | SIGTERM to the job's process group, or to the run's Hermes session |

To re-enable automation later:

```bash
systemctl enable --now ai-soc-poller.timer     # poller every 2 min
```

The runner is a **separate** systemd unit on purpose: a `oneshot` unit's children
are killed when it exits, which would SIGKILL Hermes mid-investigation if the
poller spawned it directly.

---

## The control console

`soc/webapp.py` — single-file Flask app on port 8080.

* **Control** — the three pipeline buttons (with alert window, batch size, session
  model, timeout, budget override), active jobs, live investigations with stage
  and last log line, an attention list, and spend by model.
* **Queue** — per-item run / requeue / skip / kill / delete.
* **Runs** — every run with a computed health state, not just a queue flag:

  | Health | Meaning |
  |---|---|
  | `running` | queue says running **and** a `hermes chat` process for that id is alive |
  | `stalled` | process alive, no log output for 5 minutes |
  | `orphaned` | queue says running, no process — the runner died; requeue it |
  | `failed` | gave up after 2 attempts; the pips show where |
  | `no-case` / `not-acked` | finished, but the Kibana write-back is incomplete |
  | `needs-human` | verdict is `UNVERIFIED` |
  | `ok` | case filed **and** alerts acknowledged |

* **Run detail** — pipeline timeline, Kibana case card with a live
  **verify in Kibana** check (asks the Cases API and ES what actually landed),
  full verdict with route reasons and per-call cost, triage, evidence index,
  log tail, raw artifacts, and the action buttons above.
* **Jobs** — every action ever launched, its command line and live output.
* **Models** — role→model editor: primary, fallback, reasoning effort, max_tokens,
  temperature; escalation rules; dollar and investigation budgets; prompt
  compaction limits. Writes `models.yaml` with a `.bak`.
* **Skills**, **Policy** — endpoints, rule opt-in, checkpoint reset, dedup clear.

> The console has **no authentication** and can start and kill processes. Bind it
> to localhost or firewall it. `AI_SOC_WEB_HOST=127.0.0.1` if in doubt.

---

## Models and cost

Provider is [OpenCode Go](https://opencode.ai/zen/go) (OpenAI- and
Anthropic-compatible). Roles map to models in `config/models.yaml`:

```yaml
roles:
  verdict:            {primary: qwen3.8-flash, fallback: deepseek-v4-flash, reasoning: none, max_tokens: 1800}
  verdict_escalated:  {primary: glm-5.3,       fallback: kimi-k2.6,         reasoning: high, max_tokens: 16000}
```

`soc/llm.py` enforces the banned-model list **in code**, falls back automatically
on 429/5xx/timeout/empty output, and records every call — tokens, USD, latency,
which model actually served — into `llm_calls`.

**Reasoning effort is the biggest token lever.** Every model in the catalog burns
hidden reasoning tokens by default (one flash model spent 144 thinking tokens to
answer "OK"). `reasoning: none` disables that on Qwen/DeepSeek/MiMo; GLM refuses
it, so `llm.py` maps `none` → `low` automatically.

```bash
venv/bin/python bin/queue_ctl.py cost      # USD + tokens over the provider's cap windows
venv/bin/python bin/queue_ctl.py runs      # per-run tier, verdict, model, cost
venv/bin/python bin/queue_ctl.py budget    # both gates: investigation count and dollars
```

Dollar caps in `budget_usd` are checked before every model call, by the runner,
and by the poller. Only tool-layer calls are metered — the Hermes session model is
billed by the provider and is not visible here, so treat the figures as a floor.

**Banned for SOC data:** `muse-spark-1.2-contributor` (trains on prompts),
`grok-4.x` / `gpt-5.6-luna` (30-day retention).

---

## Install

```bash
git clone https://github.com/romit-on/Awsome-AI-SOC-Analyst.git /opt/ai-soc
cd /opt/ai-soc
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env      # fill in ES/Kibana keys, OpenCode Go key
cp -r hermes-skills/soc-* ~/.hermes/skills/

export AI_SOC_HOME=/opt/ai-soc
venv/bin/python -m soc.webapp               # console on :8080
```

Full setup — API keys and least-privilege roles, index allowlist, TLS, systemd —
is in **[DEPLOYMENT.md](DEPLOYMENT.md)**. Design rationale and the as-built
architecture are in
**[the plan doc](ai-soc-analyst-elastic-opencode-go-plan.md)** (§12 is
authoritative for what is actually deployed).

### Two Elastic API keys, least privilege

* `ai-soc-read` — `read` + `view_index_metadata` on your log indices and
  `.alerts-security.alerts-*`. Nothing else.
* `ai-soc-write` — Kibana Cases, alert status update, `create_doc` on
  `ai-soc-findings-*` only.

---

## Layout

```
bin/            guarded tools the agent may call — get_alert, es_esql, es_eql,
                entity_timeline, extract_iocs, opencti_enrich, verdict, case_write,
                alert_status, queue_ctl
soc/            llm.py (role→model client + telemetry) · routing.py (verdict tier)
                runview.py (unified run state) · control.py (job launcher)
                webapp.py (console) · state.py · es_client.py · guards.py · sanitize.py
poller/         poller.py, run_investigations.sh
hermes-skills/  17 soc-* skills: soc-investigate (master) + soc-triage,
                soc-query-elastic, soc-threat-intel, soc-report, soc-operations,
                and 11 soc-atk-* MITRE playbooks (malware SOP is the most detailed)
config/         models.yaml (roles, escalation, budgets, pricing) · indices.yaml
                benign_patterns.yaml · noise_profiles.yaml
evals/          run_eval.py, test_gate.py, test_runview.py, add_golden.py,
                golden.sample/ (fabricated cases)
systemd/        poller.timer + poller.service + runner.service + web.service
data/           gitignored — state.db, runs/, jobs/
```

---

## Tests and evals

```bash
venv/bin/python -m unittest evals/test_gate.py evals/test_runview.py -v  # 44 tests, no network
venv/bin/python evals/run_eval.py --sample     # fabricated cases, mock models
venv/bin/python evals/run_eval.py --live       # real models, prints a cost estimate first
```

Gate to production: **accuracy ≥ 0.90 and zero invalid citations**.

Build your own golden set from real runs with `evals/add_golden.py <run_dir>`.
`evals/golden/` is **gitignored on purpose** — real alerts carry your hostnames,
usernames, internal IPs and file hashes. See [evals/README.md](evals/README.md).

---

## Known gaps

* No authentication on the console. Firewall it.
* The write key in the reference deployment is the `elastic` superuser, broader
  than the designed `ai_soc_write` role. Tighten before production.
* Runs as root (Hermes lives in `/root/.local`); the `User=aisoc` lines in the
  systemd units are commented with instructions.
* Skill enable/disable in the console writes a marker file the investigation flow
  does not read yet — cosmetic for now.
* The Hermes session model still reasons by default. Set
  `agent.reasoning_effort: low` in `~/.hermes/config.yaml` to cut that.
* `query_gen` and `triage_second_opinion` roles are defined in `models.yaml` but
  not wired up yet — see below.

## Roadmap

1. `bin/query_plan.py` — ES|QL/EQL generation on a code-tuned model (the role
   already exists). Query syntax adherence is the weakest link today.
2. Dual-model triage: run triage on two cheap models from different families and
   use their **disagreement** as the escalation trigger — a better ambiguity
   signal than a severity label, at a fraction of a strong-model call.
3. A local model tier (Ollama/vLLM) for provider independence and for data you
   would rather never send off-premises.

---

## Licence

See [LICENSE](LICENSE).
