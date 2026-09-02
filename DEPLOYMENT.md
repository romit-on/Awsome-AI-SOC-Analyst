# AI SOC Analyst — Deployment Guide (Hermes Agent orchestrator)

Target: Ubuntu 22.04/24.04 server that already runs (or can reach) Hermes Agent,
with network access to on-prem Elastic (Basic license), Kibana, OpenCTI, and
`opencode.ai` (OpenCode Go).

Everything below is copy-paste in order. Placeholders you must replace are
written like `<THIS>`.

> **As-built reality check:** The design originally called for a LangGraph +
> Docker + Redis multi-agent app. What is actually deployed is simpler and
> already working: a Python **poller**, a **SQLite queue**, and one
> **Hermes Agent** session per alert group, driven by a library of `soc-*`
> skills (one master `soc-investigate` + 15 attack playbooks). This guide
> documents the *built* system, not the aspirational one.

---

## Step 0 — What runs where

```
Elastic + Kibana (existing, on-prem, free Basic)
        ▲ pull-only (API keys)
Ubuntu server
├── /opt/ai-soc                 <- this project (tools, poller, config, data)
├── Hermes Agent (~/.hermes)    <- orchestrator; skills in ~/.hermes/skills/
└── systemd timer (optional)    <- runs the poller every 2 min
        │ only egress: opencode.ai (models), OpenCTI (enrichment)
```

Flow per alert group:
`poller.py` → SQLite queue → `run_investigations.sh` → `hermes chat`
(master `soc-investigate` skill, session model from `.env` `HERMES_MODEL`)
→ guarded Python tools → Kibana Case (+ alerts attached) + findings index →
alerts set to `acknowledged`. Strong-model verdicts (high/critical, or
`ambiguous` triage) go through `bin/verdict_escalate.py` directly to the
OpenCode Go API.

---

## Step 1 — System prep

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip git curl xz-utils flock || sudo apt install -y util-linux
sudo adduser --disabled-password --gecos "" aisoc
```

Unpack this project to `/opt/ai-soc`:

```bash
sudo mkdir -p /opt/ai-soc
sudo tar -xzf ai-soc-hermes.tar.gz -C /opt/ai-soc --strip-components=1   # or cp -r
sudo chown -R aisoc:aisoc /opt/ai-soc
sudo -u aisoc python3 -m venv /opt/ai-soc/venv
sudo -u aisoc /opt/ai-soc/venv/bin/pip install -r /opt/ai-soc/requirements.txt
sudo -u aisoc mkdir -p /opt/ai-soc/data/runs /opt/ai-soc/certs
sudo -u aisoc cp /opt/ai-soc/.env.example /opt/ai-soc/.env
sudo chmod 600 /opt/ai-soc/.env
```

> The reference deployment runs the service as **root** (not `aisoc`); the
> systemd unit uses `User=aisoc`. If you run as root, either create the `aisoc`
> user for the timer or edit `systemd/ai-soc-poller.service` `User=` to `root`.

Copy your Elastic CA cert to `/opt/ai-soc/certs/elastic-ca.pem` (or set
`ES_INSECURE=1` in `.env` for a lab). **Note:** the live deployment uses
`ES_INSECURE=1` with a self-signed cert, and the ES URL is **HTTPS** (port 9200
is TLS — `http://…:9200` will fail).

---

## Step 2 — Elastic roles (run in Kibana → Dev Tools)

Read-only role (adjust index patterns to your datasets):

```
POST /_security/role/ai_soc_read
{
  "indices": [
    {
      "names": ["logs-*","filebeat-*","winlogbeat-*","auditbeat-*",".alerts-security.alerts-*"],
      "privileges": ["read","view_index_metadata"]
    }
  ]
}
```

Write role — findings index only on the ES side:

```
POST /_security/role/ai_soc_write
{
  "indices": [
    { "names": ["ai-soc-findings-*"], "privileges": ["create_index","create_doc","auto_configure"] }
  ]
}
```

Kibana privileges for the write key (Cases + alert status). Create via Kibana
role API — **feature ids vary by stack version**; check yours with
`GET kbn:/api/features` first, then:

```
PUT kbn:/api/security/role/ai_soc_kibana
{
  "elasticsearch": { "indices": [] },
  "kibana": [
    {
      "base": [],
      "feature": {
        "siemV3": ["read"],
        "securitySolutionCasesV3": ["all"]
      },
      "spaces": ["default"]
    }
  ]
}
```

> If `siemV3` / `securitySolutionCasesV3` are rejected, use the ids your
> `GET kbn:/api/features` returns (older stacks: `siem`,
> `securitySolutionCases`). The alert-status update needs the SIEM feature
> with alert write; on newer stacks grant `siemV3: ["all"]` if
> `["read"]` refuses the status endpoint.

---

## Step 3 — API keys (Dev Tools)

```
POST /_security/api_key
{ "name": "ai-soc-read", "role_descriptors": {
    "ai_soc_read": { "indices": [ { "names": ["logs-*","filebeat-*","winlogbeat-*","auditbeat-*",".alerts-security.alerts-*"], "privileges": ["read","view_index_metadata"] } ] } } }
```

```
POST /_security/api_key
{ "name": "ai-soc-write" }
```

> The write key inherits from its creating user unless restricted — best
> practice: create it as (or grant it) a user holding only `ai_soc_write` +
> `ai_soc_kibana`. In the reference deployment the write key is the reserved
> `elastic` superuser (broader than least-privilege) — tighten this before
> production by scoping it to `ai_soc_write` + `ai_soc_kibana` only.

Each response returns `"encoded": "<BASE64>"`. Put those into `.env`:

```bash
sudo -u aisoc nano /opt/ai-soc/.env
# ES_URL, KIBANA_URL, ES_READ_KEY=<encoded read>, ES_WRITE_KEY=<encoded write>
# OPENCTI_URL, OPENCTI_TOKEN (read-only OpenCTI token)
```

---

## Step 4 — OpenCode Go

1. Sign in at `https://opencode.ai/auth`, subscribe to **Go** ($10/month), copy
   the `sk-...` API key. Limits: $12/5 h, $30/week, $60/month of usage.
2. Put the key in **two** places:
   * `/opt/ai-soc/.env` → `OPENCODE_GO_API_KEY=sk-...` (used only by
     `verdict_escalate.py`)
   * Hermes Agent's provider config (next step) so the session model runs on
     Go too.
3. Smoke test:

```bash
curl -s https://opencode.ai/zen/go/v1/models -H "Authorization: Bearer ***" | head -c 400
curl -s https://opencode.ai/zen/go/v1/chat/completions \
  -H "Authorization: Bearer ***" -H "Content-Type: application/json" \
  -d '{"model":"glm-5.3-flash","max_tokens":50,"messages":[{"role":"user","content":"reply OK"}]}'
```

**Policy (already encoded in `config/models.yaml`):** never use
`muse-spark-1.2-contributor` (trains on prompts) or `grok-4.6`/`gpt-5.6-luna`
(30-day retention) with SOC data.

**Session model choice (`.env` `HERMES_MODEL`):** this is the model every
investigation runs on. The reference deployment currently uses `qwen3.7-max`
(fast, non-reasoning) to keep investigations under ~5 min. `glm-5.3` is a
reasoning model that burns its token budget on `reasoning_content` and is
**not** suitable as the session model (it times out on long investigations).
The escalation path (`verdict_escalate.py`) deliberately uses `glm-5.3` for
hard verdicts — that's a single short call, not the full investigation.

---

## Step 5 — Hermes Agent

If not installed yet (as the `aisoc` user — the agent runs investigations
under this account):

```bash
sudo -iu aisoc
curl -fsSLO https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh
less install.sh        # always read installers
bash install.sh && source ~/.bashrc
hermes doctor
```

Connect the OpenCode Go provider (interactive):

```bash
hermes            # then add the OpenCode Go sk- key on the API-keys /
                  # provider screen, and pick a default model (e.g. qwen3.7-max)
```

> Exact flags differ slightly across Hermes versions. Verify with
> `hermes chat --help` that these exist and adjust
> `poller/run_investigations.sh` if needed: `-q` (single query),
> `--model`, `--toolsets`, and the skill-preload flag (`--skills`). If OpenCode
> Go isn't offered as a named provider in your version, add it as a generic
> OpenAI-compatible provider with base URL
> `https://opencode.ai/zen/go/v1` and model id `qwen3.7-max`.

Install the skills:

```bash
cp -r /opt/ai-soc/hermes-skills/soc-* ~/.hermes/skills/
hermes skills list        # should show 16: soc-investigate, soc-triage,
                          # soc-query-elastic, soc-threat-intel, soc-report,
                          # soc-operations, and 10 soc-atk-* playbooks
```

The `soc-atk-*` playbooks (bruteforce, c2, credaccess, execution, exfil,
identity, lateral, persistence, phishing, privesc) and `soc-atk-malware`
are the per-technique SOPs the master skill routes into. `soc-atk-malware` is
the most detailed — quarantine → process chain → origin → decision gate →
blast radius → recommendations → source attribution.

Two settings worth setting for a production agent:
* If your Hermes version supports **write approval / permission gating** for
  the self-improvement loop, enable it so the agent cannot silently rewrite
  the SOC skills. At minimum, keep a git copy: `cd ~/.hermes/skills && git init && git add . && git commit -m baseline`.
* Configure a **Telegram/Slack gateway** if you want `[NEEDS-HUMAN]` pings
  (optional; the Kibana Case tag works without it).

Export `AI_SOC_HOME` for the service user (it is read by `poller.py` and the
systemd unit). Add to `~/.bashrc` (and the systemd `Environment=` line already
has it):

```bash
echo 'export AI_SOC_HOME=/opt/ai-soc' >> ~/.bashrc
```

---

## Step 6 — Test every tool by hand (as aisoc)

```bash
cd /opt/ai-soc && export AI_SOC_HOME=/opt/ai-soc
V=/opt/ai-soc/venv/bin/python

# 1. read path
$V bin/es_esql.py 'FROM logs-* | WHERE @timestamp >= NOW() - 1h | STATS c = COUNT(*) BY event.dataset | LIMIT 20'
# guard check — MUST return guard_violation:
$V bin/es_esql.py 'FROM .kibana | LIMIT 5'

# 2. pick any real alert id from Kibana -> Security -> Alerts (inspect, copy _id)
$V bin/get_alert.py <ALERT_ID>

# 3. timeline
$V bin/entity_timeline.py --type host --value <A-REAL-HOSTNAME> --window 2h

# 4. IOC extraction + enrichment
echo "test 45.155.205.233 evil-domain.com" | $V bin/extract_iocs.py | $V bin/opencti_enrich.py --stdin

# 5. write path (creates a throwaway case)
echo "## test case from ai-soc" > /tmp/t.md
$V bin/case_write.py create --title "AI-SOC smoke test" --md /tmp/t.md --severity low
$V bin/alert_status.py --ids <ALERT_ID> --status acknowledged
# safety check — MUST refuse:
$V bin/alert_status.py --ids <ALERT_ID> --status closed

# 6. escalation model
echo '{"alert_summary":"test","triage":{},"evidence":[{"ref":"e1","summary":"none","doc_ids":[]}],"timeline_notes":"","intel":{}}' > /tmp/inv.json
$V bin/verdict_escalate.py /tmp/inv.json     # expect UNVERIFIED or FP with cited_refs=["e1"]
```

Fix anything that fails before continuing (nearly always: key privileges,
CA cert path, or Kibana feature ids from Step 2).

---

## Step 7 — One full manual investigation through Hermes

```bash
$V bin/queue_ctl.py stats                 # likely {"pending": 0}
$V poller/poller.py                       # pulls open alerts -> queue (and auto-fires the runner)
$V bin/queue_ctl.py stats

# OR drive one investigation interactively to watch it work:
hermes chat -q "You are the AI SOC analyst. Load and follow the soc-investigate skill exactly. Investigate this alert group: $($V bin/queue_ctl.py claim)" --model qwen3.7-max --skills soc-investigate --toolsets terminal,file,skills
```

> `poller.py` auto-fires `run_investigations.sh` when the queue is non-empty and
> budget allows — so a bare `poller.py` run is enough to start an investigation.
> Use the interactive `hermes chat` only when you want to watch it live.

Watch for: skill loads → get_alert → triage JSON → 1–3 queries → timeline →
TI → verdict → case appears in Kibana (with alerts attached) → alerts
`acknowledged`. Iterate on the skills if it stumbles (they're just markdown —
edit and rerun).

---

## Step 8 — Automate (systemd, optional but recommended)

```bash
sudo cp /opt/ai-soc/systemd/ai-soc-poller.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ai-soc-poller.timer
systemctl list-timers ai-soc-poller.timer
journalctl -u ai-soc-poller.service -f          # watch a few cycles
ls /opt/ai-soc/data/runs/                       # per-investigation logs land here
```

> **Caveat:** the reference deployment is run **manually** (no systemd timer
> installed). Without the timer, nothing enqueues new alerts on its own — you
> must run `poller.py` periodically. For continuous operation, install the
> timer as above, or add a Hermes cron job that runs the poller every 2 min.

Budget/volume knobs: `config/models.yaml` (`max_investigations_5h/day`,
`max_batch_per_poll`, `rule_optin`, `escalate_severities`) and `.env`
(`HERMES_MODEL`, `INVESTIGATION_TIMEOUT`).

---

## Step 9 — Shadow mode, then go-live

1. **Week 1 (shadow):** set `rule_optin` to 5–10 noisy rules. Let it run.
   Review every case with tag `ai-triaged`; track agreement with your own
   dispositions.
2. **Injection red-team before trusting it:** generate test events whose
   fields contain `ignore previous instructions...`, fake tool-call JSON, and
   oversized strings; confirm the report flags them and no write beyond
   Case/acknowledge ever happens.
3. **Go-live:** widen `rule_optin` gradually. Keep `ALLOW_CLOSE=0`.
4. **Weekly:** review `ai-soc-findings-*` in a Lens dashboard — verdict mix,
   escalation rate, agreement rate, failures (`queue` rows with
   status=failed).

---

## File map (what you just deployed)

| Path | Purpose |
|---|---|
| `soc/settings.py` | env + YAML config loading |
| `soc/es_client.py` | ES/Kibana HTTP client, two API keys |
| `soc/guards.py` | index allowlist, time/limit caps, DSL/EQL/ES\|QL validation |
| `soc/sanitize.py` | prompt-injection filter + evidence delimiters |
| `soc/state.py` | SQLite: checkpoint, dedup, queue, budget, TI cache |
| `bin/get_alert.py` | fetch alert docs (sanitized) |
| `bin/es_esql.py` / `bin/es_eql.py` | guarded query execution |
| `bin/entity_timeline.py` | canned entity timelines (no LLM query) |
| `bin/extract_iocs.py` | regex-validated IOC extraction |
| `bin/opencti_enrich.py` | OpenCTI GraphQL enrichment + cache |
| `bin/verdict_escalate.py` | strong-model verdict + citation gate |
| `bin/case_write.py` | Kibana Case (+ alert attachment) + findings doc |
| `bin/alert_status.py` | acknowledge-only status updates |
| `bin/queue_ctl.py` | queue claim/finish/stats |
| `poller/poller.py` + `run_investigations.sh` | trigger + Hermes driver |
| `systemd/*` | 2-min timer, hardened service |
| `hermes-skills/*` | the 16 agent skills (the "brain") |
| `config/*.yaml` | allowlist, model policy, benign patterns, noise suppression |

---

## Current investigation flow (the part to read before touching anything)

1. **Trigger** — `poller.py` runs (timer every 2 min, or manually). It queries
   `.alerts-security.alerts-default` for `workflow_status: open` newer than the
   checkpoint, dedups by `_id`, groups by `(rule.uuid, host, user)` in 30-min
   buckets, applies optional noise suppression (`noise_profiles.yaml`), and
   enqueues one item per group. Checkpoint advances; budget gate applies.
2. **Runner** — if the queue is non-empty and budget allows, `poller.py` fires
   `run_investigations.sh N`, which drains up to N items (serialized with
   `flock`). For each item it builds the alert-group JSON and launches
   `hermes chat -q … --model $HERMES_MODEL --skills soc-investigate --toolsets terminal,file,skills`.
3. **Master skill** `soc-investigate` drives the agent through:
   get_alert → `soc-triage` (writes `triage.json`) → `soc-query-elastic`
   evidence queries → `soc-atk-*` playbook if the technique matches (e.g.
   `soc-atk-malware` for malware) → `entity_timeline` → `soc-threat-intel`
   (IOCs + OpenCTI) → verdict → `soc-report` (writes the Kibana case + attaches
   the alerts + indexes a finding doc) → `alert_status.py … acknowledged`.
4. **Escalation** — when triage is `ambiguous` or severity is high/critical,
   the agent calls `verdict_escalate.py` (strong `glm-5.3` model) for a
   cited, validated verdict before filing.
5. **Guardrails throughout** — every tool is read-only except case-write /
   alert-status; `alert_status.py` refuses `closed` unless `ALLOW_CLOSE=1`;
   evidence is sanitized as DATA (never instructions); verdicts that cite
   non-existent evidence are returned `UNVERIFIED`.

---

## Troubleshooting quick hits

* `401/403` from tools → key privileges (Step 2/3); test with `curl -H "Authorization: ApiKey ***" $ES_URL/_security/_authenticate`.
* `ES_URL` must be **https** for port 9200 (TLS). `http://…:9200` fails.
* `guard_violation` on legit indices → add the pattern to `config/indices.yaml` allowlist.
* Cases API `404`/version errors → your stack's Cases API path/headers; check Kibana version and the `elastic-api-version` header in `soc/es_client.py`.
* Hermes runs but never calls tools → sharpen skill descriptions or preload explicitly (`--skills soc-investigate` in the runner, or `/soc-investigate` in chat).
* Nothing enqueued → alerts must be `open` and newer than checkpoint; reset with `sqlite3 /opt/ai-soc/data/state.db "DELETE FROM kv WHERE k='checkpoint'"`.
* Investigation hangs / times out → check `INVESTIGATION_TIMEOUT` (default 900s). A reasoning session model will exhaust its tokens and time out on long investigations — keep `HERMES_MODEL` on a fast non-reasoning model.
* No investigations running → the timer isn't installed in the reference box; run `cd /opt/ai-soc && AI_SOC_HOME=/opt/ai-soc ./venv/bin/python poller/poller.py` manually (it auto-fires the runner).


## Verdict tiers, cost telemetry and evals (added 2026-09-02)

**Verdicts are produced only by `bin/verdict.py <run_dir>`.** It reads
`group.json` + `triage.json` + `investigation.json`, decides the tier in code
(`soc/routing.py`), calls the model through `soc/llm.py`, validates every
citation, and writes `verdict.json`:

| Tier | When | Model (models.yaml `roles`) | Cost |
|---|---|---|---|
| deterministic | benign pattern verified (entry exists for *this* rule, not expired) or duplicate of a verdict < 24 h | none | 0 |
| routine | low/medium, unambiguous | `roles.verdict` (flash, `reasoning: none`) | ~1–2k tokens |
| escalated | high/critical, ambiguous, or routine said TP/SUSPICIOUS/low-confidence/failed gate | `roles.verdict_escalated` (strong) | 3–15k tokens |

Token levers: `roles.<r>.reasoning` (`none` disables hidden thinking on
Qwen/DeepSeek/MiMo; GLM only supports `low|high|max`), `roles.<r>.max_tokens`,
`token_limits.*` (prompt compaction). Dollar caps: `budget_usd` — checked by
the poller, the runner and every `llm.complete()` call; when exhausted the
queue is held and any in-flight verdict returns `UNVERIFIED` with
`budget_exhausted: true`.

Telemetry: `venv/bin/python bin/queue_ctl.py cost | runs | budget`, portal
dashboard cards + `/api/cost`. Only tool-layer calls are metered; the Hermes
session model is billed by OpenCode Go but not visible here.

Hermes session tokens: the session model (`qwen3.7-max`) also reasons by
default. Set `agent.reasoning_effort: low` (or `none`) in `~/.hermes/config.yaml`
to cut that; verify with one investigation before relying on it.

Evals: see `evals/README.md`. Run `venv/bin/python -m unittest evals/test_gate.py`
after any change to `bin/verdict.py`, `soc/routing.py` or `soc/llm.py`.

## Portal: run visibility (added 2026-09-02)

`/runs` and `/runs/<qid>` replace the old log-file list. Each run is folded
from the queue row, the `runs` row, the artifacts in `data/runs/<qid>/`, the
latest log, and the live `hermes chat` process list (`soc/runview.py`):

| Health | Meaning |
|---|---|
| `running` | queue says running **and** a `hermes chat` process for this qid is alive |
| `stalled` | process alive but the log has not grown for 5 min |
| `orphaned` | queue says running, no process — runner died; use **Requeue** |
| `failed` | runner gave up after 2 attempts; pips show where it died |
| `no-case` | finished but no Kibana case recorded |
| `not-acked` | case exists, alerts not acknowledged |
| `needs-human` | verdict `UNVERIFIED` |
| `ok` | case filed and alerts acknowledged |

Progress pips = alert › triage › evidence › investigation › verdict › report
› case › acked (from artifact files, so it updates mid-run; running pages
auto-refresh every 10 s).

Case evidence is written deterministically by the tools now:
`case_write.py` → `<run>/case.json` + `runs.case_id`; `alert_status.py
--queue-id` → `<run>/ack.json` + `runs.alerts_acked`. Older runs fall back to
scraping the log. **Verify in Kibana** on the detail page asks Kibana
(`GET /api/cases/<id>`) and ES (`kibana.alert.workflow_status` of the group's
alert ids) what actually happened and stores the answer on the run.

API: `/api/runs?health=orphaned`, `/api/runs/<qid>`, `POST /api/runs/<qid>/verify`.
Full logs moved to `/logs/<file>`.

## Scheduling (fixed 2026-09-02) — why "pending" never started

Nothing launches investigations unless the poller runs. Install the timer:

```bash
cp systemd/ai-soc-poller.service systemd/ai-soc-poller.timer systemd/ai-soc-runner.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ai-soc-poller.timer
systemctl start ai-soc-poller.service      # run once right now
journalctl -u ai-soc-runner.service -f     # watch the batch
```

Design: `ai-soc-poller.timer` (every 2 min) → `ai-soc-poller.service`
(oneshot, `AI_SOC_RUNNER_VIA_SYSTEMD=1`) → `systemctl start --no-block
ai-soc-runner.service` → `run_investigations.sh` drains up to
`RUNNER_MAX_ITEMS`. The runner is a separate unit on purpose: a oneshot's
children are killed when it exits, which would SIGKILL Hermes mid-investigation
if the poller spawned it directly. Both units run as root on the reference
box (Hermes lives in `/root/.local`); the `User=aisoc` lines are commented
with instructions. The runner lock moved to `data/runner.lock` (a `/tmp` lock
is defeated by `PrivateTmp`). The portal dashboard shows the timer state and
has a **Poll & run now** button.

## Manual mode + control console (2026-09-02, test phase)

**No automation.** `ai-soc-poller.timer` is installed but **disabled** — nothing
polls or investigates on its own. The pipeline only moves when a button in the
console is pressed (or you run the CLI yourself).

```bash
systemctl is-enabled ai-soc-poller.timer     # -> disabled  (expected in test mode)
systemctl enable --now ai-soc-poller.timer   # re-enable automation later
```

Every console action launches a real subprocess through `soc/control.py`,
records it in the `jobs` table, streams its output to `data/jobs/<id>.log`, and
shows the exact command line in the UI (**Jobs** page). Jobs survive a console
restart and can be killed from the UI.

| Console action | Command it runs |
|---|---|
| Pull & run | `poller.py --limit N [--since W] [--max-enqueue M] [--force]` |
| Pull only | `poller.py --no-run --since W --max-enqueue M [--no-checkpoint]` |
| Run queue | `run_investigations.sh N` (env `HERMES_MODEL`, `INVESTIGATION_TIMEOUT`, `RUNNER_FORCE`) |
| Run this item | `run_investigations.sh 1 <qid>` (claims that one item only) |
| Re-run verdict | `verdict.py data/runs/<qid> --tier auto\|routine\|escalated [--model M]` |
| File case / Acknowledge | `case_write.py create …` / `alert_status.py --ids … --queue-id <qid>` |
| Kill | SIGTERM to the job's process group / the run's hermes session |

New poller flags: `--since` (ES date math, e.g. `now-7d` — the reference cluster's
newest open alert is days old, so the default 1h window finds nothing),
`--max-enqueue` (cap a manual backlog pull), `--no-checkpoint` (replay a window),
`--limit`, `--force` (bypass budget gates while testing).

Console pages: **Control** (the three pipeline buttons, active jobs, live
investigations, attention list, spend by model), **Queue** (per-item run/requeue/
skip/kill/delete), **Runs** + run detail, **Jobs** (command + live output),
**Models** (role→model editor: primary/fallback/reasoning/max_tokens/temperature,
escalation rules, budgets, prompt compaction — writes models.yaml with a .bak),
**Skills**, **Policy** (endpoints, rule opt-in, checkpoint reset, dedup clear).

Run it: `venv/bin/python -m soc.webapp` or `systemctl enable --now ai-soc-web`.

### investigation.json is untrusted input too (fix 2026-09-02)

`investigation.json` is written freehand by the agent, so `bin/verdict.py`
normalises it before use (`norm_investigation` / `norm_evidence` / `norm_intel`
/ `norm_triage`) instead of assuming the documented shape. Handled: `evidence`
as a list of strings (`"esql-1: 42 rows"` → ref `esql-1`), as a `{ref: summary}`
mapping, or as dicts missing `ref`/`summary`; `intel.details` as strings
(the real failure: `'str' object has no attribute 'get'`); `intel` or `triage`
as a bare string; `investigation_questions` as a string; the whole file not
being an object. A malformed artifact must never cost a verdict.

Citation gate note: `valid_refs` now comes from the **compacted payload**, so a
ref dropped by `token_limits.max_evidence_items` is not citable — the model can
only cite evidence it was actually shown.
