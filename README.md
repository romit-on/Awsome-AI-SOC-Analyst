# AI SOC Analyst

An autonomous AI SOC analyst for an on-prem Elastic SIEM (free Basic license).
It pulls open detection alerts, investigates each alert group through a library
of MITRE-mapped investigation skills (driven by [Hermes Agent](https://hermes-agent.nousresearch.com)),
and writes cited findings back to Kibana Cases + a findings index — keeping a
human analyst in the loop for final disposition.

## Architecture (as-built)

A Python **poller** → **SQLite queue** → one **Hermes Agent** session per alert
group, orchestrated by the `soc-investigate` master skill plus 15 technique
playbooks (`soc-atk-*`). LLM inference runs on OpenCode Go; threat-intel
enrichment on self-hosted OpenCTI. No Docker, no Redis, no LangGraph — the
original design notes are kept in the plan doc for historical context.

```
Elastic SIEM (Basic) ──pull──► poller.py ──► SQLite queue ──► run_investigations.sh
   ▲ write key                         │                        └─► hermes chat (soc-investigate)
   └─ Kibana Cases + findings ◄─────────┘
```

## Docs

- **`DEPLOYMENT.md`** — copy-paste deploy guide (Elastic roles/keys, OpenCode Go,
  Hermes skills install, tool smoke tests, systemd timer, current flow, troubleshooting).
- **`ai-soc-analyst-elastic-opencode-go-plan.md`** — original design + the
  as-built architecture (§12). Read the ⚠️ banner at the top first.

## Layout

```
config/      models.yaml · indices.yaml · benign_patterns.yaml · noise_profiles.yaml
soc/         settings · es_client · guards · sanitize · state
bin/         get_alert · es_esql · es_eql · entity_timeline · extract_iocs
             opencti_enrich · verdict_escalate · case_write · alert_status · queue_ctl
poller/      poller.py · run_investigations.sh
hermes-skills/   16 soc-* skill dirs (deploy source for ~/.hermes/skills)
systemd/     ai-soc-poller.service · ai-soc-poller.timer
```

## Quick start

```bash
# 1. configure (copy example, fill keys — NEVER commit .env)
cp .env.example .env && nano .env

# 2. install deps
python3 -m venv venv && venv/bin/pip install -r requirements.txt

# 3. install skills
cp -r hermes-skills/soc-* ~/.hermes/skills/

# 4. smoke test a tool
AI_SOC_HOME=/opt/ai-soc venv/bin/python bin/es_esql.py 'FROM logs-* | LIMIT 1'

# 5. run one poll (auto-fires the runner if the queue is non-empty)
AI_SOC_HOME=/opt/ai-soc venv/bin/python poller/poller.py
```

## Security model

- Pull-based (Basic license has no outbound webhook connector).
- Least-privilege API keys; read key can't write, write key can't read logs.
- `acknowledged` is the ceiling — the AI never closes alerts (`ALLOW_CLOSE=0`).
- All retrieved log content is treated as hostile input (prompt-injection filter).
- Verdicts that cite non-existent evidence are marked `UNVERIFIED`, never auto-filed.
- Banned models (`muse-spark-1.2-contributor`, `grok-4.6`, `gpt-5.6-luna`) never
  touch SOC data — enforced in `config/models.yaml`.
