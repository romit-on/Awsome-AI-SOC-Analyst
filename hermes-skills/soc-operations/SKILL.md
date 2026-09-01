---
name: soc-operations
description: Operating, deploying, testing, and debugging the AI SOC Analyst platform (/opt/ai-soc) — the poller -> runner -> Hermes pipeline, the Elasticsearch/Kibana/OpenCode Go integrations, and the guarded tool layer. Load for platform setup, flow testing, or tool/API troubleshooting. For running a single investigation use soc-investigate instead.
version: 1.0.0
---

# AI SOC Platform — Operations & Troubleshooting

Companion to the investigation skills (soc-investigate / soc-triage /
soc-query-elastic / soc-threat-intel / soc-report, which are the *procedures*).
This skill is the platform *operations* knowledge: how the pipeline is wired,
how to test it safely, and the integration quirks that bite when something fails.

## On-disk layout
- `/opt/ai-soc` — project root. Tools in `bin/`, library in `soc/` (settings,
  es_client, guards, sanitize, state), config in `config/` (models.yaml,
  indices.yaml, benign_patterns.yaml), automation in `poller/` + `systemd/`.
- venv at `/opt/ai-soc/venv` — ALWAYS run tools via `/opt/ai-soc/venv/bin/python`.
- `AI_SOC_HOME=/opt/ai-soc` (exported in `~/.bashrc`; `soc/settings.py` falls
  back to `/opt/ai-soc` anyway).
- Secrets live in `/opt/ai-soc/.env` (read via `soc.settings`; never print
  secret values — verify with presence/length checks or auth probes instead).
- State: `/opt/ai-soc/data/state.db` (SQLite tables: kv, seen_alerts, queue,
  budget, ti_cache).

## Pipeline (one full cycle)
`poller.py` (systemd 2-min timer) -> SQLite queue -> `run_investigations.sh` ->
`hermes chat -q` (cheap model + soc-investigate skill) -> guarded `bin/*.py`
tools -> Kibana Case + findings index + alerts set to `acknowledged`.

## Pitfalls (all hit in practice — read before testing)

1. **`poller.py` auto-fires the runner.** Any poller run that leaves pending>0
   spawns `run_investigations.sh` fire-and-forget, which claims the item and
   drives a FULL investigation (case + acknowledge = real writes to Kibana).
   A "read-only fetch test" is therefore NOT read-only. To inspect the queue
   without triggering it, read SQLite directly (below) and don't run `poller.py`.

2. **`queue_ctl.py claim` returns `{}` when nothing is pending.** claim only
   selects `status='pending'`; a claimed item is `running`. See the real state:
   `sqlite3 /opt/ai-soc/data/state.db "SELECT id,status,attempts FROM queue"`
   (statuses: pending|running|done|failed|skipped). Reset a stuck item:
   `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/queue_ctl.py finish <qid> pending`.

3. **Kill processes by PID, never `pkill -f <pattern in your own command>`.**
   The shell's argv contains the whole command text, so `pkill -f 'hermes chat'`
   matches (and SIGTERMs) your own shell. Find PIDs first:
   `ps -eo pid,etime,cmd | grep -E 'run_investigations\.sh|hermes chat' | grep -v grep`,
   then `kill <pid>`.

4. **Hermes toolset name is `file` (singular), not `files`.** `--toolsets`
   with "files" logs "Warning: Unknown toolsets: files" and silently drops
   read_file/write_file/patch/search_files. Valid names include: terminal, file,
   skills, web, memory, process, delegation. Preload the skill with
   `--skills soc-investigate` (more reliable than prompt-only). Confirm flags
   with `hermes chat --help`.

5. **Elasticsearch :9200 speaks HTTPS.** `http://...:9200` gives "Empty reply
   from server" (TLS server drops plaintext); `https://` gives 401 without auth.
   Reads failing with RemoteDisconnected/empty-reply = check the scheme first,
   not the key.

6. **First findings-index write can exceed the 30s tool timeout** while the
   monthly index auto-creates; subsequent writes are fast. Retry, don't panic.

## Integration API quirks
- Kibana Cases — create, attach source alerts, find, delete: `references/kibana-cases-api.md`
- OpenCode Go models — reasoning-model token budget, empty content, catalog, banned models: `references/opencode-go-models.md`

## Quick manual test
Read-only (no Kibana writes): `get_alert.py`, `es_esql.py`, `entity_timeline.py`,
`extract_iocs.py | opencti_enrich.py`. Full flow (writes case + acknowledges):
run `bash /opt/ai-soc/poller/run_investigations.sh 1`, then `tail -f /opt/ai-soc/data/runs/*.log`.
