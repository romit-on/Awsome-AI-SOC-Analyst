#!/usr/bin/env python3
"""Alert poller — the trigger for the whole pipeline.

Every run (systemd timer, default 2 min):
  1. pull open alerts newer than checkpoint (60 s overlap, _id dedup)
  2. optionally filter to opted-in rules (config/models.yaml: rule_optin)
  3. group by (rule uuid, host, user) in 30-min buckets -> queue items
  4. advance checkpoint
  5. if budget allows and queue non-empty -> exec run_investigations.sh
     (which drives Hermes Agent non-interactively)

Zero tokens are spent when there is nothing to investigate.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import es_client, settings, state  # noqa: E402

RUNNER = Path(__file__).resolve().parent / "run_investigations.sh"
DEFAULT_CHECKPOINT = "now-1h"
OVERLAP_SECONDS = 60
BATCH = 200


def fetch_new_alerts(checkpoint: str) -> list[dict]:
    gte = checkpoint if checkpoint.startswith("now") \
        else f"{checkpoint}||-{OVERLAP_SECONDS}s"
    body = {
        "size": BATCH,
        "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}],
        "query": {"bool": {"filter": [
            {"term": {"kibana.alert.workflow_status": "open"}},
            {"range": {"@timestamp": {"gte": gte}}},
        ]}},
        "_source": [
            "@timestamp", "kibana.alert.rule.uuid", "kibana.alert.rule.name",
            "kibana.alert.severity", "kibana.alert.risk_score",
            "host.name", "user.name", "source.ip",
        ],
    }
    res = es_client.search(settings.ALERTS_INDEX, body)
    return res.get("hits", {}).get("hits", [])


def match_profile(profiles: list[dict], rule_uuid: str, rule_name: str) -> dict | None:
    for p in profiles:
        if p.get("rule_uuid") == rule_uuid or p.get("rule_name") == rule_name:
            return p
    return None


def field_value(src: dict, dotted: str) -> str:
    """Read a possibly-nested ECS field from an alert _source (flat or nested)."""
    if dotted in src:
        return str(src[dotted])
    cur = src
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return "-"
    return str(cur)


def main() -> None:
    ap = argparse.ArgumentParser(description="Pull open alerts -> queue; optionally launch the runner.")
    ap.add_argument("--no-run", action="store_true", help="enqueue only; never launch investigations")
    ap.add_argument("--limit", type=int, default=None, help="max items to hand the runner this cycle")
    ap.add_argument("--force", action="store_true", help="ignore the budget gate (manual/testing)")
    ap.add_argument("--since", default=None,
                    help="fetch alerts newer than this instead of the saved checkpoint "
                         "(ES date math like now-7d, or an ISO timestamp)")
    ap.add_argument("--max-enqueue", type=int, default=None,
                    help="stop enqueuing after N new groups (manual pulls of a big backlog)")
    ap.add_argument("--no-checkpoint", action="store_true",
                    help="do not advance the saved checkpoint (replay the same window again)")
    args = ap.parse_args()

    cfg = settings.models_cfg()
    optin = set(cfg.get("rule_optin", []))          # empty set = all rules
    max_5h = int(cfg.get("max_investigations_5h", 40))
    max_day = int(cfg.get("max_investigations_day", 120))
    max_parallel_batch = int(cfg.get("max_batch_per_poll", 5))

    try:
        noise = settings.load_yaml("noise_profiles.yaml")
    except SystemExit:
        noise = {}
    profiles = noise.get("profiles", []) or []
    default_window_h = int(noise.get("default_suppress_window_h", 0) or 0)

    checkpoint = args.since or state.get_checkpoint(DEFAULT_CHECKPOINT)
    hits = fetch_new_alerts(checkpoint)

    new_ids, enqueued, suppressed, latest_ts = [], 0, 0, None
    for h in hits:
        aid = h["_id"]
        latest_ts = h["_source"].get("@timestamp") or latest_ts
        if state.is_seen(aid):
            continue
        new_ids.append(aid)
        src = h["_source"]
        rule = (src.get("kibana", {}).get("alert", {}).get("rule", {})
                if "kibana" in src else {})
        rule_uuid = rule.get("uuid") or src.get("kibana.alert.rule.uuid", "unknown")
        rule_name = rule.get("name") or src.get("kibana.alert.rule.name", "unknown")
        if optin and rule_uuid not in optin and rule_name not in optin:
            continue
        host = (src.get("host", {}) or {}).get("name") or src.get("host.name", "-")
        user = (src.get("user", {}) or {}).get("name") or src.get("user.name", "-")

        # --- noise suppression (Basic-license substitute for alert suppression) ---
        profile = match_profile(profiles, rule_uuid, str(rule_name))
        window_h = default_window_h
        mode = "full"
        if profile:
            window_h = int(profile.get("suppress_window_h", window_h))
            mode = profile.get("mode", "full")
            sfields = profile.get("suppress_by", ["host.name", "user.name"])
        else:
            sfields = ["host.name", "user.name"]
        if window_h > 0:
            skey_vals = "|".join(field_value(src, f) for f in sfields)
            skey = f"{rule_uuid}|{skey_vals}"
            is_supp, prior = state.suppress_check(skey, window_h * 3600)
            if is_supp:
                suppressed += 1
                continue

        if args.max_enqueue is not None and enqueued >= args.max_enqueue:
            continue
        gkey = state.group_key(rule_uuid, str(host), str(user))
        qid = state.enqueue(gkey, {
            "alert_ids": [aid],
            "alert_count": 1,
            "rule_uuid": rule_uuid,
            "rule_name": str(rule_name)[:200],
            "host": str(host)[:100],
            "user": str(user)[:100],
            "source_ip": field_value(src, "source.ip"),
            "mode": mode,
            "severity": (src.get("kibana", {}).get("alert", {}).get("severity")
                         or src.get("kibana.alert.severity", "low")),
            "first_seen": src.get("@timestamp"),
        })
        if qid:
            enqueued += 1

    if new_ids:
        state.mark_seen(new_ids)
    if latest_ts and not args.no_checkpoint:
        state.set_checkpoint(latest_ts)

    pending = state.pending_count()
    print(json.dumps({"window_from": checkpoint, "fetched": len(hits), "new": len(new_ids),
                      "enqueued": enqueued, "suppressed": suppressed,
                      "pending": pending,
                      "checkpoint": "held" if args.no_checkpoint else (latest_ts or "unchanged")}))

    if pending == 0 or args.no_run:
        if args.no_run and pending:
            print(json.dumps({"note": f"--no-run: {pending} item(s) queued, runner NOT launched"}))
        return
    if not args.force and not state.budget_ok(max_5h, max_day):
        print(json.dumps({"note": "budget window exhausted; queue held"}))
        return
    usd_ok, why = state.cost_ok(cfg.get("budget_usd"))
    if not args.force and not usd_ok:
        print(json.dumps({"note": f"LLM dollar budget exhausted ({why}); queue held"}))
        return
    launch_runner(args.limit or min(pending, max_parallel_batch))


def launch_runner(n: int) -> None:
    """Start the investigation batch. Under systemd the runner is its own unit
    (ai-soc-runner.service) so it outlives this oneshot; otherwise a detached
    child. Either way run_investigations.sh's flock prevents overlap."""
    if os.environ.get("AI_SOC_RUNNER_VIA_SYSTEMD") == "1":
        r = subprocess.run(["systemctl", "start", "--no-block", "ai-soc-runner.service"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            print(json.dumps({"runner": "ai-soc-runner.service started", "items": n}))
            return
        print(json.dumps({"warn": f"systemctl failed ({r.stderr.strip()[:120]}); falling back to child process"}))
    subprocess.Popen(  # fire and forget; runner handles locking
        [str(RUNNER), str(n)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    print(json.dumps({"runner": "child process started", "items": n}))


if __name__ == "__main__":
    main()
