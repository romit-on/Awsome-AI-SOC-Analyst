---
name: soc-atk-bruteforce
description: Investigation playbook for brute force, password spraying, and credential stuffing. Load when an alert involves many authentication failures, RDP/SSH/SMB logon attempts, lockouts, or one source hitting many accounts (or many sources hitting one account). Covers T1110.
version: 1.0.0
---

# Brute Force / Password Spraying (T1110)

Tools: run each via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.
Follow the aggregation-first rule from soc-query-elastic — COUNT, never dump raw logon rows.

## MITRE
T1110.001 guessing · T1110.003 password spraying · T1110.004 credential stuffing. Success pivots to T1078 (valid accounts).

## Investigate (3 aggregate queries max)
1. Shape the storm — who, against what, success vs failure:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.category == "authentication" AND @timestamp >= NOW() - 24h | STATS attempts = COUNT(*), users = COUNT_DISTINCT(user.name), srcs = COUNT_DISTINCT(source.ip) BY event.outcome | LIMIT 10`
2. Spray vs guess — one source, many users = spraying; one user, many attempts = guessing:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.outcome == "failure" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*), users = COUNT_DISTINCT(user.name) BY source.ip | SORT c DESC | LIMIT 20`
3. THE decisive question — did anything SUCCEED from a brute-forcing source:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.outcome == "success" AND source.ip == "<attacker_ip>" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*) BY user.name | LIMIT 20`

Windows note: 4625 = failed logon, 4624 = success, LogonType 10 = RDP / 3 = network.
Enrich external source IPs: `extract_iocs.py` then `opencti_enrich.py --stdin`.

## TP vs FP
- **TP:** external/unexpected source, high failure count, then ANY success from that same source → likely compromise, escalate.
- **BENIGN_TP / FP:** a single service/app account failing from an internal IP (expired password, misconfig) — check benign_patterns.yaml; note the ticket.
- **Volume alone is not compromise** if success count from the noisy source is zero — say "ongoing brute force, no success observed", recommend exposure reduction, do not call it TP.

## Escalate if
Any successful auth from a confirmed brute-force source, OR the target is an internet-exposed admin/jump host, OR lockouts on privileged accounts.
