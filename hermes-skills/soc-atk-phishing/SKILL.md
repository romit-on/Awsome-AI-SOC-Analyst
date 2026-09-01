---
name: soc-atk-phishing
description: Investigation playbook for phishing and malicious-email initial access. Load when an alert involves a suspicious email attachment or link, an office application spawning a shell, a user opening a flagged URL, HTML smuggling, or ReportPhish escalations. Covers T1566 and T1204.
version: 1.0.0
---

# Phishing / Malicious Email (T1566, T1204)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1566.001 attachment · T1566.002 link · T1204.001/.002 user execution (link/file) · T1027.006 HTML smuggling.

## Investigate
1. Did delivery become execution — office/mail client spawning a shell is the key pivot:
   `es_eql.py 'logs-*,winlogbeat-*' 'sequence by host.name with maxspan=10m [process where process.name in ("winword.exe","excel.exe","outlook.exe","powerpnt.exe")] [process where process.name in ("cmd.exe","powershell.exe","mshta.exe","wscript.exe")]' --lookback 12h`
2. Post-click network — did the user host reach out after opening the link:
   `FROM logs-* | WHERE host.name == "<host>" AND network.direction == "outbound" AND @timestamp >= NOW() - 6h | STATS first = MIN(@timestamp), c = COUNT(*) BY destination.domain | SORT first DESC | LIMIT 20`
3. Blast radius — same sender/URL/attachment hash across other recipients (if you have mail logs). Extract the URL/domain/hash and `opencti_enrich.py`.

## TP vs FP
- **TP:** office app spawns a shell/downloader, user host fetches a payload, URL/hash matches TI. Confirmed delivery+execution = TP, escalate.
- **FP / delivered-not-clicked:** email flagged but no execution and no post-click network — lower severity; note "delivered, no execution observed", recommend user awareness + mailbox purge.

## Escalate if
Execution followed the email, credentials were entered on a phishing page (check identity playbook), or multiple users received the same lure. Extract all IOCs for a blast-radius sweep.
