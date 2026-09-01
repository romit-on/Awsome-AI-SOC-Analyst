---
name: soc-atk-exfil
description: Investigation playbook for data exfiltration. Load when an alert involves large outbound transfers, uploads to cloud storage/paste sites, unusual data volume to external hosts, DNS/ICMP exfil, or staging/compression of files before egress. Covers T1041, T1048, T1567, T1030.
version: 1.0.0
---

# Data Exfiltration (T1041, T1048, T1567)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1041 exfil over C2 · T1048 over alternative protocol · T1567 over web service (cloud/paste) · T1030 data transfer size limits · T1560 archive collected data.

## Investigate
1. Volume out by destination — exfil is an outbound-bytes anomaly:
   `FROM logs-* | WHERE host.name == "<host>" AND network.direction == "outbound" AND @timestamp >= NOW() - 24h | STATS out_mb = SUM(source.bytes) / 1000000, conns = COUNT(*) BY destination.ip, destination.domain | SORT out_mb DESC | LIMIT 30`
2. Cloud / paste destinations specifically:
   `FROM logs-* | WHERE host.name == "<host>" AND @timestamp >= NOW() - 24h AND (url.domain LIKE "*mega.nz*" OR url.domain LIKE "*pastebin*" OR url.domain LIKE "*dropbox*" OR url.domain LIKE "*wetransfer*" OR url.domain LIKE "*anonfiles*") | STATS c = COUNT(*), mb = SUM(source.bytes)/1000000 BY url.domain | LIMIT 20`
3. Staging before egress — archive creation (7z/rar/zip) on the host near the transfer:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.category == "process" AND (process.command_line LIKE "*.7z*" OR process.command_line LIKE "*rar a*" OR process.command_line LIKE "*Compress-Archive*") AND @timestamp >= NOW() - 24h | KEEP @timestamp, user.name, process.command_line | LIMIT 20`

## TP vs FP
- **TP:** large outbound to a new/personal cloud or external host, preceded by staging/compression, from a user with access to sensitive data, off-hours.
- **FP:** backups, sanctioned SaaS sync (O365/GDrive corporate), legitimate large transfers — confirm destination is corporate-sanctioned and the volume fits the user's normal pattern (7-day baseline).

## Escalate if
Sensitive-data host + external/personal destination + staging pattern, or the destination is TI-flagged. Quantify bytes and name the likely data source in the report.
