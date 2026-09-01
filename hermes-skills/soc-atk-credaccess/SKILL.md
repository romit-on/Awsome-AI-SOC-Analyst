---
name: soc-atk-credaccess
description: Investigation playbook for credential access and dumping. Load when an alert involves LSASS access/dumps, mimikatz, comsvcs.dll, ntds.dit, DCSync, SAM/registry hive access, or Kerberoasting. Covers T1003 and T1558.
version: 1.0.0
---

# Credential Access / Dumping (T1003, T1558)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1003.001 LSASS memory · T1003.003 NTDS · T1003.002 SAM · T1558.003 Kerberoasting · T1003.006 DCSync.

## Investigate
1. Who touched LSASS (Sysmon 10 ProcessAccess where target is lsass.exe):
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.code == "10" AND winlog.event_data.TargetImage LIKE "*lsass.exe" AND @timestamp >= NOW() - 12h | KEEP @timestamp, winlog.event_data.SourceImage, winlog.event_data.GrantedAccess | LIMIT 20`
2. Dumping tooling / techniques on the host:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND event.category == "process" AND (process.command_line LIKE "*comsvcs*MiniDump*" OR process.command_line LIKE "*ntdsutil*" OR process.command_line LIKE "*lsass*.dmp*" OR TO_LOWER(process.name) == "mimikatz.exe") AND @timestamp >= NOW() - 24h | KEEP @timestamp, process.name, process.command_line | LIMIT 20`
3. On a DC — DCSync (4662 with replication GUIDs) or abnormal 4769 (Kerberoast) volume:
   `FROM winlogbeat-* | WHERE event.code == "4769" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*) BY user.name, service.name | SORT c DESC | LIMIT 20`

## TP vs FP
- **TP:** non-system process opening LSASS with dump-level access, minidump written to disk, DCSync from a non-DC account. This is high-severity almost always.
- **FP:** EDR/AV/backup agents access LSASS legitimately — verify SourceImage is a known security product signed by a trusted vendor.

## Escalate if
Any credible LSASS dump, NTDS extraction, or DCSync — this is post-exploitation. Always escalate; recommend credential resets for affected principals and note the host for isolation review (human action only).
