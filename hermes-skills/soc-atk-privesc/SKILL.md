---
name: soc-atk-privesc
description: Investigation playbook for privilege escalation. Load when an alert involves a new admin/privileged group membership, UAC bypass, token manipulation, sudo/setuid abuse, special-privilege logons (4672), or exploitation of a privesc CVE. Covers T1068, T1078, T1548, T1134.
version: 1.0.0
---

# Privilege Escalation (T1068, T1078, T1548, T1134)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1078 valid accounts · T1548 abuse elevation (UAC/sudo) · T1134 token manipulation · T1068 exploit-for-privesc · T1098 account manipulation.

## Investigate
1. Group changes — who was added to a privileged group and by whom (4728/4732/4756):
   `FROM winlogbeat-* | WHERE event.code IN ("4728","4732","4756") AND @timestamp >= NOW() - 24h | KEEP @timestamp, host.name, winlog.event_data.SubjectUserName, winlog.event_data.TargetUserName, winlog.event_data.GroupName | LIMIT 20`
2. Special-privilege / admin logons (4672) — new principals getting elevated rights:
   `FROM winlogbeat-* | WHERE event.code == "4672" AND @timestamp >= NOW() - 24h | STATS first = MIN(@timestamp), c = COUNT(*) BY user.name, host.name | SORT first DESC | LIMIT 20`
3. Elevation technique on the host — UAC bypass parents, sudo abuse:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND (process.command_line LIKE "*fodhelper*" OR process.command_line LIKE "*eventvwr*" OR process.name == "sudo" OR process.command_line LIKE "*/etc/sudoers*") AND @timestamp >= NOW() - 12h | KEEP @timestamp, user.name, process.name, process.command_line | LIMIT 20`

## TP vs FP
- **TP:** privilege granted to an account with no business reason, added by a non-admin or a recently-compromised account, immediately preceded by suspicious execution.
- **FP / BENIGN_TP:** IT provisioning, JML (joiner) workflows, approved change tickets — confirm the SubjectUser is an authorized admin and cross-check change management.

## Escalate if
Escalation follows brute force/execution in the same chain, targets Domain Admins / local Administrators, or the granting account was itself the alert subject.
