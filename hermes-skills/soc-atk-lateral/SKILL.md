---
name: soc-atk-lateral
description: Investigation playbook for lateral movement. Load when an alert involves remote logons (RDP/SMB/WinRM), PsExec, WMI/DCOM remote execution, admin share access, remote service creation, or pass-the-hash indicators. Covers T1021 and T1570.
version: 1.0.0
---

# Lateral Movement (T1021, T1570)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1021.001 RDP · T1021.002 SMB/admin shares · T1021.003 DCOM · T1021.006 WinRM · T1570 tool transfer · T1550 pass-the-hash.

## Investigate
1. Map the movement — where did this account/host connect, network logons (Type 3/10):
   `FROM winlogbeat-* | WHERE user.name == "<user>" AND event.code == "4624" AND winlog.event_data.LogonType IN ("3","10") AND @timestamp >= NOW() - 12h | STATS c = COUNT(*) BY host.name, source.ip, winlog.event_data.LogonType | SORT c DESC | LIMIT 30`
2. Remote-exec footprints — PsExec service (7045 / PSEXESVC), remote WMI:
   `FROM winlogbeat-* | WHERE event.code == "7045" AND @timestamp >= NOW() - 24h | KEEP @timestamp, host.name, winlog.event_data.ServiceName, winlog.event_data.ImagePath | LIMIT 20`
3. Admin-share / file staging (5140/5145) around the pivot time (use entity_timeline):
   `entity_timeline.py --type user --value <user> --window 2h --center <alert_ts>`

## TP vs FP
- **TP:** an account logging into hosts it never touches, a burst of new host connections after a suspicious logon, PsExec/WMI service creation with random names, movement from a workstation to servers/DC.
- **FP:** admins, jump hosts, patch/deployment systems, vuln scanners — these move laterally by design and are repetitive from known source hosts. Confirm against normal behavior via a 7-day baseline query.

## Escalate if
Movement originates from an already-suspicious host/account, reaches high-value systems (DC, jump box, backup), or pairs with credential dumping. Build the host-to-host graph in the report.
